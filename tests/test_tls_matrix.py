import ssl
from hcrk.tls_probe import inspect_tls_matrix

class FakeSocket:
    def __enter__(self): return self
    def __exit__(self, *args): return False

class FakeConnection:
    def __init__(self, version): self._version = version
    def __enter__(self): return self
    def __exit__(self, *args): return False
    def getpeercert(self): return {"subject": ((("commonName", "test.invalid"),),), "issuer": ()}
    def version(self): return self._version
    def cipher(self): return ("TLS_AES_256_GCM_SHA384", self._version, 256)
    def selected_alpn_protocol(self): return None

class FakeContext:
    def __init__(self): self.minimum_version = None; self.maximum_version = None
    def wrap_socket(self, raw, server_hostname):
        if self.minimum_version == ssl.TLSVersion.TLSv1_2:
            return FakeConnection("TLSv1.2")
        return FakeConnection("TLSv1.3")

def test_tls_matrix_attempts_tls12_and_tls13(monkeypatch):
    contexts = []
    def make_context():
        ctx = FakeContext(); contexts.append(ctx); return ctx
    monkeypatch.setattr(ssl, "create_default_context", make_context)
    monkeypatch.setattr("hcrk.tls_probe.socket.create_connection", lambda *a, **k: FakeSocket())
    report = inspect_tls_matrix("test.invalid")
    assert [x["requested_version"] for x in report["probes"]] == ["TLSv1.2", "TLSv1.3"]
    assert report["summary"]["versions_negotiated"] == 2
    assert report["pqc_hybrid_key_exchange"] == "unknown"
    assert report["key_exchange_group"]["value"] is None
    assert len(contexts) == 2

def test_tls_matrix_keeps_probe_failures_separate(monkeypatch):
    class FailingContext(FakeContext):
        def wrap_socket(self, raw, server_hostname):
            if self.minimum_version == ssl.TLSVersion.TLSv1_2:
                raise ssl.SSLError("protocol unavailable")
            return FakeConnection("TLSv1.3")
    monkeypatch.setattr(ssl, "create_default_context", FailingContext)
    monkeypatch.setattr("hcrk.tls_probe.socket.create_connection", lambda *a, **k: FakeSocket())
    report = inspect_tls_matrix("test.invalid")
    assert report["probes"][0]["status"] == "failed"
    assert report["probes"][1]["status"] == "negotiated"
    assert report["summary"]["versions_negotiated"] == 1

def test_tls_matrix_validates_target_and_limits():
    import pytest
    with pytest.raises(ValueError): inspect_tls_matrix("bad host")
    with pytest.raises(ValueError): inspect_tls_matrix("localhost", port=0)
    with pytest.raises(ValueError): inspect_tls_matrix("localhost", timeout=60)
