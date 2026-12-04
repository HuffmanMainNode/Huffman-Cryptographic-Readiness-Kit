import ssl
from datetime import datetime, timedelta, timezone
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
from hcrk.trust_store import inventory_system_trust_store

def der_certificate():
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"hcrk-root.invalid")])
    now=datetime.now(timezone.utc)
    cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before((now-timedelta(days=1)).replace(tzinfo=None))
        .not_valid_after((now+timedelta(days=365)).replace(tzinfo=None))
        .add_extension(x509.BasicConstraints(ca=True,path_length=1),critical=True)
        .sign(key,hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.DER)

def test_windows_trust_store_adapter_deduplicates_certificates(monkeypatch):
    der=der_certificate()
    monkeypatch.setattr("hcrk.trust_store.platform.system",lambda:"Windows")
    monkeypatch.setattr(ssl,"enum_certificates",lambda store: ([(der,"x509_asn",True),(b"other","pkcs7",True)] if store=="ROOT" else [(der,"x509_asn",True)]),raising=False)
    report=inventory_system_trust_store()
    assert report["inventory"]["certificates_found"]==1
    assert report["inventory"]["entries_seen"]==3
    assert report["inventory"]["duplicates_collapsed"]==1
    assert report["inventory"]["unsupported_encodings"]==1
    assert report["certificates"][0]["stores"]==["CA","ROOT"]

def test_default_ssl_context_adapter_collects_metadata(monkeypatch):
    der=der_certificate()
    class Context:
        def get_ca_certs(self,binary_form=False):
            assert binary_form is True
            return [der]
    monkeypatch.setattr("hcrk.trust_store.platform.system",lambda:"Linux")
    monkeypatch.setattr(ssl,"create_default_context",lambda:Context())
    report=inventory_system_trust_store()
    assert report["inventory"]["certificates_found"]==1
    assert report["certificates"][0]["is_ca"] is True
    assert report["certificates"][0]["subject"]=="CN=hcrk-root.invalid"

def test_default_ssl_context_handles_empty_store(monkeypatch):
    class Context:
        def get_ca_certs(self,binary_form=False): return []
    monkeypatch.setattr("hcrk.trust_store.platform.system",lambda:"Darwin")
    monkeypatch.setattr(ssl,"create_default_context",lambda:Context())
    report=inventory_system_trust_store()
    assert report["inventory"]["certificates_found"]==0
    assert report["inventory"]["mode"]=="read-only"
