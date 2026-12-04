import struct
import pytest
from hcrk.ssh_probe import probe_ssh

def name_list(value):
    raw = value.encode("ascii")
    return struct.pack(">I", len(raw)) + raw

def kex_packet(kex_names):
    lists = [
        kex_names, "ssh-ed25519,rsa-sha2-256",
        "aes128-ctr", "aes128-ctr", "hmac-sha2-256", "hmac-sha2-256",
        "none", "none", "", ""
    ]
    payload = b"\x14" + b"\x01" * 16 + b"".join(name_list(x) for x in lists) + b"\x00" + struct.pack(">I", 0)
    padding = 4
    while (4 + 1 + len(payload) + padding) % 8: padding += 1
    length = 1 + len(payload) + padding
    return struct.pack(">I", length) + bytes([padding]) + payload + b"\x00" * padding

class FakeSocket:
    def __init__(self, incoming): self.incoming = bytearray(incoming); self.sent = []
    def __enter__(self): return self
    def __exit__(self, *args): return False
    def sendall(self, data): self.sent.append(data)
    def recv(self, count):
        if not self.incoming: return b""
        result = self.incoming[:count]
        del self.incoming[:count]
        return bytes(result)

def test_ssh_probe_extracts_server_kex_and_hybrid_name_candidates(monkeypatch):
    server = FakeSocket(b"SSH-2.0-OpenSSH_test\r\n" + kex_packet(
        "curve25519-sha256,sntrup761x25519-sha512@openssh.com,mlkem768x25519-sha256"))
    monkeypatch.setattr("hcrk.ssh_probe.socket.create_connection", lambda *a, **k: server)
    report = probe_ssh("test.invalid")
    assert report["server_identification"] == "SSH-2.0-OpenSSH_test"
    assert len(report["server_advertised_algorithms"]["kex_algorithms"]) == 3
    assert report["hybrid_kex_advertisement"] == "candidate-name-advertised"
    assert len(report["pqc_or_hybrid_name_matches"]) == 2
    assert len(server.sent) == 2

def test_ssh_probe_handles_non_kex_packet(monkeypatch):
    disconnect_payload = b"\x01" + struct.pack(">I", 3) + name_list("no matching algorithm") + name_list("")
    padding = 4
    while (4 + 1 + len(disconnect_payload) + padding) % 8: padding += 1
    packet = struct.pack(">I", 1 + len(disconnect_payload) + padding) + bytes([padding]) + disconnect_payload + b"\x00" * padding
    server = FakeSocket(b"SSH-2.0-test\r\n" + packet)
    monkeypatch.setattr("hcrk.ssh_probe.socket.create_connection", lambda *a, **k: server)
    with pytest.raises(ConnectionError):
        probe_ssh("test.invalid")

def test_ssh_probe_rejects_malformed_packet_length(monkeypatch):
    server = FakeSocket(b"SSH-2.0-test\r\n" + struct.pack(">I", 2) + b"xx")
    monkeypatch.setattr("hcrk.ssh_probe.socket.create_connection", lambda *a, **k: server)
    with pytest.raises(ValueError):
        probe_ssh("test.invalid")

def test_ssh_probe_validates_target():
    with pytest.raises(ValueError): probe_ssh("bad host")
    with pytest.raises(ValueError): probe_ssh("localhost", port=0)
    with pytest.raises(ValueError): probe_ssh("localhost", timeout=60)
