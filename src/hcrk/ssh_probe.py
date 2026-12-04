"""Pre-authentication SSH KEXINIT advertisement probe.

This sends a bounded SSH identification and KEXINIT exchange, parses the
server's advertised algorithms, and closes before key exchange or auth.
"""
from __future__ import annotations
import secrets
import socket
import struct

CLIENT_VERSION = b"SSH-2.0-HCRK_0.1.0"
MAX_PACKET = 262_144
MAX_BANNER_LINES = 50
MAX_BANNER_LINE = 255
CLIENT_LISTS = (
    "curve25519-sha256,ecdh-sha2-nistp256,diffie-hellman-group14-sha256",
    "ssh-ed25519,rsa-sha2-512,rsa-sha2-256",
    "aes128-ctr,aes256-ctr",
    "aes128-ctr,aes256-ctr",
    "hmac-sha2-256,hmac-sha2-512",
    "hmac-sha2-256,hmac-sha2-512",
    "none",
    "none",
    "",
    "",
)

def _name_list(value: str) -> bytes:
    raw = value.encode("ascii")
    return struct.pack(">I", len(raw)) + raw

def _client_kexinit() -> bytes:
    payload = b"\x14" + secrets.token_bytes(16)
    payload += b"".join(_name_list(item) for item in CLIENT_LISTS)
    payload += b"\x00" + struct.pack(">I", 0)
    padding_length = 4
    while (4 + 1 + len(payload) + padding_length) % 8:
        padding_length += 1
    if padding_length > 255:
        raise ValueError("SSH KEXINIT packet padding exceeded protocol limit")
    packet_length = 1 + len(payload) + padding_length
    return struct.pack(">I", packet_length) + bytes([padding_length]) + payload + secrets.token_bytes(padding_length)

def _read_exact(sock, count: int) -> bytes:
    chunks = bytearray()
    while len(chunks) < count:
        part = sock.recv(count - len(chunks))
        if not part:
            raise ConnectionError("SSH peer closed the connection during packet read")
        chunks.extend(part)
    return bytes(chunks)

def _read_banner(sock) -> str:
    for _ in range(MAX_BANNER_LINES):
        line = bytearray()
        while len(line) < MAX_BANNER_LINE:
            part = sock.recv(1)
            if not part:
                raise ConnectionError("SSH peer closed before sending an identification string")
            if part == b"\n":
                break
            if part != b"\r":
                line.extend(part)
        else:
            raise ValueError("SSH identification line exceeded 255 bytes")
        text = bytes(line).decode("ascii", errors="replace")
        if text.startswith("SSH-"):
            if not (text.startswith("SSH-2.0-") or text.startswith("SSH-1.99-")):
                raise ValueError("SSH peer did not identify a supported SSH-2 transport")
            return text
    raise ValueError("SSH peer sent too many pre-identification lines")

def _read_packet(sock) -> bytes:
    packet_length = struct.unpack(">I", _read_exact(sock, 4))[0]
    if packet_length < 5 or packet_length > MAX_PACKET:
        raise ValueError("SSH packet length outside accepted bounds")
    packet = _read_exact(sock, packet_length)
    padding_length = packet[0]
    if padding_length < 4 or padding_length >= packet_length:
        raise ValueError("SSH packet has invalid padding length")
    payload = packet[1:packet_length - padding_length]
    if not payload:
        raise ValueError("SSH packet payload is empty")
    return payload

def _parse_kexinit(payload: bytes) -> dict:
    if payload[0] != 20:
        raise ValueError(f"Expected SSH_MSG_KEXINIT (20), received message {payload[0]}")
    offset = 17
    lists = []
    for _ in range(10):
        if offset + 4 > len(payload):
            raise ValueError("Truncated SSH KEXINIT name-list length")
        length = struct.unpack(">I", payload[offset:offset + 4])[0]
        offset += 4
        if length > 65_536 or offset + length > len(payload):
            raise ValueError("SSH KEXINIT name-list exceeds packet bounds")
        raw = payload[offset:offset + length]
        offset += length
        try:
            decoded = raw.decode("ascii")
        except UnicodeDecodeError as exc:
            raise ValueError("SSH KEXINIT name-list is not ASCII") from exc
        lists.append(decoded.split(",") if decoded else [])
    if offset + 5 != len(payload):
        raise ValueError("SSH KEXINIT trailing fields are malformed")
    first_follows = payload[offset] != 0
    reserved = struct.unpack(">I", payload[offset + 1:offset + 5])[0]
    return {
        "kex_algorithms": lists[0],
        "server_host_key_algorithms": lists[1],
        "encryption_client_to_server": lists[2],
        "encryption_server_to_client": lists[3],
        "mac_client_to_server": lists[4],
        "mac_server_to_client": lists[5],
        "compression_client_to_server": lists[6],
        "compression_server_to_client": lists[7],
        "languages_client_to_server": lists[8],
        "languages_server_to_client": lists[9],
        "first_kex_packet_follows": first_follows,
        "reserved": reserved,
    }

def probe_ssh(host: str, port: int = 22, timeout: float = 5.0) -> dict:
    if not host or any(ch.isspace() for ch in host):
        raise ValueError("A single hostname or IP address is required")
    if not 1 <= int(port) <= 65535:
        raise ValueError("Port must be between 1 and 65535")
    if not 0.1 <= float(timeout) <= 30:
        raise ValueError("Timeout must be between 0.1 and 30 seconds")
    with socket.create_connection((host, int(port)), timeout=float(timeout)) as sock:
        sock.sendall(CLIENT_VERSION + b"\r\n")
        server_version = _read_banner(sock)
        sock.sendall(_client_kexinit())
        payload = None
        for _ in range(8):
            candidate = _read_packet(sock)
            if candidate[0] == 20:
                payload = candidate
                break
            if candidate[0] == 1:
                raise ConnectionError("SSH peer sent SSH_MSG_DISCONNECT before KEXINIT")
        if payload is None:
            raise TimeoutError("SSH peer did not provide SSH_MSG_KEXINIT within packet limit")
        server = _parse_kexinit(payload)

    kex_names = server["kex_algorithms"]
    pq_candidates = [name for name in kex_names
                     if any(token in name.lower() for token in ("sntrup", "mlkem", "ml-kem", "kyber"))]
    return {
        "schema_version": "1.0",
        "tool": {"name": "HCRK", "component": "ssh-kexinit-advertisement-probe"},
        "target": {"host": host, "port": int(port)},
        "mode": "active-pre-authentication-kexinit-only",
        "server_identification": server_version,
        "client_identification": CLIENT_VERSION.decode("ascii"),
        "client_kex_offer": list(CLIENT_LISTS[0].split(",")),
        "server_advertised_algorithms": server,
        "pqc_or_hybrid_name_matches": pq_candidates,
        "hybrid_kex_advertisement": "candidate-name-advertised" if pq_candidates else "no-candidate-name-detected",
        "limitations": [
            "The probe stops after SSH_MSG_KEXINIT; it does not perform key exchange, validate the server host key, authenticate, or open a session.",
            "The client proposal is a discovery probe and does not assert that HCRK implements or supports those key exchanges.",
            "A matching algorithm name is an advertisement only, not proof that it can be negotiated or is approved for a deployment profile.",
            "Name matching for sntrup, ML-KEM, Kyber, or ML-KEM spellings is heuristic and requires review against the implementation and current protocol specification.",
            "No candidate name detected does not prove that the server lacks all post-quantum or hybrid support.",
            "Only probe systems you own or are authorized to assess."
        ]
    }
