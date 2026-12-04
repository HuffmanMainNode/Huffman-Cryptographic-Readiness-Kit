"""Explicit, read-only TLS endpoint probe using Python's standard library."""
from __future__ import annotations

import socket
import ssl

def inspect_tls(host: str, port: int = 443, timeout: float = 5.0) -> dict:
    if not host or any(ch.isspace() for ch in host):
        raise ValueError("A single hostname or IP address is required")
    if not 1 <= int(port) <= 65535:
        raise ValueError("Port must be between 1 and 65535")
    if not 0.1 <= float(timeout) <= 30:
        raise ValueError("Timeout must be between 0.1 and 30 seconds")

    context = ssl.create_default_context()
    result = {
        "host": host,
        "port": int(port),
        "verification": "default platform certificate verification enabled",
    }
    with socket.create_connection((host, int(port)), timeout=float(timeout)) as raw:
        with context.wrap_socket(raw, server_hostname=host) as conn:
            cert = conn.getpeercert()
            result.update({
                "tls_version": conn.version(),
                "cipher": conn.cipher(),
                "peer_certificate_subject": cert.get("subject"),
                "peer_certificate_issuer": cert.get("issuer"),
                "peer_certificate_not_after": cert.get("notAfter"),
                "alpn_protocol": conn.selected_alpn_protocol(),
            })
    result["limitations"] = [
        "This is a single connection observation, not a complete TLS configuration audit.",
        "It does not prove PQC or hybrid key exchange support.",
        "Negotiation depends on this Python/OpenSSL build, client defaults, server policy, and network path.",
        "Only probe systems you own or are authorized to assess.",
    ]
    return result
