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


def inspect_tls_matrix(host: str, port: int = 443, timeout: float = 5.0) -> dict:
    """Attempt independent TLS 1.2 and 1.3 handshakes; never infers hybrid KEX."""
    if not host or any(ch.isspace() for ch in host):
        raise ValueError("A single hostname or IP address is required")
    if not 1 <= int(port) <= 65535:
        raise ValueError("Port must be between 1 and 65535")
    if not 0.1 <= float(timeout) <= 30:
        raise ValueError("Timeout must be between 0.1 and 30 seconds")

    requested = (
        ("TLSv1.2", ssl.TLSVersion.TLSv1_2),
        ("TLSv1.3", ssl.TLSVersion.TLSv1_3),
    )
    probes = []
    for label, version in requested:
        try:
            context = ssl.create_default_context()
            context.minimum_version = version
            context.maximum_version = version
            with socket.create_connection((host, int(port)), timeout=float(timeout)) as raw:
                with context.wrap_socket(raw, server_hostname=host) as conn:
                    cert = conn.getpeercert()
                    probes.append({
                        "requested_version": label,
                        "status": "negotiated",
                        "negotiated_version": conn.version(),
                        "cipher": conn.cipher(),
                        "peer_certificate_subject": cert.get("subject"),
                        "peer_certificate_issuer": cert.get("issuer"),
                        "peer_certificate_not_after": cert.get("notAfter"),
                        "alpn_protocol": conn.selected_alpn_protocol(),
                    })
        except (OSError, ssl.SSLError, TimeoutError) as exc:
            probes.append({
                "requested_version": label,
                "status": "failed",
                "error_type": type(exc).__name__,
                "error": str(exc)[:240],
            })
    negotiated = sum(1 for item in probes if item["status"] == "negotiated")
    return {
        "schema_version": "1.0",
        "tool": {"name": "HCRK", "component": "tls-version-matrix-probe"},
        "target": {"host": host, "port": int(port)},
        "mode": "active-read-only-handshake",
        "verification": "default platform certificate verification enabled",
        "summary": {"versions_tested": len(probes), "versions_negotiated": negotiated,
                    "status": "completed" if negotiated else "no_versions_negotiated"},
        "probes": probes,
        "key_exchange_group": {"value": None, "status": "not-exposed-by-python-ssl-api"},
        "pqc_hybrid_key_exchange": "unknown",
        "limitations": [
            "Each version is tested with a separate TLS handshake using this Python/OpenSSL build and default platform trust.",
            "A failed handshake does not by itself prove that a server does not support that version; network, trust, policy, or client-library constraints may cause failure.",
            "Python's standard ssl API does not expose the negotiated TLS named group here, so hybrid/PQC key exchange status remains unknown.",
            "This does not enumerate cipher suites, certificate signature schemes, client authentication, or all server configurations.",
            "Only probe systems you own or are authorized to assess."
        ]
    }
