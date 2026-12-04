"""Read-only X.509 certificate metadata inventory. Private keys are never parsed."""
from __future__ import annotations
import os
from pathlib import Path

SUFFIXES = {".pem", ".crt", ".cer", ".cert", ".der"}
SKIP_DIRS = {".git", ".hg", ".svn", ".venv", "venv", "node_modules", "__pycache__", "dist", "build", "target"}
BEGIN = "-----BEGIN CERTIFICATE-----"
END = "-----END CERTIFICATE-----"


def _pem_blocks(path: Path):
    active, lines = False, []
    with path.open("r", encoding="ascii", errors="ignore") as stream:
        for line in stream:
            if not active and BEGIN in line:
                active, lines = True, [line]
            elif active:
                lines.append(line)
                if END in line:
                    yield "".join(lines).encode("ascii")
                    active, lines = False, []


def _files(root: Path):
    for current, dirs, names in os.walk(root, followlinks=False):
        base = Path(current)
        dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not (base / d).is_symlink()]
        for name in names:
            p = base / name
            if not p.is_symlink() and p.suffix.lower() in SUFFIXES:
                yield p


def inventory_certificates(target: str | Path, *, max_file_bytes: int = 2 * 1024 * 1024,
                           max_files: int = 100_000) -> dict:
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
    except ImportError as exc:
        raise RuntimeError("Install certificate support with: pip install 'hcrk[pki]'") from exc

    root = Path(target).expanduser()
    if not root.exists():
        raise FileNotFoundError(f"Path does not exist: {root}")
    if root.is_symlink():
        raise ValueError("Refusing to inspect a symbolic link as the inventory root")
    if max_file_bytes < 1 or max_files < 1:
        raise ValueError("Inventory limits must be positive")
    if root.is_file():
        if root.suffix.lower() not in SUFFIXES:
            raise ValueError("Expected a PEM or DER certificate file")
        base, paths = root.parent, iter([root])
    elif root.is_dir():
        base, paths = root, _files(root)
    else:
        raise ValueError("Target must be a regular file or directory")

    records, errors = [], []
    seen = skipped_large = skipped_empty = 0
    truncated = False
    for path in paths:
        if seen >= max_files:
            truncated = True
            break
        seen += 1
        try:
            if path.stat().st_size > max_file_bytes:
                skipped_large += 1
                continue
            relative = path.relative_to(base).as_posix()
            if path.suffix.lower() == ".der":
                raw = path.read_bytes()
                try:
                    certs = [x509.load_der_x509_certificate(raw)]
                except ValueError:
                    certs = [x509.load_pem_x509_certificate(block) for block in _pem_blocks(path)]
            else:
                blocks = list(_pem_blocks(path))
                certs = [x509.load_pem_x509_certificate(block) for block in blocks]
                if not certs:
                    try:
                        certs = [x509.load_der_x509_certificate(path.read_bytes())]
                    except ValueError:
                        skipped_empty += 1
                        continue
            for cert in certs:
                pub = cert.public_key()
                try:
                    sig_hash = cert.signature_hash_algorithm.name
                except Exception:
                    sig_hash = None
                try:
                    san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                    dns = sorted(set(san.get_values_for_type(x509.DNSName)))
                    ips = sorted(str(v) for v in san.get_values_for_type(x509.IPAddress))
                except x509.ExtensionNotFound:
                    dns, ips = [], []
                try:
                    bc = cert.extensions.get_extension_for_class(x509.BasicConstraints).value
                    is_ca, path_len = bc.ca, bc.path_length
                except x509.ExtensionNotFound:
                    is_ca, path_len = None, None
                records.append({
                    "path": relative,
                    "sha256_fingerprint": cert.fingerprint(hashes.SHA256()).hex(),
                    "serial_number_hex": format(cert.serial_number, "X"),
                    "subject": cert.subject.rfc4514_string(),
                    "issuer": cert.issuer.rfc4514_string(),
                    "not_before": cert.not_valid_before_utc.isoformat(),
                    "not_after": cert.not_valid_after_utc.isoformat(),
                    "public_key_type": type(pub).__name__,
                    "public_key_size_bits": getattr(pub, "key_size", None),
                    "public_key_curve": getattr(getattr(pub, "curve", None), "name", None),
                    "signature_algorithm_oid": cert.signature_algorithm_oid.dotted_string,
                    "signature_hash_algorithm": sig_hash,
                    "is_ca": is_ca,
                    "path_length": path_len,
                    "dns_subject_alternative_names": dns,
                    "ip_subject_alternative_names": ips,
                    "certificate_version": cert.version.name,
                })
        except (OSError, ValueError) as exc:
            errors.append({"path": path.relative_to(base).as_posix(), "error": type(exc).__name__})

    return {
        "schema_version": "1.0",
        "tool": {"name": "HCRK", "component": "x509-certificate-inventory"},
        "inventory": {"target": str(root.resolve()), "mode": "read-only",
                      "certificate_files_seen": seen, "certificates_found": len(records),
                      "files_skipped_large": skipped_large, "files_skipped_without_certificate": skipped_empty,
                      "max_file_bytes": max_file_bytes, "max_files": max_files, "truncated": truncated},
        "certificates": records,
        "errors": errors,
        "limitations": [
            "Metadata inventory only; no certificate-chain validation or trust decision is performed.",
            "Private keys are not parsed; PKCS#12, JKS, operating-system trust stores, and HSM contents are not inspected.",
            "A certificate file does not prove that a certificate is deployed or used by a running service.",
            "PQC readiness is not inferred from certificate metadata alone.",
            "Subject names and SANs may expose sensitive infrastructure details; protect reports accordingly."
        ]
    }
