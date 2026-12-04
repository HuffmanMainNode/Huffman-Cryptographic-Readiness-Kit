"""Read-only, heuristic discovery of cryptographic references in local files.

This module does not prove that a discovered algorithm is active at runtime.
It never intentionally reads symlink targets, ignores common secret/key file
extensions, limits file size, and reports scan exclusions and errors.
"""
from __future__ import annotations

import hashlib
import os
import re
from pathlib import Path
from typing import Iterable

VERSION = "0.1.0"
DEFAULT_MAX_FILE_BYTES = 2 * 1024 * 1024
DEFAULT_MAX_FILES = 100_000

PATTERNS: tuple[tuple[str, str, str], ...] = (
    ("ML-KEM", r"\b(?:ML[-_]KEM|Kyber(?:512|768|1024)?)\b", "post-quantum key establishment reference"),
    ("ML-DSA", r"\b(?:ML[-_]DSA|Dilithium(?:2|3|5)?)\b", "post-quantum digital-signature reference"),
    ("SLH-DSA", r"\b(?:SLH[-_]DSA|SPHINCS\+?)\b", "post-quantum stateless hash-based signature reference"),
    ("RSA", r"\bRSA(?:[-_ ]?(?:1024|2048|3072|4096))?\b", "classical public-key cryptography reference"),
    ("ECDSA", r"\bECDSA\b", "classical elliptic-curve signature reference"),
    ("ECDH", r"\bECDH\b", "classical elliptic-curve key-establishment reference"),
    ("Diffie-Hellman", r"\b(?:Diffie[- ]Hellman|DH_GROUP|FFDHE)\b", "finite-field key-establishment reference"),
    ("AES", r"\bAES(?:[-_ ]?(?:128|192|256))?(?:[-_ ]?(?:GCM|CBC|CTR|XTS))?\b", "symmetric-encryption reference"),
    ("3DES", r"\b(?:3DES|Triple[- ]DES|DESede)\b", "legacy symmetric-encryption reference"),
    ("DES", r"(?<![A-Za-z0-9])DES(?![A-Za-z0-9])", "legacy symmetric-encryption reference"),
    ("SHA-1", r"\bSHA[-_ ]?1\b", "legacy hash reference; assess context and use"),
    ("SHA-2", r"\bSHA[-_ ]?(?:224|256|384|512)\b", "SHA-2 hash reference"),
    ("SHA-3", r"\bSHA3[-_]?(?:224|256|384|512)\b", "SHA-3 hash reference"),
    ("MD5", r"\bMD5\b", "legacy hash reference; assess context and use"),
    ("TLS", r"\bTLSv?1\.[0-3]\b|\bTLS\b", "transport-security protocol reference"),
    ("SSL", r"\bSSLv?[23]?\b", "obsolete transport-security protocol reference"),
    ("SSH", r"\bSSH(?:-RSA|_ED25519)?\b", "secure-shell protocol or key reference"),
    ("IPsec", r"\bIPsec\b|\bIKEv?[12]\b", "IPsec/IKE protocol reference"),
    ("X.509", r"\bX\.509\b|\bx509\b", "certificate and PKI reference"),
    ("PKCS#11", r"\bPKCS\s*#?11\b|\bpkcs11\b", "cryptographic token/HSM interface reference"),
    ("code-signing", r"\b(?:code[- ]sign(?:ing)?|firmware[- ]sign(?:ing)?)\b", "software or firmware signing reference"),
)

COMPILED = tuple((name, re.compile(pattern, re.IGNORECASE), note) for name, pattern, note in PATTERNS)
SKIP_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "node_modules", "__pycache__",
    ".mypy_cache", ".pytest_cache", ".tox", "dist", "build", "target",
}
SECRET_SUFFIXES = {
    ".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".der",
}
SECRET_NAMES = {
    "id_rsa", "id_ed25519", "known_hosts", "authorized_keys",
}

def _is_secret_path(path: Path) -> bool:
    return path.name.lower() in SECRET_NAMES or path.suffix.lower() in SECRET_SUFFIXES

def _iter_files(root: Path) -> Iterable[Path]:
    for current, dirs, names in os.walk(root, followlinks=False):
        base = Path(current)
        dirs[:] = sorted(
            d for d in dirs
            if d not in SKIP_DIRS and not (base / d).is_symlink()
        )
        for name in sorted(names):
            candidate = base / name
            if candidate.is_symlink() or _is_secret_path(candidate):
                continue
            yield candidate

def scan_path(root: str | Path, *, max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
              max_files: int = DEFAULT_MAX_FILES) -> dict:
    """Scan a file or directory. Results are heuristic and read-only."""
    target = Path(root).expanduser()
    if not target.exists():
        raise FileNotFoundError(f"Path does not exist: {target}")
    if target.is_symlink():
        raise ValueError("Refusing to scan a symbolic link as the scan root")
    if not target.is_file() and not target.is_dir():
        raise ValueError("Scan target must be a regular file or directory")

    candidates = [target] if target.is_file() else _iter_files(target)
    findings: list[dict] = []
    errors: list[dict] = []
    scanned = 0
    skipped_large = 0
    skipped_binary = 0
    skipped_secret = 0
    truncated = False

    for file_path in candidates:
        if scanned >= max_files:
            truncated = True
            break
        if _is_secret_path(file_path):
            skipped_secret += 1
            continue
        try:
            if file_path.stat().st_size > max_file_bytes:
                skipped_large += 1
                continue
            raw = file_path.read_bytes()
            if b"\x00" in raw[:8192]:
                skipped_binary += 1
                continue
            text = raw.decode("utf-8", errors="replace")
            scanned += 1
            digest = hashlib.sha256(raw).hexdigest()
            rel = str(file_path if target.is_file() else file_path.relative_to(target))
            for line_no, line in enumerate(text.splitlines(), start=1):
                for name, regex, note in COMPILED:
                    if regex.search(line):
                        findings.append({
                            "path": rel.replace(os.sep, "/"),
                            "line": line_no,
                            "category": name,
                            "description": note,
                            "evidence": line.strip()[:240],
                            "file_sha256": digest,
                            "confidence": "heuristic",
                        })
        except (OSError, PermissionError) as exc:
            errors.append({"path": str(file_path), "error": type(exc).__name__})

    return {
        "schema_version": "1.0",
        "tool": {"name": "HCRK", "version": VERSION, "component": "read-only-source-discovery"},
        "scan": {
            "target": str(target.resolve()),
            "mode": "read-only",
            "files_scanned": scanned,
            "files_skipped_large": skipped_large,
            "files_skipped_binary": skipped_binary,
            "files_skipped_secret_extensions": skipped_secret,
            "max_file_bytes": max_file_bytes,
            "max_files": max_files,
            "truncated": truncated,
        },
        "findings": findings,
        "errors": errors,
        "limitations": [
            "Pattern matches are heuristic references, not proof of runtime use or vulnerability.",
            "Dynamic configuration, binaries, generated files, encrypted archives, and inaccessible paths may not be inspected.",
            "A clean scan does not prove the absence of cryptographic dependencies.",
            "Secret-like file extensions and common key filenames are excluded; this is not a complete secret detector.",
            "Line excerpts may contain sensitive text. Review output before sharing it.",
        ],
    }
