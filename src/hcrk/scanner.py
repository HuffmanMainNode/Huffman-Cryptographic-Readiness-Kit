"""Read-only regex and Python-AST cryptographic reference discovery.

Findings are references, not proof of runtime use or vulnerability. Triage
scores are deterministic prioritization hints, not probabilities.
"""
from __future__ import annotations
import ast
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
SKIP_DIRS = {".git", ".hg", ".svn", ".venv", "venv", "node_modules", "__pycache__",
             ".mypy_cache", ".pytest_cache", ".tox", "dist", "build", "target"}
SECRET_SUFFIXES = {".pem", ".key", ".p12", ".pfx", ".jks", ".keystore", ".der"}
SECRET_NAMES = {"id_rsa", "id_ed25519", "known_hosts", "authorized_keys"}
CRYPTO_MODULES = ("cryptography", "OpenSSL", "Crypto", "Cryptodome", "nacl",
                  "oqs", "liboqs", "ssl", "hashlib", "hmac", "paramiko")

def _is_secret_path(path: Path) -> bool:
    return path.name.lower() in SECRET_NAMES or path.suffix.lower() in SECRET_SUFFIXES

def _iter_files(root: Path) -> Iterable[Path]:
    for current, dirs, names in os.walk(root, followlinks=False):
        base = Path(current)
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not (base / d).is_symlink())
        for name in sorted(names):
            candidate = base / name
            if not candidate.is_symlink():
                yield candidate

def _triage(line: str, *, ast_reference: bool = False) -> tuple[int, str, str]:
    if ast_reference:
        return 90, "high", "recognized cryptographic-library AST import or call"
    stripped = line.lstrip()
    if stripped.startswith(("#", "//", "*", "'''", '"""')):
        return 20, "low", "comment-or-documentation text match"
    if re.search(r"\b(?:encrypt|decrypt|sign|verify|cipher|hash|key_exchange|tls|ssl)\s*[:=]", line, re.IGNORECASE):
        return 70, "medium", "algorithm or protocol token in assignment/configuration context"
    if re.search(r"\b(?:encrypt|decrypt|sign|verify|cipher|hash|kem|dsa|rsa|aes)\s*\(", line, re.IGNORECASE):
        return 65, "medium", "operation-like source line without AST library attribution"
    return 40, "low", "generic pattern match; manual triage required"

def _dotted(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""

def _is_crypto_symbol(symbol: str) -> bool:
    return any(symbol == prefix or symbol.startswith(prefix + ".") for prefix in CRYPTO_MODULES)

def _python_api_findings(text: str, lines: list[str], rel: str, digest: str) -> tuple[list[dict], bool]:
    try:
        tree = ast.parse(text, filename=rel)
    except (SyntaxError, ValueError, TypeError):
        return [], True
    aliases: dict[str, str] = {}
    imports: list[tuple[int, str, str]] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                local = alias.asname or alias.name.split(".")[0]
                target = alias.name if alias.asname else local
                if _is_crypto_symbol(alias.name):
                    aliases[local] = target
                    imports.append((node.lineno, target, "AST import reference"))
        elif isinstance(node, ast.ImportFrom) and node.module:
            for alias in node.names:
                target = f"{node.module}.{alias.name}"
                local = alias.asname or alias.name
                if _is_crypto_symbol(node.module):
                    aliases[local] = target
                    imports.append((node.lineno, target, "AST import reference"))
    results: list[dict] = []
    seen: set[tuple[int, str, str]] = set()
    for line_no, symbol, description in imports:
        key = (line_no, symbol, description)
        if key not in seen:
            seen.add(key)
            results.append(_api_finding(line_no, symbol, description, lines, rel, digest))
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            symbol = _dotted(node.func)
            if not symbol:
                continue
            first, dot, rest = symbol.partition(".")
            symbol = aliases.get(first, first) + (dot + rest if dot else "")
            if _is_crypto_symbol(symbol):
                key = (node.lineno, symbol, "AST call reference")
                if key not in seen:
                    seen.add(key)
                    results.append(_api_finding(node.lineno, symbol, "AST call reference", lines, rel, digest))
    results.sort(key=lambda item: (item["line"], item["api_symbol"], item["description"]))
    return results, False

def _api_finding(line_no: int, symbol: str, description: str, lines: list[str], rel: str, digest: str) -> dict:
    excerpt = lines[line_no - 1].strip()[:240] if 0 < line_no <= len(lines) else ""
    score, band, basis = _triage(excerpt, ast_reference=True)
    return {"path": rel, "line": line_no, "category": "Python crypto API",
            "description": description, "api_symbol": symbol, "evidence": excerpt,
            "file_sha256": digest, "confidence": "static-ast-reference",
            "triage_score": score, "triage_band": band, "triage_basis": basis}

def scan_path(root: str | Path, *, max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
              max_files: int = DEFAULT_MAX_FILES) -> dict:
    """Scan local files without executing them; returns heuristic, read-only findings."""
    if max_file_bytes < 1 or max_files < 1:
        raise ValueError("Scan limits must be positive")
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
    scanned = considered = skipped_large = skipped_binary = skipped_secret = ast_parse_errors = 0
    truncated = False
    for file_path in candidates:
        if considered >= max_files:
            truncated = True
            break
        considered += 1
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
            rel = str(file_path if target.is_file() else file_path.relative_to(target)).replace(os.sep, "/")
            lines = text.splitlines()
            for line_no, line in enumerate(lines, start=1):
                for name, regex, note in COMPILED:
                    if regex.search(line):
                        score, band, basis = _triage(line)
                        findings.append({"path": rel, "line": line_no, "category": name,
                                         "description": note, "evidence": line.strip()[:240],
                                         "file_sha256": digest, "confidence": "heuristic",
                                         "triage_score": score, "triage_band": band, "triage_basis": basis})
            if file_path.suffix.lower() == ".py":
                api_findings, parse_error = _python_api_findings(text, lines, rel, digest)
                findings.extend(api_findings)
                if parse_error:
                    ast_parse_errors += 1
                    errors.append({"path": rel, "error": "PythonSyntaxParseError"})
        except OSError as exc:
            errors.append({"path": str(file_path), "error": type(exc).__name__})
    findings.sort(key=lambda item: (item["path"], item["line"], item["category"], item.get("api_symbol", "")))
    return {
        "schema_version": "1.0",
        "tool": {"name": "HCRK", "version": VERSION, "component": "read-only-source-discovery"},
        "scan": {"target": str(target.resolve()), "mode": "read-only",
                 "files_considered": considered, "files_scanned": scanned,
                 "files_skipped_large": skipped_large, "files_skipped_binary": skipped_binary,
                 "files_skipped_secret_extensions": skipped_secret, "python_ast_parse_errors": ast_parse_errors,
                 "max_file_bytes": max_file_bytes, "max_files": max_files, "truncated": truncated},
        "findings": findings, "errors": errors,
        "limitations": [
            "Regex and AST matches are references, not proof of runtime use or vulnerability.",
            "Python AST analysis parses source without executing it and does not resolve dynamic imports or runtime behavior.",
            "Non-Python languages receive heuristic text scanning only; dynamic configuration, binaries, generated files, and encrypted archives may be missed.",
            "Triage scores are deterministic prioritization hints, not probabilities or severity ratings.",
            "A clean scan does not prove the absence of cryptographic dependencies.",
            "Secret-like file extensions and common key filenames are excluded; this is not a complete secret detector.",
            "Line excerpts may contain sensitive text. Review output before sharing it."
        ]
    }
