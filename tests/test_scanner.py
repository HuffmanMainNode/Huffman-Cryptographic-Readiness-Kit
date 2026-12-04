from pathlib import Path
import pytest
from hcrk.scanner import scan_path

def test_detects_crypto_references_in_text_file(tmp_path: Path):
    sample = tmp_path / "settings.conf"
    sample.write_text("cipher = AES-256-GCM\nlegacy = SHA1\nkey_exchange = ML-KEM-768\n", encoding="utf-8")
    result = scan_path(tmp_path)
    categories = {item["category"] for item in result["findings"]}
    assert {"AES", "SHA-1", "ML-KEM"} <= categories
    assert result["scan"]["mode"] == "read-only"
    assert all(0 <= item["triage_score"] <= 100 for item in result["findings"])

def test_ignores_private_key_extension(tmp_path: Path):
    (tmp_path / "server.pem").write_text("RSA PRIVATE KEY", encoding="utf-8")
    (tmp_path / "app.py").write_text("algorithm = RSA-2048", encoding="utf-8")
    result = scan_path(tmp_path)
    assert all("server.pem" not in item["path"] for item in result["findings"])
    assert result["scan"]["files_skipped_secret_extensions"] == 1

def test_skips_binary_and_large_files(tmp_path: Path):
    (tmp_path / "binary.dat").write_bytes(b"\x00AES-256")
    (tmp_path / "large.txt").write_text("AES-256" * 100, encoding="utf-8")
    result = scan_path(tmp_path, max_file_bytes=32)
    assert result["scan"]["files_skipped_binary"] == 1
    assert result["scan"]["files_skipped_large"] == 1

def test_missing_path_fails(tmp_path: Path):
    with pytest.raises(FileNotFoundError):
        scan_path(tmp_path / "missing")

def test_symlink_root_rejected(tmp_path: Path):
    target = tmp_path / "target.txt"; target.write_text("AES-256", encoding="utf-8")
    link = tmp_path / "link.txt"
    try: link.symlink_to(target)
    except OSError: pytest.skip("symlinks unavailable")
    with pytest.raises(ValueError): scan_path(link)

def test_max_files_limit_is_reported(tmp_path: Path):
    for name in ("a.txt", "b.txt", "c.txt"):
        (tmp_path / name).write_text("RSA", encoding="utf-8")
    result = scan_path(tmp_path, max_files=2)
    assert result["scan"]["files_scanned"] == 2
    assert result["scan"]["files_considered"] == 2
    assert result["scan"]["truncated"] is True

def test_max_files_limit_counts_secret_files_too(tmp_path: Path):
    (tmp_path / "a.pem").write_text("PRIVATE KEY", encoding="utf-8")
    (tmp_path / "b.py").write_text("import hashlib\nhashlib.sha256(b'x')", encoding="utf-8")
    result = scan_path(tmp_path, max_files=1)
    assert result["scan"]["files_considered"] == 1
    assert result["scan"]["files_scanned"] == 0
    assert result["scan"]["truncated"] is True

def test_python_ast_finds_crypto_imports_and_calls(tmp_path: Path):
    (tmp_path / "app.py").write_text(
        "from cryptography.hazmat.primitives.ciphers import Cipher\n"
        "import hashlib as h\n"
        "h.sha256(b'data')\n"
        "Cipher(algorithms.AES(key), modes.GCM(iv))\n", encoding="utf-8")
    result = scan_path(tmp_path)
    api = [x for x in result["findings"] if x["category"] == "Python crypto API"]
    symbols = {x["api_symbol"] for x in api}
    assert "cryptography.hazmat.primitives.ciphers.Cipher" in symbols
    assert "hashlib.sha256" in symbols
    assert all(x["triage_band"] == "high" and x["triage_score"] == 90 for x in api)

def test_comment_matches_get_low_triage_score(tmp_path: Path):
    (tmp_path / "notes.py").write_text("# AES-256-GCM is only a comment\n", encoding="utf-8")
    result = scan_path(tmp_path)
    item = next(x for x in result["findings"] if x["category"] == "AES")
    assert item["triage_score"] == 20
    assert item["triage_band"] == "low"

def test_python_syntax_error_is_reported_without_stopping_scan(tmp_path: Path):
    (tmp_path / "broken.py").write_text("def broken(:\n    AES = 256\n", encoding="utf-8")
    (tmp_path / "valid.py").write_text("import hashlib\nhashlib.sha256(b'x')\n", encoding="utf-8")
    result = scan_path(tmp_path)
    assert result["scan"]["python_ast_parse_errors"] == 1
    assert any(x["error"] == "PythonSyntaxParseError" for x in result["errors"])
    assert any(x["category"] == "Python crypto API" for x in result["findings"])

def test_scan_limits_must_be_positive(tmp_path: Path):
    (tmp_path / "a.txt").write_text("AES", encoding="utf-8")
    with pytest.raises(ValueError): scan_path(tmp_path, max_files=0)
