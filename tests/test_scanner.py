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
    target = tmp_path / "target.txt"
    target.write_text("AES-256", encoding="utf-8")
    link = tmp_path / "link.txt"
    try:
        link.symlink_to(target)
    except OSError:
        pytest.skip("symlinks unavailable")
    with pytest.raises(ValueError):
        scan_path(link)

def test_max_files_limit_is_reported(tmp_path: Path):
    for name in ("a.txt", "b.txt", "c.txt"):
        (tmp_path / name).write_text("RSA", encoding="utf-8")
    result = scan_path(tmp_path, max_files=2)
    assert result["scan"]["files_scanned"] == 2
    assert result["scan"]["truncated"] is True
