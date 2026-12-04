from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from hcrk.certificates import inventory_certificates


def make_certificate():
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "hcrk-test.invalid")])
    now = datetime.now(timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before((now - timedelta(days=1)).replace(tzinfo=None))
        .not_valid_after((now + timedelta(days=30)).replace(tzinfo=None))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName("hcrk-test.invalid")]), critical=False)
        .sign(key, hashes.SHA256())
    )
    return key, cert


def test_certificate_metadata_inventory_ignores_private_key_block(tmp_path: Path):
    key, cert = make_certificate()
    pem = cert.public_bytes(serialization.Encoding.PEM)
    private_key = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    (tmp_path / "combined.pem").write_bytes(pem + private_key)
    result = inventory_certificates(tmp_path)
    assert result["inventory"]["certificates_found"] == 1
    item = result["certificates"][0]
    assert item["subject"] == "CN=hcrk-test.invalid"
    assert "RSA" in item["public_key_type"]
    assert item["dns_subject_alternative_names"] == ["hcrk-test.invalid"]
    assert "PRIVATE KEY" not in str(result)
    assert private_key.decode("ascii") not in str(result)


def test_certificate_inventory_skips_non_certificate_pem(tmp_path: Path):
    (tmp_path / "private.pem").write_text("-----BEGIN PRIVATE KEY-----\nnot-a-key\n", encoding="ascii")
    result = inventory_certificates(tmp_path)
    assert result["inventory"]["certificates_found"] == 0
    assert result["inventory"]["files_skipped_without_certificate"] == 1


def test_certificate_inventory_rejects_symlink_root(tmp_path: Path):
    target = tmp_path / "target"
    target.mkdir()
    link = tmp_path / "link"
    link.symlink_to(target, target_is_directory=True)
    with pytest.raises(ValueError):
        inventory_certificates(link)
