import json
from pathlib import Path
import pytest
from tools.offline_bundle import write_bundle_manifest, verify_bundle

def make_bundle(root: Path):
    root.mkdir()
    (root/"hcrk.whl").write_bytes(b"wheel bytes")
    (root/"hcrk.tar.gz").write_bytes(b"source bytes")
    write_bundle_manifest(root, source_commit="test-commit")
    return root

def test_bundle_manifest_and_checksums_verify(tmp_path: Path):
    root=make_bundle(tmp_path/"bundle")
    report=verify_bundle(root)
    assert report["validation"]["valid"] is True
    assert report["bundle"]["signature_status"]=="unsigned"
    assert report["validation"]["publisher_authenticated"] is False

def test_bundle_detects_tampered_artifact(tmp_path: Path):
    root=make_bundle(tmp_path/"bundle")
    (root/"hcrk.whl").write_bytes(b"changed")
    report=verify_bundle(root)
    assert report["validation"]["valid"] is False
    assert any(x["code"]=="sha256_mismatch" for x in report["findings"])

def test_bundle_rejects_unlisted_file(tmp_path: Path):
    root=make_bundle(tmp_path/"bundle")
    (root/"extra.bin").write_bytes(b"extra")
    report=verify_bundle(root)
    assert any(x["code"]=="unlisted_file" for x in report["findings"])

def test_bundle_rejects_path_traversal_in_manifest(tmp_path: Path):
    root=make_bundle(tmp_path/"bundle")
    manifest=json.loads((root/"BUNDLE-MANIFEST.json").read_text())
    manifest["files"][0]["path"]="../outside"
    (root/"BUNDLE-MANIFEST.json").write_text(json.dumps(manifest))
    report=verify_bundle(root)
    assert any(x["code"]=="unsafe_manifest_path" for x in report["findings"])

def test_bundle_rejects_corrupt_checksum_list(tmp_path: Path):
    root=make_bundle(tmp_path/"bundle")
    (root/"SHA256SUMS").write_text("bad checksum\n")
    report=verify_bundle(root)
    assert report["validation"]["valid"] is False
    assert any(x["code"]=="invalid_checksum_line" for x in report["findings"])

def test_bundle_rejects_symlink_artifact(tmp_path: Path):
    root=tmp_path/"bundle"; root.mkdir()
    target=tmp_path/"target"; target.write_text("x")
    link=root/"link"; 
    try: link.symlink_to(target)
    except OSError: pytest.skip("symlinks unavailable")
    with pytest.raises(ValueError): write_bundle_manifest(root)


def test_bundle_rejects_symlink_root(tmp_path: Path):
    root=make_bundle(tmp_path/"real-bundle")
    link=tmp_path/"bundle-link"
    try: link.symlink_to(root,target_is_directory=True)
    except OSError: pytest.skip("symlinks unavailable")
    with pytest.raises(ValueError): verify_bundle(link)


def test_bundle_rejects_dot_and_nul_manifest_paths(tmp_path: Path):
    root=make_bundle(tmp_path/"bundle")
    manifest=json.loads((root/"BUNDLE-MANIFEST.json").read_text())
    manifest["files"][0]["path"]="."
    (root/"BUNDLE-MANIFEST.json").write_text(json.dumps(manifest))
    report=verify_bundle(root)
    assert any(x["code"]=="unsafe_manifest_path" for x in report["findings"])


def test_bundle_rejects_nul_manifest_path(tmp_path: Path):
    root=make_bundle(tmp_path/"bundle")
    manifest=json.loads((root/"BUNDLE-MANIFEST.json").read_text())
    manifest["files"][0]["path"]="bad\u0000path"
    (root/"BUNDLE-MANIFEST.json").write_text(json.dumps(manifest))
    report=verify_bundle(root)
    assert any(x["code"]=="unsafe_manifest_path" for x in report["findings"])
