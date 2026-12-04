"""Build and verify local HCRK offline distribution bundles.

SHA-256 manifests provide integrity checking, not publisher authentication.
Bundles remain unsigned until an independently managed signing identity is
configured and a release signature is produced.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import platform
import re
import subprocess
import sys
import tomllib
from pathlib import Path, PurePosixPath

MANIFEST_NAME = "BUNDLE-MANIFEST.json"
CHECKSUMS_NAME = "SHA256SUMS"
EXCLUDED = {MANIFEST_NAME, CHECKSUMS_NAME}

def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()

def _safe_relative_path(value: str) -> bool:
    if not isinstance(value, str) or not value or "\\" in value or "\x00" in value or value == ".":
        return False
    path = PurePosixPath(value)
    return not path.is_absolute() and ".." not in path.parts and "." not in path.parts

def _source_commit(project_root: Path) -> str:
    supplied = os.environ.get("HCRK_SOURCE_COMMIT")
    if supplied:
        return supplied
    try:
        result = subprocess.run(["git", "rev-parse", "HEAD"], cwd=project_root,
                                check=False, capture_output=True, text=True, timeout=5)
        if result.returncode == 0 and result.stdout.strip():
            return result.stdout.strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return "unknown"

def write_bundle_manifest(bundle_root: str | Path, *, project_root: str | Path | None = None,
                          source_commit: str | None = None, pki_wheelhouse_included: bool = False) -> dict:
    requested_root = Path(bundle_root).expanduser()
    if requested_root.is_symlink():
        raise ValueError("Bundle root must not be a symbolic link")
    root = requested_root.resolve()
    if not root.exists() or not root.is_dir():
        raise ValueError("Bundle root must be an existing regular directory")
    artifacts = []
    for path in sorted(root.rglob("*")):
        if path.is_symlink():
            raise ValueError(f"Symbolic links are not permitted in bundles: {path.relative_to(root)}")
        if not path.is_file() or path.name in EXCLUDED:
            continue
        relative = path.relative_to(root).as_posix()
        artifacts.append({"path": relative, "size_bytes": path.stat().st_size, "sha256": _sha256(path)})
    if not artifacts:
        raise ValueError("Bundle contains no artifacts")
    project = Path(project_root).resolve() if project_root else Path(__file__).resolve().parents[1]
    with (project / "pyproject.toml").open("rb") as stream:
        pyproject = tomllib.load(stream)
    project_meta = pyproject.get("project", {})
    manifest = {
        "schema_version": "1.0",
        "project": project_meta.get("name", "hcrk"),
        "version": project_meta.get("version", "unknown"),
        "source_commit": source_commit or _source_commit(project),
        "python_version": platform.python_version(),
        "platform": platform.platform(),
        "bundle_kind": "offline-installation-bundle",
        "pki_wheelhouse_included": bool(pki_wheelhouse_included),
        "signature_status": "unsigned",
        "files": artifacts,
        "limitations": [
            "SHA-256 checksums detect accidental or unsophisticated modification but do not authenticate the publisher.",
            "The optional PKI wheelhouse is platform- and Python-compatibility-specific; build a separate bundle for each target platform.",
            "A successful bundle verification does not establish reproducible builds or software security."
        ]
    }
    manifest_path = root / MANIFEST_NAME
    manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    checksum_lines = [f"{item['sha256']}  {item['path']}" for item in artifacts]
    checksum_lines.append(f"{_sha256(manifest_path)}  {MANIFEST_NAME}")
    (root / CHECKSUMS_NAME).write_text("\n".join(sorted(checksum_lines)) + "\n", encoding="utf-8")
    return manifest

def verify_bundle(bundle_root: str | Path) -> dict:
    requested_root = Path(bundle_root).expanduser()
    if requested_root.is_symlink():
        raise ValueError("Bundle root must not be a symbolic link")
    root = requested_root
    if not root.exists() or not root.is_dir():
        raise ValueError("Bundle root must be an existing regular directory")
    manifest_path = root / MANIFEST_NAME
    sums_path = root / CHECKSUMS_NAME
    if not manifest_path.is_file() or manifest_path.is_symlink():
        raise ValueError("BUNDLE-MANIFEST.json is missing or is not a regular file")
    if not sums_path.is_file() or sums_path.is_symlink():
        raise ValueError("SHA256SUMS is missing or is not a regular file")
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Bundle manifest is invalid: {type(exc).__name__}") from exc
    if not isinstance(manifest, dict) or manifest.get("schema_version") != "1.0" or not isinstance(manifest.get("files"), list):
        raise ValueError("Bundle manifest has an unsupported structure")

    findings = []
    declared = set()
    expected_checksums = {}
    for item in manifest["files"]:
        if not isinstance(item, dict):
            findings.append({"path": "$", "code": "invalid_manifest_entry"})
            continue
        rel = item.get("path")
        if not _safe_relative_path(rel):
            findings.append({"path": str(rel), "code": "unsafe_manifest_path"})
            continue
        if rel in declared:
            findings.append({"path": rel, "code": "duplicate_manifest_path"})
            continue
        declared.add(rel)
        path = root.joinpath(*PurePosixPath(rel).parts)
        try:
            resolved = path.resolve(strict=True)
            if not resolved.is_relative_to(root.resolve()) or path.is_symlink() or not path.is_file():
                findings.append({"path": rel, "code": "unsafe_or_missing_file"})
                continue
            if path.stat().st_size != item.get("size_bytes"):
                findings.append({"path": rel, "code": "size_mismatch"})
            actual = _sha256(path)
            if actual != item.get("sha256"):
                findings.append({"path": rel, "code": "sha256_mismatch"})
            expected_checksums[rel] = actual
        except OSError:
            findings.append({"path": rel, "code": "unreadable_file"})

    actual_files = set()
    for path in root.rglob("*"):
        if path.is_symlink():
            findings.append({"path": str(path.relative_to(root)), "code": "symlink_not_allowed"})
        elif path.is_file() and path.name not in EXCLUDED:
            actual_files.add(path.relative_to(root).as_posix())
    for extra in sorted(actual_files - declared):
        findings.append({"path": extra, "code": "unlisted_file"})
    for missing in sorted(declared - actual_files):
        if not any(item.get("path") == missing for item in findings):
            findings.append({"path": missing, "code": "declared_file_missing"})

    try:
        sums_lines = sums_path.read_text(encoding="ascii").splitlines()
    except (OSError, UnicodeError):
        sums_lines = []
        findings.append({"path": CHECKSUMS_NAME, "code": "checksum_file_unreadable"})
    listed = {}
    for line in sums_lines:
        match = re.fullmatch(r"([a-fA-F0-9]{64})  (.+)", line)
        if not match:
            findings.append({"path": CHECKSUMS_NAME, "code": "invalid_checksum_line"})
            continue
        digest, rel = match.groups()
        if rel in listed:
            findings.append({"path": rel, "code": "duplicate_checksum_entry"})
        listed[rel] = digest.lower()
    expected_checksums[MANIFEST_NAME] = _sha256(manifest_path)
    if set(listed) != set(expected_checksums):
        findings.append({"path": CHECKSUMS_NAME, "code": "checksum_file_entries_mismatch"})
    for rel, digest in expected_checksums.items():
        if listed.get(rel) != digest:
            findings.append({"path": rel, "code": "checksum_file_digest_mismatch"})
    return {
        "schema_version": "1.0",
        "tool": {"name": "HCRK", "component": "offline-bundle-verifier"},
        "bundle": {"project": manifest.get("project"), "version": manifest.get("version"),
                   "source_commit": manifest.get("source_commit"), "signature_status": manifest.get("signature_status")},
        "validation": {"valid": not findings, "findings": len(findings), "publisher_authenticated": False},
        "findings": findings,
        "limitations": ["This verifies file paths, sizes, and SHA-256 integrity only.",
                        "Checksums are not a digital signature and do not prove who created the bundle.",
                        "Publisher authenticity requires a separately managed signing key and independently trusted verification procedure."]
    }

def build_bundle(outdir: str | Path, *, include_pki: bool = False, source_commit: str | None = None) -> dict:
    project = Path(__file__).resolve().parents[1]
    requested_output = Path(outdir).expanduser()
    if requested_output.is_symlink():
        raise ValueError("Output directory must not be a symbolic link")
    output = requested_output.resolve()
    if output.exists() and (not output.is_dir() or any(output.iterdir())):
        raise ValueError("Output directory must be empty or not yet exist; refusing to overwrite existing files")
    output.mkdir(parents=True, exist_ok=True)
    subprocess.run([sys.executable, "-m", "build", "--no-isolation", "--wheel", "--sdist",
                    "--outdir", str(output)], cwd=project, check=True)
    if include_pki:
        wheelhouse = output / "wheelhouse"
        wheelhouse.mkdir()
        subprocess.run([sys.executable, "-m", "pip", "download", "--only-binary=:all:",
                        "--dest", str(wheelhouse), "cryptography>=42.0"], cwd=project, check=True)
    return write_bundle_manifest(output, project_root=project, source_commit=source_commit,
                                 pki_wheelhouse_included=include_pki)

def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hcrk-offline-bundle")
    sub = parser.add_subparsers(dest="command", required=True)
    build_parser = sub.add_parser("build", help="build local wheel/sdist bundle and checksums")
    build_parser.add_argument("--outdir", default="dist/hcrk-offline")
    build_parser.add_argument("--include-pki", action="store_true", help="download optional cryptography wheels for this platform")
    build_parser.add_argument("--source-commit")
    verify_parser = sub.add_parser("verify", help="verify an existing bundle without network access")
    verify_parser.add_argument("path")
    args = parser.parse_args(argv)
    try:
        if args.command == "build":
            manifest = build_bundle(args.outdir, include_pki=args.include_pki, source_commit=args.source_commit)
            print(json.dumps({"bundle": str(Path(args.outdir).resolve()), "files": len(manifest["files"]),
                              "signature_status": manifest["signature_status"]}, indent=2))
            return 0
        report = verify_bundle(args.path)
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if report["validation"]["valid"] else 2
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"hcrk-offline-bundle: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
