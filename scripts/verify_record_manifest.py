#!/usr/bin/env python3
"""Verify the ERCS baseline manifest against the current Git tree."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "records" / "integrity-manifest.json"
MANIFEST_PATH = "records/integrity-manifest.json"


def git_output(*args: str) -> bytes:
    result = subprocess.run(
        ["git", *args], cwd=ROOT, check=False,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", errors="replace").strip()
        raise RuntimeError(f"git {' '.join(args)} failed: {detail}")
    return result.stdout


def main() -> int:
    try:
        manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: cannot read ERCS integrity manifest: {exc}")
        return 1

    if not isinstance(manifest, dict) or manifest.get("manifest_schema_version") != "1.0":
        print("ERROR: unsupported or malformed ERCS integrity manifest")
        return 1
    if manifest.get("record_prefix") != "HCRK-ER" or manifest.get("git_object_format") != "sha256":
        print("ERROR: manifest repository or object-format declaration is invalid")
        return 1
    source_commit = manifest.get("source_commit")
    if not isinstance(source_commit, str) or len(source_commit) != 64 or any(c not in "0123456789abcdef" for c in source_commit):
        print("ERROR: manifest source_commit must be a lowercase SHA-256 Git commit ID")
        return 1

    entries = manifest.get("entries")
    if not isinstance(entries, list) or not entries:
        print("ERROR: manifest entries must be a non-empty array")
        return 1

    expected = {}
    for entry in entries:
        if not isinstance(entry, dict):
            print("ERROR: every manifest entry must be an object")
            return 1
        path, mode, oid = entry.get("path"), entry.get("mode"), entry.get("git_blob_oid")
        if not isinstance(path, str) or not path.startswith("records/") or ".." in Path(path).parts or path == MANIFEST_PATH:
            print(f"ERROR: invalid manifest path: {path!r}")
            return 1
        if path in expected:
            print(f"ERROR: duplicate manifest path: {path}")
            return 1
        if mode != "100644" or not isinstance(oid, str) or len(oid) != 64 or any(c not in "0123456789abcdef" for c in oid):
            print(f"ERROR: invalid Git blob metadata for {path}")
            return 1
        expected[path] = (mode, oid)

    try:
        object_format = git_output("rev-parse", "--show-object-format").decode("ascii").strip()
        raw_tree = git_output("ls-tree", "-r", "-z", "HEAD", "--", "records")
    except (RuntimeError, UnicodeError) as exc:
        print(f"ERROR: cannot inspect Git tree: {exc}")
        return 1

    if object_format != "sha256":
        print(f"ERROR: expected SHA-256 Git object format, found {object_format!r}")
        return 1

    actual = {}
    try:
        for item in raw_tree.split(b"\\0"):
            if not item:
                continue
            metadata, raw_path = item.split(b"\\t", 1)
            mode, kind, oid = metadata.decode("ascii").split(" ")
            path = raw_path.decode("utf-8")
            if kind == "blob" and path != MANIFEST_PATH:
                actual[path] = (mode, oid)
    except (ValueError, UnicodeError) as exc:
        print(f"ERROR: malformed git ls-tree output: {exc}")
        return 1

    errors = []
    for path in sorted(expected.keys() - actual.keys()):
        errors.append(f"missing from Git tree: {path}")
    for path in sorted(actual.keys() - expected.keys()):
        errors.append(f"not covered by manifest: {path}")
    for path in sorted(expected.keys() & actual.keys()):
        if expected[path] != actual[path]:
            errors.append(f"Git blob changed: {path}")

    if errors:
        print("ERCS integrity manifest FAILED:")
        for error in errors:
            print(f"- {error}")
        return 1

    print(f"ERCS integrity manifest PASSED: {len(expected)} files match SHA-256 Git blob IDs; baseline {source_commit[:12]}.")
    print("Note: this in-repository manifest detects drift relative to its recorded baseline; it is not an external signature or immutable trust anchor.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
