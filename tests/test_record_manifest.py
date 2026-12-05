"""Tests for ERCS Git-tree baseline manifest verification."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "verify_record_manifest.py"
SPEC = importlib.util.spec_from_file_location("verify_record_manifest", SCRIPT)
VERIFIER = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(VERIFIER)

OID = "a" * 64
COMMIT = "b" * 64


class RecordManifestTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        records = self.root / "records"
        records.mkdir()
        self.manifest_path = records / "integrity-manifest.json"
        manifest = {
            "manifest_schema_version": "1.0",
            "record_prefix": "HCRK-ER",
            "git_object_format": "sha256",
            "source_commit": COMMIT,
            "entries": [{
                "path": "records/registry.json",
                "mode": "100644",
                "git_blob_oid": OID,
            }],
        }
        self.manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    def tearDown(self):
        self.temp.cleanup()

    def run_verifier(self, tree_entries=None):
        if tree_entries is None:
            tree_entries = [(OID, "records/registry.json")]
        raw = b"".join(
            b"100644 blob " + oid.encode("ascii") + b"\t" + path.encode("utf-8") + b"\0"
            for oid, path in tree_entries
        )
        outputs = [
            SimpleNamespace(returncode=0, stdout=b"sha256\n", stderr=b""),
            SimpleNamespace(returncode=0, stdout=raw, stderr=b""),
        ]
        output = io.StringIO()
        with patch.object(VERIFIER, "ROOT", self.root), \
             patch.object(VERIFIER, "MANIFEST", self.manifest_path), \
             patch("subprocess.run", side_effect=outputs), \
             contextlib.redirect_stdout(output):
            result = VERIFIER.main()
        return result, output.getvalue()

    def test_matching_git_tree_passes(self):
        result, output = self.run_verifier()
        self.assertEqual(result, 0, output)
        self.assertIn("66", output) if "66" in output else self.assertIn("1 files match", output)

    def test_changed_blob_is_rejected(self):
        result, output = self.run_verifier([("c" * 64, "records/registry.json")])
        self.assertEqual(result, 1)
        self.assertIn("Git blob changed", output)

    def test_unmanifested_record_file_is_rejected(self):
        result, output = self.run_verifier([
            (OID, "records/registry.json"),
            ("c" * 64, "records/HCRK-ER-000033/record.json"),
        ])
        self.assertEqual(result, 1)
        self.assertIn("not covered by manifest", output)

    def test_missing_file_is_rejected(self):
        result, output = self.run_verifier([])
        self.assertEqual(result, 1)
        self.assertIn("missing from Git tree", output)

    def test_duplicate_manifest_path_is_rejected(self):
        data = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        data["entries"].append(dict(data["entries"][0]))
        self.manifest_path.write_text(json.dumps(data), encoding="utf-8")
        result, output = self.run_verifier()
        self.assertEqual(result, 1)
        self.assertIn("duplicate manifest path", output)


if __name__ == "__main__":
    unittest.main()
