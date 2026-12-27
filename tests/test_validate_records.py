"""Adversarial tests for the Engineering Record validator (stdlib only)."""
from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "scripts" / "validate_records.py"
SPEC = importlib.util.spec_from_file_location("validate_records", SCRIPT)
VALIDATOR = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(VALIDATOR)


def fixture_record():
    return {
        "record_schema_version": "1.0",
        "id": "HCRK-ER-000001",
        "title": "Fixture event",
        "category": "test",
        "severity": "low",
        "status": "investigating",
        "resolution": "unresolved",
        "opened_at": "2026-12-01",
        "last_reviewed_at": "2026-12-02",
        "next_review_due": "2027-01-01",
        "issue_number": 10,
        "issue_url": "https://github.com/example/project/issues/10",
        "project_impact": "Fixture only",
        "observed_behavior": "A test fixture was created.",
        "expected_behavior": "The fixture validates.",
        "root_cause": "Not applicable.",
        "mitigation": "Not applicable.",
        "mitigation_status": "unassessed",
        "verification": "Not applicable.",
        "evidence": [{"kind": "test-reference", "url": "https://example.invalid/evidence"}],
        "related_record_ids": [],
        "history": [{"date": "2026-12-02", "event": "record-created"}],
    }


class EngineeringRecordValidatorTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        records = self.root / "records"
        folder = records / "HCRK-ER-000001"
        folder.mkdir(parents=True)
        self.record = fixture_record()
        (folder / "record.json").write_text(json.dumps(self.record), encoding="utf-8")
        (folder / "record.md").write_text("# Fixture event\n", encoding="utf-8")
        self.registry = {
            "registry_schema_version": "1.0",
            "record_prefix": "HCRK-ER",
            "next_sequence": 2,
            "records": [{
                "id": self.record["id"],
                "title": self.record["title"],
                "status": self.record["status"],
                "resolution": self.record["resolution"],
                "folder": "records/HCRK-ER-000001",
                "issue_number": self.record["issue_number"],
                "issue_url": self.record["issue_url"],
            }],
        }
        self._write_registry()

    def tearDown(self):
        self.temp.cleanup()

    def _write_registry(self):
        path = self.root / "records" / "registry.json"
        path.write_text(json.dumps(self.registry), encoding="utf-8")

    def _write_record(self):
        path = self.root / "records" / "HCRK-ER-000001" / "record.json"
        path.write_text(json.dumps(self.record), encoding="utf-8")

    def run_validator(self, *args):
        output = io.StringIO()
        with patch.object(VALIDATOR, "ROOT", self.root), \
             patch.object(VALIDATOR, "REGISTRY", self.root / "records" / "registry.json"), \
             patch("sys.argv", ["validate_records.py", *args]), \
             patch.dict("os.environ", {}, clear=True), \
             contextlib.redirect_stdout(output):
            result = VALIDATOR.main()
        return result, output.getvalue()

    def test_valid_minimal_library_passes(self):
        result, output = self.run_validator()
        self.assertEqual(result, 0, output)
        self.assertIn("validation PASSED", output)

    def test_duplicate_issue_number_is_rejected(self):
        second = dict(self.registry["records"][0])
        second.update(id="HCRK-ER-000002", title="Second event",
                      folder="records/HCRK-ER-000002")
        self.registry["records"].append(second)
        self.registry["next_sequence"] = 3
        folder = self.root / second["folder"]
        folder.mkdir()
        record = dict(self.record, id=second["id"], title=second["title"])
        record["issue_number"] = self.record["issue_number"]
        record["issue_url"] = self.record["issue_url"]
        (folder / "record.json").write_text(json.dumps(record), encoding="utf-8")
        (folder / "record.md").write_text("# Second event\n", encoding="utf-8")
        self._write_registry()
        result, output = self.run_validator()
        self.assertEqual(result, 1)
        self.assertIn("duplicate canonical GitHub Issue number", output)

    def test_invalid_history_date_is_rejected(self):
        self.record["history"][0]["date"] = "not-a-date"
        self._write_record()
        result, output = self.run_validator()
        self.assertEqual(result, 1)
        self.assertIn("invalid ISO date", output)

    def test_non_chronological_history_is_rejected(self):
        self.record["history"] = [
            {"date": "2026-12-03", "event": "later"},
            {"date": "2026-12-02", "event": "earlier"},
        ]
        self.record["last_reviewed_at"] = "2026-12-03"
        self._write_record()
        result, output = self.run_validator()
        self.assertEqual(result, 1)
        self.assertIn("history dates must be chronological", output)

    def test_missing_evidence_is_rejected(self):
        self.record["evidence"] = []
        self._write_record()
        result, output = self.run_validator()
        self.assertEqual(result, 1)
        self.assertIn("evidence must be a non-empty array", output)

    def test_evidence_without_kind_or_url_is_rejected(self):
        self.record["evidence"] = [{"kind": "log"}]
        self._write_record()
        result, output = self.run_validator()
        self.assertEqual(result, 1)
        self.assertIn("every evidence item needs kind and url", output)

    def test_missing_related_record_is_rejected(self):
        self.record["related_record_ids"] = ["HCRK-ER-999999"]
        self._write_record()
        result, output = self.run_validator()
        self.assertEqual(result, 1)
        self.assertIn("not in the registry", output)

    def test_missing_schema_version_is_rejected(self):
        self.record.pop("record_schema_version")
        self._write_record()
        result, output = self.run_validator()
        self.assertEqual(result, 1)
        self.assertIn("record_schema_version", output)

    def test_empty_human_readable_record_is_rejected(self):
        (self.root / "records" / "HCRK-ER-000001" / "record.md").write_text("  ", encoding="utf-8")
        result, output = self.run_validator()
        self.assertEqual(result, 1)
        self.assertIn("record.md must not be empty", output)


if __name__ == "__main__":
    unittest.main()
