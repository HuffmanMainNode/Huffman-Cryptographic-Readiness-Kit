#!/usr/bin/env python3
"""Validate the HCRK Engineering Record and Continuity System registry."""
from __future__ import annotations
import argparse
import json
import re
import sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = ROOT / "records" / "registry.json"
ID_RE = re.compile(r"^HCRK-ER-(\d{6})$")
STATUSES = {"needs-triage", "investigating", "mitigating", "blocked", "verification", "monitoring", "closed", "reopened"}
RESOLUTIONS = {"fixed", "superseded", "external", "not-reproducible", "duplicate-linked", "accepted-risk", "wont-fix", "unresolved"}
REQUIRED = {"id", "title", "category", "severity", "status", "resolution", "opened_at", "last_reviewed_at", "next_review_due", "issue_number", "issue_url", "project_impact", "observed_behavior", "expected_behavior", "root_cause", "mitigation", "mitigation_status", "verification", "evidence", "related_record_ids", "history"}

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check-staleness", action="store_true", help="Fail when an open record is past its next review date.")
    args = parser.parse_args()
    errors = []
    if not REGISTRY.is_file():
        print("ERROR: records/registry.json is missing")
        return 1
    try:
        registry = json.loads(REGISTRY.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        print(f"ERROR: cannot read registry: {exc}")
        return 1
    if not isinstance(registry, dict):
        print("ERROR: registry root must be an object")
        return 1
    if registry.get("registry_schema_version") != "1.0" or registry.get("record_prefix") != "HCRK-ER":
        errors.append("Unsupported registry schema or record prefix")
    entries = registry.get("records")
    if not isinstance(entries, list):
        errors.append("registry.records must be an array")
        entries = []
    seen = set()
    maximum = 0
    today = date.today()
    for entry in entries:
        if not isinstance(entry, dict):
            errors.append("Registry entry must be an object")
            continue
        rid = entry.get("id")
        match = ID_RE.fullmatch(rid) if isinstance(rid, str) else None
        if not match:
            errors.append(f"Invalid record ID: {rid!r}")
            continue
        if rid in seen:
            errors.append(f"Duplicate record ID: {rid}")
        seen.add(rid)
        maximum = max(maximum, int(match.group(1)))
        folder = f"records/{rid}"
        if entry.get("folder") != folder:
            errors.append(f"{rid}: folder must be {folder}")
        directory = ROOT / folder
        jp, mp = directory / "record.json", directory / "record.md"
        if not jp.is_file() or not mp.is_file():
            errors.append(f"{rid}: record.json and record.md must both exist")
            continue
        try:
            record = json.loads(jp.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            errors.append(f"{rid}: invalid record.json: {exc}")
            continue
        if not isinstance(record, dict):
            errors.append(f"{rid}: record.json root must be an object")
            continue
        missing = sorted(REQUIRED - set(record))
        if missing:
            errors.append(f"{rid}: missing fields: {', '.join(missing)}")
        if record.get("id") != rid:
            errors.append(f"{rid}: registry and record IDs differ")
        if record.get("status") not in STATUSES:
            errors.append(f"{rid}: invalid status {record.get('status')!r}")
        if record.get("resolution") not in RESOLUTIONS:
            errors.append(f"{rid}: invalid resolution {record.get('resolution')!r}")
        for field in ("opened_at", "last_reviewed_at", "next_review_due"):
            try:
                parsed = date.fromisoformat(record.get(field))
                if args.check_staleness and field == "next_review_due" and record.get("status") != "closed" and parsed < today:
                    errors.append(f"{rid}: review overdue since {parsed.isoformat()}")
            except (TypeError, ValueError):
                errors.append(f"{rid}: {field} must be an ISO date")
        url, number = record.get("issue_url"), record.get("issue_number")
        if not isinstance(url, str) or not re.fullmatch(r"https://github\.com/[^/]+/[^/]+/issues/\d+", url):
            errors.append(f"{rid}: issue_url must be a canonical GitHub issue URL")
        if not isinstance(number, int) or number < 1:
            errors.append(f"{rid}: issue_number must be a positive integer")
        elif isinstance(url, str) and not url.endswith(f"/{number}"):
            errors.append(f"{rid}: issue number does not match issue URL")
        history = record.get("history")
        if not isinstance(history, list) or not history:
            errors.append(f"{rid}: history must contain an event")
        elif any(not isinstance(event, dict) or not event.get("date") or not event.get("event") for event in history):
            errors.append(f"{rid}: every history event needs date and event")
    for child in (ROOT / "records").iterdir():
        if child.is_dir() and ID_RE.fullmatch(child.name) and child.name not in seen:
            errors.append(f"Unindexed record folder: {child.name}")
    next_id = registry.get("next_sequence")
    if not isinstance(next_id, int) or next_id <= maximum:
        errors.append(f"next_sequence must be an integer greater than {maximum}")
    if errors:
        print("Engineering record validation FAILED:")
        for error in errors:
            print(f"- {error}")
        return 1
    print(f"Engineering record validation PASSED: {len(seen)} records; next ID HCRK-ER-{next_id:06d}.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
