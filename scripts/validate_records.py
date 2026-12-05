#!/usr/bin/env python3
"""Validate HCRK engineering records, review dates, and live GitHub Issue state."""
from __future__ import annotations
import argparse
import json
import os
import re
import sys
from datetime import date
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = ROOT / "records" / "registry.json"
ID_RE = re.compile(r"^HCRK-ER-[0-9]{6}$")
STATUSES = {"needs-triage", "investigating", "mitigating", "blocked", "verification", "monitoring", "closed", "reopened"}
RESOLUTIONS = {"fixed", "superseded", "external", "not-reproducible", "duplicate-linked", "accepted-risk", "wont-fix", "unresolved"}
REQUIRED = {"id", "title", "category", "severity", "status", "resolution", "opened_at", "last_reviewed_at", "next_review_due", "issue_number", "issue_url", "project_impact", "observed_behavior", "expected_behavior", "root_cause", "mitigation", "mitigation_status", "verification", "evidence", "related_record_ids", "history"}

def check_live_issue(repository: str, token: str, number: int, expected_state: str, rid: str) -> str | None:
    url = f"https://api.github.com/repos/{repository}/issues/{number}"
    request = Request(url, headers={
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "HCRK-Engineering-Record-Validator",
    })
    try:
        with urlopen(request, timeout=15) as response:
            issue = json.loads(response.read().decode("utf-8"))
    except HTTPError as exc:
        return f"{rid}: GitHub Issue #{number} lookup returned HTTP {exc.code}"
    except (URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        return f"{rid}: GitHub Issue #{number} lookup failed: {exc}"
    actual = issue.get("state")
    if actual != expected_state:
        return f"{rid}: record expects Issue #{number} to be {expected_state}, GitHub reports {actual!r}"
    if rid not in issue.get("title", "") and rid not in (issue.get("body") or ""):
        return f"{rid}: GitHub Issue #{number} does not reference its permanent record ID"
    return None

def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--check-staleness", action="store_true", help="Fail when an open record is past its next review date.")
    parser.add_argument("--check-github-issues", action="store_true", help="Verify each canonical GitHub Issue exists and matches the record's open/closed state.")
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
    declared_ids = {entry.get("id") for entry in entries if isinstance(entry, dict)}
    seen = set()
    seen_issue_numbers = set()
    maximum = 0
    today = date.today()
    live_checks = []
    repository = os.environ.get("GITHUB_REPOSITORY", "")
    token = os.environ.get("GITHUB_TOKEN", "")
    if args.check_github_issues and (not repository or not token):
        errors.append("--check-github-issues requires GITHUB_REPOSITORY and GITHUB_TOKEN")
    for entry in entries:
        if not isinstance(entry, dict):
            errors.append("Registry entry must be an object")
            continue
        rid = entry.get("id")
        if not isinstance(rid, str) or not ID_RE.fullmatch(rid):
            errors.append(f"Invalid record ID: {rid!r}")
            continue
        if rid in seen:
            errors.append(f"Duplicate record ID: {rid}")
        seen.add(rid)
        maximum = max(maximum, int(rid[-6:]))
        folder = f"records/{rid}"
        if entry.get("folder") != folder:
            errors.append(f"{rid}: folder must be {folder}")
        directory = ROOT / folder
        if directory.is_symlink():
            errors.append(f"{rid}: record directory must not be a symlink")
            continue
        jp, mp = directory / "record.json", directory / "record.md"
        if not jp.is_file() or not mp.is_file():
            errors.append(f"{rid}: record.json and record.md must both exist")
            continue
        try:
            if not mp.read_text(encoding="utf-8").strip():
                errors.append(f"{rid}: record.md must not be empty")
        except (OSError, UnicodeError) as exc:
            errors.append(f"{rid}: cannot read record.md: {exc}")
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
        if record.get("record_schema_version") != "1.0":
            errors.append(f"{rid}: unsupported or missing record_schema_version")
        if record.get("id") != rid:
            errors.append(f"{rid}: registry and record IDs differ")
        for field in ("title", "status", "resolution", "issue_number", "issue_url"):
            if entry.get(field) != record.get(field):
                errors.append(f"{rid}: registry and record {field} values differ")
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
        if not isinstance(url, str) or not re.fullmatch(r"https://github[.]com/[^/]+/[^/]+/issues/[0-9]+", url):
            errors.append(f"{rid}: issue_url must be a canonical GitHub Issue URL")
        if not isinstance(number, int) or isinstance(number, bool) or number < 1:
            errors.append(f"{rid}: issue_number must be a positive integer")
        else:
            if number in seen_issue_numbers:
                errors.append(f"{rid}: duplicate canonical GitHub Issue number #{number}")
            seen_issue_numbers.add(number)
        if isinstance(number, int) and not isinstance(number, bool) and number > 0 and isinstance(url, str):
            if not url.endswith(f"/{number}"):
                errors.append(f"{rid}: issue number does not match issue URL")
            if repository and url != f"https://github.com/{repository}/issues/{number}":
                errors.append(f"{rid}: issue URL does not belong to {repository}")
            if args.check_github_issues and repository and token:
                expected_state = "closed" if record.get("status") == "closed" else "open"
                live_checks.append((repository, token, number, expected_state, rid))
        related = record.get("related_record_ids")
        if isinstance(related, list):
            for related_id in related:
                if related_id not in declared_ids:
                    errors.append(f"{rid}: related record {related_id!r} is not in the registry")
        evidence = record.get("evidence")
        if not isinstance(evidence, list) or not evidence:
            errors.append(f"{rid}: evidence must be a non-empty array")
        elif any(not isinstance(item, dict) or not item.get("kind") or not item.get("url") for item in evidence):
            errors.append(f"{rid}: every evidence item needs kind and url")
        history = record.get("history")
        if not isinstance(history, list) or not history:
            errors.append(f"{rid}: history must contain an event")
        else:
            previous_history_date = None
            for index, event in enumerate(history):
                if not isinstance(event, dict) or not isinstance(event.get("date"), str) or not isinstance(event.get("event"), str) or not event.get("event").strip():
                    errors.append(f"{rid}: history event {index + 1} needs an ISO date and non-empty event")
                    continue
                try:
                    event_date = date.fromisoformat(event["date"])
                except ValueError:
                    errors.append(f"{rid}: history event {index + 1} has invalid ISO date")
                    continue
                if previous_history_date and event_date < previous_history_date:
                    errors.append(f"{rid}: history dates must be chronological")
                previous_history_date = event_date
            if history and isinstance(history[-1], dict):
                try:
                    last_event_date = date.fromisoformat(history[-1].get("date", ""))
                    reviewed_date = date.fromisoformat(record.get("last_reviewed_at", ""))
                    if last_event_date > reviewed_date:
                        errors.append(f"{rid}: history contains an event later than last_reviewed_at")
                except (TypeError, ValueError):
                    pass
    for child in (ROOT / "records").iterdir():
        if child.is_dir() and ID_RE.fullmatch(child.name) and child.name not in seen:
            errors.append(f"Unindexed record folder: {child.name}")
    next_id = registry.get("next_sequence")
    if not isinstance(next_id, int) or next_id <= maximum:
        errors.append(f"next_sequence must be an integer greater than {maximum}")
    if args.check_github_issues and repository and token:
        for check_args in live_checks:
            problem = check_live_issue(*check_args)
            if problem:
                errors.append(problem)
    if errors:
        print("Engineering record validation FAILED:")
        for error in errors:
            print(f"- {error}")
        return 1
    suffix = f"; {len(live_checks)} live GitHub Issues checked" if args.check_github_issues else ""
    print(f"Engineering record validation PASSED: {len(seen)} records; next ID HCRK-ER-{next_id:06d}{suffix}.")
    return 0

if __name__ == "__main__":
    sys.exit(main())
