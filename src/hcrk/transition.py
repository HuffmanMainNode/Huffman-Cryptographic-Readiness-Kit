"""Validation for explicit cryptographic migration states and evidence gates."""
from __future__ import annotations
import json
from datetime import date
from pathlib import Path
from typing import Any

CNSA_TARGET = {"ML-KEM-1024", "ML-DSA-87", "AES-256", "SHA-384", "SHA-512"}
STATES = {"unknown", "classical", "cnsa-1.0-interim", "hybrid-transition", "pqc-deployed-unverified", "pqc-verified", "blocked", "retired"}
MODES = {"classical-only", "cnsa-1.0-interim", "hybrid", "pqc-only", "not-applicable"}

def _error(findings: list[dict], field: str, code: str, message: str) -> None:
    findings.append({"field": field, "severity": "error", "code": code, "message": message})

def _date(value: Any, field: str, findings: list[dict]) -> date | None:
    if not isinstance(value, str):
        _error(findings, field, "invalid_date", "Expected an ISO 8601 calendar date (YYYY-MM-DD).")
        return None
    try:
        return date.fromisoformat(value)
    except ValueError:
        _error(findings, field, "invalid_date", "Expected an ISO 8601 calendar date (YYYY-MM-DD).")
        return None

def validate_transition(path: str | Path) -> dict:
    source = Path(path).expanduser()
    if not source.exists():
        raise FileNotFoundError(f"Transition record does not exist: {source}")
    if source.is_symlink() or not source.is_file():
        raise ValueError("Transition record must be a regular, non-symlink JSON file")
    try:
        record = json.loads(source.read_text(encoding="utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Transition record is not valid UTF-8 JSON: {type(exc).__name__}") from exc
    if not isinstance(record, dict):
        raise ValueError("Transition record root must be a JSON object")
    findings: list[dict] = []
    required = ["asset_id", "asset_name", "owner", "target_profile", "migration_state", "transition_mode",
                "current_algorithms", "target_algorithms", "last_reviewed", "next_review", "conformance_claim"]
    for field in required:
        if field not in record:
            _error(findings, field, "required_field_missing", f"Required field '{field}' is missing.")
    for field in ("asset_id", "asset_name", "owner"):
        if field in record and (not isinstance(record[field], str) or not record[field].strip()):
            _error(findings, field, "invalid_value", "Expected a non-empty string.")
    target_profile = record.get("target_profile")
    if not isinstance(target_profile,str) or target_profile not in {"general-nist-transition", "cnsa-2"}:
        _error(findings, "target_profile", "unknown_target_profile", "Target profile must be general-nist-transition or cnsa-2.")
    state = record.get("migration_state")
    if not isinstance(state,str) or state not in STATES:
        _error(findings, "migration_state", "unknown_state", "Unknown migration state; no state was inferred.")
    mode = record.get("transition_mode")
    if not isinstance(mode,str) or mode not in MODES:
        _error(findings, "transition_mode", "unknown_mode", "Unknown transition mode.")
    for field in ("current_algorithms", "target_algorithms"):
        value = record.get(field)
        if not isinstance(value, list) or any(not isinstance(x, str) or not x.strip() for x in value):
            _error(findings, field, "invalid_algorithm_list", "Expected an array of non-empty algorithm identifiers.")
    if target_profile == "cnsa-2" and isinstance(record.get("target_algorithms"), list) and all(isinstance(x,str) for x in record["target_algorithms"]):
        missing = sorted(CNSA_TARGET - set(record["target_algorithms"]))
        if missing:
            _error(findings, "target_algorithms", "cnsa_target_incomplete", "CNSA 2.0 target list is missing: " + ", ".join(missing))
    last_reviewed = _date(record.get("last_reviewed"), "last_reviewed", findings)
    next_review = _date(record.get("next_review"), "next_review", findings)
    if last_reviewed and next_review and next_review <= last_reviewed:
        _error(findings, "next_review", "review_date_order", "next_review must be later than last_reviewed.")
    claim = record.get("conformance_claim")
    if not isinstance(claim,str) or claim not in {"none", "planning", "interim-not-cnsa2", "verified-to-policy"}:
        _error(findings, "conformance_claim", "invalid_conformance_claim", "Unsupported conformance claim.")
    if state == "cnsa-1.0-interim":
        if target_profile != "cnsa-2" or mode != "cnsa-1.0-interim":
            _error(findings, "migration_state", "interim_scope_mismatch", "CNSA 1.0 interim state is only valid when tracking a CNSA 2.0 target and matching transition mode.")
        if claim != "interim-not-cnsa2":
            _error(findings, "conformance_claim", "interim_misrepresented", "CNSA 1.0 interim must be explicitly labelled interim-not-cnsa2.")
        interim = record.get("interim")
        if not isinstance(interim, dict):
            _error(findings, "interim", "interim_evidence_missing", "Interim state requires a documented interim evidence object.")
        else:
            for field in ("basis_ref", "expires_on", "risk_owner", "approval_ref", "compensating_controls"):
                if field not in interim:
                    _error(findings, f"interim.{field}", "interim_field_missing", f"Interim evidence requires {field}.")
            _date(interim.get("expires_on"), "interim.expires_on", findings)
            if not isinstance(interim.get("compensating_controls"), list) or not interim.get("compensating_controls"):
                _error(findings, "interim.compensating_controls", "controls_missing", "At least one documented compensating control is required.")
            for field in ("basis_ref", "risk_owner", "approval_ref"):
                if field in interim and (not isinstance(interim[field], str) or not interim[field].strip()):
                    _error(findings, f"interim.{field}", "invalid_value", "Expected a non-empty evidence or owner reference.")
    elif "interim" in record:
        _error(findings, "interim", "unexpected_interim_block", "Interim evidence is only valid when migration_state is cnsa-1.0-interim.")
    if state == "pqc-verified":
        if claim != "verified-to-policy":
            _error(findings, "conformance_claim", "verification_claim_missing", "pqc-verified state requires verified-to-policy claim.")
        verification = record.get("verification")
        if not isinstance(verification, dict):
            _error(findings, "verification", "verification_evidence_missing", "pqc-verified state requires independent verification evidence.")
        else:
            for field in ("independent_verifier", "implementer", "verified_at", "evidence_ref", "method"):
                if not isinstance(verification.get(field), str) or not verification[field].strip():
                    _error(findings, f"verification.{field}", "verification_field_missing", f"Verification evidence requires non-empty {field}.")
            verifier, implementer = verification.get("independent_verifier"), verification.get("implementer")
            if isinstance(verifier, str) and isinstance(implementer, str) and verifier.strip().casefold() == implementer.strip().casefold():
                _error(findings, "verification.independent_verifier", "not_independent", "Independent verifier must be distinct from the implementer.")
    elif "verification" in record:
        _error(findings, "verification", "unexpected_verification_block", "Verification evidence block is reserved for pqc-verified state.")
    if state == "blocked" and (not isinstance(record.get("blockers"), list) or not record["blockers"]):
        _error(findings, "blockers", "blockers_missing", "Blocked state requires at least one documented blocker.")
    if state == "retired":
        retirement = record.get("retirement")
        if not isinstance(retirement, dict) or any(not retirement.get(k) for k in ("approved_by", "retired_at", "evidence_ref")):
            _error(findings, "retirement", "retirement_evidence_missing", "Retired state requires approved_by, retired_at, and evidence_ref.")
    return {
        "schema_version": "1.0", "tool": {"name": "HCRK", "component": "transition-state-validator"},
        "record": {"path": str(source.resolve()), "asset_id": record.get("asset_id"), "migration_state": state,
                   "target_profile": target_profile, "conformance_claim": claim},
        "validation": {"valid": len(findings) == 0, "errors": len(findings), "deployment_authorized": False},
        "findings": findings,
        "limitations": [
            "This validates a declared transition record and evidence references; it does not independently verify the referenced evidence.",
            "CNSA 1.0 interim is tracked as a temporary state and is not represented as CNSA 2.0 compliance.",
            "A pqc-verified state requires a distinct verifier identity and evidence reference, but HCRK does not yet implement the independent verification engine.",
            "This validator does not change cryptographic configuration, rotate keys, or authorize production migration."
        ]
    }
