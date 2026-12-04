"""Deterministic validation of HCRK planning profiles.

Validation checks profile structure and policy constraints. It does not
authorize deployment, establish FIPS validation, or verify provider behavior.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

CNSA_EXPECTED = {
    "symmetric": ["AES-256"],
    "key_establishment": ["ML-KEM-1024"],
    "digital_signatures": ["ML-DSA-87"],
    "hashes": ["SHA-384", "SHA-512"],
    "specialized_software_firmware_signing": ["LMS", "XMSS"],
}

GENERAL_EXPECTED = {
    "pqc_key_establishment": ["ML-KEM"],
    "pqc_signatures": ["ML-DSA", "SLH-DSA"],
}


def _check_list(actual: Any, expected: list[str], field: str, findings: list[dict]) -> None:
    if not isinstance(actual, list) or any(not isinstance(x, str) for x in actual):
        findings.append({"field": field, "severity": "error", "code": "invalid_type",
                         "message": "Expected an array of algorithm identifiers."})
        return
    if len(actual) != len(set(actual)):
        findings.append({"field": field, "severity": "error", "code": "duplicate_values",
                         "message": "Duplicate algorithm identifiers are not permitted."})
    missing = sorted(set(expected) - set(actual))
    extra = sorted(set(actual) - set(expected))
    if missing:
        findings.append({"field": field, "severity": "error", "code": "required_algorithm_missing",
                         "message": "Required profile algorithm(s) missing: " + ", ".join(missing)})
    if extra:
        findings.append({"field": field, "severity": "error", "code": "algorithm_not_permitted",
                         "message": "Algorithm(s) outside this profile: " + ", ".join(extra)})


def validate_profile(path: str | Path) -> dict:
    source = Path(path).expanduser()
    if not source.exists():
        raise FileNotFoundError(f"Profile does not exist: {source}")
    if source.is_symlink() or not source.is_file():
        raise ValueError("Profile must be a regular, non-symlink JSON file")
    try:
        profile = json.loads(source.read_text(encoding="utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Profile is not valid UTF-8 JSON: {type(exc).__name__}") from exc
    if not isinstance(profile, dict):
        raise ValueError("Profile root must be a JSON object")

    findings: list[dict] = []
    profile_id = profile.get("profile_id")
    if profile.get("not_a_certification") is not True:
        findings.append({"field": "not_a_certification", "severity": "error",
                         "code": "missing_disclaimer",
                         "message": "Profiles must explicitly state that they are not certifications."})

    if profile_id == "cnsa-2":
        if profile.get("status") != "scope-restricted-reference":
            findings.append({"field": "status", "severity": "error", "code": "invalid_scope_status",
                             "message": "CNSA 2.0 must remain a scope-restricted reference profile."})
        algorithms = profile.get("reference_algorithms")
        if not isinstance(algorithms, dict):
            findings.append({"field": "reference_algorithms", "severity": "error",
                             "code": "missing_algorithm_map", "message": "Expected reference_algorithms object."})
            algorithms = {}
        for field, expected in CNSA_EXPECTED.items():
            _check_list(algorithms.get(field), expected, f"reference_algorithms.{field}", findings)
        profile_scope = "CNSA 2.0 reference"
    elif profile_id == "general-nist-transition":
        if profile.get("status") != "draft-guidance-only":
            findings.append({"field": "status", "severity": "error", "code": "invalid_scope_status",
                             "message": "General NIST profile must remain draft guidance until parameter selection is approved."})
        policy = profile.get("policy")
        if not isinstance(policy, dict):
            findings.append({"field": "policy", "severity": "error", "code": "missing_policy",
                             "message": "Expected policy object."})
            policy = {}
        for field, expected in GENERAL_EXPECTED.items():
            _check_list(policy.get(field), expected, f"policy.{field}", findings)
        # The general profile intentionally names algorithm families, not universal parameter sets.
        if "CNSA 2.0 applies universally" not in profile.get("prohibited_assumptions", []):
            findings.append({"field": "prohibited_assumptions", "severity": "error",
                             "code": "missing_scope_guard",
                             "message": "General profile must explicitly prohibit universal CNSA 2.0 assumptions."})
        profile_scope = "general NIST planning"
    else:
        findings.append({"field": "profile_id", "severity": "error", "code": "unknown_profile",
                         "message": "Unknown profile identifier; no policy was inferred."})
        profile_scope = "unknown"

    errors = sum(1 for item in findings if item["severity"] == "error")
    return {
        "schema_version": "1.0",
        "tool": {"name": "HCRK", "component": "profile-validator"},
        "profile": {"path": str(source.resolve()), "profile_id": profile_id, "scope": profile_scope,
                    "declared_status": profile.get("status")},
        "validation": {"valid": errors == 0, "errors": errors, "warnings": 0,
                       "deployment_authorized": False},
        "findings": findings,
        "limitations": [
            "This validates the repository's declared profile structure and exact allowlists only.",
            "It does not verify cryptographic provider implementations, FIPS validation, protocol negotiation, hardware support, or deployed configuration.",
            "A valid planning profile is not deployment authorization or proof of regulatory compliance.",
            "Confirm current primary-source guidance and the applicable system scope before operational use."
        ]
    }
