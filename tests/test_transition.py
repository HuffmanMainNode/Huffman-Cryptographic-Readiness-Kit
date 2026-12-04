import json
from pathlib import Path
import pytest
from hcrk.transition import validate_transition

def valid_interim_record():
    return {
        "asset_id": "asset-001", "asset_name": "Legacy signing service", "owner": "Platform Security",
        "target_profile": "cnsa-2", "migration_state": "cnsa-1.0-interim", "transition_mode": "cnsa-1.0-interim",
        "current_algorithms": ["RSA-3072"],
        "target_algorithms": ["ML-KEM-1024", "ML-DSA-87", "AES-256", "SHA-384", "SHA-512"],
        "last_reviewed": "2026-12-01", "next_review": "2027-01-01", "conformance_claim": "interim-not-cnsa2",
        "interim": {"basis_ref": "assessment-2026-04", "expires_on": "2027-03-31",
                    "risk_owner": "CISO delegate", "approval_ref": "risk-acceptance-42",
                    "compensating_controls": ["Network isolation", "restricted administrative access"]}
    }

def test_cnsa_interim_state_is_explicit_and_valid(tmp_path: Path):
    path = tmp_path / "state.json"; path.write_text(json.dumps(valid_interim_record()))
    report = validate_transition(path)
    assert report["validation"]["valid"] is True
    assert report["record"]["conformance_claim"] == "interim-not-cnsa2"
    assert report["validation"]["deployment_authorized"] is False

def test_interim_state_rejects_cnsa2_compliance_claim(tmp_path: Path):
    record = valid_interim_record(); record["conformance_claim"] = "verified-to-policy"
    path = tmp_path / "state.json"; path.write_text(json.dumps(record))
    report = validate_transition(path)
    assert report["validation"]["valid"] is False
    assert any(x["code"] == "interim_misrepresented" for x in report["findings"])

def test_interim_state_requires_expiry_and_controls(tmp_path: Path):
    record = valid_interim_record(); record["interim"].pop("expires_on"); record["interim"]["compensating_controls"] = []
    path = tmp_path / "state.json"; path.write_text(json.dumps(record))
    report = validate_transition(path)
    assert report["validation"]["valid"] is False
    assert any(x["code"] == "interim_field_missing" for x in report["findings"])
    assert any(x["code"] == "controls_missing" for x in report["findings"])

def test_verified_state_requires_independent_verifier(tmp_path: Path):
    record = valid_interim_record()
    record["migration_state"] = "pqc-verified"; record["transition_mode"] = "pqc-only"
    record["conformance_claim"] = "verified-to-policy"; record.pop("interim")
    record["verification"] = {"independent_verifier": "Build Engineer", "implementer": "build engineer",
        "verified_at": "2026-12-03T12:00:00Z", "evidence_ref": "verification-abc", "method": "independent test report"}
    path = tmp_path / "state.json"; path.write_text(json.dumps(record))
    report = validate_transition(path)
    assert report["validation"]["valid"] is False
    assert any(x["code"] == "not_independent" for x in report["findings"])

def test_verified_state_accepts_distinct_verifier_and_implementer(tmp_path: Path):
    record = valid_interim_record()
    record["migration_state"] = "pqc-verified"; record["transition_mode"] = "pqc-only"
    record["conformance_claim"] = "verified-to-policy"; record.pop("interim")
    record["verification"] = {"independent_verifier": "Security Assurance", "implementer": "Platform Engineering",
        "verified_at": "2026-12-03T12:00:00Z", "evidence_ref": "verification-abc", "method": "independent test report"}
    path = tmp_path / "state.json"; path.write_text(json.dumps(record))
    assert validate_transition(path)["validation"]["valid"] is True

def test_transition_record_rejects_invalid_json(tmp_path: Path):
    path = tmp_path / "broken.json"; path.write_text("{bad")
    with pytest.raises(ValueError): validate_transition(path)

def test_general_profile_cannot_claim_cnsa_interim(tmp_path: Path):
    record = valid_interim_record(); record["target_profile"] = "general-nist-transition"
    path = tmp_path / "state.json"; path.write_text(json.dumps(record))
    report = validate_transition(path)
    assert report["validation"]["valid"] is False
    assert any(x["code"] == "interim_scope_mismatch" for x in report["findings"])


def test_transition_validator_rejects_unhashable_json_fields(tmp_path: Path):
    record=valid_interim_record()
    record["target_profile"]={"bad":"type"}
    record["migration_state"]={"bad":"type"}
    record["transition_mode"]={"bad":"type"}
    record["conformance_claim"]={"bad":"type"}
    record["target_algorithms"]=[{"bad":"type"}]
    path=tmp_path/"malformed.json"; path.write_text(json.dumps(record))
    report=validate_transition(path)
    assert report["validation"]["valid"] is False
