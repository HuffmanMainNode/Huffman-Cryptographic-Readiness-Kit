import json
from pathlib import Path
from hcrk.workflow_validation import validate_migration_plans, validate_remediation_exceptions

def plan_record():
    return {"schema_version":"1.0","plan_id":"plan-a","asset_ids":["asset-a"],"profile_id":"cnsa-2",
        "migration_mode":"protocol_transition","status":"approved",
        "approval":{"required":True,"approver":"Change Board","status":"approved"},
        "verification":{"independent_verifier_required":True,"status":"pending","evidence_refs":[]}}

def exception_record():
    return {"schema_version":"1.0","exception_id":"exception-a","asset_id":"asset-a",
        "reason":"Hardware cannot be upgraded","owner":"System Owner","review_date":"2027-01-01",
        "residual_risk_status":"accepted","risk_acceptance_authority":"Risk Committee",
        "compensating_controls":["Isolate from public network"],"evidence":["vendor-response-1"]}

def write(path,value):
    path.write_text(json.dumps(value),encoding="utf-8"); return path

def test_migration_plan_approval_validates(tmp_path: Path):
    assert validate_migration_plans(write(tmp_path/"plan.json",plan_record()))["validation"]["valid"] is True

def test_executing_plan_requires_approval(tmp_path: Path):
    item=plan_record(); item["status"]="executing"; item["approval"]["status"]="pending"
    report=validate_migration_plans(write(tmp_path/"plan.json",item))
    assert any(x["code"]=="approval_gate_not_met" for x in report["findings"])

def test_verified_plan_requires_passed_independent_evidence(tmp_path: Path):
    item=plan_record(); item["status"]="verified"; item["verification"]["status"]="pending"
    report=validate_migration_plans(write(tmp_path/"plan.json",item))
    assert any(x["code"]=="verification_gate_not_met" for x in report["findings"])

def test_rolled_back_plan_requires_recovery_reference(tmp_path: Path):
    item=plan_record(); item["status"]="rolled_back"
    report=validate_migration_plans(write(tmp_path/"plan.json",item))
    assert any(x["code"]=="rollback_evidence_missing" for x in report["findings"])

def test_accepted_exception_requires_controls_authority_and_evidence(tmp_path: Path):
    item=exception_record(); item["compensating_controls"]=[]; item["evidence"]=[]
    item["risk_acceptance_authority"]=None
    report=validate_remediation_exceptions(write(tmp_path/"exception.json",item))
    codes={x["code"] for x in report["findings"]}
    assert {"risk_authority_missing","controls_missing","evidence_missing"} <= codes

def test_valid_accepted_exception_passes(tmp_path: Path):
    report=validate_remediation_exceptions(write(tmp_path/"exception.json",exception_record()))
    assert report["validation"]["valid"] is True


def test_migration_plan_rejects_unhashable_profile_and_status_values(tmp_path: Path):
    item=plan_record(); item["profile_id"]={"bad":"type"}; item["approval"]["status"]={"bad":"type"}
    report=validate_migration_plans(write(tmp_path/"bad-types.json",item))
    assert report["validation"]["valid"] is False
    assert any(x["field"]=="profile_id" for x in report["findings"])
    assert any(x["field"]=="approval.status" for x in report["findings"])
