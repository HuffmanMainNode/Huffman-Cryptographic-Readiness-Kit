"""Local validators for migration plans and non-upgradable-system exceptions."""
from __future__ import annotations
from pathlib import Path
from .record_validation import (_load_records, _issue, _unknown, _required, _string,
                                _enum, _array, _date_value, _datetime_value)

PLAN_FIELDS={"schema_version","plan_id","asset_ids","profile_id","migration_mode","status","data_sensitivity",
"data_lifetime_years","dependencies","rollback_conditions","recovery_test_reference","approval","verification","created_at","updated_at"}
PLAN_MODES={"protocol_transition","certificate_replacement","signing_key_transition","key_rewrapping","data_reencryption","hardware_replacement"}
PLAN_STATUSES={"draft","assessment","test","approved","executing","verified","rolled_back","blocked","closed"}
SENSITIVITY={"regulated","confidential","internal","public","unknown"}
EXCEPTION_FIELDS={"schema_version","exception_id","asset_id","affected_crypto_use","affected_algorithm","reason",
"vendor_response","compensating_controls","owner","review_date","target_retirement_date","residual_risk_status",
"risk_acceptance_authority","evidence"}
RISK_STATES={"proposed","under_review","accepted","rejected","expired"}

def validate_migration_plans(path: str | Path) -> dict:
    source, records = _load_records(path)
    errors, warnings, seen = [], [], set()
    for i, record in enumerate(records):
        if not isinstance(record, dict):
            _issue(errors,i,"$","invalid_record","Each migration plan must be a JSON object."); continue
        _unknown(record,PLAN_FIELDS,errors,i)
        _required(record,("schema_version","plan_id","asset_ids","profile_id","migration_mode","status","approval","verification"),errors,i)
        if record.get("schema_version")!="1.0": _issue(errors,i,"schema_version","unsupported_schema_version","Expected schema_version 1.0.")
        _string(record,"plan_id",errors,i,required=True)
        if not isinstance(record.get("profile_id"),str) or record.get("profile_id") not in {"general-nist-transition","cnsa-2"}:
            _issue(errors,i,"profile_id","unknown_profile","Profile must be general-nist-transition or cnsa-2.")
        if "migration_mode" in record: _enum(record,"migration_mode",PLAN_MODES,errors,i)
        if "status" in record: _enum(record,"status",PLAN_STATUSES,errors,i)
        assets=_array(record,"asset_ids",errors,i,required=True,strings=True)
        if assets is not None and (not assets or len(assets)!=len(set(assets))):
            _issue(errors,i,"asset_ids","empty_or_duplicate_assets","At least one unique asset ID is required.")
        for field in ("dependencies","rollback_conditions"):
            if field in record: _array(record,field,errors,i,strings=True)
        if "data_sensitivity" in record: _enum(record,"data_sensitivity",SENSITIVITY,errors,i)
        lifetime=record.get("data_lifetime_years")
        if lifetime is not None and (isinstance(lifetime,bool) or not isinstance(lifetime,(int,float)) or lifetime<0):
            _issue(errors,i,"data_lifetime_years","invalid_number","Expected a non-negative number or null.")
        if "recovery_test_reference" in record: _string(record,"recovery_test_reference",errors,i,nullable=True)
        approval=record.get("approval")
        if not isinstance(approval,dict):
            _issue(errors,i,"approval","approval_missing","Approval object is required.")
        else:
            _unknown(approval,{"required","approver","status"},errors,i)
            _required(approval,("required","approver","status"),errors,i)
            if not isinstance(approval.get("required"),bool): _issue(errors,i,"approval.required","invalid_boolean","Expected boolean.")
            if approval.get("approver") is not None and not isinstance(approval.get("approver"),str):
                _issue(errors,i,"approval.approver","invalid_type","Expected string or null.")
            if not isinstance(approval.get("status"),str) or approval.get("status") not in {"not_requested","pending","approved","rejected"}:
                _issue(errors,i,"approval.status","invalid_enum","Unsupported approval status.")
            if approval.get("status")=="approved" and (not isinstance(approval.get("approver"),str) or not approval["approver"].strip()):
                _issue(errors,i,"approval.approver","approver_required","Approved plans require a named approver.")
            if isinstance(record.get("status"),str) and record.get("status") in {"approved","executing","verified"} and approval.get("required") is True and approval.get("status")!="approved":
                _issue(errors,i,"approval.status","approval_gate_not_met","Approved/executing/verified plan status requires required approval to be approved.")
        verification=record.get("verification")
        if not isinstance(verification,dict):
            _issue(errors,i,"verification","verification_missing","Verification object is required.")
        else:
            _unknown(verification,{"independent_verifier_required","status","evidence_refs"},errors,i)
            _required(verification,("independent_verifier_required","status"),errors,i)
            if verification.get("independent_verifier_required") is not True:
                _issue(errors,i,"verification.independent_verifier_required","independent_verifier_required","Independent verification must remain required.")
            if not isinstance(verification.get("status"),str) or verification.get("status") not in {"not_started","pending","passed","failed","incomplete"}:
                _issue(errors,i,"verification.status","invalid_enum","Unsupported verification status.")
            refs=_array(verification,"evidence_refs",errors,i,strings=True)
            if record.get("status")=="verified" and (verification.get("status")!="passed" or not refs):
                _issue(errors,i,"verification","verification_gate_not_met","Verified plan status requires passed independent verification and evidence references.")
        if record.get("status")=="rolled_back" and not record.get("recovery_test_reference"):
            _issue(errors,i,"recovery_test_reference","rollback_evidence_missing","Rolled-back plan requires a recovery/rollback test reference.")
        created=_datetime_value(record["created_at"],"created_at",errors,i) if "created_at" in record else None
        updated=_datetime_value(record["updated_at"],"updated_at",errors,i) if "updated_at" in record else None
        if created and updated and updated<created: _issue(errors,i,"updated_at","timestamp_order","updated_at cannot precede created_at.")
        plan_id=record.get("plan_id")
        if isinstance(plan_id,str):
            if plan_id in seen: _issue(errors,i,"plan_id","duplicate_plan_id","Plan IDs must be unique in one file.")
            seen.add(plan_id)
    return {"schema_version":"1.0","tool":{"name":"HCRK","component":"migration-plan-validator"},
            "source":str(source.resolve()),"records_checked":len(records),
            "validation":{"valid":not errors,"errors":len(errors),"warnings":len(warnings)},
            "findings":errors+warnings,
            "limitations":["Validation checks plan structure and declared approval/verification gates; it does not execute a migration.",
                           "Evidence references are not authenticated or independently verified.",
                           "A plan passing validation is not deployment authorization."]}

def validate_remediation_exceptions(path: str | Path) -> dict:
    source, records = _load_records(path)
    errors, warnings, seen = [], [], set()
    for i, record in enumerate(records):
        if not isinstance(record,dict):
            _issue(errors,i,"$","invalid_record","Each remediation exception must be a JSON object."); continue
        _unknown(record,EXCEPTION_FIELDS,errors,i)
        _required(record,("schema_version","exception_id","asset_id","reason","owner","review_date","residual_risk_status"),errors,i)
        if record.get("schema_version")!="1.0": _issue(errors,i,"schema_version","unsupported_schema_version","Expected schema_version 1.0.")
        for field in ("exception_id","asset_id","reason","owner"):
            _string(record,field,errors,i,required=True)
        if "affected_crypto_use" in record: _string(record,"affected_crypto_use",errors,i)
        if "affected_algorithm" in record: _string(record,"affected_algorithm",errors,i)
        if "vendor_response" in record: _string(record,"vendor_response",errors,i,nullable=True)
        if "risk_acceptance_authority" in record: _string(record,"risk_acceptance_authority",errors,i,nullable=True)
        _date_value(record.get("review_date"),"review_date",errors,i)
        if record.get("target_retirement_date") is not None: _date_value(record["target_retirement_date"],"target_retirement_date",errors,i)
        if "residual_risk_status" in record: _enum(record,"residual_risk_status",RISK_STATES,errors,i)
        controls=_array(record,"compensating_controls",errors,i,strings=True) if "compensating_controls" in record else None
        evidence=_array(record,"evidence",errors,i,strings=True) if "evidence" in record else None
        if record.get("residual_risk_status")=="accepted":
            if not isinstance(record.get("risk_acceptance_authority"),str) or not record["risk_acceptance_authority"].strip():
                _issue(errors,i,"risk_acceptance_authority","risk_authority_missing","Accepted residual risk requires a named acceptance authority.")
            if not controls: _issue(errors,i,"compensating_controls","controls_missing","Accepted exception requires at least one compensating control.")
            if not evidence: _issue(errors,i,"evidence","evidence_missing","Accepted exception requires at least one evidence reference.")
        exception_id=record.get("exception_id")
        if isinstance(exception_id,str):
            if exception_id in seen: _issue(errors,i,"exception_id","duplicate_exception_id","Exception IDs must be unique in one file.")
            seen.add(exception_id)
    return {"schema_version":"1.0","tool":{"name":"HCRK","component":"remediation-exception-validator"},
            "source":str(source.resolve()),"records_checked":len(records),
            "validation":{"valid":not errors,"errors":len(errors),"warnings":len(warnings)},
            "findings":errors+warnings,
            "limitations":["Validation checks declared exception fields and selected risk-acceptance gates only.",
                           "HCRK does not accept risk, validate compensating controls, or determine whether an exception is legally sufficient.",
                           "An accepted record remains an organization-owned risk decision."]}
