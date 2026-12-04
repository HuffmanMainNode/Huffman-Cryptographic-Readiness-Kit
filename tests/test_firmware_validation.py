import json
from pathlib import Path
from hcrk.firmware_validation import validate_firmware_records

def firmware_record():
    return {"schema_version":"1.0","asset_id":"device-001","manufacturer":"Vendor",
        "product":"Secure Gateway","firmware_version":"4.2.1","secure_boot_state":"enabled",
        "root_of_trust":{"type":"tpm2","pqc_capability":"unknown","attestation_status":"available","evidence_ref":"attest-ref"},
        "firmware_signing":{"scheme":"LMS","chain_validation_status":"metadata_only","standard_reference":"NIST-SP-800-208"},
        "firmware_updateability":"supported","pqc_firmware_signing":"supported",
        "assessment_status":"vendor_reported",
        "evidence":[{"source":"vendor firmware guide","kind":"technical_document","sha256":"a"*64}]}

def write(path,value):
    path.write_text(json.dumps(value),encoding="utf-8"); return path

def test_lms_firmware_record_validates_with_sp800_208_reference(tmp_path: Path):
    report=validate_firmware_records(write(tmp_path/"firmware.json",firmware_record()))
    assert report["validation"]["valid"] is True

def test_lms_xmss_requires_sp800_208_reference(tmp_path: Path):
    item=firmware_record(); item["firmware_signing"]["standard_reference"]="FIPS-204"
    report=validate_firmware_records(write(tmp_path/"firmware.json",item))
    assert any(x["code"]=="standard_reference_mismatch" for x in report["findings"])

def test_pqc_hardware_root_claim_rejects_software_root(tmp_path: Path):
    item=firmware_record(); item["root_of_trust"]["type"]="software"; item["root_of_trust"]["pqc_capability"]="supported"
    report=validate_firmware_records(write(tmp_path/"firmware.json",item))
    assert any(x["code"]=="hardware_root_not_established" for x in report["findings"])

def test_verified_signing_chain_requires_distinct_verifier(tmp_path: Path):
    item=firmware_record()
    item["firmware_signing"].update({"chain_validation_status":"verified","verification_evidence_ref":"verify-1",
        "independent_verifier":"Firmware Team","implementer":"firmware team"})
    report=validate_firmware_records(write(tmp_path/"firmware.json",item))
    assert any(x["code"]=="not_independent" for x in report["findings"])

def test_independently_tested_firmware_requires_hashed_test_evidence(tmp_path: Path):
    item=firmware_record(); item["assessment_status"]="independently_tested"
    report=validate_firmware_records(write(tmp_path/"firmware.json",item))
    assert any(x["code"]=="independent_evidence_missing" for x in report["findings"])

def test_firmware_records_reject_duplicate_asset_ids(tmp_path: Path):
    item=firmware_record()
    report=validate_firmware_records(write(tmp_path/"firmware.json",[item,item]))
    assert any(x["code"]=="duplicate_asset_id" for x in report["findings"])

def test_secure_boot_warning_does_not_silently_fail_record(tmp_path: Path):
    item=firmware_record(); item["secure_boot_state"]="disabled"
    report=validate_firmware_records(write(tmp_path/"firmware.json",item))
    assert report["validation"]["valid"] is True
    assert any(x["code"]=="secure_boot_disabled" for x in report["findings"])


def test_firmware_validator_rejects_unhashable_nested_values(tmp_path: Path):
    item=firmware_record()
    item["root_of_trust"]["type"]={"bad":"type"}
    item["firmware_signing"]["scheme"]={"bad":"type"}
    item["secure_boot_state"]={"bad":"type"}
    item["assessment_status"]={"bad":"type"}
    item["evidence"][0]["kind"]={"bad":"type"}
    report=validate_firmware_records(write(tmp_path/"malformed.json",item))
    assert report["validation"]["valid"] is False
