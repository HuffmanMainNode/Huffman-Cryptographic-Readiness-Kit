import json
from pathlib import Path
import pytest
from hcrk.record_validation import validate_asset_records, validate_vendor_records

def asset_record():
    return {"schema_version":"1.0","asset_id":"asset-a","asset_type":"server","name":"server-a",
            "status":"observed","evidence":[{"kind":"configuration","source":"operator-supplied-config",
            "collected_at":"2026-12-04T10:00:00Z","sha256":"a"*64}],
            "criticality":"high","data_sensitivity":"confidential","upgradeability":"unknown"}

def vendor_record():
    return {"schema_version":"1.0","vendor":"Example Vendor","product":"Secure Gateway",
            "assessment_status":"vendor_reported","pqc_standards":["FIPS-203-ML-KEM"],
            "hybrid_support":"supported","protocols":["TLS 1.3"],
            "evidence":[{"source":"vendor technical guide","kind":"technical_document","sha256":"b"*64}]}

def write(path, value):
    path.write_text(json.dumps(value),encoding="utf-8")
    return path

def test_asset_record_validates(tmp_path: Path):
    report=validate_asset_records(write(tmp_path/"asset.json",asset_record()))
    assert report["validation"]["valid"] is True
    assert report["records_checked"]==1

def test_asset_duplicate_ids_rejected(tmp_path: Path):
    item=asset_record()
    report=validate_asset_records(write(tmp_path/"assets.json",[item,item]))
    assert report["validation"]["valid"] is False
    assert any(x["code"]=="duplicate_asset_id" for x in report["findings"])

def test_asset_vendor_reported_requires_vendor_document(tmp_path: Path):
    item=asset_record(); item["status"]="vendor_reported"
    report=validate_asset_records(write(tmp_path/"asset.json",item))
    assert any(x["code"]=="status_evidence_mismatch" for x in report["findings"])

def test_asset_verified_requires_hashed_technical_evidence(tmp_path: Path):
    item=asset_record(); item["status"]="verified"; item["evidence"][0]["sha256"]=None
    report=validate_asset_records(write(tmp_path/"asset.json",item))
    assert any(x["code"]=="verified_evidence_missing" for x in report["findings"])

def test_asset_unknown_fields_rejected(tmp_path: Path):
    item=asset_record(); item["trust_me"]="yes"
    report=validate_asset_records(write(tmp_path/"asset.json",item))
    assert any(x["code"]=="unknown_field" for x in report["findings"])

def test_vendor_reported_evidence_validates(tmp_path: Path):
    report=validate_vendor_records(write(tmp_path/"vendor.json",vendor_record()))
    assert report["validation"]["valid"] is True

def test_vendor_verified_requires_hashed_test_report_or_certificate(tmp_path: Path):
    item=vendor_record(); item["assessment_status"]="verified"
    report=validate_vendor_records(write(tmp_path/"vendor.json",item))
    assert any(x["code"]=="independent_evidence_missing" for x in report["findings"])

def test_vendor_test_report_supports_independently_tested_status(tmp_path: Path):
    item=vendor_record(); item["assessment_status"]="independently_tested"
    item["evidence"]=[{"source":"independent test report","kind":"test_report","sha256":"c"*64}]
    report=validate_vendor_records(write(tmp_path/"vendor.json",item))
    assert report["validation"]["valid"] is True

def test_vendor_fips_reference_is_not_automatically_verified(tmp_path: Path):
    item=vendor_record(); item["fips_validation_reference"]="CMVP-0000"
    report=validate_vendor_records(write(tmp_path/"vendor.json",item))
    assert any(x["code"]=="validation_not_checked" for x in report["findings"])
    assert report["validation"]["warnings"]==1

def test_vendor_duplicate_identity_rejected(tmp_path: Path):
    item=vendor_record()
    report=validate_vendor_records(write(tmp_path/"vendors.json",[item,item]))
    assert any(x["code"]=="duplicate_vendor_product" for x in report["findings"])

def test_record_loader_rejects_non_object_root(tmp_path: Path):
    path=tmp_path/"bad.json"; path.write_text("42")
    with pytest.raises(ValueError): validate_asset_records(path)


def test_asset_validator_handles_unhashable_status_and_evidence_kind(tmp_path: Path):
    item=asset_record(); item["status"]={"unexpected":"object"}; item["evidence"][0]["kind"]={"unexpected":"object"}
    report=validate_asset_records(write(tmp_path/"bad-asset.json",item))
    assert report["validation"]["valid"] is False

def test_vendor_validator_handles_unhashable_standard_and_evidence_kind(tmp_path: Path):
    item=vendor_record(); item["pqc_standards"]=[{"unexpected":"object"}]
    item["evidence"][0]["kind"]={"unexpected":"object"}
    report=validate_vendor_records(write(tmp_path/"bad-vendor.json",item))
    assert report["validation"]["valid"] is False


def test_vendor_validator_handles_unhashable_vendor_reported_evidence_kind(tmp_path: Path):
    item=vendor_record(); item["evidence"][0]["kind"]={"unexpected":"object"}
    report=validate_vendor_records(write(tmp_path/"bad-kind.json",item))
    assert report["validation"]["valid"] is False
    assert any(x["code"]=="vendor_evidence_missing" for x in report["findings"])

def test_optional_array_null_is_rejected(tmp_path: Path):
    item=vendor_record(); item["protocols"]=None
    report=validate_vendor_records(write(tmp_path/"null-array.json",item))
    assert any(x["code"]=="invalid_array" for x in report["findings"])

def test_asset_notes_must_be_string_when_present(tmp_path: Path):
    item=asset_record(); item["notes"]=None
    report=validate_asset_records(write(tmp_path/"bad-notes.json",item))
    assert any(x["field"]=="notes" and x["code"]=="invalid_type_or_value" for x in report["findings"])
