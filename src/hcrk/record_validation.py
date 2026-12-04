"""Offline validators for HCRK asset and vendor evidence records."""
from __future__ import annotations
import json
import re
from datetime import date, datetime
from pathlib import Path
from typing import Any

ASSET_FIELDS = {"schema_version","asset_id","asset_type","name","manufacturer","product","model",
"hardware_revision","software_version","firmware_version","environment","owner","country_code",
"criticality","internet_exposed","data_sensitivity","data_retention_years","upgradeability","status",
"observed_at","evidence","notes"}
ASSET_TYPES = {"server","endpoint","network_device","application","service","firmware","hardware","certificate_authority","other"}
CRITICALITY = {"critical","high","medium","low","unknown"}
SENSITIVITY = {"regulated","confidential","internal","public","unknown"}
UPGRADEABILITY = {"upgradeable","limited","not_upgradeable","unknown"}
ASSET_STATUS = {"observed","vendor_reported","operator_asserted","verified","unknown"}
ASSET_EVIDENCE = {"configuration","command_output","vendor_document","operator_input","network_observation","attestation","other"}
VENDOR_FIELDS = {"schema_version","vendor","product","model_or_sku","software_versions","pqc_standards",
"parameter_sets","protocols","hybrid_support","crypto_agility","firmware_updateability",
"hardware_root_of_trust_pqc","fips_validation_reference","availability_date","end_of_support_date",
"assessment_status","assessed_at","evidence","limitations"}
VENDOR_STANDARDS = {"FIPS-203-ML-KEM","FIPS-204-ML-DSA","FIPS-205-SLH-DSA","LMS","XMSS","other"}
VENDOR_EVIDENCE = {"vendor_statement","technical_document","test_report","certificate","other"}

def _issue(items: list[dict], index: int, field: str, code: str, message: str) -> None:
    items.append({"record_index": index, "field": field, "code": code, "message": message})

def _required(record: dict, fields: tuple[str, ...], errors: list[dict], index: int) -> None:
    for field in fields:
        if field not in record:
            _issue(errors, index, field, "required_field_missing", f"Required field '{field}' is missing.")

def _unknown(record: dict, allowed: set[str], errors: list[dict], index: int) -> None:
    for field in sorted(set(record) - allowed):
        _issue(errors, index, field, "unknown_field", "Field is not defined by this record schema.")

def _string(record: dict, field: str, errors: list[dict], index: int, *, required: bool = False, nullable: bool = False) -> None:
    value = record.get(field)
    if value is None and nullable and not required:
        return
    if not isinstance(value, str) or (required and not value.strip()):
        _issue(errors, index, field, "invalid_type_or_value", "Expected a non-empty string." if required else "Expected a string.")

def _enum(record: dict, field: str, allowed: set[str], errors: list[dict], index: int) -> None:
    value = record.get(field)
    if not isinstance(value, str) or value not in allowed:
        _issue(errors, index, field, "invalid_enum", "Value is not in the allowed set: " + ", ".join(sorted(allowed)))

def _array(record: dict, field: str, errors: list[dict], index: int, *, required: bool = False, strings: bool = False) -> list | None:
    if field not in record:
        return None
    value = record[field]
    if not isinstance(value, list) or (strings and any(not isinstance(x, str) or not x.strip() for x in value)):
        _issue(errors, index, field, "invalid_array", "Expected an array" + (" of non-empty strings." if strings else "."))
        return None
    return value

def _date_value(value: Any, field: str, errors: list[dict], index: int) -> date | None:
    if not isinstance(value, str):
        _issue(errors, index, field, "invalid_date", "Expected YYYY-MM-DD.")
        return None
    try:
        parsed = date.fromisoformat(value)
        if parsed.isoformat() != value:
            raise ValueError
        return parsed
    except ValueError:
        _issue(errors, index, field, "invalid_date", "Expected YYYY-MM-DD.")
        return None

def _datetime_value(value: Any, field: str, errors: list[dict], index: int) -> datetime | None:
    if not isinstance(value, str):
        _issue(errors, index, field, "invalid_datetime", "Expected an RFC 3339 date-time with timezone.")
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if parsed.tzinfo is None:
            raise ValueError
        return parsed
    except ValueError:
        _issue(errors, index, field, "invalid_datetime", "Expected an RFC 3339 date-time with timezone.")
        return None

def _load_records(path: str | Path) -> tuple[Path, list]:
    source = Path(path).expanduser()
    if not source.exists():
        raise FileNotFoundError(f"Record file does not exist: {source}")
    if source.is_symlink() or not source.is_file():
        raise ValueError("Record input must be a regular, non-symlink JSON file")
    try:
        data = json.loads(source.read_text(encoding="utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Record input is not valid UTF-8 JSON: {type(exc).__name__}") from exc
    if isinstance(data, dict):
        return source, [data]
    if isinstance(data, list):
        return source, data
    raise ValueError("Record input must be a JSON object or array of objects")

def validate_asset_records(path: str | Path) -> dict:
    source, records = _load_records(path)
    errors: list[dict] = []
    warnings: list[dict] = []
    seen: set[str] = set()
    for i, record in enumerate(records):
        if not isinstance(record, dict):
            _issue(errors, i, "$", "invalid_record", "Each asset record must be a JSON object.")
            continue
        _unknown(record, ASSET_FIELDS, errors, i)
        _required(record, ("schema_version","asset_id","asset_type","name","status","evidence"), errors, i)
        if record.get("schema_version") != "1.0":
            _issue(errors, i, "schema_version", "unsupported_schema_version", "Expected schema_version 1.0.")
        for field in ("asset_id","name"):
            _string(record, field, errors, i, required=True)
        for field in ("manufacturer","product","model","hardware_revision","software_version","firmware_version","environment","owner"):
            if field in record: _string(record, field, errors, i, nullable=True)
        if "notes" in record: _string(record, "notes", errors, i)
        if "asset_type" in record: _enum(record, "asset_type", ASSET_TYPES, errors, i)
        if "criticality" in record: _enum(record, "criticality", CRITICALITY, errors, i)
        if "data_sensitivity" in record: _enum(record, "data_sensitivity", SENSITIVITY, errors, i)
        if "upgradeability" in record: _enum(record, "upgradeability", UPGRADEABILITY, errors, i)
        if "status" in record: _enum(record, "status", ASSET_STATUS, errors, i)
        if "internet_exposed" in record and record["internet_exposed"] is not None and not isinstance(record["internet_exposed"], bool):
            _issue(errors, i, "internet_exposed", "invalid_boolean", "Expected boolean or null.")
        retention = record.get("data_retention_years")
        if retention is not None and (isinstance(retention, bool) or not isinstance(retention, (int,float)) or retention < 0):
            _issue(errors, i, "data_retention_years", "invalid_number", "Expected a non-negative number or null.")
        country = record.get("country_code")
        if country is not None and (not isinstance(country, str) or not re.fullmatch(r"[A-Z]{2}", country)):
            _issue(errors, i, "country_code", "invalid_country_code", "Expected uppercase ISO 3166-1 alpha-2 code.")
        if "observed_at" in record: _datetime_value(record["observed_at"], "observed_at", errors, i)
        evidence = _array(record, "evidence", errors, i, required=True)
        valid_evidence = []
        if evidence is not None:
            for j, item in enumerate(evidence):
                field = f"evidence[{j}]"
                if not isinstance(item, dict):
                    _issue(errors, i, field, "invalid_evidence", "Evidence item must be an object.")
                    continue
                allowed = {"kind","source","collected_at","sha256"}
                _unknown(item, allowed, errors, i)
                _required(item, ("kind","source","collected_at"), errors, i)
                if not isinstance(item.get("kind"), str) or item.get("kind") not in ASSET_EVIDENCE:
                    _issue(errors, i, field+".kind", "invalid_enum", "Unsupported asset evidence kind.")
                if not isinstance(item.get("source"), str) or not item.get("source","").strip():
                    _issue(errors, i, field+".source", "invalid_value", "Evidence source must be non-empty.")
                if "collected_at" in item: _datetime_value(item["collected_at"], field+".collected_at", errors, i)
                digest = item.get("sha256")
                if digest is not None and (not isinstance(digest, str) or not re.fullmatch(r"[a-fA-F0-9]{64}", digest)):
                    _issue(errors, i, field+".sha256", "invalid_sha256", "Expected 64 hexadecimal SHA-256 characters or null.")
                valid_evidence.append(item)
        status = record.get("status")
        expected_kind = {"vendor_reported":"vendor_document","operator_asserted":"operator_input"}.get(status) if isinstance(status, str) else None
        if expected_kind and not any(isinstance(e,dict) and e.get("kind")==expected_kind for e in valid_evidence):
            _issue(errors, i, "evidence", "status_evidence_mismatch", f"{status} requires evidence kind {expected_kind}.")
        if status == "verified" and not any(isinstance(e,dict) and e.get("kind") in {"attestation","command_output","network_observation","configuration"} and e.get("sha256") for e in valid_evidence):
            _issue(errors, i, "evidence", "verified_evidence_missing", "Verified asset status requires hashed technical or attestation evidence.")
        asset_id = record.get("asset_id")
        if isinstance(asset_id, str):
            if asset_id in seen: _issue(errors, i, "asset_id", "duplicate_asset_id", "Asset IDs must be unique within one inventory file.")
            seen.add(asset_id)
    return {"schema_version":"1.0","tool":{"name":"HCRK","component":"asset-record-validator"},
            "source":str(source.resolve()),"records_checked":len(records),
            "validation":{"valid":not errors,"errors":len(errors),"warnings":len(warnings)},
            "findings":errors+warnings,
            "limitations":["Validation checks record shape, selected cross-field rules, and evidence references only.",
                           "Evidence hashes are syntax-checked; HCRK does not authenticate the source or verify the referenced content.",
                           "A record marked verified is an operator assertion supported by referenced evidence, not an HCRK certification.",
                           "This validator does not discover assets or connect to enterprise inventory systems."]}

def validate_vendor_records(path: str | Path) -> dict:
    source, records = _load_records(path)
    errors: list[dict] = []
    warnings: list[dict] = []
    seen: set[tuple[str,str,str]] = set()
    for i, record in enumerate(records):
        if not isinstance(record, dict):
            _issue(errors, i, "$", "invalid_record", "Each vendor record must be a JSON object.")
            continue
        _unknown(record, VENDOR_FIELDS, errors, i)
        _required(record, ("schema_version","vendor","product","assessment_status","evidence"), errors, i)
        if record.get("schema_version") != "1.0":
            _issue(errors, i, "schema_version", "unsupported_schema_version", "Expected schema_version 1.0.")
        for field in ("vendor","product"):
            _string(record, field, errors, i, required=True)
        if "model_or_sku" in record: _string(record, "model_or_sku", errors, i, nullable=True)
        for field in ("software_versions","parameter_sets","protocols"):
            if field in record: _array(record, field, errors, i, strings=True)
        standards = _array(record, "pqc_standards", errors, i, strings=True)
        if standards is not None:
            for item in standards:
                if not isinstance(item, str) or item not in VENDOR_STANDARDS: _issue(errors, i, "pqc_standards", "invalid_standard", f"Unsupported standard identifier: {item}")
        for field, allowed in (
            ("hybrid_support",{"supported","planned","not_supported","unknown"}),
            ("crypto_agility",{"supported","limited","not_supported","unknown"}),
            ("firmware_updateability",{"supported","limited","not_supported","unknown"}),
            ("hardware_root_of_trust_pqc",{"supported","planned","not_supported","unknown"}),
            ("assessment_status",{"unverified","vendor_reported","independently_tested","verified","disputed"})):
            if field in record: _enum(record, field, allowed, errors, i)
        if "fips_validation_reference" in record: _string(record,"fips_validation_reference",errors,i,nullable=True)
        availability = _date_value(record["availability_date"],"availability_date",errors,i) if record.get("availability_date") is not None else None
        eos = _date_value(record["end_of_support_date"],"end_of_support_date",errors,i) if record.get("end_of_support_date") is not None else None
        if availability and eos and eos < availability:
            _issue(errors,i,"end_of_support_date","date_order","End-of-support date cannot precede availability date.")
        if "assessed_at" in record: _datetime_value(record["assessed_at"],"assessed_at",errors,i)
        if "limitations" in record: _array(record,"limitations",errors,i,strings=True)
        evidence = _array(record,"evidence",errors,i,required=True)
        evidence_items = []
        if evidence is not None:
            for j,item in enumerate(evidence):
                field=f"evidence[{j}]"
                if not isinstance(item,dict):
                    _issue(errors,i,field,"invalid_evidence","Evidence item must be an object.")
                    continue
                _unknown(item,{"source","kind","sha256"},errors,i)
                _required(item,("source","kind"),errors,i)
                if not isinstance(item.get("source"),str) or not item.get("source","").strip():
                    _issue(errors,i,field+".source","invalid_value","Evidence source must be non-empty.")
                if not isinstance(item.get("kind"), str) or item.get("kind") not in VENDOR_EVIDENCE:
                    _issue(errors,i,field+".kind","invalid_enum","Unsupported vendor evidence kind.")
                digest=item.get("sha256")
                if digest is not None and (not isinstance(digest,str) or not re.fullmatch(r"[a-fA-F0-9]{64}",digest)):
                    _issue(errors,i,field+".sha256","invalid_sha256","Expected 64 hexadecimal SHA-256 characters or null.")
                evidence_items.append(item)
        status=record.get("assessment_status")
        if status=="vendor_reported" and not any(isinstance(e,dict) and isinstance(e.get("kind"),str) and e.get("kind") in {"vendor_statement","technical_document"} for e in evidence_items):
            _issue(errors,i,"evidence","vendor_evidence_missing","vendor_reported status requires a vendor statement or technical document.")
        if isinstance(status, str) and status in {"independently_tested","verified"} and not any(isinstance(e,dict) and isinstance(e.get("kind"),str) and e.get("kind") in {"test_report","certificate"} and e.get("sha256") for e in evidence_items):
            _issue(errors,i,"evidence","independent_evidence_missing","independently_tested/verified status requires a hashed test report or certificate.")
        if status=="disputed" and (not isinstance(record.get("limitations"), list) or not record.get("limitations")):
            _issue(errors,i,"limitations","dispute_context_missing","Disputed status requires limitations explaining the dispute.")
        if record.get("hybrid_support")=="supported" and not record.get("protocols"):
            warnings.append({"record_index":i,"field":"protocols","code":"protocol_scope_unspecified","message":"Hybrid support is claimed without naming supported protocols."})
        if record.get("fips_validation_reference"):
            warnings.append({"record_index":i,"field":"fips_validation_reference","code":"validation_not_checked","message":"FIPS reference is recorded but not checked against an authoritative validation database."})
        key=(str(record.get("vendor","")).casefold(),str(record.get("product","")).casefold(),str(record.get("model_or_sku") or "").casefold())
        if key in seen: _issue(errors,i,"vendor/product/model_or_sku","duplicate_vendor_product","Duplicate vendor/product/model identity in one file.")
        seen.add(key)
    return {"schema_version":"1.0","tool":{"name":"HCRK","component":"vendor-evidence-validator"},
            "source":str(source.resolve()),"records_checked":len(records),
            "validation":{"valid":not errors,"errors":len(errors),"warnings":len(warnings)},
            "findings":errors+warnings,
            "limitations":["Vendor claims are not authenticated by this validator.",
                           "Hashed evidence references are not downloaded or independently verified.",
                           "A FIPS certificate reference is recorded only; validation status and scope must be checked with the issuing authority.",
                           "This validator does not maintain a vendor database or infer product support from marketing language."]}
