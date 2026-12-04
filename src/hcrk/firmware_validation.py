"""Validator for operator/vendor-supplied firmware and hardware-root evidence."""
from __future__ import annotations
import re
from pathlib import Path
from .record_validation import (_load_records, _issue, _unknown, _required, _string,
                                _enum, _array, _datetime_value)

FIELDS={"schema_version","asset_id","manufacturer","product","model","hardware_revision","firmware_version",
"boot_chain","secure_boot_state","root_of_trust","firmware_signing","firmware_updateability",
"pqc_firmware_signing","assessment_status","assessed_at","evidence","limitations"}
ROOT_TYPES={"tpm2","secure_element","hsm","immutable_rom","vendor_defined","software","unknown"}
ROOT_PQC={"supported","planned","not_supported","unknown"}
ATTESTATION={"not_available","available","verified","unknown"}
SECURE_BOOT={"enabled","disabled","unsupported","unknown"}
UPDATEABILITY={"supported","limited","not_supported","unknown"}
PQC_SIGNING={"supported","planned","not_supported","unknown"}
ASSESSMENT={"unverified","vendor_reported","operator_asserted","independently_tested","verified","disputed"}
SCHEMES={"RSA-PSS","ECDSA","Ed25519","LMS","XMSS","ML-DSA","SLH-DSA","unknown"}
EVIDENCE_KINDS={"vendor_statement","technical_document","test_report","attestation","command_output","certificate","other"}
PQC_STANDARDS={"LMS":"NIST-SP-800-208","XMSS":"NIST-SP-800-208","ML-DSA":"FIPS-204","SLH-DSA":"FIPS-205"}

def validate_firmware_records(path: str | Path) -> dict:
    source, records = _load_records(path)
    errors, warnings, seen = [], [], set()
    for i, record in enumerate(records):
        if not isinstance(record,dict):
            _issue(errors,i,"$","invalid_record","Each firmware assessment must be a JSON object."); continue
        _unknown(record,FIELDS,errors,i)
        _required(record,("schema_version","asset_id","product","firmware_version","secure_boot_state",
                          "root_of_trust","firmware_signing","firmware_updateability","pqc_firmware_signing",
                          "assessment_status","evidence"),errors,i)
        if record.get("schema_version")!="1.0": _issue(errors,i,"schema_version","unsupported_schema_version","Expected schema_version 1.0.")
        for field in ("asset_id","product","firmware_version"): _string(record,field,errors,i,required=True)
        for field in ("manufacturer","model","hardware_revision"):
            if field in record: _string(record,field,errors,i,nullable=True)
        if "boot_chain" in record: _array(record,"boot_chain",errors,i,strings=True)
        for field,allowed in (("secure_boot_state",SECURE_BOOT),("firmware_updateability",UPDATEABILITY),
                              ("pqc_firmware_signing",PQC_SIGNING),("assessment_status",ASSESSMENT)):
            if field in record: _enum(record,field,allowed,errors,i)
        if "assessed_at" in record: _datetime_value(record["assessed_at"],"assessed_at",errors,i)
        if "limitations" in record: _array(record,"limitations",errors,i,strings=True)

        root=record.get("root_of_trust")
        if not isinstance(root,dict):
            _issue(errors,i,"root_of_trust","root_of_trust_missing","A root_of_trust object is required.")
        else:
            _unknown(root,{"type","pqc_capability","attestation_status","evidence_ref"},errors,i)
            _required(root,("type","pqc_capability","attestation_status"),errors,i)
            for field,allowed in (("type",ROOT_TYPES),("pqc_capability",ROOT_PQC),("attestation_status",ATTESTATION)):
                if field in root: _enum(root,field,allowed,errors,i)
            if "evidence_ref" in root: _string(root,"evidence_ref",errors,i,nullable=True)
            if root.get("pqc_capability")=="supported" and isinstance(root.get("type"),str) and root.get("type") in {"software","unknown"}:
                _issue(errors,i,"root_of_trust.pqc_capability","hardware_root_not_established",
                       "PQC hardware-root support cannot be claimed for software or unknown root-of-trust types.")
            if root.get("attestation_status")=="verified" and not root.get("evidence_ref"):
                _issue(errors,i,"root_of_trust.evidence_ref","attestation_reference_missing",
                       "Verified root-of-trust attestation requires an evidence reference.")

        signing=record.get("firmware_signing")
        if not isinstance(signing,dict):
            _issue(errors,i,"firmware_signing","firmware_signing_missing","A firmware_signing object is required.")
        else:
            allowed={"scheme","chain_validation_status","standard_reference","parameter_set","signer_certificate_sha256",
                     "trust_anchor_sha256","verification_evidence_ref","independent_verifier","implementer"}
            _unknown(signing,allowed,errors,i)
            _required(signing,("scheme","chain_validation_status"),errors,i)
            if "scheme" in signing: _enum(signing,"scheme",SCHEMES,errors,i)
            if "chain_validation_status" in signing:
                _enum(signing,"chain_validation_status",{"not_checked","metadata_only","verified","failed","not_applicable"},errors,i)
            for field in ("standard_reference","parameter_set","verification_evidence_ref","independent_verifier","implementer"):
                if field in signing: _string(signing,field,errors,i,nullable=True)
            for field in ("signer_certificate_sha256","trust_anchor_sha256"):
                value=signing.get(field)
                if value is not None and (not isinstance(value,str) or not re.fullmatch(r"[a-fA-F0-9]{64}",value)):
                    _issue(errors,i,f"firmware_signing.{field}","invalid_sha256","Expected 64 hexadecimal SHA-256 characters or null.")
            scheme=signing.get("scheme")
            required_standard=PQC_STANDARDS.get(scheme) if isinstance(scheme,str) else None
            if required_standard and signing.get("standard_reference")!=required_standard:
                _issue(errors,i,"firmware_signing.standard_reference","standard_reference_mismatch",
                       f"{scheme} requires standard reference {required_standard}.")
            if signing.get("chain_validation_status")=="verified":
                verifier=signing.get("independent_verifier")
                implementer=signing.get("implementer")
                if not signing.get("verification_evidence_ref"):
                    _issue(errors,i,"firmware_signing.verification_evidence_ref","verification_reference_missing",
                           "Verified signing chain requires an evidence reference.")
                if not isinstance(verifier,str) or not verifier.strip() or not isinstance(implementer,str) or not implementer.strip():
                    _issue(errors,i,"firmware_signing.independent_verifier","independent_verifier_missing",
                           "Verified signing chain requires distinct verifier and implementer identities.")
                elif verifier.strip().casefold()==implementer.strip().casefold():
                    _issue(errors,i,"firmware_signing.independent_verifier","not_independent",
                           "Independent verifier must be distinct from the implementer.")

        evidence=_array(record,"evidence",errors,i,required=True)
        evidence_items=[]
        if evidence is not None:
            for j,item in enumerate(evidence):
                field=f"evidence[{j}]"
                if not isinstance(item,dict):
                    _issue(errors,i,field,"invalid_evidence","Evidence item must be an object."); continue
                _unknown(item,{"source","kind","sha256"},errors,i)
                _required(item,("source","kind"),errors,i)
                if not isinstance(item.get("source"),str) or not item.get("source","").strip():
                    _issue(errors,i,field+".source","invalid_value","Evidence source must be non-empty.")
                if not isinstance(item.get("kind"),str) or item.get("kind") not in EVIDENCE_KINDS:
                    _issue(errors,i,field+".kind","invalid_enum","Unsupported firmware evidence kind.")
                digest=item.get("sha256")
                if digest is not None and (not isinstance(digest,str) or not re.fullmatch(r"[a-fA-F0-9]{64}",digest)):
                    _issue(errors,i,field+".sha256","invalid_sha256","Expected 64 hexadecimal SHA-256 characters or null.")
                evidence_items.append(item)
        status=record.get("assessment_status")
        if status=="vendor_reported" and not any(isinstance(e,dict) and isinstance(e.get("kind"),str) and e.get("kind") in {"vendor_statement","technical_document"} for e in evidence_items):
            _issue(errors,i,"evidence","vendor_evidence_missing","vendor_reported status requires vendor statement or technical document.")
        if isinstance(status,str) and status in {"independently_tested","verified"} and not any(isinstance(e,dict) and isinstance(e.get("kind"),str) and e.get("kind") in {"test_report","certificate","attestation"} and e.get("sha256") for e in evidence_items):
            _issue(errors,i,"evidence","independent_evidence_missing","independently_tested/verified requires hashed test, certificate, or attestation evidence.")
        if status=="disputed" and (not isinstance(record.get("limitations"),list) or not record.get("limitations")):
            _issue(errors,i,"limitations","dispute_context_missing","Disputed status requires limitations explaining the dispute.")
        if record.get("pqc_firmware_signing")=="supported":
            scheme=signing.get("scheme") if isinstance(signing,dict) else None
            if not isinstance(scheme,str) or scheme not in {"LMS","XMSS","ML-DSA","SLH-DSA"}:
                _issue(errors,i,"firmware_signing.scheme","pqc_signing_scheme_missing","PQC firmware signing support requires LMS, XMSS, ML-DSA, or SLH-DSA scheme evidence.")
            if not any(isinstance(e,dict) and isinstance(e.get("kind"),str) and e.get("kind") in {"vendor_statement","technical_document","test_report","attestation"} for e in evidence_items):
                _issue(errors,i,"evidence","pqc_signing_evidence_missing","PQC firmware signing support requires supporting evidence.")
        if isinstance(record.get("secure_boot_state"),str) and record.get("secure_boot_state") in {"disabled","unsupported"} and record.get("pqc_firmware_signing")=="supported":
            warnings.append({"record_index":i,"field":"secure_boot_state","code":"secure_boot_disabled","message":"PQC signing is reported but secure boot is disabled or unsupported; assess the trust-chain implications."})
        if record.get("firmware_updateability")=="not_supported" and record.get("pqc_firmware_signing")=="planned":
            warnings.append({"record_index":i,"field":"firmware_updateability","code":"update_path_unclear","message":"PQC firmware signing is planned but firmware updateability is reported as unsupported."})
        asset_id=record.get("asset_id")
        if isinstance(asset_id,str):
            if asset_id in seen: _issue(errors,i,"asset_id","duplicate_asset_id","Firmware records must have unique asset IDs in one file.")
            seen.add(asset_id)
    return {"schema_version":"1.0","tool":{"name":"HCRK","component":"firmware-readiness-validator"},
            "source":str(source.resolve()),"records_checked":len(records),
            "validation":{"valid":not errors,"errors":len(errors),"warnings":len(warnings)},
            "findings":errors+warnings,
            "limitations":["This validates operator/vendor-supplied firmware and root-of-trust metadata; it does not inspect firmware binaries or hardware.",
                           "LMS/XMSS and PQC scheme identifiers are checked against declared standard references only; no signature cryptographic verification is performed.",
                           "Certificate fingerprints and evidence references are syntax-checked, not authenticated.",
                           "A record marked verified requires separate evidence references and identities, but HCRK does not yet implement an independent firmware verifier.",
                           "A valid record is not proof of hardware-root-of-trust capability, vendor support, FIPS validation, or deployment compliance."]}
