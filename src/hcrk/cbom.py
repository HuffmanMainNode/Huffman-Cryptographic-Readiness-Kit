"""CycloneDX 1.7 CBOM export for heuristic source-discovery findings."""
from __future__ import annotations
import hashlib
import json
import re
from typing import Any

ALGORITHM_MAP = {
    "ML-KEM": ("ML-KEM", "kem"), "ML-DSA": ("ML-DSA", "signature"),
    "SLH-DSA": ("SLH-DSA", "signature"), "AES": ("AES", "block-cipher"),
    "ECDSA": ("ECDSA", "signature"), "ECDH": ("ECDH", "key-agree"),
    "Diffie-Hellman": ("FFDH", "key-agree"), "3DES": ("3DES", "block-cipher"),
    "DES": ("DES", "block-cipher"), "SHA-1": ("SHA-1", "hash"),
    "SHA-2": ("SHA-2", "hash"), "SHA-3": ("SHA-3", "hash"),
    "MD5": ("MD5", "hash"), "RSA": (None, "unknown"),
}
PROTOCOL_MAP = {"TLS": "tls", "SSH": "ssh", "IPsec": "ipsec", "SSL": "other"}

def _ref(finding: dict[str, Any]) -> str:
    canonical = json.dumps(finding, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return "hcrk-" + hashlib.sha256(canonical.encode("utf-8")).hexdigest()[:32]

def to_cyclonedx_cbom(discovery_report: dict[str, Any], *, component_name: str = "Discovered system",
                       component_version: str | None = None) -> dict:
    if not isinstance(discovery_report, dict) or not isinstance(discovery_report.get("findings"), list):
        raise ValueError("Expected an HCRK source-discovery report with a findings array")
    components, metadata_properties = [], []
    for finding in discovery_report["findings"]:
        if not isinstance(finding, dict):
            continue
        category = finding.get("category")
        evidence = str(finding.get("evidence", ""))[:240]
        props = [
            {"name": "hcrk:discovery:classification", "value": "heuristic-reference-not-runtime-proof"},
            {"name": "hcrk:discovery:confidence", "value": str(finding.get("confidence", "heuristic"))},
            {"name": "hcrk:source:path", "value": str(finding.get("path", ""))},
        ]
        line = finding.get("line")
        if isinstance(line, int) and line > 0:
            props.append({"name": "hcrk:source:line", "value": str(line)})
        if evidence:
            props.append({"name": "hcrk:source:evidence", "value": evidence})
        if isinstance(finding.get("triage_score"), int):
            props.append({"name": "hcrk:discovery:triage-score", "value": str(finding["triage_score"])})
        if finding.get("triage_band"):
            props.append({"name": "hcrk:discovery:triage-band", "value": str(finding["triage_band"])})
        ref = _ref(finding)
        if category in ALGORITHM_MAP:
            family, primitive = ALGORITHM_MAP[category]
            algorithm_properties = {"primitive": primitive}
            if family:
                algorithm_properties["algorithmFamily"] = family
            components.append({
                "type": "cryptographic-asset", "bom-ref": ref, "name": category,
                "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": algorithm_properties},
                "properties": props,
            })
        elif category in PROTOCOL_MAP:
            protocol_properties = {"type": PROTOCOL_MAP[category]}
            match = re.search(r"\b(?:TLS|SSL)\s*v?([0-9]+\.[0-9]+)\b", evidence, re.IGNORECASE)
            if match:
                protocol_properties["version"] = match.group(1)
            components.append({
                "type": "cryptographic-asset", "bom-ref": ref,
                "name": category + " protocol reference",
                "cryptoProperties": {"assetType": "protocol", "protocolProperties": protocol_properties},
                "properties": props,
            })
        else:
            metadata_properties.append({
                "name": "hcrk:unmapped-discovery-finding",
                "value": json.dumps({
                    "category": category, "path": finding.get("path"), "line": line,
                    "evidence": evidence, "confidence": finding.get("confidence", "heuristic"),
                    "classification": "heuristic-reference-not-runtime-proof",
                    "triage_score": finding.get("triage_score"), "triage_band": finding.get("triage_band"),
                    "triage_basis": finding.get("triage_basis"), "api_symbol": finding.get("api_symbol"),
                }, sort_keys=True, ensure_ascii=False),
            })
    metadata = {
        "component": {"type": "application", "name": component_name},
        "properties": [
            {"name": "hcrk:discovery:source", "value": "HCRK read-only heuristic source scan"},
            {"name": "hcrk:discovery:interpretation", "value": "Findings are references, not proof of runtime use or vulnerability."},
            {"name": "hcrk:discovery:unmapped-count", "value": str(len(metadata_properties))},
            *metadata_properties,
        ],
    }
    if component_version:
        metadata["component"]["version"] = component_version
    return {"bomFormat": "CycloneDX", "specVersion": "1.7", "version": 1,
            "metadata": metadata, "components": components}
