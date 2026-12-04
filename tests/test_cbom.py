import json
import pytest
from hcrk.cbom import to_cyclonedx_cbom

def test_cbom_exports_algorithm_and_protocol_assets():
    report = {"findings": [
        {"category": "ML-KEM", "path": "src/crypto.py", "line": 8, "evidence": "kem = ML-KEM-768", "confidence": "heuristic"},
        {"category": "TLS", "path": "config.toml", "line": 2, "evidence": "min_version = TLS 1.3", "confidence": "heuristic"},
    ]}
    bom = to_cyclonedx_cbom(report, component_name="sample")
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.7"
    assert len(bom["components"]) == 2
    kem = next(x for x in bom["components"] if x["name"] == "ML-KEM")
    assert kem["cryptoProperties"]["algorithmProperties"]["algorithmFamily"] == "ML-KEM"
    assert kem["properties"][0]["value"] == "heuristic-reference-not-runtime-proof"
    tls = next(x for x in bom["components"] if x["name"] == "TLS protocol reference")
    assert tls["cryptoProperties"]["protocolProperties"] == {"type": "tls", "version": "1.3"}

def test_cbom_preserves_unmapped_findings_as_metadata_properties():
    bom = to_cyclonedx_cbom({"findings": [
        {"category": "X.509", "path": "app.py", "line": 4, "evidence": "load_x509()"}
    ]})
    props = bom["metadata"]["properties"]
    unmapped = [p for p in props if p["name"] == "hcrk:unmapped-discovery-finding"]
    assert len(unmapped) == 1
    record = json.loads(unmapped[0]["value"])
    assert record["category"] == "X.509"
    assert record["classification"] == "heuristic-reference-not-runtime-proof"

def test_cbom_refs_are_stable_for_identical_findings():
    report = {"findings": [{"category": "AES", "path": "a.py", "line": 1, "evidence": "AES-256-GCM"}]}
    assert to_cyclonedx_cbom(report)["components"][0]["bom-ref"] == to_cyclonedx_cbom(report)["components"][0]["bom-ref"]

def test_cbom_rejects_wrong_input_shape():
    with pytest.raises(ValueError):
        to_cyclonedx_cbom({"components": []})
