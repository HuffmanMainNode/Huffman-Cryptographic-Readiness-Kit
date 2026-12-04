from hcrk.cbom import export_cbom
from hcrk.scanner import scan_path

def test_cbom_exports_standardized_algorithm_assets(tmp_path):
    source=tmp_path/"crypto.py"
    source.write_text("from oqs import KeyEncapsulation\nname = 'ML-KEM-768'\nhash_name = 'SHA-1'\n",encoding="utf-8")
    scan=scan_path(tmp_path)
    bom=export_cbom(scan,project_name="test-project",project_version="1.0")
    assert bom["bomFormat"]=="CycloneDX"
    assert bom["specVersion"]=="1.7"
    assert all(item["type"]=="cryptographic-asset" for item in bom["components"])
    kem=next(x for x in bom["components"] if x["name"]=="ML-KEM-768")
    assert kem["cryptoProperties"]["algorithmProperties"]["primitive"]=="kem"
    assert kem["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"]==3

def test_cbom_exports_tls_protocol_version(tmp_path):
    source=tmp_path/"settings.conf"
    source.write_text("minimum_protocol = TLS 1.3\n",encoding="utf-8")
    bom=export_cbom(scan_path(tmp_path))
    protocol=next(x for x in bom["components"] if x["cryptoProperties"]["assetType"]=="protocol")
    assert protocol["cryptoProperties"]["protocolProperties"]=={"type":"tls","version":"1.3"}

def test_cbom_maps_python_hashlib_ast_api(tmp_path):
    source=tmp_path/"hashing.py"
    source.write_text("import hashlib\ndigest = hashlib.sha1(data)\n",encoding="utf-8")
    bom=export_cbom(scan_path(tmp_path))
    assert any(x["name"]=="SHA-1" and x["cryptoProperties"]["assetType"]=="algorithm" for x in bom["components"])

def test_cbom_does_not_copy_source_excerpt_or_key_material():
    scan={"schema_version":"1.0","scan":{"mode":"read-only","files_scanned":1},
          "findings":[{"path":"secret.py","line":3,"category":"AES","description":"AES reference",
                       "evidence":"AES-256-GCM secret-key=NEVER_COPY","file_sha256":"a"*64,
                       "confidence":"heuristic","triage_score":65,"triage_band":"medium"}]}
    bom=export_cbom(scan)
    encoded=str(bom)
    assert "NEVER_COPY" not in encoded
    assert "secret-key=" not in encoded

def test_cbom_counts_unmapped_findings():
    scan={"findings":[{"category":"code-signing","evidence":"firmware signing"}],"scan":{}}
    bom=export_cbom(scan)
    assert bom["components"]==[]
    assert any(p["name"]=="hcrk:scan:unmapped-findings" and p["value"]=="1" for p in bom["properties"])

def test_cbom_component_references_are_stable_for_same_finding():
    scan={"findings":[{"path":"a.py","line":1,"category":"SHA-1","evidence":"hashlib.sha1",
                       "file_sha256":"b"*64,"confidence":"static-ast-reference","triage_score":90,"triage_band":"high"}],
          "scan":{"mode":"read-only","files_scanned":1}}
    a=export_cbom(scan); b=export_cbom(scan)
    assert a["components"][0]["bom-ref"]==b["components"][0]["bom-ref"]


def test_cbom_matches_hcrk_cyclonedx_profile_schema(tmp_path):
    import json
    from jsonschema import Draft202012Validator
    from pathlib import Path
    source=tmp_path/"source.py"; source.write_text("value = 'ML-KEM-768'\n",encoding="utf-8")
    bom=export_cbom(scan_path(tmp_path))
    schema_path=Path(__file__).resolve().parents[1]/"schemas"/"hcrk-cbom-export.schema.json"
    schema=json.loads(schema_path.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    Draft202012Validator(schema).validate(bom)
    assert "hcrk" not in bom


def test_cbom_exports_explicit_aes_gcm_mode(tmp_path):
    source=tmp_path/"cipher.py"; source.write_text("cipher = 'AES-256-GCM'\n",encoding="utf-8")
    bom=export_cbom(scan_path(tmp_path))
    aes=next(x for x in bom["components"] if x["name"]=="AES-256-GCM")
    props=aes["cryptoProperties"]["algorithmProperties"]
    assert props["primitive"]=="ae"
    assert props["mode"]=="gcm"
