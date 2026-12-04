import json
from pathlib import Path

from hcrk.cli import main

def test_scan_cli_writes_json_report(tmp_path: Path):
    source = tmp_path / "sample.py"
    source.write_text("cipher = 'AES-256-GCM'\n", encoding="utf-8")
    output = tmp_path / "report.json"
    assert main(["scan", str(source), "--output", str(output)]) == 0
    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["findings"][0]["category"] == "AES"

def test_version(capsys):
    import pytest

    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert "0.1.0" in capsys.readouterr().out


def test_scan_cli_cyclonedx_export(tmp_path: Path):
    source = tmp_path / "sample.py"
    source.write_text("cipher = 'AES-256-GCM'\n", encoding="utf-8")
    output = tmp_path / "sample.cdx.json"
    assert main(["scan", str(source), "--format", "cyclonedx", "--output", str(output)]) == 0
    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["bomFormat"] == "CycloneDX"
    assert data["specVersion"] == "1.7"
    assert data["components"][0]["cryptoProperties"]["assetType"] == "algorithm"


def test_tls_matrix_cli_writes_report(tmp_path: Path, monkeypatch):
    import hcrk.cli as cli
    output = tmp_path / "tls-matrix.json"
    monkeypatch.setattr(cli, "inspect_tls_matrix", lambda host, port, timeout: {
        "target": {"host": host, "port": port}, "summary": {"versions_negotiated": 0}
    })
    assert cli.main(["tls-matrix", "example.invalid", "--output", str(output)]) == 0
    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["target"]["host"] == "example.invalid"


def test_ssh_cli_writes_report(tmp_path: Path, monkeypatch):
    import hcrk.cli as cli
    output = tmp_path / "ssh.json"
    monkeypatch.setattr(cli, "probe_ssh", lambda host, port, timeout: {
        "target": {"host": host, "port": port}, "hybrid_kex_advertisement": "no-candidate-name-detected"
    })
    assert cli.main(["ssh", "example.invalid", "--output", str(output)]) == 0
    data = json.loads(output.read_text(encoding="utf-8"))
    assert data["target"]["port"] == 22


def test_asset_validate_cli_returns_zero_for_valid_record(tmp_path: Path, monkeypatch):
    import hcrk.cli as cli
    record = {"schema_version":"1.0","asset_id":"asset-x","asset_type":"server","name":"host",
              "status":"observed","evidence":[]}
    path=tmp_path/"asset.json"; path.write_text(json.dumps(record))
    output=tmp_path/"asset-report.json"
    assert cli.main(["asset","validate",str(path),"--output",str(output)]) == 0
    assert json.loads(output.read_text())["validation"]["valid"] is True

def test_vendor_validate_cli_returns_nonzero_for_invalid_record(tmp_path: Path):
    path=tmp_path/"vendor.json"; path.write_text(json.dumps({"vendor":"no product"}))
    assert main(["vendor","validate",str(path)]) == 2


def test_migration_plan_cli_returns_nonzero_when_approval_missing(tmp_path: Path):
    path=tmp_path/"plan.json"
    path.write_text(json.dumps({"schema_version":"1.0","plan_id":"p","asset_ids":["a"],"profile_id":"cnsa-2",
        "migration_mode":"protocol_transition","status":"executing",
        "approval":{"required":True,"approver":None,"status":"pending"},
        "verification":{"independent_verifier_required":True,"status":"pending"}}))
    assert main(["migration-plan","validate",str(path)]) == 2

def test_exception_cli_accepts_valid_risk_record(tmp_path: Path):
    path=tmp_path/"exception.json"
    path.write_text(json.dumps({"schema_version":"1.0","exception_id":"e","asset_id":"a","reason":"No upgrade",
        "owner":"Owner","review_date":"2027-01-01","residual_risk_status":"accepted",
        "risk_acceptance_authority":"Risk Committee","compensating_controls":["Isolation"],"evidence":["ref"]}))
    assert main(["exception","validate",str(path)]) == 0


def test_firmware_validate_cli_returns_zero_for_valid_record(tmp_path: Path):
    path=tmp_path/"firmware.json"
    path.write_text(json.dumps({"schema_version":"1.0","asset_id":"a","product":"p","firmware_version":"1",
      "secure_boot_state":"unknown","root_of_trust":{"type":"unknown","pqc_capability":"unknown","attestation_status":"unknown"},
      "firmware_signing":{"scheme":"unknown","chain_validation_status":"not_checked"},
      "firmware_updateability":"unknown","pqc_firmware_signing":"unknown","assessment_status":"unverified","evidence":[]}))
    assert main(["firmware","validate",str(path)]) == 0


def test_agent_sign_request_cli(tmp_path: Path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    key=Ed25519PrivateKey.generate()
    key_path=tmp_path/"agent.pem"
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    source=tmp_path/"request.json"; source.write_text(json.dumps({"schema_version":"1.0","request_id":"cli"}))
    output=tmp_path/"signed.json"
    assert main(["agent","sign-request",str(source),"--key",str(key_path),"--output",str(output)]) == 0
    assert json.loads(output.read_text())["signature"]["algorithm"]=="Ed25519"


def test_agent_public_key_cli_outputs_base64_key(tmp_path: Path, capsys):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    import base64
    key=Ed25519PrivateKey.generate()
    key_path=tmp_path/"agent.pem"
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    assert main(["agent","public-key","--key",str(key_path)]) == 0
    data=json.loads(capsys.readouterr().out)
    assert len(base64.b64decode(data["public_key_ed25519"]))==32


def test_agent_ledger_verify_cli(tmp_path: Path):
    import sqlite3
    ledger=tmp_path/"ledger.sqlite3"
    conn=sqlite3.connect(ledger)
    conn.execute("""CREATE TABLE authorization_events (
        sequence INTEGER PRIMARY KEY AUTOINCREMENT, request_id TEXT NOT NULL, agent_id TEXT NOT NULL,
        nonce_hash TEXT, decision TEXT NOT NULL, event_json TEXT NOT NULL, previous_hash TEXT NOT NULL, event_hash TEXT NOT NULL)""")
    conn.close()
    assert main(["agent","ledger","verify",str(ledger)]) == 0


def test_cbom_cli_exports_cyclonedx_json(tmp_path: Path):
    source=tmp_path/"code.py"; source.write_text("name = 'SHA-1'\n")
    output=tmp_path/"cbom.json"
    assert main(["cbom",str(source),"--output",str(output),"--project-name","sample"]) == 0
    bom=json.loads(output.read_text())
    assert bom["bomFormat"]=="CycloneDX" and bom["specVersion"]=="1.7"


def test_trust_store_cli_dispatches_to_inventory(monkeypatch, capsys):
    from hcrk import cli
    monkeypatch.setattr(cli,"inventory_system_trust_store",lambda:{"schema_version":"1.0","inventory":{"mode":"read-only"}})
    assert main(["trust-store","system"]) == 0
    assert json.loads(capsys.readouterr().out)["inventory"]["mode"]=="read-only"
