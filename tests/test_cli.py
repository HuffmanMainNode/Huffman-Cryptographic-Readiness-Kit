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
