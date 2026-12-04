import json
from pathlib import Path

import pytest

from hcrk.profile_validator import validate_profile

ROOT = Path(__file__).resolve().parents[1]


def test_repository_cnsa_profile_validates_without_authorizing_deployment():
    report = validate_profile(ROOT / "profiles" / "cnsa-2" / "profile.json")
    assert report["validation"]["valid"] is True
    assert report["validation"]["deployment_authorized"] is False


def test_repository_general_profile_validates_as_family_level_guidance():
    report = validate_profile(ROOT / "profiles" / "general-nist" / "profile.json")
    assert report["validation"]["valid"] is True
    assert report["profile"]["scope"] == "general NIST planning"


def test_cnsa_profile_rejects_lower_ml_kem_parameter_set(tmp_path: Path):
    profile = json.loads((ROOT / "profiles" / "cnsa-2" / "profile.json").read_text())
    profile["reference_algorithms"]["key_establishment"] = ["ML-KEM-768"]
    path = tmp_path / "profile.json"
    path.write_text(json.dumps(profile))
    report = validate_profile(path)
    assert report["validation"]["valid"] is False
    assert any(x["code"] == "algorithm_not_permitted" for x in report["findings"])


def test_cnsa_profile_rejects_missing_required_signature_set(tmp_path: Path):
    profile = json.loads((ROOT / "profiles" / "cnsa-2" / "profile.json").read_text())
    profile["reference_algorithms"]["digital_signatures"] = ["ML-DSA-65"]
    path = tmp_path / "profile.json"
    path.write_text(json.dumps(profile))
    report = validate_profile(path)
    assert report["validation"]["valid"] is False
    assert any(x["code"] == "required_algorithm_missing" for x in report["findings"])


def test_unknown_profile_is_not_guessed(tmp_path: Path):
    path = tmp_path / "unknown.json"
    path.write_text(json.dumps({"profile_id": "my-custom-policy", "not_a_certification": True}))
    report = validate_profile(path)
    assert report["validation"]["valid"] is False
    assert report["findings"][0]["code"] == "unknown_profile"


def test_invalid_json_fails_closed(tmp_path: Path):
    path = tmp_path / "bad.json"
    path.write_text("{broken")
    with pytest.raises(ValueError):
        validate_profile(path)


def test_profile_validate_cli_outputs_json(capsys):
    from hcrk.cli import main

    profile = ROOT / "profiles" / "cnsa-2" / "profile.json"
    assert main(["profile", "validate", str(profile)]) == 0
    output = json.loads(capsys.readouterr().out)
    assert output["validation"]["valid"] is True
    assert output["validation"]["deployment_authorized"] is False


def test_invalid_profile_cli_returns_nonzero(tmp_path: Path, capsys):
    from hcrk.cli import main
    path = tmp_path / "invalid.json"
    path.write_text(json.dumps({"profile_id": "unknown", "not_a_certification": True}))
    assert main(["profile", "validate", str(path)]) == 2
    assert json.loads(capsys.readouterr().out)["validation"]["valid"] is False
