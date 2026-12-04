import json
from pathlib import Path

from hcrk.dependencies import inventory_dependencies
from hcrk.cli import main

def test_inventory_python_node_go_and_rust_manifests(tmp_path: Path):
    (tmp_path / "pyproject.toml").write_text(
        '[project]\ndependencies = ["cryptography>=42", "requests"]\n'
        '[project.optional-dependencies]\ntest = ["pytest>=8"]\n',
        encoding="utf-8",
    )
    (tmp_path / "package.json").write_text(
        '{"dependencies":{"tweetnacl":"^1.0.3"},"devDependencies":{"vitest":"^2"}}',
        encoding="utf-8",
    )
    (tmp_path / "Cargo.toml").write_text(
        '[dependencies]\nring = "0.17"\n',
        encoding="utf-8",
    )
    (tmp_path / "go.mod").write_text(
        'module example.invalid/app\nrequire (\n golang.org/x/crypto v0.1.0\n)\n',
        encoding="utf-8",
    )
    result = inventory_dependencies(tmp_path)
    names = {item["package"] for item in result["dependencies"]}
    assert {"cryptography", "requests", "pytest", "tweetnacl", "vitest", "ring", "golang.org/x/crypto"} <= names
    assert result["inventory"]["manifests_found"] == 4

def test_inventory_requirements_file(tmp_path: Path):
    req = tmp_path / "requirements-dev.txt"
    req.write_text("pytest>=8\ncryptography==42.0 # pinned\n-r base.txt\n", encoding="utf-8")
    result = inventory_dependencies(req)
    names = {item["package"] for item in result["dependencies"]}
    assert names == {"pytest", "cryptography"}

def test_dependency_inventory_cli(tmp_path: Path):
    (tmp_path / "package.json").write_text('{"dependencies":{"example":"1.2.3"}}', encoding="utf-8")
    output = tmp_path / "inventory.json"
    assert main(["dependencies", str(tmp_path), "--output", str(output)]) == 0
    result = json.loads(output.read_text(encoding="utf-8"))
    assert result["dependencies"][0]["package"] == "example"

def test_dependency_inventory_missing_path(tmp_path: Path):
    import pytest
    with pytest.raises(FileNotFoundError):
        inventory_dependencies(tmp_path / "missing")
