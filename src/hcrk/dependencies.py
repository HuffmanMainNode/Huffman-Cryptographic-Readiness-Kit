"""Offline dependency-manifest inventory; no network access or vulnerability claims."""
from __future__ import annotations

import json
import re
import tomllib
from pathlib import Path

SKIP_DIRS = {".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build", "target"}

def _walk(root: Path):
    for current, dirs, names in __import__("os").walk(root, followlinks=False):
        base = Path(current)
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS and not (base / d).is_symlink())
        for name in sorted(names):
            path = base / name
            if not path.is_symlink():
                yield path

def _requirement_name(value: str) -> str:
    match = re.match(r"\s*([A-Za-z0-9_.-]+)", value)
    return match.group(1) if match else value.strip()

def _records(path: Path, root: Path) -> list[dict]:
    name = path.name
    try:
        raw = path.read_text(encoding="utf-8")
    except (OSError, UnicodeError):
        return []
    records: list[dict] = []

    def add(manager: str, package: str, constraint, section: str):
        if not package:
            return
        records.append({
            "manifest": str(path.relative_to(root)).replace("\\", "/"),
            "manager": manager,
            "package": package,
            "constraint": str(constraint) if constraint is not None else None,
            "section": section,
        })

    if name == "pyproject.toml":
        try:
            data = tomllib.loads(raw)
        except tomllib.TOMLDecodeError:
            return []
        project = data.get("project", {})
        for item in project.get("dependencies", []):
            add("python-project", _requirement_name(item), item, "dependencies")
        for group, values in project.get("optional-dependencies", {}).items():
            for item in values:
                add("python-project", _requirement_name(item), item, f"optional-dependencies.{group}")
        poetry = data.get("tool", {}).get("poetry", {}).get("dependencies", {})
        for package, constraint in poetry.items():
            if package.lower() != "python":
                add("poetry", package, constraint, "tool.poetry.dependencies")
    elif name.startswith("requirements") and name.endswith(".txt"):
        for line in raw.splitlines():
            value = line.split("#", 1)[0].strip()
            if not value or value.startswith(("-r ", "--", "-e ")):
                continue
            package = _requirement_name(value)
            add("pip-requirements", package, value, "requirements")
    elif name == "package.json":
        try:
            data = json.loads(raw)
        except json.JSONDecodeError:
            return []
        for section in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            for package, constraint in data.get(section, {}).items():
                add("npm", package, constraint, section)
    elif name == "Cargo.toml":
        try:
            data = tomllib.loads(raw)
        except tomllib.TOMLDecodeError:
            return []
        for section in ("dependencies", "dev-dependencies", "build-dependencies"):
            for package, constraint in data.get(section, {}).items():
                add("cargo", package, constraint, section)
    elif name == "go.mod":
        in_require = False
        for line in raw.splitlines():
            value = line.strip()
            if value.startswith("require ("):
                in_require = True
                continue
            if in_require and value == ")":
                in_require = False
                continue
            if value.startswith("require ") and not value.startswith("require ("):
                parts = value.split()
                if len(parts) >= 3:
                    add("go-mod", parts[1], parts[2], "require")
            elif in_require and value and not value.startswith("//"):
                parts = value.split()
                if len(parts) >= 2:
                    add("go-mod", parts[0], parts[1], "require")
    return records

def inventory_dependencies(target: str | Path) -> dict:
    root = Path(target).expanduser()
    if not root.exists():
        raise FileNotFoundError(f"Path does not exist: {root}")
    if root.is_symlink():
        raise ValueError("Refusing to inspect a symbolic link as the inventory root")
    if root.is_file():
        root = root.parent
        candidates = [Path(target).expanduser()]
    elif root.is_dir():
        candidates = _walk(root)
    else:
        raise ValueError("Target must be a regular file or directory")

    manifests = []
    dependencies = []
    errors = []
    for path in candidates:
        if path.name not in {"pyproject.toml", "package.json", "Cargo.toml", "go.mod"} and not (path.name.startswith("requirements") and path.name.endswith(".txt")):
            continue
        try:
            parsed = _records(path, root)
            manifests.append({"path": str(path.relative_to(root)).replace("\\", "/"), "dependencies_found": len(parsed)})
            dependencies.extend(parsed)
        except (OSError, ValueError) as exc:
            errors.append({"path": str(path), "error": type(exc).__name__})
    return {
        "schema_version": "1.0",
        "tool": {"name": "HCRK", "component": "offline-dependency-inventory"},
        "inventory": {"target": str(root.resolve()), "mode": "read-only", "manifests_found": len(manifests)},
        "manifests": manifests,
        "dependencies": dependencies,
        "errors": errors,
        "limitations": [
            "Offline manifest inventory only; it does not resolve transitive dependencies or query package registries.",
            "Version constraints are recorded as declared, not verified as installed versions.",
            "No CVE, exploitability, malware, or package-maintenance assessment is performed.",
            "Unrecognized manifest formats and dynamic dependency declarations may be missed.",
        ],
    }
