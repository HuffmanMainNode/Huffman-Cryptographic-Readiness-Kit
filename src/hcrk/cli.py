"""Command-line interface for HCRK."""
from __future__ import annotations

import argparse
import json
import sys
import ssl
from pathlib import Path

from . import __version__
from .scanner import scan_path
from .tls_probe import inspect_tls, inspect_tls_matrix
from .ssh_probe import probe_ssh
from .dependencies import inventory_dependencies
from .certificates import inventory_certificates
from .profile_validator import validate_profile
from .transition import validate_transition
from .record_validation import validate_asset_records, validate_vendor_records
from .workflow_validation import validate_migration_plans, validate_remediation_exceptions
from .firmware_validation import validate_firmware_records
from .agent_policy import authorize_agent_request, sign_agent_document, export_agent_public_key, verify_authorization_ledger
from .cbom import export_cbom
from .trust_store import inventory_system_trust_store

def _write_json(data: dict, output: str | None) -> None:
    rendered = json.dumps(data, indent=2, sort_keys=True) + "\n"
    if output:
        Path(output).write_text(rendered, encoding="utf-8")
    else:
        sys.stdout.write(rendered)

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="hcrk",
        description="Local-first cryptographic readiness discovery, evidence validation, and signed policy evaluation.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    sub = parser.add_subparsers(dest="command", required=True)

    cbom = sub.add_parser("cbom", help="scan local source and export a CycloneDX 1.7 cryptography bill of materials")
    cbom.add_argument("path", help="local file or directory to scan")
    cbom.add_argument("--output", "-o", help="write CBOM JSON to this path")
    cbom.add_argument("--project-name", default="source-tree")
    cbom.add_argument("--project-version", default="unknown")
    cbom.add_argument("--max-file-bytes", type=int, default=2 * 1024 * 1024)
    cbom.add_argument("--max-files", type=int, default=100_000)

    scan = sub.add_parser("scan", help="heuristically discover cryptographic references in local files")
    scan.add_argument("path", help="file or directory to inspect")
    scan.add_argument("--output", "-o", help="write JSON report to this path")
    scan.add_argument("--max-file-bytes", type=int, default=2 * 1024 * 1024)
    scan.add_argument("--max-files", type=int, default=100_000)
    scan.add_argument("--format", choices=("hcrk-json", "cyclonedx"), default="hcrk-json", help="report format")

    deps = sub.add_parser("dependencies", help="inventory local dependency manifests without network access")
    deps.add_argument("path", help="directory or dependency manifest to inspect")
    deps.add_argument("--output", "-o", help="write JSON report to this path")

    trust = sub.add_parser("trust-store", help="inventory the current operating-system trust store without network access")
    trust_sub = trust.add_subparsers(dest="trust_action", required=True)
    trust_system = trust_sub.add_parser("system", help="inventory Python-visible system trust roots and intermediates")
    trust_system.add_argument("--output", "-o", help="write JSON inventory report")

    certs = sub.add_parser("certificates", help="inventory local X.509 certificate metadata")
    certs.add_argument("path", help="PEM/DER certificate file or directory")
    certs.add_argument("--output", "-o", help="write JSON report to this path")
    certs.add_argument("--max-file-bytes", type=int, default=2 * 1024 * 1024)
    certs.add_argument("--max-files", type=int, default=100_000)

    profile = sub.add_parser("profile", help="validate a local HCRK planning profile")
    profile_sub = profile.add_subparsers(dest="profile_action", required=True)
    profile_validate = profile_sub.add_parser("validate", help="check profile structure and algorithm allowlists")
    profile_validate.add_argument("path", help="path to profile JSON")
    profile_validate.add_argument("--output", "-o", help="write JSON report to this path")

    transition = sub.add_parser("transition", help="validate a cryptographic migration-state record")
    transition_sub = transition.add_subparsers(dest="transition_action", required=True)
    transition_validate = transition_sub.add_parser("validate", help="check migration state and evidence gates")
    transition_validate.add_argument("path", help="path to transition record JSON")
    transition_validate.add_argument("--output", "-o", help="write JSON report to this path")

    firmware = sub.add_parser("firmware", help="validate firmware signing and hardware-root evidence records")
    firmware_sub = firmware.add_subparsers(dest="firmware_action", required=True)
    firmware_validate = firmware_sub.add_parser("validate", help="validate one or more firmware readiness records")
    firmware_validate.add_argument("path", help="path to firmware readiness JSON")
    firmware_validate.add_argument("--output", "-o", help="write JSON report to this path")

    plan = sub.add_parser("migration-plan", help="validate migration plan approval and verification gates")
    plan_sub = plan.add_subparsers(dest="plan_action", required=True)
    plan_validate = plan_sub.add_parser("validate", help="validate one or more migration plans")
    plan_validate.add_argument("path", help="path to migration plan JSON")
    plan_validate.add_argument("--output", "-o", help="write JSON report to this path")

    exception = sub.add_parser("exception", help="validate non-upgradable-system risk exceptions")
    exception_sub = exception.add_subparsers(dest="exception_action", required=True)
    exception_validate = exception_sub.add_parser("validate", help="validate one or more exception records")
    exception_validate.add_argument("path", help="path to remediation exception JSON")
    exception_validate.add_argument("--output", "-o", help="write JSON report to this path")

    asset = sub.add_parser("asset", help="validate local asset inventory records")
    asset_sub = asset.add_subparsers(dest="asset_action", required=True)
    asset_validate = asset_sub.add_parser("validate", help="validate one or more asset records")
    asset_validate.add_argument("path", help="path to an asset JSON object or array")
    asset_validate.add_argument("--output", "-o", help="write JSON report to this path")

    vendor = sub.add_parser("vendor", help="validate local vendor PQC evidence records")
    vendor_sub = vendor.add_subparsers(dest="vendor_action", required=True)
    vendor_validate = vendor_sub.add_parser("validate", help="validate one or more vendor evidence records")
    vendor_validate.add_argument("path", help="path to a vendor JSON object or array")
    vendor_validate.add_argument("--output", "-o", help="write JSON report to this path")

    agent = sub.add_parser("agent", help="sign and evaluate Ed25519 agent authorization documents")
    agent_sub = agent.add_subparsers(dest="agent_action", required=True)
    agent_public = agent_sub.add_parser("public-key", help="export the base64 raw Ed25519 public key from a PEM private key")
    agent_public.add_argument("--key", required=True)
    agent_public.add_argument("--password-env", help="environment variable containing the PEM key password")

    agent_authorize = agent_sub.add_parser("authorize", help="evaluate a signed agent request against a signed default-deny policy")
    agent_authorize.add_argument("--policy", required=True)
    agent_authorize.add_argument("--request", required=True)
    agent_authorize.add_argument("--policy-key", required=True, help="trusted Ed25519 policy public key PEM or raw 32 bytes")
    agent_authorize.add_argument("--approval", help="separate signed human approval JSON")
    agent_authorize.add_argument("--ledger", required=True, help="local SQLite audit and replay-protection ledger")
    agent_authorize.add_argument("--output", "-o", help="write JSON decision report")
    agent_ledger = agent_sub.add_parser("ledger", help="verify the local authorization audit hash chain")
    ledger_sub = agent_ledger.add_subparsers(dest="ledger_action", required=True)
    ledger_verify = ledger_sub.add_parser("verify", help="verify ledger event hashes and sequence")
    ledger_verify.add_argument("path")
    ledger_verify.add_argument("--output", "-o", help="write JSON verification report")

    for sign_kind in ("policy", "request", "approval"):
        sign_parser = agent_sub.add_parser("sign-" + sign_kind, help="sign a JSON " + sign_kind + " document with an Ed25519 private key")
        sign_parser.add_argument("input")
        sign_parser.add_argument("--key", required=True, help="Ed25519 PEM private key file")
        sign_parser.add_argument("--output", "-o", required=True, help="output signed JSON path")
        sign_parser.add_argument("--password-env", help="environment variable containing the PEM key password")

    ssh = sub.add_parser("ssh", help="inspect server-advertised SSH key-exchange algorithms without authentication")
    ssh.add_argument("host", help="hostname or IP address you are authorized to inspect")
    ssh.add_argument("--port", type=int, default=22)
    ssh.add_argument("--timeout", type=float, default=5.0)
    ssh.add_argument("--output", "-o", help="write JSON report to this path")

    tls_matrix = sub.add_parser("tls-matrix", help="probe TLS 1.2 and TLS 1.3 independently")
    tls_matrix.add_argument("host", help="hostname or IP address you are authorized to inspect")
    tls_matrix.add_argument("--port", type=int, default=443)
    tls_matrix.add_argument("--timeout", type=float, default=5.0)
    tls_matrix.add_argument("--output", "-o", help="write JSON report to this path")

    tls = sub.add_parser("tls", help="inspect one explicitly supplied TLS endpoint")
    tls.add_argument("host", help="hostname or IP address you are authorized to inspect")
    tls.add_argument("--port", type=int, default=443)
    tls.add_argument("--timeout", type=float, default=5.0)
    tls.add_argument("--output", "-o", help="write JSON report to this path")
    return parser

def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "cbom":
            if args.max_file_bytes < 1 or args.max_files < 1:
                parser.error("CBOM scan limits must be positive")
            report = scan_path(args.path, max_file_bytes=args.max_file_bytes, max_files=args.max_files)
            result = export_cbom(report, project_name=args.project_name, project_version=args.project_version)
        elif args.command == "scan":
            if args.max_file_bytes < 1 or args.max_files < 1:
                parser.error("scan limits must be positive")
            result = scan_path(args.path, max_file_bytes=args.max_file_bytes, max_files=args.max_files)
            if args.format == "cyclonedx":
                result = export_cbom(result, project_name=Path(args.path).name or "Discovered system", project_version="unknown")
        elif args.command == "dependencies":
            result = inventory_dependencies(args.path)
        elif args.command == "trust-store":
            result = inventory_system_trust_store()
        elif args.command == "certificates":
            result = inventory_certificates(args.path, max_file_bytes=args.max_file_bytes, max_files=args.max_files)
        elif args.command == "profile":
            result = validate_profile(args.path)
            _write_json(result, args.output)
            return 0 if result["validation"]["valid"] else 2
        elif args.command == "transition":
            result = validate_transition(args.path)
            _write_json(result, args.output)
            return 0 if result["validation"]["valid"] else 2
        elif args.command == "firmware":
            result = validate_firmware_records(args.path)
            _write_json(result, args.output)
            return 0 if result["validation"]["valid"] else 2
        elif args.command == "migration-plan":
            result = validate_migration_plans(args.path)
            _write_json(result, args.output)
            return 0 if result["validation"]["valid"] else 2
        elif args.command == "exception":
            result = validate_remediation_exceptions(args.path)
            _write_json(result, args.output)
            return 0 if result["validation"]["valid"] else 2
        elif args.command == "asset":
            result = validate_asset_records(args.path)
            _write_json(result, args.output)
            return 0 if result["validation"]["valid"] else 2
        elif args.command == "vendor":
            result = validate_vendor_records(args.path)
            _write_json(result, args.output)
            return 0 if result["validation"]["valid"] else 2
        elif args.command == "agent":
            if args.agent_action == "public-key":
                _write_json(export_agent_public_key(args.key, password_env=args.password_env), None)
                return 0
            if args.agent_action == "authorize":
                result = authorize_agent_request(args.policy, args.request, args.policy_key, args.approval, ledger_path=args.ledger)
                _write_json(result, args.output)
                return 0 if result["decision"] == "allow" else 2
            if args.agent_action == "ledger":
                result = verify_authorization_ledger(args.path)
                _write_json(result, args.output)
                return 0 if result["validation"]["valid"] else 2
            result = sign_agent_document(args.input, args.key, args.output, password_env=args.password_env)
            _write_json(result, None)
            return 0
        elif args.command == "ssh":
            result = probe_ssh(args.host, args.port, args.timeout)
        elif args.command == "tls-matrix":
            result = inspect_tls_matrix(args.host, args.port, args.timeout)
        elif args.command == "tls":
            result = inspect_tls(args.host, args.port, args.timeout)
        else:
            parser.error("unknown command")
            return 2
        _write_json(result, args.output)
        return 0
    except (OSError, ValueError, ssl.SSLError, TimeoutError, ConnectionError, RuntimeError) as exc:
        print(f"hcrk: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2

if __name__ == "__main__":
    raise SystemExit(main())
