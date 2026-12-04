"""Signed, default-deny agent authorization decisions using Ed25519.

This module evaluates signed policy, agent request, and human approval
documents. It records decisions in a local transactional SQLite hash chain,
but never executes the requested action or enforces an OS-level boundary.
"""
from __future__ import annotations
import base64
import hashlib
import json
import os
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

BASELINE_ALWAYS_DENY = {
    "key.export", "audit.disable", "policy.modify", "trust_anchor.remove",
    "crypto.downgrade", "security_control.disable", "agent.self_elevate",
}
BASELINE_HUMAN_APPROVAL = {
    "key.rotate", "key.retire", "data.reencrypt", "production.write",
    "firmware.flash", "certificate.reissue", "root_of_trust.modify",
}

def _canonical(document: dict) -> bytes:
    unsigned = dict(document)
    unsigned.pop("signature", None)
    return json.dumps(unsigned, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")

def _load_json(path: str | Path) -> dict:
    source = Path(path).expanduser()
    if source.is_symlink() or not source.is_file():
        raise ValueError("Authorization input must be a regular, non-symlink JSON file")
    try:
        value = json.loads(source.read_text(encoding="utf-8"))
    except (UnicodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Authorization input is invalid UTF-8 JSON: {type(exc).__name__}") from exc
    if not isinstance(value, dict):
        raise ValueError("Authorization input root must be a JSON object")
    return value

def _crypto():
    try:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
        from cryptography.exceptions import InvalidSignature
    except ImportError as exc:
        raise RuntimeError("Install Ed25519 support with: python -m pip install 'hcrk[agent]'") from exc
    return serialization, Ed25519PrivateKey, Ed25519PublicKey, InvalidSignature

def _decode_b64(value: Any, *, expected: int | None = None) -> bytes | None:
    if not isinstance(value, str):
        return None
    try:
        raw = base64.b64decode(value, validate=True)
    except (ValueError, base64.binascii.Error):
        return None
    if expected is not None and len(raw) != expected:
        return None
    return raw

def _public_key_from_b64(value: Any):
    serialization, _, Ed25519PublicKey, _ = _crypto()
    raw = _decode_b64(value, expected=32)
    if raw is None:
        return None
    return Ed25519PublicKey.from_public_bytes(raw)

def _load_trust_key(path: str | Path):
    serialization, _, Ed25519PublicKey, _ = _crypto()
    source = Path(path).expanduser()
    if source.is_symlink() or not source.is_file():
        raise ValueError("Policy trust key must be a regular, non-symlink file")
    data = source.read_bytes()
    try:
        key = serialization.load_pem_public_key(data)
    except ValueError:
        raw = data if len(data) == 32 else _decode_b64(data.decode("ascii", errors="ignore").strip(), expected=32)
        if raw is None:
            raise ValueError("Policy trust key must be Ed25519 PEM, 32 raw bytes, or base64-encoded 32-byte public key")
        key = Ed25519PublicKey.from_public_bytes(raw)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("Policy trust key must be Ed25519")
    return key

def _verify_document(document: dict, public_key) -> bool:
    _, _, _, InvalidSignature = _crypto()
    signature = document.get("signature")
    if not isinstance(signature, dict) or signature.get("algorithm") != "Ed25519":
        return False
    raw = _decode_b64(signature.get("value"), expected=64)
    if raw is None:
        return False
    try:
        public_key.verify(raw, _canonical(document))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False

def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str):
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return parsed if parsed.tzinfo is not None else None

def _string_list(value: Any) -> list[str] | None:
    if not isinstance(value, list) or any(not isinstance(item, str) or not item for item in value):
        return None
    return value

def _reason(reasons: list[dict], code: str, message: str) -> None:
    if not any(item["code"] == code for item in reasons):
        reasons.append({"code": code, "message": message})

def sign_agent_document(input_path: str | Path, private_key_path: str | Path,
                        output_path: str | Path, *, password_env: str | None = None) -> dict:
    serialization, Ed25519PrivateKey, _, _ = _crypto()
    document = _load_json(input_path)
    key_path = Path(private_key_path).expanduser()
    output = Path(output_path).expanduser()
    if key_path.is_symlink() or not key_path.is_file():
        raise ValueError("Signing key must be a regular, non-symlink file")
    if output.exists() and output.is_symlink():
        raise ValueError("Signed output must not be a symbolic link")
    password = None
    if password_env:
        value = os.environ.get(password_env)
        if value is None:
            raise ValueError(f"Signing-key password environment variable is not set: {password_env}")
        password = value.encode("utf-8")
    try:
        private_key = serialization.load_pem_private_key(key_path.read_bytes(), password=password)
    except (ValueError, TypeError) as exc:
        raise ValueError("Unable to load Ed25519 private key; check key format and password environment variable") from exc
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("Signing key must be Ed25519")
    signature = private_key.sign(_canonical(document))
    document["signature"] = {"algorithm": "Ed25519", "value": base64.b64encode(signature).decode("ascii")}
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(document, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return {"signed": True, "algorithm": "Ed25519", "output": str(output.resolve())}

def authorize_agent_request(policy_path: str | Path, request_path: str | Path,
                            policy_key_path: str | Path, approval_path: str | Path | None = None,
                            ledger_path: str | Path | None = None) -> dict:
    policy = _load_json(policy_path)
    request = _load_json(request_path)
    approval = _load_json(approval_path) if approval_path else None
    now = datetime.now(timezone.utc)
    reasons: list[dict] = []

    policy_key = _load_trust_key(policy_key_path)
    policy_signature_valid = _verify_document(policy, policy_key)
    if not policy_signature_valid:
        _reason(reasons, "policy_signature_invalid", "Policy signature is missing or invalid under the supplied trust key.")
    if not isinstance(policy.get("policy_id"), str) or not policy.get("policy_id").strip():
        _reason(reasons, "policy_id_invalid", "Policy must contain a non-empty policy_id.")
    if policy.get("schema_version") != "1.0":
        _reason(reasons, "policy_schema_unsupported", "Unsupported policy schema version.")
    if policy.get("default_decision") != "deny":
        _reason(reasons, "default_not_deny", "Agent policy must use default_decision=deny.")
    always_deny = _string_list(policy.get("always_deny_actions"))
    human_required = _string_list(policy.get("human_approval_required_actions"))
    if always_deny is None or not BASELINE_ALWAYS_DENY.issubset(set(always_deny or [])):
        _reason(reasons, "baseline_deny_missing", "Policy must retain all non-overridable baseline deny actions.")
    if human_required is None or not BASELINE_HUMAN_APPROVAL.issubset(set(human_required or [])):
        _reason(reasons, "baseline_approval_missing", "Policy must retain all baseline human-approval actions.")
    max_ttl = policy.get("max_request_ttl_seconds")
    if isinstance(max_ttl, bool) or not isinstance(max_ttl, int) or not 1 <= max_ttl <= 3600:
        _reason(reasons, "invalid_max_ttl", "max_request_ttl_seconds must be an integer from 1 to 3600.")
        max_ttl = 0
    policy_issued, policy_expires = _parse_time(policy.get("issued_at")), _parse_time(policy.get("expires_at"))
    if not policy_issued or not policy_expires or policy_expires <= now or policy_issued > now.replace(microsecond=0) + timedelta(seconds=60) or policy_expires <= policy_issued:
        _reason(reasons, "policy_time_invalid", "Policy timestamps are invalid, expired, or not yet valid.")
    agents = policy.get("agents")
    approvers = policy.get("approvers")
    if not isinstance(agents, list) or not isinstance(approvers, list):
        _reason(reasons, "policy_identities_invalid", "Policy agents and approvers must be arrays.")
        agents, approvers = [], []

    request_required = ("request_id","agent_id","task_id","action","resource","nonce")
    for field in request_required:
        if not isinstance(request.get(field), str) or not request[field].strip():
            _reason(reasons, "request_field_invalid", f"Request field {field} must be a non-empty string.")
    if request.get("schema_version") != "1.0":
        _reason(reasons, "request_schema_unsupported", "Unsupported request schema version.")
    scopes = _string_list(request.get("requested_scopes"))
    if scopes is None:
        _reason(reasons, "request_scopes_invalid", "requested_scopes must be an array of non-empty strings.")
        scopes = []
    request_issued, request_expires = _parse_time(request.get("issued_at")), _parse_time(request.get("expires_at"))
    if not request_issued or not request_expires or request_expires <= now or request_issued > now.replace(microsecond=0) + timedelta(seconds=60) or request_expires <= request_issued:
        _reason(reasons, "request_time_invalid", "Request timestamps are invalid, expired, or not yet valid.")
    elif max_ttl and (request_expires - request_issued).total_seconds() > max_ttl:
        _reason(reasons, "request_ttl_exceeded", "Request lifetime exceeds policy maximum.")

    agent_id = request.get("agent_id")
    matches = [item for item in agents if isinstance(item, dict) and item.get("agent_id") == agent_id]
    agent = matches[0] if len(matches) == 1 else None
    if agent is None:
        _reason(reasons, "agent_unknown", "Agent identity is not uniquely registered in the signed policy.")
    else:
        if agent.get("enabled") is not True:
            _reason(reasons, "agent_disabled", "Agent is disabled by policy.")
        agent_key = _public_key_from_b64(agent.get("public_key_ed25519"))
        if agent_key is None or not _verify_document(request, agent_key):
            _reason(reasons, "request_signature_invalid", "Request signature is missing or invalid for the registered agent key.")
        allowed_actions = _string_list(agent.get("allowed_actions"))
        allowed_resources = _string_list(agent.get("allowed_resources"))
        allowed_scopes = _string_list(agent.get("allowed_scopes"))
        if allowed_actions is None or request.get("action") not in (allowed_actions or []):
            _reason(reasons, "action_not_allowed", "Requested action is not explicitly allowed for this agent.")
        if allowed_resources is None or request.get("resource") not in (allowed_resources or []):
            _reason(reasons, "resource_not_allowed", "Requested resource is not explicitly allowed for this agent.")
        if allowed_scopes is None or not set(scopes).issubset(set(allowed_scopes or [])):
            _reason(reasons, "scope_not_allowed", "Requested scopes exceed the agent's explicitly allowed scopes.")

    action = request.get("action")
    if isinstance(action, str) and (action in BASELINE_ALWAYS_DENY or action in (always_deny or [])):
        _reason(reasons, "action_always_denied", "This action is non-overridable and is denied regardless of agent permissions or human approval.")
    approval_required = isinstance(action, str) and (action in BASELINE_HUMAN_APPROVAL or action in (human_required or []))
    approval_valid = False
    if approval_required and approval is None:
        _reason(reasons, "human_approval_missing", "This action requires a separate signed human approval.")
    elif approval is not None:
        if approval.get("schema_version") != "1.0":
            _reason(reasons, "approval_schema_unsupported", "Unsupported approval schema version.")
        for field in ("approval_id","request_id","agent_id","action","resource","approver_id"):
            if not isinstance(approval.get(field), str) or not approval[field].strip():
                _reason(reasons, "approval_field_invalid", f"Approval field {field} must be a non-empty string.")
        approval_scopes = _string_list(approval.get("requested_scopes"))
        if approval_scopes is None:
            _reason(reasons, "approval_scopes_invalid", "Approval requested_scopes must be an array of strings.")
            approval_scopes = []
        for field in ("request_id","agent_id","action","resource"):
            if approval.get(field) != request.get(field):
                _reason(reasons, "approval_request_mismatch", f"Approval {field} does not match the signed request.")
        if approval_scopes != scopes:
            _reason(reasons, "approval_scope_mismatch", "Approval scopes do not exactly match the signed request.")
        approver_id = approval.get("approver_id")
        approver_matches = [item for item in approvers if isinstance(item, dict) and item.get("approver_id") == approver_id]
        approver = approver_matches[0] if len(approver_matches) == 1 else None
        if approver is None:
            _reason(reasons, "approver_unknown", "Approver is not uniquely registered in the signed policy.")
        elif approver_id == agent_id:
            _reason(reasons, "approver_is_agent", "The requesting agent cannot approve its own action.")
        else:
            approver_key = _public_key_from_b64(approver.get("public_key_ed25519"))
            if approver_key is None or not _verify_document(approval, approver_key):
                _reason(reasons, "approval_signature_invalid", "Approval signature is missing or invalid for the registered approver key.")
            else:
                approval_valid = True
        approved_at, approval_expires = _parse_time(approval.get("approved_at")), _parse_time(approval.get("expires_at"))
        if not approved_at or not approval_expires or approval_expires <= now or approved_at > now.replace(microsecond=0) + timedelta(seconds=60) or approval_expires <= approved_at:
            _reason(reasons, "approval_time_invalid", "Approval timestamps are invalid, expired, or not yet valid.")
            approval_valid = False
        if request_issued and approved_at and approved_at < request_issued:
            _reason(reasons, "approval_precedes_request", "Human approval cannot predate the signed request.")
            approval_valid = False
    if approval_required and not approval_valid:
        _reason(reasons, "human_approval_invalid", "Required human approval did not pass signature, identity, scope, and time checks.")

    policy_bytes = _canonical(policy)
    request_bytes = _canonical(request)
    report = {
        "schema_version": "1.0",
        "tool": {"name": "HCRK", "component": "signed-agent-authorization-evaluator"},
        "decision": "allow" if not reasons else "deny",
        "reasons": reasons,
        "request": {"request_id": request.get("request_id"), "agent_id": agent_id,
                    "action": action, "resource": request.get("resource")},
        "policy": {"policy_id": policy.get("policy_id"),
                   "sha256": hashlib.sha256(policy_bytes).hexdigest(),
                   "signature_valid": policy_signature_valid},
        "request_signature_valid": bool(agent is not None and _public_key_from_b64(agent.get("public_key_ed25519")) is not None and _verify_document(request, _public_key_from_b64(agent.get("public_key_ed25519")))),
        "human_approval_required": approval_required,
        "human_approval_valid": approval_valid,
        "authorization_enforced": False,
        "replay_protection": "required-local-sqlite-ledger",
        "limitations": [
            "This command returns an authorization decision; it does not execute or block the requested operation.",
            "The caller must enforce the decision at the actual tool, process, API, or operating-system boundary.",
            "A local SQLite ledger provides transactional nonce replay protection; separate installations do not share state unless they share a ledger with reliable transactional semantics.",
            "The policy trust key must be distributed through an independent trusted channel.",
            "Ed25519 signatures authenticate document bytes under configured keys; they do not prove that policy contents are appropriate."
        ]
    }

    if ledger_path is None:
        _reason(report["reasons"], "ledger_required", "A local authorization ledger is required; decisions are denied without durable audit and replay protection.")
        report["decision"] = "deny"
        report["ledger"] = {"recorded":False,"reason":"ledger_required"}
    else:
        report["ledger"] = _append_authorization_event(ledger_path, report, request)
    return report


def _ledger_integrity(conn: sqlite3.Connection) -> tuple[list[dict], int, str]:
    findings = []
    previous = "0" * 64
    try:
        rows = conn.execute("SELECT sequence, previous_hash, event_json, event_hash FROM authorization_events ORDER BY sequence").fetchall()
    except sqlite3.Error as exc:
        return [{"code":"ledger_schema_invalid","message":type(exc).__name__}], 0, previous
    for sequence, stored_previous, event_json, stored_hash in rows:
        if stored_previous != previous:
            findings.append({"sequence":sequence,"code":"previous_hash_mismatch"})
        try:
            event = json.loads(event_json)
        except (TypeError, json.JSONDecodeError):
            findings.append({"sequence":sequence,"code":"event_json_invalid"})
            previous = stored_hash
            continue
        if not isinstance(event,dict) or event.get("previous_hash") != stored_previous:
            findings.append({"sequence":sequence,"code":"event_previous_hash_mismatch"})
        expected = hashlib.sha256((stored_previous + event_json).encode("utf-8")).hexdigest()
        if expected != stored_hash:
            findings.append({"sequence":sequence,"code":"event_hash_mismatch"})
        previous = stored_hash
    return findings, len(rows), previous

def verify_authorization_ledger(path: str | Path) -> dict:
    source = Path(path).expanduser()
    if source.is_symlink() or not source.is_file():
        raise ValueError("Authorization ledger must be a regular, non-symlink file")
    try:
        conn = sqlite3.connect(f"file:{source.resolve()}?mode=ro", uri=True, timeout=10)
        try:
            findings, count, head_hash = _ledger_integrity(conn)
        finally:
            conn.close()
    except sqlite3.Error as exc:
        return {"schema_version":"1.0","tool":{"name":"HCRK","component":"authorization-ledger-verifier"},
                "validation":{"valid":False,"events":0},"findings":[{"code":"ledger_unreadable","message":type(exc).__name__}]}
    return {"schema_version":"1.0","tool":{"name":"HCRK","component":"authorization-ledger-verifier"},
            "validation":{"valid":not findings,"events":count},"head_hash":head_hash,"findings":findings,
            "limitations":["The local SQLite ledger uses a transactional hash chain and unique nonce index.",
                           "A privileged attacker able to rewrite the entire database can recompute the chain; periodically anchor the head hash in an independently controlled system.",
                           "The ledger is local to the supplied file and is not a distributed real-time agent registry."]}

def _append_authorization_event(path: str | Path, report: dict, request: dict) -> dict:
    requested = Path(path).expanduser()
    if requested.is_symlink():
        raise ValueError("Authorization ledger path must not be a symbolic link")
    parent = requested.parent
    if parent.is_symlink():
        raise ValueError("Authorization ledger parent must not be a symbolic link")
    parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    if requested.exists() and not requested.is_file():
        raise ValueError("Authorization ledger path must be a regular file")
    conn = sqlite3.connect(requested, timeout=10)
    try:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        conn.execute("""CREATE TABLE IF NOT EXISTS authorization_events (
            sequence INTEGER PRIMARY KEY AUTOINCREMENT,
            request_id TEXT NOT NULL,
            agent_id TEXT NOT NULL,
            nonce_hash TEXT,
            decision TEXT NOT NULL,
            event_json TEXT NOT NULL,
            previous_hash TEXT NOT NULL,
            event_hash TEXT NOT NULL
        )""")
        conn.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_authorization_nonce ON authorization_events(nonce_hash) WHERE nonce_hash IS NOT NULL")
        conn.execute("BEGIN IMMEDIATE")
        integrity, count, previous = _ledger_integrity(conn)
        if integrity:
            conn.rollback()
            _reason(report["reasons"], "ledger_integrity_failure", "Existing authorization ledger failed hash-chain verification; no decision was recorded.")
            report["decision"] = "deny"
            return {"recorded":False,"integrity_valid":False,"path":str(requested.resolve())}
        agent_id = request.get("agent_id") if isinstance(request.get("agent_id"),str) else "unknown"
        nonce = request.get("nonce") if isinstance(request.get("nonce"),str) else ""
        nonce_hash = hashlib.sha256((agent_id + chr(0) + nonce).encode("utf-8")).hexdigest() if nonce else None
        if report["decision"] == "allow":
            if nonce_hash and conn.execute("SELECT 1 FROM authorization_events WHERE nonce_hash=? LIMIT 1",(nonce_hash,)).fetchone():
                _reason(report["reasons"], "nonce_replay_detected", "This signed agent nonce has already been used for an allowed request.")
                report["decision"] = "deny"
            elif conn.execute("SELECT 1 FROM authorization_events WHERE request_id=? AND decision='allow' LIMIT 1",(str(request.get("request_id","")),)).fetchone():
                _reason(report["reasons"], "duplicate_request_id", "This request ID has already been authorized.")
                report["decision"] = "deny"
        stored_nonce = nonce_hash if report["decision"] == "allow" else None
        created_at = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00","Z")
        event = {
            "created_at":created_at,"request_id":str(request.get("request_id","unknown")),
            "agent_id":agent_id,"action":request.get("action"),"resource":request.get("resource"),
            "decision":report["decision"],"reason_codes":[item["code"] for item in report["reasons"]],
            "policy_sha256":report["policy"]["sha256"],
            "request_sha256":hashlib.sha256(_canonical(request)).hexdigest(),
            "previous_hash":previous
        }
        event_json = json.dumps(event,sort_keys=True,separators=(",",":"),ensure_ascii=False)
        event_hash = hashlib.sha256((previous + event_json).encode("utf-8")).hexdigest()
        conn.execute("""INSERT INTO authorization_events
            (request_id,agent_id,nonce_hash,decision,event_json,previous_hash,event_hash)
            VALUES (?,?,?,?,?,?,?)""",
            (event["request_id"],agent_id,stored_nonce,report["decision"],event_json,previous,event_hash))
        conn.commit()
        report["ledger"] = {"path":str(requested.resolve()),"recorded":True,"sequence":count+1,"event_hash":event_hash}
        report["replay_protection"] = "local-sqlite-transactional-unique-nonce"
        try:
            os.chmod(requested,0o600)
        except OSError:
            pass
        return report["ledger"]
    except sqlite3.Error as exc:
        conn.rollback()
        _reason(report["reasons"], "ledger_write_failed", f"Authorization ledger write failed: {type(exc).__name__}.")
        report["decision"] = "deny"
        return {"recorded":False,"error":type(exc).__name__}
    finally:
        conn.close()


def export_agent_public_key(private_key_path: str | Path, *, password_env: str | None = None) -> dict:
    serialization, Ed25519PrivateKey, _, _ = _crypto()
    source = Path(private_key_path).expanduser()
    if source.is_symlink() or not source.is_file():
        raise ValueError("Private key must be a regular, non-symlink file")
    password = None
    if password_env:
        value = os.environ.get(password_env)
        if value is None:
            raise ValueError(f"Signing-key password environment variable is not set: {password_env}")
        password = value.encode("utf-8")
    try:
        private_key = serialization.load_pem_private_key(source.read_bytes(), password=password)
    except (ValueError, TypeError) as exc:
        raise ValueError("Unable to load Ed25519 private key; check key format and password environment variable") from exc
    if not isinstance(private_key, Ed25519PrivateKey):
        raise ValueError("Key must be Ed25519")
    raw = private_key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return {"algorithm":"Ed25519","public_key_ed25519":base64.b64encode(raw).decode("ascii")}
