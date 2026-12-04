import base64
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from hcrk.agent_policy import authorize_agent_request, sign_agent_document, BASELINE_ALWAYS_DENY, BASELINE_HUMAN_APPROVAL

def now_iso(delta=timedelta(0)):
    return (datetime.now(timezone.utc)+delta).replace(microsecond=0).isoformat().replace("+00:00","Z")

def canonical(doc):
    unsigned=dict(doc); unsigned.pop("signature",None)
    return json.dumps(unsigned,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()

def pub_b64(key):
    raw=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    return base64.b64encode(raw).decode()

def save_key(path,key):
    path.write_bytes(key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
    return path

def sign_obj(doc,key):
    result=dict(doc); result["signature"]={"algorithm":"Ed25519","value":base64.b64encode(key.sign(canonical(doc))).decode()}
    return result

def setup(tmp_path,action="artifact.read",approval=False):
    policy_key=Ed25519PrivateKey.generate()
    agent_key=Ed25519PrivateKey.generate()
    approver_key=Ed25519PrivateKey.generate()
    policy={
        "schema_version":"1.0","policy_id":"policy-test","issued_at":now_iso(timedelta(minutes=-1)),
        "expires_at":now_iso(timedelta(hours=1)),"default_decision":"deny","max_request_ttl_seconds":300,
        "always_deny_actions":sorted(BASELINE_ALWAYS_DENY),
        "human_approval_required_actions":sorted(BASELINE_HUMAN_APPROVAL),
        "agents":[{"agent_id":"agent-a","public_key_ed25519":pub_b64(agent_key),"enabled":True,
                   "allowed_actions":[action,"artifact.read","production.write","key.export"],
                   "allowed_resources":["repo:source","service:production"],
                   "allowed_scopes":["read:source","write:production"]}],
        "approvers":[{"approver_id":"human-a","public_key_ed25519":pub_b64(approver_key)}]
    }
    policy=sign_obj(policy,policy_key)
    request={"schema_version":"1.0","request_id":"request-a","agent_id":"agent-a","task_id":"task-a",
             "action":action,"resource":"service:production" if action=="production.write" else "repo:source",
             "requested_scopes":["write:production"] if action=="production.write" else ["read:source"],
             "issued_at":now_iso(timedelta(seconds=-10)),"expires_at":now_iso(timedelta(minutes=2)),"nonce":"nonce-a"}
    request=sign_obj(request,agent_key)
    approval_doc=None
    if approval:
        approval_doc={"schema_version":"1.0","approval_id":"approval-a","request_id":request["request_id"],
            "agent_id":request["agent_id"],"action":request["action"],"resource":request["resource"],
            "requested_scopes":request["requested_scopes"],"approver_id":"human-a",
            "approved_at":now_iso(),"expires_at":now_iso(timedelta(minutes=1))}
        approval_doc=sign_obj(approval_doc,approver_key)
    policy_path=tmp_path/"policy.json"; request_path=tmp_path/"request.json"
    policy_path.write_text(json.dumps(policy)); request_path.write_text(json.dumps(request))
    key_path=tmp_path/"policy.pub"
    key_path.write_bytes(policy_key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw))
    approval_path=None
    if approval_doc:
        approval_path=tmp_path/"approval.json"; approval_path.write_text(json.dumps(approval_doc))
    return policy_path,request_path,key_path,approval_path,policy,request,agent_key

def test_signed_agent_read_request_is_allowed(tmp_path: Path):
    policy,request,key,_,_,_,_=setup(tmp_path)
    report=authorize_agent_request(policy,request,key,ledger_path=tmp_path/"ledger.sqlite3")
    assert report["decision"]=="allow"
    assert report["request_signature_valid"] is True
    assert report["authorization_enforced"] is False

def test_always_deny_action_cannot_be_overridden(tmp_path: Path):
    policy,request,key,approval,_,_,_=setup(tmp_path,action="key.export",approval=True)
    report=authorize_agent_request(policy,request,key,approval,ledger_path=tmp_path/"ledger.sqlite3")
    assert report["decision"]=="deny"
    assert any(x["code"]=="action_always_denied" for x in report["reasons"])

def test_sensitive_action_requires_separate_signed_approval(tmp_path: Path):
    policy,request,key,_,_,_,_=setup(tmp_path,action="production.write",approval=False)
    report=authorize_agent_request(policy,request,key,ledger_path=tmp_path/"ledger.sqlite3")
    assert report["decision"]=="deny"
    assert any(x["code"]=="human_approval_missing" for x in report["reasons"])

def test_sensitive_action_allowed_with_valid_distinct_approval(tmp_path: Path):
    policy,request,key,approval,_,_,_=setup(tmp_path,action="production.write",approval=True)
    report=authorize_agent_request(policy,request,key,approval,ledger_path=tmp_path/"ledger.sqlite3")
    assert report["decision"]=="allow"
    assert report["human_approval_valid"] is True

def test_tampered_request_signature_is_denied(tmp_path: Path):
    policy,request,key,_,_,doc,_=setup(tmp_path)
    doc["resource"]="service:production"
    Path(request).write_text(json.dumps(doc))
    report=authorize_agent_request(policy,request,key,ledger_path=tmp_path/"ledger.sqlite3")
    assert report["decision"]=="deny"
    assert any(x["code"]=="request_signature_invalid" for x in report["reasons"])

def test_tampered_policy_signature_is_denied(tmp_path: Path):
    policy,request,key,_,doc,_,_=setup(tmp_path)
    doc["default_decision"]="allow"
    Path(policy).write_text(json.dumps(doc))
    report=authorize_agent_request(policy,request,key,ledger_path=tmp_path/"ledger.sqlite3")
    assert report["decision"]=="deny"
    assert any(x["code"]=="policy_signature_invalid" for x in report["reasons"])

def test_scope_escalation_is_denied(tmp_path: Path):
    policy,request,key,_,_,doc,agent_key=setup(tmp_path)
    doc["requested_scopes"]=["admin"]
    doc=sign_obj(doc,agent_key)
    Path(request).write_text(json.dumps(doc))
    report=authorize_agent_request(policy,request,key,ledger_path=tmp_path/"ledger.sqlite3")
    assert report["decision"]=="deny"
    assert any(x["code"]=="scope_not_allowed" for x in report["reasons"])

def test_policy_without_baseline_denies_is_rejected(tmp_path: Path):
    policy,request,key,_,doc,_,policy_key=setup(tmp_path)
    doc["always_deny_actions"]=[]
    doc=sign_obj(doc,policy_key)
    Path(policy).write_text(json.dumps(doc))
    report=authorize_agent_request(policy,request,key,ledger_path=tmp_path/"ledger.sqlite3")
    assert report["decision"]=="deny"
    assert any(x["code"]=="baseline_deny_missing" for x in report["reasons"])

def test_sign_agent_document_writes_ed25519_signature(tmp_path: Path):
    key=Ed25519PrivateKey.generate()
    key_path=save_key(tmp_path/"signing.pem",key)
    source=tmp_path/"unsigned.json"; source.write_text(json.dumps({"schema_version":"1.0","request_id":"r"}))
    output=tmp_path/"signed.json"
    result=sign_agent_document(source,key_path,output)
    signed=json.loads(output.read_text())
    assert result["signed"] is True
    assert signed["signature"]["algorithm"]=="Ed25519"
    key.public_key().verify(base64.b64decode(signed["signature"]["value"]),canonical(signed))


def test_export_agent_public_key_returns_raw_public_key_base64(tmp_path: Path):
    key=Ed25519PrivateKey.generate()
    key_path=save_key(tmp_path/"agent.pem",key)
    result=__import__("hcrk.agent_policy",fromlist=["export_agent_public_key"]).export_agent_public_key(key_path)
    raw=base64.b64decode(result["public_key_ed25519"])
    expected=key.public_key().public_bytes(serialization.Encoding.Raw,serialization.PublicFormat.Raw)
    assert raw==expected


def test_replayed_allowed_request_is_denied(tmp_path: Path):
    policy,request,key,_,_,_,_=setup(tmp_path)
    ledger=tmp_path/"ledger.sqlite3"
    first=authorize_agent_request(policy,request,key,ledger_path=ledger)
    second=authorize_agent_request(policy,request,key,ledger_path=ledger)
    assert first["decision"]=="allow"
    assert second["decision"]=="deny"
    assert any(x["code"]=="nonce_replay_detected" for x in second["reasons"])

def test_authorization_ledger_hash_chain_verifies(tmp_path: Path):
    from hcrk.agent_policy import verify_authorization_ledger
    policy,request,key,_,_,_,_=setup(tmp_path)
    ledger=tmp_path/"ledger.sqlite3"
    authorize_agent_request(policy,request,key,ledger_path=ledger)
    report=verify_authorization_ledger(ledger)
    assert report["validation"]["valid"] is True
    assert report["validation"]["events"]==1

def test_authorization_ledger_detects_event_tampering(tmp_path: Path):
    import sqlite3
    from hcrk.agent_policy import verify_authorization_ledger
    policy,request,key,_,_,_,_=setup(tmp_path)
    ledger=tmp_path/"ledger.sqlite3"
    authorize_agent_request(policy,request,key,ledger_path=ledger)
    conn=sqlite3.connect(ledger)
    conn.execute("UPDATE authorization_events SET event_json='{}' WHERE sequence=1")
    conn.commit(); conn.close()
    report=verify_authorization_ledger(ledger)
    assert report["validation"]["valid"] is False
    assert any(x["code"]=="event_hash_mismatch" for x in report["findings"])

def test_authorization_denied_without_ledger(tmp_path: Path):
    policy,request,key,_,_,_,_=setup(tmp_path)
    report=authorize_agent_request(policy,request,key)
    assert report["decision"]=="deny"
    assert any(x["code"]=="ledger_required" for x in report["reasons"])

def test_denied_request_is_still_audited(tmp_path: Path):
    from hcrk.agent_policy import verify_authorization_ledger
    policy,request,key,approval,_,_,_=setup(tmp_path,action="key.export",approval=True)
    ledger=tmp_path/"ledger.sqlite3"
    report=authorize_agent_request(policy,request,key,approval,ledger_path=ledger)
    assert report["decision"]=="deny"
    verified=verify_authorization_ledger(ledger)
    assert verified["validation"]["valid"] is True
    assert verified["validation"]["events"]==1
