"""Read-only inventory of the Python-visible operating-system trust store."""
from __future__ import annotations
import platform
import ssl
from collections import defaultdict
from typing import Any

def _cryptography():
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes
    except ImportError as exc:
        raise RuntimeError("Install trust-store certificate parsing with: python -m pip install 'hcrk[pki]'") from exc
    return x509, hashes

def _metadata(der: bytes, store: str, trust: Any) -> dict:
    x509, hashes = _cryptography()
    cert=x509.load_der_x509_certificate(der)
    public=cert.public_key()
    try: sig_hash=cert.signature_hash_algorithm.name
    except Exception: sig_hash=None
    try:
        constraints=cert.extensions.get_extension_for_class(x509.BasicConstraints).value
        is_ca,path_length=constraints.ca,constraints.path_length
    except x509.ExtensionNotFound:
        is_ca,path_length=None,None
    try:
        san=cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        dns=sorted(set(san.get_values_for_type(x509.DNSName)))
    except x509.ExtensionNotFound:
        dns=[]
    if isinstance(trust,(list,set,tuple)):
        trust_value=sorted(str(x) for x in trust)
    elif isinstance(trust,bool) or trust is None:
        trust_value=trust
    else:
        trust_value=str(trust)
    return {
        "sha256_fingerprint":cert.fingerprint(hashes.SHA256()).hex(),
        "serial_number_hex":format(cert.serial_number,"X"),
        "subject":cert.subject.rfc4514_string(),
        "issuer":cert.issuer.rfc4514_string(),
        "not_before":cert.not_valid_before_utc.isoformat(),
        "not_after":cert.not_valid_after_utc.isoformat(),
        "public_key_type":type(public).__name__,
        "public_key_size_bits":getattr(public,"key_size",None),
        "public_key_curve":getattr(getattr(public,"curve",None),"name",None),
        "signature_algorithm_oid":cert.signature_algorithm_oid.dotted_string,
        "signature_hash_algorithm":sig_hash,
        "is_ca":is_ca,
        "path_length":path_length,
        "dns_subject_alternative_names":dns,
        "stores":[store],
        "windows_trust_usage":trust_value
    }

def inventory_system_trust_store() -> dict:
    _cryptography()
    system=platform.system()
    records={}
    errors=[]
    seen=unsupported=0
    source=""
    verify_paths={}
    if system=="Windows" and hasattr(ssl,"enum_certificates"):
        source="Windows certificate stores exposed through Python ssl"
        for store in ("ROOT","CA"):
            try:
                entries=ssl.enum_certificates(store)
            except (OSError,PermissionError) as exc:
                errors.append({"store":store,"error":type(exc).__name__})
                continue
            for der,encoding,trust in entries:
                seen+=1
                if encoding!="x509_asn":
                    unsupported+=1
                    continue
                try:
                    item=_metadata(der,store,trust)
                    fingerprint=item["sha256_fingerprint"]
                    if fingerprint in records:
                        records[fingerprint]["stores"].append(store)
                    else:
                        records[fingerprint]=item
                except (ValueError,TypeError) as exc:
                    errors.append({"store":store,"error":type(exc).__name__})
    else:
        source="Python/OpenSSL default verification context"
        try:
            context=ssl.create_default_context()
            certs=context.get_ca_certs(binary_form=True)
            seen=len(certs)
            for der in certs:
                try:
                    item=_metadata(der,"default-context",None)
                    fingerprint=item["sha256_fingerprint"]
                    if fingerprint in records:
                        records[fingerprint]["stores"].append("default-context")
                    else:
                        records[fingerprint]=item
                except (ValueError,TypeError) as exc:
                    errors.append({"store":"default-context","error":type(exc).__name__})
        except (OSError,ssl.SSLError) as exc:
            errors.append({"store":"default-context","error":type(exc).__name__})
    try:
        paths=ssl.get_default_verify_paths()
        verify_paths={name:getattr(paths,name,None) for name in
                      ("cafile","capath","openssl_cafile_env","openssl_cafile","openssl_capath_env","openssl_capath")}
    except Exception:
        verify_paths={}
    certificates=sorted(records.values(),key=lambda x:x["sha256_fingerprint"])
    for item in certificates:
        item["stores"]=sorted(set(item["stores"]))
    return {
        "schema_version":"1.0",
        "tool":{"name":"HCRK","component":"system-trust-store-inventory"},
        "inventory":{"mode":"read-only","platform":system,"store_source":source,
                     "entries_seen":seen,"certificates_found":len(certificates),
                     "duplicates_collapsed":max(0,seen-unsupported-len(certificates)),
                     "unsupported_encodings":unsupported,"errors":len(errors)},
        "python_ssl_default_paths":verify_paths,
        "certificates":certificates,
        "errors":errors,
        "limitations":[
            "This inventories certificates exposed by the current Python SSL trust context or Windows ROOT/CA stores; it does not enumerate every application-specific trust store.",
            "On macOS, Python/OpenSSL trust paths may not represent all Keychain trust settings or per-certificate user overrides.",
            "Certificate metadata is parsed, but chain building, revocation checking, trust-policy evaluation, and live service usage are not performed.",
            "Private keys and personal certificate stores are not read.",
            "A certificate appearing in a trust store is not proof that every application trusts it."
        ]
    }
