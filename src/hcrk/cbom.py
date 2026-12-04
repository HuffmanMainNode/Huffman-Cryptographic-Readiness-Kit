"""CycloneDX 1.7 CBOM export from HCRK static source-discovery findings.

Only recognized algorithm, protocol, and certificate references are mapped.
The exporter does not infer runtime use, cryptographic configuration, or
negotiated algorithms from static text matches.
"""
from __future__ import annotations
import hashlib
import re
import uuid
from datetime import datetime, timezone
from typing import Any

def _api_category(symbol: str) -> str | None:
    value = symbol.lower()
    if any(x in value for x in ("hashlib.sha1","hashlib.md5")): return "SHA-1" if "sha1" in value else "MD5"
    if any(x in value for x in ("hashlib.sha224","hashlib.sha256","hashlib.sha384","hashlib.sha512")): return "SHA-2"
    if any(x in value for x in ("hashlib.sha3_224","hashlib.sha3_256","hashlib.sha3_384","hashlib.sha3_512")): return "SHA-3"
    if "asymmetric.rsa" in value or value.endswith(".rsa"): return "RSA"
    if "ecdsa" in value: return "ECDSA"
    if "ecdh" in value: return "ECDH"
    if ".aes" in value or value.endswith(".aes"): return "AES"
    if value.startswith("ssl.") or ".ssl." in value: return "TLS"
    if "paramiko" in value: return "SSH"
    if "x509" in value: return "X.509"
    return None

def _algorithm(category: str, evidence: str) -> tuple[str, dict] | None:
    text = evidence or ""
    props: dict[str, Any] = {}
    name = category
    if category == "Python crypto API":
        return None
    if category == "ML-KEM":
        match = re.search(r"ML[-_]KEM[-_ ]?(512|768|1024)",text,re.I)
        alias = re.search(r"Kyber(512|768|1024)",text,re.I)
        props["primitive"]="kem"
        if match:
            parameter=match.group(1); name=f"ML-KEM-{parameter}"
            props.update({"algorithmFamily":"ML-KEM","parameterSetIdentifier":parameter,
                          "nistQuantumSecurityLevel":{"512":1,"768":3,"1024":5}[parameter]})
        elif alias:
            name=f"Kyber{alias.group(1)}"
            props["parameterSetIdentifier"]=name
        return name,props
    if category == "ML-DSA":
        match = re.search(r"ML[-_]DSA[-_ ]?(44|65|87)",text,re.I)
        alias = re.search(r"Dilithium(2|3|5)",text,re.I)
        props["primitive"]="signature"
        if match:
            parameter=match.group(1); name=f"ML-DSA-{parameter}"
            props.update({"algorithmFamily":"ML-DSA","parameterSetIdentifier":parameter,
                          "nistQuantumSecurityLevel":{"44":2,"65":3,"87":5}[parameter]})
        elif alias:
            name=f"Dilithium{alias.group(1)}"; props["parameterSetIdentifier"]=name
        return name,props
    if category == "SLH-DSA":
        match = re.search(r"SLH[-_]DSA[-_]?(?:SHA2|SHAKE)?[-_ ]?(128|192|256)([sf])?",text,re.I)
        alias = re.search(r"SPHINCS\+?",text,re.I)
        props["primitive"]="signature"
        if match:
            parameter=match.group(1)+(match.group(2) or "")
            name=f"SLH-DSA-{parameter}"
            props.update({"algorithmFamily":"SLH-DSA","parameterSetIdentifier":parameter,
                          "nistQuantumSecurityLevel":{"128":1,"192":3,"256":5}[match.group(1)]})
        elif alias:
            name="SPHINCS+"
        return name,props
    if category == "RSA":
        bits=re.search(r"RSA[-_ ]?(1024|2048|3072|4096)",text,re.I)
        if bits: name=f"RSA-{bits.group(1)}"; props["parameterSetIdentifier"]=bits.group(1)
        if re.search(r"OAEP",text,re.I): props["algorithmFamily"]="RSAES-OAEP"; props["primitive"]="pke"
        elif re.search(r"PSS",text,re.I): props["algorithmFamily"]="RSASSA-PSS"; props["primitive"]="signature"
        else: props["primitive"]="unknown"
        return name,props
    if category == "ECDSA": props.update({"algorithmFamily":"ECDSA","primitive":"signature"}); return name,props
    if category == "ECDH": props.update({"algorithmFamily":"ECDH","primitive":"key-agree"}); return name,props
    if category == "Diffie-Hellman": props.update({"algorithmFamily":"FFDH","primitive":"key-agree"}); return name,props
    if category == "AES":
        bits=re.search(r"AES[-_ ]?(128|192|256)",text,re.I)
        mode=re.search(r"\b(GCM|CBC|CTR|XTS)\b",text,re.I)
        if bits: name=f"AES-{bits.group(1)}"; props["parameterSetIdentifier"]=bits.group(1)
        if mode: name += f"-{mode.group(1).upper()}"
        props.update({"algorithmFamily":"AES","primitive":"ae" if mode and mode.group(1).upper()=="GCM" else "block-cipher"})
        return name,props
    if category in {"3DES","DES"}:
        props.update({"algorithmFamily":category,"primitive":"block-cipher"}); return name,props
    if category in {"SHA-1","MD5"}:
        props.update({"algorithmFamily":category,"primitive":"hash"}); return name,props
    if category in {"SHA-2","SHA-3"}:
        family=category
        match=re.search(r"SHA[-_ ]?(?:3[-_ ]?)?(224|256|384|512)",text,re.I)
        if match:
            parameter=match.group(1); name=("SHA3-" if family=="SHA-3" else "SHA-")+parameter
            props["parameterSetIdentifier"]=parameter
        props.update({"algorithmFamily":family,"primitive":"hash"})
        return name,props
    return None

def _protocol(category: str, evidence: str) -> tuple[str,dict] | None:
    text=evidence or ""
    if category=="TLS":
        match=re.search(r"TLSv?1\.([0-3])",text,re.I)
        version="1."+match.group(1) if match else "unknown"
        return "TLS "+version,{"type":"tls","version":version}
    if category=="SSL":
        match=re.search(r"SSLv?([23])",text,re.I)
        version="SSLv"+match.group(1) if match else "unknown"
        return "SSL "+version,{"type":"other","version":version}
    if category=="SSH":
        match=re.search(r"SSH-([0-9]+\.[0-9]+)",text,re.I)
        version=match.group(1) if match else "unknown"
        return "SSH "+version,{"type":"ssh","version":version}
    if category=="IPsec":
        ike=re.search(r"IKEv?([12])",text,re.I)
        return ("IKE "+ike.group(1),{"type":"ike","version":ike.group(1)}) if ike else ("IPsec",{"type":"ipsec","version":"unknown"})
    return None

def _property(name: str, value: Any) -> dict:
    return {"name":name,"value":str(value)}

def export_cbom(scan_report: dict, *, project_name: str = "source-tree",
                project_version: str = "unknown") -> dict:
    findings=scan_report.get("findings",[])
    if not isinstance(findings,list):
        raise ValueError("Scan report findings must be an array")
    components=[]
    unmapped=0
    for finding in findings:
        if not isinstance(finding,dict):
            unmapped+=1; continue
        category=finding.get("category")
        evidence=finding.get("evidence","")
        if not isinstance(category,str) or not isinstance(evidence,str):
            unmapped+=1; continue
        if category=="Python crypto API":
            symbol=finding.get("api_symbol")
            category=_api_category(symbol) if isinstance(symbol,str) else None
            if category is None:
                unmapped+=1; continue
        mapped=_algorithm(category,evidence)
        if mapped:
            name,algorithm_props=mapped
            crypto={"assetType":"algorithm","algorithmProperties":algorithm_props}
        else:
            protocol=_protocol(category,evidence)
            if protocol:
                name,protocol_props=protocol
                crypto={"assetType":"protocol","protocolProperties":protocol_props}
            elif category=="X.509":
                name="X.509 certificate reference"
                crypto={"assetType":"certificate","certificateProperties":{"certificateFormat":"X.509"}}
            else:
                unmapped+=1; continue
        path=finding.get("path","unknown")
        line=finding.get("line",0)
        file_hash=finding.get("file_sha256","")
        api_symbol=finding.get("api_symbol")
        identity="|".join((str(path),str(line),category,str(api_symbol or ""),str(file_hash),name))
        ref="hcrk:crypto:"+hashlib.sha256(identity.encode("utf-8")).hexdigest()[:32]
        props=[
            _property("hcrk:source:path",path),
            _property("hcrk:source:line",line),
            _property("hcrk:source:confidence",finding.get("confidence","unknown")),
            _property("hcrk:source:triage-score",finding.get("triage_score","unknown")),
            _property("hcrk:source:triage-band",finding.get("triage_band","unknown")),
        ]
        if isinstance(file_hash,str) and file_hash:
            props.append(_property("hcrk:source:file-sha256",file_hash))
        if isinstance(api_symbol,str):
            props.append(_property("hcrk:source:api-symbol",api_symbol))
        component={"type":"cryptographic-asset","name":name,"bom-ref":ref,
                   "description":"Static source reference; runtime use and configuration are not established.",
                   "cryptoProperties":crypto,"properties":props}
        components.append(component)
    scan=scan_report.get("scan",{})
    metadata={
        "timestamp":datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00","Z"),
        "lifecycles":[{"phase":"pre-build","name":"HCRK static source discovery",
                       "description":"Read-only source scan; this is not runtime or network discovery."}],
        "component":{"type":"application","name":project_name,"version":project_version}
    }
    root_properties=[
        _property("hcrk:scan:mode",scan.get("mode","unknown")),
        _property("hcrk:scan:files-scanned",scan.get("files_scanned",0)),
        _property("hcrk:scan:truncated",scan.get("truncated",False)),
        _property("hcrk:scan:unmapped-findings",unmapped),
    ]
    return {"bomFormat":"CycloneDX","specVersion":"1.7","serialNumber":"urn:uuid:"+str(uuid.uuid4()),
            "version":1,"metadata":metadata,"components":components,"properties":root_properties,
            "hcrk": {"schema_version":"1.0","source_scan_schema":scan_report.get("schema_version","unknown"),
                     "findings_total":len(findings),"cbom_components_emitted":len(components),
                     "unmapped_findings":unmapped,
                     "limitations":["Static regex/AST references do not prove runtime use, configuration, reachability, or successful negotiation.",
                                    "Unmapped scanner findings are counted but not converted into cryptographic assets.",
                                    "Source excerpts and private key material are not copied into the CBOM.",
                                    "The output is a CycloneDX 1.7 CBOM profile, not an independently validated full-schema assertion."]}}
