# Capability Status

Last updated: 2026-12-04

| Capability | Status | Notes |
|---|---|---|
| Local source/configuration text scan | Implemented, initial | Regex plus Python AST import/call discovery; deterministic triage bands; bounded files and secret-file exclusions |
| JSON source discovery report | Implemented, initial | Schema 1.0; review excerpts before sharing |
| CycloneDX 1.7 CBOM export | Implemented, initial | Recognized static references mapped to algorithm/protocol/certificate assets; unmapped count and provenance properties included |
| Explicit single TLS endpoint observation | Implemented, initial | Platform trust and local Python/OpenSSL; one negotiated connection |
| TLS 1.2/1.3 version matrix | Implemented, initial | Independent constrained handshakes; named group and hybrid KEX remain unknown through Python ssl API |
| SSH KEXINIT advertisement probe | Implemented, initial | Parses pre-auth server algorithm lists; heuristic PQ/hybrid name matches; no key exchange or host-key verification |
| Offline dependency manifest inventory | Implemented, initial | Python project/requirements, npm package.json, Rust Cargo.toml, Go go.mod; no registry access or CVE verdicts |
| X.509 certificate metadata inventory | Implemented, initial | Optional cryptography parser; PEM/DER metadata only; no private-key parsing or chain validation |
| General NIST PQC planning profile | Draft guidance, validator implemented | Family-level checks only; not an approved operational policy |
| CNSA 2.0 reference profile | Draft reference, strict validator implemented | Enforces declared ML-KEM-1024, ML-DSA-87, AES-256, SHA-384/512, LMS/XMSS reference list; not deployment authorization |
| CycloneDX 1.7 CBOM export | Implemented, initial | Converts heuristic algorithm/protocol references; preserves unmapped references as metadata; no runtime-use proof |

| Asset inventory normalization | Local record validator implemented, initial | Validates normalized records and duplicate IDs; no enterprise-wide connectors or discovery engine |
| CA, PKI, and trust-store inventory | Design only | No CA inventory or trust-store collector |
| Firmware/hardware root-of-trust assessment | Evidence-record validator implemented, initial | Validates declared signing schemes, LMS/XMSS/FIPS references, root type, attestation and verification evidence; no device collector or cryptographic chain verifier |
| Vendor readiness | Local evidence validator implemented, initial | Validates evidence types, hashed test references, duplicate product identity; no vendor database or external claim verification |
| Non-upgradable system register | Remediation exception validator implemented, initial | Validates authority, review date, controls and evidence; no risk acceptance engine |
| Migration planning and approvals | Transition-state and migration-plan validators implemented, initial | Explicit CNSA 1.0 interim states plus approval, rollback and independent-verification gates; no execution engine |
| Key wrapping and data re-encryption | Not implemented | No cryptographic execution adapter |
| Independent verification engine | Design only | No independent migration verifier |
| Agent identity and scoped authorization | Signed decision evaluator and local ledger implemented, initial | Ed25519 signatures, default-deny scopes, human approval, SQLite nonce replay protection and hash-chained audit; no execution boundary or distributed registry |
| Offline installation bundle | Builder/verifier implemented, initial | CI builds wheel/sdist, verifies checksums, and installs core wheel offline on Python 3.11-3.13; optional PKI wheelhouse remains platform-specific; unsigned |
| Signed release provenance | Policy documented | No signed release or attestation exists |
| Global operations | Guidance documented | Windows/macOS runtime validation remains pending |
| CI reliability controls | Implemented | SHA-256 checkout, path filters, concurrency cancellation, Python matrix |

"Implemented, initial" does not mean production-ready. Schema and design artifacts do not count as implementation. Production use requires supported-platform testing, security review, documented limitations, and release evidence.
