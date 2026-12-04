# Capability Status

Last updated: 2026-12-04

| Capability | Status | Notes |
|---|---|---|
| Local source/configuration text scan | Implemented, initial | Heuristic patterns; file size/count bounds; common secret-file exclusions |
| JSON source discovery report | Implemented, initial | Schema 1.0; review excerpts before sharing |
| Explicit single TLS endpoint observation | Implemented, initial | Platform trust and local Python/OpenSSL; one negotiated connection |
| Offline dependency manifest inventory | Implemented, initial | Python project/requirements, npm package.json, Rust Cargo.toml, Go go.mod; no registry access or CVE verdicts |
| General NIST PQC planning profile | Draft schema | Not an approved operational policy |
| CNSA 2.0 reference profile | Draft schema | Scoped reference only; not deployment authorization |
| Asset inventory normalization | Planned | No enterprise-wide connectors |
| Certificate and PKI discovery | Planned | Not implemented |
| Firmware/hardware root-of-trust assessment | Planned | Not implemented |
| Vendor readiness database | Planned | No vendor claims inferred |
| Migration planning and approvals | Planned | No production change execution |
| Key wrapping and data re-encryption | Not implemented | Requires provider selection, external review, recovery design, and tests |
| Independent verification engine | Planned | No independent migration verifier |
| Agent identity and scoped authorization | Specified conceptually | No enforcement engine |
| Offline installation bundle | Planned | Source installation supported |
| Signed release provenance | Planned | No signed release exists |

"Implemented, initial" does not mean production-ready. Production use requires supported-platform testing, security review, documented limitations, and release evidence.
