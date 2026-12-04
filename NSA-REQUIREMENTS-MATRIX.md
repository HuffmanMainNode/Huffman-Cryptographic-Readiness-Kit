# NSA Post-Quantum Transition Requirements Matrix

**Purpose:** translate the publicly described NSA transition actions into traceable HCRK work items. This is an engineering mapping, not an NSA checklist approval or certification.

**Source basis:** NSA Cybersecurity Advisory PP-26-4956, *Immediate Actions to Push Toward Post-Quantum* (December 2026), and the December 2, 2026 joint statement from ONCD, NSA, and CISA. Verify the current official source document and revision before treating this mapping as a procurement or compliance artifact.

| Source workstream | HCRK response | Evidence expected | Status |
|---|---|---|---|
| 1. Inventory cryptography across internet-facing and internal systems | Build a discovery and inventory engine covering TLS, IPsec, SSH, PKI, certificates, code signing, Wi-Fi, identity credentials, libraries, products, and operational algorithm use | Machine-readable inventory; asset owner; product/model/patch; algorithm and protocol; confidence and discovery method | Planned |
| Prioritize long-lived sensitive data, mission-critical, internet-facing, and widely depended-on systems | Risk scoring with transparent factors and human-adjustable policy | Prioritized register; rationale; data lifetime; criticality; dependencies | Planned |
| 2. Move eligible TLS services toward TLS 1.3 and approved profiles; enable PQC/hybrid key exchange where available | TLS assessment and configuration guidance; protocol/profile validation; explicit exception tracking | Before/after configuration; negotiated protocol and key exchange; test output; exception record | Planned |
| Remove weak curves and deprecated Diffie-Hellman groups; document services that cannot be upgraded | Configuration checks and non-upgradable service register | Finding, affected endpoint, evidence, remediation or compensating control | Planned |
| 3. Establish PQC-capable certificate authorities and roots of trust | CA, PKI, trust-root, and vendor readiness assessment | CA inventory; algorithm/certificate capability; provider statement; migration plan | Planned |
| 4. Replace/reconfigure certificates, PKI, identity credentials, and code signing | Certificate-chain and signing inventory; controlled reissue/re-sign workflow specification | Certificate and trust-chain manifest; signer identity; verification result; retirement approval | Planned |
| 5. Upgrade software and firmware to support PQC; test before production | Software/firmware readiness register; vendor evidence; test gates; signed update provenance | Version and vendor evidence; test results; approved profile; deployment record | Planned |
| Prioritize widely used, internet-facing, and shared infrastructure | Risk prioritization and dependency graph | Priority rationale and dependency mapping | Planned |
| 6. Triage non-upgradable systems and detect weak cryptography in live traffic | Exception and POA&M workflow; segmentation/restriction recommendations; passive detection integration points | Product, affected algorithm, criticality, proposed path, compensating control, monitoring evidence | Planned |
| CNSA 2.0 profile where applicable | Separate CNSA 2.0 policy profile; prevent accidental use as a universal default | Explicit profile selection and policy decision record | Planned |

## Profile boundary

The advisory's CNSA 2.0 references include AES-256, ML-KEM-1024 (FIPS 203), ML-DSA-87 (FIPS 204), SHA-384 or SHA-512, and specified firmware/software-signing guidance such as LMS/XMSS where applicable. These requirements are scoped to the relevant NSS context. HCRK must not silently impose CNSA 2.0 on all users.

General NIST PQC adoption and enterprise policy require a separate profile based on applicable standards, risk, interoperability, and deployment context.

## Verification rule

A row becomes **implemented** only when code or an operational procedure exists. It becomes **tested** only when repeatable test evidence exists. It becomes **verified** only when the stated independent verification method has been executed and its evidence retained. Documentation alone does not satisfy implementation status.

## Source references

- NSA, *Immediate Actions to Push Toward Post-Quantum*, Cybersecurity Advisory PP-26-4956, Version 1.0, December 2026.
- NSA, ONCD, and CISA, *Joint Statement on Recent Advances in Cryptographic and AI Research*, December 2, 2026: https://www.nsa.gov/Press-Room/Press-Releases-Statements/Press-Release-View/Article/4662453/joint-statement-from-oncd-nsa-and-cisa-on-recent-advances-in-cryptographic-and/
- NIST FIPS 203: https://csrc.nist.gov/pubs/fips/203/final
- NIST FIPS 204: https://csrc.nist.gov/pubs/fips/204/final
- NIST FIPS 205: https://csrc.nist.gov/pubs/fips/205/final
