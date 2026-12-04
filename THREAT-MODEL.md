# HCRK Threat Model

## Assets to protect

- Production private keys, seed material, HSM credentials, and recovery material.
- Plaintext and ciphertext, especially long-lived sensitive information.
- Certificate authorities, trust anchors, code-signing identities, and firmware update chains.
- Inventory and dependency data that could reveal infrastructure.
- Migration plans, authorization records, audit logs, and verification evidence.
- The integrity of HCRK binaries, dependencies, configuration, and release artifacts.

## Adversaries and failure sources

- External attackers, including attackers using AI-assisted reconnaissance or exploit development.
- Malicious or compromised software suppliers and dependencies.
- Malicious insiders or compromised operator accounts.
- Compromised or misconfigured AI agents and orchestration systems.
- Prompt injection and malicious instructions embedded in repositories, documents, logs, or scan results.
- Cryptographic downgrade, protocol confusion, key substitution, nonce reuse, and implementation defects.
- Power loss, interrupted migration, unavailable vendors, unsupported hardware, and operator error.

## Principal threats and required controls

| Threat | Required control |
|---|---|
| Harvest-now/decrypt-later exposure | Identify sensitive data lifetime and prioritize vulnerable key-establishment paths |
| Cryptographic inventory gaps | Multiple discovery methods; confidence and coverage reporting; explicit unknowns |
| Downgrade or fallback | Versioned policy profiles; reject unauthorized downgrade; log exceptions |
| Key exposure | Provider boundary; least privilege; no key material in logs, snapshots, or AI context |
| Unsafe re-encryption | Authenticated encryption; key separation; nonce discipline; staged verification; rollback and recovery |
| Certificate or signer compromise | Trust-chain inventory; controlled reissue; signed provenance; independent validation |
| Malicious firmware/software update | Vendor provenance; signature verification; staged deployment; recovery path |
| AI prompt injection | Treat all retrieved content as untrusted data; separate instructions from data; constrained tools |
| Agent privilege escalation | Explicit identity, scoped authorization, deny-by-default permissions, human approval for high-impact actions |
| False completion claims | Machine-readable test evidence; independent verifier; status tied to evidence |
| Tampering with audit evidence | Append-only or tamper-evident records; signed manifests; independent custody where feasible |
| Unsupported legacy systems | Risk register, isolation/segmentation, traffic monitoring, replacement or retirement plan |

## AI-resilience model

HCRK does not attempt to make systems immune to AI. It aims to limit the authority and blast radius of automated systems.

AI may assist with research, classification, code proposals, and report drafting. AI output is untrusted until validated. An agent must not authorize its own changes, grant itself access, handle production secrets, disable audit, or certify its own success. High-impact actions require a policy decision and human authorization, followed by independent deterministic verification.

## Assumptions and limitations

- No inventory can prove the absence of undiscovered cryptographic use. Coverage and uncertainty must be reported.
- No algorithm choice removes the need for secure implementation, key management, endpoint security, and operational controls.
- PQC migration does not prevent all AI-assisted attacks, side channels, supply-chain compromise, credential theft, or implementation vulnerabilities.
- CNSA 2.0 is applied only where its scope requires it.
- This threat model is preliminary and must be updated through implementation review, external security review, and observed test results.
