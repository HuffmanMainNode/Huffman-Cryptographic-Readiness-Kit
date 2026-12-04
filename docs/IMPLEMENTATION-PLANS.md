# Implementation Plans for Remaining Capabilities

Status: implementation plans for remaining capabilities. Existing initial implementations are marked explicitly below; this document does not claim production readiness.

The first release is a local-first discovery and planning tool. Production migration and cryptographic operations are separate, later capabilities requiring independent review.

## 1. Asset and cryptographic inventory

**Current implementation:** bounded regex/Python-AST discovery, CycloneDX 1.7 CBOM export, offline dependency-manifest inventory, and a local asset-record validator exist. These are initial local tools, not enterprise-wide or dynamic asset discovery.

**Goal:** Normalize assets and cryptographic uses from local files, operating-system inventories, cloud exports supplied by the operator, network observations, and vendor records.

**Design:**
- Import only operator-selected files or explicitly authorized endpoints.
- Normalize assets to stable local IDs; never use hostname alone as a global identity.
- Record owner, environment, criticality, internet exposure, data sensitivity, data retention/lifetime, product, version, patch level, and evidence source.
- Record each cryptographic use separately: protocol, purpose, algorithm, parameter set, key size, certificate/signature role, implementation/provider, configuration source, and confidence.
- Preserve provenance and original values. Mark unknown values as unknown, not inferred.

**Acceptance:** deterministic JSON schema validation; duplicate handling; provenance; no network access in offline mode; tests for missing, malformed, and conflicting records.

## 2. TLS and protocol assessment

**Current implementation:** single-endpoint TLS observation, constrained TLS 1.2/1.3 probes, and pre-auth SSH KEXINIT inspection exist. Negotiated hybrid key exchange and named-group reporting remain unavailable through the current standard-library TLS interface.

**Goal:** Determine observed TLS versions, negotiated cipher suite, peer certificate chain, certificate validity, and whether an approved hybrid/PQC key exchange is actually negotiated.

**Design:**
- Keep a single-endpoint probe separate from a full authorized assessment.
- Record local TLS library and version because capabilities depend on the client stack.
- Distinguish advertised support from negotiated use.
- Do not infer hybrid/PQC support from a TLS version or cipher suite name alone.
- Support offline import of externally collected scan results.

**Acceptance:** repeatable test server fixtures; hostname verification; trust-chain handling; explicit timeout and scope; protocol negotiation evidence; negative tests for unsupported providers.

## 3. Certificate, CA, PKI, and trust-root inventory

**Current implementation:** PEM/DER X.509 metadata inventory exists as an optional-parser feature. It does not validate chains, enumerate OS trust stores, or inspect CA infrastructure.

**Goal:** Inventory certificates and trust stores without exposing private key material.

**Design:**
- Parse certificate metadata only: subject, issuer, serial number, validity, public-key algorithm and parameters, signature algorithm, SANs, key usage, extended key usage, fingerprint, and chain relationship.
- Never read or export private key files. Treat PKCS#12/JKS containers as sensitive and do not attempt extraction in the initial release.
- [x] Initial PEM/DER certificate metadata inventory through the separately declared optional `cryptography` extra. No custom X.509 parser.
- [x] Add an initial read-only system trust-store inventory for Python/OpenSSL default stores and Windows ROOT/CA stores. This is not full OS/application trust-store coverage.
- [ ] Extend to validated chain building, complete trust-store sources, revocation status, and CA inventory through vetted interfaces. No custom X.509 parser.
- Distinguish a certificate file from an installed trust anchor and from a live service certificate.
- Record trust-store source, OS, store scope, retrieval method, and timestamp.

**Acceptance:** fixture certificates with known metadata; invalid and expired certificate tests; no private-key parsing; explicit parser dependency and license review.

## 4. Software, firmware, and hardware roots of trust

**Current implementation:** an evidence-record validator checks firmware signing, LMS/XMSS and FIPS references, secure-boot declarations, and hardware-root metadata. It does not collect device state or cryptographically verify firmware.

**Goal:** Build a hardware and firmware readiness register that identifies updateability and vendor evidence.

**Design:**
- [x] Add an initial firmware and hardware-root evidence-record validator, including LMS/XMSS and FIPS standard-reference checks. This does not collect device data or verify signatures.
- Import SBOMs, device inventories, firmware manifests, secure-boot configuration exports, TPM/secure-element inventories, and vendor product advisories.
- Record manufacturer, exact model, hardware revision, firmware version, boot chain, signing algorithm, update mechanism, support status, replacement lead time, and evidence.
- Never claim that a device has a PQC-capable root of trust from its model name alone.
- Separate software-updatable, firmware-updatable, field-serviceable, and immutable hardware.
- Require a vendor statement or measured evidence for every readiness assertion.

**Acceptance:** vendor-neutral import schema; evidence attachment references; unknown-state handling; test fixtures for upgradeable, unsupported, and unknown devices.

## 5. Vendor readiness and procurement

**Current implementation:** a local vendor-evidence validator exists. No vendor database or external claim-verification service exists.

**Goal:** Let organizations request consistent evidence from vendors.

**Required vendor evidence:**
- supported NIST PQC standards and exact parameter sets;
- supported protocol and certificate formats;
- product/firmware versions and availability dates;
- cryptographic module validation status and certificate reference, where applicable;
- crypto-agility and rollback behavior;
- hardware resource impact;
- end-of-support date and replacement path;
- test evidence and signed release provenance.

**Acceptance:** machine-readable questionnaire and response schema; no vendor score without evidence; stale and unverified claims clearly marked.

## 6. Non-upgradable systems and remediation exceptions

**Current implementation:** a remediation-exception validator checks required ownership, review, controls, and evidence fields. It does not accept risk or enforce remediation.

**Goal:** Track systems that cannot meet a selected profile.

**Required fields:** asset ID, affected cryptographic use, algorithm, data lifetime, criticality, exposure, vendor support response, reason upgrade is blocked, compensating controls, owner, review date, target retirement date, and residual-risk acceptance authority.

**Acceptance:** exception records require an owner and review date; overdue exceptions are reported; no automated acceptance of risk.

## 7. Migration planning and controlled execution

**Current implementation:** transition-state and migration-plan validators exist, including CNSA 1.0 interim states and approval/rollback/verification fields. No migration execution engine exists.

**Goal:** Generate plans before any cryptographic change is attempted.

**Migration modes:** protocol migration, certificate replacement, signing-key transition, key re-wrapping, and full data re-encryption. These are distinct operations and must not be conflated.

**Mandatory gates:**
1. Identify the exact data, services, keys, certificates, and dependencies.
2. Confirm approved algorithm, implementation, parameter set, and provider.
3. Define key separation, nonce strategy, metadata authentication, and access controls.
4. Test compatibility and performance in a representative environment.
5. Back up recoverable state and test restoration.
6. Obtain independent approval for production changes.
7. Perform staged rollout with rollback conditions.
8. Verify new ciphertext/signatures/chains before retiring old keys or trust anchors.
9. Record evidence and residual risks.

**Boundary:** HCRK will not invent cryptographic primitives. Any future encryption or key-management adapter must use vetted libraries and documented validated configurations. No destructive migration command is part of the discovery release.

## 8. Independent verification and audit

**Current implementation:** offline bundle integrity verification and a local agent-authorization audit ledger exist. Neither is an independent verifier of cryptographic migration outcomes.

**Goal:** Ensure an operator or agent cannot self-certify its own work.

**Design:**
- Separate planner, executor, verifier, and approver roles.
- Verifier reads expected policy and evidence independently from executor status.
- Bind reports to repository version, tool version, configuration hash, and evidence hashes.
- Record failed checks and partial completion explicitly.
- Require a human approval for high-impact changes, key retirement, trust-anchor removal, or recovery actions.
- No AI-generated assertion counts as proof of execution.

**Acceptance:** tamper-evident report format; negative tests for missing evidence, stale evidence, mismatched hashes, and false completion claims.

## 9. Agent identity and authorization

**Current implementation:** signed Ed25519 policy/request/approval evaluation, default-deny scoped permissions, non-overridable deny actions, a local SQLite hash-chain audit, and transactional nonce uniqueness exist. The evaluator does not enforce decisions at the actual execution boundary.

**Goal:** Permit AI-assisted analysis without allowing agents to self-authorize.

**Design:**
- Unique workload identity per agent and execution context.
- Short-lived, least-privilege capabilities scoped to task, resource, and time.
- Default deny for key access, production writes, policy changes, and audit disabling.
- Human approval for high-impact actions.
- Append-only event records with actor, tool, request, policy decision, result, and evidence reference.
- Treat repository content, prompts, external documents, and tool output as untrusted input.

**Acceptance:** policy tests for allowed/denied actions, expiry, revocation, replay, identity collision, and audit completeness.

## 10. Recovery and continuity

**Goal:** Preserve availability during migration and compromise.

**Design:**
- Document recovery-point and recovery-time objectives per system.
- Support offline backup inventories, key escrow policy references, recovery roles, and tested restoration evidence.
- Never store private keys or recovery secrets in HCRK reports.
- Require dual control for sensitive recovery actions where organizational policy demands it.
- Verify restored data and trust chains before service return.

**Acceptance:** documented restore drills, evidence manifests, and negative tests for incomplete or corrupted backups.

## 11. Offline packaging and release provenance

**Current implementation:** local wheel/sdist bundle building, SHA-256 manifest generation, offline verification, and CI installation smoke tests exist. Bundles are unsigned; reproducible builds and cross-platform release bundles remain outstanding.

**Goal:** Distribute reproducible, inspectable packages without a hosted HCRK service.

**Design:**
- Build wheel and source distributions in a clean environment.
- Generate SHA-256 artifact checksums and a release manifest.
- Sign release attestations with a documented signing identity and independent verification instructions.
- Include dependency licenses and a software bill of materials.
- Provide offline installation and verification steps.
- Do not claim reproducible builds until independent rebuilds match.

**Acceptance:** clean build from tagged source; artifact verification; SBOM; signature verification; offline installation test.

## Delivery order

1. Harden current discovery and report schemas.
2. Asset inventory normalization and exception register.
3. Dependency inventory improvements and SBOM import.
4. Certificate metadata inventory using a vetted parser.
5. Vendor readiness and firmware evidence imports.
6. TLS protocol assessment with controlled test fixtures.
7. Migration-plan generation and independent verification.
8. Agent authorization, recovery workflows, and signed release provenance.
9. Only then evaluate narrowly scoped cryptographic execution adapters.

Every stage must have code, tests, documented limitations, and evidence before its status changes from planned to implemented.
