# Implementation Roadmap

Last reconciled: 2026-12-04

HCRK is currently an **alpha discovery, evidence-validation, and planning toolkit**. It is not a cryptographic library, production migration engine, FIPS-validated module, or certified compliance product.

## Stage 0: Requirements and architecture

- [x] Establish local-first, offline-first project scope.
- [x] Document threat model, trust boundaries, and agent governance.
- [x] Map public NSA PQC transition workstreams to HCRK requirements.
- [x] Separate general NIST planning from the CNSA 2.0 NSS reference profile.
- [x] Select Apache License 2.0.
- [ ] Re-verify and pin primary-source references and revisions as a release gate.
- [ ] Publish a formally versioned support policy and contribution/security-review process.

## Stage 1: Read-only discovery and inventory

**Implemented, initial:**
- [x] Bounded local text/regex and Python AST source discovery with confidence and triage fields.
- [x] Offline dependency-manifest inventory for Python, npm, Rust, and Go.
- [x] Explicit single-endpoint TLS observation and TLS 1.2/1.3 constrained-version probes.
- [x] SSH KEXINIT advertisement inspection before authentication.
- [x] PEM/DER X.509 certificate metadata inventory using an optional maintained parser.
- [x] CycloneDX 1.7 CBOM export for recognized static algorithm, protocol, and certificate references.
- [x] Local asset, vendor-readiness, remediation-exception, and migration-plan record validators.
- [x] General NIST and strict CNSA 2.0 profile validation.
- [x] Firmware-signing and hardware-root evidence-record validation.

**Still outstanding:**
- [ ] Validate every emitted report against its published schema at runtime.
- [ ] Add CA, operating-system trust-store, certificate-chain, and revocation inventory.
- [ ] Add platform collectors for Linux, Windows, and macOS.
- [ ] Validate discovery against representative real-world repositories and applications with documented false-positive/false-negative analysis.
- [ ] Add authorized network-scope controls and imported external scan-result support.
- [ ] Determine and report negotiated TLS named groups and hybrid key exchange through vetted providers; the current Python TLS API cannot establish this.

**Exit gate:** reproducible read-only scans, explicit scope, schema-validated outputs, no secret collection, and measured coverage limitations.

## Stage 2: Risk assessment and migration planning

**Implemented, initial:**
- [x] Explicit CNSA 1.0 interim and hybrid-transition state values.
- [x] Migration-plan record validation, approval gates, rollback fields, and independent-verification requirements.
- [x] Non-upgradable system exception-record validation with ownership, review, controls, and evidence fields.

**Still outstanding:**
- [ ] Build deterministic risk prioritization using exposure, data lifetime, criticality, dependency reach, and upgradeability.
- [ ] Generate complete migration plans from validated asset inventories.
- [ ] Model data-at-rest, data-in-transit, code-signing, firmware-signing, PKI, and identity migration as separate workstreams.
- [ ] Validate profile applicability and policy exceptions against the actual system scope.

**Exit gate:** deterministic plans with evidence, dependencies, owners, recovery, rollback, and explicit approval. Planning must not execute changes.

## Stage 3: Independent verification and evidence

**Implemented, initial:**
- [x] Offline bundle SHA-256 manifest generation and verification.
- [x] Signed Ed25519 policy, agent-request, and human-approval verification.
- [x] Local SQLite hash-chained authorization audit with transactional nonce uniqueness.

**Still outstanding:**
- [ ] Build an independent migration verifier for configuration, certificate chains, signatures, protocol negotiation, ciphertext integrity, and provider evidence.
- [ ] Bind evidence to exact inputs, tool versions, policy versions, source commit, and release identity.
- [ ] Add externally anchored audit-ledger heads and tamper-evident evidence export.
- [ ] Validate all report and evidence outputs against published schemas.

**Exit gate:** the verifier independently detects intentionally incorrect, incomplete, stale, or tampered migration results.

## Stage 4: Controlled cryptographic migration

- [ ] Select and pin maintained cryptographic providers and document supported versions.
- [ ] Define narrow provider adapter contracts for ML-KEM, ML-DSA, SLH-DSA, symmetric AEAD, and key management.
- [ ] Implement isolated test workflows before production-capable adapters.
- [ ] Implement key re-wrapping and full data re-encryption as distinct operations.
- [ ] Test nonce uniqueness, key separation, authenticated metadata, interruption, rollback, backup restoration, and recovery.
- [ ] Require human authorization and independent verification before old keys or trust anchors can be retired.

**Exit gate:** no production operation until provider validation, independent security review, and recovery testing are complete. HCRK must not implement homegrown cryptographic primitives.

## Stage 5: PKI, firmware, hardware, and vendor readiness

**Implemented, initial:**
- [x] X.509 certificate metadata inventory.
- [x] Vendor readiness evidence-record validator.
- [x] Firmware signing and hardware-root evidence-record validator, including LMS/XMSS and FIPS reference checks.
- [x] Non-upgradable system exception records.

**Still outstanding:**
- [ ] CA and trust-store collectors for supported operating systems.
- [ ] Certificate-chain validation and revocation evidence through vetted libraries.
- [ ] TPM, secure-element, HSM, measured-boot, and secure-boot collectors.
- [ ] Firmware signature verification adapters for supported signing formats, including vetted LMS/XMSS implementations.
- [ ] Product-specific vendor evidence database with dated, source-linked claims.
- [ ] Hardware replacement, acquisition, and end-of-support planning.

## Stage 6: Agent security and integrations

**Implemented, initial:**
- [x] Ed25519-signed policy, agent request, and separate human approval documents.
- [x] Default-deny action/resource/scope checks.
- [x] Non-overridable denial for key export, audit disablement, policy self-modification, trust-anchor removal, cryptographic downgrade, and security-control disablement.
- [x] Separate human approval for high-impact operations.
- [x] Local SQLite hash-chain audit and transactional nonce replay protection.

**Still outstanding:**
- [ ] Enforce decisions at actual tool, process, API, and operating-system boundaries.
- [ ] Add distributed identity and replay coordination for multi-host deployments.
- [ ] Add independent external anchoring of audit-ledger heads.
- [ ] Integrate other Huffman projects only through verified interfaces and explicit repository review.

## Stage 7: Portable and verifiable release

**Implemented, initial:**
- [x] Local wheel/source-distribution bundle builder.
- [x] SHA-256 artifact manifest and offline bundle verifier.
- [x] CI build, verification, and fresh-virtual-environment offline installation on Python 3.11, 3.12, and 3.13.

**Still outstanding:**
- [ ] Reproducible build verification.
- [ ] Signed release artifacts and independently distributed publisher trust roots.
- [ ] Complete SBOM generation for HCRK's own release artifacts.
- [ ] Platform-specific offline bundles and clean-install tests on Windows and macOS.
- [ ] Publish a versioned release with signatures, checksums, support matrix, and review evidence.

## Release discipline

Every release must state:
- implemented components and exact limitations;
- tests actually executed and their results;
- platforms and providers tested;
- source commit and dependency versions;
- independent review status;
- unsigned/signed status and verification procedure;
- known false-positive and false-negative boundaries.

A schema, design, or policy document does not count as an operational engine. Never claim NSA endorsement, FIPS validation, regulatory compliance, quantum-proof security, or AI-proof security without the relevant independent evidence.
