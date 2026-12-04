# Implementation Roadmap

This roadmap is staged to avoid building a large, untestable monolith. Each stage must produce a working, independently testable checkpoint.

## Stage 0: Foundation and requirements

- [x] Establish repository and project scope.
- [x] Record initial architecture and threat model.
- [x] Map public NSA transition workstreams to proposed capabilities.
- [ ] Verify and pin primary-source references and revisions.
- [x] Select Apache License 2.0 (approved 2026-12-04).
- [ ] Define supported operating systems and minimum runtime versions.
- [ ] Define contribution, release, and security-review processes.

**Exit gate:** requirements are source-linked, scoped, and reviewed; project license and support boundaries are explicit.

## Stage 1: Read-only cryptographic inventory

- [x] Publish initial inventory field documentation and report contracts.
- [ ] Enforce formal JSON Schema validation for every emitted report.
- [x] Add initial local text-pattern discovery.
- [x] Add offline dependency manifest inventory for Python, npm, Rust, and Go.
- [x] Add explicit single-endpoint TLS observation.
- [x] Add initial local text-pattern discovery.
- [x] Add offline dependency manifest inventory for Python, npm, Rust, and Go.
- [x] Add TLS endpoint inspection as an optional, explicitly invoked adapter.
- [ ] Implement certificate discovery with a vetted X.509 parser.
- Record algorithm, protocol, product/version, owner, source, timestamp, confidence, and limitations.
- [x] Publish initial asset, vendor, remediation-exception, and migration-plan schema drafts.
- [x] Document global locale, timestamp, encoding, and data-minimization rules.
- [x] Document designs and acceptance criteria for all remaining major capability areas.
- Add deterministic fixtures and tests.
- Produce a local report without changing the inspected system.

**Exit gate:** repeatable scans, no secret collection, transparent coverage and false-negative limitations.

See [detailed implementation plans](docs/IMPLEMENTATION-PLANS.md), [schema catalog](docs/SCHEMA-CATALOG.md), and [global operations rules](docs/GLOBAL-OPERATIONS.md).

## Stage 2: Risk and migration planning

- Add explicit data lifetime, criticality, exposure, dependency, and upgradeability fields.
- Create explainable prioritization rules.
- Build plan output with prerequisites, dependencies, rollback, recovery, and approvals.
- Add separate general NIST and CNSA 2.0 profile schemas.
- Add profile validation and policy tests.

**Exit gate:** plan generation is deterministic and does not execute changes.

## Stage 3: Verification and evidence

- Define migration manifest and evidence schemas.
- Verify signatures, certificate chains, configuration, protocol negotiation, and file integrity through established libraries.
- Bind evidence to tool version, policy version, inputs, and commit/release identity.
- Add tamper-evidence and export tests.

**Exit gate:** verifier can independently detect intentionally incorrect or incomplete results in test fixtures.

## Stage 4: Controlled migration adapters

- Select maintained cryptographic providers and document version/support status.
- Define narrow adapter interfaces.
- Implement test-only key establishment and data re-encryption workflows first.
- Test interruption, rollback, nonce handling, metadata authentication, and recovery.
- Require explicit operator authorization before any production operation.

**Exit gate:** no production use until external review, supported-provider validation, and documented recovery tests are complete.

## Stage 5: PKI, firmware, hardware, and vendor readiness

- Inventory CAs, trust roots, certificate chains, code-signing and firmware-signing paths.
- Track vendor statements and product-specific PQC support with citations and dates.
- Assess hardware roots of trust and immutable firmware constraints.
- Produce non-upgradable system plans, including segmentation and replacement options.

## Stage 6: Agent security and integrations

- Define agent identity and capability schemas.
- Implement deny-by-default tool authorization and auditable approvals.
- Treat retrieved content as untrusted data and defend against prompt injection.
- Integrate external Huffman projects only through verified interfaces and explicit repository review.
- Do not copy or modify other repositories without authorization.

## Stage 7: Portable release

- Produce offline installation bundles.
- Pin dependencies and generate software bills of materials.
- Add reproducible build checks where feasible.
- Sign release artifacts and publish verification instructions.
- Test clean installation on supported Linux and Windows environments.

## Release discipline

A feature is not complete because documentation describes it. Every release must state:
- implemented components;
- tests actually executed and their results;
- platforms tested;
- known limitations;
- cryptographic provider and version information;
- independent review status;
- reproducible artifact hashes and signature-verification instructions, when available.

Never fabricate test results, scan data, vulnerability records, or external validation.
