# Huffman Cryptographic Readiness Kit (HCRK)

**Open-source, local-first cryptographic readiness and migration toolkit.**

HCRK is intended to help organizations discover where cryptography is used, assess exposure, plan and execute controlled migration to approved post-quantum cryptography (PQC), verify the resulting state, and manage systems that cannot be upgraded.

The project is designed to be downloaded, inspected, forked, built, and operated locally by its users. It is not a hosted security service.

> **Project status: early alpha.** The current branch includes bounded regex/Python-AST discovery, triage hints, CycloneDX 1.7 CBOM export, offline dependency inventory, TLS/SSH probes, optional X.509 metadata inventory, profile and evidence-record validators, signed agent authorization with a local SQLite audit/replay ledger, and an offline bundle builder/verifier. These are initial capabilities, not a production cryptographic migration engine, independent migration verifier, validated cryptographic module, or certified compliance implementation.

## Operating principles

- **Local-first and offline-capable:** no mandatory account, hosted control plane, cloud dependency, subscription, or token-based execution.
- **Use established cryptography:** integrate maintained, independently reviewed implementations of published standards. Do not invent cryptographic primitives.
- **Separate profiles:** distinguish general NIST-aligned PQC migration from CNSA 2.0 requirements for applicable National Security Systems (NSS). CNSA 2.0 is not a universal profile for every organization.
- **Inventory before change:** identify algorithms, protocols, keys, certificates, trust anchors, firmware signatures, dependencies, owners, and upgrade constraints before migration.
- **Verify before retirement:** do not remove legacy recovery paths or retire old keys until the replacement is independently verified and recovery requirements are met.
- **Human authorization for high-impact actions:** automation may discover, analyze, and propose. It must not silently rotate production keys, disable audit, downgrade policy, or certify its own work.
- **Evidence over claims:** every status must distinguish implemented, tested, independently verified, planned, blocked, and unknown.
- **No false assurances:** HCRK does not claim to be quantum-proof, AI-proof, NSA-endorsed, FIPS-validated, or compliant with a regulation absent the evidence and validation required for that claim.

## Intended capabilities

1. Cryptographic asset and dependency discovery. (Initial source-pattern and manifest inventory commands are implemented.)
2. Risk prioritization, including long-lived sensitive data and harvest-now/decrypt-later exposure.
3. TLS, SSH, IPsec, PKI, certificate, identity, and code-signing readiness assessment.
4. PQC profile selection and crypto-agility assessment.
5. Controlled key establishment, key wrapping, and data re-encryption workflows through vetted providers.
6. Certificate authority, trust-root, firmware, hardware-root-of-trust, and vendor-readiness assessment.
7. Segmentation and compensating-control planning for systems that cannot be upgraded.
8. Deterministic verification, audit records, migration manifests, and recovery procedures.
9. AI-agent identity, authorization boundaries, prompt-injection resistance, and independent review controls.
10. Offline packaging, reproducible build practices, and verifiable release provenance.

These are target capabilities, not a statement that they are already implemented.

## Standards and profiles

HCRK will map requirements to the applicable source and deployment profile. Initial standards references include:

- NIST FIPS 203: ML-KEM, for post-quantum key establishment.
- NIST FIPS 204: ML-DSA, for digital signatures.
- NIST FIPS 205: SLH-DSA, for digital signatures.
- CNSA 2.0: applicable National Security Systems profile and algorithm requirements.
- Relevant IETF protocol specifications and implementation guidance.

ML-KEM establishes shared secrets; it is not a bulk file-encryption algorithm. Data encryption remains a separate operation using an approved authenticated-encryption scheme and sound key-management design.

## Quick start

Requires Python 3.11 or newer. Source scanning, dependency inventory, and the TLS probe have no runtime third-party dependencies. Certificate metadata inventory requires the optional `cryptography` extra (`python -m pip install -e ".[pki]`).

```sh
python -m venv .venv
# Linux/macOS
. .venv/bin/activate
# Windows PowerShell
.venv\Scripts\Activate.ps1

python -m pip install -e .
hcrk --version
hcrk scan ./path/to/source --output hcrk-inventory.json
hcrk cbom ./path/to/source --project-name 'Application Name' --project-version '1.2.3' --output hcrk-crypto.cdx.json
hcrk dependencies ./path/to/source --output dependency-inventory.json
# Optional X.509 metadata inventory (install: python -m pip install -e ".[pki]")
hcrk certificates ./path/to/certificates --output certificate-inventory.json
hcrk trust-store system --output system-trust-store.json
hcrk profile validate profiles/cnsa-2/profile.json
hcrk profile validate profiles/general-nist/profile.json
hcrk transition validate ./transition-record.json
hcrk tls example.org --port 443 --output tls-observation.json
hcrk tls-matrix example.org --port 443 --output tls-matrix.json
hcrk ssh example.org --port 22 --output ssh-kex.json
hcrk asset validate ./assets.json
hcrk vendor validate ./vendor-evidence.json
hcrk migration-plan validate ./migration-plan.json
hcrk exception validate ./remediation-exceptions.json
hcrk firmware validate ./firmware-readiness.json
hcrk agent public-key --key agent-signing-key.pem
hcrk agent sign-policy policy.json --key policy-signing-key.pem --output signed-policy.json
hcrk agent sign-request request.json --key agent-signing-key.pem --output signed-request.json
hcrk agent authorize --policy signed-policy.json --request signed-request.json --policy-key policy-trust.pub --ledger .hcrk-state/agent-ledger.sqlite3
hcrk agent ledger verify .hcrk-state/agent-ledger.sqlite3
```

Only probe TLS/SSH endpoints you own or are authorized to assess. Source scanning is heuristic and read-only; review reports before sharing them. Signing commands write signed JSON files, and agent authorization writes a local SQLite ledger. Protect signing keys and ledger files. See the [CBOM export mapping](docs/CBOM-EXPORT.md), [full user guide](docs/USER-GUIDE.md), [global operations guide](docs/GLOBAL-OPERATIONS.md), and [security operations guidance](docs/SECURITY-OPERATIONS.md).

## Repository map

- `requirements/`: source-backed requirements and traceability.
- `architecture/`: system boundaries, threat model, and design decisions.
- `profiles/`: separately scoped cryptographic policy profiles.
- `engines/`: planned independently testable modules.
- `integrations/`: adapter contracts for external tools and existing projects.
- `deployment/`: portable, offline, Linux, and Windows deployment material.
- `evidence/`: schemas and examples for migration evidence; never production secrets.
- `tests/`: deterministic tests and safe test fixtures.
- `docs/`: operator guidance, global operations, CI failure register, implementation plans, and release verification.
- `schemas/`: draft machine-readable asset, vendor, remediation-exception, and migration-plan contracts.

Directories will be added as working modules are implemented; empty scaffolding is intentionally avoided.

## Initial operating model

1. Discover and inventory. Do not modify systems.
2. Generate a reviewable assessment and source-linked findings.
3. Select the applicable policy profile with an authorized operator.
4. Produce a migration plan, including dependencies, downtime, rollback, and recovery.
5. Test in a non-production environment.
6. Require explicit authorization for production changes.
7. Execute bounded changes through approved cryptographic providers.
8. Verify outcomes independently and preserve evidence.
9. Retire superseded material only after verification and recovery sign-off.

## Build status

| Area | Status |
|---|---|
| Project scope and principles | Documented |
| Initial source and requirement mapping | In progress |
| Architecture and threat model | Initial specification |
| Global operations and internationalization rules | Documented; platform validation pending |
| Vendor, asset, exception, and migration data contracts | Draft JSON Schemas published |
| Remaining capability designs and acceptance criteria | Documented; implementation remains staged |
| CI failure history and corrective actions | Documented; latest corrected matrix passed |
| Discovery engine | Initial implementation | Regex and Python-AST references, triage bands, offline dependency inventory; no runtime proof |
| Certificate metadata inventory | Implemented, initial | Optional parser; no chain validation or trust-store collection |
| Planning-profile validator | Implemented, initial | Exact CNSA 2.0 allowlist enforcement and general NIST family-level checks; never authorizes deployment |
| Migration transition-state validator | Implemented, initial | Tracks CNSA 1.0 interim separately from CNSA 2.0, requires evidence gates for verified/retired states |
| Asset and vendor record validators | Implemented, initial | Local JSON record validation, duplicate checks, evidence-state gates; no enterprise discovery or vendor authentication |
| Migration-plan and exception validators | Implemented, initial | Approval/verification gates and non-upgradable asset risk acceptance record checks; no execution or risk acceptance |
| Signed agent authorization evaluator | Implemented, initial | Ed25519-signed policy/request/approval, default deny, scoped allowlists, non-overridable deny actions, local SQLite hash-chain audit and nonce replay protection; no execution enforcement or distributed registry |
| Firmware and hardware-root evidence validator | Implemented, initial | Validates firmware signing metadata, LMS/XMSS/FIPS references, root-of-trust claims and evidence gates; no hardware collector or signature verification |
| CycloneDX CBOM export | Implemented, initial | CycloneDX 1.7 structure; heuristic source references only; unmapped findings retained as HCRK metadata |
| Migration and re-encryption engine | Not implemented |
| Independent migration verification engine | Not implemented | Local bundle and agent-ledger integrity verifiers exist; no independent migration-outcome verifier |
| Deployment packages | Offline bundle builder and verifier implemented, initial | CI builds and verifies wheel/sdist and tests offline core installation; no signed release yet |
| Independent security review | Not performed |

## Contributions

Contributions should include tests, source references, limitations, and a clear statement of what is implemented. Cryptographic changes require particular care: no new primitive proposals should be presented as production-ready cryptography.

See [SECURITY.md](SECURITY.md), [AGENTS.md](AGENTS.md), [IMPLEMENTATION-ROADMAP.md](IMPLEMENTATION-ROADMAP.md), [detailed implementation plans](docs/IMPLEMENTATION-PLANS.md), and the [CI failure register](docs/CI-FAILURE-REGISTER.md).

## Project ownership

Developed by **Borrell & Huffman LLC**. The project is intended for public inspection and independent contribution. No government endorsement or certification is implied.
