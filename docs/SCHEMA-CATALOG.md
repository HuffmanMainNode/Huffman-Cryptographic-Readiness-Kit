# Schema Catalog

All schemas are draft operational contracts until validated by code and compatibility tests. Dates use ISO 8601 / RFC 3339. Identifiers are local to the reporting organization unless explicitly namespaced.

| Schema | Purpose | Status |
|---|---|---|
| [Source discovery report](../schemas/source-discovery-report.schema.json) | Structure of heuristic source scan reports | Draft 1.0 |
| [Dependency inventory](../schemas/dependency-inventory.schema.json) | Offline dependency manifest inventory | Draft 1.0 |
| [Certificate inventory](../schemas/certificate-inventory.schema.json) | X.509 certificate metadata report | Draft 1.0 |
| [System trust-store inventory](../schemas/trust-store-inventory.schema.json) | Read-only OS trust-store certificate metadata | Draft 1.0 |
| [Profile validation report](../schemas/profile-validation.schema.json) | Deterministic HCRK profile validation result | Draft 1.0 |
| [Cryptographic transition state](../schemas/crypto-transition.schema.json) | Migration state, CNSA 1.0 interim controls, independent verification and retirement evidence | Draft 1.0 |
| [Offline bundle manifest](../schemas/offline-bundle-manifest.schema.json) | Local distribution artifact inventory and SHA-256 hashes | Draft 1.0 |
| [Firmware readiness](../schemas/firmware-readiness.schema.json) | Firmware signing, secure-boot and hardware-root evidence record | Draft 1.0 |
| [Agent policy](../schemas/agent-policy.schema.json) | Signed default-deny agent action policy | Draft 1.0 |
| [Agent request](../schemas/agent-request.schema.json) | Signed, scoped agent action request | Draft 1.0 |
| [Agent approval](../schemas/agent-approval.schema.json) | Separate signed human approval for high-impact actions | Draft 1.0 |
| [Agent ledger event](../schemas/agent-ledger-event.schema.json) | Local hash-chained authorization audit event | Draft 1.0 |
| [Asset inventory](../schemas/asset-inventory.schema.json) | Asset identity, ownership, criticality, upgradeability, evidence | Draft 1.0 |
| [Vendor readiness](../schemas/vendor-readiness.schema.json) | Vendor PQC and firmware support claims with evidence state | Draft 1.0 |
| [Remediation exception](../schemas/remediation-exception.schema.json) | Non-upgradable systems, compensating controls, risk owner, review date | Draft 1.0 |
| [Migration plan](../schemas/migration-plan.schema.json) | Controlled migration mode, approvals, rollback, independent verification | Draft 1.0 |

Schema files define structure, not truth. A JSON document passing schema validation does not establish that vendor claims, asset properties, or cryptographic configuration are accurate.
