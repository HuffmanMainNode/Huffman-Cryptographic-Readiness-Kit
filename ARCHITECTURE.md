# HCRK Architecture

## Design objective

Deliver a modular toolkit that an organization can run locally, including in restricted or disconnected environments, to assess and manage cryptographic migration. HCRK is not a hosted control plane.

## Logical flow

```text
Local operator
    |
    v
Policy and authorization boundary
    |
    +--> Discovery adapters ------> Asset / crypto inventory
    |                                  |
    |                                  v
    +--> Vendor and standards data -> Risk and dependency analysis
                                       |
                                       v
                                  Migration plan
                                       |
                              Human authorization
                                       |
                                       v
                         Provider-backed migration adapters
                                       |
                                       v
                         Independent deterministic verifier
                                       |
                                       v
                         Evidence bundle and recovery record
```

## Components

### 1. Discovery adapters

Read-only by default. Discover protocols, certificates, cryptographic libraries, software/firmware versions, configuration, and vendor-provided capability evidence. Each finding must record source, timestamp, method, confidence, and limitations.

### 2. Inventory and dependency model

Represent assets, algorithms, protocols, keys (metadata only), certificates, trust anchors, software/firmware, vendors, owners, dependencies, data sensitivity, and upgrade constraints. Do not store production secret key material in the inventory.

### 3. Policy profiles

Profiles are explicit, versioned, and separately scoped. At minimum, distinguish:
- general NIST-aligned PQC transition guidance;
- CNSA 2.0 for applicable NSS environments;
- organization-defined enterprise policy;
- offline/restricted deployment constraints.

A profile must identify allowed algorithms, parameters, protocol combinations, transition states, and exceptions. Unknown profile state must fail closed for high-impact operations.

### 4. Planning engine

Generate a reviewable migration plan with dependencies, prerequisites, impact, maintenance window, rollback conditions, recovery prerequisites, test gates, and explicit human approvals.

### 5. Provider-backed cryptographic operations

HCRK must call established cryptographic libraries or platform providers through narrow adapters. It must not implement ML-KEM, ML-DSA, SLH-DSA, AES, hash functions, or key derivation primitives from scratch.

ML-KEM is for key establishment. Bulk data encryption is a separate operation. Key wrapping and full data re-encryption are distinct workflows and must not be conflated.

### 6. Verification engine

Independent checks validate configuration, protocol negotiation, certificate chains, signatures, ciphertext integrity, migration manifests, and recovery tests. A component must not be the sole verifier of its own output.

### 7. Evidence and audit

Record actor, authorization, policy profile and version, input references, operation, timestamps, tool/provider versions, outcomes, and verification evidence. Exclude secrets and sensitive plaintext. Evidence should be tamper-evident and exportable offline.

### 8. Recovery

Document and test backup, restoration, key recovery, certificate rollback, interrupted migration, power loss, and partial-failure handling before production rollout.

## Security boundaries

- Discovery is read-only unless separately authorized.
- Planning cannot execute.
- Execution requires an explicit authorization token or operator approval bound to a specific plan and scope.
- Key material is handled only by approved provider boundaries and is never sent to AI models, logs, snapshots, or general-purpose reporting.
- Audit and verification components are isolated from the agent that proposes a change.
- Network access is optional and explicit; offline operation must remain possible.

## Deployment model

The intended delivery is a portable local package with documented prerequisites, pinned dependencies, checksums, and signed release provenance when implemented. Linux and Windows deployment targets are planned. No remote account or mandatory hosted service is required.

## Current status

This is an initial architecture specification. No production component or end-to-end migration flow is implemented by this document.
