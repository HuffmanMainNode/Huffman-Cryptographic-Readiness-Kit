# Engineering Record and Continuity System (ERCS)

Status: Governance baseline proposed for review.  
Scope: All HCRK concerns, anomalies, failures, regressions, near misses, and corrective actions.

## Purpose and layers

ERCS prevents engineering knowledge loss and gives humans and automated agents a reliable recovery point.

1. GitHub Issues: live communication, triage, assignments, decisions, and action tracking.
2. Version-controlled record library: durable case files, structured metadata, evidence indexes, and dated history.
3. Validation and continuity controls: automated checks for malformed records, missing IDs, absent case files, invalid issue links, and overdue reviews.

## Coverage rule

Record every distinct observed failure occurrence, regardless of size or whether it was immediately corrected. Also record material concerns, security observations, near misses, recurring warnings, external-service failures, test defects, and unimplemented controls when they create project risk or require a decision.

A shared root cause does not erase distinct occurrences. Each occurrence gets its own ID and links to the root-cause record. Use unknown, unassessed, or not-yet-verified when evidence is missing. Never guess.

## Permanent identifiers

Format: HCRK-ER-NNNNNN, monotonically increasing six-digit sequence.

- Allocate the next unused sequence from records/registry.json.
- Never reuse or renumber an ID.
- Duplicate, rejected, superseded, and non-reproducible items retain their IDs.
- GitHub issue numbers are cross-references, not record IDs.

## Required information

Each record captures identifier, title, category, severity, current status, resolution, dates, canonical issue URL and number, observed facts, expected behavior, root cause or explicit unknown, project impact, affected components, mitigation and mitigation status, verification evidence, related records, and dated history.

## Status model

- needs-triage: received, not sufficiently classified.
- investigating: evidence and root cause being established.
- mitigating: containment or corrective action underway.
- blocked: progress depends on an external decision or prerequisite.
- verification: proposed fix exists; verification is outstanding.
- monitoring: mitigation verified; recurrence monitoring remains.
- closed: disposition and evidence reviewed; no active work remains.
- reopened: recurrence or new evidence invalidated closure.

Resolution is separate: fixed, superseded, external, not-reproducible, duplicate-linked, accepted-risk, wont-fix, or unresolved.

GitHub Issue open/closed state reflects whether action remains. Do not treat a resolution label as proof.

## Issue communication protocol

Each record has one canonical GitHub Issue titled [HCRK-ER-NNNNNN] Subject. The Issue links to the record folder and includes current status, severity, impact, mitigation, next action, evidence, last-reviewed date, next-review date, and related IDs.

Material decisions, mitigation changes, verification results, and status transitions are added as dated Issue comments and reflected in the repository record in the same change batch. If an Issue is unavailable or deleted, preserve the record and document the exception.

## Evidence preservation

Prefer durable references to workflow runs, jobs, commits, pull requests, captured logs, test commands/results, environment details, checksums, and external incident references. Store only material that may legally and safely be retained. Never store credentials, secrets, private keys, or sensitive customer data.

## Append-only history and corrections

Treat history as append-only. Current-state fields may change, but every meaningful change adds a dated history entry. Corrections preserve the original statement and explain what new evidence changed the conclusion.

Git commit history provides provenance but is not immutable against privileged rewrites or deletion. Stronger tamper resistance requires protected branches, review requirements, signed release tags/snapshots, and an independent mirror with checksums.

## Review cadence

Every open record has last_reviewed_at and next_review_due. Review active or high-impact records at least weekly and all other open records at least every 30 days. Overdue records must be surfaced by scheduled validation and remain open until reviewed.

A review records one of: no change, status changed, mitigation changed, evidence added, risk accepted, or closure proposed.

## Project-level continuity

Maintain a project status snapshot covering release/readiness state, open critical/high concerns, blocked capabilities, active mitigations, latest verified CI baseline, last full reconciliation, and next governance review. Closing a record does not automatically complete a capability.

## Historical bootstrap

The prior audit reported 29 failed workflow runs: 27 HCRK CI failures and 2 GitHub-managed dependency graph updater failures. This is a bootstrap count, not proof that all events have already been individually recorded. Recount against complete Actions history before declaring migration complete.

The initial reconciliation must enumerate every failed workflow run, including cancelled runs with failed jobs; create an individual event record for each distinct failure occurrence; link shared root causes; separate external failures from HCRK defects; capture corrective commits and successful verification runs; and reconcile the registry against Issues and the existing CI failure register.

## Anti-amnesia validation

Validation runs on pull requests, pushes affecting records, and on a weekly schedule. It checks unique IDs, next-sequence monotonicity, registry-to-folder consistency, required fields, allowed statuses, issue URL/number consistency, dated history, and overdue open records.

Structural validation does not prove the engineering conclusion is correct. Evidence review and human oversight remain mandatory.

## Validation boundary and assurance levels

The validator is a consistency control, not an oracle. Its result must be reported at the level actually established:

1. **Recorded:** a case file and registry entry exist. This says nothing about correctness.
2. **Structurally valid:** required fields, identifier syntax, registry agreement, canonical Issue references, evidence-reference shape, and dated history pass automated checks.
3. **Reference-resolved:** the configured live GitHub check confirms that each canonical Issue exists, references the record ID, and has the expected open/closed state. A reachable URL is not proof that its contents are true.
4. **Evidence-reviewed:** a reviewer inspects the underlying logs, commits, test outputs, environment, and provenance and records the review. Automated structural validation cannot award this level.
5. **Independently corroborated:** a separate trusted party or system reproduces or independently verifies the relevant result and records its method and evidence. This is not implied by a passing CI run.

Do not label a record or corrective action independently verified unless the evidence and reviewer or independent verifier are named in the record.

## Validator hardening

The validator rejects duplicate canonical GitHub Issue numbers, missing or unsupported record schema versions, malformed evidence references, empty human-readable case files, invalid history dates, non-chronological history, and history events dated after the last review. The stdlib-only adversarial test suite exercises these rejection paths and valid baseline behavior.

These checks strengthen consistency and detect common data-quality regressions. They do not prove that a record's history was never rewritten, that referenced evidence is authentic, or that a mitigation is effective in production.

## Tamper resistance and external anchoring

Git's content-addressed objects and commit history make ordinary changes detectable relative to a known commit, but repository administrators or compromised credentials may rewrite branches, tags, or repository contents. A checksum or manifest stored only in the same mutable repository is not an independent trust anchor.

The next assurance layer should publish signed, versioned record-library snapshots and their manifest digests to an independently controlled location or mirror. The signing key must be held outside the repository, with documented custody, rotation, revocation, and recovery. Verification must be performed from a separately obtained trust anchor. Until that independent anchor and signature-verification path exist and are tested, ERCS must be described as version-controlled and consistency-checked, not immutable or tamper-proof.

Branch protection, required reviews, restricted administration, signed tags, and independent backups are complementary controls. Their configuration must be inspected and verified rather than assumed.

## Git-tree baseline manifest

`records/integrity-manifest.json` records the SHA-256 Git blob object IDs for the 66 baseline files in the current 32-record library, including the registry and incident index. `scripts/verify_record_manifest.py` compares that manifest with the checked-out Git tree and rejects changed, missing, or newly added record-library files that are not represented in the manifest. The integrity workflow runs this check before the live Issue reconciliation.

When an authorized record change is made, regenerate and review the manifest in the same change set. The manifest's `source_commit` identifies the baseline from which the file inventory was captured. The manifest itself is deliberately excluded from its own inventory.

This is a **drift-detection baseline**, not a cryptographic signature or independent immutable anchor. An actor able to rewrite both the records and manifest can rewrite the claimed baseline. Preserve a signed digest or snapshot outside this repository before describing the archive as independently tamper-evident.

## Definition of operational

ERCS is operational only after the taxonomy and templates are merged, integrity validation passes, all historical failed runs have individual IDs and Issues, the project status snapshot is published, and at least one scheduled reconciliation has been observed.
