# HCRK-ER-000001 | ERCS integrity workflow checkout failed on SHA-256 repository

**Canonical Issue:** [#3](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/3)  
**Category:** CI anomaly  
**Severity:** Low  
**Current status:** Monitoring  
**Resolution:** Fixed  
**Opened:** 2026-12-04  
**Last reviewed:** 2026-12-04  
**Next review:** 2026-12-11

## Executive summary

The first Engineering Record Integrity workflow run failed during checkout before the validator executed. The failure was caused by using the generic checkout action in a repository that uses SHA-256 Git objects. The workflow was corrected to use the established SHA-256-aware checkout procedure.

## Observed facts

- Failed run: [47408618684](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47408618684)
- Failed job: [145305810187](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47408618684/job/145305810187)
- Failed step: Checkout.
- Error: fatal: couldn't find remote ref 70ec749c6f4b4cefc279994e762f40ed13579b3c486de38ad46f2a213ec16ec3
- The validator step was skipped.
- Environment: GitHub Actions, Ubuntu 26.04, SHA-256 Git object-format repository.

## Root cause

The initial workflow used actions/checkout@v4. The generic checkout action did not resolve the pull-request merge commit correctly in this repository configuration. HCRK's main CI already uses explicit SHA-256 repository initialization and fetch.

## Mitigation and corrective action

Replaced the generic checkout step with the SHA-256-aware manual checkout procedure from the main CI workflow. The temporary token-bearing remote URL is reset to the public URL immediately after fetch.

## Verification

**Verified by passing workflow.**

- Corrected run: [47408884186](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47408884186)
- Follow-up run after this event was recorded: [47409270935](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47409270935)
- Both corrected workflow runs completed successfully.

## Project impact

The first ERCS integrity check did not run. No application source or test code was changed by this incident. The ERCS baseline was temporarily blocked from validation.

## Recurrence prevention

All new workflows that check out HCRK must use the SHA-256-aware checkout procedure. Review workflow checkout behavior before adding new GitHub Actions workflows.

## Dated history

- 2026-12-04: Record created from failed run 47408618684.
- 2026-12-04: Checkout method corrected; run 47408884186 passed.
- 2026-12-04: The record was added to the registry and case-file library; integrity run 47409270935 passed.

## Closure review

Not closed. Resolution is recorded as fixed, but the record remains in monitoring pending subsequent scheduled and pull-request workflow runs.


## Review update — 2026-12-27

The record was re-reviewed during the mainline integrity hardening pass. Its original mitigation remains in place; the record remains under monitoring through the next scheduled integrity run.
