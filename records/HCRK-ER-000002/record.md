# HCRK-ER-000002 | SHA-256 checkout mismatch

**Canonical GitHub Issue:** [#4](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/4)  
**Original workflow run:** [47375548879](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47375548879)  
**Verification run:** [47386501967](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47386501967)  
**Category:** ci-checkout  
**Severity:** medium  
**Current status:** Closed  
**Resolution:** fixed  
**Last reviewed:** 2026-12-04

## Executive summary

This file preserves one distinct historical workflow occurrence. It remains independently identified even when other runs share the same root cause.

## Observed facts

- Original run: 47375548879
- Original run conclusion: failure
- Evidence URL: https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47375548879
- The standard checkout path initialized an incompatible SHA-1 Git object repository for HCRK's SHA-256 remote. Checkout failed before tests.

## Expected behavior

The workflow should check out the SHA-256 repository, install the package, collect tests, and pass the supported Python matrix.

## Root-cause analysis

The standard checkout path initialized an incompatible SHA-1 Git object repository for HCRK's SHA-256 remote. Checkout failed before tests.

## Mitigation and corrective action

Initialize the local Git repository with --object-format=sha256 before fetching source.

## Verification

The later workflow run [47386501967](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47386501967) passed after the corrective action. The original failed/cancelled run itself is not reclassified as successful.

## Project impact

The recorded CI workflow failed in the affected checkout, package installation, test, or collection stage. Later successful CI verifies the corrective state but does not erase this occurrence.

## Recurrence prevention

Retain a focused regression test or workflow guard for this condition, execute the supported Python matrix, and link any recurrence to this record without replacing its identity.

## Related records

- No related record IDs assigned.

## Dated history

- 2026-12-04: Historical occurrence reconciled and recorded.
- 2026-12-04: Resolution supported by later passing workflow run 47386501967.

## Closure review

- GitHub Issue: [#4](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/4), closed as completed
- Corrective action: Documented above
- Verification evidence: [Run 47386501967](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47386501967)
- Residual risk: Reopen if the same failure condition recurs.
