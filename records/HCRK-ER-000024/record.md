# HCRK-ER-000024 | Offline bundle verifier accepted dot path

**Canonical GitHub Issue:** [#26](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/26)  
**Original workflow run:** [47392338004](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47392338004)  
**Verification run:** [47392414022](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47392414022)  
**Category:** test-regression  
**Severity:** medium  
**Current status:** Closed  
**Resolution:** fixed  
**Last reviewed:** 2026-12-04

## Executive summary

This file preserves one distinct historical workflow occurrence. It remains independently identified even when other runs share the same root cause.

## Observed facts

- Original run: 47392338004
- Original run conclusion: failure
- Evidence URL: https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47392338004
- The bundle verifier accepted the dot path as a safe relative path. The path-safety regression test failed; other matrix jobs were cancelled by fail-fast.

## Expected behavior

The workflow should check out the SHA-256 repository, install the package, collect tests, and pass the supported Python matrix.

## Root-cause analysis

The bundle verifier accepted the dot path as a safe relative path. The path-safety regression test failed; other matrix jobs were cancelled by fail-fast.

## Mitigation and corrective action

Reject dot and NUL paths explicitly and retain path-traversal and symlink checks.

## Verification

The later workflow run [47392414022](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47392414022) passed after the corrective action. The original failed/cancelled run itself is not reclassified as successful.

## Project impact

The recorded CI workflow failed in the affected checkout, package installation, test, or collection stage. Later successful CI verifies the corrective state but does not erase this occurrence.

## Recurrence prevention

Retain a focused regression test or workflow guard for this condition, execute the supported Python matrix, and link any recurrence to this record without replacing its identity.

## Related records

- No related record IDs assigned.

## Dated history

- 2026-12-04: Historical occurrence reconciled and recorded.
- 2026-12-04: Resolution supported by later passing workflow run 47392414022.

## Closure review

- GitHub Issue: [#26](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/26), closed as completed
- Corrective action: Documented above
- Verification evidence: [Run 47392414022](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47392414022)
- Residual risk: Reopen if the same failure condition recurs.
