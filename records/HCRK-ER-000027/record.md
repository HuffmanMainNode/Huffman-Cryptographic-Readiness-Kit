# HCRK-ER-000027 | Agent approval test omitted required audit ledger

**Canonical GitHub Issue:** [#29](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/29)  
**Original workflow run:** [47394471331](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47394471331)  
**Verification run:** [47394756403](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47394756403)  
**Category:** test-regression  
**Severity:** medium  
**Current status:** Closed  
**Resolution:** fixed  
**Last reviewed:** 2026-12-04

## Executive summary

This file preserves one distinct historical workflow occurrence. It remains independently identified even when other runs share the same root cause.

## Observed facts

- Original run: 47394471331
- Original run conclusion: failure
- Evidence URL: https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47394471331
- A test-edit replacement updated only the first matching authorization call; the valid human-approval test still omitted the required ledger path.

## Expected behavior

The workflow should check out the SHA-256 repository, install the package, collect tests, and pass the supported Python matrix.

## Root-cause analysis

A test-edit replacement updated only the first matching authorization call; the valid human-approval test still omitted the required ledger path.

## Mitigation and corrective action

Update all remaining approval test calls and retain a dedicated no-ledger denial test.

## Verification

The later workflow run [47394756403](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47394756403) passed after the corrective action. The original failed/cancelled run itself is not reclassified as successful.

## Project impact

The recorded CI workflow failed in the affected checkout, package installation, test, or collection stage. Later successful CI verifies the corrective state but does not erase this occurrence.

## Recurrence prevention

Retain a focused regression test or workflow guard for this condition, execute the supported Python matrix, and link any recurrence to this record without replacing its identity.

## Related records

- HCRK-ER-000026

## Dated history

- 2026-12-04: Historical occurrence reconciled and recorded.
- 2026-12-04: Resolution supported by later passing workflow run 47394756403.

## Closure review

- GitHub Issue: [#29](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/29), closed as completed
- Corrective action: Documented above
- Verification evidence: [Run 47394756403](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47394756403)
- Residual risk: Reopen if the same failure condition recurs.
