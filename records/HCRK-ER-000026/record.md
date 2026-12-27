# HCRK-ER-000026 | Agent authorization denied valid request without audit ledger

**Canonical GitHub Issue:** [#28](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/28)  
**Original workflow run:** [47394314069](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47394314069)  
**Verification run:** [47394756403](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47394756403)  
**Category:** test-regression  
**Severity:** medium  
**Current status:** Closed  
**Resolution:** fixed  
**Last reviewed:** 2026-12-04

## Executive summary

This file preserves one distinct historical workflow occurrence. It remains independently identified even when other runs share the same root cause.

## Observed facts

- Original run: 47394314069
- Original run conclusion: failure
- Evidence URL: https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47394314069
- The SQLite ledger requirement was introduced before all authorization tests were updated to provide an isolated ledger. Valid signed requests were correctly denied without the required ledger.

## Expected behavior

The workflow should check out the SHA-256 repository, install the package, collect tests, and pass the supported Python matrix.

## Root-cause analysis

The SQLite ledger requirement was introduced before all authorization tests were updated to provide an isolated ledger. Valid signed requests were correctly denied without the required ledger.

## Mitigation and corrective action

Update authorization tests to use isolated ledgers while retaining an explicit test for default-deny behavior when no ledger is supplied.

## Verification

The later workflow run [47394756403](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47394756403) passed after the corrective action. The original failed/cancelled run itself is not reclassified as successful.

## Project impact

The recorded CI workflow failed in the affected checkout, package installation, test, or collection stage. Later successful CI verifies the corrective state but does not erase this occurrence.

## Recurrence prevention

Retain a focused regression test or workflow guard for this condition, execute the supported Python matrix, and link any recurrence to this record without replacing its identity.

## Related records

- No related record IDs assigned.

## Dated history

- 2026-12-04: Historical occurrence reconciled and recorded.
- 2026-12-04: Resolution supported by later passing workflow run 47394756403.

## Closure review

- GitHub Issue: [#28](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/28), closed as completed
- Corrective action: Documented above
- Verification evidence: [Run 47394756403](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47394756403)
- Residual risk: Reopen if the same failure condition recurs.
