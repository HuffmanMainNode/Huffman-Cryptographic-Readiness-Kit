# HCRK-ER-000023 | Vendor evidence validator malformed-input regression

**Canonical GitHub Issue:** [#25](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/25)  
**Original workflow run:** [47391520335](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47391520335)  
**Verification run:** [47391725594](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47391725594)  
**Category:** test-regression  
**Severity:** medium  
**Current status:** Closed  
**Resolution:** fixed  
**Last reviewed:** 2026-12-04

## Executive summary

This file preserves one distinct historical workflow occurrence. It remains independently identified even when other runs share the same root cause.

## Observed facts

- Original run: 47391520335
- Original run conclusion: failure
- Evidence URL: https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47391520335
- The validator performed set membership on an untrusted JSON kind value without first confirming its type. The Python 3.13 malformed-input test failed; other matrix jobs were cancelled by fail-fast.

## Expected behavior

The workflow should check out the SHA-256 repository, install the package, collect tests, and pass the supported Python matrix.

## Root-cause analysis

The validator performed set membership on an untrusted JSON kind value without first confirming its type. The Python 3.13 malformed-input test failed; other matrix jobs were cancelled by fail-fast.

## Mitigation and corrective action

Add strict type guards and reject malformed nested values consistently across validators.

## Verification

The later workflow run [47391725594](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47391725594) passed after the corrective action. The original failed/cancelled run itself is not reclassified as successful.

## Project impact

The recorded CI workflow failed in the affected checkout, package installation, test, or collection stage. Later successful CI verifies the corrective state but does not erase this occurrence.

## Recurrence prevention

Retain a focused regression test or workflow guard for this condition, execute the supported Python matrix, and link any recurrence to this record without replacing its identity.

## Related records

- No related record IDs assigned.

## Dated history

- 2026-12-04: Historical occurrence reconciled and recorded.
- 2026-12-04: Resolution supported by later passing workflow run 47391725594.

## Closure review

- GitHub Issue: [#25](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/25), closed as completed
- Corrective action: Documented above
- Verification evidence: [Run 47391725594](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47391725594)
- Residual risk: Reopen if the same failure condition recurs.
