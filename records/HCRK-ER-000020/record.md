# HCRK-ER-000020 | SHA-256 checkout authentication failure

**Canonical GitHub Issue:** [#22](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/22)  
**Original workflow run:** [47386182052](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47386182052)  
**Verification run:** [47386501967](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47386501967)  
**Category:** ci-checkout  
**Severity:** medium  
**Current status:** Closed  
**Resolution:** fixed  
**Last reviewed:** 2026-12-04

## Executive summary

This file preserves one distinct historical workflow occurrence. It remains independently identified even when other runs share the same root cause.

## Observed facts

- Original run: 47386182052
- Original run conclusion: failure
- Evidence URL: https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47386182052
- The checkout workaround used an HTTPS authentication header that GitHub did not accept in this workflow context; the run failed before tests with an authentication error.

## Expected behavior

The workflow should check out the SHA-256 repository, install the package, collect tests, and pass the supported Python matrix.

## Root-cause analysis

The checkout workaround used an HTTPS authentication header that GitHub did not accept in this workflow context; the run failed before tests with an authentication error.

## Mitigation and corrective action

Use the verified temporary token-in-remote fetch procedure, then immediately reset origin to the public URL.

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

- GitHub Issue: [#22](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/22), closed as completed
- Corrective action: Documented above
- Verification evidence: [Run 47386501967](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47386501967)
- Residual risk: Reopen if the same failure condition recurs.
