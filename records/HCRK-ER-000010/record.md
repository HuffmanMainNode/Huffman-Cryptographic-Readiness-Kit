# HCRK-ER-000010 | GitHub dependency graph snapshot service error

**Canonical GitHub Issue:** [#12](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/12)  
**Original workflow run:** [47384587787](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47384587787)  
**Verification run:** [47395791316](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47395791316)  
**Category:** external-service  
**Severity:** low  
**Current status:** Closed  
**Resolution:** external  
**Last reviewed:** 2026-12-04

## Executive summary

This file preserves one distinct historical workflow occurrence. It remains independently identified even when other runs share the same root cause.

## Observed facts

- Original run: 47384587787
- Original run conclusion: failure
- Evidence URL: https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47384587787
- GitHub-managed Dependabot failed while submitting the pip dependency snapshot; the updater reported a dependency snapshot service error, not an HCRK test failure.

## Expected behavior

GitHub-managed dependency graph update should submit the pip dependency snapshot successfully, or report a transient external service failure without being mistaken for an HCRK source defect.

## Root-cause analysis

GitHub-managed Dependabot failed while submitting the pip dependency snapshot; the updater reported a dependency snapshot service error, not an HCRK test failure.

## Mitigation and corrective action

No HCRK source change was required. Retain dependency graph updates and verify recovery through later successful updater runs.

## Verification

The later workflow run [47395791316](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47395791316) passed after the corrective action. The original failed/cancelled run itself is not reclassified as successful.

## Project impact

GitHub's dependency graph updater failed to submit a dependency snapshot. HCRK source tests were not the cause.

## Recurrence prevention

Retain a focused regression test or workflow guard for this condition, execute the supported Python matrix, and link any recurrence to this record without replacing its identity.

## Related records

- HCRK-ER-000014

## Dated history

- 2026-12-04: Historical occurrence reconciled and recorded.
- 2026-12-04: Resolution supported by later passing workflow run 47395791316.

## Closure review

- GitHub Issue: [#12](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/12), closed as completed
- Corrective action: External recovery observed; no HCRK source fix required.
- Verification evidence: [Run 47395791316](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47395791316)
- Residual risk: Reopen if the same failure condition recurs.
