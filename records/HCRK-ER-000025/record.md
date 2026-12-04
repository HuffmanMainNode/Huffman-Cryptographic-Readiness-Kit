# HCRK-ER-000025 | Agent signing CLI overwrote signed output

**Canonical GitHub Issue:** [#27](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/27)  
**Original workflow run:** [47393481174](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47393481174)  
**Verification run:** [47393589608](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47393589608)  
**Category:** test-regression  
**Severity:** high  
**Current status:** Closed  
**Resolution:** fixed  
**Last reviewed:** 2026-12-04

## Executive summary

This file preserves one distinct historical workflow occurrence. It remains independently identified even when other runs share the same root cause.

## Observed facts

- Original run: 47393481174
- Original run conclusion: failure
- Evidence URL: https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47393481174
- The signing CLI printed its success summary by rewriting the signed JSON output file, causing the CLI test to find no signature field.

## Expected behavior

The workflow should check out the SHA-256 repository, install the package, collect tests, and pass the supported Python matrix.

## Root-cause analysis

The signing CLI printed its success summary by rewriting the signed JSON output file, causing the CLI test to find no signature field.

## Mitigation and corrective action

Print the signing summary to stdout without rewriting the signed artifact; verify the Ed25519 signature in the CLI test.

## Verification

The later workflow run [47393589608](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47393589608) passed after the corrective action. The original failed/cancelled run itself is not reclassified as successful.

## Project impact

The recorded CI workflow failed in the affected checkout, package installation, test, or collection stage. Later successful CI verifies the corrective state but does not erase this occurrence.

## Recurrence prevention

Retain a focused regression test or workflow guard for this condition, execute the supported Python matrix, and link any recurrence to this record without replacing its identity.

## Related records

- No related record IDs assigned.

## Dated history

- 2026-12-04: Historical occurrence reconciled and recorded.
- 2026-12-04: Resolution supported by later passing workflow run 47393589608.

## Closure review

- GitHub Issue: [#27](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/27), closed as completed
- Corrective action: Documented above
- Verification evidence: [Run 47393589608](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47393589608)
- Residual risk: Reopen if the same failure condition recurs.
