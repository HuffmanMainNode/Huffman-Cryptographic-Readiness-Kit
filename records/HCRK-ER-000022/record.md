# HCRK-ER-000022 | CBOM TLS version extraction regression in cancelled matrix run

**Canonical GitHub Issue:** [#24](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/24)  
**Original workflow run:** [47389659514](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47389659514)  
**Verification run:** [47389723084](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47389723084)  
**Category:** test-regression  
**Severity:** medium  
**Current status:** Closed  
**Resolution:** fixed  
**Last reviewed:** 2026-12-04

## Executive summary

This file preserves one distinct historical workflow occurrence. It remains independently identified even when other runs share the same root cause.

## Observed facts

- Original run: 47389659514
- Original run conclusion: cancelled; failed test-job evidence exists
- Evidence URL: https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47389659514
- The first CBOM exporter over-escaped regular-expression word-boundary and whitespace tokens, so TLS 1.3 extraction failed. The workflow conclusion was cancelled after fail-fast/concurrency, but two jobs contain failed-test evidence.

## Expected behavior

The workflow should check out the SHA-256 repository, install the package, collect tests, and pass the supported Python matrix.

## Root-cause analysis

The first CBOM exporter over-escaped regular-expression word-boundary and whitespace tokens, so TLS 1.3 extraction failed. The workflow conclusion was cancelled after fail-fast/concurrency, but two jobs contain failed-test evidence.

## Mitigation and corrective action

Correct the TLS-version extraction regular expression and retain a regression assertion for TLS 1.3 parsing.

## Verification

The later workflow run [47389723084](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47389723084) passed after the corrective action. The original failed/cancelled run itself is not reclassified as successful.

## Project impact

The recorded CI workflow failed in the affected checkout, package installation, test, or collection stage. Later successful CI verifies the corrective state but does not erase this occurrence.

## Recurrence prevention

Retain a focused regression test or workflow guard for this condition, execute the supported Python matrix, and link any recurrence to this record without replacing its identity.

## Related records

- No related record IDs assigned.

## Dated history

- 2026-12-04: Historical occurrence reconciled and recorded.
- 2026-12-04: Resolution supported by later passing workflow run 47389723084.

## Closure review

- GitHub Issue: [#24](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/24), closed as completed
- Corrective action: Documented above
- Verification evidence: [Run 47389723084](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47389723084)
- Residual risk: Reopen if the same failure condition recurs.
