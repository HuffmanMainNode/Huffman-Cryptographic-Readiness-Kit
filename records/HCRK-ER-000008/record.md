# HCRK-ER-000008 | PEP 639 license metadata rejected

**Canonical GitHub Issue:** [#10](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/10)  
**Original workflow run:** [47384567170](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47384567170)  
**Verification run:** [47385485176](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47385485176)  
**Category:** package-build  
**Severity:** medium  
**Current status:** Closed  
**Resolution:** fixed  
**Last reviewed:** 2026-12-04

## Executive summary

This file preserves one distinct historical workflow occurrence. It remains independently identified even when other runs share the same root cause.

## Observed facts

- Original run: 47384567170
- Original run conclusion: failure
- Evidence URL: https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47384567170
- The legacy Apache license Trove classifier remained alongside SPDX license metadata; current setuptools rejected the superseded classifier during editable installation.

## Expected behavior

The workflow should check out the SHA-256 repository, install the package, collect tests, and pass the supported Python matrix.

## Root-cause analysis

The legacy Apache license Trove classifier remained alongside SPDX license metadata; current setuptools rejected the superseded classifier during editable installation.

## Mitigation and corrective action

Remove the superseded license classifier and retain license = Apache-2.0.

## Verification

The later workflow run [47385485176](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47385485176) passed after the corrective action. The original failed/cancelled run itself is not reclassified as successful.

## Project impact

The recorded CI workflow failed in the affected checkout, package installation, test, or collection stage. Later successful CI verifies the corrective state but does not erase this occurrence.

## Recurrence prevention

Retain a focused regression test or workflow guard for this condition, execute the supported Python matrix, and link any recurrence to this record without replacing its identity.

## Related records

- No related record IDs assigned.

## Dated history

- 2026-12-04: Historical occurrence reconciled and recorded.
- 2026-12-04: Resolution supported by later passing workflow run 47385485176.

## Closure review

- GitHub Issue: [#10](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/10), closed as completed
- Corrective action: Documented above
- Verification evidence: [Run 47385485176](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47385485176)
- Residual risk: Reopen if the same failure condition recurs.
