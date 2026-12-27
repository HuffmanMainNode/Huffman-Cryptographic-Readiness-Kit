# HCRK-ER-000031 | Windows trust-store test fixture failed on Linux

**Canonical GitHub Issue:** [#33](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/33)  
**Original workflow run:** [47396987918](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47396987918)  
**Verification run:** [47397069943](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47397069943)  
**Category:** test-portability  
**Severity:** medium  
**Current status:** Closed  
**Resolution:** fixed  
**Last reviewed:** 2026-12-04

## Executive summary

This file preserves one distinct historical workflow occurrence. It remains independently identified even when other runs share the same root cause.

## Observed facts

- Original run: 47396987918
- Original run conclusion: failure
- Evidence URL: https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47396987918
- The Linux runner does not expose ssl.enum_certificates; the Windows adapter test attempted to monkeypatch the missing attribute without allowing creation.

## Expected behavior

The workflow should check out the SHA-256 repository, install the package, collect tests, and pass the supported Python matrix.

## Root-cause analysis

The Linux runner does not expose ssl.enum_certificates; the Windows adapter test attempted to monkeypatch the missing attribute without allowing creation.

## Mitigation and corrective action

Use monkeypatch with raising=False and make the fixture return store-specific entries.

## Verification

The later workflow run [47397069943](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47397069943) passed after the corrective action. The original failed/cancelled run itself is not reclassified as successful.

## Project impact

The recorded CI workflow failed in the affected checkout, package installation, test, or collection stage. Later successful CI verifies the corrective state but does not erase this occurrence.

## Recurrence prevention

Retain a focused regression test or workflow guard for this condition, execute the supported Python matrix, and link any recurrence to this record without replacing its identity.

## Related records

- No related record IDs assigned.

## Dated history

- 2026-12-04: Historical occurrence reconciled and recorded.
- 2026-12-04: Resolution supported by later passing workflow run 47397069943.

## Closure review

- GitHub Issue: [#33](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/33), closed as completed
- Corrective action: Documented above
- Verification evidence: [Run 47397069943](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47397069943)
- Residual risk: Reopen if the same failure condition recurs.
