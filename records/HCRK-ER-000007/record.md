# HCRK-ER-000007 | CLI version test expected incorrect argparse behavior

**Canonical GitHub Issue:** [#9](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/9)  
**Original workflow run:** [47383587657](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47383587657)  
**Verification run:** [47383947179](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47383947179)  
**Category:** test-regression  
**Severity:** low  
**Current status:** Closed  
**Resolution:** fixed  
**Last reviewed:** 2026-12-04

## Executive summary

This file preserves one distinct historical workflow occurrence. It remains independently identified even when other runs share the same root cause.

## Observed facts

- Original run: 47383587657
- Original run conclusion: failure
- Evidence URL: https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47383587657
- The test expected main(['--version']) to return normally, but argparse correctly raises SystemExit(0).

## Expected behavior

The workflow should check out the SHA-256 repository, install the package, collect tests, and pass the supported Python matrix.

## Root-cause analysis

The test expected main(['--version']) to return normally, but argparse correctly raises SystemExit(0).

## Mitigation and corrective action

Update the test to assert the documented argparse exit contract.

## Verification

The later workflow run [47383947179](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47383947179) passed after the corrective action. The original failed/cancelled run itself is not reclassified as successful.

## Project impact

The recorded CI workflow failed in the affected checkout, package installation, test, or collection stage. Later successful CI verifies the corrective state but does not erase this occurrence.

## Recurrence prevention

Retain a focused regression test or workflow guard for this condition, execute the supported Python matrix, and link any recurrence to this record without replacing its identity.

## Related records

- HCRK-ER-000006

## Dated history

- 2026-12-04: Historical occurrence reconciled and recorded.
- 2026-12-04: Resolution supported by later passing workflow run 47383947179.

## Closure review

- GitHub Issue: [#9](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/9), closed as completed
- Corrective action: Documented above
- Verification evidence: [Run 47383947179](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47383947179)
- Residual risk: Reopen if the same failure condition recurs.
