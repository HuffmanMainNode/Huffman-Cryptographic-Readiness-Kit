# HCRK-ER-000006 | CLI and scanner regression tests

**Canonical GitHub Issue:** [#8](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/8)  
**Original workflow run:** [47383448610](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47383448610)  
**Verification run:** [47383947179](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47383947179)  
**Category:** test-regression  
**Severity:** medium  
**Current status:** Closed  
**Resolution:** fixed  
**Last reviewed:** 2026-12-04

## Executive summary

This file preserves one distinct historical workflow occurrence. It remains independently identified even when other runs share the same root cause.

## Observed facts

- Original run: 47383448610
- Original run conclusion: failure
- Evidence URL: https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47383448610
- The version test expected main(['--version']) to return normally although argparse raises SystemExit(0); the private-key-extension test also exposed a scanner exclusion-counting defect.

## Expected behavior

The workflow should check out the SHA-256 repository, install the package, collect tests, and pass the supported Python matrix.

## Root-cause analysis

The version test expected main(['--version']) to return normally although argparse raises SystemExit(0); the private-key-extension test also exposed a scanner exclusion-counting defect.

## Mitigation and corrective action

Correct the argparse exit-contract test and count excluded key-like files accurately.

## Verification

The later workflow run [47383947179](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47383947179) passed after the corrective action. The original failed/cancelled run itself is not reclassified as successful.

## Project impact

The recorded CI workflow failed in the affected checkout, package installation, test, or collection stage. Later successful CI verifies the corrective state but does not erase this occurrence.

## Recurrence prevention

Retain a focused regression test or workflow guard for this condition, execute the supported Python matrix, and link any recurrence to this record without replacing its identity.

## Related records

- No related record IDs assigned.

## Dated history

- 2026-12-04: Historical occurrence reconciled and recorded.
- 2026-12-04: Resolution supported by later passing workflow run 47383947179.

## Closure review

- GitHub Issue: [#8](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/8), closed as completed
- Corrective action: Documented above
- Verification evidence: [Run 47383947179](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47383947179)
- Residual risk: Reopen if the same failure condition recurs.
