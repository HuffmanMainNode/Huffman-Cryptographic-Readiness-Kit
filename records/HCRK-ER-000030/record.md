# HCRK-ER-000030 | CBOM TLS parsing and schema-test dependency failures

**Canonical GitHub Issue:** [#32](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/32)  
**Original workflow run:** [47395595431](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47395595431)  
**Verification run:** [47395780171](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47395780171)  
**Category:** test-regression  
**Severity:** medium  
**Current status:** Closed  
**Resolution:** fixed  
**Last reviewed:** 2026-12-04

## Executive summary

This file preserves one distinct historical workflow occurrence. It remains independently identified even when other runs share the same root cause.

## Observed facts

- Original run: 47395595431
- Original run conclusion: failure
- Evidence URL: https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47395595431
- TLS version extraction did not accept the common spaced form TLS 1.3; the schema test also imported jsonschema although it was absent from the development dependency extra.

## Expected behavior

The workflow should check out the SHA-256 repository, install the package, collect tests, and pass the supported Python matrix.

## Root-cause analysis

TLS version extraction did not accept the common spaced form TLS 1.3; the schema test also imported jsonschema although it was absent from the development dependency extra.

## Mitigation and corrective action

Accept whitespace in TLS version parsing and declare jsonschema as a development-only dependency.

## Verification

The later workflow run [47395780171](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47395780171) passed after the corrective action. The original failed/cancelled run itself is not reclassified as successful.

## Project impact

The recorded CI workflow failed in the affected checkout, package installation, test, or collection stage. Later successful CI verifies the corrective state but does not erase this occurrence.

## Recurrence prevention

Retain a focused regression test or workflow guard for this condition, execute the supported Python matrix, and link any recurrence to this record without replacing its identity.

## Related records

- HCRK-ER-000028

## Dated history

- 2026-12-04: Historical occurrence reconciled and recorded.
- 2026-12-04: Resolution supported by later passing workflow run 47395780171.

## Closure review

- GitHub Issue: [#32](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/32), closed as completed
- Corrective action: Documented above
- Verification evidence: [Run 47395780171](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47395780171)
- Residual risk: Reopen if the same failure condition recurs.
