# HCRK-ER-000032 | ERCS validator rejected valid permanent IDs due to regex escaping

**Canonical Issue:** [#34](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/34)  
**Failed workflow:** [47413334605](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47413334605)  
**Verification workflow:** [47413831514](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47413831514)  
**Category:** Validator defect  
**Severity:** Medium  
**Current status:** Closed  
**Resolution:** Fixed  
**Last reviewed:** 2026-12-04

## Executive summary

The live-Issue validation extension initially rejected all valid record IDs because its regular expression was over-escaped. The defect was recorded independently, corrected, and verified by a subsequent hosted workflow.

## Observed facts

- Failed run: 47413334605
- The validator reported all 31 then-existing IDs as invalid.
- The failure occurred in the validator step after SHA-256 checkout succeeded.

## Root cause

The ID regex matched a literal backslash sequence rather than six digits. The URL expression also contained unnecessary escaping.

## Mitigation

Replaced the ID expression with a simple [0-9]{6} pattern and used character classes for canonical URL validation. Added registry-to-record consistency checks and live GitHub Issue-state verification.

## Verification

**Verified:** [Run 47413831514](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47413831514) passed. The validator accepted all 32 records and completed live Issue-state checks.

## Project impact

The integrity validator could not complete its structural or live-Issue audit during the failed run. The permanent record library itself remained intact.

## Dated history

- 2026-12-04: Defect recorded from run 47413334605.
- 2026-12-04: Regex validation corrected.
- 2026-12-04: Corrected validator passed run 47413831514; Issue #34 closed as completed.

## Closure review

- Canonical Issue: [#34](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/34), closed
- Verification evidence: [Run 47413831514](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47413831514)
- Residual risk: Reopen if future records fail validation or live Issue state drifts.
