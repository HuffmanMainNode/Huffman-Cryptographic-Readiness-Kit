# HCRK-ER-000032 | ERCS validator rejected valid permanent IDs due to regex escaping

**Canonical Issue:** [#34](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/34)  
**Failed workflow:** [47413334605](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47413334605)  
**Failed job:** [145322399051](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47413334605/job/145322399051)  
**Category:** Validator defect  
**Severity:** Medium  
**Status:** Verification  
**Resolution:** Unresolved pending passing workflow  
**Next review:** 2026-12-11

## Executive summary

The new live-Issue validation extension rejected all valid record IDs because its regular expression was over-escaped. The record files were not shown to be corrupt. This is recorded independently and remains open until a corrected workflow passes.

## Observed facts

- Failed run: 47413334605
- The validator reported all 31 existing IDs as invalid.
- The failure occurred in the validator step, after SHA-256 checkout succeeded.

## Root cause

The ID regex matched a literal backslash sequence rather than six digits. The URL expression also contained unnecessary escaping.

## Mitigation

Replace the ID expression with a simple [0-9]{6} pattern and use character classes for canonical URL validation. Preserve registry-to-record consistency checks and live GitHub Issue-state checks.

## Verification

Pending. Do not close this Issue until a subsequent hosted run confirms the corrected validator accepts all records and checks their live Issue state.

## Project impact

The integrity validator could not complete its structural or live-Issue audit. The permanent record library remains intact, but its automated verification was blocked.

## Dated history

- 2026-12-04: Defect recorded from run 47413334605.
- 2026-12-04: Corrected validation expressions prepared; awaiting verification.
