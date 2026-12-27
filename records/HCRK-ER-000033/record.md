# HCRK-ER-000033 | ERCS baseline manifest omitted supporting record-library files

Permanent record ID: HCRK-ER-000033  
Canonical issue: [Issue #36](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/36)  
Current status: Monitoring  
Last reviewed: 2026-12-27

## Executive summary
The first Git-tree manifest verifier run correctly rejected an incomplete baseline inventory. The initial manifest covered the 32 JSON records, 32 Markdown case files, registry, and incident index, but omitted supporting files tracked beneath records/.

## Observed facts
- Failed workflow: [47461202739](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47461202739)
- Failed job: [145486905805](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47461202739/job/145486905805)
- Missing inventory: records/README.md, records/_TEMPLATE/record.json, records/_TEMPLATE/record.md, and 32 per-record evidence/README.md files.
- The verifier failed closed. No existing record content was shown to be corrupted.

## Classification
- Category: integrity-manifest-defect
- Severity: low
- Reproducibility: deterministic against the initial incomplete manifest.
- Project impact: ERCS integrity workflow stopped before downstream checks.

## Root-cause analysis
Manifest generation selected only registry, incident index, and record.json/record.md files. It did not enumerate every tracked file under records/.

## Mitigation and corrective action
1. Regenerate the manifest from the complete recursive Git tree.
2. Add this event to the registry and record library.
3. Add regression tests for changed, missing, duplicate, and unmanifested files.
4. Re-run manifest verification, adversarial validator tests, and live Issue reconciliation.

## Verification and recurrence prevention
- Regression test: manifest verifier rejects files not covered by the manifest.
- Verification environment: GitHub Actions, SHA-256 Git checkout.
- Verification result: Passed in workflow run [47461504674](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47461504674). The complete 113-file Git-tree manifest, 9 validator tests, 5 manifest tests, and 36 live Issue checks passed.
- Residual risk: the in-repository manifest is not an independent trust anchor.

## Evidence index
- [Failed workflow run](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47461202739)
- [Failed workflow job](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47461202739/job/145486905805)
- [Canonical Issue #36](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/issues/36)

## Dated history
- 2026-12-05: Record created.
- 2026-12-05: Root cause identified as an incomplete Git-tree selection filter.
- 2026-12-05: Corrective inventory and regression tests underway.

## Monitoring review
Mitigation verified in workflow run [47461504674](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47461504674). Full CI matrix [47461504699](https://github.com/HuffmanMainNode/Huffman-Cryptographic-Readiness-Kit/actions/runs/47461504699) passed on Python 3.11, 3.12, and 3.13. Keep monitoring until the governance baseline is merged and a scheduled default-branch reconciliation is observed.


## Review update — 2026-12-27

The record was re-reviewed during the mainline integrity hardening pass. Its original mitigation remains in place; the record remains under monitoring through the next scheduled integrity run.
