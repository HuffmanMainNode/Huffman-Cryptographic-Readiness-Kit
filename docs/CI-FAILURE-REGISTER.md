# CI Failure Register and Corrective Actions

Last reviewed: 2026-12-04

Repository audit at review time: 58 Actions runs were returned by GitHub's first 100-run page: 25 concluded failure, 32 concluded success, and 1 was cancelled. This includes 18 HCRK CI failures and 2 GitHub-managed dependency-graph updater failures. The failures are historical immutable run records, not 20 failures in the current commit. The latest source-code CI run was #53 (run 47394756403), successful on all three Python versions with 113 tests passing in each. It adds a local SQLite authorization ledger with atomic nonce uniqueness, hash-chained allow/deny records, and a ledger verification command. Wheel/sdist build and offline installation also passed. It added a safe Ed25519 public-key export utility for agent/approver key registration. It validates signed default-deny agent policies, signed requests, and separate human approvals; wheel/sdist build and offline installation also passed. It added malformed-input hardening for firmware and transition-state validators. It added firmware-signing and hardware-root evidence validation while continuing to build wheel/sdist bundles, verify checksums, and install the core wheel offline. Run #44 exposed an unsafe dot-path acceptance in the bundle verifier; the defect was corrected and regression-tested in run #45. Run #40 added malformed-input tests and exposed an unhashable JSON evidence-kind value in the vendor validator; Python 3.13 failed one test and fail-fast cancelled the other two matrix jobs. The type guard and malformed-input handling are corrected in the next checkpoint. It added local asset and vendor evidence record validation with duplicate detection and evidence-state gates. It added a pre-authentication SSH KEXINIT advertisement parser and CLI command; the probe stops before key exchange or authentication. It added independently constrained TLS 1.2 and TLS 1.3 handshakes while explicitly reporting hybrid key exchange as unknown because the Python SSL API does not expose the negotiated group. It added Python AST import/call discovery, deterministic triage bands, and corrected the scanner file-count limit so skipped files count toward the cap. Run #33 exposed an over-escaped TLS-version expression in the first CBOM exporter commit; two matrix jobs reported the same test failure before concurrency/fail-fast cancelled the remaining job. The expression was corrected in the next commit and run #34 passed. The cancelled run is counted separately from the 20 completed failed runs.

This register preserves failed-run history. Failed runs are not deleted, rewritten, or described as successful. A later green run validates only the commit and workflow that actually ran.

## Executive finding

The burst of notifications was caused by two things working together:

1. Each individual file edit was committed directly to `main`. Each commit triggered a complete three-version Python matrix, so several rapid edits multiplied the number of workflow runs.
2. Several commits in that sequence contained the same unresolved CI defect. GitHub therefore repeated the same failure for Python 3.11, 3.12, and 3.13 on each commit.

There was also a separate GitHub-managed Dependabot dependency-graph update workflow. It is not the HCRK CI workflow and did not fail because of HCRK tests.

## Incident register

| Run(s) | Failure | Root cause | Corrective action | Current disposition |
|---|---|---|---|---|
| CI runs 1-4 (Dec 4) | Checkout failed on every Python matrix job | Standard checkout initialized a SHA-1 Git repository while the remote repository uses SHA-256 Git objects | Initialize local Git with `git init --object-format=sha256` before fetching | Corrected in the custom SHA-256 checkout |
| CI runs 5-6 | Tests failed | The version test expected `main(["--version"])` to return normally, but argparse correctly raises `SystemExit(0)`; the private-key-extension test exposed an exclusion-counting defect | Test the argparse exit contract and count excluded key-like files accurately | Corrected; later matrix runs passed |
| CI runs 15-24 | All three Python versions failed during package installation | The project retained the deprecated Apache license Trove classifier after moving to PEP 639 SPDX license metadata. Current setuptools rejects that combination | Remove the superseded license classifier; retain `license = "Apache-2.0"` | Corrected; later matrix runs passed |
| Dependabot graph update run 2 | Dependency snapshot submission returned HTTP 500 | GitHub's Dependency Snapshot API returned a server error while Dependabot submitted the detected pip graph. The updater log reports `snapshots_unavailable_graph_error` | No source-code defect was identified. Preserve dependency graph updates and retry on a later scheduled/triggered update | A later graph-update run completed successfully |
| CI warnings during earlier runs | Node.js 20 deprecation warning from setup-python | Workflow used `actions/setup-python@v5` | Upgrade to `actions/setup-python@v6` | Corrected |
| CI run 27 (commit c52e760, Dec 4) | SHA-256 checkout failed before tests with "could not read Username" | GitHub HTTPS fetch did not accept the attempted Bearer extraheader in this workflow context | Reverted to the previously verified temporary token-in-remote fetch, then immediately replace the remote URL with the public URL | Corrected |
| CI run 28 (commit d6d03ec, Dec 4) | SHA-256 checkout failed before tests with libcurl "bad argument" | Malformed Basic extraheader generated by shell escaping in the workflow | Use the previously verified temporary token URL only for the fetch and remove it from local Git config immediately afterward | Corrected; run 29 passed |
| CI run 29 (commit 3fce81f, Dec 4) | No failure | Final checkout method uses the previously verified temporary token URL, then removes it from local Git config | Confirmed SHA-256 checkout, package installation, compilation, tests, and CLI entry point across Python 3.11, 3.12, and 3.13 | Passed (run 47386501967) |
| CI run 30 (commit fd9d45e, Dec 4) | No failure | Added the initial X.509 certificate metadata inventory and regression tests | All 15 tests passed on Python 3.11, 3.12, and 3.13; compile and CLI checks also passed | Passed (run 47387864169) |
| CI run 31 (commit 3f27b2e, Dec 4) | No failure | Added scope-aware profile validation and regression tests | All 21 tests passed on Python 3.11, 3.12, and 3.13; SHA-256 checkout, package install, compilation, and CLI version check passed | Passed (run 47389264082) |
| CI run 32 (commit c8a3f9c, Dec 4) | No failure | Exposed profile validation through the CLI and added a CLI regression test | All 22 tests passed on Python 3.11, 3.12, and 3.13; package install, compilation, and CLI checks passed | Passed (run 47389406326) |
| CI run 33 (commit abbc0a6, Dec 4) | Two matrix jobs failed the CBOM TLS-version assertion; the third was cancelled by fail-fast/concurrency | The first CBOM exporter commit over-escaped the regular-expression word-boundary and whitespace tokens, so TLS 1.3 was not extracted | Corrected the regex in the next commit; added/retained a regression assertion for TLS 1.3 extraction | Overall run marked cancelled (47389659514); two jobs contain failed test evidence |
| CI run 34 (commit 9f01978, Dec 4) | No failure | Corrected CBOM TLS-version extraction | All 27 tests passed on Python 3.11, 3.12, and 3.13; SHA-256 checkout, package installation, compilation, and CLI checks passed | Passed (run 47389723084) |
| CI run 35 (commit 2dadada, Dec 4) | No failure | Added explicit transition-state validation and evidence gates | All 35 tests passed on Python 3.11, 3.12, and 3.13; package installation, compilation, and CLI checks passed | Passed (run 47390074293) |
| CI run 36 (commit 0fa510a, Dec 4) | No failure | Added non-executing Python AST import/call discovery, deterministic triage scores/bands, and bounded file counting | All 40 tests passed on Python 3.11, 3.12, and 3.13; package installation, compilation, and CLI checks passed | Passed (run 47390365769) |
| CI run 37 (commit d46d319, Dec 4) | No failure | Added separate TLS 1.2 and TLS 1.3 constrained handshake probes with per-version failure reporting | All 44 tests passed on Python 3.11, 3.12, and 3.13; package installation, compilation, and CLI checks passed | Passed (run 47390611376) |
| CI run 38 (commit 0c66fd6, Dec 4) | No failure | Added bounded SSH pre-authentication KEXINIT parsing and heuristic PQ/hybrid algorithm-name reporting | All 49 tests passed on Python 3.11, 3.12, and 3.13; package installation, compilation, and CLI checks passed | Passed (run 47390923895) |
| CI run 39 (commit d6c9bb2, Dec 4) | No failure | Added local asset and vendor evidence validators, duplicate detection, and evidence-state gates | All 62 tests passed on Python 3.11, 3.12, and 3.13; package installation, compilation, and CLI checks passed | Passed (run 47391261580) |
| CI run 40 (commit e51bc87, Dec 4) | Python 3.13 failed one malformed-input test; Python 3.11 and 3.12 cancelled by fail-fast | Vendor evidence validator performed set membership on an untrusted JSON `kind` value without first confirming it was a string | Add strict type guards, reject null arrays, and test malformed nested values across validators | Failed (run 47391520335); corrected in run 41 |
| CI run 41 (commit a8c9b11, Dec 4) | No failure | Added strict guards for malformed nested values, null-array rejection, migration-plan approval/verification gates, and remediation exception evidence checks | All 76 tests passed on Python 3.11, 3.12, and 3.13; package installation, compilation, and CLI checks passed | Passed (run 47391725594) |
| CI run 42 (commit aabd13a, Dec 4) | No failure | Added offline bundle builder/verifier, SHA-256 manifest, path safety and tamper tests | All 82 tests passed on Python 3.11, 3.12, and 3.13; bundle scripts were unit-tested, with full build smoke test scheduled in run 43 | Passed (run 47392022399) |
| CI run 43 (commit 10f08b1, Dec 4) | No failure | Added CI build smoke test for wheel/sdist, manifest generation, bundle verification | All 82 tests passed and wheel/sdist bundles built and verified on Python 3.11, 3.12, and 3.13 | Passed (run 47392184044) |
| CI run 44 (commit d5e9418, Dec 4) | Python 3.11 failed one path-safety test; Python 3.12 and 3.13 cancelled by fail-fast | Bundle verifier accepted the dot path `.` as a safe relative path; the new test exposed the missing rejection | Reject dot and NUL paths explicitly; add NUL-path test; retain path-traversal and symlink checks | Failed (run 47392338004); corrected in run 45 |
| CI run 45 (commit af24837, Dec 4) | No failure | Corrected bundle path validation and added an offline installation smoke test | All 85 tests passed on Python 3.11, 3.12, and 3.13; wheel/sdist build, SHA-256 manifest verification, and fresh-venv offline wheel installation passed | Passed (run 47392414022) |
| CI run 46 (commit cbbd12d, Dec 4) | No failure | Added firmware-signing and hardware-root evidence validator with LMS/XMSS and FIPS reference checks | All 93 tests passed on Python 3.11, 3.12, and 3.13; offline bundle build, verification, and installation passed | Passed (run 47392773998) |
| CI run 47 (commit eb5af6e, Dec 4) | No failure | Hardened firmware and transition validators against malformed nested JSON values | All 95 tests passed on Python 3.11, 3.12, and 3.13; offline bundle build, verification, and installation passed | Passed (run 47393007578) |
| CI run 48 (commit 2f82eb2, Dec 4) | Python 3.11 failed the signing CLI test; Python 3.12 and 3.13 cancelled by fail-fast | The signing CLI wrote its success summary over the signed JSON output file | Print the signing summary to stdout without rewriting the signed artifact; verify the resulting Ed25519 signature in the CLI test | Failed (run 47393481174); corrected in run 49 |
| CI run 49 (commit 2473210, Dec 4) | No failure | Fixed signing CLI output handling; added policy/request/approval signature checks and default-deny agent authorization | All 105 tests passed on Python 3.11, 3.12, and 3.13; wheel/sdist build, bundle verification, and offline core installation passed | Passed (run 47393589608) |
| CI run 50 (commit fc570f7, Dec 4) | No failure | Added Ed25519 public-key export from organization-managed PEM private keys | All 107 tests passed on Python 3.11, 3.12, and 3.13; offline bundle build, verification, and installation passed | Passed (run 47393854002) |
| CI run 51 (commit a3c722d, Dec 4) | Python 3.11 failed two agent-authorization tests; other matrix jobs cancelled by fail-fast | Ledger enforcement was introduced before all existing authorization tests were updated to supply a ledger path; valid requests were correctly denied without the required ledger | Update every authorization test to use an isolated ledger, preserving one explicit test for the no-ledger default-deny behavior | Failed (run 47394314069); corrected in run 53 |
| CI run 52 (commit df7e0e3, Dec 4) | Python 3.11 failed one approval test; other matrix jobs cancelled by fail-fast | A test-edit replacement updated only the first matching authorization call, leaving the valid human-approval test without its ledger path | Update all remaining test calls and keep a dedicated no-ledger denial test | Failed (run 47394471331); corrected in run 53 |
| CI run 53 (commit 91bd192, Dec 4) | No failure | Added required local SQLite ledger, transactional nonce uniqueness, hash-chained decision audit, and ledger verification | All 113 tests passed on Python 3.11, 3.12, and 3.13; wheel/sdist build, bundle verification, and offline core installation passed | Passed (run 47394756403) |
| CI run 38 (commit 0c66fd6, Dec 4) | No failure | Added bounded SSH pre-authentication KEXINIT parsing and heuristic PQ/hybrid algorithm-name reporting | All 49 tests passed on Python 3.11, 3.12, and 3.13; package installation, compilation, and CLI checks passed | Passed (run 47390923895) |
| CI run 37 (commit d46d319, Dec 4) | No failure | Added separate TLS 1.2 and TLS 1.3 constrained handshake probes with per-version failure reporting | All 44 tests passed on Python 3.11, 3.12, and 3.13; package installation, compilation, and CLI checks passed | Passed (run 47390611376) |

Run IDs and evidence are preserved in GitHub Actions history. Representative CI failures include 47375973828 (checkout mismatch), 47383448610 (test defects), 47385392290 (license metadata rejection), 47386182052 (unsupported Bearer header), and 47386351455 (malformed Basic header). The corrected checkout workflow passed all three Python versions in run 47386501967. Profile validation passed in runs 47389264082 and 47389406326. CycloneDX CBOM export passed in run 47389723084 (27 tests per Python version). The first CBOM attempt, run 47389659514, exposed a regex defect in TLS version extraction; it was corrected immediately and the replacement run passed. Dependabot graph-update run 47384587787 contains the HTTP 500 snapshot error; a later graph-update run 47385485743 succeeded.

## Why the notifications multiplied

The three-version matrix intentionally tests Python 3.11, 3.12, and 3.13. A single failing workflow could therefore show three failed jobs. During the repair sequence, multiple one-file commits each launched another matrix. That created a burst of near-identical failed notifications.

This was avoidable. Changes should have been grouped into one atomic commit or a feature branch and pull request, then validated once.

## CI controls now in place

- CI runs on changes to source code, tests, package metadata, or the workflow itself, not documentation-only edits.
- A concurrency group cancels superseded runs for the same ref when rapid pushes occur.
- Matrix fail-fast is enabled so a first failing version does not needlessly continue the other matrix jobs.
- The SHA-256 Git object format is initialized before fetch.
- The Actions token is used only for the initial fetch; the remote URL is reset to the unauthenticated public URL immediately after checkout.
- setup-python v6 avoids the previous Node.js 20 deprecation warning.
- Source compilation, unit tests, and the installed CLI entry point are checked.

A concurrency-canceled run is not a test failure. A workflow that never starts because a path filter excludes documentation-only changes is not a skipped test defect.

## Dependabot and dependency graph

The Dependabot graph updater is GitHub-managed and distinct from `.github/workflows/ci.yml`. Its one recorded HTTP 500 came from the GitHub Dependency Snapshot API, not from a failing HCRK test. A subsequent graph update succeeded. We are not disabling dependency graph visibility merely to hide a transient GitHub service error.

## Operational rule going forward

1. Group related edits into one commit.
2. Run local tests before pushing when a local environment is available.
3. Push one checkpoint and wait for the matrix result.
4. Investigate the first failing step and logs, not just the red status badge.
5. Never mark a failed run as resolved until a later run on the corrected commit passes.
6. Keep historical failures and this register as an audit trail.
