# CI Failure Register and Corrective Actions

Last reviewed: 2026-12-04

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
| CI run 26 (commit c52e760, Dec 4) | SHA-256 checkout failed before tests with "could not read Username" | GitHub HTTPS fetch did not accept the attempted Bearer extraheader in this workflow context | Use Basic authentication header with base64-encoded `x-access-token:<GITHUB_TOKEN>`; do not persist token in remote URL | Corrected in the next workflow commit; awaiting matrix validation |

Run IDs and evidence are preserved in GitHub Actions history. Representative CI failures include 47375973828 (checkout mismatch), 47383448610 (test defects), and 47385392290 (license metadata rejection). Dependabot graph-update run 47384587787 contains the HTTP 500 snapshot error. Successful later runs include 47385479699 and 47385485176.

## Why the notifications multiplied

The three-version matrix intentionally tests Python 3.11, 3.12, and 3.13. A single failing workflow could therefore show three failed jobs. During the repair sequence, multiple one-file commits each launched another matrix. That created a burst of near-identical failed notifications.

This was avoidable. Changes should have been grouped into one atomic commit or a feature branch and pull request, then validated once.

## CI controls now in place

- CI runs on changes to source code, tests, package metadata, or the workflow itself, not documentation-only edits.
- A concurrency group cancels superseded runs for the same ref when rapid pushes occur.
- Matrix fail-fast is enabled so a first failing version does not needlessly continue the other matrix jobs.
- The SHA-256 Git object format is initialized before fetch.
- The Actions token is supplied as a one-command HTTP authorization header rather than persisted in the Git remote URL.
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
