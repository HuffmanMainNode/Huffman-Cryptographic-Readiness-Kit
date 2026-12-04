# Contribution and CI Notification Workflow

## Expected contributor workflow

1. Create a focused branch for a coherent change.
2. Make related edits together.
3. Run the local checks from the user guide.
4. Open a pull request.
5. Wait for one CI matrix against the pull-request merge ref.
6. Resolve failures before merging.
7. Merge the validated change and retain the PR's evidence.

Avoid one-file-at-a-time commits directly to `main` for a multi-file feature. The CI workflow uses concurrency cancellation for rapid updates to the same ref, but canceled runs should still be understood as superseded validation, not a passing result.

## Why some edits do not trigger CI

Documentation-only changes do not execute Python code and are excluded from the CI path filters. Changes to package metadata, Python source, tests, or the CI workflow trigger the matrix. Use `workflow_dispatch` to request a manual full run.

## Notification controls

GitHub's notification preferences are controlled by the repository user. HCRK cannot change personal notification settings. To reduce noise, subscribe to the repository's Actions notifications selectively and prefer pull-request review notifications over every push event. Do not disable security alerts merely to reduce CI noise.

## Failure reporting

A failed workflow must include the run URL, commit, failing job, failing step, error excerpt, root cause, corrective commit, and subsequent verification run in [the CI Failure Register](CI-FAILURE-REGISTER.md).
