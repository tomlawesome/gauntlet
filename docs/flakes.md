# Flakes

Checks that failed and then passed on unchanged code. One entry per
sighting; a third sighting of the same check gets an issue.

## lint:go: runner out of disk while restoring the cache

- 2026-10-03 · 9bb92c5 (preview → main, !25) · pipeline 2029, job
  30713, `lint:go` · `no space left on device` while extracting the Go
  cache, then `go build` read a truncated module file (`expected
  'package', found 'EOF'`). The same commit passed on !24. A retry
  (job 30721) passed. Cause is the shared `light` runner's disk, not
  this project.

## test:go: module download

- 2026-12-01 · c7fe112 · pipeline 6179, job 74751, `test:go` · module download failed with "unexpected EOF"; passed on retry.

## lint:trivy and lint:secrets: runner cache and vulnerability-DB mirror unreachable (host)

Issue: #163.

- 2026-12-06 · b3e8660-based back-merge (!189) · pipeline 6597, jobs 79265 and 79267 (and retries 79337, 79338), `lint:trivy` and `lint:secrets` · `Failed to extract cache`; trivy's DB download from the mirror failed; the secret scan rebuilt its tool without the cache and hit the 5-minute timeout. A retry the next morning passed.
- 2026-12-07 · 90a156d (!195) · pipeline 6751, `lint:trivy` and `lint:secrets` · the same: trivy-db download `context deadline exceeded`; the secret scan hit the 5-minute timeout.

## Any job: runner could not reach GitLab to fetch the code (host)

- 2026-12-11 · ddac416 (!196) · pipeline 7180, job 85140, `lint:shellcheck` · `fatal: unable to access ... Could not connect to server` at the source fetch; passed on retry (job 85144).

## lint:script-tests: release-readiness_test.sh fails once under load

- 2026-12-12 · 4490c92 (main, after !205) · pipeline 7298, job 86499, `lint:script-tests` · `scripts/release-readiness_test.sh` failed, then passed all 52 checks when the same job ran it again a minute later to print its output. The runner host was heavily loaded. The failing run's output was thrown away, so the cause is not known; #177 makes the job keep it.
