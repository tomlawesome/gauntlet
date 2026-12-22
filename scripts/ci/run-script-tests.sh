#!/bin/sh
# Runs every scripts/*_test.sh and scripts/**/*_test.sh, each with the
# interpreter its shebang names, keeps going after a failure, prints one
# pass/fail line per file, then runs scripts/ci/job-rules_test.py and
# scripts/ci/renovate-config_test.py (python3, stdlib only). Exit 1 if
# anything failed. A new *_test.sh is picked up with no edit here (#123).
#
# Excluded, each with its reason:
#   scripts/ci/allowlist-scan_test.sh -- needs gitleaks and the private-details
#     runner's rules file (/etc/private-details/rules.toml); it is run by hand
#     on the host. Tracked by #123.
#
# job-rules_test.py needs python3, PyYAML and a clone of ai/agent-infra
# (AGENT_INFRA_DIR) holding the refs .gitlab-ci.yml pins.
# POSIX sh.

set -u

ROOT=$(cd "$(dirname "$0")/../.." && pwd)
cd "$ROOT" || exit 2

EXCLUDED="scripts/ci/allowlist-scan_test.sh"

fail=0
# Each test's output is kept from the one run, so a failure's own output
# is what the log shows. Running the file again to print it showed a
# different run: a test that failed once and passed the second time left
# "FAIL" above a passing log (docs/flakes.md, 2026-12-12).
out=$(mktemp) || exit 2
trap 'rm -f "$out"' EXIT
list=$(find scripts -name '*_test.sh' | LC_ALL=C sort)
[ -n "$list" ] || { echo "FAIL: no *_test.sh files found"; exit 1; }

for f in $list; do
  case " $EXCLUDED " in *" $f "*) echo "SKIP $f (excluded, see header)"; continue ;; esac
  interp=$(head -n 1 "$f" | sed -n 's/^#![[:space:]]*//p')
  case "$interp" in
    "") echo "FAIL $f (no shebang)"; fail=1; continue ;;
  esac
  # shellcheck disable=SC2086
  if $interp "$f" > "$out" 2>&1; then
    echo "PASS $f"
  else
    echo "FAIL $f (exit $?)"
    tail -n 40 "$out" | sed 's/^/    /'
    fail=1
  fi
done

if python3 -I scripts/ci/job-rules_test.py > "$out" 2>&1; then
  echo "PASS scripts/ci/job-rules_test.py"
else
  echo "FAIL scripts/ci/job-rules_test.py (exit $?)"
  tail -n 40 "$out" | sed 's/^/    /'
  fail=1
fi

if python3 -I scripts/ci/renovate-config_test.py > "$out" 2>&1; then
  echo "PASS scripts/ci/renovate-config_test.py"
else
  echo "FAIL scripts/ci/renovate-config_test.py (exit $?)"
  tail -n 40 "$out" | sed 's/^/    /'
  fail=1
fi

exit "$fail"
