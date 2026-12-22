#!/bin/sh
# Exercises scripts/ci/tested-tree-check.sh (#178), the step release:version
# runs because a push to main no longer re-runs the gate. Contract:
#   - runs in a git checkout; CI_COMMIT_SHA, CI_API_V4_URL, CI_PROJECT_ID and
#     CI_JOB_TOKEN must all be set and non-empty, else non-zero;
#   - tested commit T: if CI_COMMIT_SHA is a merge commit, T is its second
#     parent and the merge's tree must equal T's tree, else non-zero with no
#     API call; an ordinary commit is its own T; an unreadable commit fails;
#   - asks through curl: GET $CI_API_V4_URL/projects/$CI_PROJECT_ID/pipelines
#     with sha=T, ref=preview, source=push, status=success;
#   - does not trust that filter: exit 0 only when the JSON array holds ONE
#     element whose sha is T, ref is preview, source is push and status is
#     success, all in the same element; anything else fails closed;
#   - CI_JOB_TOKEN goes in a JOB-TOKEN header read from a file (-H @file),
#     never in curl's arguments or in output;
#   - every refusal prints a line naming the commit checked.
# A fake curl is first on PATH and logs its arguments and the header file; no
# network. The real repository's git state is never touched: all git runs in a
# throwaway repository in a temp dir. The suite runs under umask 022 and 0027.
# TESTED_TREE_SCRIPT overrides the script under test (to try stand-ins).
# shellcheck disable=SC2015,SC2016  # A && pass || fail is the reporting idiom here
set -u

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SCRIPT="${TESTED_TREE_SCRIPT:-$ROOT/scripts/ci/tested-tree-check.sh}"

if [ ! -f "$SCRIPT" ]; then
  echo "FAIL: $SCRIPT does not exist"
  echo "tested-tree-check_test.sh: 1 failed (script missing)"
  exit 1
fi

TOKEN=fake-token-value-9f3a
suite() {
  TMP="$(mktemp -d)" || exit 2
  trap 'rm -rf "$TMP"' EXIT INT TERM
  FAILS=0
  pass() { echo "ok: $1"; }
  fail() { echo "FAIL: $1"; FAILS=$((FAILS + 1)); }

  mkdir "$TMP/bin" "$TMP/repo"
  cat > "$TMP/bin/curl" <<'FAKE'
#!/bin/sh
echo "curl $*" >> "$FAKE_CURL_LOG"
prev=
for a in "$@"; do
  case "$prev" in -H|--header) case "$a" in @*) sed 's/^/header-file: /' "${a#@}" >> "$FAKE_CURL_LOG" 2>/dev/null ;; esac ;; esac
  case "$a" in -H@*) sed 's/^/header-file: /' "${a#-H@}" >> "$FAKE_CURL_LOG" 2>/dev/null ;; esac
  prev=$a
done
printf '%s' "${FAKE_CURL_BODY:-}"
exit "${FAKE_CURL_RC:-0}"
FAKE
  chmod +x "$TMP/bin/curl"

  # A throwaway repository: main, preview, and three kinds of commit.
  G="git -C $TMP/repo -c user.name=t -c user.email=t@example.invalid -c commit.gpgsign=false -c core.hooksPath=/dev/null"
  $G init -q -b main && echo one > "$TMP/repo/f" && $G add f && $G commit -q -m base
  $G checkout -q -b preview && echo two > "$TMP/repo/f" && $G commit -q -am promoted
  P1="$($G rev-parse HEAD)"
  $G checkout -q main && $G merge -q --no-ff -m clean-merge preview
  M1="$($G rev-parse HEAD)"                         # merge, tree == P1's tree
  $G checkout -q -b preview2 preview && echo three > "$TMP/repo/f" && $G commit -q -am more
  P2="$($G rev-parse HEAD)"
  $G checkout -q main && $G merge -q --no-ff --no-commit preview2
  echo smuggled > "$TMP/repo/g" && $G add g && $G commit -q -m evil-merge
  M2="$($G rev-parse HEAD)"                         # merge, tree != P2's tree
  $G checkout -q -b plain preview && echo four > "$TMP/repo/f" && $G commit -q -am plain
  C1="$($G rev-parse HEAD)"                         # ordinary commit
  ZERO=0000000000000000000000000000000000000000

  # run DESC WANT SHA T BODY RC [ENV=VAL...]; T is the sha the body describes.
  # WANT: zero | nonzero | nocall (non-zero and no curl call).
  run() {
    d="$1" want="$2" sha="$3" body="$5" crc="$6"; shift 6
    : > "$TMP/log"
    OUT="$(cd "$TMP/repo" && env PATH="$TMP/bin:$PATH" FAKE_CURL_LOG="$TMP/log" \
      FAKE_CURL_BODY="$body" FAKE_CURL_RC="$crc" CI_COMMIT_SHA="$sha" \
      CI_API_V4_URL="https://gitlab.example.invalid/api/v4" CI_PROJECT_ID=42 \
      CI_JOB_TOKEN="$TOKEN" "$@" sh -c '[ -z "${UNSET_VAR:-}" ] || unset "$UNSET_VAR"; exec sh "$0"' "$SCRIPT" 2>&1)"
    RC=$?
    case "$want" in
      zero) [ "$RC" -eq 0 ] && pass "$d" || fail "$d -- exit $RC, want 0" ;;
      *)
        if [ "$RC" -eq 0 ]; then fail "$d -- exit 0, want non-zero"
        elif [ "$want" = nocall ] && grep -q '^curl ' "$TMP/log"; then fail "$d -- called curl"
        else pass "$d"; fi
        if [ "$RC" -ne 0 ] && [ -n "$sha" ]; then
          case "$OUT" in *"$sha"*|*"$(printf %.12s "$sha")"*) ;; *) fail "$d -- refusal does not name the commit" ;; esac
        fi ;;
    esac
    case "$OUT" in *"$TOKEN"*) fail "$d -- output leaks the token" ;; esac
    if grep '^curl ' "$TMP/log" | grep -qF -- "$TOKEN"; then fail "$d -- token in curl arguments"; fi
  }
  el() { # el SHA REF SOURCE STATUS: one pipeline object
    printf '{"id":9,"sha":"%s","ref":"%s","source":"%s","status":"%s"}' "$1" "$2" "$3" "$4"
  }

  run "merge commit, second parent has a green push pipeline on preview" zero "$M1" "$P1" "[$(el "$P1" preview push success)]" 0
  grep -q '^curl ' "$TMP/log" && pass "it asked curl" || fail "it never called curl"
  for q in "sha=$P1" "ref=preview" "source=push" "status=success" "projects/42/pipelines" "gitlab.example.invalid/api/v4"; do
    grep -qF -- "$q" "$TMP/log" && pass "request carries $q" || fail "request lacks $q"
  done
  grep -qF -- "header-file: JOB-TOKEN: $TOKEN" "$TMP/log" && pass "token sent as a JOB-TOKEN header from a file" || fail "no JOB-TOKEN header file with the token"
  run "ordinary commit is its own tested commit" zero "$C1" "$C1" "[$(el "$C1" preview push success)]" 0
  grep -qF -- "sha=$C1" "$TMP/log" && pass "ordinary commit: request uses its own sha" || fail "ordinary commit: request lacks sha=$C1"

  run "merge whose tree differs from its second parent: refused, no API call" nocall "$M2" "$P2" "[$(el "$P2" preview push success)]" 0
  run "unreadable commit" nonzero "$ZERO" "$ZERO" "[$(el "$ZERO" preview push success)]" 0
  run "empty list" nonzero "$M1" "$P1" '[]' 0
  run "wrong sha" nonzero "$M1" "$P1" "[$(el "$C1" preview push success)]" 0
  run "wrong ref batch-a" nonzero "$M1" "$P1" "[$(el "$P1" batch-a push success)]" 0
  run "wrong ref refs/merge-requests/1/head" nonzero "$M1" "$P1" "[$(el "$P1" refs/merge-requests/1/head push success)]" 0
  for s in external merge_request_event schedule; do
    run "wrong source $s" nonzero "$M1" "$P1" "[$(el "$P1" preview "$s" success)]" 0
  done
  for s in failed running canceled; do
    run "wrong status $s" nonzero "$M1" "$P1" "[$(el "$P1" preview push "$s")]" 0
  done
  run "right values spread over two elements" nonzero "$M1" "$P1" \
    "[$(el "$P1" preview external success),$(el "$P1" batch-a push success),$(el "$C1" preview push success)]" 0
  run "non-JSON body" nonzero "$M1" "$P1" 'not json at all' 0
  run "empty body" nonzero "$M1" "$P1" '' 0
  run "JSON object, 401" nonzero "$M1" "$P1" '{"message":"401 Unauthorized"}' 0
  run "curl fails though the body looks right" nonzero "$M1" "$P1" "[$(el "$P1" preview push success)]" 22
  for v in CI_API_V4_URL CI_PROJECT_ID CI_JOB_TOKEN; do
    run "empty $v" nonzero "$M1" "$P1" "[$(el "$P1" preview push success)]" 0 "$v="
  done
  run "empty CI_COMMIT_SHA" nonzero "" "$P1" "[$(el "$P1" preview push success)]" 0
  run "unset CI_API_V4_URL" nonzero "$M1" "$P1" "[$(el "$P1" preview push success)]" 0 UNSET_VAR=CI_API_V4_URL

  [ "$FAILS" -eq 0 ]
}

rc=0
for u in 022 0027; do
  echo "--- umask $u"
  ( umask "$u"; suite ) || rc=1
done
if [ "$rc" -ne 0 ]; then echo "tested-tree-check_test.sh: failed"; exit 1; fi
echo "tested-tree-check_test.sh: all passed"
