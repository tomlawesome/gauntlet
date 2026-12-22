#!/bin/sh
# Refuses a release of code that has not passed the full gate (#178).
#
# A push to `main` runs no lint or test job, so release:version runs this
# instead: it proves that the tree on `main` is one whose own pipeline on
# `preview` passed. Pattern: promote what was tested, not a rebuild or a
# re-run of it (as orbit's promote_stable does, ai/orbit#1546).
#
#   1. The tested commit. Merging `preview` into `main` makes a merge
#      commit whose second parent is preview's tip. The two must hold the
#      same tree: if `main` had changes `preview` lacks, the merged result
#      was never tested. An ordinary commit stands for itself.
#   2. Its pipeline. GitLab must list a successful push pipeline on
#      `preview` for exactly that commit. That pipeline always runs every
#      lint and test job (job-rules_test.py holds it to that). Merge
#      request pipelines do not count, because one into a batch skips the
#      test jobs, nor do external ones, which run no job at all.
#
# Anything unknown is a refusal: there is no way to skip this check.
#
# Environment, all set by GitLab CI: CI_COMMIT_SHA, CI_API_V4_URL,
# CI_PROJECT_ID, CI_JOB_TOKEN. Needs git, curl and jq, and a checkout
# holding the commit and its parents. POSIX sh.

set -eu

refuse() {
  echo "tested-tree-check: refusing to release ${CI_COMMIT_SHA:-(no commit)}: $1" >&2
  exit 1
}

for name in CI_COMMIT_SHA CI_API_V4_URL CI_PROJECT_ID CI_JOB_TOKEN; do
  eval "value=\${$name:-}"
  [ -n "$value" ] || refuse "$name is not set"
done

tree_of() { git rev-parse --verify --quiet "$1^{tree}"; }

tree="$(tree_of "$CI_COMMIT_SHA")" || refuse "this checkout does not hold the commit"
# The commit object itself lists the parents, so a shallow checkout that
# lacks one is caught below instead of making a merge look ordinary.
parents="$(git cat-file commit "$CI_COMMIT_SHA" | sed '/^$/q' | sed -n 's/^parent //p')"
case "$(printf '%s\n' "$parents" | grep -c .)" in
  0 | 1) tested="$(git rev-parse --verify --quiet "$CI_COMMIT_SHA^{commit}")" ||
    refuse "the commit cannot be read" ;;
  2)
    tested="$(printf '%s\n' "$parents" | sed -n 2p)"
    tested_tree="$(tree_of "$tested")" ||
      refuse "this checkout does not hold $tested, the commit it merged"
    [ "$tree" = "$tested_tree" ] ||
      refuse "its files differ from $tested, the commit it merged, so the result was never tested"
    ;;
  *) refuse "it merges more than one commit" ;;
esac

# The token goes to curl in a file only this user can read, so it is never
# in a process listing or the log.
umask 077
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
trap 'exit 1' INT TERM
printf 'JOB-TOKEN: %s\n' "$CI_JOB_TOKEN" > "$work/header"

# No --location: curl would send the token on to wherever a redirect named.
curl --silent --show-error --fail --connect-timeout 10 --max-time 30 --retry 2 \
  -H "@$work/header" --output - \
  "$CI_API_V4_URL/projects/$CI_PROJECT_ID/pipelines?sha=$tested&ref=preview&source=push&status=success" \
  > "$work/pipelines.json" ||
  refuse "GitLab could not be asked about the pipeline of $tested"

# The filters are checked again here, on one and the same pipeline.
# shellcheck disable=SC2016  # $sha is jq's
id="$(jq -r --arg sha "$tested" '
  if type != "array" then error("not a list") else . end
  | first(.[] | select(.sha == $sha and .ref == "preview"
      and .source == "push" and .status == "success") | .id // "unnumbered")
' "$work/pipelines.json")" ||
  refuse "GitLab's answer about the pipeline of $tested could not be read"
[ -n "$id" ] ||
  refuse "no passed preview pipeline for $tested; wait for preview's own pipeline to pass, then try again"

echo "tested-tree-check: $CI_COMMIT_SHA holds the same files as $tested, which passed in preview pipeline $id"
