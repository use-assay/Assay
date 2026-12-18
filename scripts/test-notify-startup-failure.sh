#!/usr/bin/env bash
# Tests for scripts/notify-startup-failure.sh: a seeded startup_failure opens
# one tracking issue per required workflow, repeated detection updates the same
# issue, and clean runs create no issue churn. gh is a stub on PATH; nothing
# here talks to GitHub.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
NOTIFY="$ROOT/scripts/notify-startup-failure.sh"
TMPDIR=$(mktemp -d)

cleanup() {
    rm -rf "$TMPDIR"
}
trap cleanup EXIT

BIN="$TMPDIR/bin"
mkdir -p "$BIN"

cat >"$BIN/gh" <<'STUB'
#!/usr/bin/env bash
# Test double for gh: logs every call, serves `issue list` from
# $GH_STUB_ISSUES, serves `run list` from $GH_STUB_RUNS, fails everything when
# $GH_STUB_FAIL is set, fails only run list when $GH_STUB_RUNLIST_FAIL is set,
# and stashes the file a --body-file points at.
printf '%s\n' "$*" >>"$GH_STUB_LOG"
prev=""
for arg in "$@"; do
    if [[ "$prev" == "--body-file" ]]; then
        cp "$arg" "$GH_STUB_LOG.body"
    fi
    prev=$arg
done
if [[ -n "${GH_STUB_FAIL:-}" ]]; then
    echo "gh stub: forced failure" >&2
    exit 1
fi
if [[ "${1:-}" == "issue" && "${2:-}" == "list" ]]; then
    if [[ -n "${GH_STUB_ISSUES:-}" && -f "${GH_STUB_ISSUES:-}" ]]; then
        cat "$GH_STUB_ISSUES"
    fi
elif [[ "${1:-}" == "run" && "${2:-}" == "list" ]]; then
    if [[ -n "${GH_STUB_RUNLIST_FAIL:-}" ]]; then
        echo "gh stub: forced run list failure" >&2
        exit 1
    fi
    if [[ -n "${GH_STUB_RUNS:-}" && -f "${GH_STUB_RUNS:-}" ]]; then
        cat "$GH_STUB_RUNS"
    fi
elif [[ "${1:-}" == "issue" && "${2:-}" == "create" ]]; then
    echo "https://github.com/example/repo/issues/101"
fi
STUB
chmod +x "$BIN/gh"

export PATH="$BIN:$PATH"
export GITHUB_REPOSITORY="example/repo"
export GH_STUB_LOG="$TMPDIR/calls.log"
ISSUES="$TMPDIR/issues.txt"
RUNS="$TMPDIR/runs.txt"
WORKFLOW="CI"
TITLE="Required workflow startup failure: CI"

reset_state() {
    : >"$GH_STUB_LOG"
    rm -f "$GH_STUB_LOG.body" "$ISSUES" "$RUNS"
    unset GH_STUB_ISSUES GH_STUB_RUNS GH_STUB_FAIL GH_STUB_RUNLIST_FAIL
}

open_issues() {
    printf '%s\n' "$@" >"$ISSUES"
    export GH_STUB_ISSUES="$ISSUES"
}

seed_runs() {
    printf '%s\n' "$@" >"$RUNS"
    export GH_STUB_RUNS="$RUNS"
}

run_notify() {
    local name=$1
    local expected=$2
    shift 2
    local rc

    set +e
    "$NOTIFY" "$@" >"$TMPDIR/output" 2>&1
    rc=$?
    set -e

    if [[ "$rc" -ne "$expected" ]]; then
        printf 'FAIL: %s (expected exit %s, got %s)\n' "$name" "$expected" "$rc" >&2
        sed 's/^/    /' "$TMPDIR/output" >&2
        return 1
    fi
    printf 'PASS: %s\n' "$name"
}

assert_log() {
    local name=$1
    local pattern=$2

    if ! grep -q -- "$pattern" "$GH_STUB_LOG"; then
        printf 'FAIL: %s (no call matched %s)\n' "$name" "$pattern" >&2
        sed 's/^/    call: /' "$GH_STUB_LOG" >&2
        return 1
    fi
    printf 'PASS: %s\n' "$name"
}

refute_log() {
    local name=$1
    local pattern=$2

    if grep -q -- "$pattern" "$GH_STUB_LOG"; then
        printf 'FAIL: %s (unexpected call matched %s)\n' "$name" "$pattern" >&2
        sed 's/^/    call: /' "$GH_STUB_LOG" >&2
        return 1
    fi
    printf 'PASS: %s\n' "$name"
}

assert_body() {
    local name=$1
    local pattern=$2

    if ! [ -f "$GH_STUB_LOG.body" ] || ! grep -q -- "$pattern" "$GH_STUB_LOG.body"; then
        printf 'FAIL: %s (no body matched %s)\n' "$name" "$pattern" >&2
        [ -f "$GH_STUB_LOG.body" ] && sed 's/^/    body: /' "$GH_STUB_LOG.body" >&2
        return 1
    fi
    printf 'PASS: %s\n' "$name"
}

# A seeded startup failure with nothing open opens one tracking issue.
reset_state
seed_runs $'startup_failure\thttps://example/run/1\tfeature-x\t2026-12-18T10:00:00Z' \
    $'success\thttps://example/run/2\tfeature-y\t2026-12-17T10:00:00Z'
run_notify 'startup failure opens a tracking issue' 0 --workflow "$WORKFLOW"
assert_log 'recent pull_request runs are listed' "run list --repo example/repo --workflow CI --event pull_request"
assert_log "the issue carries the workflow in its title" "issue create --repo example/repo --title $TITLE"
assert_log 'the issue is labelled for filtering' "--label startup-failure"
assert_body 'the body links the failing run' "https://example/run/1"
assert_body 'the body names the affected branch' "feature-x"
assert_body 'the body explains startup_failure' "could not start the workflow"

# Repeated detection updates the same issue instead of opening another.
reset_state
open_issues $'42\tRequired workflow startup failure: CI'
seed_runs $'startup_failure\thttps://example/run/3\tfeature-z\t2026-12-18T11:00:00Z'
run_notify 'repeated detection comments on the open issue' 0 --workflow "$WORKFLOW"
assert_log 'the update goes to issue 42' "issue comment 42 --repo example/repo"
assert_body 'the update links the new run' "https://example/run/3"
refute_log 'no second issue is created' "issue create"

# Normal failures and successes are not startup_failure and do nothing.
reset_state
seed_runs $'success\thttps://example/run/4\tfeature-a\t2026-12-18T12:00:00Z' \
    $'failure\thttps://example/run/5\tfeature-b\t2026-12-18T12:05:00Z'
run_notify 'non-startup conclusions create nothing' 0 --workflow "$WORKFLOW"
refute_log 'no issue is created' "issue create"
refute_log 'nothing is commented' "issue comment"
refute_log 'nothing is closed' "issue close"

# Clean run with an open issue closes it.
reset_state
open_issues $'42\tRequired workflow startup failure: CI'
seed_runs $'success\thttps://example/run/6\tfeature-a\t2026-12-18T13:00:00Z'
run_notify 'clean run closes the tracking issue' 0 --workflow "$WORKFLOW"
assert_log 'the close comment goes to issue 42' "issue comment 42 --repo example/repo"
assert_log 'the issue is closed' "issue close 42 --repo example/repo"
refute_log 'nothing is created' "issue create"

# Duplicates are collapsed to the oldest issue, then updated.
reset_state
open_issues $'42\tRequired workflow startup failure: CI' \
    $'43\tRequired workflow startup failure: CI' \
    $'99\tRequired workflow startup failure: Release'
seed_runs $'startup_failure\thttps://example/run/7\tfeature-c\t2026-12-18T14:00:00Z'
run_notify 'duplicates are collapsed to one issue' 0 --workflow "$WORKFLOW"
assert_log 'the newest duplicate is closed' "issue close 43 --repo example/repo"
assert_log 'the survivor is updated' "issue comment 42 --repo example/repo"
refute_log 'still no new issue' "issue create"
refute_log 'an unrelated workflow issue is untouched' "comment 99"

# Multiple required workflows each get their own tracker.
reset_state
seed_runs $'startup_failure\thttps://example/run/8\tfeature-d\t2026-12-18T15:00:00Z'
run_notify 'multiple workflows are checked separately' 0 \
    --workflow "$WORKFLOW" --workflow "Release"
assert_log 'the first workflow issue is created' "issue create --repo example/repo --title Required workflow startup failure: CI"
assert_log 'the second workflow issue is created' "issue create --repo example/repo --title Required workflow startup failure: Release"

# A failed run list must not guess.
reset_state
export GH_STUB_RUNLIST_FAIL=1
run_notify 'a failed run list is fatal' 1 --workflow "$WORKFLOW"
unset GH_STUB_RUNLIST_FAIL
refute_log 'nothing is created after the listing failed' "issue create"

# A failed issue list must not risk a duplicate.
reset_state
export GH_STUB_FAIL=1
run_notify 'a failed issue list is fatal' 1 --workflow "$WORKFLOW"
unset GH_STUB_FAIL
refute_log 'nothing is created after the issue listing failed' "issue create"

# Usage errors are exit 2, distinct from a real failure.
reset_state
run_notify 'a missing workflow is a usage error' 2
run_notify 'an invalid limit is a usage error' 2 --workflow "$WORKFLOW" --limit 0
run_notify 'an unknown argument is a usage error' 2 --workflow "$WORKFLOW" --bogus

printf 'test-notify-startup-failure: all cases passed\n'
