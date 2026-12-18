#!/usr/bin/env bash
# Tests for scripts/check-changelog.sh against a temporary git repository.
# Covers public surface changes with and without a CHANGELOG.md entry,
# docs-only changes, unrelated internal changes, and the opt-out label.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
CHECK="$ROOT/scripts/check-changelog.sh"
TMPDIR=$(mktemp -d)
WORK="$TMPDIR/repo"

cleanup() {
    rm -rf "$TMPDIR"
}
trap cleanup EXIT

git -C "$TMPDIR" init --quiet "$WORK"
git -C "$WORK" config user.name 'Changelog test'
git -C "$WORK" config user.email 'changelog-test@example.invalid'
mkdir -p "$WORK/cmd/assay" "$WORK/internal/mechanics" "$WORK/internal/api" "$WORK/docs"
printf 'base\n' >"$WORK/cmd/assay/main.go"
printf 'base\n' >"$WORK/openapi.yaml"
printf 'base\n' >"$WORK/internal/mechanics/mechanics.go"
printf 'base\n' >"$WORK/internal/api/api.go"
printf '# Changelog\n\n## [Unreleased]\n' >"$WORK/CHANGELOG.md"
printf 'base\n' >"$WORK/docs/guide.md"
printf 'base\n' >"$WORK/internal/other.go"
git -C "$WORK" add .
git -C "$WORK" commit --quiet -m 'base'
BASE=$(git -C "$WORK" rev-parse HEAD)

reset_worktree() {
    git -C "$WORK" checkout --quiet --detach --force "$BASE"
    git -C "$WORK" clean -fdqx
}

commit_change() {
    local path=$1
    mkdir -p "$(dirname "$WORK/$path")"
    printf 'changed %s\n' "$path" >>"$WORK/$path"
    git -C "$WORK" add -- "$path"
    git -C "$WORK" commit --quiet -m "change $path"
}

check_case() {
    local name=$1
    local expected=$2
    shift 2
    local output rc

    set +e
    output=$(cd "$WORK" && "$CHECK" "$BASE" HEAD "$@" 2>&1)
    rc=$?
    set -e

    if [[ "$rc" -ne "$expected" ]]; then
        printf 'FAIL: %s (expected exit %s, got %s)\n%s\n' "$name" "$expected" "$rc" "$output" >&2
        return 1
    fi
    printf 'PASS: %s (exit %s)\n' "$name" "$rc"
}

run_probe_case() {
    local name=$1
    local expected=$2
    shift 2
    reset_worktree
    for path in "$@"; do
        commit_change "$path"
    done
    check_case "$name" "$expected"
}

run_probe_case 'docs-only change passes' 0 'docs/guide.md'
run_probe_case 'unrelated internal change passes' 0 'internal/other.go'
run_probe_case 'changelog-only change passes' 0 'CHANGELOG.md'

for path in \
    'cmd/assay/main.go' \
    'openapi.yaml' \
    'internal/mechanics/mechanics.go' \
    'internal/api/api.go'; do
    run_probe_case "public surface without changelog fails: $path" 1 "$path"
    run_probe_case "public surface with changelog passes: $path" 0 "$path" 'CHANGELOG.md'
done

reset_worktree
commit_change 'cmd/assay/main.go'
check_case 'opt-out label via argument passes' 0 --labels 'bug,skip-changelog'
export PR_LABELS='skip-changelog'
check_case 'opt-out label via environment passes' 0
unset PR_LABELS
export PR_LABELS='bug,enhancement'
check_case 'other labels do not opt out' 1
unset PR_LABELS

set +e
output=$(cd "$WORK" && "$CHECK" 2>&1)
rc=$?
set -e
if [[ "$rc" -ne 2 ]]; then
    printf 'FAIL: bad usage is unknown (expected 2, got %s)\n%s\n' "$rc" "$output" >&2
    exit 1
fi
printf 'PASS: bad usage is unknown (exit 2)\n'

reset_worktree
set +e
output=$(cd "$WORK" && "$CHECK" "$BASE" 'ref-that-does-not-exist' 2>&1)
rc=$?
set -e
if [[ "$rc" -ne 2 ]]; then
    printf 'FAIL: unresolvable head ref (expected 2, got %s)\n%s\n' "$rc" "$output" >&2
    exit 1
fi
printf 'PASS: unresolvable head ref (exit 2)\n'

printf 'test-check-changelog: all cases passed\n'
