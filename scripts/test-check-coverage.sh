#!/usr/bin/env bash
# Tests scripts/check-coverage.sh against fixture `go test -cover` logs.
# Offline: nothing here runs go.
set -uo pipefail

here=$(cd "$(dirname "$0")" && pwd)
check="$here/check-coverage.sh"
dir=$(mktemp -d)
trap 'rm -rf "$dir"' EXIT
fail=0

log() { # NAME then lines; writes $dir/NAME.log
    local name=$1
    shift
    printf '%s\n' "$@" > "$dir/$name.log"
}

# expect NAME WANT_EXIT WANT_TEXT -- ARGS...
expect() {
    local name=$1 want=$2 text=$3
    shift 4
    local out rc
    out=$("$check" "$@" 2>&1)
    rc=$?
    if [ "$rc" != "$want" ] || ! printf '%s' "$out" | grep -qF -- "$text"; then
        echo "FAIL $name: exit $rc (want $want), output:"
        printf '%s\n' "$out" | sed 's/^/     /'
        fail=1
    else
        echo "ok   $name"
    fi
}

log base \
    "ok  	example.com/m/a	0.1s	coverage: 80.0% of statements" \
    "ok  	example.com/m/b	0.2s	coverage: 50.0% of statements" \
    "	example.com/m/c		coverage: 0.0% of statements" \
    "?   	example.com/m/d	[no test files]"
"$check" --write "$dir/base.log" "$dir/baseline.txt" >/dev/null || { echo "FAIL could not record the baseline"; exit 1; }

if grep -q "example.com/m/d" "$dir/baseline.txt"; then
    echo "FAIL a package with no statements was recorded"; fail=1
fi
if ! grep -q '^#' "$dir/baseline.txt"; then
    echo "FAIL the baseline has no header explaining it"; fail=1
fi

expect "unchanged coverage passes" 0 "every package is within" -- "$dir/base.log" "$dir/baseline.txt"

log jitter \
    "ok  	example.com/m/a	0.1s	coverage: 79.6% of statements" \
    "ok  	example.com/m/b	0.2s	coverage: 50.4% of statements" \
    "	example.com/m/c		coverage: 0.0% of statements"
expect "movement within the tolerance passes" 0 "every package is within" -- "$dir/jitter.log" "$dir/baseline.txt"

log removed \
    "ok  	example.com/m/a	0.1s	coverage: 61.2% of statements" \
    "ok  	example.com/m/b	0.2s	coverage: 50.0% of statements" \
    "	example.com/m/c		coverage: 0.0% of statements"
expect "removing tests fails" 1 "DROP   example.com/m/a  80.0% -> 61.2%" -- "$dir/removed.log" "$dir/baseline.txt"
expect "a drop says to restore the tests" 1 "coverage went down" -- "$dir/removed.log" "$dir/baseline.txt"

log raised \
    "ok  	example.com/m/a	0.1s	coverage: 80.0% of statements" \
    "ok  	example.com/m/b	0.2s	coverage: 72.5% of statements" \
    "	example.com/m/c		coverage: 0.0% of statements"
expect "a rise without a new baseline fails" 1 "RISE   example.com/m/b  50.0% -> 72.5%" -- "$dir/raised.log" "$dir/baseline.txt"
expect "a rise says to record the baseline" 1 "make coverage-baseline" -- "$dir/raised.log" "$dir/baseline.txt"
cp "$dir/baseline.txt" "$dir/raised-baseline.txt"
"$check" --write "$dir/raised.log" "$dir/raised-baseline.txt" >/dev/null
expect "the recorded rise passes" 0 "every package is within" -- "$dir/raised.log" "$dir/raised-baseline.txt"
if ! grep -qF "example.com/m/b	72.5" "$dir/raised-baseline.txt"; then
    echo "FAIL the raised figure is not in the recorded baseline"; fail=1
fi

log newpkg \
    "ok  	example.com/m/a	0.1s	coverage: 80.0% of statements" \
    "ok  	example.com/m/b	0.2s	coverage: 50.0% of statements" \
    "	example.com/m/c		coverage: 0.0% of statements" \
    "ok  	example.com/m/e	0.1s	coverage: 90.0% of statements"
expect "a package missing from the baseline fails" 1 "NEW    example.com/m/e" -- "$dir/newpkg.log" "$dir/baseline.txt"

log gone \
    "ok  	example.com/m/a	0.1s	coverage: 80.0% of statements" \
    "	example.com/m/c		coverage: 0.0% of statements"
expect "a package gone from the run fails" 1 "GONE   example.com/m/b" -- "$dir/gone.log" "$dir/baseline.txt"

log failed \
    "ok  	example.com/m/a	0.1s	coverage: 80.0% of statements" \
    "FAIL	example.com/m/b	0.2s" \
    "	example.com/m/c		coverage: 0.0% of statements"
expect "a failing package fails" 1 "FAILED example.com/m/b" -- "$dir/failed.log" "$dir/baseline.txt"
expect "a failing run is not recorded" 1 "not recording a baseline" -- --write "$dir/failed.log" "$dir/never.txt"
if [ -e "$dir/never.txt" ]; then
    echo "FAIL a baseline was written from a failing run"; fail=1
fi

COVERAGE_TOLERANCE=0.1 expect "a tighter tolerance catches the jitter" 1 "DROP   example.com/m/a" -- "$dir/jitter.log" "$dir/baseline.txt"
COVERAGE_TOLERANCE=abc expect "a bad tolerance is a usage error" 2 'got "abc"' -- "$dir/base.log" "$dir/baseline.txt"

log empty "nothing here"
expect "a log with no coverage lines is a usage error" 2 "no package coverage lines" -- "$dir/empty.log" "$dir/baseline.txt"
expect "a missing baseline is a usage error" 2 "make coverage-baseline" -- "$dir/base.log" "$dir/nope.txt"
expect "no arguments is a usage error" 2 "usage:" --

exit "$fail"
