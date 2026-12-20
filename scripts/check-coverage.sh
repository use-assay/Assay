#!/usr/bin/env bash
# The Go coverage floor (#779): per-package coverage may not go down.
#
# Compares the per-package coverage in a `go test -cover` log with the floor
# committed in docs/coverage-baseline.txt, and fails when a package drops by
# more than the tolerance. The floor is a ratchet: a rise beyond the tolerance
# also fails until the baseline is regenerated in the same PR, so the floor
# moves up with the code and a later PR cannot quietly give the gain back.
#
# Usage:
#   scripts/check-coverage.sh GO_TEST_LOG BASELINE            # compare
#   scripts/check-coverage.sh --write GO_TEST_LOG BASELINE    # (re)record
#
# `make coverage-baseline` runs the tests the way CI does and records the
# result; commit the file it writes.
#
# The log is the output of the CI test step (`go test -race -shuffle=on
# -covermode=atomic -coverprofile=... ./...`). Tolerance is in percentage
# points, 0.5 by default (COVERAGE_TOLERANCE): enough for the few statements
# whose coverage depends on scheduling under -race and -shuffle, far less than
# deleting a test costs.
#
# A package new since the baseline, or one in the baseline that no longer
# exists, also fails: the file is the documented floor for every package, so
# it has to name exactly the packages there are.
#
# Exit codes: 0 every package is at its floor; 1 at least one package is not
# (or a package's tests failed, so its coverage is unknown); 2 usage error or
# unreadable input.

set -euo pipefail

write=0
if [ "${1:-}" = "--write" ]; then
    write=1
    shift
fi
LOG=${1:-}
BASELINE=${2:-}
TOLERANCE=${COVERAGE_TOLERANCE:-0.5}
if [ -z "$LOG" ] || [ -z "$BASELINE" ] || [ ! -r "$LOG" ]; then
    echo "usage: $0 [--write] GO_TEST_LOG BASELINE" >&2
    exit 2
fi
if ! printf '%s' "$TOLERANCE" | grep -qE '^[0-9]+(\.[0-9]+)?$'; then
    echo "check-coverage: COVERAGE_TOLERANCE must be a non-negative number, got \"$TOLERANCE\"" >&2
    exit 2
fi

# The same line shapes scripts/coverage-report.sh reads. Packages with no
# statements at all ("? pkg [no test files]") have no coverage to hold and are
# left out; a package with statements and no tests reports 0.0% and is kept.
current=$(awk '
    /coverage: [0-9.]+% of statements/ {
        pkg = ""
        for (i = 1; i <= NF; i++) if ($i ~ /\//) { pkg = $i; break }
        for (i = 1; i <= NF; i++) if ($i == "coverage:") { pct = $(i + 1); break }
        sub(/%$/, "", pct)
        if (pkg != "") printf "%s\t%s\n", pkg, pct
        next
    }
    /^FAIL[ \t]/ && $2 ~ /\// { printf "%s\t!\n", $2 }
' "$LOG" | LC_ALL=C sort -u -t "$(printf '\t')" -k1,1)

if [ -z "$current" ]; then
    echo "check-coverage: no package coverage lines in $LOG" >&2
    exit 2
fi

if [ "$write" = 1 ]; then
    if printf '%s\n' "$current" | grep -q "$(printf '\t')!$"; then
        echo "check-coverage: tests failed in $LOG; not recording a baseline from a failing run:" >&2
        printf '%s\n' "$current" | awk -F '\t' '$2 == "!" { print "  " $1 }' >&2
        exit 1
    fi
    {
        echo "# Go coverage floor per package, in percent of statements (#779)."
        echo "# CI fails when a package drops more than 0.5 points below its line, and"
        echo "# when it rises more than that without this file being updated."
        echo "# Regenerate with \`make coverage-baseline\` and commit the result; see"
        echo "# CONTRIBUTING.md (\"Coverage\")."
        printf '%s\n' "$current"
    } > "$BASELINE"
    echo "check-coverage: recorded $(printf '%s\n' "$current" | wc -l | tr -d ' ') packages in $BASELINE"
    exit 0
fi

if [ ! -r "$BASELINE" ]; then
    echo "check-coverage: baseline $BASELINE is missing; record it with make coverage-baseline" >&2
    exit 2
fi

tab=$(printf '\t')
report=$(awk -F "$tab" -v tol="$TOLERANCE" '
    FNR == NR {
        if ($0 ~ /^#/ || $0 == "") next
        base[$1] = $2
        next
    }
    {
        seen[$1] = 1
        if ($2 == "!") { printf "FAILED\t%s\ttests failed, so its coverage is unknown\n", $1; next }
        if (!($1 in base)) { printf "NEW\t%s\t%s%%, not in the baseline\n", $1, $2; next }
        d = $2 - base[$1]
        if (d < -tol) printf "DROP\t%s\t%s%% -> %s%% (%.1f points)\n", $1, base[$1], $2, d
        else if (d > tol) printf "RISE\t%s\t%s%% -> %s%% (+%.1f points)\n", $1, base[$1], $2, d
    }
    END {
        for (p in base) if (!(p in seen)) printf "GONE\t%s\tin the baseline but not in the test run\n", p
    }
' "$BASELINE" - <<< "$current" | LC_ALL=C sort)

if [ -z "$report" ]; then
    echo "check-coverage: every package is within ${TOLERANCE} points of its floor in $BASELINE."
    exit 0
fi

printf '%s\n' "$report" | awk -F "$tab" '{ printf "%-6s %s  %s\n", $1, $2, $3 }'
echo
if printf '%s\n' "$report" | grep -qE "^(DROP|FAILED)$tab"; then
    echo "check-coverage: coverage went down. Restore the tests that covered it, or, if the"
    echo "code they covered is gone on purpose, record the new floor with"
    echo "\`make coverage-baseline\` and explain the drop in the PR."
else
    echo "check-coverage: the baseline is out of date. Record it with"
    echo "\`make coverage-baseline\` and commit $BASELINE in this PR, so the floor moves"
    echo "up with the code."
fi
exit 1
