#!/usr/bin/env bash
# The Assay changelog gate (#784).
#
# Fails a pull request that changes the public surface without touching
# CHANGELOG.md. The public surface is the CLI flags/usage, the HTTP routes and
# their OpenAPI document, and the report shapes consumers parse. A docs-only or
# internal-only PR passes without a changelog entry.
#
# Usage:
#   scripts/check-changelog.sh BASE HEAD [--labels LABEL,LABEL...]
#
# The opt-out label is `skip-changelog`: when present in --labels or in the
# PR_LABELS environment variable, the gate passes and says so. The CI job
# passes the pull request labels; locally omit it to check your branch.
#
# Exit codes: 0 passes or opted out; 1 a public surface change has no changelog
# entry; 2 usage/argument error.

set -u

BASE=${1:-}
HEAD=${2:-}
if [ -z "$BASE" ] || [ -z "$HEAD" ]; then
    echo "usage: $0 BASE HEAD [--labels LABEL,LABEL...]" >&2
    exit 2
fi
shift 2

LABELS=${PR_LABELS:-}
while [ $# -gt 0 ]; do
    case "$1" in
        --labels)
            if [ $# -lt 2 ]; then
                echo "check-changelog: --labels needs a value" >&2
                exit 2
            fi
            LABELS="$2"
            shift 2
            ;;
        -h|--help)
            sed -n '2,/^$/p' "$0" | sed 's/^# \{0,1\}//' >&2
            exit 0
            ;;
        *)
            echo "check-changelog: unknown argument $1" >&2
            exit 2
            ;;
    esac
done

for rev in "$BASE" "$HEAD"; do
    if ! git rev-parse --verify --quiet "$rev^{commit}" >/dev/null; then
        echo "check-changelog: $rev is not a commit I can resolve" >&2
        exit 2
    fi
done

# Paths whose change alters the documented public surface. Keep these tied to
# the examples named in #784: CLI flags/usage, HTTP routes, and report types.
PUBLIC_SURFACE=(
    "cmd/assay/main.go"                # CLI commands, flags and usage text
    "openapi.yaml"                     # HTTP routes and response schemas
    "internal/mechanics/mechanics.go"  # Report shape consumers parse
    "internal/api/api.go"              # HTTP API response shape
)

OPT_OUT_LABEL="skip-changelog"
if printf ',%s,' "${LABELS// /}" | grep -q ",${OPT_OUT_LABEL},"; then
    echo "check-changelog: public surface check skipped due to the ${OPT_OUT_LABEL} label."
    exit 0
fi

path_changed() {
    ! git diff --quiet "$BASE" "$HEAD" -- "$1"
}

HITS=()
for path in "${PUBLIC_SURFACE[@]}"; do
    if path_changed "$path"; then
        HITS+=("$path")
    fi
done

if [ ${#HITS[@]} -eq 0 ]; then
    echo "check-changelog: no public surface paths changed; no CHANGELOG entry required."
    exit 0
fi

if path_changed "CHANGELOG.md"; then
    echo "check-changelog: public surface changed and CHANGELOG.md was updated."
    exit 0
fi

echo "check-changelog: this PR changes the public surface without touching CHANGELOG.md:"
for path in "${HITS[@]}"; do
    echo "  $path"
done
echo
echo "Add an entry under [Unreleased] in CHANGELOG.md that says what changed for"
echo "CLI/API/report consumers. If no entry is appropriate, add the"
echo "\`${OPT_OUT_LABEL}\` label to the PR (documented in CONTRIBUTING.md)."
exit 1
