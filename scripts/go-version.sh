#!/usr/bin/env bash
# Reads the module's Go floor from go.mod, the single source of truth for the
# Go version. CI's attest-reproducibility matrix and `make doctor` derive their
# values from this script rather than repeating a literal version.
#
# Usage:
#   scripts/go-version.sh           full version from go.mod
#   scripts/go-version.sh pin       major.minor.x line for the pinned leg
#   scripts/go-version.sh next      one newer minor line for the coverage leg
#   scripts/go-version.sh matrix    JSON matrix {"go-version":["...","..."]}
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
version=$(awk '$1 == "go" { print $2; exit }' "$ROOT/go.mod")

if ! printf '%s' "$version" | grep -qE '^[0-9]+\.[0-9]+(\.[0-9]+)?$'; then
    echo "go-version: go.mod has no valid go directive (got ${version:-<empty>})" >&2
    exit 1
fi

major=${version%%.*}
rest=${version#*.}
minor=${rest%%.*}
pin="${major}.${minor}.x"
next="${major}.$((minor + 1)).x"

case "${1:-version}" in
    version)
        printf '%s\n' "$version"
        ;;
    pin)
        printf '%s\n' "$pin"
        ;;
    next)
        printf '%s\n' "$next"
        ;;
    matrix)
        printf '{"go-version":["%s","%s"]}\n' "$pin" "$next"
        ;;
    *)
        echo "usage: $0 [version|pin|next|matrix]" >&2
        exit 2
        ;;
esac
