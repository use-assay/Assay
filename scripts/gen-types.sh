#!/usr/bin/env bash
# Regenerates clients/ts/assay.d.ts from openapi.yaml.
#
# The generator is pinned so a new openapi-typescript release cannot change the
# committed output without a deliberate version bump here. CI runs this script
# and fails when the result differs from the committed file.
set -euo pipefail

OPENAPI_TS_VERSION="7.13.0"

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

npx --yes "openapi-typescript@${OPENAPI_TS_VERSION}" openapi.yaml -o clients/ts/assay.d.ts
