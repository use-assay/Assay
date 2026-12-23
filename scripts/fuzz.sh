#!/usr/bin/env bash
# Discover and run every Go fuzz target in the module for FUZZTIME.
# Shared by `make fuzz` and the GitHub Actions CI fuzz job so new Fuzz*
# targets are picked up automatically without editing Makefile or workflows.
set -euo pipefail

usage() {
  cat <<'EOF'
Usage: scripts/fuzz.sh [options] [FUZZTIME] [FILTER]

Discover and run every Go fuzz target in the module for FUZZTIME each.

Options:
  --list             Print discovered "<package> <target>" pairs and exit
  -f, --filter PAT   Run/list only targets where "<package> <target>" matches PAT (ERE)
  --fail-fast        Stop after the first failing fuzz target
  -h, --help         Show this help and exit

Environment:
  FUZZTIME           Duration per target (default: 5m; overridden by FUZZTIME arg)
  FUZZ_FILTER        Filter pattern (overridden by --filter or FILTER arg)
EOF
}

list_only=0
fail_fast=0
filter="${FUZZ_FILTER:-}"
fuzztime="${FUZZTIME:-5m}"
positional=()

while [ "$#" -gt 0 ]; do
  case "$1" in
    -h|--help)
      usage
      exit 0
      ;;
    --list)
      list_only=1
      shift
      ;;
    --fail-fast)
      fail_fast=1
      shift
      ;;
    -f|--filter)
      if [ "$#" -lt 2 ]; then
        echo "error: $1 requires a pattern argument" >&2
        exit 2
      fi
      filter="$2"
      shift 2
      ;;
    --filter=*)
      filter="${1#*=}"
      shift
      ;;
    --)
      shift
      while [ "$#" -gt 0 ]; do
        positional+=("$1")
        shift
      done
      ;;
    -*)
      echo "error: unknown option: $1" >&2
      usage >&2
      exit 2
      ;;
    *)
      positional+=("$1")
      shift
      ;;
  esac
done

if [ "${#positional[@]}" -gt 2 ]; then
  echo "error: unexpected extra arguments: ${positional[*]:2}" >&2
  usage >&2
  exit 2
fi

if [ "${#positional[@]}" -ge 1 ] && [ -n "${positional[0]}" ]; then
  fuzztime="${positional[0]}"
fi
if [ "${#positional[@]}" -ge 2 ] && [ -n "${positional[1]}" ]; then
  filter="${positional[1]}"
fi

# Discover (package, target) pairs from `go list ./...` and `go test -list`.
discover_targets() {
  local pkg list_out target
  while IFS= read -r pkg; do
    [ -n "$pkg" ] || continue
    list_out="$(go test "$pkg" -list '^Fuzz')"
    while IFS= read -r target; do
      [ -n "$target" ] || continue
      if [ -n "$filter" ] && ! grep -Eq -- "$filter" <<<"$pkg $target"; then
        continue
      fi
      printf '%s %s\n' "$pkg" "$target"
    done < <(printf '%s\n' "$list_out" | grep -E '^Fuzz' || true)
  done < <(go list ./...)
}

pairs=()
while IFS= read -r pair; do
  [ -n "$pair" ] || continue
  pairs+=("$pair")
done < <(discover_targets)

found="${#pairs[@]}"

if [ "$found" -eq 0 ]; then
  if [ -n "$filter" ]; then
    echo "error: no fuzz targets matched filter '$filter'" >&2
    exit 1
  fi
  if [ "${GITHUB_ACTIONS:-}" = "true" ]; then
    echo "::warning title=Fuzz::No fuzz targets found in the module; add a Fuzz* test to make this job meaningful."
  else
    echo "warning: no fuzz targets found in the module" >&2
  fi
  exit 0
fi

if [ "$list_only" -eq 1 ]; then
  printf '%s\n' "${pairs[@]}"
  exit 0
fi

passed=0
failed=0
failed_entries=()

for pair in "${pairs[@]}"; do
  pkg="${pair%% *}"
  target="${pair#* }"

  if [ "${GITHUB_ACTIONS:-}" = "true" ]; then
    echo "::group::fuzz $target ($pkg)"
  else
    echo "==> fuzz $target ($pkg) for $fuzztime"
  fi

  if go test "$pkg" -run '^$' -fuzz "^${target}$" -fuzztime "$fuzztime"; then
    passed=$((passed + 1))
    echo "PASS: $target ($pkg)"
  else
    failed=$((failed + 1))
    failed_entries+=("$pair")
    echo "FAIL: $target ($pkg)" >&2
    echo "  reproduce: go test $pkg -run '^$' -fuzz '^${target}\$' -fuzztime $fuzztime" >&2
    pkg_dir="$(go list -f '{{.Dir}}' "$pkg")"
    if [ -d "$pkg_dir/testdata/fuzz/$target" ]; then
      echo "  corpus: $pkg_dir/testdata/fuzz/$target" >&2
    fi
  fi

  if [ "${GITHUB_ACTIONS:-}" = "true" ]; then
    echo "::endgroup::"
  fi

  if [ "$fail_fast" -eq 1 ] && [ "$failed" -gt 0 ]; then
    break
  fi
done

echo "Summary: $passed/$found passed, $failed failed (fuzztime $fuzztime each)."

if [ "$failed" -ne 0 ]; then
  echo "Failed fuzz targets:" >&2
  for entry in "${failed_entries[@]}"; do
    pkg="${entry%% *}"
    target="${entry#* }"
    echo "  - $target ($pkg): go test $pkg -run '^$' -fuzz '^${target}\$' -fuzztime $fuzztime" >&2
  done
  exit 1
fi
