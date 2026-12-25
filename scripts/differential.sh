#!/usr/bin/env bash
# Weekly differential check over the attested set and pinned testnet asset
# (issues #302, #799).
#
# Re-runs the independent ledger derivation for every asset in the
# docs/deployment.md attested-assets table (pubnet leg), or for a single pinned
# asset with --asset (testnet leg), and reports the state from
# docs/differential.md. The check is deliberately about disagreement between
# two ledger routes, not about evidence freshness: `verify` may also report a
# hash mismatch (#24), so this script reads the differential state from its
# JSON rather than treating the whole command's exit code as the outcome.
#
# Usage:
#   scripts/differential.sh [--bin PATH] [--deployment PATH] [--rpc URL]
#                           [--network pubnet|testnet] [--asset CODE-ISSUER]
#
#   --bin PATH         assay binary to run (default: $ASSAY_BIN or ./assay).
#   --deployment PATH  markdown file holding the attested-assets table
#                      (default: docs/deployment.md relative to the repo root).
#   --rpc URL          Soroban RPC endpoint passed to `verify -differential`.
#                      Default: the binary's default (SDF testnet for testnet).
#   --network NAME     network to verify and scan (pubnet or testnet). When
#                      given, the script confirms Horizon's root
#                      network_passphrase (and RPC getNetwork when --rpc is
#                      set) BEFORE comparing. A passphrase mismatch always
#                      fails (exit 1).
#   --asset ASSET      single CODE-ISSUER asset to check instead of parsing
#                      --deployment (used by the testnet matrix leg).
#
# Exit codes:
#   0  every asset reached differential agreement (PASS).
#   1  at least one asset disagreed (DISAGREEMENT), a network passphrase
#      mismatch was detected, or a usage/table error occurred.
#      Disagreement and passphrase mismatch always fail the run.
#   2  no disagreement, but at least one asset was inconclusive (one side or
#      both sides produced no reading, or the command produced no differential
#      result). An upstream outage on pubnet is inconclusive, matching existing
#      behavior.
#   3  testnet leg skipped: RPC or Horizon unavailable (connection refused,
#      DNS failure, timeout, HTTP 5xx or 429). Reported as skipped, not failure.
#   4  testnet leg skipped: pinned asset or issuer not found on testnet (likely
#      after a testnet reset; refresh the pin). Reported as skipped, not failure.
#
# Precedence: 1 > 4 > 3 > 2 > 0.

set -u
set -o pipefail

BIN="${ASSAY_BIN:-./assay}"
DEPLOYMENT=""
RPC=""
NETWORK=""
SINGLE_ASSET=""

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
TIMEOUT_SECS="${ASSAY_RPC_TIMEOUT:-15}"

usage() {
    sed -n '2,/^$/p' "$SCRIPT_DIR/differential.sh" | sed 's/^# \{0,1\}//' >&2
    echo "usage: $0 [--bin PATH] [--deployment PATH] [--rpc URL] [--network pubnet|testnet] [--asset CODE-ISSUER]" >&2
}

while [ $# -gt 0 ]; do
    case "$1" in
        --bin) BIN="${2:-}"; shift 2 ;;
        --deployment) DEPLOYMENT="${2:-}"; shift 2 ;;
        --rpc) RPC="${2:-}"; shift 2 ;;
        --network) NETWORK="${2:-}"; shift 2 ;;
        --asset) SINGLE_ASSET="${2:-}"; shift 2 ;;
        -h|--help) usage; exit 0 ;;
        *) echo "differential: unknown argument $1" >&2; usage; exit 1 ;;
    esac
done

case "$NETWORK" in
    ""|pubnet|testnet) ;;
    *) echo "differential: unknown --network $NETWORK (expected pubnet or testnet)" >&2; exit 1 ;;
esac

if [ "$NETWORK" = "testnet" ] && [ -z "$RPC" ]; then
    RPC="https://soroban-testnet.stellar.org"
fi

if [ -z "$SINGLE_ASSET" ]; then
    if [ -z "$DEPLOYMENT" ]; then
        DEPLOYMENT="$REPO_ROOT/docs/deployment.md"
    fi
    if [ ! -f "$DEPLOYMENT" ]; then
        echo "differential: deployment file not found: $DEPLOYMENT" >&2
        exit 1
    fi
fi

if [ ! -x "$BIN" ] && ! command -v "$BIN" >/dev/null 2>&1; then
    if [ ! -x "$REPO_ROOT/$BIN" ] && [ ! -x "$BIN" ]; then
        echo "differential: assay binary not found: $BIN (build with: go build -o assay ./cmd/assay)" >&2
        exit 1
    fi
fi

# Classify whether an error string represents a network passphrase mismatch,
# a missing asset/issuer (e.g. after a testnet reset), or a transient outage.
# Prints one of: mismatch, not_found, outage, other.
classify_error() {
    python3 - "$1" <<'PY'
import re, sys
msg = (sys.argv[1] or "").lower()

if any(p in msg for p in (
    "network passphrase mismatch",
    "rpc serves a different network",
    "does not match the declared network",
    "contradicts horizon",
)):
    print("mismatch")
elif any(p in msg for p in (
    "horizon: not found",
    "no ledger entry for account",
    "returned status 404",
    "http 404",
)):
    print("not_found")
elif re.search(r'\b(500|502|503|504|429)\b', msg) or any(p in msg for p in (
    "connection refused",
    "connection reset",
    "no such host",
    "name or service not known",
    "temporary failure in name resolution",
    "timeout",
    "timed out",
    "deadline exceeded",
    "network is unreachable",
    "no route to host",
    "eof",
    "unavailable",
    "i/o timeout",
    "tls handshake",
)):
    print("outage")
else:
    print("other")
PY
}

# Pre-flight network passphrase confirmation. Verifies Horizon's root
# network_passphrase (and Soroban RPC getNetwork when --rpc is set) before any
# comparison runs. Passphrase mismatches always fail (exit 1); outages skip on
# testnet (exit 3) and are inconclusive on pubnet (exit 2).
check_network_endpoints() {
    local net="$1"
    local rpc="$2"
    local hz_url="${ASSAY_HORIZON_URL:-}"
    if [ -z "$hz_url" ]; then
        if [ "$net" = "testnet" ]; then
            hz_url="https://horizon-testnet.stellar.org"
        else
            hz_url="https://horizon.stellar.org"
        fi
    fi

    local result rc
    result="$(python3 - "$net" "$hz_url" "$rpc" "$TIMEOUT_SECS" <<'PY'
import json, socket, sys, urllib.error, urllib.request

net, hz_url, rpc_url, timeout_s = sys.argv[1], sys.argv[2].rstrip("/"), sys.argv[3], float(sys.argv[4])
expected = {
    "pubnet": "Public Global Stellar Network ; September 2015",
    "testnet": "Test SDF Network ; September 2015",
}[net]

def is_outage_http(code):
    return code == 429 or 500 <= code <= 599

def check_horizon():
    url = hz_url + "/"
    req = urllib.request.Request(url, headers={"Accept": "application/json", "User-Agent": "assay-differential"})
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            body = resp.read(1 << 20)
    except urllib.error.HTTPError as e:
        if is_outage_http(e.code):
            return ("outage", f"Horizon {url} returned HTTP {e.code}")
        return ("error", f"Horizon {url} returned HTTP {e.code}")
    except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as e:
        return ("outage", f"Horizon {url} unreachable: {e}")
    try:
        data = json.loads(body.decode("utf-8"))
    except Exception as e:
        return ("error", f"Horizon {url} returned invalid JSON: {e}")
    got = data.get("network_passphrase")
    if not isinstance(got, str) or not got.strip():
        return ("error", f"Horizon {url} returned missing or empty network_passphrase (expected {net} {expected!r})")
    if got != expected:
        return ("mismatch", f"Horizon {url} reports network_passphrase {got!r}, but declared network is {net} ({expected!r})")
    return ("ok", f"Horizon {url} confirmed {net}")

def check_rpc():
    if not rpc_url:
        return ("ok", "RPC pre-flight skipped (no --rpc configured)")
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "getNetwork"}).encode("utf-8")
    req = urllib.request.Request(
        rpc_url,
        data=payload,
        method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "assay-differential"},
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout_s) as resp:
            body = resp.read(1 << 20)
    except urllib.error.HTTPError as e:
        if is_outage_http(e.code):
            return ("outage", f"RPC {rpc_url} returned HTTP {e.code}")
        return ("error", f"RPC {rpc_url} returned HTTP {e.code}")
    except (urllib.error.URLError, TimeoutError, socket.timeout, OSError) as e:
        return ("outage", f"RPC {rpc_url} unreachable: {e}")
    try:
        data = json.loads(body.decode("utf-8"))
    except Exception as e:
        return ("error", f"RPC {rpc_url} returned invalid JSON: {e}")
    if data.get("error"):
        err = data["error"]
        return ("error", f"RPC {rpc_url} getNetwork error {err.get('code')}: {err.get('message')}")
    got = (data.get("result") or {}).get("passphrase")
    if not isinstance(got, str) or not got.strip():
        return ("error", f"RPC {rpc_url} getNetwork returned missing or empty passphrase (expected {net} {expected!r})")
    if got != expected:
        return ("mismatch", f"RPC {rpc_url} reports passphrase {got!r}, but declared network is {net} ({expected!r})")
    return ("ok", f"RPC {rpc_url} confirmed {net}")

for label, fn in (("horizon", check_horizon), ("rpc", check_rpc)):
    status, detail = fn()
    if status != "ok":
        print(f"{status}\t{detail}")
        sys.exit(0)
    print(f"ok\t{detail}")
PY
)" && rc=0 || rc=$?

    if [ "$rc" -ne 0 ]; then
        echo "differential: pre-flight network check failed unexpectedly" >&2
        exit 1
    fi

    while IFS=$'\t' read -r status detail; do
        [ -n "$status" ] || continue
        case "$status" in
            ok)
                echo "differential: $detail" >&2
                ;;
            mismatch)
                echo "MISMATCH network passphrase :: $detail"
                echo "result: FAIL — network passphrase mismatch (misconfiguration, not an outage)" >&2
                exit 1
                ;;
            outage)
                if [ "$net" = "testnet" ]; then
                    echo "SKIPPED testnet leg skipped: RPC unavailable — $detail"
                    echo "result: SKIPPED — testnet leg skipped: RPC unavailable" >&2
                    exit 3
                fi
                echo "INCONCLUSIVE network pre-flight :: $detail"
                echo "result: INCONCLUSIVE — upstream unavailable" >&2
                exit 2
                ;;
            *)
                if [ "$net" = "testnet" ]; then
                    echo "ERROR network pre-flight :: $detail"
                    echo "result: FAIL — $detail" >&2
                    exit 1
                fi
                echo "INCONCLUSIVE network pre-flight :: $detail"
                echo "result: INCONCLUSIVE — $detail" >&2
                exit 2
                ;;
        esac
    done <<< "$result"
}

if [ -n "$NETWORK" ]; then
    check_network_endpoints "$NETWORK" "$RPC"
fi

if [ -n "$SINGLE_ASSET" ]; then
    ASSETS="$SINGLE_ASSET"
    N_ASSETS=1
    echo "differential: pinned asset $SINGLE_ASSET (network ${NETWORK:-default})" >&2
else
    # Parse the attested-assets table. Its rows are the ones whose second column
    # is a Stellar issuer (G...), whose first column is the asset code, and which
    # carry the SAC/hash/encoding columns; that is the same table
    # scripts/reproducibility.sh reads. Requiring those columns matters: the live
    # addresses table also has a G... address in its second column ("Admin /
    # attester"), and that is an identity, not an asset. Emit CODE-ISSUER lines.
    if ! ASSETS="$(python3 - "$DEPLOYMENT" <<'PY'
import re, sys
path = sys.argv[1]
issuer_re = re.compile(r'^G[A-Z2-7]{55}$')
with open(path, encoding='utf-8') as f:
    for line in f:
        if not line.startswith('|'):
            continue
        cols = [c.strip().strip('`').strip() for c in line.strip().strip('|').split('|')]
        if len(cols) < 4:
            continue
        code, issuer = cols[:2]
        if code and issuer_re.match(issuer):
            print(f"{code}-{issuer}")
PY
)"; then
        echo "differential: failed to parse attested assets from $DEPLOYMENT" >&2
        exit 1
    fi
    if [ -z "$ASSETS" ]; then
        echo "differential: parsed 0 attested assets from $DEPLOYMENT; the table format may have changed" >&2
        exit 1
    fi
    N_ASSETS="$(printf '%s\n' "$ASSETS" | wc -l | tr -d ' ')"
    echo "differential: $N_ASSETS attested assets from $DEPLOYMENT" >&2
fi
echo "differential: binary $BIN${NETWORK:+, network $NETWORK}${RPC:+, rpc $RPC}" >&2

verify_args=()
if [ -n "$NETWORK" ]; then
    verify_args+=(-scan-network "$NETWORK")
    if [ "$NETWORK" = "testnet" ]; then
        verify_args+=(-registry-network testnet)
    fi
fi
if [ -n "$RPC" ]; then
    verify_args+=(-rpc "$RPC")
fi

agreement_count=0
disagreement_count=0
mismatch_count=0
inconclusive_count=0
outage_skip_count=0
missing_skip_count=0
disagreements=""
mismatches=""
inconclusives=""
skips=""

while IFS= read -r asset; do
    [ -n "$asset" ] || continue
    errfile="$(mktemp)"
    # The assay CLI times out internally after 60s; `timeout` is a backstop so
    # one hung asset cannot stall the whole scheduled run.
    if command -v timeout >/dev/null 2>&1; then
        out="$(timeout 90 "$BIN" verify -differential -json "${verify_args[@]}" "$asset" 2>"$errfile")" && rc=0 || rc=$?
    else
        out="$("$BIN" verify -differential -json "${verify_args[@]}" "$asset" 2>"$errfile")" && rc=0 || rc=$?
    fi
    detail="$(head -c 500 "$errfile" | tr '\n' ' ')"
    rm -f "$errfile"

    # The differential object is present even when verify exits non-zero for a
    # hash mismatch or an inconclusive hash outcome. Missing it means the
    # command failed before the differential check could report anything.
    parsed=""
    if [ -n "$out" ]; then
        parsed="$(printf '%s' "$out" | python3 -c '
import json, sys
try:
    d = json.load(sys.stdin).get("differential") or {}
except Exception:
    d = {}
state = d.get("state") or ""
reason = (d.get("reason") or "").replace("\t", " ")
if state:
    if state == "disagreement":
        primary = json.dumps(d.get("primary"), sort_keys=True, separators=(",", ":"))
        secondary = json.dumps(d.get("secondary"), sort_keys=True, separators=(",", ":"))
        reason += f"; scanner flags={primary}; Soroban RPC flags={secondary}"
    print(state + "\t" + reason)
' 2>/dev/null)" || true
    fi
    state="${parsed%%$'\t'*}"
    reason=""
    if [ -n "$parsed" ] && [ "$parsed" != "$state" ]; then
        reason="${parsed#*$'\t'}"
    fi

    case "$state" in
        agreement)
            agreement_count=$((agreement_count + 1))
            echo "PASS $asset"
            ;;
        disagreement)
            disagreement_count=$((disagreement_count + 1))
            disagreements="${disagreements}${asset} :: ${reason:-both ledger routes answered with different flags}"$'\n'
            echo "DISAGREEMENT $asset :: ${reason:-both ledger routes answered with different flags}"
            ;;
        inconclusive_one_side|inconclusive_both_sides)
            kind="$(classify_error "${reason} ${detail}")"
            if [ "$kind" = "mismatch" ]; then
                mismatch_count=$((mismatch_count + 1))
                mismatches="${mismatches}${asset} :: ${reason:-$detail}"$'\n'
                echo "MISMATCH $asset :: ${reason:-$detail}"
            elif [ "$NETWORK" = "testnet" ] && [ -n "$SINGLE_ASSET" ] && [ "$kind" = "not_found" ]; then
                missing_skip_count=$((missing_skip_count + 1))
                skips="${skips}${asset} :: pinned asset not found on testnet (testnet may have reset; refresh pin) — ${reason:-$detail}"$'\n'
                echo "SKIPPED $asset :: pinned asset not found on testnet (testnet may have reset; refresh the pin) — ${reason:-$detail}"
            elif [ "$NETWORK" = "testnet" ] && [ -n "$SINGLE_ASSET" ] && [ "$kind" = "outage" ]; then
                outage_skip_count=$((outage_skip_count + 1))
                skips="${skips}${asset} :: testnet leg skipped: RPC unavailable — ${reason:-$detail}"$'\n'
                echo "SKIPPED $asset :: testnet leg skipped: RPC unavailable — ${reason:-$detail}"
            else
                inconclusive_count=$((inconclusive_count + 1))
                inconclusives="${inconclusives}${asset} :: ${state}${reason:+ — $reason}"$'\n'
                echo "INCONCLUSIVE $asset :: $state${reason:+ — $reason}"
            fi
            ;;
        *)
            msg="${detail:-verify produced no differential result (rc=$rc)}"
            kind="$(classify_error "$msg")"
            if [ "$kind" = "mismatch" ]; then
                mismatch_count=$((mismatch_count + 1))
                mismatches="${mismatches}${asset} :: ${msg}"$'\n'
                echo "MISMATCH $asset :: ${msg}"
            elif [ "$NETWORK" = "testnet" ] && [ -n "$SINGLE_ASSET" ] && [ "$kind" = "not_found" ]; then
                missing_skip_count=$((missing_skip_count + 1))
                skips="${skips}${asset} :: pinned asset not found on testnet (testnet may have reset; refresh pin) — ${msg}"$'\n'
                echo "SKIPPED $asset :: pinned asset not found on testnet (testnet may have reset; refresh the pin) — ${msg}"
            elif [ "$NETWORK" = "testnet" ] && [ -n "$SINGLE_ASSET" ] && [ "$kind" = "outage" ]; then
                outage_skip_count=$((outage_skip_count + 1))
                skips="${skips}${asset} :: testnet leg skipped: RPC unavailable — ${msg}"$'\n'
                echo "SKIPPED $asset :: testnet leg skipped: RPC unavailable — ${msg}"
            else
                inconclusive_count=$((inconclusive_count + 1))
                inconclusives="${inconclusives}${asset} :: ${msg}"$'\n'
                echo "INCONCLUSIVE $asset :: ${msg}"
            fi
            ;;
    esac
done <<< "$ASSETS"

echo "" >&2
echo "differential: $agreement_count agreement, $disagreement_count disagreement, $mismatch_count network-mismatch, $inconclusive_count inconclusive, $((outage_skip_count + missing_skip_count)) skipped (of $N_ASSETS)" >&2

if [ "$disagreement_count" -gt 0 ] || [ "$mismatch_count" -gt 0 ]; then
    if [ "$disagreement_count" -gt 0 ]; then
        echo "" >&2
        echo "DISAGREEMENTS (both ledger routes answered, differently — investigate; neither value is chosen):" >&2
        printf '%s' "$disagreements" >&2
    fi
    if [ "$mismatch_count" -gt 0 ]; then
        echo "" >&2
        echo "NETWORK PASSPHRASE MISMATCHES (misconfiguration, not an outage):" >&2
        printf '%s' "$mismatches" >&2
    fi
    echo "result: FAIL" >&2
    exit 1
fi

if [ "$missing_skip_count" -gt 0 ]; then
    echo "" >&2
    echo "SKIPPED (pinned testnet asset not found — testnet may have reset; refresh the pinned asset in .github/workflows/differential.yml and docs/differential.md):" >&2
    printf '%s' "$skips" >&2
    echo "result: SKIPPED (pinned asset missing)" >&2
    exit 4
fi

if [ "$outage_skip_count" -gt 0 ]; then
    echo "" >&2
    echo "SKIPPED (testnet leg skipped: RPC unavailable):" >&2
    printf '%s' "$skips" >&2
    echo "result: SKIPPED (RPC unavailable)" >&2
    exit 3
fi

if [ "$inconclusive_count" -gt 0 ]; then
    echo "" >&2
    echo "INCONCLUSIVE assets (one or both derivations produced no reading — not failures, not passes):" >&2
    printf '%s' "$inconclusives" >&2
    echo "An upstream outage or missing ledger entry is not a differential disagreement. Re-run when sources recover." >&2
    echo "result: INCONCLUSIVE" >&2
    exit 2
fi

echo "result: PASS — all $N_ASSETS differential reads agree" >&2
exit 0
