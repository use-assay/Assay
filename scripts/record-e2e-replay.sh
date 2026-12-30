#!/usr/bin/env bash
# Re-records the replay the browser end-to-end tests serve (#612).
#
#   scripts/record-e2e-replay.sh [OUT_DIR]   (default internal/api/testdata/e2e/replay)
#
# It starts `assay serve -record` against the live public network, requests
# every scan the UI tests drive, shuts the server down (which writes the
# recording), and then applies the constructed edits documented in
# internal/api/testdata/e2e/README.md. Everything not named there is the bytes
# the sources actually sent. Needs network access, so it is never run by CI:
# CI only replays what this wrote.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
OUT=${1:-"$ROOT/internal/api/testdata/e2e/replay"}
ADDR=127.0.0.1:${E2E_RECORD_PORT:-18089}
TMP=$(mktemp -d)
trap 'kill "$PID" 2>/dev/null || true; rm -rf "$TMP"' EXIT

# The subjects. Each state the UI tests assert is keyed by its own URLs, so one
# recording serves all of them from one server.
CLEAR=AQUA-GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA
HIGH=USDZ-GAKTLPC4ZV37SSCITQ5IS5AQ4WPF4CF4VZJQPPAROSGXMYOATF5U6XPR
CRITICAL=DOGE-GA22IDJNHUMC3XKUCCBFNTQIJOUBWINC5GCXHLJ2V6KZ3OWAXCULNQ7P
UNDETERMINED=USDC-GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN
NOTFOUND=NOPE-GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA
# Further real assets held by the synthetic exposure account, so it has more
# than one page (the default page is 10).
EXTRA=(
  BERKSHIRE-GA22QHSHQEHDJS2ZOINSC77XPPQ24G5EFRJGVEIZLKC5FAW3PQ5XNSDQ
  SHX-GDSTRSHXHGJ7ZIVRBXEYE5Q74XUVCUSEKEBR7UCHEUUEK72N7I7KJ6JH
  XRP-GBXRPL45NPHCVMFFAYZVUVFFVKSIZ362ZXFP7I2ETNQ3QKZMFLPRDTD5
  yXLM-GARDNV3Q7YGT4AKSDF25LT32YSCCW4EV22Y2TV3I2PU2MMXJTEDL5T55
  EURC-GDHU6WRG4IEQXM5NZ4BMPKOXHW76MZM4Y2IEMFDVXBSDP6SJY4ITNPP2
  MOBI-GA6HCMBLTZS5VYYBCATRBRZ3BZJMAFUDKYYF6AH6MVCMGWMRDNSWJPIH
)
# Held by the exposure account; its asset record is replaced by a recorded
# Horizon outage, so its row is the "scan failed" state.
FAILED=yUSDC-GDGTVWSM4MGS4T7Z6W4RPWOCHE2I6RDFCIFZGS3DOA63LWQTRNZNTTFF

go build -o "$TMP/assay" "$ROOT/cmd/assay"
rm -rf "$OUT"
"$TMP/assay" serve -addr "$ADDR" -record "$OUT" >"$TMP/serve.log" 2>&1 &
PID=$!
for _ in $(seq 1 50); do curl -fsS "http://$ADDR/healthz" >/dev/null 2>&1 && break; sleep 0.2; done

get() { curl -sS -o /dev/null -w "%{http_code} $1\n" "http://$ADDR$1"; }
# Paced: StellarExpert throttles a burst, and a request that fails in
# transport is not recorded (a replay of it then fails), which would turn a
# complete subject into an undetermined one. The check at the end catches it.
for a in "$CLEAR" "$HIGH" "$CRITICAL" "$UNDETERMINED" "$NOTFOUND" "${EXTRA[@]}" "$FAILED"; do
  get "/api/v1/scan?asset=$a"
  sleep "${E2E_RECORD_PACE:-3}"
done

kill -INT "$PID"
wait "$PID" || true
test -f "$OUT/manifest.json" || { cat "$TMP/serve.log" >&2; echo "no recording written" >&2; exit 1; }

python3 - "$OUT" "$CLEAR" "$HIGH" "$CRITICAL" "$UNDETERMINED" "$FAILED" "${EXTRA[@]}" <<'PY'
import base64, hashlib, json, os, sys

out, clear, high, critical, undetermined, failed, *extra = sys.argv[1:]
mf = os.path.join(out, "manifest.json")
m = json.load(open(mf))
by_url = {e["url"]: e for e in m["entries"]}

def body_name(method, url):
    return hashlib.sha256(f"{method} {url}".encode()).hexdigest()[:16] + ".body"

def put(url, status, content_type, body, note):
    name = body_name("GET", url)
    with open(os.path.join(out, name), "wb") as f:
        f.write(body)
    old = by_url.get(url)
    if old and old["body"] != name:
        try: os.remove(os.path.join(out, old["body"]))
        except FileNotFoundError: pass
    by_url[url] = {"method": "GET", "url": url, "status": status,
                   "content_type": content_type, "body": name,
                   "recorded_at": m["recorded_at"], "constructed": note}

# 1. Complete subjects: StellarExpert's asset-metadata endpoint answered 402
#    (Payment Required) at recording time. Every subject except the
#    undetermined one gets the endpoint's documented "not listed" answer (404)
#    instead. The metadata only adds an evidence line; neither its value nor
#    its absence changes the verdict.
se = "https://api.stellar.expert/explorer/public/asset/"
for a in [clear, high, critical] + extra:
    put(se + a, 404, "application/json", b'{"error":"Not Found","status":404}\n',
        "404 in place of a live 402: see README")

#    The undetermined subject needs a source that can escalate to be down, so
#    its directory lookup is an outage.
put("https://api.stellar.expert/explorer/directory/" + undetermined.split("-", 1)[1], 503,
    "application/json", b'{"error":"Service Unavailable","status":503}\n',
    "directory outage for the undetermined subject: see README")

# 2. The synthetic exposure account. Its id is derived from a fixed phrase, so
#    it names nobody; its body has the shape of a real Horizon account record
#    and holds trustlines to the real assets recorded above.
def strkey(version, payload):
    data = bytes([version]) + payload
    crc = 0
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return base64.b32encode(data + crc.to_bytes(2, "little")).decode().rstrip("=")
account = strkey(6 << 3, hashlib.sha256(b"assay e2e synthetic exposure account").digest())
held = [clear, high, critical, undetermined] + extra + [failed]
balances = []
for a in held:
    code, issuer = a.split("-", 1)
    balances.append({
        "balance": "10.0000000", "limit": "922337203685.4775807",
        "buying_liabilities": "0.0000000", "selling_liabilities": "0.0000000",
        "last_modified_ledger": 50000000,
        "is_authorized": True, "is_authorized_to_maintain_liabilities": True,
        "is_clawback_enabled": a == high,
        "asset_type": "credit_alphanum4" if len(code) <= 4 else "credit_alphanum12",
        "asset_code": code, "asset_issuer": issuer,
    })
balances.append({"balance": "100.0000000", "buying_liabilities": "0.0000000",
                  "selling_liabilities": "0.0000000", "asset_type": "native"})
acct = {"id": account, "account_id": account, "sequence": "1", "subentry_count": len(held),
        "last_modified_ledger": 50000000, "thresholds": {"low_threshold": 0, "med_threshold": 0, "high_threshold": 0},
        "flags": {"auth_required": False, "auth_revocable": False, "auth_immutable": False, "auth_clawback_enabled": False},
        "balances": balances, "signers": [{"weight": 1, "key": account, "type": "ed25519_public_key"}],
        "data": {}, "num_sponsoring": 0, "num_sponsored": 0, "paging_token": account}
put("https://horizon.stellar.org/accounts/" + account, 200, "application/hal+json",
    (json.dumps(acct, indent=2) + "\n").encode(), "synthetic exposure account: see README")

# 3. The failed row: a Horizon outage on the asset record, in Horizon's own
#    problem+json shape.
code, issuer = failed.split("-", 1)
problem = {"type": "https://stellar.org/horizon-errors/service_unavailable",
           "title": "Service Unavailable", "status": 503,
           "detail": "The Horizon server is temporarily unable to serve this request (constructed for the e2e replay)."}
put(f"https://horizon.stellar.org/assets?asset_code={code}&asset_issuer={issuer}", 503,
    "application/problem+json", (json.dumps(problem) + "\n").encode(), "outage for the failed row: see README")

m["entries"] = sorted(by_url.values(), key=lambda e: (e["url"], e["method"]))
json.dump(m, open(mf, "w"), indent=2)
open(mf, "a").write("\n")
with open(os.path.join(out, "ACCOUNT"), "w") as f:
    f.write(account + "\n")
print(f"recording: {len(m['entries'])} entries; exposure account {account}")
PY

# The recording is only useful if it reproduces the states the UI tests
# assert. Check them by replaying, and refuse a recording that does not.
check() { # asset severity undetermined
  local got
  got=$("$TMP/assay" scan -replay "$OUT" "$1" 2>/dev/null |
    python3 -c 'import json,sys; r=json.load(sys.stdin); print(r["severity"], str(r["undetermined"]).lower())')
  [ "$got" = "$2 $3" ] || { echo "recording check: $1 replays as '$got', want '$2 $3'; re-run this script" >&2; exit 1; }
  echo "ok   $1: $got"
}
check "$CLEAR" clear false
check "$HIGH" high false
check "$CRITICAL" critical false
check "$UNDETERMINED" medium true
for a in "${EXTRA[@]}"; do
  "$TMP/assay" scan -replay "$OUT" "$a" 2>/dev/null |
    python3 -c 'import json,sys; r=json.load(sys.stdin); sys.exit(1 if r["undetermined"] else 0)' ||
    { echo "recording check: $a replays undetermined; re-run this script" >&2; exit 1; }
done
echo "recording verified"
