# Testnet quickstart: issue a clawback asset and scan it

This guide issues a throwaway asset on Stellar testnet with clawback enabled,
then scans it with `-network testnet`. Its purpose is to let you reproduce a
trap end to end and watch which parts of the report change when the issuer
adds a `home_domain`. [first-15-minutes.md](first-15-minutes.md) covers the
same loop against pubnet assets; [networks.md](networks.md) explains how each
check behaves on testnet.

Every command below was run, in order, from a fresh clone on 2026-12-20
(macOS, `stellar` CLI 28.1.0, Go from `go.mod`). Testnet is reset
periodically, so the accounts you create will not last; nothing here costs
real funds.

## 0. What you need

- Go (see `go.mod`; `GOTOOLCHAIN=auto` fetches the right version).
- The [`stellar` CLI](https://developers.stellar.org/docs/tools/cli) for
  creating accounts and submitting transactions. Check with `stellar --version`.
- `curl` and `jq` for reading Horizon and the report.
- A network connection: everything here talks to testnet.

Run the commands from the root of the Assay clone.

## 1. Create and fund two testnet accounts

One account issues the asset; the other holds it. `--fund` asks Friendbot
for testnet lumens. The keys are stored by the `stellar` CLI under the given
names and are testnet-only.

```sh
stellar keys generate qs-issuer --network testnet --fund
stellar keys generate qs-holder --network testnet --fund
ISSUER=$(stellar keys address qs-issuer)
HOLDER=$(stellar keys address qs-holder)
echo "issuer: $ISSUER"
```

## 2. Give the issuer clawback power

Clawback requires the revocable flag as well (CAP-0035), so set both. The
flags must be set **before** anyone opens a trustline: clawback is fixed onto
each trustline when it is created.

```sh
stellar tx new set-options --source qs-issuer --network testnet \
  --set-revocable --set-clawback-enabled
```

## 3. Open a trustline and issue some of the asset

Horizon only publishes an asset record once a trustline to it exists, and
Assay reads the issuer flags from that record. The payment amount is in
stroops: `1000000000` is 100 TRAP.

```sh
stellar tx new change-trust --source qs-holder --network testnet \
  --line "TRAP:$ISSUER"
stellar tx new payment --source qs-issuer --network testnet \
  --destination "$HOLDER" --asset "TRAP:$ISSUER" --amount 1000000000
curl -s "https://horizon-testnet.stellar.org/assets?asset_code=TRAP&asset_issuer=$ISSUER" \
  | jq '._embedded.records[0].flags'
```

Expect `auth_revocable` and `auth_clawback_enabled` to be `true`.

## 4. Scan it with no home_domain

```sh
go run ./cmd/assay scan -network testnet "TRAP-$ISSUER" > before.json
jq '{severity, accountability, accountability_reason, undetermined, mechanics}' before.json
```

What the run on 2026-12-20 returned:

```json
{
  "severity": "high",
  "accountability": "unknown",
  "accountability_reason": "no_home_domain",
  "undetermined": false,
  "mechanics": ["auth_revocable", "auth_clawback_enabled", "domain_unverified"]
}
```

- **Severity is `high`.** The `capability` finding reports both
  `auth_revocable` (the issuer can freeze a balance) and
  `auth_clawback_enabled` (it can confiscate and burn one without the holder's
  signature). Severity comes from the ledger flags alone, so it is fully
  determined on testnet with no domain at all.
- **Accountability is undetermined: `unknown`, reason `no_home_domain`.**
  There is no published identity to check, so Assay does not say the claim
  failed; it says there was no claim. The `stellar.toml` source shows
  `"outcome": "failed"` for the same reason.
- **`undetermined` is `false`.** That field is about severity: every source the
  severity rests on answered. An unknown accountability does not make the
  severity a floor.
- The StellarExpert directory, blocklist and asset-rating sources are
  `not_applicable`: they cover pubnet only (see [networks.md](networks.md)).
- The `sac_admin` source is `failed` with `no contract instance entry`, because
  nobody has deployed this asset's Stellar Asset Contract. It is evidence
  only and never changes severity.

## 5. Add a home_domain and rescan

```sh
stellar tx new set-options --source qs-issuer --network testnet \
  --home-domain example.com
go run ./cmd/assay scan -network testnet "TRAP-$ISSUER" > after.json
jq '{severity, accountability, accountability_reason, undetermined}' after.json
jq -r '.findings[] | select(.check == "sep1-domain") | .reasoning' after.json
```

What the run on 2026-12-20 returned:

```json
{
  "severity": "high",
  "accountability": "unverified",
  "accountability_reason": "fetch_failed",
  "undetermined": false
}
```

The rescan picks up the new `home_domain` straight away; no cache needs
clearing.

- **Accountability is now determined: `unverified`.** The issuer made a claim,
  Assay tried to verify it, and it failed: `example.com` serves no
  `stellar.toml`, so the reason is `fetch_failed`. A domain whose
  `stellar.toml` loads but does not list `TRAP` and this issuer would give
  `not_claimed` instead.
- **Severity is unchanged.** A domain identifies who holds the power; it
  never makes clawback safer. Accountability is reported beside severity and
  never folded into it.

`home_domain` is a free-text field any account can set to any value, which is
why setting it alone proves nothing. Reaching `verified` takes the other half
of the round trip: the domain must publish
`https://<home_domain>/.well-known/stellar.toml` with a `[[CURRENCIES]]`
entry naming `code = "TRAP"` and this `issuer`. This guide does not do that
step, because it needs a domain you control; see
[checks.md](checks.md) for what the `sep1-domain` check accepts.

## 6. Clean up

The testnet accounts expire at the next testnet reset. To remove the local
keys now:

```sh
stellar keys rm --force qs-issuer
stellar keys rm --force qs-holder
rm before.json after.json
```
