# Testnet replay

`replay/` is a recording of one complete scan on the Stellar testnet, served
offline by `TestTestnetReplayScan` (`internal/scan/testnet_replay_test.go`,
#752). It exists so that a full scan against testnet-shaped responses runs
on every `go test ./internal/scan/`, not only URL selection: the test builds
the scanner the way the CLI does, from `ASSAY_HORIZON_URL`, and the replayer
refuses any request it has no recording for, so a scan that drifted to
pubnet endpoints fails instead of reaching the network.

## How it was recorded

Recorded on 2026-12-23 with:

```sh
assay scan -network testnet -record internal/scan/testdata/testnet/replay \
  USDC-GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5
```

Every entry is the bytes the source sent; nothing is constructed or edited.

## Subject

| Asset | Network | Severity | Mechanics | Why |
| --- | --- | --- | --- | --- |
| `USDC-GBBD…FLA5` (Circle's testnet USDC) | testnet | medium | `auth_revocable`, `domain_unverified` | the issuer has `auth_revocable` set; its `home_domain`, centre.io, publishes a stellar.toml that does not list this testnet asset |

## Entries

| Request | Source |
| --- | --- |
| `GET horizon-testnet.stellar.org/assets?…` | the asset's flags |
| `GET horizon-testnet.stellar.org/accounts/GBBD…FLA5` | the issuer account |
| `POST soroban-testnet.stellar.org` | the SAC admin (`getLedgerEntries`) |
| `GET centre.io/.well-known/stellar.toml` | the issuer's SEP-1 document |

No StellarExpert request appears: curated reputation sources cover mainnet
only and are reported as not applicable on testnet (#743).

## Re-recording

Run the command above against the live testnet (CI never does), check that
the report still has the severity and mechanics in the table, and update this
file and the test together. Testnet is reset from time to time; Circle's
testnet USDC issuer has survived resets so far, but if it disappears, pick
another long-lived testnet issuer and record it the same way.
