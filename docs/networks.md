# Public, test and private networks

Assay reads one Stellar network per scan. The same asset code and issuer can
exist on both networks with different issuer flags, balances and contracts, so
every verdict is a statement about the network it was read from. This page lists
what changes on testnet for each check, the rules that make a report
undetermined, how the network is bound into the evidence, and the
`ASSAY_NETWORK` caveat.

## Choosing the network

`scan`, `attestation`, `history` and `serve` take `-network pubnet|testnet`.
Without a flag the network follows the Horizon endpoint; the default endpoint is
pubnet. `serve` also reads `ASSAY_SCAN_NETWORK`.

```sh
./assay scan -network testnet CODE-ISSUER
./assay serve -network testnet
ASSAY_SCAN_NETWORK=testnet ./assay serve
```

`-horizon URL` (or `ASSAY_HORIZON_URL`) chooses the Horizon instance. An SDF
host names its own network: `horizon-testnet.stellar.org` is testnet and
`horizon.stellar.org` is pubnet. Any other host is not recognized, so the
network must be declared with `-network`. A `-network` that contradicts an SDF
Horizon URL is refused at startup, and a network that cannot be named is an
error rather than a guess.

In addition to the hostname check, live scans fetch the Horizon root document
(`GET <horizon-url>/`) once at startup and compare its `network_passphrase`
with the declared network's passphrase. A mismatch, missing passphrase, or
fetch failure fails fast before any scan runs, naming both values on mismatch.
Pass `-skip-network-check` to skip only this passphrase fetch (for offline
replay); it prints a warning to stderr and keeps the host-based check. `-replay`
skips the fetch automatically without making a network request.

`verify` and `registry-history` use `-registry-network` (default `testnet`) for the
registry's network. `verify` also defaults its `-registry-rpc` to the SDF
testnet endpoint.

One server scans one network. The history log does not record which network its
observations came from, so do not reuse a `-history` file (or the container's
`/data` volume) across networks.

## Checks on testnet

The table covers the default check set. The logic of every check is the same on
both networks; the difference is the source it is pointed at.

| Check | What changes on testnet |
| --- | --- |
| `capability` | Issuer flags are read from the testnet Horizon asset and account records. The SAC admin read (evidence only, never severity) defaults to the SDF testnet Soroban RPC, `https://soroban-testnet.stellar.org`. On pubnet that read is skipped unless `ASSAY_SAC_ADMIN_RPC_URL` is set. |
| `mutability` | No testnet-specific branch: it derives `auth_immutable` and the signer state from the same testnet Horizon records and reaches the same four states. |
| `sep1-domain` | `home_domain` and `stellar.toml` are fetched over HTTPS and are not per-network. A document whose optional `NETWORK_PASSPHRASE` names a different network is recorded as an attributed evidence entry quoting both values; severity and accountability are unchanged. |
| `reputation` | StellarExpert asset metadata is read from `/explorer/testnet/asset/CODE-ISSUER` instead of the `/explorer/public/asset/...` path. The StellarExpert directory and blocked-domain lookups have no testnet variant and use the same URLs on both networks. A SEP-0042 asset list whose declared network is not `testnet` is recorded as not applicable and does not count towards the verdict. |
| `trustline` (optional, not in the default set) | Reads the holder's trustline from the scanned network's Horizon. No testnet-specific branch. |

## Undetermined rules

The rules are the same on both networks. A finding that could not be answered
sets `undetermined` on that finding and on the report; `undetermined_checks`
names the check and `undetermined_by_source` counts the source that did not
answer. An undetermined scan is never reported as agreement and is never written
as an attestation.

- **`capability`** — the Horizon source did not answer or a flags copy is
  missing, or the two copies report a combination that CAP-0035 makes impossible
  (`auth_clawback_enabled` without `auth_revocable`). The second copy's
  disagreement is resolved to the more dangerous reading; only an unreadable or
  impossible reading leaves the finding undetermined.
- **`mutability`** — the flags that determine the state could not be read.
- **`reputation`** — a source did not answer (429, 5xx, timeout), or the issuer
  has no `home_domain`, so the domain-keyed blocklist cannot be looked up. A
  listing that did arrive still escalates even when the other source is down.
- **`sep1-domain`** does not set `undetermined`. A failed fetch is reported with
  its own `accountability_reason` (`fetch_failed`, `not_claimed`, `mismatch`,
  `no_home_domain`). "Could not check" is never rendered as "this is fine".

## What the network binds

- The report carries the full network passphrase in its `network` field. From
  preimage v3 (kept in v4) the evidence preimage contains the line
  `network<TAB>PASSPHRASE`, so a pubnet scan and a testnet scan of the same
  `CODE-ISSUER` hash differently. An attestation from one network cannot be
  replayed as the other.
- Horizon evidence URLs cite the Horizon instance that actually answered; a
  testnet scan cites the testnet host. StellarExpert asset metadata cites the
  `/explorer/testnet/...` URL.
- The asset's Stellar Asset Contract (SAC) address is derived from the network
  passphrase, so the same asset has a different SAC address on each network.
- The safety registry is a contract deployment. `verify` and `registry-history`
  default to the live testnet deployment; pass `-registry-network`, `-registry-rpc` and
  `-contract` to point at another.

## `ASSAY_NETWORK` caveat

`ASSAY_NETWORK` means two different things depending on the command:

- for `serve` it is the network to **scan**;
- for `verify` and `registry-history` it names the **registry's** network.

For one release the registry commands warn when falling back to this variable.
Use `ASSAY_REGISTRY_NETWORK` for the registry and `ASSAY_SCAN_NETWORK` for
the live scan. On `verify`, `-scan-network` and `-registry-network` override
them independently. See [the Quickstart example](cli.md#standalone-quickstart)
for private networks.

## Weekly testnet smoke test

The Testnet smoke workflow scans
`USDC-GA2BYV7QJ75ZAZXQBEDX5CAYXIRMXELJYRK5O6IHF2RLCDKVQU2ZSKBU`
through the local HTTP server on Tuesdays at 07:00 UTC or on manual dispatch.
This is a test fixture observed on testnet Horizon, with no claim about its
issuer. After a testnet reset, check the asset on Horizon and update the pin
here and in the workflow. An unavailable asset or network is inconclusive.
Scheduled runs use the existing tracking issue helper.

## Related

[docs/cli.md](cli.md) documents the flags; [docs/checks.md](checks.md)
documents what each check concludes; [docs/contract-interface.md](contract-interface.md)
has the preimage encoding.
