# `assay-attester`: dry-run and issuer watcher

`cmd/assay-attester` is the keyless half of the writer designed in
[attestation-writer.md](attestation-writer.md). It implements the parts that
need no key material:

- `--dry-run --once`: scan, derive `attest()` arguments, derive the SAC address, print, and stop before signing.
- `--watch`: report authorization-flag and `home_domain` changes on attested
  issuers as they land, and each use of clawback or freeze by one.
- `diff`: compare two dry-run outputs (used by CI).

**There is no signing mode.** Running without `--dry-run` or `--watch` is
refused, and no code path in this command loads a key. The full writer waits
on key custody ([#150](https://github.com/use-assay/Assay/issues/150), see
[attester-key.md](attester-key.md)) and the re-attestation runbook
([#145](https://github.com/use-assay/Assay/issues/145)). Until then, writes
go through `make attest`, one asset at a time.

## Configuration

```json
{
  "network": "testnet",
  "contract_id": "CBK4FBIHMDTXCUPE4E3ZDVSFJSCY5FJETTKNIQPN4LFJIKKIBLKIXQ73",
  "cadence": "24h",
  "watch_interval": "60s",
  "assets": [
    { "asset": "AQUA-GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA" }
  ]
}
```

| Field | Meaning |
| --- | --- |
| `network` | The **registry's** network: `testnet`, `pubnet`, `futurenet`, `standalone` or a full passphrase. The SAC address is derived for this network, not the scan's ([why](attestation-writer.md#2-what-is-signed)). |
| `contract_id` | The registry contract. Validated as a `C…` address. |
| `cadence` | The re-attestation schedule, as a Go duration. Recorded, not acted on by the dry-run. |
| `watch_interval` | How often `--watch` polls each issuer. Default `60s`. |
| `horizon_url` | The Horizon endpoint used for live scans and `--watch`. Defaults to the SDF Horizon for `scan_network`, or pubnet when neither is set. |
| `fixtures_dir` | Offline mode: scan from committed fixtures instead of live sources. Each asset must then name its `fixture` subject. |
| `scan_network` | The network scans read from (both live scans and fixture-mode reports). Defaults to the network `horizon_url` serves when it is an SDF host, or pubnet when neither is set. Must agree with `horizon_url` when both are set. |
| `assets` | The attested set, as `CODE-ISSUER`, each listed once. An empty list is refused: an empty run is an error. |

Unknown fields are an error, so a mistyped key cannot silently fall back to a
default. [`attested.json`](../attested.json) is the live attested set (the ten
assets in [deployment.md](deployment.md)). [`.github/attester/fixtures.json`](../.github/attester/fixtures.json)
is the offline set CI uses.

## Dry-run

```sh
go run ./cmd/assay-attester --config attested.json --dry-run --once
```

Each asset is scanned exactly as `assay scan` scans it. `attest.FromReport`
then derives the arguments, with the same refusals as `assay attestation`, and
the SAC address is derived for the registry's network. One line per asset,
tab-separated:

```
CODE-ISSUER  SAC  SEVERITY  FLAGS  EVIDENCE_HASH    would attest
CODE-ISSUER  SAC  refused   REASON                  attest refused the report
CODE-ISSUER  SAC  error     REASON                  the asset could not be evaluated
```

A would-attest line is `assay attestation -raw` with the asset and SAC address
in front. A refusal carries `attest`'s reason verbatim. Tabs and line breaks
in a reason are escaped (`\t`, `\n`) so each asset stays on one line. The SAC
address is printed even for a refusal: it depends only on the config.

Exit codes, as the design specifies:

| Code | Meaning |
| --- | --- |
| `0` | Every asset would be attested. |
| `1` | At least one asset was refused (undetermined, unevaluated, stale or inconsistent), and nothing failed. |
| `2` | An operational failure: config, scan transport, fixture or derivation. Wins over `1`: an asset that could not be looked at says nothing about whether it would have been refused. |

`--once` is required. A scheduled loop is not implemented; let cron or a CI
timer repeat the pass.

## Dry-run in CI

`.github/workflows/attester-dry-run.yml` runs on pull requests that touch
`internal/mechanics`, `internal/attest`, `internal/scan` or the attester
itself. It runs the dry-run over `.github/attester/fixtures.json` on the PR's
base and head, entirely offline. Then `assay-attester diff BASE HEAD` posts
the per-asset changes to severity, flags, evidence hash, status and refusal
reason as the job summary.

The job is informational. A changed attestation is often the point of a
scanner PR, so a diff never fails it; it makes the change visible in review
rather than in the nightly reproducibility job. Only an operational failure
(exit 2) of the head dry-run fails the job. The fixture set includes VELO,
whose fixture is undetermined, so the expected head exit is `1`.

## Issuer watcher

```sh
go run ./cmd/assay-attester --config attested.json --watch
```

The watcher implements the read-only half of the design's `--watch`. For
each issuer behind the attested set, it records the issuer's current flags
and its newest operation. Then every `watch_interval` it reads the issuer's
new operations, and logs a `capability transition` JSON line the moment a
`set_options` changes an authorization flag. The line carries the issuer, its
attested assets, the flags before and after, the flags added and removed, and
the operation and transaction. It never attests: it detects and reports.

The watcher also tracks each issuer's `home_domain`. When a `set_options`
changes it, the watcher logs a separate `home domain transition` line with the
issuer, its attested assets, the domain before and after (`""` means no
domain), and the operation and transaction. The domain moves no capability,
but it decides accountability and keys the blocklist lookup, so it is one of
the inputs that can change under an attestation ([freshness.md](freshness.md)).
Flag transitions are reported exactly as before.

Two details follow [freshness.md](freshness.md):

- **Filtering is client-side.** Horizon silently ignores `type=` on these
  endpoints (verified 2026-09-24), so the watcher fetches each issuer's full
  operation pages and keeps `set_options` itself.
- **Value changes, not records.** A `set_options` that sets a flag the issuer
  already has is a no-op, but Horizon still records it. The watcher applies
  each operation to the flags it knows and reports only actual changes. Failed
  transactions and `set_options` sourced by another account are ignored.
- **A cleared domain is read from effects.** Horizon writes `home_domain` on a
  `set_options` record only when the new value is non-empty. A `set_options`
  that clears the domain has no `home_domain` field at all; only its
  `account_home_domain_updated` effect shows `""` (verified on testnet
  2026-12-18). So when an issuer that has a domain submits a `set_options`
  without the field, the watcher reads that operation's effects
  (`/operations/{id}/effects`) to tell a clear from a change that left the
  domain alone. If that read fails, nothing of the operation is applied and
  the next poll retries it.

A failed poll is logged and retried from the same cursor on the next interval,
so a Horizon blip skips nothing.

### Powers exercised

Assay's severity reports what an issuer *can* do. The watcher also reports
when an attested issuer *does* it: it logs a `power exercised` JSON line for
each of these operations in the issuer's stream, when the transaction
succeeded and the issuer is the operation's source.

| Operation | Reported as | When |
| --- | --- | --- |
| `clawback` | `power: clawback` | Always. Carries the holder (`account`), `asset` and `amount`. |
| `clawback_claimable_balance` | `power: clawback` | Always. Carries the `balance_id`; Horizon's record names no asset or amount. |
| `set_trust_line_flags` | `power: freeze` | When it clears `authorized` without setting it. Carries the trustor, the asset, and `authorization`: `unauthorized`, or `authorized_to_maintain_liabilities` for a partial freeze. |
| `allow_trust` | `power: freeze` | When `authorize` is `false`. Same fields as above. |

Each line also carries the issuer, its attested assets, and the operation,
transaction and time. Events ride the same cursor and checkpoint as flag
transitions, so they are replayed after downtime with `--state` and reported
at least once.

What is deliberately not reported:

- A `set_trust_line_flags` that clears only
  `authorized_to_maintain_liabilities`. Whether that revokes anything depends
  on the trustline's previous state, which the record does not carry, and
  reporting a freeze that did not happen would overstate the issuer.
- Changes to a trustline's own clawback flag, and authorizations. They are
  not uses of a power against a holder.
- Operations by other accounts that appear in the issuer's stream, such as
  another issuer clawing back an asset this issuer holds.

**Reported only.** A use of a power changes no flag the watcher tracks and has
no effect on severity. The issuer already held the power, and its flags (and
so its severity) said so before the event. The event is evidence for a holder
to read. Nothing feeds it back into a scan, a severity or an attestation.

### Resuming across restarts (`--state`)

```sh
go run ./cmd/assay-attester --config attested.json --watch --state watch-state.json
```

**Without `--state`, downtime is a blind spot.** Each start takes the current
flags and the newest operation as its baseline. If an issuer sets and then
clears clawback while the watcher is down, the restart sees flags that match
the old ones and reports nothing. Trustlines opened in between keep clawback
(CAP-0035), so the change matters even though it was reversed.

With `--state PATH`, the watcher keeps each issuer's cursor, flags and
`home_domain` in a JSON file (format `version` 2):

- **Written atomically.** Each write goes to a synced temporary file in the
  same directory, which is then renamed over `PATH`. A crash leaves the
  previous state, never a truncated one. The baseline is written at startup,
  and again after each poll once its transitions have been logged.
- **Resumed on start.** An issuer with a checkpoint resumes from it, and the
  first poll replays every operation since. Transitions made during downtime
  are reported with their original operation, transaction and time. An
  issuer added to the config since the last run starts from the current head.
- **At least once.** A crash after a transition is logged but before the
  checkpoint replays that transition on restart. It is never dropped.
- **Refused, not reset, when unreadable.** A missing file starts fresh. A
  corrupt file, or one with an unknown `version`, stops startup, because
  starting over silently would reopen the blind spot.
- **Version 1 files are upgraded.** A file written before `home_domain` was
  tracked has no domain. Its issuers resume their cursor and flags as before
  and take the current `home_domain` as their domain baseline; domain changes
  made before the upgrade are not replayed. The next write is version 2.

### Cadence and Horizon load

| | Default |
| --- | --- |
| Poll interval | 60 s per issuer (`watch_interval`) |
| Requests per poll | One per issuer, plus one per extra 200-operation page of backlog, plus one per issuer-sourced `set_options` without a `home_domain` field while the issuer has a domain (rare) |
| Attested set today | 7 distinct issuers behind 10 assets |
| Steady-state load | 7 requests/minute: about 420/hour, 10 080/day |
| Detection latency | At most one interval after the ledger closes (~5 s) |

SDF's public Horizon allows 3 600 requests per hour per IP, so the default
uses about 12% of it. Startup costs two more requests per issuer (newest
operation, current flags), or none for an issuer resumed from `--state`.
An interval shorter than about 10 s gains little,
because ledgers close every ~5 s and the public rate limit is per IP. The
daily schedule in [freshness.md](freshness.md) remains the backstop; the
watcher shortens the window between a flag change and someone knowing.

## What is deliberately missing

- **Signing and submission.** No key code exists here (#145, #150).
- **Run records.** The machine-readable per-run record is specified separately
  in [attestation-writer.md](attestation-writer.md).
- **Re-attestation on a transition.** The watcher reports; acting on a report
  is the writer's job once it can sign.
