# How often StellarExpert directory tags change

**Status: data collection in progress. No finding yet.** The first snapshot was
taken on 2026-12-18. The issue (#605) asks for at least fourteen consecutive
daily snapshots before any number is reported. Until then this page describes
the method, the address set and the limits, and the sections for results and
for the TTL recommendation stay empty on purpose. A number written before the
data exists would be the kind of claim [CONTRIBUTING.md](../CONTRIBUTING.md)
rules out.

## The question

Two lifetimes rest on an assumption that nobody has measured:

- `DefaultDirectoryTTL` (20 s) bounds how long a scan reuses a directory answer
  ([caching.md](caching.md)).
- An attestation keeps a reputation escalation until the next re-attestation
  ([freshness.md](freshness.md), [reattestation.md](reattestation.md)).
  De-escalation, an adverse tag being removed, is handled as a transition
  ([transitions.md](transitions.md)) but nobody has counted how often it
  happens.

The flag-churn study in [freshness.md](freshness.md#how-often-do-issuer-flags-actually-change)
measures the ledger, not the directory. This study measures the directory:
how often `malicious` and `unsafe` are added to or removed from an address, and
how long a listing lasts.

## Method

The tool is [`scripts/directorychurn`](../scripts/directorychurn). It reads
`/explorer/directory/{address}`, the endpoint every scan reads, through the
same `internal/stellarexpert` client with caching off. "Not listed" therefore
means exactly what it means in a scan.

1. **Address set** ([`scripts/directorychurn/issuers.txt`](../scripts/directorychurn/issuers.txt)),
   fixed on 2026-12-18 and not changed during the window. It holds 119 addresses:

   | Group | Addresses | Drawn from |
   | --- | --- | --- |
   | `eval` | 9 | Every distinct real issuer account in the labelled eval corpus ([eval.md](eval.md)); synthetic subjects have none |
   | `sample-malicious` | 40 | 17 753 accounts tagged `malicious` |
   | `sample-unsafe-only` | 40 | 114 accounts tagged `unsafe` and not `malicious` |
   | `sample-issuer` | 30 | 257 accounts tagged `issuer` (40 drawn; 10 already in an earlier group) |

   A sample of adverse-tagged accounts is where a tag removal would show up.
   The `issuer` sample is where an adverse tag being added, or a listing
   ending, would show up for ordinary issuers. `unsafe` is sampled apart from
   `malicious` because almost every `malicious` entry also carries `unsafe`:
   drawn on its own, the `unsafe` sample repeated 39 of the 40 `malicious`
   picks.

   Samples are drawn with `directorychurn sample`. It reads the whole listing
   for the tag, keeps accounts (`G…`, not contracts) and takes the ones with the
   lowest `sha256(address)`. Paging order is alphabetical, so taking the first
   page would be biased; hashing avoids that, and anyone with the same listing
   draws the same sample.
2. **Daily snapshot:** `directorychurn snapshot` looks up every address once,
   one request a second, and writes `scripts/directorychurn/snapshots/DATE.json`.
   A day that already has a snapshot is never overwritten. A failed lookup is
   recorded as `error` with its message, never as `not_listed`, and the report
   counts it as a gap.
3. **Checksums:** each snapshot updates `snapshots/SHA256SUMS`, so
   `sha256sum -c SHA256SUMS` in that directory checks the committed data.
4. **Report:** `directorychurn report scripts/directorychurn/snapshots` compares
   consecutive successful observations of each address. It lists tag
   additions and removals, listings and delistings, and name and domain edits.
   It counts adverse-tag changes against the address-days observed, and lists
   listing lifetimes with censoring marked.

```sh
go run ./scripts/directorychurn snapshot \
  -issuers scripts/directorychurn/issuers.txt \
  -out scripts/directorychurn/snapshots          # once a day, at any hour
go run ./scripts/directorychurn report scripts/directorychurn/snapshots
```

## Limits, stated before the data

- **Daily resolution.** A tag that is added and removed within one day is not
  seen. The study measures churn on the scale of re-attestation (days), not on
  the scale of the 20 s cache. It cannot show that 20 s is too long. It can only
  show whether changes are rare enough that the cache's lifetime is not what
  limits freshness.
- **Fixed set, small numbers.** 119 addresses over fourteen daily snapshots
  is 1 547 address-days (13 intervals each). If no change is seen, the report gives
  a rule-of-three 95% upper bound (about 3 / address-days), not a rate of zero.
- **No history from the source.** Directory entries carry no timestamps, so a
  listing already present on day one only bounds its lifetime from below. The
  report marks such runs as censored.
- **Curator behaviour can change.** A quiet fortnight says nothing about a
  future review sweep.
- **Out of scope here:** the blocklist (`blocked-domains`). Its change rate
  cannot be read from the API ([caching.md](caching.md)).

## Results

*Pending: at least fourteen daily snapshots (2026-12-18 to 2026-12-31 at the
earliest).*

Baseline only, not a finding: in the first snapshot (2026-12-18, 119 lookups,
none failed) 118 addresses were listed. The one unlisted address is the eval
corpus's `zzz-signer-locked` issuer.

## TTL recommendation

*Pending the results.* The recommendation will weigh the measured adverse-tag
change rate against two fixed facts. First, StellarExpert advertises
`Cache-Control: max-age=20` on this endpoint, and the default never exceeds
the operator's own number ([caching.md](caching.md)). Second, a cached answer
can only delay an escalation, never lower a severity.
