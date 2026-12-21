# Issuer home_domain lapse research

## Question

How many issuers in a defined sample advertise a `home_domain` that has lapsed,
is parked, or no longer serves a `stellar.toml`? Accountability `verified`
means the domain's `stellar.toml` claims the asset. If the domain lapses, a
new registrant can publish a toml that claims the same asset, so Assay would
attribute the asset to a party the issuer never authorised.

## Sample definition

The committed eval corpus under `internal/mechanics/testdata/*/account.json`:
every distinct issuer account with a non-empty `home_domain`. The run below
used all 10 such domains. The script `scripts/issuer_domain_lapse.py` also
accepts extra lines or Horizon draws; the committed sample is the reproducible
baseline because it needs no random draw.

Method: one DNS A/AAAA lookup, one RDAP lookup through `rdap.org/domain/<name>`
(status and events), and one `GET https://<domain>/.well-known/stellar.toml`
with `VERSION` presence. Requests were spaced by 0.5s with a 5s timeout.

## Finding (measured 2026-12-17)

Sample size: **10** domains.

| Count | Observation |
| ---: | :--- |
| 8 | DNS resolved |
| 3 | live `stellar.toml` with `VERSION` |
| 4 | no DNS answer or HTTP 404/410/523/525/526 on the toml |
| 0 | RDAP `redacted`, `pending delete`, or `client hold` at measurement time |

The 4 lapsed/unavailable observations:

- `nasdaq.finance` — DNS resolves, toml returns HTTP 404.
- `darkpool.digital` — DNS resolves, toml returns HTTP 404.
- `impersonation.example` — synthetic corpus domain; no DNS, no RDAP.
- `redirect.example` — synthetic corpus domain; no DNS, no RDAP.

Note that two live domains (`stronghold.co`, `circle.com`) answered HTTP 200
but the payload lacked a `VERSION` line; those are not counted as live toml.
The two synthetic `.example` domains are fixtures and explain half of the
lapse count; excluding them, 2 of 8 real domains (25%) did not serve a toml.
No domain had RDAP status `pending delete`/`redacted`/`client hold`, so this
run found broken publication rather than a confirmed re-registration window.

## Risk

A domain that stops resolving or serving a toml can be re-registered later.
Anyone who controls the new registration can serve a toml claiming the old
issuer's asset code and account. A future Assay scan would then look at a
document served by the new party. The issuer account flags are still read from
Horizon and cannot be forged, but the `accountability: verified` signal and
the `sep1-domain` evidence would describe the wrong publisher.

## Mitigation proposal

1. **Report domain registration age and last-change context** in SEP-1
   evidence when RDAP is available, as non-verdict context (never changing a
   severity by itself). A domain registered days ago claiming an old asset is
   visible to a reader.
2. **Record RDAP registrar/status as evidence** and flag `pending delete` or
   `redacted` status in `source-outage` / evidence notes so a consumer can
   apply its own policy.
3. **Re-verification prompt**: a domain that failed to fetch in one sweep and
   later starts serving a valid toml should keep the prior failure in history
   rather than silently becoming a fresh verified baseline.

These are filed as follow-up work in the issue tracker; this document only
records the measurement and the proposal. Threat model updated at
[threat-model.md](threat-model.md) attack class 15.
