# Browser end-to-end replay

`replay/` is the recording the browser suite (`e2e/ui`, `make e2e-ui`) serves
with `assay serve -replay` (#612). It was recorded on 2026-12-18 by
[`scripts/record-e2e-replay.sh`](../../../../scripts/record-e2e-replay.sh), which
runs `assay serve -record` against the live public network, requests the scans
below, and then checks that a replay of the result reproduces every state.
`TestE2EReplayReproducesUIStates` (cmd/assay) re-checks that on every Go run.

Re-record with `make record-e2e-replay` (needs network; never run by CI).

## Subjects

| State in the UI | Asset | Why it is in this state |
| --- | --- | --- |
| clear | `AQUA-GBNZ…AQUA` | no authorization flags; reciprocal SEP-1 domain |
| high | `USDZ-GAKT…6XPR` | `auth_clawback_enabled` |
| critical by reputation | `DOGE-GA22ID…NQ7P` | no flags (base clear), escalated by a curated malicious directory listing |
| undetermined (floor) | `USDC-GA5Z…KZVN` | medium (`auth_revocable`); StellarExpert's directory lookup is an outage (constructed), so reputation could not complete |
| not found | `NOPE-GBNZ…AQUA` | Horizon has no such asset |
| exposure | the synthetic account in `replay/ACCOUNT` | 11 trustlines: the subjects above plus BERKSHIRE, SHX, XRP, yXLM, EURC, MOBI and yUSDC (two pages at the default page size) |

## Constructed entries

Everything in `replay/` is the bytes the sources sent, except these entries,
each marked `"constructed"` in `manifest.json`:

1. **StellarExpert asset metadata, 404 in place of a live 402.** When recorded,
   `api.stellar.expert/explorer/public/asset/…` answered every request with
   HTTP 402 (Payment Required). For every subject except USDC, which keeps the
   real 402, the entry is the endpoint's documented "not listed" answer, a 404.
   This endpoint only adds an evidence line; neither its value nor its absence
   changes the verdict (`internal/mechanics/check_reputation.go`).
   USDC's *directory* entry is a constructed 503. The directory can escalate, so
   its outage is what makes USDC the undetermined state.
2. **The exposure account is synthetic.** Its id is derived from a fixed
   phrase so that it names nobody, and its `/accounts/{id}` body has the shape
   of a real Horizon account record, holding trustlines to the real assets
   recorded here (`is_clawback_enabled` only on USDZ). No real wallet's
   holdings are committed.
3. **yUSDC's asset record is a Horizon outage (503).** It is the "scan failed"
   row in the exposure view: an asset whose scan returns no answer at all.

Requests that failed in transport while recording (for example a domain that
did not resolve) are not recorded, by design: a replay of one fails the same
way instead of reaching the network.
