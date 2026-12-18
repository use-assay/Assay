# seq9 — one asset code and issuer, two networks

**Synthetic: true.** Constructed, not captured. The asset is the eval-set
subject whose shape this sequence borrows; it is not a record of that asset's
history, and the scanner versions are placeholders.

It pins the case issue #615 opens with: the same code and issuer scanned on
testnet (clear) and then on pubnet (clawback enabled). Read as one series that
is "the issuer added clawback", although the issuer did nothing. The pair must
be `unknown`, with a reason that names both networks, and no bit may be reported
as added.

See [what makes two observations comparable](../../../../docs/transitions.md#what-makes-two-observations-comparable).

| observation | at (UTC) | source |
| --- | --- | --- |
| `obs1.json` | 2026-11-01T00:00:00Z | synthetic: constructed for this fixture, shape per docs/transitions.md |
| `obs2.json` | 2026-11-08T00:00:00Z | synthetic: constructed for this fixture, shape per docs/transitions.md |
