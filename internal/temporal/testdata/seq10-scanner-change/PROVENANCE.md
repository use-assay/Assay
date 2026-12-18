# seq10 — a new scanner release reads the same flags differently

**Synthetic: true.** Constructed, not captured. The asset is the eval-set
subject whose shape this sequence borrows; it is not a record of that asset's
history, and the scanner versions are placeholders.

The issuer's flags (`auth_revocable`) are identical in both observations. Base
severity moves from low to medium only because the second was taken by a release
whose rule differs. The movement must be attributed to `scanner`, not to
`capability`.

See [what makes two observations comparable](../../../../docs/transitions.md#what-makes-two-observations-comparable).

| observation | at (UTC) | source |
| --- | --- | --- |
| `obs1.json` | 2026-11-01T00:00:00Z | synthetic: constructed for this fixture, shape per docs/transitions.md |
| `obs2.json` | 2026-11-08T00:00:00Z | synthetic: constructed for this fixture, shape per docs/transitions.md |
