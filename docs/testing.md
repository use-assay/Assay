# Package-level testing guide

Go tests require the Go version named in `go.mod` or later. The `go` directive
in `go.mod` is the source of truth for the minimum version. CI also runs the
attestation golden-file tests on the derived `major.minor.x` line and the
next minor release.

Assay's tests come in three styles. They are not interchangeable: each is the
cheapest way to prove one kind of property, and reaching for the wrong one
produces a test that looks like it verifies something and does not. This guide
says which style each package uses, when each is appropriate, and where the
fixtures live.

Two rules from [CONTRIBUTING.md](../CONTRIBUTING.md) apply to all three:

- **Tests must not require network access.** Fetchers are interfaces; a test
  points them at a local `httptest.Server` or at a captured fixture. CI cannot
  go red because a third-party API had a bad day, nor green because one
  silently changed.
- **Fixtures come from real responses.** A body you invented can only prove
  the decoder agrees with your idea of the wire format, not with what the
  source actually sends.

## The three styles at a glance

| Style | What it proves | Where it lives |
| --- | --- | --- |
| **Recorded response bytes** over `httptest` | The client decodes what the source actually sends, and every transport outcome (404, 429, timeout, malformed body) is classified correctly. | `internal/horizon/client_test.go`, `internal/stellarexpert/client_test.go`, `internal/sep1/exhaustion_test.go`, `internal/scan/scan_test.go`, `internal/api/*_test.go` |
| **Hand-built subject/report** | Behaviour on states a captured response cannot represent: a fetch that failed, an impossible flag combination, aggregation and hash invariants. | `internal/mechanics/degraded_test.go`, `internal/mechanics/check_*_test.go`, `internal/mechanics/{escalation,stale,suppression,unevaluated}_test.go`; `internal/attest/*_test.go`; `internal/temporal/*_test.go`; `internal/history/store_test.go` |
| **Fixture-driven evaluation** | The *judgement*: does the severity model separate a trap from a legitimate compliance feature, and does escalation fire only on reputation? | `internal/mechanics/eval_test.go` via `internal/eval` and `internal/mechanics/testdata/`; golden vectors in `internal/attest/{golden,vectors}_test.go` via `internal/attest/testdata/vectors/` |

A package can use more than one. `internal/mechanics` uses style 2 and style 3;
`internal/attest` uses both as well. The choice is by *what the test is trying
to prove*, not by which is easier to write.

## Style 1 — Recorded response bytes over `httptest`

Use this when the subject under test is the wire: a fetcher, an HTTP handler,
or the transport layer beneath one. The assertion is about how the package
answers a real response.

`httptest.NewServer` replays captured bytes through the package's real HTTP
client, so both the decoder and the status/error handling are exercised:

```go
srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusTooManyRequests)
	_, _ = w.Write([]byte(`{}`))
}))
t.Cleanup(srv.Close)
c := stellarexpert.New(srv.URL)
_, err := c.Directory(context.Background(), issuer) // must be an error, not a listing
```

The body is a response captured from the live source, with the capture date and
URL recorded in a comment at the top of the file (see
[`internal/stellarexpert/client_test.go`](../internal/stellarexpert/client_test.go)
and
[`internal/horizon/client_test.go`](../internal/horizon/client_test.go)).
Bodies small enough to inline are kept as constants; large or multi-file ones
belong in a `testdata/` directory.

**Do not build the response from the package's own structs and then assert the
decoder reads them back.** That only proves the decoder agrees with itself. The
two client test files say this in their headers, and it is the reason they use
captured JSON instead of marshalling a struct.

## Style 2 — Hand-built subject/report

Use this when the property is about a *state*, not a byte on the wire — in
particular a state a captured response cannot represent. Build the smallest
input that isolates the rule and set fields directly.

[`internal/mechanics/degraded_test.go`](../internal/mechanics/degraded_test.go)
is the canonical example: it constructs a `mechanics.Subject` in Go and sets
`DirectoryErr` to simulate an unreachable directory. Its header explains why it
does not use the fixture loader:

> `loadSubject` in `eval_test.go` builds a `Subject` from files on disk, so a
> missing `directory.json` is indistinguishable from a directory that never
> answered — which is precisely the confusion under test.

Other cases in this style:

- `check_mutability_test.go` builds subjects from `horizon.Flags` directly
  because no live fixture carries `auth_immutable` and clawback together, and
  `check_trustline_test.go` does the same for states with no pubnet specimen.
- `internal/attest` and `internal/temporal` use hand-built `Report`/`Finding`
  values to pin encoding and aggregation invariants that no single asset
  produces.
- `internal/history/store_test.go` builds observations in code to pin ordering
  and persistence behaviour.

Keep identifiers realistic (real-looking `G...` issuer keys, real dates) so a
failure reads the way the live system would. There is no need for a captured
body: the input is a state, so writing it as Go is the honest expression of it.

## Style 3 — Fixture-driven evaluation

Use this when you are adding or changing a check, a severity boundary, or a
mechanic, and you need to pin its *judgment* on real assets.

The eval is `TestEval` (aggregate) and `TestEvalPerCheck` (per check) in
[`internal/mechanics/eval_test.go`](../internal/mechanics/eval_test.go). Both
iterate the corpus `eval.Corpus` loads from each subject's `metadata.json` and
rebuild each subject with `eval.LoadSubject`, which
decodes files under `internal/mechanics/testdata/<case-name>/` using the same
decoders as the live fetchers. A fixture that parses in the test is therefore
one the real client would have accepted. The labels and their rationale live in
one place — the metadata files beside the fixtures, loaded by
[`internal/eval`](../internal/eval) and documented in
[docs/eval.md](eval.md) — so the aggregate and per-check expectations cannot
describe different runs.

**A check whose judgment is not evaluated against this set does not ship.**
Every new check adds at least two subjects: one asset that should trip it, and
one that uses the same mechanic *legitimately* and must not be over-flagged.
See [docs/adding-a-check.md](adding-a-check.md) and [docs/eval.md](eval.md).

`internal/attest`'s golden tests are the same idea applied to bytes: `Preimage`
is run over fixtures and compared byte-for-byte against the committed
`.preimage` and `.digest` files under `internal/attest/testdata/vectors/`.

Those vectors still compare Go with bytes the Go encoder is expected to
produce. To catch a mistake that is internally consistent — the empty-checks
line regression was one — a second encoder lives in
[`scripts/preimage_encoder.py`](../scripts/preimage_encoder.py). It was written
from [`docs/contract-interface.md`](contract-interface.md) alone, not from the
Go implementation, and CI runs it over every committed vector, every
`internal/mechanics/testdata` subject, and the language-neutral conformance
cases. Both encoders must produce identical preimage bytes and SHA-256 digests;
run the same check locally with `make test-preimage`.

## Why the fixture loader cannot express a fetch error

This is the constraint that decides between style 2 and style 3, so it is worth
stating plainly.

`eval.LoadSubject` rebuilds a `Subject` from files on disk. For `stellar.toml`
it *can* represent a failed fetch: a present `stellar.toml` means success, and
a `stellar.toml.status` file sets `TomlErr`. But for the StellarExpert
directory and blocklist it has no such convention. It loads `directory.json` /
`blocked.json` when the file exists and otherwise leaves `Directory`/`Blocked`
nil with `DirectoryErr`/`BlockedErr` empty. There is no `directory.status`; the
only signal is file absence, and file absence is the same signal as "the source
answered and the address is not listed."

So a missing `directory.json` is indistinguishable from a directory that never
answered. That distinction — "we could not check" versus "this is fine" — is
exactly what `degraded_test.go` exists to test
(`TestOutageDoesNotRenderAsNotListed`), and it cannot be expressed through the
fixture loader. When the property under test is *how a failed fetch is
represented*, build the `Subject` directly, as degraded_test.go does. The
loader is deliberately not extended with a fake error-file convention: an
outage has no captured bytes to stand in for it, and inventing one would let a
test pass on input no real capture could produce.

## Where fixtures live

| Path | Contents | Style |
| --- | --- | --- |
| `internal/mechanics/testdata/<case-name>/` | One directory per labelled subject: `asset.json`, `account.json`, `stellar.toml` (success) or `stellar.toml.status` (fail), `directory.json`, `blocked.json` | Style 3 (and style 2 tests that reuse a captured case) |
| `internal/mechanics/testdata/PROVENANCE.md` | Every source URL and capture date | Provenance for all styles |
| `internal/mechanics/testdata/manifest.json` | Machine-readable dataset and labels | Style 3 |
| `internal/attest/testdata/vectors/` | `<name>.preimage` and `<name>.digest` golden bytes | Style 3 |
| `internal/scan/testdata/testnet/replay/` | A `-record` recording of one live testnet scan, replayed offline by `TestTestnetReplayScan`; provenance in `internal/scan/testdata/testnet/README.md` | Style 1 |
| Inline constants in `*_test.go` | Captured response bodies replayed by `httptest`, with the capture date and URL in the test header | Style 1 |

When you capture a new fixture, record the date and the URL it came from — in
`PROVENANCE.md` for the eval corpus, or in the test file's header for an inline
body. Reference fixtures the live source no longer serves cannot be refreshed,
so provenance is what lets a future maintainer tell a stale capture from a
fabricated one.

## Model-based tests

Some properties are about *sequences*, not states: what a store holds after
any interleaving of writes, restarts and bound changes, or what a paginated
endpoint returns at every point in that history. Example-based tests pick a
handful of interleavings someone thought of. A model-based test generates
thousands, runs each against the real code **and** against a reference model
small enough to be obviously right, and compares the two after every
operation. It is a refinement of style 2 (hand-built state), not a fourth way
to touch HTTP: no test in this style reaches the network.

The observation history uses it in two layers:

| Test | Real side | Model | Operations |
| --- | --- | --- | --- |
| `TestStoreMatchesModel` (`internal/history/model_test.go`) | `history.Store`, file-backed and in memory | per (network, asset) series: a time-sorted slice truncated to the newest `retention`, whole series evicted oldest-latest-first beyond `max_assets`, ties by key | appends with random times (often equal, often out of order), completeness and severities across six series on two networks; restarts, a third of them with different bounds |
| `TestHistoryHandlerMatchesModel` (`internal/api/history_model_test.go`) | `GET /api/v1/history` on a two-network server whose file-backed store is closed and reopened mid-sequence | the store model plus the handler's paging rule | appends, restarts, single queries (random `network` spelling, `limit`, `before`) and full walks along `next_before` |

After each operation the store test compares every series (`List`, `Len`,
`AssetCount`, the bounds). The handler test checks the whole response:
`network` and `X-Assay-Network`, `state`, `count`, the observations in time
order, `len(transitions) == count-1` on a page with no predecessor (and `count`
when the page carries the transition into it), each transition's endpoints,
`next_before`, `retention` and `max_assets`, `latest_at`, and `latest_age_secs`
clamped to zero for an observation in the future. A walk must reassemble
exactly the model's history, nothing skipped or repeated.

**Writing one.** The pattern has four parts, and each file is a template:

1. **A generator** — `genStoreOps` / `genAPIOps` — drawing operations from a
   seeded `math/rand` source. Draw values from small ranges (40 minutes, three
   assets, bounds of 1–6) so collisions, evictions and boundaries are common,
   not rare. No property-testing library is used; `math/rand` is enough and a
   new dependency would need a maintainer decision.
2. **A model** that states the specification as directly as possible, without
   sharing code with the implementation. Where the specification is a rule
   (eviction order, page widening), write the rule, not a copy of the
   implementation's loop.
3. **A runner** that returns the first disagreement as an `error` instead of
   calling `t.Fatal`, so the same sequence can be rerun.
4. **A shrinker** that removes operations, in halving chunks and then one at
   a time, while the sequence still fails, and a failure message that prints
   the seed and the shrunk list, numbered, ready to paste into a fixed
   regression test.

A failure looks like this (the counterexample `TestStoreMatchesModel` found
on its first run, now `TestReopenWithLowerAssetBoundKeepsWholeHistories`):

```
store disagrees with the model (seed 1797505891854531300, sequence 0, file-backed true; rerun with ASSAY_MODEL_SEED=1797505891854531300)
shrunk to 4 ops: after step 3 reopen(retention=5, max_assets=1): testnet/USDC: store holds 1 observations [26m0s/bits=5], model 2 [9m0s/bits=1 26m0s/bits=5]
   0. append(pubnet/USDZ, t+12m, bits=0, sev=1, undetermined)
   1. append(testnet/USDC, t+26m, bits=5, sev=1)
   2. append(testnet/USDC, t+9m, bits=1, sev=0)
   3. reopen(retention=5, max_assets=1)
```

**Seeds.** Each run draws a fresh seed and logs it, so CI keeps exploring new
sequences; `ASSAY_MODEL_SEED` replays one exactly:

```sh
go test ./internal/history/ ./internal/api/ -run Model -count=1
ASSAY_MODEL_SEED=1797505891854531300 go test ./internal/history/ -run Model -count=1 -v
```

**Budget.** Both tests together run thousands of operations in a few seconds
(`-short` runs a quarter of them). File-backed appends rewrite the log and cost
milliseconds on some filesystems, so the store test runs most operations
against the in-memory store, which shares the insert and eviction code, and
keeps the file-backed sequences short but dense with restarts.

When a model test finds a bug, fix it, keep the shrunk sequence as a named
regression test, and leave the random test in place to find the next one.

## Choosing a style

- Does the subject under test touch HTTP? → **Style 1.**
- Is the property about a state the wire cannot express — a fetch error, a flag
  combination, an invariant? → **Style 2.**
- Is the property whether the severity model's judgement is right on real
  assets? → **Style 3.**
- Is the property about every *sequence* of operations — what a store holds
  after any mix of writes and restarts, what pagination returns at any point?
  → a [model-based test](#model-based-tests) on top of style 2.

Verify what exists before writing:

```sh
grep -rn 'testdata\|httptest' internal/ --include='*_test.go'
```

Then run the same checks CI runs:

```sh
make test    # go test -race -shuffle=on ./...
make lint    # golangci-lint
make fmt     # gofmt -w .
```

Use the Go version named in `go.mod`: every CI job pins to it via
`go-version-file`, and the floor was raised there to clear the reachable
`net/http` and `crypto/x509` advisories that fail `govulncheck` on older
standard libraries. A
toolchain above the floor is fine — `attest-reproducibility` runs the golden
preimage tests on the derived pin and next minor release — but a toolchain
below it cannot build the module. Run `make doctor` to see the version expected
and whether the installed Go satisfies it. See
[CONTRIBUTING.md](../CONTRIBUTING.md#go-toolchain).

## Benchmarks

Run the benchmarks locally (no network; fixtures are committed):

```sh
go test ./... -run '^$' -bench . -benchmem
```

The hot paths have benchmarks with `b.ReportAllocs()`:

| Benchmark | What it measures |
| --- | --- |
| `BenchmarkEngineCorpus` (`internal/mechanics`) | The classifier engine over every known corpus subject |
| `BenchmarkReportJSONEncode` (`internal/mechanics`, `internal/attest`) | JSON encoding of reports |
| `BenchmarkPreimageEncode`, `BenchmarkFromReport` (`internal/attest`) | Evidence preimage encoding and attestation parameter derivation |
| `BenchmarkPreimageHash` (`internal/attest`) | SHA-256 hashing of an encoded preimage |
| `BenchmarkStoreAppend`, `BenchmarkStoreList` (`internal/history`) | In-memory history writes and reads |
| `BenchmarkScanHandler` (`internal/api`) | The `/api/v1/scan` handler over golden fixture stubs |

CI runs `.github/workflows/benchmarks.yml` on pull requests. It runs every
benchmark against the base and head commits with `-count=10`, compares them
with a pinned `benchstat` tool (not a module dependency), and fails when a
change is statistically significant (`p < 0.05`) and worse by more than 20% in
time per operation or allocations per operation. The benchstat table is posted
to the job summary.

### Baseline

Informational baseline recorded 2026-12-17 on the development VM
(`go test ./... -run '^$' -bench . -benchmem -benchtime=100ms`, Go 1.27.5,
linux/amd64). Absolute numbers depend on the machine; use the CI comparison,
not this table, to judge a change.

| Benchmark | ns/op | B/op | allocs/op |
| --- | ---: | ---: | ---: |
| `BenchmarkEngineCorpus` | 507855 | 133855 | 820 |
| `BenchmarkReportJSONEncode` (mechanics) | 727323 | 110139 | 587 |
| `BenchmarkPreimageEncode` | 72029 | 104395 | 132 |
| `BenchmarkPreimageHash` | 1420 | 768 | 3 |
| `BenchmarkFromReport` | 68168 | 105184 | 136 |
| `BenchmarkReportJSONEncode` (attest) | 10460 | 1360 | 11 |
| `BenchmarkStoreAppend` | 19119 | 572 | 4 |
| `BenchmarkStoreList` | 10115 | 16448 | 2 |
| `BenchmarkScanHandler` | 2799328 | 121676 | 966 |

## End-to-end tests on a local network

The Go and contract tests stop at their own boundary: Go derives
`attest.Params`, and the contracts are exercised in the SDK's test
environment. `scripts/e2e-standalone.sh` joins them against a local Stellar
network (issue #463).

It derives Params from the committed fixtures with
`cmd/attestfixture`, submits them through the `stellar` CLI, and asserts
`get_safety`, `is_safe_masked`, `is_safe` and the example gate's
`would_admit`/`deposit` decisions for a clear, a high and a critical subject.
The critical subject is reputation-only, so it proves the gate checks the
severity ceiling as well as the forbidden-mechanics mask.

```sh
stellar container start local     # or the stellar/quickstart Action in CI
make e2e-standalone
```

The script refuses a non-loopback RPC URL. It never contacts Horizon,
StellarExpert, an issuer domain, testnet or pubnet; the only external traffic
is the one-time setup of the quickstart image and the `stellar` CLI. The CI job
runs on PRs touching contracts, `internal/attest`, the mechanism fixtures,
`cmd/attestfixture`, the script or the Makefile.

The standalone run also asserts that `get_safety` returns the
`preimage_version` the writer submitted (#609): the registry stores the
encoding the hash was computed under, never a constant of its own.

## Browser end-to-end tests

`ui_test.go` checks the page's source: forbidden HTML sinks, the wording a
degraded scan must carry. It cannot see a render that throws, a state shown
with the wrong words, a missing floor marker, or a layout that breaks. The
browser suite in [`e2e/ui`](../e2e/ui) does (#612). It starts the real binary
as `assay serve -replay` on the recording in
[`internal/api/testdata/e2e/replay`](../internal/api/testdata/e2e/README.md) and
drives the page in headless Chromium with Playwright, asserting visible text
and roles rather than CSS. It covers:

- one asset: clear, high, critical by reputation, undetermined (the floor
  panel and the floor marker on the severity card), not found, the history
  panel after two scans, and the `?asset=&holder=` deep link;
- account exposure (#610): paging to the last page, complete, undetermined
  and failed rows, the absence of any aggregate, a 429 shown with its
  countdown and the page loading after it, a 320px viewport, and the
  `?account=` deep link;
- an [axe-core](https://github.com/dequelabs/axe-core) WCAG 2.1 A/AA check on
  every state, and a failure on any uncaught page error.

Run it locally (Node 20 or later):

```sh
make e2e-ui
```

That builds `./assay`, runs `npm ci` in `e2e/ui` (Playwright and axe-core are
pinned by `package-lock.json`), downloads the Chromium build that Playwright
version pins, and runs the suite. After those installs nothing reaches the
network: the replayer has no inner transport, so an unrecorded upstream
request is an error the scan reports. To iterate on one test, run
`npx playwright test -g "undetermined"` in `e2e/ui` after `make build`.

A failed test leaves a screenshot and a trace under `e2e/ui/test-results/`
(`npx playwright show-trace <trace.zip>`); CI uploads the directory as the
`e2e-ui-results` artifact. The CI job (`.github/workflows/e2e-ui.yml`) runs on
changes to `internal/api`, `internal/replay`, `cmd/assay`, `e2e/ui` or the
workflow.

Changing what the page renders for a state means changing the test that pins
it, which is the point. Re-recording the replay is `make record-e2e-replay`;
the script refuses a recording that no longer reproduces every state, and the
recording's README lists the few entries that are constructed rather than
recorded.

## Fuzzing Go targets

`make test` replays every committed fuzz seed corpus, while `make fuzz`
discovers and fuzzes every `Fuzz*` target in the module using the same script
CI runs ([`scripts/fuzz.sh`](../scripts/fuzz.sh)):

```sh
make fuzz                                         # all discovered targets, 5m each
make fuzz FUZZTIME=30s                            # all targets with a shorter budget
make fuzz FUZZTIME=1m FUZZ_FILTER=FuzzParseAsset  # filter by package or target
./scripts/fuzz.sh --list                          # print discovered "<package> <target>" pairs
```

To run a single target directly with `go test`:

```sh
go test ./internal/scan/ -run '^$' -fuzz '^FuzzParseAsset$' -fuzztime 1m
```

## Sequence fuzzing the registry contract

The registry's Rust tests cover each entrypoint alone. `assay-contracts/fuzz`
drives random *sequences* of writes, admin transfers, time advances and gate
reads against one registry and checks the fail-closed invariants after every
step against a reference model (#611). The invariants, how to run it, and how a
crash becomes a committed regression input are in
[`assay-contracts/fuzz/README.md`](../assay-contracts/fuzz/README.md).

```sh
make contract-fuzz                       # replay regressions, then fuzz 60s
cd assay-contracts/fuzz && cargo test    # regressions only, stable toolchain
```
