# Changelog

Notable changes to Assay's four surfaces that move independently of each
other: the evidence encoding, the contract ABI, the CLI and HTTP API, and the
deployments. Backfilled to the first deployment from `docs/sessions/`,
`docs/contract-interface.md`, `docs/deployment.md` and the merged PRs; a date
is when the change landed on `main`, not when it was written or deployed.

Two honesty notes that govern this file:

- **Source is not deployment.** The registry contract on testnet is the
  2026-08-15 build. ABI entries after that date are in the source and are not
  on chain until a redeploy is recorded under [Deployments](#deployments-stellar-testnet).
  [`docs/deployment.md`](docs/deployment.md) is the record of what is actually
  deployed; this file is the record of what changed.
- **Preimage versions are forever.** An `evidence_hash` already written is
  bound to the encoding version that produced it. New versions add tags and
  layouts; they never reinterpret bytes written under an older tag. The exact
  layouts are specified by [`docs/contract-interface.md`](docs/contract-interface.md)
  and reproducible with `assay attestation -preimage CODE-ISSUER`.

PRs touching one of these surfaces add a dated entry at the top of the
matching section — see [CONTRIBUTING.md](CONTRIBUTING.md#changelog).

## Evidence encoding (`evidence_hash` preimage)

- **2026-10-19 — `assay-evidence-v4`: one layout per tag.** The `scanner`
  line moves under its own tag, immediately after the version line. Before
  this, `assay-evidence-v3` covered three layouts (scanner-only,
  network-only, both), so a reimplementer reading the tag could not know
  which bytes to expect. Now every tag admits exactly one layout, and a v3
  preimage carrying a `scanner` line — or a v4 missing one — is refused as
  invalid rather than guessed at
  ([17bccc8](https://github.com/use-assay/Assay/commit/17bccc8)).
- **2026-10-18 — v1 bytes restored after drift.** The v1 encoding had
  silently changed under its own tag; the original bytes are restored and
  reproduced under a recorded encoding, and the scanner identity in v4 is
  derived from build info rather than a runtime guess
  ([#269](https://github.com/use-assay/Assay/issues/269),
  [#273](https://github.com/use-assay/Assay/issues/273)–[#276](https://github.com/use-assay/Assay/issues/276),
  [#278](https://github.com/use-assay/Assay/issues/278),
  [5eb402f](https://github.com/use-assay/Assay/commit/5eb402f)).
- **2026-09-27 — `assay-evidence-v3`: the network binds.** A `network` line
  after `checks` carries the ledger passphrase the facts were read from, so
  a testnet attestation's bytes can never be replayed as a pubnet one. The
  `network-bound-testnet` / `network-bound-pubnet` fixtures are
  byte-identical except for that line — the property v3 exists for
  ([#41](https://github.com/use-assay/Assay/issues/41), merged via
  [#231](https://github.com/use-assay/Assay/pull/231)).
- **2026-09-26 — `assay-evidence-v2`: the check set binds.** A `checks` line
  after `accountability` names, sorted and never empty, the checks the engine
  actually ran, so an attestation cannot later be read as evidence for a
  check that never ran. Covered by the `checkset-bound-v2` regression vector
  ([#185](https://github.com/use-assay/Assay/pull/185)).
- **2026-08-15 — `assay-evidence-v1`: the canonical encoding.**
  `internal/attest` introduces the tab-separated, LF-terminated preimage
  (`asset`, `severity`, `flags`, `accountability`, …) whose SHA-256 is the
  on-chain `evidence_hash`. A v1 preimage has no `checks` line; an encoder
  that emits one produces bytes no v1 verifier accepts. Existing attestations
  (AQUA, USDC, USDZ, BERKSHIRE) are v1 and their digests are the on-chain
  hashes.

## Contract ABI

### safety-registry

- **2026-12-19 — built with `soroban-sdk` 30.1.0 and `stellar` CLI 30.1.0.**
  The SDK now declares each `Result`-returning entrypoint's error as the
  contract's own `Error` enum in the published spec (`error_type: {udt: Error}`)
  where 29 wrote the generic `error`. This affects `init`, `attest`, `attest_many`,
  `revoke`, `revoke_many`, `transfer_admin`, `accept_admin`,
  `cancel_admin_transfer` and `get_safety_many`. Entrypoints, arguments, return
  types, `Error` codes and their wire encoding (`ScError::Contract(code)`) are
  unchanged, so a caller sees the same values and bindings generated from the
  spec gain typed errors. `INTERFACE_VERSION` stays 5: no Rust signature or
  error code changed. Source only: the deployed 2026-08-15 build is unaffected
  until a redeploy is recorded
  ([#793](https://github.com/use-assay/Assay/issues/793)).
- **2026-12-21 — `attest_as` takes `preimage_version`.** Like `attest`, the
  self-authorised write now stores the encoding version its caller names
  instead of a constant ([#609](https://github.com/use-assay/Assay/issues/609)).
- **2026-12-18 — `INTERFACE_VERSION` 5 → 6: attestors write their own
  attestations.** `attest_as` and `revoke_as` let any address write and withdraw
  its own entry, which `quorum` and `is_safe_quorum` read; until now nothing
  could write one. They publish `("attest_as", attestor, asset)` and
  `("revoke_as", attestor, asset)`. For the admin, `get_attestation` and the
  quorum reads now use the more recent of its `attest` and `attest_as` entries.
  The live registry is unchanged
  ([#607](https://github.com/use-assay/Assay/issues/607)).
- **2026-12-18 — `INTERFACE_VERSION` 5 → 6: the writer names the preimage
  version ([#609](https://github.com/use-assay/Assay/issues/609)).** `attest`
  takes `preimage_version: u32` as its last argument and `Attestation` gains a
  `preimage_version` field; the contract stores the value as given instead of
  stamping `4` on every write. Values outside `MIN_PREIMAGE_VERSION..=MAX_PREIMAGE_VERSION`
  (1..=4) are refused with the new `Error::InvalidPreimageVersion = 9`.
  `assay attestation -raw` prints the version as a fourth field and
  `make attest` submits it. Breaking: ships with the next registry redeploy
  (#326); entries written by interface versions 3–5 read `preimage_version = 4`
  whatever their encoding.
- **2026-11-23 — error variants declared in ascending order.** `NotAttested`
  (5) and `NoPendingAdmin` (6) were declared out of order; they are now
  reordered to ascending numeric order so the next variant is harder to
  misnumber. No value changed, and the ABI pin test is untouched
  ([#354](https://github.com/use-assay/Assay/issues/354)).
- **2026-11-21 — `INTERFACE_VERSION` 3 → 4: `Quorum::InvalidArguments`.**
  `quorum` returned `Unavailable(0)` for `threshold == 0`, a threshold above
  the deduplicated set, or a set above `MAX_ATTESTORS`, so a miscalibrated
  consumer saw the same value as one whose attestors were all offline. It now
  returns the new `InvalidArguments` variant, appended last so existing
  variants keep their encoding; `Unavailable` is reserved for valid calls with
  too few responders. A new variant was chosen over `Result<Quorum, Error>`
  because it keeps the return type and every call site's shape, and keeps
  Met, Unavailable, Contested and the invalid call as values an observer can
  tell apart. `is_safe_quorum` still returns `false`
  ([#567](https://github.com/use-assay/Assay/issues/567)).
- **2026-10-20 — `INTERFACE_VERSION` 1 → 2: `cancel_admin_transfer`.** The
  admin can withdraw a pending two-step transfer; a cancellation with
  nothing pending returns `NoPendingAdmin` rather than succeeding quietly,
  and publishes an `AdminTransferCancelled` event
  ([#320](https://github.com/use-assay/Assay/issues/320), merged via
  [#501](https://github.com/use-assay/Assay/pull/501)).
- **2026-10-18 — `version()` and `get_safety_many`.** `version()` returns
  `INTERFACE_VERSION`; adding it establishes interface version 1, and
  consumers and the ABI-drift test key off it. `get_safety_many` reads up to
  a bound number of assets in one call, returning `None` per missing asset
  ([#330](https://github.com/use-assay/Assay/issues/330)–[#333](https://github.com/use-assay/Assay/issues/333),
  merged via [#482](https://github.com/use-assay/Assay/pull/482)).
- **2026-09-27 — `revoke`, write-time TTL extension, and `attest_many`.**
  `revoke` clears an attestation (reads as `None`, distinct from archived);
  writes extend the instance TTL to the network maximum; `attest_many` adds
  batched writes, all-or-nothing, capped at a measured batch size
  ([#217](https://github.com/use-assay/Assay/pull/217),
  [#10](https://github.com/use-assay/Assay/issues/10)). Same day: the masked
  policy gate `is_safe_masked`, per-asset attestation events, and the
  ABI-drift test that pins this table to the source
  ([#194](https://github.com/use-assay/Assay/pull/194)).
- **2026-09-26 — two-step admin transfer.** `transfer_admin` nominates a
  successor (admin-auth), `accept_admin` promotes it (successor-auth), so
  the admin role — the root of who may write attestations — cannot be
  transferred to an unowned address or typo in one step
  ([#82](https://github.com/use-assay/Assay/issues/82),
  [#83](https://github.com/use-assay/Assay/issues/83)). Reads learn to
  distinguish never-attested from archived
  ([#90](https://github.com/use-assay/Assay/issues/90)).
- **2026-08-11 — the initial ABI.** `init(admin)`, `attest`, `get_safety`
  and `is_safe`; the `Safety` struct is `{ severity, flags, evidence_hash,
  attested_at }` and `is_safe` fails closed on the unattested, stale, and
  over-threshold paths
  ([4908974](https://github.com/use-assay/Assay/commit/4908974)).

### example-gate

- **2026-12-19 — built with `soroban-sdk` 30.1.0 and `stellar` CLI 30.1.0.**
  As for the registry, `__constructor`, `deposit` and `admission` now declare the
  gate's `Error` enum as their error type in the spec instead of the generic
  `error`; signatures, codes and wire encoding are unchanged. Source only
  ([#793](https://github.com/use-assay/Assay/issues/793)).
- **2026-10-20 — `policy()` and deposit validation.** The gate exposes its
  configured policy for on-chain inspection and validates the deposit path;
  the decision *not* to store the scan time on chain is recorded as a
  decision ([#334](https://github.com/use-assay/Assay/issues/334)–[#337](https://github.com/use-assay/Assay/issues/337),
  merged via [#495](https://github.com/use-assay/Assay/pull/495)).
- **2026-09-16 — severity ceiling.** The gate stops admitting
  critical-by-reputation assets, fixing the admission the first deployment
  allowed ([#26](https://github.com/use-assay/Assay/issues/26)). See
  [Deployments](#deployments-stellar-testnet) for the redeploy.

## CLI and HTTP API

- **2026-12-23 — Horizon `network_passphrase` check at startup and `-skip-network-check`.**
  Live scans (`scan`, `attestation`, `history`, `verify`, and `serve`) now
  fetch the Horizon root document (`GET <horizon-url>/`) once per endpoint
  configuration at startup and verify its `network_passphrase` against the
  declared network, in addition to the hostname check. Mismatches, missing
  passphrases, oversized responses, and fetch errors fail fast, naming both the
  declared network/passphrase and the reported value on mismatch. Pass
  `-skip-network-check` to skip only this passphrase fetch (prints a warning to
  stderr); `-replay` skips it automatically
  ([#796](https://github.com/use-assay/Assay/issues/796)).
- **2026-12-22 — CORS origin configurable.** `assay serve` accepts
  `-cors-origin` (default `*`, empty disables) to restrict cross-origin
  browser access to `/api/` paths; the policy is documented in
  `docs/api.md` and `docs/serving.md`. (#807)
- **2026-12-22 — Release tag message policy documented.** Added
  `docs/release-tag.md` describing the `Preimage:` and `ABI:` lines,
  validation in `release.yml`, and `scripts/check-tag-message.sh`. (#810)
- **2026-12-22 — `scripts/verify-release.sh`.** One-step release
  verification (checksums plus provenance). (#809)

- **2026-12-23 — `GET /api/v1/events` streams are no longer cut by the server write
  timeout.** The handler clears the write deadline for its own connection, so a
  client stays connected past the server's `WriteTimeout` instead of being
  dropped about every two minutes and missing events during the reconnect. Other
  routes keep their write timeout ([#794](https://github.com/use-assay/Assay/issues/794)).
- **2026-12-23 — testnet `-record`/`-replay` covers the SAC admin read.**
  The Soroban RPC read of an asset's SAC admin used its own HTTP client, so
  `assay scan -network testnet -record` did not capture it and `-replay` let
  it reach the live network. It now goes through the scanner's RPC client. A
  committed testnet recording (`internal/scan/testdata/testnet/`) runs a full
  testnet scan offline in `go test ./internal/scan/`
  ([#752](https://github.com/use-assay/Assay/issues/752)).
- **2026-12-23 — `GET /api/v1/checks`.** A read-only endpoint lists every
  check the server's scanner runs, once each in check-ID order, with its `id`,
  `description` and `inputs`, built from the scanner's own check table so
  clients no longer copy descriptions from `docs/checks.md`. Documented in
  `openapi.yaml` and the TypeScript types
  ([#761](https://github.com/use-assay/Assay/issues/761)).
- **2026-12-23 — `scan -fail-on`.** `assay scan -fail-on
  low|medium|high|critical` exits 3 when the severity is at or above the
  level, and `-fail-on-undetermined` exits 3 when any check could not reach a
  conclusion. The report is still printed; an unevaluated severity fails any
  threshold; batch lines that trip the gate carry `"exit_code": 3`. Usage (2)
  and upstream (4) codes are unchanged
  ([#756](https://github.com/use-assay/Assay/issues/756)).
- **2026-12-23 — configurable scan timeout.** `assay scan`, `attestation`
  and `history` take `-timeout D` (default `30s`, the previous fixed value),
  applied to every asset of a `scan` batch, and `assay serve` takes
  `-scan-timeout D` for `/api/v1/scan` and `/api/v1/attestation` requests. A
  zero or negative value is a usage error (exit 2)
  ([#757](https://github.com/use-assay/Assay/issues/757)).
- **2026-12-22 — multi-asset `scan`, and the default network in `/api/v1/meta`.**
  `assay scan` accepts several positional assets and `-f FILE` (an alias for
  `-from`); like `-from`, a batch prints one NDJSON line per asset in input
  order, honours `-parallel`, and cannot be combined with `-holder` or
  `-format text`. `GET /api/v1/meta` gains `network` (`pubnet` or `testnet`),
  the network the server's scans read from by default (#797, #792).
- **2026-12-22 — JSON error body for a handler panic.** A recovered panic now
  answers `500` with the documented error shape, the new code `internal_error`
  and a `request_id` matching `X-Request-Id`, instead of a closed connection
  ([#805](https://github.com/use-assay/Assay/issues/805)).
- **2026-12-21 — `Retry-After` on refused requests.** The `429` from
  `GET /api/v1/events` and the `503` from `GET /readyz` now carry an integer
  `Retry-After`, in seconds, and `openapi.yaml` declares it
  ([#806](https://github.com/use-assay/Assay/issues/806)).
- **2026-12-18 — account exposure in the UI, `serve -record/-replay`, browser
  end-to-end tests.** The UI gains an account exposure mode over
  `/api/v1/exposure` (`/?account=G…`): paged to the end, `Retry-After`
  honoured with a visible countdown, undetermined and failed assets labelled,
  no aggregate ([#610](https://github.com/use-assay/Assay/issues/610)). The
  holder field accepts `M…` accounts. `assay serve` takes `-record DIR` and
  `-replay DIR` like `scan`, and a Playwright suite in `e2e/ui` drives the UI
  against a replayed server (`make e2e-ui`,
  [#612](https://github.com/use-assay/Assay/issues/612)). `assay attestation
  -raw` prints `PREIMAGE_VERSION` as a fourth field
  ([#609](https://github.com/use-assay/Assay/issues/609)).
- **2026-12-21 — Documented commands run as a test.** Every `assay` command in
  `README.md`, `CONTRIBUTING.md` and `docs/*.md` is run offline by
  `go test ./cmd/assay/ -run DocExamples`, so an example cannot name a flag or
  subcommand the CLI does not have. To make that possible `assay verify` returns
  its outcome instead of exiting the process itself; its output and exit codes
  are unchanged ([#616](https://github.com/use-assay/Assay/issues/616)).
- **2026-12-21 — Batch scans, holder exposure, text output, and command
  organization.** `POST /api/v1/scan/batch` scans up to 50 assets with bounded
  concurrency and independent per-item errors. `assay scan` gains `-holder`
  for holder-specific trustline exposure and `-format text` for a concise
  human-readable summary. The command implementations are split into
  per-command files without behavior changes (#755, #758, #759, #760).

- **2026-12-20 — Attester env/flag parity, history retention, and mechanics/reputation fixes.** `assay-attester` supports `-horizon-url`, `-contract-id`, `-signer-secret`, and `ASSAY_ATTESTER_*` environment variables with CLI flags taking precedence (#740). `internal/history` enforces retention limits on `history.Store` (#741). `internal/mechanics` and `internal/scan` fix reputation `not_applicable` handling when home domain is missing and align testnet reputation checks (#742, #743).

- **2026-12-19 — Serve rate limiter flags, restricted trustline distribution,
  and release binary `govulncheck`.** `assay serve` accepts `-scan-rate`,
  `-scan-burst`, `-exposure-rate` and `-exposure-burst` (plus matching
  `ASSAY_*` environment variables), keeping `/api/v1/scan` rate limiting off by
  default and logging `scan_limit` and `exposure_limit` at startup (#724).
  `internal/horizon` decodes `accounts.authorized_to_maintain_liabilities` and
  `balances.{authorized,authorized_to_maintain_liabilities,unauthorized}` into
  `AssetStat`, and reports expose restricted holder counts and balances under
  `distribution` without altering severity or `evidence_hash` preimages (#766).
  The release workflow runs `govulncheck -mode=binary` on every built artifact
  before publishing (#808), and `cmd/assay` adds coverage for `verify-preimage`,
  `scanAll` and `runScheduledObservation` (#727).

- **2026-12-19 — Scan and registry networks.** `verify` separates
  `-scan-network` from `-registry-network`. Registry commands accept the
  old `ASSAY_NETWORK` for one release with a warning (#746). Scans support
  private Horizon passphrases (#747). Reports explain skipped SAC admin
  reads in `sources` (#744).

- **2026-12-18 — transitions know what they compare.** Observations in
  `GET /api/v1/history` and `assay diff -json` carry `network` and `checks`, and
  history also carries `scanner`. Observations from different networks are
  `unknown`, never a change. Movement between different scanner builds or check
  sets has `attribution: scanner` and `scanner_changed: true`. The history log
  writes version 3 and still reads 1 and 2, as pubnet; an older `assay` cannot
  read it after an upgrade ([#615](https://github.com/use-assay/Assay/issues/615)).
- **2026-12-18 — `assay serve` no longer grows with every new asset.** The source
  caches kept each expired entry and finished request until the same key was
  asked for again. Both are now dropped. Found by the new soak test
  ([#618](https://github.com/use-assay/Assay/issues/618)).

- **2026-12-18 — `assay doctor`, startup monitor, changelog gate, one Go
  version source.** `assay doctor` resolves the effective network, Horizon,
  Soroban RPC and StellarExpert settings from flags and environment, probes
  each endpoint with a short timeout, compares network passphrases, and prints
  one line per check with a fix hint; it exits non-zero when a check fails.
  `make doctor` checks the local toolchain against the versions the repo pins.
  A scheduled monitor opens or updates one tracking issue when a required
  workflow shows `startup_failure` on recent pull request runs. A CI check
  requires a `CHANGELOG.md` entry when `cmd/assay/main.go`, `openapi.yaml`,
  `internal/mechanics/mechanics.go` or `internal/api/api.go` changes; the
  documented `skip-changelog` label opts out. `go.mod` is the single source of
  the Go patch version: CI derives its attest-reproducibility matrix with
  `scripts/go-version.sh`, and a test fails when another file repeats the
  patch version
  ([#778](https://github.com/use-assay/Assay/issues/778),
  [#781](https://github.com/use-assay/Assay/issues/781),
  [#784](https://github.com/use-assay/Assay/issues/784),
  [#811](https://github.com/use-assay/Assay/issues/811)).
- **2026-12-18 — asset cache, observe formats, scheduler state.** StellarExpert
  asset metadata is cached for 20 s by network, code and issuer, with a
  1024-entry bound (`-cache-asset-ttl`); `-observe` accepts `attested.json` as
  well as plain-text asset lists; `/readyz` and `/metrics` expose scheduled
  observation state and failures
  ([#770](https://github.com/use-assay/Assay/issues/770)–[#773](https://github.com/use-assay/Assay/issues/773)).
- **2026-12-18 — UI in French and Spanish.** The web UI at `/` reads every
  string from a per-language catalog (`en`, `fr`, `es`) that follows the
  translated glossaries in `docs/i18n/`. It picks the language from `?lang=`,
  then the browser's languages, and a switcher persists the choice in
  `?lang=`. API values (severity, accountability, state) are unchanged and
  untranslated, and so is the JSON API
  ([#620](https://github.com/use-assay/Assay/issues/620)).
- **2026-12-17 — one server for pubnet and testnet.** `assay serve -network
  pubnet[=URL] -network testnet[=URL]` serves both networks; every
  network-scoped endpoint takes `?network=` (pubnet by default, so existing
  clients see no change) and an unserved network is `400
  network_not_configured`. Responses name their network (`X-Assay-Network`,
  and `network` in history, exposure, events, observations and transitions);
  history, the exposure limiter and `/metrics` (a `network` label, plus a
  per-network `networks` object) are keyed by network; `/readyz` reports each
  network and is `unavailable` only when every network is. History records are
  now log version 3 and carry their network: an older `-history` log is
  refused at startup unless `-history-migrate-network pubnet|testnet` stamps
  and rewrites it. `temporal.Between` refuses to compare observations from
  different networks. The UI gains a network selector (#632).
- **2026-12-17 — bundle verification in the browser.** `GET /verify` runs the
  WebAssembly build of `assay verify -bundle` (`cmd/assay-wasm`, served from
  `/verifier/v1/` with `-verifier-dir`, built into the container image) on a
  bundle the user picks, with an optional on-chain `evidence_hash` comparison;
  the bundle never leaves the browser. The page has its own CSP, the only one
  allowing `'wasm-unsafe-eval'`. Outcome classes (`ok`, `mismatch`,
  `unverifiable`) are now defined once in `internal/bundle` and shared with
  the CLI, whose exit codes are unchanged (#631).
- **2026-12-17 — history store bounds applied whole on reopen.** Reopening a
  `-history` log under a lower asset bound could evict an asset on the
  strength of a half-loaded history and leave another truncated; and a log
  trimmed by lower bounds kept the trimmed records on disk, so a later start
  with higher bounds brought them back. Both found by the new model-based
  tests (#630).
- **2026-12-17 — contract holders.** `holder=` on `GET /api/v1/scan` accepts
  a `C…` contract. Its balance entry in the asset's Stellar Asset Contract is
  read over Stellar RPC and reported with the trustline reasoning, attributed
  to `soroban-rpc/sac-balance`, without changing severity
  ([#619](https://github.com/use-assay/Assay/issues/619)).
- **2026-12-17 — powers exercised.** `assay-attester --watch` logs a
  `power exercised` line when an attested issuer claws back a balance or
  revokes a holder's authorization. Reported only; severity is unaffected
  ([#617](https://github.com/use-assay/Assay/issues/617)).
- **2026-12-17 — concurrent exposure pages.** `GET /api/v1/exposure` scans a
  page's assets four at a time. Page order is unchanged, and on the page
  deadline the page returns the completed prefix with `next_cursor` at the
  first unfinished asset ([#614](https://github.com/use-assay/Assay/issues/614)).
- **2026-12-17 — freshness from the oldest input.** A report's age is measured
  from its oldest evidence `retrieved_at`, not from `scanned_at`, so a cached
  answer ages the verdict. `stale_reason` names the input that set the age
  ([#613](https://github.com/use-assay/Assay/issues/613)).
- **2026-12-16 — testnet scanning.** `scan`, `attestation`, `history` and
  `serve` take `-network pubnet|testnet`, and `serve` also reads
  `ASSAY_NETWORK`. A testnet Horizon URL now selects testnet by itself; before,
  every such scan was refused because the network stayed pubnet. A testnet scan
  now reads StellarExpert's testnet asset metadata rather than pubnet's, and a
  fractional `rating.average` no longer makes that source unreadable.
- **2026-11-20 — container image, version metadata, cache headers.** The
  repository gains a static, non-root container image with a built-in
  `/healthz` probe and a `/data` history volume; `GET /api/v1/meta` reports the
  report schema and route version the embedded UI checks before rendering;
  dynamic responses are `Cache-Control: no-store` and a scan carries
  `X-Assay-Oldest-Evidence-Age`; `assay healthcheck` probes a running server
  ([#430](https://github.com/use-assay/Assay/issues/430)–[#433](https://github.com/use-assay/Assay/issues/433)).
- **2026-11-23 — the SAC admin is reported as evidence; mutability reads
  signers.** A scan now reads the asset's Stellar Asset Contract admin over
  Soroban RPC (`ASSAY_SAC_ADMIN_RPC_URL`; testnet has a default, pubnet does
  not) and the capability finding states it when it has moved off the issuer,
  without changing severity or the hash of an asset whose admin did not move.
  The mutability finding gains a fourth state, locked-by-signers: master key
  weight 0, no other signer, and a non-zero medium threshold. It never sets
  the `auth_immutable` bit and never moves severity
  ([#356](https://github.com/use-assay/Assay/issues/356),
  [#359](https://github.com/use-assay/Assay/issues/359)).

- **2026-11-21 — bounded history pages, a global store bound, and typed
  de-escalation.** `/api/v1/history` takes `limit`/`before` and returns
  `limit` and `next_before`, with the transition at a page boundary still
  reported; the history store caps retained assets (`max_assets` in every
  response) so the log file can no longer grow without bound; and a severity
  fall is a typed `deescalation` naming the evidence source that withdrew its
  claim ([#388](https://github.com/use-assay/Assay/issues/388),
  [#389](https://github.com/use-assay/Assay/issues/389),
  [#390](https://github.com/use-assay/Assay/issues/390)).
- **2026-10-20 — `assay diff`, offline bundles, verify-all script.** `diff`
  explains what changed between two observations; the offline bundle archives
  the exact source bytes behind an attestation and verifies them without a
  network; `verify-all` re-checks every attested asset end to end
  ([#456](https://github.com/use-assay/Assay/issues/456),
  [#462](https://github.com/use-assay/Assay/issues/462)–[#465](https://github.com/use-assay/Assay/issues/465),
  merged via [#504](https://github.com/use-assay/Assay/pull/504),
  [#496](https://github.com/use-assay/Assay/pull/496)).
- **2026-10-17 — `assay registry-history`.** The on-chain observation history
  for one asset, read from the registry, with indexer notes
  ([83755b5](https://github.com/use-assay/Assay/commit/83755b5)).
- **2026-09-27 — `assay verify`, `/api/v1/history`, and server hardening.**
  `verify` is a standalone evidence verifier: a third party checks a
  downloaded binary and then an attestation without reading the source. The
  HTTP API gains the observation-history endpoints and the
  `X-Assay-Undetermined` response header; the server gains read, write and
  idle timeouts and graceful shutdown
  ([#177](https://github.com/use-assay/Assay/pull/177),
  [a396ee3](https://github.com/use-assay/Assay/commit/a396ee3),
  [f77c7fc](https://github.com/use-assay/Assay/commit/f77c7fc)).
- **2026-09-24 — `assay history`.** Per-asset scan history from the CLI,
  alongside Horizon record-verification fixes and rate-limit-aware user
  agent headers ([e25308d](https://github.com/use-assay/Assay/commit/e25308d)).
- **2026-08-15 — `assay attestation`.** Prints the on-chain `attest()`
  arguments derived from a live scan — no path lets a hand-written severity
  reach the contract — with `-preimage` for the exact hashed bytes and `-raw`
  for scripting.
- **2026-08-10 — the first CLI and API.** `GET /api/v1/scan?asset=CODE-ISSUER`
  with the single-file UI, and the `assay` binary's scan path
  ([7111853](https://github.com/use-assay/Assay/commit/7111853)).

## Deployments (Stellar testnet)

Nothing is deployed on pubnet, and testnet is periodically reset. Transaction
hashes and wasm hashes are in
[`docs/deployment.md`](docs/deployment.md); any of them can be read at
`https://stellar.expert/explorer/testnet/tx/<hash>`.

- **Registry — deployed 2026-08-15, unchanged since.**
  `CBK4FBIHMDTXCUPE4E3ZDVSFJSCY5FJETTKNIQPN4LFJIKKIBLKIXQ73`, wasm
  `c4105b91…dd301b`, `init(admin)` in the same session. This is the only
  registry deployment: every ABI entry above dated after 2026-08-15 is
  source-level and awaiting a redeploy. The live entries are archived on
  reset and restored on read with their original `attested_at`.
- **2026-09-16 — example gate redeployed with the severity ceiling.**
  `CAL5VYSWLKG367D5IYGI57XH7EMN5PLJ4CD6K3MO2HJBYYKEKPG3NKRX`, wasm
  `ca40172e…e8987c`, wired to the registry above
  ([#26](https://github.com/use-assay/Assay/issues/26)). The original
  2026-08-15 gate (`CANO57JR…`) is **superseded, do not use** — it admits
  critical-by-reputation assets. A second identical instance
  (`CCMA2SW23W…`) deployed six minutes after the fix is recorded as a
  mistake: unused, unreferenced, and undeletable.
- **2026-08-15 — first deployment.** Registry uploaded, deployed and
  `init`-ed; the original example gate deployed alongside it; four assets
  (AQUA, USDC, USDZ, BERKSHIRE) attested from live scans, making the
  scan → attest → `get_safety` round trip reproducible end to end.
