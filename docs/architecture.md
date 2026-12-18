# Architecture

Assay is a small Go scanner plus two Soroban contracts. The pieces are easy to
read one at a time; this page is the one place that shows how they fit
together, and names the single rule that decides where each piece is allowed
to live.

## The rule that shapes everything

**Checks perform no I/O.**

`internal/scan` fetches everything a classification needs — once, up front —
and hands the result to a pure function. `internal/mechanics` turns that
pre-fetched `Subject` into a `Report`; it never opens a socket. This is what
makes the checks deterministic and testable from captured fixtures with no
network, and it is why a check cannot quietly grow a network dependency: it has
nowhere to put one.

The split is also the reason the leaf fetchers (`internal/horizon`,
`internal/sep1`, `internal/stellarexpert`) are separable. Each owns its own
transport and a clean signature, so it can be extracted into a shared
ledger-access library later without untangling judgment logic from HTTP.

| Kind of I/O | Where it lives | Everything else |
| --- | --- | --- |
| Outbound HTTP for a scan | `internal/scan`, via the leaf fetchers and Stellar RPC | Checks in `internal/mechanics` are pure |
| Outbound HTTP (raw) | `internal/horizon`, `internal/sep1`, `internal/stellarexpert` | Leaf packages; no internal dependencies |
| Filesystem (observation log) | `internal/history` | `internal/temporal` stores nothing, by design |
| Inbound HTTP (serving) | `internal/api` | The scanner it calls owns the outbound side |
| Filesystem (fixture replay) | `internal/eval` | Offline; never touches the network |

`internal/attest` performs **no I/O at all**. It deliberately does not derive
the Stellar Asset Contract address for an asset, because that needs a network
passphrase; deriving it is a separate, caller-owned step. Its output is a set
of `attest()` arguments and the bytes `evidence_hash` commits to.

## Package map

Every Go package, its responsibility, and the boundary it must respect.

| Package | Responsibility | Boundary |
| --- | --- | --- |
| `cmd/assay` | The `assay` binary: `scan`, `attestation`, `verify`, `diff`, `history`, `registry-history`, `serve`, `healthcheck`. Parses arguments, wires the scanner and API, prints JSON. | Process entry point. Fetches nothing itself; delegates to `internal/scan` and `internal/api`. |
| `cmd/assay-wasm` | The offline bundle verifier compiled to WebAssembly (`GOOS=js GOARCH=wasm`): registers `assayVerifier.verifyBundle(bytes[, onChainHash])` for the `/verify` page. Built for the host, a command printing the same result. See [offline-bundle.md](offline-bundle.md#in-the-browser). | **Cannot reach a network.** Its import graph has no `net` (beyond parsing-only `net/url`, `net/netip`), `net/http`, `crypto/tls` or `os/exec`, enforced by `TestVerifierImportGraphHasNoNetwork`. Delegates to `internal/bundle`. |
| `cmd/assay-attester` | The keyless half of the attestation writer: `--dry-run --once` (scan, derive `attest()` arguments and the SAC address, never sign), a read-only `--watch` for issuer flag changes, and `diff` for the CI dry-run. See [attester.md](attester.md). | Process entry point. Loads no key material; delegates to `internal/attester`. |
| `cmd/attestfixture` | Derives `attest()` arguments from one labelled fixture for the local-network end-to-end test. | Offline test helper; reads fixtures through `internal/eval` and never fetches a source. |
| `cmd/eval` | Records and diffs the labelled eval baseline. | Offline; reads fixtures through `internal/eval`. |
| `cmd/refreshfixture` | Re-captures corpus fixtures from recorded live source URLs to detect upstream drift. | Offline maintenance only; never run in CI or live scan. |
| `scripts/directorychurn` | Research tool for #605: daily snapshots of StellarExpert directory entries for a fixed address set, and a churn report over them ([directory-churn.md](directory-churn.md)). | Not imported by any package and not part of a scan; reads the directory through `internal/stellarexpert` with caching off and writes only its own snapshot files. |
| `scripts/secretscan` | Scans diffs for Stellar secret seeds and validates the strkey checksum. | CI helper only; reads text and performs no I/O beyond stdin or named files. |
| `internal/api` | HTTP API (`/api/v1/*`, `/metrics`, `/healthz`, `/readyz`), the embedded single-file UI, and the `/verify` page with the bundle verifier module it serves. Serves one or more networks, keyed per request by `?network=`. | Inbound HTTP only. Does not fetch sources; it calls the scanner for the request's network. Its `horizon` imports are the `Network` type, network parsing and the `ErrNotFound` sentinel, not fetches. |
| `internal/attester` | Attested-set config, the dry-run pass and its exit codes, the dry-run diff, and the issuer watcher. | Calls the scanner (or replays fixtures through `internal/eval`) and reads Horizon operations through `internal/horizon`. No key material and no transaction submission. |
| `internal/assetlist` | Fetches and parses SEP-0042 Stellar Asset Lists to provide curated asset metadata and claims. | Outbound HTTP. Leaf package; called by `internal/scan`. |
| `internal/assetlist/listdata` | The parsed SEP-0042 asset entry (`Asset`) that `internal/assetlist` returns and the checks read. | Data only: no I/O and no `net`. Split out so `internal/mechanics` (and through it the WebAssembly bundle verifier) does not import an HTTP client. |
| `internal/cache` | Thread-safe in-memory TTL cache for HTTP responses and reputation queries. | No I/O. In-memory storage only; leaf package used by `internal/stellarexpert`. |
| `internal/clockskew` | Detects and records upstream clock skew from response `Date` headers. | No I/O; a pure comparison of two timestamps, used by the fetchers. |
| `internal/clockskew/skewdata` | The skew `Observation` a report carries, aliased by `internal/clockskew`. | Data only: no I/O and no `net`. |
| `internal/clockskew` | Records upstream `Date` headers that disagree with the scanner host's clock as scan-scoped diagnostics. | No I/O. Observations travel on `context.Context`; they never alter source timestamps. |
| `internal/differential` | Compares Assay scanner reports against stellar-core XDR ledger state, and reads a contract holder's SAC balance entry for `internal/scan` (#619). | Reads XDR and ledger state over Soroban RPC; no production dependencies of its own. |
| `internal/docindex` | Test-only check that the README docs tables stay in sync with `docs/`: every document is linked from the README, and every README link into `docs/` resolves. | Test-only; no production code, no I/O beyond reading the repository's own markdown. |
| `internal/fixtures` | Utilities to read, diff, refresh, and validate test fixture manifests and provenance. | Filesystem I/O for fixtures; outbound HTTP when re-capturing. Offline and test only. |
| `internal/sac` | Derives a classic asset's Stellar Asset Contract address for a network, exactly as `stellar contract id asset` does. | **No I/O.** A pure function of asset and network passphrase. |
| `internal/sacadmin` | Reads a Stellar Asset Contract's admin address from its contract-instance ledger entry via Soroban RPC `getLedgerEntries`, decoding the XDR locally. | Outbound HTTP to Soroban RPC; read-only; no signing. |
| `internal/scan` | The network edge for a scan: fetches every source once, assembles `mechanics.Subject` (and an optional holder trustline), then runs the engine. | **The only package that performs network I/O for a scan.** |
| `internal/mechanics` | The checks. Maps ledger flags and attributed source signals to `Finding`s, then aggregates them into a `Report` with severity and reasoning. | **No I/O.** A pure function from `Subject` to `Report`. |
| `internal/attest` | Canonicalises a `Report` into the exact `attest()` arguments, and specifies the `evidence_hash` preimage and encoding. | **No I/O of any kind.** |
| `internal/bundle` | Writes and verifies the offline attestation archive: manifest, report, preimage and raw response bodies, each bound by digest; defines the verification outcome classes (`ok`, `mismatch`, `unverifiable`) the CLI and the WebAssembly verifier share. | Filesystem I/O only (and none for `OpenBytes`/`Check`); never reaches the network. In the net-free verifier graph, so it reads recordings through `internal/replay/recording`, not the replayer. |
| `internal/temporal` | Compares two observations of one asset to a transition: what changed between them. | No I/O and no storage; a pure function of its pair. |
| `internal/history` | Append-only, bounded per-asset observation log. | Filesystem I/O only; no network. |
| `internal/horizon` | Retrieves asset and issuer-account state from Horizon. | Outbound HTTP. Leaf package. |
| `internal/horizon/horizondata` | Horizon's data shapes (`Account`, `AssetStat`, `Flags`, `TrustlineBalance`, …), the `Network` passphrase type and the SDF endpoint constants, aliased by `internal/horizon`. | Data and JSON decoding only: no I/O and no `net`. Importable by the net-free verifier graph. |
| `internal/sep1` | Fetches and parses the issuer's `stellar.toml` for reciprocal domain verification. | Outbound HTTP. Leaf package. |
| `internal/sep1/sep1data` | The parsed `stellar.toml` shapes (`Doc`, `Currency`, linked-document resolution), aliased by `internal/sep1`. | Data only: no I/O and no `net`. |
| `internal/stellarexpert` | Retrieves StellarExpert's curated directory and blocked-domain data as attributed evidence. | Outbound HTTP. Leaf package. |
| `internal/stellarexpert/expertdata` | StellarExpert's data shapes (directory entries, blocked domains, asset metadata and rating), aliased by `internal/stellarexpert`. | Data only: no I/O and no `net`. |
| `internal/eval` | Replays the labelled corpus from captured fixtures through the engine; records and diffs the results. | Reads fixtures from disk; never the network. |
| `internal/replay` | Records every upstream response a live scan fetches (manifest + bodies) and replays a scan from that recording. | Filesystem I/O for recordings only. The replayer replaces the HTTP transport outright, so a replay never reaches the network. |
| `internal/replay/recording` | The recording manifest format (`Manifest`, `Entry`) shared by the replayer and the offline bundle. | Data only: no I/O and no `net`. Lets `internal/bundle` read a recording index without importing the HTTP replayer. |
| `internal/registry` | Reads the Assay safety registry on-chain through Soroban RPC simulation. | Outbound HTTP to Soroban RPC; read-only simulation; no signing or contract state mutation. |
| `internal/version` | The scanner version identity recorded with every eval run. | No I/O. Leaf package. |
| `internal/clockskew` | Records upstream Date headers that disagree with the scanner host's wall clock beyond the configured threshold. | No network I/O of its own; wraps the HTTP transport. Diagnostic only; does not affect scan results or timestamps. |

The two Soroban contracts, and one research prototype that is never deployed:

| Contract | Responsibility | Boundary |
| --- | --- | --- |
| `safety-registry` | Stores attestations produced off-chain and serves them: `attest`, `get_safety`, `is_safe`, `is_safe_masked`, `revoke`, `init`. | On-chain only. A contract cannot fetch, so it does not scan — it stores a severity and a bitset that `evidence_hash` makes checkable. |
| `example-gate` | A worked integrator: refuses a deposit in an asset whose issuer can confiscate or freeze, by calling `get_safety`. | Depends only on the registry's interface, not on Assay at build time. |
| `scratch/capability-probe` | Research prototype (#629): reads which `MECH_*` bits an asset's SAC exposes on chain (`AUTH_REQUIRED`; `CLAWBACK_ENABLED` when authorization is not required). See [sac-capability-probe.md](sac-capability-probe.md). | Not deployed and not adopted. Calls only the SAC; writes one balance entry per full probe. |

## Cross-link

Refer to `pipeline.md` for a per-asset walk-through of the scan-to-gate path using the DOGE example.

## Dependency direction

The production import graph is acyclic. `internal/mechanics` is the centre: the
fetchers feed it, and everything that consumes a classification depends on it.
Two directions are worth stating explicitly because they are load-bearing:

- **`internal/attest` depends on `internal/mechanics`, never the reverse.** The
  evidence encoding can read `Report`; a check cannot reach into the hash
  encoding. The judgment layer and the commitment layer stay separable.
- **Checks depend only on fetched types, never on a fetcher's transport.**
  `internal/mechanics` imports the leaf packages' *data* packages
  (`internal/horizon/horizondata`, `internal/sep1/sep1data`,
  `internal/stellarexpert/expertdata`, `internal/assetlist/listdata`,
  `internal/clockskew/skewdata`), which hold the types and no client. The
  fetchers alias those types, so callers see one type. This keeps HTTP out of
  the offline verifier (`cmd/assay-wasm`), whose graph runs through
  `internal/bundle`, `internal/attest` and `internal/mechanics`.

```mermaid
flowchart TD
    CMDASSAY["cmd/assay"] --> API["internal/api"]
    CMDASSAY --> ATTEST["internal/attest"]
    CMDASSAY --> BUNDLE["internal/bundle"]
    CMDASSAY --> DIFF["internal/differential"]
    CMDASSAY --> HIST["internal/history"]
    CMDASSAY --> HZ["internal/horizon"]
    CMDASSAY --> MECH["internal/mechanics"]
    CMDASSAY --> REPLAY["internal/replay"]
    CMDASSAY --> SCAN["internal/scan"]
    CMDASSAY --> TEMP["internal/temporal"]

    CMDWASM["cmd/assay-wasm"] --> BUNDLE

    CMDATTESTER["cmd/assay-attester"] --> ATTESTER["internal/attester"]
    CMDATTESTER --> HZ
    CMDATTESTER --> MECH
    CMDATTESTER --> SCAN

    CMDATTESTFIXTURE["cmd/attestfixture"] --> ATTEST
    CMDATTESTFIXTURE --> EVAL["internal/eval"]
    CMDATTESTFIXTURE --> HZ
    CMDATTESTFIXTURE --> MECH

    CMDEVAL["cmd/eval"] --> EVAL
    CMDEVAL --> MECH

    CMDREFRESHFIXTURE["cmd/refreshfixture"] --> FIXTURES["internal/fixtures"]

    API --> HIST["internal/history"]
    API --> HZ["internal/horizon"]
    API --> MECH
    API --> SCAN["internal/scan"]
    API --> TEMP["internal/temporal"]

    ATTEST --> MECH
    ATTEST --> VER["internal/version"]
    ATTESTER --> ATTEST
    ATTESTER --> EVAL
    ATTESTER --> HZ
    ATTESTER --> MECH
    ATTESTER --> SAC["internal/sac"]
    ATTESTER --> SCAN

    BUNDLE --> ATTEST
    BUNDLE --> MECH
    BUNDLE --> RECORDING["internal/replay/recording"]
    REPLAY --> RECORDING

    DIFF --> HZ

    EVAL --> HZ
    EVAL --> MECH
    EVAL --> SEP1["internal/sep1"]
    EVAL --> EXP["internal/stellarexpert"]
    EVAL --> VER["internal/version"]

    EXP --> CACHE["internal/cache"]

    HIST --> MECH
    HIST --> TEMP

    MECH --> LISTDATA["internal/assetlist/listdata"]
    MECH --> HZDATA["internal/horizon/horizondata"]
    MECH --> SEP1DATA["internal/sep1/sep1data"]
    MECH --> EXPDATA["internal/stellarexpert/expertdata"]
    MECH --> SKEWDATA["internal/clockskew/skewdata"]
    ASSETLIST["internal/assetlist"] --> LISTDATA
    HZ --> HZDATA
    SEP1 --> SEP1DATA
    EXP --> EXPDATA
    TEMP --> HZDATA

    SCAN --> ASSETLIST
    SCAN --> DIFF
    SCAN --> HZ
    SCAN --> MECH
    SCAN --> SEP1
    SCAN --> EXP

    TEMP --> MECH
```

This graph is the source of truth, and it can be checked directly rather than
by eye:

```sh
go list -deps ./... | grep use-assay
```

## Keeping this map current

Both diagrams are Mermaid source committed alongside the code, not images, so
they change in the same pull request as the packages they describe. When a
package is added, moved, or given a new boundary, update its row in the map
above, re-check the diagram against `go list`, and say which rule moved. A
change to the I/O boundary in particular is an architecture change, not a
refactor.
