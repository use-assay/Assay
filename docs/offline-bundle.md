# Offline verification bundles

An attestation answers two questions that a fresh scan cannot separate:

1. **Was this `evidence_hash` computed from this evidence?** A fact about the
   attestation, and one that must remain checkable forever.
2. **Is the evidence still current?** A fact about the issuer today, and one
   that legitimately changes when a domain moves, a flag changes, or a source
   is temporarily unavailable.

A re-scan answers (2), but when it diverges from the stored hash it cannot say
whether the evidence changed or the original hash was never honest. An offline
bundle preserves what the scanner actually read, so a verifier can answer (1)
without a network, without a fresh scan, and without trusting the attester.

This document specifies the bundle written by `assay attestation -bundle` and
checked by `assay verify -bundle` (issue #465), and by the same verifier in a
browser at `/verify` ([In the browser](#in-the-browser), issue #631).

## Commands

```sh
# Write the bundle while deriving the on-chain arguments.
./assay attestation -bundle attestation.tar.gz CODE-ISSUER

# Later, anywhere, with no network:
./assay verify -bundle attestation.tar.gz
./assay verify -bundle attestation.tar.gz -json
```

`verify -bundle` exits 0 when every check passes, 1 when a file or digest does
not match, and 4 when the archive cannot be opened. An unreadable archive is
not a mismatch: nothing was verified.

## Format

The bundle is a gzip-compressed tar with a fixed, deterministic layout:

| Path | Contents |
| --- | --- |
| `manifest.json` | format version, asset, scanner identity, digest, file digests and response index |
| `report.json` | the report the attestation was derived from, as `assay scan` prints it |
| `preimage.txt` | the exact bytes `evidence_hash` commits to |
| `responses/<sha256>.body` | one raw upstream response body, named by its own SHA-256 |

Files are sorted by name, modes and modification times are fixed, and the gzip
header carries no filename or timestamp. Two bundles built from the same inputs
therefore differ only if their manifests differ, which keeps review diffs
meaningful.

Response bodies are addressed by digest, so the same response fetched twice is
stored once and a manifest entry cannot silently point at different bytes. A
source that failed has no body; the report's attributed evidence records the
failure, and the manifest carries a note rather than inventing an empty body.

Every file the manifest names is bound by a digest:

```json
{
  "version": 1,
  "created_at": "2026-10-20T12:00:00Z",
  "asset": "USDC-GA5Z…",
  "scanner": "v0.1.0",
  "digest": "<sha256 of preimage.txt>",
  "preimage": "preimage.txt",
  "report": "report.json",
  "report_sha256": "<sha256 of report.json>",
  "responses": [
    {
      "method": "GET",
      "url": "https://horizon.stellar.org/…",
      "status": 200,
      "content_type": "application/json",
      "path": "responses/<sha256>.body",
      "sha256": "<sha256 of the body>",
      "recorded_at": "2026-10-20T11:59:58Z"
    }
  ]
}
```

An unknown `version` is refused rather than guessed: a misread archive would
be a silently wrong verification.

## What verification checks

`verify -bundle`:

- hashes `preimage.txt` and compares it with `manifest.digest`;
- hashes `report.json` and compares it with `manifest.report_sha256`;
- hashes every response body and compares it with the manifest entry;
- parses the preimage header and compares its asset with the manifest;
- cross-checks the report's asset, severity, base severity, accountability,
  mechanics and (when bound) checks and network against the preimage.

The last cross-check catches an archive whose report was swapped for one
describing different evidence while the preimage was left untouched. The digest
alone would still match; the report would not.

## What it proves, and what it does not

**Proves:** the archived bytes are the bytes the manifest names, and they
produce the archived digest. If that digest equals the on-chain
`evidence_hash`, the attestation was derived from this evidence.

**Does not prove:**

- that the evidence was honest, complete or current — only that it is what was
  read;
- that an attestation exists on chain. The bundle carries no chain state; read
  `get_safety` separately if that is the question;
- that the scanner binary is trustworthy. Verify the binary first, as
  [verifying.md](verifying.md) step 0 describes;
- that the sources permitted redistribution of their response bodies. See the
  next section.

Freshness remains a separate check against `attested_at`. A perfectly verified
bundle can describe evidence from a year ago.

## In the browser

The same verifier runs in a browser. `cmd/assay-wasm` compiles the code behind
`verify -bundle` (`internal/bundle`, `internal/attest`, `internal/mechanics`)
to WebAssembly, and `assay serve` serves it at **`/verify`**: pick a bundle
file, optionally paste the on-chain `evidence_hash`, and the page shows the
verdict. The file is read by the browser and is never uploaded.

```sh
make verifier-wasm                          # build/verifier/{assay.wasm,wasm_exec.js}
./assay serve -verifier-dir build/verifier  # then open http://localhost:8080/verify
```

The container image builds the module and sets `ASSAY_VERIFIER_DIR`, so
`/verify` works there out of the box. Without a module the page still loads
and says how to get one.

**Same verdict, same classes.** The module returns a `bundle.Result` with one
of the three outcome classes `verify -bundle` reports, which are defined once
in `internal/bundle` and used by both:

| Outcome | Meaning | `verify -bundle` exit |
| --- | --- | --- |
| `ok` | every check above passed (and the on-chain hash, if given, is the digest) | 0 |
| `mismatch` | the bundle was read and something in it does not match | 1 |
| `unverifiable` | not a bundle this build reads, or a malformed on-chain hash: no verdict | 4 |

**The on-chain comparison.** The bundle carries no chain state, so "is this
the evidence behind the attestation on chain?" needs the chain's
`evidence_hash`. The page takes it as text (from `assay verify`, the registry,
or an explorer; with or without `0x`) and compares it with the digest it
recomputed: equal is `ok`, different is `mismatch`. The page does not read the
chain itself, for the reason in the threat model below.

**Conformance.** `cmd/assay-wasm/testdata/` holds one valid bundle, copies
tampered in each way a verifier must notice (preimage, report, response body),
inputs it must refuse to judge (missing file, unknown format, not an archive)
and on-chain cases (matching, `0x`-prefixed, different, malformed). Each case's
expected result is in `cases.json`, and three implementations are held to it:
`bundle.Check` natively, `assay verify -bundle` by exit code and JSON verdict,
and the built module under Node in CI (`make verifier-wasm-conformance`). The
module's gzipped size is checked against `cmd/assay-wasm/size-baseline.json`
(about 1.3 MB; the budget is 3 MiB) by `make verifier-wasm-size`.

### Threat model

The verifier is worth running in a browser only if the browser does not have to
trust the server that served it. What it does and does not defend against:

- **It cannot reach a network.** Nothing in the module's import graph can open
  a connection or start a process: no `net` (beyond the parsing-only
  `net/url` and `net/netip`), `net/http`, `crypto/tls` or `os/exec`, for the
  browser build and the host build alike. `TestVerifierImportGraphHasNoNetwork`
  enforces it; the scanner's data types were split into net-free packages
  (`internal/*/…data`, `internal/replay/recording`) so the verifier could
  import them without the HTTP clients. A verifier that could fetch could be
  made to agree with whatever it fetched. The page's only request is the
  module itself.
- **The bundle never leaves the machine.** The page reads the file with the
  File API and passes the bytes to the module. There is no form
  (`form-action 'none'`), and the page's script makes no request but the
  module fetch, which `TestVerifyPageIsSafeAndLocal` checks.
- **WebAssembly is allowed on one page only.** Compiling a module needs
  `'wasm-unsafe-eval'`. Only `/verify` carries it, in its own policy
  (`script-src 'self' 'wasm-unsafe-eval'` plus the page's pinned inline
  script). The scanner UI's policy allows neither; a test checks that the
  scanner UI, the API and the module routes carry no WebAssembly allowance. `'wasm-unsafe-eval'` permits
  compiling WebAssembly, not JavaScript `eval`.
- **It does not remove trust in the server that served it.** A malicious
  server can serve a malicious page or module that says `ok` to anything. That
  is the same position as running a binary someone else built. For a verdict
  that does not depend on the server, build the module yourself from a
  verified checkout (`make verifier-wasm`, built with `-trimpath` and the
  toolchain `go.mod` pins) and serve it locally, or run `assay verify -bundle`
  from a binary you verified ([verifying.md](verifying.md), step 0). The
  in-browser verifier saves installing a CLI; it does not replace verifying
  the verifier.
- **A stale module cannot misjudge a new format.** The module is served from
  `/verifier/v1/`, where `v1` is the bundle format it reads, and it reports
  that format; the page refuses a module reading a format it does not expect,
  and the module refuses a bundle whose manifest names another format.
- **The on-chain hash is only as good as where you read it.** The comparison
  proves the bundle is the evidence behind *the hash you pasted*. Read it from
  the registry yourself (`assay verify`, `stellar contract invoke … get_safety`)
  rather than from the same place that gave you the bundle.

Everything under [What it proves, and what it does not](#what-it-proves-and-what-it-does-not)
applies unchanged: a verified bundle shows what was read and that it produced
the digest, not that it is current.

## Publishing and redistribution

A bundle contains third-party response bodies. The bundle's own manifest and
the Assay-authored report are Apache-2.0, but the archived bodies remain
subject to the terms of the source that served them:

| Source | What the bundle may contain |
| --- | --- |
| Stellar Development Foundation Horizon | ledger asset and account records, under the Stellar terms of service |
| StellarExpert | directory and blocked-domain records; check the current terms before redistributing a new raw copy |
| Issuer domains | the published `stellar.toml`, under the issuer's terms |

The same boundary is stated in
[`internal/mechanics/testdata/manifest.json`](../internal/mechanics/testdata/manifest.json):
the dataset licence covers the manifest and annotations, not the upstream
payloads. A bundle is therefore safe to keep privately, and safe to share when
the sources' terms allow it. When they do not, publish the preimage and digest
(which commit to the evidence) and the report, and keep the raw bodies
private — the verifier can still check the digest, but cannot inspect the
source bytes. Do not publish a bundle containing bodies whose terms forbid
redistribution.

Where bundles are published is deliberately not fixed here: a release asset, an
attestation-run archive and a private auditor's object store are all valid
choices with different retention and access rules. The format does not assume
one.
