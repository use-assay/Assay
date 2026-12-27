# The CLI

`assay` is one binary with several subcommands. Commands that emit a document
(`scan`, `attestation`, `history`) print human-readable JSON by default, and
scripts can ask for a tab-separated `-raw` form where one exists. `verify` and
`diff` print a human-readable verdict by default and take `-json` for scripting.

```
usage:
  assay scan [-format json|text] [-holder G...] CODE-ISSUER|C...
                                  classify one asset and print the report
                                  (a C... SAC address is resolved via Stellar RPC)
  assay attestation CODE-ISSUER   print the on-chain attest() arguments for one asset
  assay verify [-json] [-max-age SECS] [-differential [-rpc URL]]
               [-registry-rpc URL] [-contract C...] [-registry-network NETWORK] [-scan-network NETWORK] CODE-ISSUER
                                  compare a live scan with the on-chain attestation
                                  (with -differential, also re-read issuer flags via RPC)
  assay verify -bundle IN [-json]
                                  verify an offline bundle without a network
  assay diff [-json] A.json B.json
                                  compare two saved reports and print what changed
  assay history [-guarantee] [-raw] [-server URL] CODE-ISSUER
                                  print the asset's observation history
  assay registry-history [-registry-rpc URL] [-rpc URL] [-contract C...] [-registry-network NETWORK] [-json] ASSET
                                  print the registry's attest/revoke events for an asset
                                  (CODE-ISSUER or SAC address), bounded by RPC event retention
  assay verify-preimage [-version VERSION] HASH PREIMAGE
                                  compare a stored hash with canonical preimage bytes
  assay checks                    print every check's ID and description
  assay serve [-addr] [-history PATH] [-history-retention N] [-observe FILE] [-observe-interval DURATION]
              [-attested FILE [-registry-rpc URL] [-staleness-window D]] [-record DIR | -replay DIR]
                                  serve the HTTP API and UI
  assay healthcheck [-url URL]
                                  probe a running server's /healthz endpoint
  assay doctor [-network testnet|pubnet] [-horizon URL] [-rpc URL]
                [-stellar-expert URL] [-timeout D]
                                  check the runtime configuration and endpoints
  assay version                   print scanner identity, preimage encodings
                                  and build (VCS, Go) information

Commands that scan also accept:
  -cache-directory-ttl D   reuse a curated directory answer for D (0 disables)
  -cache-blocklist-ttl D   reuse a blocklist answer for D (0 disables)
  -cache-asset-ttl D       reuse an asset metadata answer for D (0 disables)
  -no-cache                re-fetch curated sources and asset lists on every scan
  -skip-network-check      skip the Horizon root network_passphrase check at
                           startup (for offline replay; host-based checks still run)

Commands that scan the live ledger (scan, attestation, history, serve) accept:
  -network NAME            pubnet (default), testnet or a passphrase with a Horizon URL
                           serve also reads ASSAY_SCAN_NETWORK (formerly ASSAY_NETWORK)

Commands that consume SEP-0042 asset lists (scan, attestation, history, serve)
also accept:
  -asset-lists URL[,URL...]
                           SEP-0042 Stellar Asset Lists to consume
                           (repeatable). No list is used by default.

A C... contract address is accepted by scan in place of CODE-ISSUER: the
contract's name() is read through Stellar RPC and accepted only if re-deriving
its SAC address reproduces the input.

The scan command additionally accepts:
  -format json|text       output JSON (default) or a human-readable summary
  -holder G...            add the holder's trustline exposure to the report
  -record DIR             save every upstream response into DIR with a
                          manifest, for later -replay
  -replay DIR             serve every upstream response from a recording;
                          an unrecorded request fails loudly instead of
                          reaching the network
  -timeout D              deadline for each scan (default 30s; must be
                          positive)
  -fail-on LEVEL          exit 3 when the severity is at or above LEVEL (low,
                          medium, high or critical); an unevaluated severity
                          always fails
  -fail-on-undetermined   exit 3 when any check could not reach a conclusion

The attestation command additionally accepts:
  -preimage-version V     render the preimage under encoding V (v1, v2, v3,
                          v4 or assay-evidence-vN) instead of the one the
                          report binds, so an already-recorded hash can be
                          reproduced from a fresh scan
  -bundle OUT             also write an offline verification bundle (raw
                          source bytes, report, preimage, digest) to OUT
  -timeout D              deadline for the scan (default 30s; must be
                          positive)

The history command additionally accepts:
  -server URL             fetch history from a running assay server instead of
                          computing from a local scan (e.g. http://localhost:8080)
  -timeout D              deadline for the scan or server request (default
                          30s; must be positive)

The verify command additionally accepts:
  -registry-rpc URL       Soroban RPC endpoint for the registry (env ASSAY_RPC_URL)
  -contract ID            registry contract id (env ASSAY_CONTRACT_ID)
  -scan-network NAME      live Horizon scan network (env ASSAY_SCAN_NETWORK)
  -registry-network NAME  registry SAC network (env ASSAY_REGISTRY_NETWORK)
  -network NAME           legacy alias for -registry-network

The serve command additionally accepts:
  -history-retention N    observations kept per asset (default 256)
  -network NAME[=URL]     network to serve; repeat to serve several (-network
                          pubnet -network testnet), each optionally with its own
                          Horizon URL (env ASSAY_SCAN_NETWORK for one)
  -verifier-dir DIR       serve the in-browser bundle verifier at /verify from
                          DIR's assay.wasm and wasm_exec.js (make verifier-wasm;
                          env ASSAY_VERIFIER_DIR)
  -observe FILE           path to asset list file (text lines or attested.json) for scheduled observation
  -observe-interval DURATION
                          interval between scheduled scans (default 6h)
  -scan-timeout D         deadline for one /api/v1/scan or /api/v1/attestation
                          request (default 30s; must be positive)
  -scan-rate RPS          per-client /api/v1/scan refill rate in requests/s (default 0: off; env ASSAY_SCAN_RATE)
  -scan-burst N           per-client /api/v1/scan burst size when -scan-rate > 0 (default 10; env ASSAY_SCAN_BURST)
  -exposure-rate RPS      per-client /api/v1/exposure refill rate in requests/s (default 1; env ASSAY_EXPOSURE_RATE)
  -exposure-burst N       per-client /api/v1/exposure burst size (default 5; env ASSAY_EXPOSURE_BURST)
  -trusted-proxies CIDR[,CIDR...]
                          trusted reverse proxy CIDRs for rate limiting
  -cors-origin ORIGIN     allowed CORS origin for /api/ paths (* default, empty disables)
  -attested FILE          attested-set file (attested.json format); /readyz
                          then reports the registry's attested, unattested
                          and stale counts for that set
  -registry-rpc URL       Soroban RPC endpoint -attested reads through
                          (env ASSAY_RPC_URL)
  -staleness-window D     attestation age that counts as stale (default: the
                          file's cadence)
  -record DIR             save every upstream response into DIR with a
                          manifest, written when the server shuts down
  -replay DIR             serve every upstream response from a recording;
                          an unrecorded request fails instead of reaching
                          the network
```

Commands that consume SEP-0042 asset lists (`scan`, `attestation`, `history`,
`serve`) also accept:

- `-asset-lists URL[,URL...]` — SEP-0042 Stellar Asset Lists to consume, given
  as a comma-separated list or repeated. **No list is used by default**: nothing
  is hardcoded as authoritative, and no report changes unless you opt in. See
  [asset-lists.md](asset-lists.md).

## Asset identifiers

Every command that takes an asset accepts the same three spellings of it:

| Spelling | Example |
| --- | --- |
| `CODE-ISSUER` (canonical) | `USDC-GA5Z…` |
| `CODE:ISSUER`, as most Stellar tools print it | `USDC:GA5Z…` |
| a stellar.expert asset URL, paste-able from the browser | `https://stellar.expert/explorer/public/asset/USDC-GA5Z…` |

They are normalised on input, and the canonical `CODE-ISSUER` form is what
every output — report, evidence lines, preimage — prints, so the bytes
`evidence_hash` commits to are identical whichever form you pasted. The URL's
`<network>` segment is not checked: which ledger the scan reads is settled by
the scanner's network binding (#41), not by the address bar.

`assay scan` (and `GET /api/v1/scan`) additionally accept a **contract
address** (`C...`), which is what the registry keys attestations on. The
contract's `name()` is read through Stellar RPC and must return `CODE:ISSUER`;
the input is accepted only when re-deriving that asset's SAC address reproduces
it, so a contract that names some other asset is refused rather than believed.
The RPC endpoint is `ASSAY_RPC_URL` or the public endpoint for the scanned
network (SDF testnet, or `https://mainnet.sorobanrpc.com` on pubnet).

### The network (`-network`)

Assay scans pubnet unless told otherwise. To scan testnet:

See [networks.md](networks.md) for how each check behaves on testnet, the
undetermined rules, the evidence binding and the `ASSAY_NETWORK` caveat.

```sh
./assay scan -network testnet CODE-ISSUER
./assay serve -network testnet
ASSAY_NETWORK=testnet ./assay serve
```

`-network` takes `pubnet` or `testnet` and reads from that network's SDF
Horizon. `-horizon https://horizon-testnet.stellar.org` (or
`ASSAY_HORIZON_URL`) selects testnet too, because an SDF host names its own
network. Any other Horizon host is taken to be pubnet, so pass `-network
testnet` with a private testnet Horizon. A `-network` that contradicts an SDF
Horizon URL is refused at startup.

Use `ASSAY_SCAN_NETWORK` for `serve` and `verify`. For one release, `serve`
still accepts `ASSAY_NETWORK` as a fallback. On `verify` and `registry-history`
that old variable selects the registry SAC network and prints a deprecation
warning. Migrate it to `ASSAY_REGISTRY_NETWORK`. Flags override environment
settings. A registry network never changes the live Horizon scan.

For example, to compare pubnet facts with the registry deployed on testnet:

```sh
./assay verify -scan-network pubnet -registry-network testnet CODE-ISSUER
./assay registry-history -registry-network testnet CODE-ISSUER
```

History reads events only. Set `-registry-rpc` and `-contract` for another
deployment. The registry network determines the SAC lookup key.

### Standalone Quickstart

With Quickstart running in standalone mode, replace CODE-ISSUER with a
classic asset created on that ledger. Use the exact passphrase from the
Horizon root. Custom networks require an explicit endpoint.

```sh
./assay scan -network 'Standalone Network ; February 2017' -horizon http://localhost:8000 CODE-ISSUER
```

A missing or mismatched root passphrase stops the scan. The evidence binds
the full passphrase. Public reputation services and curated lists are
inapplicable, so the reputation finding stays undetermined.

### Serving both networks (`serve -network NAME=URL`)

One `assay serve` can answer for pubnet and testnet at once. Give `-network`
once per network, optionally with that network's Horizon:

```sh
./assay serve -network pubnet -network testnet
./assay serve -network pubnet=https://horizon.example.org -network testnet=https://horizon-testnet.stellar.org
```

Each request picks its network with `?network=pubnet|testnet` (the full
passphrase is accepted too), and pubnet answers when the parameter is absent,
so a client written for a single-network server sees no change. A network the
server was not started with is a `400 network_not_configured`, never a silent
answer from the other ledger. Every network-scoped response names its network
in the `X-Assay-Network` header and, for history and exposure, in the body.
See [api.md](api.md#networks).

Each network keeps its own history, rate-limit state and `/metrics` series, so
the same `CODE-ISSUER` on both networks has two independent histories. With
`-history PATH`, the default network keeps `PATH` and every other network keeps
`PATH.NAME` (for example `PATH.testnet`); each file is an ordinary single-network
history log. `/readyz` reports each network separately (see
[api.md](api.md#get-readyz)).

With more than one `-network`, every network's Horizon comes from its own
`NAME=URL` or that network's SDF default. `-horizon` and `ASSAY_HORIZON_URL`
name a single endpoint and would be ambiguous, so they are refused at startup,
as is `ASSAY_SAC_ADMIN_RPC_URL` (it names one network's RPC). Scheduled
observation (`-observe`) scans the default network: pubnet when it is served,
otherwise the first `-network` given. One server started with a single
`-network` behaves exactly as before.

### The Horizon endpoint (`-horizon`)

`scan`, `attestation` and `serve` take `-horizon URL` to choose the Horizon
server they read from. The flag overrides the `ASSAY_HORIZON_URL` environment
variable, which in turn overrides the public default
(`https://horizon.stellar.org`). Evidence URLs in the report name the endpoint
that actually answered, so a report produced against a private Horizon says so.

```sh
./assay scan -network pubnet -horizon https://horizon.example.org CODE-ISSUER
./assay attestation -network pubnet -horizon https://horizon.example.org CODE-ISSUER
./assay serve -addr :8080 -network pubnet -horizon https://horizon.example.org
```

## assay scan

Scans one asset and prints the full report: the findings, the reasoning behind
each, and the evidence every conclusion is attributed to.

```sh
./assay scan CODE-ISSUER              # the findings and reasoning
```

Use `-format text` for a short human-readable summary, or leave the format at
its default `json` for the complete report:

```sh
./assay scan -format text CODE-ISSUER
./assay scan -format json CODE-ISSUER
```

Add `-holder G...` (or `M...`, or `C...`) to include that account's
trustline exposure under the report's `exposure` key:

```sh
./assay scan -holder GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN CODE-ISSUER
```

The network's native asset is not scannable: it has no issuer account, so
there are no authorization flags to read. `assay scan native` (or `XLM`, any
case) recognises the input and refuses it with an explicit explanation rather
than a parse error, prints nothing to stdout, and exits 2:

```
assay: native asset has no issuer and no authorization flags: "XLM" cannot be scanned or attested
```

Every command that takes an asset — `scan`, `attestation`, `history`,
`verify` — refuses it the same way, so the native asset can never be scanned
or attested from the CLI. A credit asset whose code merely happens to be XLM
(`XLM-G…`) is scanned as the ordinary asset it is.

### Failing a pipeline with `-fail-on`

`-fail-on LEVEL` makes `scan` exit 3 when the report's severity is at or above
`LEVEL` — `low`, `medium`, `high` or `critical` — so a CI job can stop on a
risky asset without parsing the JSON:

```sh
./assay scan -fail-on high CODE-ISSUER; echo $?
```

The report is still printed in full, and the reason goes to stderr. An
`unevaluated` severity (the issuer's flags were never read) fails any
threshold, because nothing shows it is below one. `-fail-on-undetermined`
also exits 3 when any check could not reach a conclusion (`"undetermined":
true`); without it, an undetermined check alone does not fail the gate. Both
flags work with `-format text`, several positional assets and `-from`; in a
batch, each line that trips the gate keeps its report and gets
`"exit_code": 3`. Usage errors (2), upstream failures (4) and undetermined
scans that produced no report (5) keep their codes.

Exit code 3 also means "not found". The two are told apart by the output: a
not-found asset prints no report, while a tripped gate always prints one.

### Scanning many assets with `-from`

`assay scan -from PATH` (or `-from -` for stdin) reads one asset per line,
skips blank lines and `#` comments, and scans up to `-parallel N` assets at a
time (default 2, maximum 8), sharing one scanner so the reputation cache warms
across assets. Output is NDJSON in the same order as the input:

```
{"asset":"USDC-G…","report":{…}}
{"asset":"AQUA-G…","error":"…","exit_code":5}
```

A malformed line is reported in its own object with `exit_code: 2` and does not
abort the run. The process exit code is 0 when every line succeeded, otherwise
the most severe class seen, using this precedence (highest first):
`5` undetermined, `4` upstream unavailable, `3` not found or `-fail-on`
tripped, `2` usage/malformed
line, `1` generic failure. `-record` works with `-from` and writes all
upstream responses into the one directory. `-from` cannot be combined with a
positional asset.

## assay attestation

Derives the arguments of an on-chain `attest()` call from a live scan. It
deliberately does not submit anything: signing belongs to whoever holds the
attester key, and keeping derivation separate from submission means the
numbers going on-chain can be inspected before a key ever touches them.

```sh
./assay attestation CODE-ISSUER       # severity, flags, evidence_hash
./assay attestation -preimage CODE-ISSUER   # + the bytes the hash commits to
./assay attestation -raw CODE-ISSUER  # just `SEVERITY<TAB>FLAGS<TAB>HASH<TAB>PREIMAGE_VERSION`
```

`-preimage-version vN` renders the report under a historical encoding instead
of the one it binds, and accepts `v1`, `v2`, `v3`, `v4` or the full
`assay-evidence-vN` line. It can withhold bindings the scan carries (a live
scan is `v4`), but never add one: asking for a version that binds something
the report lacks is refused.

```sh
./assay attestation -preimage -preimage-version v1 CODE-ISSUER
```

This is how an attestation already on chain is reproduced: the recorded
`evidence_hash` was hashed over the bytes of its recorded version, so a
verifier must re-render those bytes rather than compare against whatever the
current scanner emits. The version the report itself binds is unchanged; only
the rendering is. An unknown version is refused before anything is printed.

With `-raw` and no `-preimage-version`, the output is the `attest()` argument
list: four fields, `SEVERITY<TAB>FLAGS<TAB>HASH<TAB>PREIMAGE_VERSION`, where
`PREIMAGE_VERSION` is the number of the encoding the hash was computed under
(`3` for `assay-evidence-v3`). The registry stores that number as given
([#609](https://github.com/use-assay/Assay/issues/609)), so it is printed rather
than assumed; it is the last field so a script reading the first three is
unaffected. With `-preimage-version`, a fourth field is
appended — the hash the report renders under the version the current binary
would pick — so a caller can tell evidence drift from metadata drift:

```
SEVERITY<TAB>FLAGS<TAB>HASH(version)<TAB>HASH(current)
```

`scripts/reproducibility.sh` is the reference consumer: when the first hash
does not match the recorded one but the second does, the evidence is unchanged
and it reports `ENCODING` rather than a misleading `MISMATCH`.

`-bundle OUT` writes an offline verification bundle while deriving the
attestation: the exact response bytes the scan read, the report, the preimage,
the digest and the scanner identity. The scan is recorded into a private
temporary directory first, so a failed scan leaves no half-written archive.

```sh
./assay attestation -bundle attestation.tar.gz CODE-ISSUER
./assay verify -bundle attestation.tar.gz
```

See [offline-bundle.md](offline-bundle.md) for the archive layout and the
redistribution rules.

## assay verify

Checks one asset end to end: re-scans it, recomputes the evidence hash, reads
the on-chain attestation through Soroban RPC simulation without external dependencies, and reports whether the two
agree. It replaces two commands and a human comparing hex by eye.

```sh
./assay verify CODE-ISSUER
./assay verify -json CODE-ISSUER
./assay verify -max-age 3600 CODE-ISSUER   # also treat an old attestation as stale
./assay verify -differential CODE-ISSUER   # also re-read issuer flags via Soroban RPC
./assay verify -differential -rpc https://rpc.example CODE-ISSUER
./assay verify -registry-rpc https://rpc.example -contract C... -network pubnet CODE-ISSUER
```

Flags:

- `-max-age SECS` — treat an attestation older than this many seconds as stale.
  `0` (the default) disables the age check; freshness is the caller's policy.
- `-json` — print the full verdict as JSON for scripting.
- `-differential` — opt in to a second ledger read: re-derive the issuer's
  authorization flags through Soroban RPC and compare them with the flags the
  scan used. It does not change the hash comparison; it runs alongside it.
- `-rpc URL` — Soroban RPC endpoint for `-differential` (default: SDF testnet;
  distinct from `-registry-rpc`). A pubnet run must name an endpoint the caller trusts.
- `-registry-rpc URL` — Soroban RPC endpoint for the registry (default: SDF testnet,
  env `ASSAY_RPC_URL`).
- `-contract ID` — registry contract ID (default: live deployment, env `ASSAY_CONTRACT_ID`).
- `-scan-network NAME` chooses the live scan network (env `ASSAY_SCAN_NETWORK`).
- `-registry-network NAME` derives the registry SAC ID (env `ASSAY_REGISTRY_NETWORK`, default `testnet`). The old `-network` flag remains an alias.

Every command that scans also reads the asset's Stellar Asset Contract admin when
an RPC endpoint is available: env `ASSAY_SAC_ADMIN_RPC_URL`. A testnet scan
defaults to the SDF testnet endpoint; a pubnet scan skips the read unless the
variable is set, because there is no pubnet RPC endpoint this project treats as
authoritative. The `sac_admin` entry in `sources` distinguishes an answered
read from a failed or skipped one and gives the reason when missing. The admin is evidence only and never changes severity; see
[the severity model](severity-model.md#the-sac-admin-is-evidence-not-a-severity-input).

The contract and network default to `ASSAY_CONTRACT_ID` and `ASSAY_REGISTRY_NETWORK` (or the
compiled defaults: live testnet registry and testnet). The verdict classes are deliberately
distinct, and each has its own exit code:

| Outcome | Meaning | Exit |
| --- | --- | --- |
| `agree` | the scan, recomputed hash and chain match | 0 |
| `mismatch` | one or more of severity, flags or `evidence_hash` differs | 1 |
| `stale` | they match, but the attestation is older than `-max-age` | 2 |
| `absent` | no attestation exists on chain for this asset | 3 |
| `unverifiable` | the scan is undetermined or unevaluated, so no verdict is possible | 4 |

An undetermined scan never reports agreement. A mismatch names the differing
fields and prints both sides.

With `-differential`, the verdict also carries a `differential` object in JSON
and a `differential:` section in text. Its state is one of the four defined in
[differential.md](differential.md):

| Differential state | Meaning | Verification exit |
| --- | --- | --- |
| `agreement` | both ledger routes read the same flags | unchanged (0 when the hash outcome is `agree`) |
| `disagreement` | both answered with different flags | `1`, even when the hash comparison agreed |
| `inconclusive_one_side` | exactly one route produced a reading | unchanged; not agreement, but not a disagreement |
| `inconclusive_both_sides` | neither route produced a reading | unchanged; nothing was verified |

A disagreement is the one differential state that fails verification: two
independent readings of the same fact disagreeing needs human investigation,
and neither side is chosen automatically. An inconclusive differential read is
reported as such and never rendered as agreement.

### Offline bundles

`-bundle IN` verifies an archive written by `assay attestation -bundle`. It
touches no network and runs no scan: it recomputes the digest from the archived
preimage and checks every file the manifest binds.

```sh
./assay verify -bundle attestation.tar.gz
./assay verify -bundle attestation.tar.gz -json
```

A valid bundle exits 0, a tampered or incomplete one exits 1, and an archive
that cannot be opened exits 4 — a broken file is not a mismatch. `-max-age`
cannot be combined with `-bundle`, because the archive records the report but
not when the attestation was written. `-differential` is likewise refused with
`-bundle`: an archive has no live scan to re-read flags from. The format, the
files it contains and the redistribution terms are in
[offline-bundle.md](offline-bundle.md).

## assay diff

Compares two saved reports (`assay scan` output) and prints what moved:
capability bits added and removed, severity movement, accountability movement,
and evidence-only changes. It runs the same detectors the history API uses, so
"what changed" has one definition across the CLI and HTTP surfaces.

```sh
./assay scan CODE-ISSUER > before.json
# ... time passes ...
./assay scan CODE-ISSUER > after.json
./assay diff before.json after.json
./assay diff -json before.json after.json
```

Both documents must carry the same `schema_version` and describe the same
asset. An undetermined side is reported as undetermined, not as "no change";
[transitions.md](transitions.md) defines each state. Reports from different
networks are not compared, and that is reported as unknown too. If the check sets
differ, a `scanner:` line says so and severity movement is attributed to the
scanner. A saved report does not name the build that wrote it, so two reports
from different scanner versions with the same checks are not told apart. The
command validates the saved files but does not re-derive either verdict.

## assay history

Prints an asset's observation history: one line per recorded observation, in
time order, derived from the report's evidence entries. Where `scan` answers
"what is true now", `history` answers "what did we observe, and when" — the
view an auditor needs when an asset's state changed and someone wants to know
whether it was ever different.

Each entry carries the asset, the report's severity at scan time, the
**transition** — what the issuer was observed doing, reduced to a term
(`malicious`, `listed as`, `blocked`, or `not retrievable`) — the observation's
reason verbatim, and the time it was retrieved. These labels come from the
check, evidence source, fetch status, and structured outcome. Claim text is
shown as the reason only; it does not determine the label.

An observation that does not reduce to a known transition prints as
`unknown`. The history view deliberately does not re-derive the verdict; it
reports what each observation said.

```sh
./assay history CODE-ISSUER           # the observations as JSON
./assay history -raw CODE-ISSUER      # `ASSET<TAB>SEVERITY<TAB>TRANSITION<TAB>REASON`
```

Flags:

- `-raw` — print the history tab-separated instead of as JSON, for scripting.
- `-guarantee` — exit non-zero when the asset has no observations, so a script
  can distinguish "no history" from "history ran fine" without parsing output.

Semantics:

- **valid state** — the observations print in time order.
- **missing state** — a clear message (`no observations for ASSET`), and exit
  0 unless `-guarantee` was given.
- **unknown state** — an observation without a recognized structured outcome
  prints with transition `unknown` rather than being dropped.

With `-server URL` the entries are the observations a running `assay serve` has
recorded, oldest first, and each entry's transition is derived from the
observation before it with
[`temporal.All`](transitions.md#sequences-every-adjacent-pair) — `first`,
`added …`, `removed …`, `no change`, or `unknown` when either side is
undetermined. Every adjacent pair is compared, not only the last two, so a
capability added and removed again between scans stays visible. A summary of
the whole sequence goes to stderr, leaving stdout's JSON and `-raw` shapes
unchanged:

```
assay history: 3 observations, state valid
  capabilities held at any point: auth_clawback_enabled
  held now:                       none
  held earlier, not now:          auth_clawback_enabled (trustlines opened while held may still carry them; see CAP-0035)
```

## assay verify-preimage

Compares a stored SHA-256 evidence hash with canonical preimage bytes. `PREIMAGE`
is a file path, or `-` to read the bytes from standard input. `-version` names
the encoding version expected by the stored hash; without it, the verifier
checks the current bytes and then tests the supported v1-v4 representation
changes. This comparison only downgrades a supplied preimage, since newer
encodings bind metadata that older versions do not contain.

```sh
./assay verify-preimage HASH preimage.txt
./assay verify-preimage -version assay-evidence-v1 HASH preimage.txt
./assay attestation -preimage CODE-ISSUER | jq -r .preimage | ./assay verify-preimage HASH -
```

The command prints one token and uses distinct exit codes for verification
outcomes:

- `MATCH` — exit 0; the preimage hashes to the stored hash.
- `MISMATCH` — exit 1; neither the supplied encoding nor a supported
  version-only recomputation matches.
- `ENCODING_DIFFERS` — exit 2; the same evidence matches after recomputing
  with an older supported encoding version.
- Invalid arguments, unsupported versions, or unreadable input — exit 3.

## assay checks

Prints every check's ID and `Describe()` text from the default engine, matching
the check set bound into v2/v3/v4 preimages.

```sh
./assay checks
```

Output is tab-separated (`ID<TAB>DESCRIPTION`), one check per line:

```
capability	Maps the issuer's authorization flags to a capability severity: what the issuer can do to a holder's balance. Says nothing about who the issuer is or whether they are likely to use the power.
mutability	Reports whether the issuer's flag set can still change: locked with no dangerous flags (a durable safety property), locked with freeze or clawback (the power is permanent), or unlocked (the issuer may add freeze or confiscation later, which under CAP-0035 would not reach existing trustlines but would apply to ones opened after the change). Never sets severity: auth_immutable is not a power over holders.
reputation	Consumes StellarExpert's curated address directory and malicious-domain blocklist, plus any configured SEP-0042 asset list, as attributed evidence. Escalates to critical on a confirmed listing; never lowers severity, and says nothing about an asset that a curated list does not contain.
sep1-domain	Checks whether the issuer's advertised home_domain publishes a stellar.toml that claims this exact asset. Establishes accountability, not safety: it never raises or lowers severity.
```

## assay serve

Serves the HTTP API and UI. The API exposes the same reports the CLI prints;
see `docs/integrating.md` for what a consumer reads out of it, and
[history.md](history.md) for the observation history endpoint. **Running an
instance** — the full flag table, where state lives and how to back it up,
which probe to wire to what, metrics, rate limits, a reverse-proxy example and
a hardened systemd unit — is covered in [serving.md](serving.md).

```sh
./assay serve -addr :8080
./assay serve -addr :8080 -history /var/lib/assay/history.jsonl
./assay serve -addr :8080 -history /var/lib/assay/history.jsonl -history-retention 1024
./assay serve -addr 127.0.0.1:8080 -trusted-proxies 127.0.0.1/32 -attested attested.json
```

Each successful `GET /api/v1/scan` records an observation, and
`GET /api/v1/history?asset=CODE-ISSUER` returns them in time order with the
derived transitions. `-history` points that store at an append-only JSON Lines
log so it survives a restart; without it, history is in memory and lost when the
process exits. `-history-retention N` sets how many observations are kept per
asset, for both the in-memory and the file-backed store; the default is 256 and
`GET /api/v1/history` reports the configured value as `retention`. The full
policy is in [history.md](history.md).

**Rate limiting.** `GET /api/v1/exposure` is always rate-limited (default: 5
requests burst, 1 per second per client address, tunable with `-exposure-rate`
and `-exposure-burst` or `ASSAY_EXPOSURE_RATE` / `ASSAY_EXPOSURE_BURST`) because
one request fans out to a full scan per asset; a refused request returns
`429 Too Many Requests` with a `Retry-After` header. `GET /api/v1/scan` is
**off by default** (`-scan-rate 0`), so local and development use works without
configuration; pass `-scan-rate` and `-scan-burst` (or `ASSAY_SCAN_RATE` /
`ASSAY_SCAN_BURST`) to bound per-client scan traffic directly in `assay serve`
and/or limit it at the reverse proxy ([serving.md](serving.md#rate-limits)).

Behind a reverse proxy or load balancer, configure `-trusted-proxies CIDR[,CIDR...]`
so rate limiters key on the real client IP from `X-Forwarded-For` rather than
the proxy peer. Untrusted peers cannot spoof their bucket via headers. See [api.md](api.md).

The container image runs this command as a non-root user with a `/data` history
volume and a built-in healthcheck. See [serving.md](serving.md).

## assay healthcheck

Probes a running server's liveness endpoint. It exists for the container
image's `HEALTHCHECK`, which cannot use a shell or curl because the runtime is
`scratch`.

```sh
./assay healthcheck
./assay healthcheck -url http://127.0.0.1:9090/healthz -timeout 2s
```

It succeeds only on `200` with the body `ok`; any other status, body, or
connection failure is an error. The default URL is
`http://127.0.0.1:8080/healthz`, the address `assay serve` listens on by
default.

## assay version

Prints the scanner identity a verifier needs before comparing hashes: which
scanner produces this binary's reports, which preimage encoding it binds, and
how the binary was built. `assay -version` and `assay --version` print the
same thing.

```sh
./assay version
```

One fact per line:

```
scanner:       devel
preimage:      assay-evidence-v4
encodings:     assay-evidence-v1 assay-evidence-v2 assay-evidence-v3 assay-evidence-v4
module:        github.com/use-assay/assay devel
go:            go1.26.9
vcs.revision:  7f3c1ab4e0d9c8b2a6f5d4c3b2a1908f7e6d5c4b
vcs.modified:  false
```

- `scanner` is `attest.ScannerIdentity` — the same identity the v4 preimage's
  `scanner` line binds, so the printed value and the hashed value cannot
  disagree for the same binary. `devel` means the binary was built from a
  checkout without a release tag (see [verifying.md](verifying.md)).
- `preimage` is the newest preimage encoding this build writes. `encodings`
  lists every encoding the build still understands, oldest first, so a
  verifier knows whether the binary can reproduce an already-recorded
  `evidence_hash` under its original encoding.
- `module`, `module version`, `go`, `vcs.revision` and `vcs.modified` come
  from the build info the Go toolchain stamps into the binary — the same
  facts `go version -m` prints, reduced to the ones a verifier needs. The VCS
  fields read `unknown` when the binary carries no VCS stamp (for example a
  release built with `-buildvcs=false`).

## assay doctor

Checks the runtime configuration against the endpoints a scan uses and prints
what is wrong, with a fix hint for each failure. It probes Horizon, Soroban RPC
and StellarExpert with a short timeout and compares the network passphrases
Horizon and Soroban RPC report against the selected network.

```sh
./assay doctor -network testnet
./assay doctor -network pubnet -horizon https://horizon.stellar.org \
  -rpc https://mainnet.sorobanrpc.com
```

Effective values come from the flags, then the environment, then the defaults
for the selected network:

| Setting | Flag | Environment | Default (testnet) |
| --- | --- | --- | --- |
| network | `-network` | `ASSAY_NETWORK` | `testnet` |
| Horizon | `-horizon` | `ASSAY_HORIZON_URL` | `https://horizon-testnet.stellar.org` |
| Soroban RPC | `-rpc` | `ASSAY_RPC_URL` | `https://soroban-testnet.stellar.org` |
| StellarExpert | `-stellar-expert` | `ASSAY_STELLAREXPERT_URL` | `https://api.stellar.expert` |

`pubnet` selects the pubnet default Horizon and RPC endpoints. The output
lists every effective value and its source (flag, environment or default),
then one `PASS` or `FAIL` line per endpoint. A network mismatch names both
passphrases. Any failed check makes the command exit non-zero; an unreachable
source is reported after `-timeout` (default 3s) instead of hanging.

`make doctor` is the related local toolchain check: it compares the local
Go, Rust, wasm target, `stellar` CLI and ShellCheck against the versions this
repo pins, and reports `OK` or `MISMATCH` for each.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success. |
| 1 | Generic failure: the command ran but could not deliver a result. |
| 2 | Usage error: the command or its arguments cannot be used as given — an unknown command, a missing or malformed `CODE-ISSUER`, or an identifier naming the native asset, which is never scannable. |
| 3 | Not found: the asset or attestation does not exist on the ledger. Also `scan -fail-on` / `-fail-on-undetermined` tripping, with the report printed; see [Failing a pipeline](#failing-a-pipeline-with--fail-on). |
| 4 | Upstream unavailable: a source the scan depends on could not be reached. |
| 5 | Undetermined: the scan ran, but a source outage or an inconsistency left no verdict to report. |

The native-asset refusal is deliberately a usage code rather than a generic
failure: it is answered from the ledger's own rules before any fetch, so it is
permanent and no retry will change it — a script can distinguish "this
identifier will never scan" from a transient failure without parsing stderr.
The same input is answered by the HTTP API as `400 Bad Request` with the same
message; see [api.md](api.md).
