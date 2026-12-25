# Assay HTTP API

`assay serve` exposes one HTTP surface: the scan API, the observation history,
the exposure page, the operational probes, and a single-file UI.

**Two references exist, with one job each:**

- [`openapi.yaml`](../openapi.yaml) at the repository root is the **schema
  source**. It is machine-readable, it is held to the routes the server
  actually registers by `TestOpenAPICoversAllRegisteredRoutes`, and its
  component schemas are held to the fields the handlers actually emit by
  `TestOpenAPISchemasMatchHandlerEmittedFields`. Generate clients from it.
- **This page** is the human reference for the same surface: what each
  endpoint is for, what it answers, and what it refuses. It documents every
  endpoint below; when the two disagree about a field name or a status code,
  the OpenAPI document wins and this page is the bug.

## CORS Policy

By default every `/api/v1/*` path sets `Access-Control-Allow-Origin: *`.
Browser front-end integrators may call the read-only GET endpoints
 cross-origin without a proxy. Preflight `OPTIONS` requests to any `/api/`
path are answered with `204 No Content`. The UI is served same-origin and does
not carry these headers.

The allowed origin is configurable with `assay serve -cors-origin` (or
`ASSAY_CORS_ORIGIN`): `*` (the default) allows any origin, an empty value
sends no CORS headers, and a specific origin is echoed only when the request's
`Origin` header matches. Comma-separated values allow several origins.

Exposed response headers: `X-Request-Id`, `X-Assay-Undetermined`,
`X-Assay-Oldest-Evidence-Age`, `Retry-After`.

## Caching and freshness

A scan answer is a claim about one instant, so no dynamic response may be
stored by an intermediary. Every `/api/` path, plus `/metrics`, `/healthz` and
`/readyz`, carries `Cache-Control: no-store`. The UI at `/` carries
`Cache-Control: no-cache`: a browser may store it but must revalidate it, so an
old page cannot silently pair with a newer API.

A successful scan also carries `X-Assay-Oldest-Evidence-Age`, an integer number
of seconds: the age of the oldest evidence timestamp that contributed to the
report, falling back to `scanned_at` when the report carries no evidence
timestamps. It is absent only when neither timestamp is present.

This is **data age, not the RFC 9111 `Age` header**. `Age` describes how long a
response has been in an HTTP cache; this value describes how old the ledger and
curated-source facts inside the response are. Using `Age` for the latter would
make a cache hop and a stale source indistinguishable. Freshness policy remains
the caller's: the header reports the age, it does not decide whether the answer
is acceptable. See [freshness.md](freshness.md).

## Request Identifiers

Every response carries an `X-Request-Id` header, and the same value is stamped
on each log line the request produces, so one identifier pulls a whole request
out of the logs. A caller may supply its own `X-Request-Id` to correlate across
services. The server accepts it only when it is **1–128 bytes of
`[A-Za-z0-9._:-]`**; an empty, over-long, or out-of-charset value is ignored and
a fresh identifier (16 random bytes, hex-encoded) is generated instead.

## Security Headers

Every response emitted by the server carries baseline security headers:
- `X-Content-Type-Options: nosniff`: instructs browsers to adhere strictly to the MIME type declared in the `Content-Type` header, preventing MIME-type sniffing.
- `Referrer-Policy: no-referrer`: prevents emitting the `Referer` header, ensuring URLs and queries are never leaked to external sites.
- `Content-Security-Policy: frame-ancestors 'none'`: forbids framing by external sites, protecting API endpoints against clickjacking.

### UI Content-Security-Policy

The embedded verdict UI (`GET /`) is served with a strict `Content-Security-Policy` restricting resource loading and execution to the minimum necessary for the single-page application:

```http
Content-Security-Policy: default-src 'none'; script-src 'sha256-...'; style-src 'sha256-...'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'
```

- `default-src 'none'`: blocks all resource types by default.
- `script-src 'sha256-...'`: permits execution of only the single embedded inline script matching its exact SHA-256 hash. Remote scripts, unhashed inline scripts, and dynamic code evaluation (`eval`) are denied.
- `style-src 'sha256-...'`: permits application of only the single embedded inline stylesheet matching its exact SHA-256 hash.
- `connect-src 'self'`: restricts `fetch` requests strictly to same-origin endpoints.
- `img-src 'self'`: permits images only from the same origin.
- `base-uri 'none'`: prevents DOM injection of `<base>` tags to redirect relative URLs.
- `form-action 'self'`: restricts form submissions to the same origin.
- `frame-ancestors 'none'`: prevents framing and clickjacking overlays by hostile sites.

## Reverse Proxies and Rate Limiting

In public deployments behind a reverse proxy (such as nginx, Caddy, or a cloud load balancer), `r.RemoteAddr` is the IP of the proxy peer. Without proxy awareness, all clients connecting through that proxy share a single rate-limiting bucket.

To key rate limiters on the real client IP, pass `-trusted-proxies CIDR[,CIDR...]` to `assay serve`:

```sh
assay serve -addr 127.0.0.1:8080 -trusted-proxies 127.0.0.1/32,10.0.0.0/8
```

When the immediate connecting peer is within a configured trusted CIDR, Assay inspects `X-Forwarded-For` from right to left, skipping trusted intermediate hops, and keys the rate limiter on the first untrusted IP address. If the connecting peer is not in any trusted CIDR, `X-Forwarded-For` is ignored and the peer IP is used directly, preventing untrusted callers from forging their own rate limit bucket. The chosen client key is recorded in structured logs as `client_key`.

### Reverse proxy configuration example (nginx)

```nginx
server {
    listen 443 ssl http2;
    server_name assay.example.com;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }
}
```

## Error Bodies

Every error response includes a stable `code` field alongside the
human-readable `error` message. Consumers should branch on `code`, not on
the message text.

```json
{
  "error": "missing ?asset=CODE-ISSUER",
  "code": "missing_param"
}
```

| Code | Meaning |
| --- | --- |
| `missing_param` | A required query parameter was not supplied. |
| `invalid_asset` | The `asset` parameter is not a valid `CODE-ISSUER` pair or SAC contract address, or the contract's `name()` does not round-trip to it. |
| `invalid_holder` | The `holder` or `account` parameter is neither a valid `G…` account nor a valid `M…` muxed account. |
| `invalid_param` | Another parameter value is out of range or malformed. |
| `network_not_configured` | The `network` parameter names a network this server was not started with, or no network at all. Never answered from another network. |
| `asset_not_found` | The asset does not exist on the ledger. |
| `account_not_found` | The account does not exist on the ledger. |
| `upstream_unavailable` | A required upstream call (Horizon, StellarExpert, Stellar RPC) failed. |
| `rate_limited` | The client has exceeded a rate limit (exposure always; scan when configured); see `Retry-After`. |
| `internal_error` | The server hit an unexpected fault (a recovered panic). The body also carries `request_id`, the value of the `X-Request-Id` header; quote it to an operator. |

## Conventions

- Every response body is JSON, utf-8 encoded, except `GET /` (HTML) and
  `GET /healthz` (plain text).
- Errors carry `{"error": "<message>", "code": "<stable-code>"}` with the
  HTTP status doing the classification; no endpoint signals failure with
  `200` and a message. See [Error Bodies](#error-bodies) for the code set.
- The scan response **is** the report, unwrapped. It carries `schema_version`,
  the payload contract version, which is independent of the `/api/v1` route
  version: a CLI consumer never sees the route, so the report carries its own
  contract. [api-versioning.md](api-versioning.md) states what each version
  promises.
- A field missing from a response is absent, not `null` and not an error;
  consumers must not require fields the additive-change policy is allowed to
  add later.

### The native asset

The native asset (XLM) has no issuer account, so there are no authorization
flags to read and nothing to classify. An identifier that names it — `native`
or `XLM`, in any case, with no issuer half — is answered with
`400 Bad Request` and an explicit message, never a parse error and never a
report:

```json
{ "error": "native asset has no issuer and no authorization flags: \"XLM\" cannot be scanned or attested" }
```

It is refused by design: the native asset is never scanned and never attested,
so it stays exactly what [integrating.md](integrating.md) already uses it as —
a never-attested asset the on-chain gate refuses. `GET /api/v1/history?asset=XLM`
returns the same `400` and message. A credit asset whose code merely happens
to be XLM (`XLM-G…`) is an ordinary asset and scans normally.

## Networks

The same `CODE-ISSUER` can exist on pubnet and on testnet with different
flags, different holders and a different history, so the network is part of
every question this API answers. A server started with one network (the
default: pubnet) answers for that network only. A server started with
`assay serve -network pubnet -network testnet` answers for both
([cli.md](cli.md#serving-both-networks-serve--network-nameurl)).

- **`network` query parameter.** `scan`, `history`, `events`, `exposure` and
  `attestation` take `?network=pubnet|testnet` (the full network passphrase is
  accepted too). Absent, it means the server's default network: pubnet when
  pubnet is served, otherwise the one network the server was started with. A
  client written before networks existed therefore gets exactly the answer it
  always got.
- **An unserved network is refused, never substituted.** `?network=testnet` on
  a pubnet-only server is `400` with code `network_not_configured`, and the
  message lists the networks the server does serve. So is an unknown name. The
  check happens before any upstream is contacted.
- **Every answer names its network.** Each network-scoped response carries an
  `X-Assay-Network` header (`pubnet`, `testnet`, or the passphrase of another
  network), exposed to browsers through CORS. History and exposure bodies also
  carry `network`; the scan report already carries its passphrase in
  `network`; an `events` message carries `network`.
- **Nothing crosses networks.** History, the in-memory history cache, the
  exposure rate limiter and the `events` stream are keyed by network as well as
  asset, so a testnet scan can never appear as a pubnet transition and a burst
  of testnet requests cannot spend a pubnet client's budget. `/metrics`
  carries a `network` label, and `/readyz` reports each network.

## Endpoints

### `GET /api/v1/meta`

Returns the two independent versions this server speaks:

```json
{
  "schema_version": 1,
  "route_version": "v1",
  "scanner_version": "dev+38b5825719ba"
}
```

`schema_version` is the `Report` shape ([api-versioning.md](api-versioning.md));
`route_version` is the `/api/vN` namespace. `scanner_version` names the Assay
build serving the endpoint: the release tag, or `dev+<commit>` for a
development build (#764). Every scan report carries the same `scanner_version`
outside its evidence preimage, so hashes stay stable while two verdicts can
still be told apart by the build that produced them. The embedded UI calls this before
rendering and refuses to render a report whose `schema_version` it does not
know, showing a reload prompt instead.

### `GET /api/v1/checks`

Lists every check the server's scanner runs, once each, sorted by `id` — the
order a report's `check_set` and the evidence preimage use:

```json
{
  "checks": [
    {
      "id": "capability",
      "description": "Maps the issuer's authorization flags to a capability severity: …",
      "inputs": ["Asset", "HorizonURL", "Issuer", "IssuerFetchedAt", "IssuerLedger", "Network", "Stat", "StatFetchedAt", "StatLedger"]
    },
    …
  ]
}
```

The list is built from the scanner's own check table at request time, so a
client labelling a report's findings reads the same `id` and description the
scanner uses (the text `assay checks` prints) instead of copying
[checks.md](checks.md). `inputs` names the scan subject fields the check reads,
which are the sources it depends on. A check has no fixed severity: severity
is decided per scan and reported on each finding.

### `GET /api/v1/scan?asset=CODE-ISSUER`

Scans an asset and returns its capability report. Each successful scan also
records one observation into the history store (see
[history.md](history.md)).

Parameters:

- `asset` (required): asset code and issuer, e.g. `USDC-GA5Z...`, or a
  contract address (`C...`). A contract input is resolved through Stellar RPC:
  its `name()` must return `CODE:ISSUER`, and re-deriving that asset's SAC
  address must reproduce the input — a contract that names another asset, or
  is not a SAC, is rejected with `invalid_asset`.
- `holder` (optional): a holder's `G...` account or `M...` muxed account.
  Adds the holder-trustline finding — whether the issuer can freeze or
  confiscate *this holder's* balance — to the report.
- `max_age_secs` (optional): the oldest a reused StellarExpert reputation
  answer (the curated directory and the domain blocklist) may be, in seconds.
  A cached answer that old or older is re-fetched instead of reused, so
  `max_age_secs=0` means "do not reuse" and forces a fresh fetch of both. It
  only tightens the server's cache lifetime and never extends it; omit it to
  keep the server default. Ledger reads are never cached and are unaffected.
  `max_age` is accepted as an alias, and `max_age_secs` wins if both are sent.
  A value that is not a non-negative integer is a `400` with code
  `invalid_param`. See [caching.md](caching.md).

The parameter accepts the same spellings as the CLI — `CODE-ISSUER`,
`CODE:ISSUER`, a stellar.expert asset URL (percent-encoded), and a `C...` SAC
contract address — and every response names the asset in its canonical
`CODE-ISSUER` form, so evidence and preimage bytes do not depend on which form
was sent. A contract address is resolved through Stellar RPC, configured with
`ASSAY_RPC_URL` or the public endpoint for the scanned network. See
[cli.md](cli.md#asset-identifiers).

Response headers:

- `Cache-Control`: `no-store`. A verdict is a claim about one instant and must
  not be served later as if it were current.
- `X-Assay-Oldest-Evidence-Age`: the age in seconds of the oldest evidence
  timestamp behind the report, falling back to `scanned_at`. See
  [Caching and freshness](#caching-and-freshness).
- `X-Assay-Undetermined`: set to `true` when the scan is degraded by an
  upstream source outage (such as a failure to reach StellarExpert). When
  `true`, the body contains `undetermined: true` and `undetermined_checks`,
  meaning the source data was incomplete and the severity should be treated
  with caution. Always present; `false` on a complete scan.

Status codes:

- `200 OK`: the scan report. Check `X-Assay-Undetermined` or the body's
  `undetermined` field for source degradation.
- `400 Bad Request`: invalid asset code or issuer, missing `?asset=`, or an
  identifier naming the native asset — see above.
- `404 Not Found`: asset not found on the ledger.
- `429 Too Many Requests`: scan rate limit exceeded (only when the embedding
  program sets `Server.ScanLimiter`; `assay serve` does not). `Retry-After`
  gives the wait in seconds. Public deployments of `assay serve` should limit
  this endpoint at the reverse proxy to protect the shared Horizon and
  StellarExpert upstreams ([serving.md](serving.md#rate-limits)).
- `502 Bad Gateway`: the scan failed on an underlying network or upstream
  error; the message names the failing source.

### `POST /api/v1/scan/batch`

Scans up to 50 assets in one request, with at most 4 concurrent item scans.
The request body is:

```json
{"assets":["USDC-GA5Z...", "EURC-GA5Z..."]}
```

The response contains one `results` entry per requested asset, in request
order. A successful entry carries `report`; a failed entry carries `error`
with a stable `code` and a human-readable message. One item failure does not
fail the batch. Invalid JSON, a missing/empty `assets` array, or more than 50
assets is a `400` with code `invalid_param` or `missing_param`.

When `Server.ScanLimiter` is configured, each item consumes one token. A
rate-limited item is returned as an independent `error` with code
`rate_limited`; the other items still complete. The batch endpoint is
otherwise subject to the same 30-second request deadline as a single scan,
and the item scans share the server's cache.

#### Checking one holder's exposure: `holder=`

`GET /api/v1/scan?asset=CODE-ISSUER&holder=G...` (or `M...`, or `C...`)

Without `holder`, a scan answers **"would I be exposed?"**: what the issuer can
do to a new holder, from the issuer's current flags. With `holder`, it also
answers **"am I exposed?"** for that one account. Under CAP-0035,
`is_clawback_enabled` is fixed on a trustline when the trustline is created,
so a holder who opened theirs before the issuer enabled clawback is not
exposed to it, even if the issuer's flag is set now. Issuer flags cannot tell
those two holders apart; the holder's own trustline can.

**Validation.** `holder` must be a Stellar account ID: a `G…` ed25519 account
(56 characters), an `M…` muxed account (69 characters) that decodes to one,
or a `C…` contract address (56 characters). Anything else is refused with
`400 Bad Request` before any fetch:

```json
{ "error": "scan: invalid holder account ID: \"not-an-account\"" }
```

An empty `holder=` is the same as leaving it out.

**Muxed (`M…`) holders.** Exchanges hand depositors muxed addresses, and a
muxed account is a naming convention rather than a ledger entry: it identifies a
base `G…` account plus a 64-bit multiplexing id (SEP-23). Assay decodes the
address, performs the trustline lookup against the base account, and records in
the trustline evidence that the resolution happened — naming the original `M…`
address, its id, and the `G…` account that was read. The severity is unaffected,
because it was never holder-specific. A malformed `M…` (bad checksum, wrong
length) is refused rather than resolved onto whatever account its bytes happen
to spell.

**Contract (`C…`) holders.** Gates, vaults and AMMs built on Soroban hold
classic assets as contracts, and a contract cannot hold a trustline. Its
balance is an entry in the asset's Stellar Asset Contract (SAC) storage,
keyed `Balance(holder)`, with its own `authorized` and `clawback` fields. The
SAC sets those from the issuer's flags when the balance is created, which is
the CAP-0035 rule for trustlines, so the same reasoning applies through a
different storage path. Assay reads the entry over Stellar RPC
(`getLedgerEntries`) from the RPC endpoint used for `C…` asset inputs
(`ASSAY_RPC_URL`, or the network's public default), after checking that the
endpoint serves the scanned network. The finding is titled "Holder SAC balance
flags", its evidence source is `soroban-rpc/sac-balance`, and its claim names
the SAC address, the holder and both fields:

| Holder's SAC balance entry | Finding |
| --- | --- |
| `clawback: true` | Mechanic `trustline_clawback_enabled` |
| `authorized: false` | Mechanic `trustline_deauthorized` (a SAC balance has no maintain-liabilities state) |
| `authorized: true`, `clawback: false` | No mechanic; the reasoning explains the grandfathering |
| No entry for the holder | Determined finding: the contract does not hold the asset |
| RPC unreachable, or serving another network | `undetermined: true` from `soroban-rpc/sac-balance`, with a `not retrievable:` claim |

As for accounts, severity never changes. The exposure endpoint still takes
only `G…` and `M…` accounts, because it lists Horizon trustlines.

**What changes in the report.** The scan reads the holder's trustline from
Horizon (`/accounts/{holder}`) and adds one finding, `check: "trustline"`
("Holder trustline flags"):

| Holder's trustline | Finding | Report |
| --- | --- | --- |
| `is_clawback_enabled: true` | Evidence quoting both trustline flags, and mechanic `trustline_clawback_enabled` | `mechanics` gains `trustline_clawback_enabled` |
| Not authorized (`is_authorized: false`) | Mechanic `trustline_deauthorized` | `mechanics` gains `trustline_deauthorized` |
| Authorized, no clawback | Evidence quoting both flags, no mechanic; the reasoning explains CAP-0035 grandfathering | Unchanged |
| The holder does not hold the asset | Determined finding: no trustline exists, evidenced from `/accounts/{holder}` | Unchanged |
| Horizon could not be reached for the holder | `undetermined: true`, with a `not retrievable:` evidence claim | As above |

**`severity` never changes.** Severity is issuer-level and holder-independent
by design, so the same asset reports the same severity to every caller and an
on-chain gate reads a stable number. The holder answer is in the `trustline`
finding and in the two `trustline_*` mechanics only.

**Not for attestation.** A holder scan adds holder-specific evidence, so its
`evidence_hash` differs from the plain scan's, and a holder who does not hold
the asset makes the report undetermined. Attestations are always derived from
plain scans (`assay attestation` takes no holder).

Example: a holder whose trustline predates the issuer's clawback flag.

```sh
curl -s 'http://localhost:8080/api/v1/scan?asset=USDZ-GAKTLPC4ZV37SSCITQ5IS5AQ4WPF4CF4VZJQPPAROSGXMYOATF5U6XPR&holder=GBRPYHIL2CI3FNQ4BXLFMNDLFJUNPU2HY3ZMFSHONUCEOASW7QC7OX2H'
```

```json
{
  "severity": "high",
  "mechanics": ["auth_revocable", "auth_clawback_enabled"],
  "undetermined": false,
  "findings": [
    {
      "check": "trustline",
      "title": "Holder trustline flags",
      "severity": "clear",
      "undetermined": false,
      "mechanics": [],
      "reasoning": "Holder GBRP… has an authorized trustline with is_clawback_enabled=false. …"
    }
  ]
}
```

(Abridged: the report's other fields and findings are unchanged by `holder`.)
To check every trustline an account holds at once, use the
exposure endpoint (`GET /api/v1/exposure`, below).

### `GET /api/v1/history?asset=CODE-ISSUER&limit=100&before=...`

Returns one bounded page of an asset's recorded observations in time order,
oldest first, with the transitions derived between each consecutive pair. It
reads only what scans have recorded; it never scans. The full semantics —
pagination, both retention bounds, what an empty history means, and why an
undetermined observation is returned marked rather than dropped — are in
[history.md](history.md).

Parameters:

- `asset` (required): asset code and issuer.
- `network` (optional): `pubnet` or `testnet`; see [Networks](#networks).
- `limit` (optional): page size, default **100**, maximum **256**.
- `before` (optional): exclusive cursor; returns observations strictly older
  than this RFC 3339 timestamp. Send the previous response's `next_before`
  back as `before` to walk the history.

Response:

- `asset`, `network` (the network the history was recorded on; the same asset
  on another network has a separate history), `state` (`valid`, `unknown`, or `missing` — the completeness of
  the history, not of the request), a plain-language `reason` whenever the
  state is not `valid`, `count` (observations on this page),
  `observations[]`, `transitions[]` (including the transition into the page
  from its predecessor, so a change at a page boundary is still reported),
  `limit` (the page size applied), `next_before` (absent on the last page),
  `latest_at` and `latest_age_secs` (the most recent observation overall, so a
  consumer applies its own staleness policy), `retention` (the per-asset cap)
  and `max_assets` (the global cap on assets the store retains).

Status codes:

- `200 OK`: a page of history returned — including an empty or empty-history
  one. An asset with no observations is a successful result with
  `state: "missing"`, never a 404: "we have never looked" and "the request
  failed" are different answers. A page past the oldest retained observation
  is an empty page with `state: "valid"`, not an error.
- `400 Bad Request`: missing or invalid asset, the network's native asset, a
  `limit` outside 1-256 (or not an integer), or a `before` that is not an
  RFC 3339 timestamp.
  An unserved `network` is `400 network_not_configured`.

### `GET /api/v1/events?asset=CODE-ISSUER`

Opens a Server-Sent Events (SSE) stream that pushes a message whenever a
stored observation produces a capability, severity, or accountability
transition. This allows consumers to react to changes in real time without
polling.

Parameters:

- `asset` (required): asset code and issuer. The stream delivers events for
  all assets; the parameter is validated for format but does not filter the
  stream in this version.

Stream format:

- Standard SSE: each event is a `data:` line with a JSON object, followed by
  a blank line.
- Heartbeats: a `:` comment line every 15 seconds to keep the connection
  alive through proxies and load balancers.
- The initial comment `: connected` is sent immediately after the headers.

Event payload:

```json
{
  "asset": "USDC-GA5Z...",
  "transition": { ... },
  "timestamp": "2026-01-15T12:34:56Z"
}
```

The `transition` object has the same structure as the transitions returned by
`GET /api/v1/history` (see the `Transition` schema in the OpenAPI document).
A transition's `state` is `valid`, `unknown`, or `missing`; only `valid`
transitions are pushed (transitions involving undetermined observations are
not emitted).

Limits:

- Maximum 100 concurrent SSE connections per server instance (configurable via
  `Server.EventsLimiter`). Excess connections receive `429 Too Many Requests`
  with `code: "rate_limited"`.

Status codes:

- `200 OK`: SSE stream established. The connection stays open until the
  client closes it or the server shuts down.
- `400 Bad Request`: missing or invalid asset parameter.
- `429 Too Many Requests`: concurrent connection limit reached.
- `503 Service Unavailable`: SSE not supported by the server infrastructure.

Status codes:

- `200 OK`: history returned — including an empty one. An asset with no
  observations is a successful result with `state: "missing"`, never a 404:
  "we have never looked" and "the request failed" are different answers.
- `400 Bad Request`: missing or invalid asset, or the network's native asset.

### `GET /api/v1/exposure?account=G...&limit=10&cursor=0`

Lists the trustlines an account holds and answers, per asset, with the asset's
issuer-level severity and its holder-trustline finding — the per-wallet form
of `?holder=` on the scan endpoint. Exposure follows the server's configured
network (`-network` / `ASSAY_NETWORK`, such as `testnet` or `pubnet`), reading
the account's trustlines from that network's Horizon endpoint and scanning each
held asset on the same network. **There is no aggregate or portfolio
score:** every asset carries its own severity and its own undetermined flag,
and an undetermined asset says nothing about any other asset on the page.

Parameters:

- `account` (required): the holder's `G...` account, or an `M...` muxed
  account that resolves to one. A muxed account's trustlines are read from its
  base `G...` account, and each asset's trustline evidence records the
  resolution.
- `limit` (optional): page size, default `10`, clamped to a maximum of `50`.
  One page is up to `limit` full scans, which is why the bound exists.
- `cursor` (optional): index of the first trustline to return, for the next
  page. `0` starts; a cursor at or past the end returns an empty page.

Response:

- `account`, `network`, `total` (trustlines on the account), `limit` (page size applied),
  `count` (assets in this page), and `next_cursor` — absent on the last page.
- `assets[]`: per asset, `asset` (`code`/`issuer`), `severity`,
  `undetermined`, `undetermined_checks`, the `finding` from the holder-
  trustline check, and `reason` when that asset's scan failed outright (the
  `finding` is then absent rather than rendered as a clear answer).

Scanning and the page deadline:

- A page's assets are scanned concurrently, at most `ExposureConcurrency`
  at a time (default 4, set on `api.Server`; 1 scans sequentially). The bound
  is per request, and the per-client rate limit below still applies. The
  `assets[]` order is always the trustline order, whatever order the scans
  finish in.
- A page has a 90 s deadline. When it passes, the page returns the longest
  run of assets, from the start of the page, whose scans finished in time, and
  `next_cursor` is the first asset that did not, so the next page resumes
  exactly there. Assets after it that did finish are not served out of order;
  their upstream answers are cached for the next page.
- If not even the first asset finished, it is returned as its interrupted
  scan came back, marked `undetermined`, and `next_cursor` moves past it, so a caller
  never re-requests the same cursor forever.

Status codes:

- `200 OK`: page returned. Individual assets may be undetermined — see each
  entry's `undetermined` field; there is no header equivalent for a page.
- `400 Bad Request`: missing or invalid `account`, `limit`, or `cursor`.
- `404 Not Found`: account not found on the ledger.
- `429 Too Many Requests`: rate limited. `Retry-After` gives the wait in
  seconds. Exposure is always rate-limited per client address because one
  request runs a full scan per asset.
- `502 Bad Gateway`: the account's trustline list could not be fetched.

### `GET /api/v1/attestation?asset=CODE-ISSUER`

Scans the asset and returns the exact arguments of an on-chain `attest()`
call, or says why the scan cannot be attested. The response schema is
[`Attestation`](../openapi.yaml) in `openapi.yaml`.

Parameters:

- `asset` (required): asset code and issuer, in any of the spellings `scan`
  accepts.

A `200` response always carries `attestable`. When it is `true`, `severity`,
`severity_name`, `flags`, `mechanics`, `checks`, `network`, `evidence_hash`,
`scanned_at` and `preimage` are the attest arguments and the canonical bytes
`evidence_hash` commits to. When it is `false`, `reason` and `error_kind`
(`undetermined`, `unevaluated`, `stale`, `inconsistent`, `partial_check_set`
or `scan_failed`) explain the refusal; an unattestable scan is not an HTTP
error.

Status codes:

- `400 Bad Request`: missing or invalid `asset` (`missing_param`,
  `invalid_asset`).
- `404 Not Found`: asset not found on the ledger.
- `502 Bad Gateway`: the scan could not reach its upstream sources.

### `GET /metrics`

Scan outcome and per-source failure counters accumulated since process start:
`scan_outcomes` (counts per class: `complete`, `undetermined`, `not_found`,
`upstream_failure`) and `source_failures` (counts per upstream source that
did not answer). The counters are monotonically increasing; a scraper derives
rates from consecutive reads.

Every counter is also kept per network. The JSON body's top-level
`scan_outcomes`, `source_failures` and latency buckets are the sums across
networks, unchanged in shape for existing scrapers, and `networks` breaks the
same counters down by network name (`pubnet`, `testnet`).

By default, the endpoint returns JSON (`application/json; charset=utf-8`).
Clients may request the Prometheus text exposition format (version 0.0.4) by
sending `Accept: text/plain; version=0.0.4` or the query parameter `?format=prometheus`.
In Prometheus format (`text/plain; version=0.0.4; charset=utf-8`), counters are
emitted as:

- `assay_scan_outcomes_total{network="...",class="..."}`: scan results per network and outcome class (`complete`, `undetermined`, `not_found`, `upstream_failure`).
- `assay_source_failures_total{network="...",source="..."}`: scans on that network whose report recorded that source as not having answered.
- `assay_scheduler_last_start_age_seconds`: gauge, seconds since the last scheduled observation started (`-1` if none).
- `assay_scheduler_last_success_age_seconds`: gauge, seconds since the last successful scheduled observation (`-1` if none).
- `assay_scheduler_failures_total`: counter, failed scheduled observation scans.
- `assay_build_info{version="...",commit="...",network="..."}`: gauge, always `1`, one series per network the server answers. `version` is the build's version (a release tag, or `dev` / `dev+<commit>` for a development build); `commit` is the VCS revision, empty when the build carries none.

The three scheduler series describe the whole server, not one network, so they
carry no `network` label. `assay_build_info` carries the network it answers for.
It is emitted only in the Prometheus format, so scrape it with `?format=prometheus`
(for example `curl -s 'localhost:8080/metrics?format=prometheus' | grep build_info`);
the default JSON body does not carry it.

The JSON body carries the same scheduler values as `scheduler_last_start_age_seconds`,
`scheduler_last_success_age_seconds`, and `scheduler_failures`.

Status codes:

- `200 OK`: a snapshot of the counters. Both metric families/objects are present and may be
  empty on a fresh process.

### `GET /healthz`

Liveness. Reports only that the process is up; it checks no upstream, and a
failing probe must never take it down — a dying process must still be able to
answer.

Status codes:

- `200 OK`: the process is running. Body: plain text `ok`.

### `GET /readyz`

Per-upstream readiness. It asks each checkable upstream (Horizon, and the
consumed sources) whether it is reachable, and reports the answer per source
so an operator can read *why* from the body. The HTTP status tracks the
body's `status`: `200` when ready, `503` otherwise. No failing probe ever
reports ready.

Response:

- `status`: `ready`, `degraded` (a consumed source is unreachable — scans are
  still served, but the reputation axis may be undetermined), `unavailable`
  (Horizon is unreachable — scans cannot succeed at all), or `unknown`.
- `reason`: present when the status is not `ready`.
- `checked_at` and `age_secs`: when the reported probe round actually ran and
  how old it is; the answer is cached, so it may predate this request.
- `upstreams[]`: per source, `name`, `kind` (`horizon` or `consumed`),
  `network` (the network whose scans depend on it),
  `reachable`, `probe_error` (the failure verbatim, when unreachable), and
  `probe_url` (so the probe is reproducible from the report alone).
- `networks[]`: one entry per served network, `network`, `status` and
  `reason`, judged from that network's upstreams alone by the rules above.
  With one network the top-level `status` is that network's. With several, the
  server is `unavailable` only when every network is, and `degraded` (with a
  `reason` naming the network) when some are unavailable or degraded: a testnet
  Horizon outage must not pull a replica that still serves pubnet out of
  rotation, and it must not be hidden either.
- `registry_staleness`: how fresh the on-chain attested set is. Informational:
  it never changes `status` or the HTTP code, so a registry or RPC outage
  cannot pull a replica out of rotation. Fields: `status` (`current`, `stale`
  when any attestation is older than the window, `incomplete` when a set
  member has no attestation, or `unknown`), `reason` (present when
  `unknown`), `checked_at`, `window_secs`, `asset_count`, `attested_count`,
  `unattested_count`, `stale_count`, and `oldest_attestation` (`asset`,
  `attested_at`, `age_secs`).

  It is configured with `assay serve -attested FILE`, where `FILE` is in the
  [`attested.json`](../attested.json) format. The server derives each asset's
  Stellar Asset Contract address for the file's `network`, reads
  `get_safety` from the file's `contract_id` through `-registry-rpc URL`
  (default `$ASSAY_RPC_URL`, else the SDF testnet RPC), and counts an
  attestation as stale once it is older than `-staleness-window D` (default:
  the file's `cadence`). Without `-attested`, `status` is `unknown` with
  reason `registry staleness is not configured`. A file that cannot be read
  or does not validate does not stop the server: `status` is `unknown` and
  `reason` is the parse error, and the server logs it at startup.

  ```sh
  assay serve -attested attested.json -staleness-window 36h
  ```
- `scheduler`: scheduled-observation state from `assay serve -observe FILE`.
  Informational: it never changes `status` or the HTTP code. Fields: `status`
  (`not_configured`, `never_succeeded`, `ok`, `failing`, or `stale` when the
  last success is older than twice the interval), `interval_secs`, `last_start`,
  `last_success`, `last_start_age_secs`, `last_success_age_secs`, `failures`,
  and `last_error` (present after a failure). Ages are `-1` when the event has
  not happened. Without `-observe`, `status` is `not_configured`.

Status codes:

- `200 OK`: every checkable upstream is reachable.
- `503 Service Unavailable`: degraded, unavailable, or unknown; see `status`
  and `upstreams` for which and why.

### `GET /`

Serves the single-file UI: one embedded HTML page over the same API, for a
human with a browser. It is not a client-generator target and carries no
contract beyond being HTML; the API endpoints above are the interface.

The page has two modes, each restorable from its URL:

- **One asset**, `/?asset=CODE-ISSUER` (optionally `&holder=G…|M…`): the scan,
  its attestation arguments and its observation history.
- **Account exposure**, `/?account=G…|M…`: every asset the account holds, one
  row each, over `GET /api/v1/exposure`. Pages load with "Load more" until
  `next_cursor` is absent; until then the page says the list is partial. A
  `429` is shown with its `Retry-After` wait counting down, and the page is
  requested again only after it. Undetermined assets (a check did not
  complete: the severity is a floor) and failed ones (no answer at all) are
  labelled as such, never as complete. Each row links to the one-asset view
  with `?asset=&holder=`. Like the endpoint, the view renders no aggregate,
  count of safe assets or portfolio score.

Status codes:

- `200 OK`: the HTML page. Any other path is a `404`.

### `GET /verify`

The in-browser bundle verifier: a page that loads the WebAssembly build of
`assay verify -bundle` and checks an offline attestation bundle the user picks,
with an optional on-chain `evidence_hash` to compare. The file is read by the
browser and never sent to the server. The page has its own
Content-Security-Policy, the only one on this server that allows
`'wasm-unsafe-eval'`; it also sets `form-action 'none'`. What the verifier
proves and the threat model are in [offline-bundle.md](offline-bundle.md#in-the-browser).

Status codes:

- `200 OK`: the HTML page, whether or not the module is configured; without
  it the page says so and points at `assay verify -bundle`.

### `GET /verifier/v1/assay.wasm`

The verifier module (`cmd/assay-wasm`), served as `application/wasm` from the
directory `assay serve -verifier-dir` names (`ASSAY_VERIFIER_DIR`; the container
image sets it). The path version is the bundle format the module reads, so a
new format moves the module. `Cache-Control: no-cache` with a content-hash
`ETag`: a rebuilt module is picked up at once, an unchanged one is a `304`.

Status codes:

- `200 OK`: the module. `304 Not Modified` on a matching `If-None-Match`.
- `404 Not Found` (`not_found`): the server was started without a verifier.

### `GET /verifier/v1/wasm_exec.js`

The Go toolchain's WebAssembly loader the module was built with, served beside
it with the same caching. The module and loader must come from the same Go
release, so `make verifier-wasm` copies both.

Status codes:

- `200 OK`: the loader. `304 Not Modified` on a matching `If-None-Match`.
- `404 Not Found` (`not_found`): the server was started without a verifier.

## Related documents

- [`openapi.yaml`](../openapi.yaml) — the schema source for this surface.
- [api-versioning.md](api-versioning.md) — what `/api/v1` and
  `schema_version` each promise, and the additive-change rule.
- [history.md](history.md) — observation history semantics, retention, and
  the meaning of every state.
- [integrating.md](integrating.md) — how a consumer reads reports out of this
  API and gates on them.
- [cli.md](cli.md) — the same reports from the command line.

## TypeScript types

`clients/ts/assay.d.ts` is generated from `openapi.yaml` with
`openapi-typescript` and committed, so a TypeScript client can import the
`paths` and `components` types without running a generator:

```ts
import type { paths, components } from "./clients/ts/assay.d.ts";

type Report = components["schemas"]["Report"];
type ScanResponse = paths["/api/v1/scan"]["get"]["responses"][200]["content"]["application/json"];
```

Regenerate the file with `make types` (or `./scripts/gen-types.sh`). The
generator version is pinned in `scripts/gen-types.sh`; CI runs `make types`
and fails when the committed file differs from the spec, so a change to
`openapi.yaml` must include the regenerated types.
