# Serving Assay

`assay serve` runs the HTTP API and the embedded UI. There are two supported
ways to run it: the released binary with a Go toolchain, or the container image
built from the repository. Neither is a public hosting service — see
[public-instance.md](public-instance.md) for the decision about that.

## The container image

The image is a multi-stage build: a pinned Go toolchain compiles a static
binary, and the runtime stage is `scratch`. It contains only the binary, CA
roots (every upstream Assay reads is HTTPS), timezone data, and an empty
`/data` directory. There is no shell, package manager, or curl.

```sh
docker build -t assay .
docker run --rm -p 8080:8080 assay
```

The image runs as UID/GID `65532:65532`, never as root. `docker inspect` shows
it:

```sh
docker inspect --format '{{.Config.User}}' assay
# 65532:65532
```

### Healthcheck

The runtime has no shell, so the image's `HEALTHCHECK` invokes the binary
itself:

```sh
assay healthcheck
```

It requests `http://127.0.0.1:8080/healthz` and succeeds only on `200` with the
body `ok`. A non-200 answer, a connection failure, or an unexpected body is an
error, so "something replied" never reads as healthy. The address and the
request timeout are flags of `assay healthcheck` (not of `assay serve`):

```sh
assay healthcheck -url http://127.0.0.1:9090/healthz -timeout 2s
```

The container starts with `serve -addr :8080 -history /data/history.jsonl`, so
a mounted volume keeps the observation history across container replacement.

### Persisting history

```sh
docker volume create assay-history
docker run --rm -p 8080:8080 -v assay-history:/data assay
```

The directory is created with the runtime UID/GID in the image, so a fresh
named volume inherits an owner the process can write to. A host bind mount must
be writable by `65532:65532`; without a mount, history is written inside the
container and disappears with it. The retention and file format are documented
in [history.md](history.md).

### Compose example

[deploy/docker-compose.yml](../deploy/docker-compose.yml) is a minimal Compose
deployment: it builds the image from this checkout, sets `ASSAY_NETWORK`
(`pubnet` by default), mounts the named `assay-history` volume at `/data`, and
runs the image's `/healthz` healthcheck.

```sh
docker compose -f deploy/docker-compose.yml up --build
curl http://127.0.0.1:8080/healthz   # ok
```

Set `ASSAY_NETWORK=testnet` for a testnet scanner, and use a separate history
volume per network: the log does not record which network it came from. For a
pinned deployment, replace the build block with a released image tag.

## Running from source

```sh
go run ./cmd/assay serve -addr :8080
go run ./cmd/assay serve -addr :8080 -history /var/lib/assay/history.jsonl
```

`make run` builds the binary and starts it on `:8080`.

## What the surface exposes

| Path | Purpose |
| --- | --- |
| `/` | The single-file UI |
| `/api/v1/meta` | The report schema and route version the server speaks |
| `/api/v1/checks` | Every check the scanner runs, with its description |
| `/api/v1/scan?asset=CODE-ISSUER` | Scan one asset |
| `/api/v1/history?asset=CODE-ISSUER` | Recorded observations and transitions |
| `/api/v1/exposure?account=G...` | Per-asset exposure for one account |
| `/metrics` | Scan outcome and source-failure counters |
| `/healthz` | Liveness; checks nothing else |
| `/readyz` | Readiness; asks the upstreams |

[docs/api.md](api.md) documents every endpoint, and
[docs/api-versioning.md](api-versioning.md) states what `/api/v1` and
`schema_version` promise.

The embedded UI calls `/api/v1/meta` on load and checks each scan response
before rendering it. A page whose expected `schema_version` differs from the
server's shows a reload prompt and refuses to render the body rather than
misreading it.

## Caching and freshness

Dynamic responses carry `Cache-Control: no-store`; the UI carries
`Cache-Control: no-cache` so a browser revalidates it instead of pairing an old
page with a newer API. A scan response also carries
`X-Assay-Oldest-Evidence-Age`, the age in seconds of the oldest evidence
timestamp that contributed to it. That header is data age, not the RFC 9111
`Age` of a cached response.

## Before exposing it to anyone

The server has no authentication and no TLS termination, and `/api/v1/scan` has
no per-client rate limit unless `-scan-rate` is set (only `/api/v1/exposure` is
bounded by default). It is intended for local use, CI, and a reverse proxy that
supplies TLS and outer controls. A public instance would change the threat
model; the prerequisites and the current decision are in
[public-instance.md](public-instance.md).

## Operating `assay serve`

`assay serve` runs the HTTP API and the single-page UI from one binary. This
page is for whoever stands an instance up: which flags matter, where state
lives, which probe to wire to what, what to scrape, and what a public instance
must add. The endpoints themselves are specified in [api.md](api.md); this page
does not repeat them.

Container images (#432) and a hosted instance (#433) are out of scope here.

### Flags

Every flag below is defined by `assay serve` itself; `assay serve -h` prints the
same set. [cli.md](cli.md) carries the usage text verbatim.

| Flag | Default | What it does |
| --- | --- | --- |
| `-addr` | `:8080` | Listen address. Bind `127.0.0.1:PORT` behind a reverse proxy so the server is not reachable around it. |
| `-network NAME` | from `ASSAY_NETWORK`, else the Horizon URL (pubnet by default) | Network to scan: `pubnet` or `testnet`. See [Network and Horizon](#network-and-horizon). |
| `-horizon URL` | `$ASSAY_HORIZON_URL`, else the SDF Horizon for the network | Horizon base URL to read. The flag overrides `ASSAY_HORIZON_URL`. |
| `-history PATH` | empty | Observation history log (JSON Lines). Empty keeps history **in memory only**: it is lost on restart. See [State](#state-the-history-log). |
| `-history-retention N` | `256` | Observations kept per asset (minimum 1). |
| `-observe FILE` | empty | Asset list to scan on a schedule, recording each result in history. Accepts plain text (one `CODE-ISSUER` per line, `#` comments) or the [`attested.json`](../attested.json) format. |
| `-observe-interval D` | `6h` | Interval between scheduled scans of `-observe`. The first round runs at startup. |
| `-scan-rate RPS` | `0` (off; `$ASSAY_SCAN_RATE`) | Per-client refill rate for `GET /api/v1/scan` in requests per second. `0` leaves scan rate limiting off. |
| `-scan-burst N` | `10` (`$ASSAY_SCAN_BURST`) | Per-client burst size for `GET /api/v1/scan` when `-scan-rate` is enabled (minimum 1). Refused when `-scan-rate` is `0`. |
| `-exposure-rate RPS` | `1` (`$ASSAY_EXPOSURE_RATE`) | Per-client refill rate for `GET /api/v1/exposure` in requests per second (must be `> 0`). |
| `-exposure-burst N` | `5` (`$ASSAY_EXPOSURE_BURST`) | Per-client burst size for `GET /api/v1/exposure` (minimum 1). |
| `-trusted-proxies CIDR[,CIDR...]` | empty | Peers whose `X-Forwarded-For` is trusted when keying rate limits. Required behind a proxy; see [Reverse proxy](#reverse-proxy). |
| `-cors-origin ORIGIN` | `*` (env `ASSAY_CORS_ORIGIN`) | Allowed `Origin` for CORS on `/api/` paths: `*` allows any origin, empty disables CORS headers, and a specific origin is echoed only when the request's `Origin` header matches (env `ASSAY_CORS_ORIGIN`). |
| `-attested FILE` | empty | Attested-set file in the [`attested.json`](../attested.json) format. `/readyz` then reports the registry's freshness for that set. |
| `-registry-rpc URL` | `$ASSAY_RPC_URL`, else `https://soroban-testnet.stellar.org` | Soroban RPC that `-attested` reads `get_safety` through. |
| `-staleness-window D` | the file's `cadence` | Age after which an attestation in the `-attested` set counts as stale. |
| `-asset-lists URL[,URL...]` | none | SEP-0042 asset lists consumed as a curation source ([asset-lists.md](asset-lists.md)). |
| `-cache-directory-ttl D` | `20s` | How long a StellarExpert directory answer is reused ([caching.md](caching.md)). |
| `-cache-blocklist-ttl D` | `20s` | How long a StellarExpert blocklist answer is reused. |
| `-cache-asset-ttl D` | `20s` | How long a StellarExpert asset metadata answer is reused. |
| `-no-cache` | off | Re-fetch curated sources and asset lists on every scan. |

Fixed behaviour, not configurable by flag:

- **Timeouts.** Read-header 10s, write 60s, idle 120s. The write timeout bounds
  every response, including a `GET /api/v1/events` stream, so SSE clients must
  expect to reconnect at least once a minute.
- **Shutdown.** `SIGINT` or `SIGTERM` starts a graceful shutdown: the listener
  closes and in-flight requests get up to 10s to finish. The history log is
  closed (and its lock released) on the way out.
- **Logs.** `log/slog` text lines on **stderr**. Each request's lines carry its
  `X-Request-Id` ([api.md](api.md#request-identifiers)) and, behind a proxy,
  the `client_key` used for rate limiting. There is no log file; let the
  supervisor (journald, the container runtime) collect stderr.

### State: the history log

### Network and Horizon

`assay serve` scans one network. `-network` takes `pubnet` or `testnet`; when
it is not given the network follows the Horizon URL (the SDF pubnet host is the
default). `serve` also reads `ASSAY_NETWORK`; the flag wins.

`-horizon URL` (or `ASSAY_HORIZON_URL`) points the server at another Horizon
endpoint. The SDF hosts name their own network; any other host must be declared
with `-network`. A `-network` that contradicts an SDF Horizon URL is refused at
startup.

Testnet:

```sh
ASSAY_NETWORK=testnet ./assay serve -addr 127.0.0.1:8080
./assay serve -network testnet -horizon https://horizon-testnet.stellar.org
./assay serve -network testnet -horizon https://horizon-testnet.example.org
```

The last line is a private testnet Horizon: a non-SDF host needs `-network`.
One server scans one network, and the history log does not record which network
it holds, so use a separate `-history` file (or `/data` volume) per network.
[cli.md](cli.md) is the CLI reference. See [checks.md](checks.md) for what
each check concludes.


The only state the server writes is the observation history. Every successful
`GET /api/v1/scan` and every scheduled `-observe` scan appends one observation.
[history.md](history.md) is the full specification; what an operator needs:

- **Where it lives.** At `-history PATH`. Without it, history is in memory and
  every restart starts empty — fine for a throwaway instance, wrong for one
  whose `/api/v1/history` anyone relies on.
- **How it is written.** The whole log is rewritten on each append to a
  temporary file that is renamed over `PATH`, and the directory is synced, so
  after each append the file on disk is complete. Put it on a local filesystem
  you can write and `fsync`.
- **One writer.** `serve` takes an exclusive lock on a sidecar `PATH.lock` for
  as long as it runs. A second process pointed at the same path fails at
  startup with "already in use by another process" rather than silently
  overwriting the first one's observations (#391). Consequence: **replicas
  cannot share a history file.** Give each replica its own path, or run one
  instance. On a platform without `flock` the lock is a no-op and the
  guarantee is yours to keep.
- **Size.** Bounded by two caps: `-history-retention` observations per asset and
  512 assets, least-recently-observed evicted first, so the log never exceeds
  `512 × retention` records whatever outside callers scan.
- **Backups.** Because every append replaces the file by rename, copying
  `PATH` at any moment yields a complete log (the last complete append). A
  periodic `cp` or snapshot of the state directory is enough. To restore, stop
  the server, put the file back at `PATH`, start it. Do not copy `PATH.lock`.

### Probes

| Endpoint | Answers | Checks | Wire it to |
| --- | --- | --- | --- |
| `GET /healthz` | Is the process up? | Nothing; always `200 ok` while the process can answer. | **Liveness.** Restart the process when this fails. |
| `GET /readyz` | Can scans succeed right now? | Horizon and the consumed sources, cached for 10s between rounds. | **Readiness**, with care — see below. Also a dashboard. |

`/readyz` returns `503` for `unavailable` (Horizon unreachable: no scan can
succeed) **and** for `degraded` (a consumed source such as the StellarExpert
directory is unreachable: scans still succeed, with the reputation axis
`undetermined`). Every replica reads the same upstreams, so a StellarExpert
outage makes **every** replica `degraded` at once. A readiness probe that acts
on the status code alone then pulls every replica out of rotation and turns a
partial outage — scans still served, honestly marked undetermined — into a
total one.

Choose deliberately:

- If serving undetermined answers during a curated-source outage is acceptable
  (it usually is: the report says so per scan), make readiness parse the body
  and fail only on `"status": "unavailable"`, or use `/healthz` for both and
  alert on `/readyz` separately.
- If a degraded answer is worse than none for your consumers, keep the plain
  status-code probe and accept that a shared upstream outage takes the service
  down.

Never point a liveness probe at `/readyz`: an upstream outage would restart
healthy processes in a loop, and the restart fixes nothing.

`/readyz` also carries `registry_staleness`, which never affects its status
code. Configure it with `-attested` to see the on-chain attested set going stale
before consumer gates start refusing it ([api.md](api.md#get-readyz)).

### Metrics

`GET /metrics` returns JSON counters accumulated since process start:
`scan_outcomes` (per class: `complete`, `undetermined`, `not_found`,
`upstream_failure`) and `source_failures` (per upstream that did not answer).
They are monotonic and reset on restart; derive rates from consecutive scrapes.
The same endpoint serves Prometheus text format, with scheduler age gauges
added, for `?format=prometheus` or `Accept: text/plain; version=0.0.4`.
Ready-made alert rules, a Grafana dashboard and a runbook are in
[deploy/monitoring/](../deploy/monitoring/README.md).

Worth alerting on: a rising share of `undetermined` or `upstream_failure`, and
any single `source_failures` entry climbing — that is the same signal
`/readyz` reports as `degraded`, measured over real traffic instead of a probe.

`/metrics` is unauthenticated. On a public instance, do not proxy it; scrape it
on the loopback address.

### Rate limits

- **`/api/v1/exposure`** is always rate limited per client: by default a burst
  of 5, then 1 request per second, tunable via `-exposure-rate` and
  `-exposure-burst` (or `ASSAY_EXPOSURE_RATE` and `ASSAY_EXPOSURE_BURST`). One
  request runs a full scan per trustline on the account, which is why it cannot
  be turned off. Excess requests get `429` with `Retry-After`.
- **`/api/v1/events`** accepts at most 100 concurrent SSE connections per
  instance; the 101st gets `429`.
- **`/api/v1/scan`** is off by default (`scan_limit=off` in the startup log) so
  local and CI runs need no tuning. Pass `-scan-rate` and `-scan-burst` (or set
  `ASSAY_SCAN_RATE` and `ASSAY_SCAN_BURST`), for example
  `assay serve -scan-rate 5 -scan-burst 10`, to enforce a per-client token
  bucket that answers excess requests with `429` and `Retry-After` before making
  upstream calls. Startup logs print both `scan_limit` and `exposure_limit`.
  You can also enforce an outer limit at the reverse proxy (below).

Limits are keyed on the client address. Behind a proxy that is the proxy's
address — every client sharing one bucket — unless `-trusted-proxies` names the
proxy ([api.md](api.md#reverse-proxies-and-rate-limiting)).

### Soak test

`TestSoak` runs the real handler, with all its middleware, under mixed traffic
against upstreams that are slow, rate-limited or failing
([#618](https://github.com/use-assay/Assay/issues/618)). The traffic covers
scans, exposure pages, history, metrics, readiness, event streams that disconnect
midway, and a steady stream of clients never seen before. It fails if the process
keeps growing. It is behind a build tag, so `go test ./...` does not run it:

```sh
make soak                      # 60 seconds
make soak SOAK_DURATION=15m
```

It takes 18 samples, each after traffic pauses and the garbage collector runs,
and compares the median of the first third with the median of the last third.
Growth beyond these limits fails:

| Resource | Allowed growth | Why this much |
| --- | --- | --- |
| Goroutines | 20 | Samples vary by about 15 as idle upstream connections come and go |
| Heap in use | 2 MiB | Samples vary by about 0.5 MiB |
| Open files | 10 | Samples vary by about 10; the medians compared vary far less |

The limits are absolute and do not scale with the duration, so a longer run finds
a slower leak. `TestSoakDetectsLeaks` adds a leak of each kind on purpose and
requires each to be caught. The [soak workflow](../.github/workflows/soak.yml)
runs both every week and on demand, never on pull requests, and reports a failed
scheduled run through the
[tracking issue](../CONTRIBUTING.md#failed-scheduled-runs).

### Reverse proxy

A public instance should sit behind a proxy that terminates TLS, with `assay`
bound to loopback and the proxy named in `-trusted-proxies`:

```sh
assay serve -addr 127.0.0.1:8080 -trusted-proxies 127.0.0.1/32 \
  -history /var/lib/assay/history.jsonl
```

```nginx
limit_req_zone $binary_remote_addr zone=assay_scan:10m rate=2r/s;

server {
    listen 443 ssl;
    http2 on;
    server_name assay.example.com;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
    }

    # Scans make live upstream calls; assay serve does not limit them.
    location = /api/v1/scan {
        limit_req zone=assay_scan burst=10 nodelay;
        limit_req_status 429;
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }

    # Server-Sent Events: do not buffer, and outlive the 15s heartbeat.
    location = /api/v1/events {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_http_version 1.1;
        proxy_set_header Connection "";
        proxy_buffering off;
        proxy_read_timeout 1h;
    }

    # Operator-only endpoints stay on loopback.
    location = /metrics { return 404; }
}
```

The rate above is an example, not a recommendation measured against upstream
quotas; size it to your traffic.

### systemd

[`examples/systemd/assay.service`](../examples/systemd/assay.service) is a
hardened unit. Its load-bearing settings:

- `DynamicUser=yes` — a transient, unprivileged user; nothing to create or
  clean up.
- `StateDirectory=assay` — systemd creates `/var/lib/assay` owned by that user
  and keeps it across restarts; the unit points `-history` there (`%S/assay`).
- `ProtectSystem=strict` — the whole filesystem is read-only to the service
  except the state directory.
- `NoNewPrivileges=yes` — nothing the process executes can gain privileges.

It also drops all capabilities (the default port is unprivileged), restricts
address families to IP and Unix sockets, and limits system calls to the
`@system-service` set. Install:

```sh
sudo install -m 0755 assay /usr/local/bin/assay
sudo install -m 0644 examples/systemd/assay.service /etc/systemd/system/assay.service
sudo systemd-analyze verify /etc/systemd/system/assay.service
sudo systemctl daemon-reload
sudo systemctl enable --now assay
journalctl -u assay -f
```

To add flags (`-attested`, `-observe`, `-asset-lists`), use
`systemctl edit assay` and override `ExecStart=` (an empty `ExecStart=` line
first clears the original). Files those flags read must be readable by the
dynamic user: put them under `/etc/assay/` (world-readable) or in the state
directory. `-attested`'s registry reads and `-asset-lists` fetches need
outbound HTTPS, which the unit allows.

### Checklist for a public instance

- [ ] `-addr` on loopback, TLS at a proxy, `-trusted-proxies` naming it.
- [ ] A per-client limit on `/api/v1/scan` (`-scan-rate` / `-scan-burst` and/or at the proxy).
- [ ] `/metrics` not exposed publicly.
- [ ] `-history` on persistent storage, one writer per file, backed up.
- [ ] Liveness on `/healthz`; a readiness policy chosen with the
      [degraded case](#probes) in mind.
- [ ] Logs collected from stderr.
- [ ] Optionally `-attested` so `/readyz` shows registry staleness.

### Related

- [api.md](api.md) — every endpoint and its responses.
- [cli.md](cli.md) — the usage text for every command, `serve` included.
- [history.md](history.md) — history semantics, durability and bounds.
- [caching.md](caching.md) and [asset-lists.md](asset-lists.md) — the scan-side
  flags `serve` shares with `scan`.
- [source-outage.md](source-outage.md) — what to do when an upstream fails.

### Kubernetes example

[deploy/k8s/](../deploy/k8s/) provides example Kubernetes manifests for running `assay serve` as a non-root `65532:65532` container with a read-only root filesystem, a `PersistentVolumeClaim` mounted at `/data` for observation history, `/healthz` liveness and `/readyz` readiness probes, and resource requests/limits:

- [deploy/k8s/pvc.yaml](../deploy/k8s/pvc.yaml) — `assay-history` PVC (`ReadWriteOnce`, `1Gi`)
- [deploy/k8s/deployment.yaml](../deploy/k8s/deployment.yaml) — single-replica `Deployment` (`strategy: Recreate`) with probes and security context
- [deploy/k8s/service.yaml](../deploy/k8s/service.yaml) — `ClusterIP` `Service` exposing port `80` -> `8080`

Validate and apply with:

```sh
kubectl apply --dry-run=client -f deploy/k8s/
kubectl apply -f deploy/k8s/
```
