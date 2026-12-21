# Monitoring `assay serve`

[`rules.yml`](rules.yml) holds Prometheus alert rules and
[`dashboard.json`](dashboard.json) a Grafana dashboard, both built on the
series `/metrics` emits in Prometheus text format
(`internal/api/metrics.go`):

| Series | Type | Meaning |
|---|---|---|
| `assay_scan_outcomes_total{class}` | counter | scans per outcome: `complete`, `undetermined`, `not_found`, `upstream_failure` |
| `assay_source_failures_total{source}` | counter | scans whose report recorded that upstream as not answering |
| `assay_scheduler_last_start_age_seconds` | gauge | seconds since the last scheduled observation started; `-1` if none |
| `assay_scheduler_last_success_age_seconds` | gauge | seconds since the last successful one; `-1` if none |
| `assay_scheduler_failures_total` | counter | failed scheduled observation scans |

The server exposes no latency histograms, so there is no latency alert; add
one when a histogram exists.

## Scrape config

`/metrics` answers JSON unless asked for Prometheus text, and it must not
be public ([serving.md](../../docs/serving.md#metrics)): scrape the loopback
or private address.

```yaml
scrape_configs:
  - job_name: assay
    metrics_path: /metrics
    params: { format: [prometheus] }
    static_configs: [{ targets: ["127.0.0.1:8080"] }]
  # Readiness, for AssayNotReady: a blackbox_exporter http_2xx probe.
  - job_name: assay-readyz
    metrics_path: /probe
    params: { module: [http_2xx] }
    static_configs: [{ targets: ["http://127.0.0.1:8080/readyz"] }]
    relabel_configs:
      - { source_labels: [__address__], target_label: __param_target }
      - { source_labels: [__param_target], target_label: instance }
      - { target_label: __address__, replacement: "127.0.0.1:9115" }
rule_files: [deploy/monitoring/rules.yml]
```

Validate with `promtool check rules deploy/monitoring/rules.yml`. Import the
dashboard in Grafana (Dashboards → New → Import) and pick your Prometheus
data source for the `datasource` variable.

## Runbook

### AssayTargetDown

Prometheus cannot scrape the instance. Check the process (`systemctl status
assay` or the pod), that it listens on the scraped address, and that the
scrape job sets `format=prometheus`; a JSON body fails the scrape.

### AssayNotReady

`/readyz` is failing. `curl -s http://127.0.0.1:8080/readyz` shows which
check is degraded: an upstream not answering, or with `-attested`, a stale
on-chain attested set ([api.md](../../docs/api.md#get-readyz)). Fix the
upstream or refresh the registry; the probe recovers on its own.

### AssayUpstreamFailureRate

More than 20% of scans end `upstream_failure`. See which source is failing
(`AssaySourceFailing`, or the dashboard's per-source panel), check that
provider's status, and if one endpoint is down point `ASSAY_HORIZON_URL` or
`ASSAY_RPC_URL` at another ([environment.md](../../docs/environment.md)).

### AssayUndeterminedRate

More than half of scans are `undetermined`: evidence is missing rather than
negative. Usually one evidence source (stellar.expert, a home_domain's
stellar.toml) is unreachable; check `assay_source_failures_total` and
[debugging-a-verdict.md](../../docs/debugging-a-verdict.md).

### AssaySourceFailing

One source failed more than 5 times in 15 minutes. Its label names it. Check
reachability from the host (`assay doctor`), rate limiting by the provider,
and the URL override for that source.

### AssaySchedulerStale

No scheduled observation has succeeded for three default intervals. Check
the log for scheduler errors, that `-observe` points at a readable list,
and `AssaySchedulerFailures`. If you run a longer `-observe-interval`, raise
the threshold to match.

### AssaySchedulerFailures

Scheduled scans failed in the last hour. Usually transient upstream errors;
act if it repeats every hour or `AssaySchedulerStale` follows.
