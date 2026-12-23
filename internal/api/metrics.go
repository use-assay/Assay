package api

import (
	"fmt"
	"io"
	"mime"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/use-assay/assay/internal/version"
)

// Counters, not histograms, and stdlib only. The issue's invariant is no new
// dependency without a maintainer decision, and the numbers that matter here
// are counts: how often scans come back undetermined, which sources failed,
// how many upstream failures there were. Those are monotonically increasing
// integers anyone can render into any monitoring backend later; what this
// file guarantees is that the numbers exist and are cheap to collect.

// Every counter is kept per network (#632): one server can answer pubnet and
// testnet, and a count that summed both would hide which ledger's sources were
// failing. The JSON body keeps its original top-level totals (summed over
// networks) so existing consumers read the same numbers, and adds a per-network
// breakdown; the Prometheus series carry a network label.

// Everything is guarded by one mutex. Scan traffic is low-frequency by
// design (each scan makes live upstream calls), so a sharded counter would
// be complexity without a measurable win.

// Metrics holds the outcome and per-source counters the issue requires,
// plus per-source latency buckets.
//
// The zero value is usable and starts everything at zero, but a Server built
// by NewServer wires its own; tests create one, run traffic, and read it.
type Metrics struct {
	mu sync.Mutex
	// outcomes counts scan results by class: complete, undetermined,
	// not_found, upstream_failure.
	outcomes map[netLabel]uint64
	// sourceFailures counts, per upstream source label, the scans whose
	// report recorded that source as not having answered.
	sourceFailures map[netLabel]uint64
	// sourceLatencies tracks per-source latency bucket counts.
	// Each source's entry maps bucket indices to the number of fetches
	// that fell within that bucket's range. Buckets are fixed and documented
	// below.
	sourceLatencies map[netLabel]*sourceLatencyBuckets
}

// netLabel is one counter's key: the short network name and the label within
// it (an outcome class or a source).
type netLabel struct {
	network string
	label   string
}

// NewMetrics returns a Metrics with all counters at zero.
func NewMetrics() *Metrics {
	return &Metrics{
		outcomes:        map[netLabel]uint64{},
		sourceFailures:  map[netLabel]uint64{},
		sourceLatencies: map[netLabel]*sourceLatencyBuckets{},
	}
}

// sourceLatencyBuckets holds fixedbucket counts for one source's latencies.
type sourceLatencyBuckets struct {
	mu sync.Mutex
	// buckets[i] is the count of latencies whose duration is in bucket i.
	// Bucket edges (in seconds): 0.1, 0.5, 1, 2, 5, 10, 30.
	// A latency of exactly B[i] falls into bucket i; latencies larger than
	// the last bucket edge are counted in the last bucket.
	buckets [7]uint64
}

// BucketEdges is the edges for latency buckets. A latency t falls into bucket
// i where: BucketEdges[i-1] < t <= BucketEdges[i] (with BucketEdges[-1] = 0).
// Latencies > BucketEdges[len-1] go into the last bucket (index 6).
//
//	BucketEdges[i-1] < t <= BucketEdges[i]
//
// (with BucketEdges[-1] = 0). Latencies > BucketEdges[len-1] go into the
// last bucket.
var BucketEdges = []float64{
	0.1, 0.5, 1, 2, 5, 10, 30,
}

// IncOutcome increments the counter for one outcome class on one network
// (its short name, as NetworkName gives it).
func (m *Metrics) IncOutcome(network, class string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.outcomes[netLabel{network, class}]++
}

// IncSourceFailure increments the failure counter for one upstream source
// label on one network, matching the Source labels the evidence already
// carries.
func (m *Metrics) IncSourceFailure(network, source string) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sourceFailures[netLabel{network, source}]++
}

// IncSourceLatency records a fetch latency for one source. The duration is
// how long the fetch took, in seconds (fractional seconds are allowed).
// The value is clamped to the nearest bucket edge.
func (m *Metrics) IncSourceLatency(network, source string, duration time.Duration) {
	if m == nil {
		return
	}
	m.mu.Lock()
	defer m.mu.Unlock()

	// Ensure the source has a buckets object.
	key := netLabel{network, source}
	if m.sourceLatencies[key] == nil {
		m.sourceLatencies[key] = &sourceLatencyBuckets{}
	}

	// Convert duration to seconds and find the right bucket.
	s := duration.Seconds()
	// Find the first bucket edge that is >= s.
	// If s <= BucketEdges[0], it goes into bucket 0.
	// If s > BucketEdges[len-1], it goes into the last bucket (index 6).
	var bi int
	if s <= BucketEdges[0] {
		bi = 0
	} else if s > BucketEdges[len(BucketEdges)-1] {
		bi = len(BucketEdges) - 1 // index 6
	} else {
		for i := 1; i < len(BucketEdges); i++ {
			if s <= BucketEdges[i] {
				bi = i
				break
			}
		}
	}
	m.sourceLatencies[key].mu.Lock()
	m.sourceLatencies[key].buckets[bi]++
	m.sourceLatencies[key].mu.Unlock()
}

// OutcomeCounts returns a snapshot of the outcome counters, summed over
// networks.
func (m *Metrics) OutcomeCounts() map[string]uint64 {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return sumByLabel(m.outcomes)
}

// SourceFailureCounts returns a snapshot of the per-source failure counters,
// summed over networks.
func (m *Metrics) SourceFailureCounts() map[string]uint64 {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	return sumByLabel(m.sourceFailures)
}

// SourceLatencyBucketCounts returns a snapshot of the per-source latency
// bucket counts, summed over networks. The returned map keys are source
// labels; each value is a slice of bucket counts indexed by bucket index
// (0=shortest, 6=longest). Callers must not modify the returned maps.
func (m *Metrics) SourceLatencyBucketCounts() map[string][]uint64 {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string][]uint64{}
	for key, b := range m.sourceLatencies {
		addBuckets(out, key.label, b)
	}
	return out
}

// NetworkMetrics is one network's share of the counters.
type NetworkMetrics struct {
	ScanOutcomes              map[string]uint64   `json:"scan_outcomes"`
	SourceFailures            map[string]uint64   `json:"source_failures"`
	SourceLatencyBucketCounts map[string][]uint64 `json:"source_latency_bucket_counts"`
}

// ByNetwork returns a snapshot of every counter broken down by network short
// name. A network with no counted event is absent.
func (m *Metrics) ByNetwork() map[string]NetworkMetrics {
	if m == nil {
		return nil
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]NetworkMetrics{}
	entry := func(network string) NetworkMetrics {
		nm, ok := out[network]
		if !ok {
			nm = NetworkMetrics{
				ScanOutcomes:              map[string]uint64{},
				SourceFailures:            map[string]uint64{},
				SourceLatencyBucketCounts: map[string][]uint64{},
			}
			out[network] = nm
		}
		return nm
	}
	for key, n := range m.outcomes {
		entry(key.network).ScanOutcomes[key.label] += n
	}
	for key, n := range m.sourceFailures {
		entry(key.network).SourceFailures[key.label] += n
	}
	for key, b := range m.sourceLatencies {
		addBuckets(entry(key.network).SourceLatencyBucketCounts, key.label, b)
	}
	return out
}

func sumByLabel(counts map[netLabel]uint64) map[string]uint64 {
	out := make(map[string]uint64, len(counts))
	for key, n := range counts {
		out[key.label] += n
	}
	return out
}

// addBuckets adds one series' bucket counts into out[label], copying so the
// snapshot never aliases the live buckets.
func addBuckets(out map[string][]uint64, label string, b *sourceLatencyBuckets) {
	b.mu.Lock()
	defer b.mu.Unlock()
	dest := out[label]
	if dest == nil {
		dest = make([]uint64, len(b.buckets))
		out[label] = dest
	}
	for i, c := range b.buckets {
		dest[i] += c
	}
}

// metricsBody is the JSON shape served at /metrics. Counters are
// monotonically increasing; a consumer derives rates from consecutive reads.
type metricsBody struct {
	// ScanOutcomes counts scan results per outcome class, summed over every
	// network this server answers.
	ScanOutcomes map[string]uint64 `json:"scan_outcomes"`
	// SourceFailures counts, per source label, scans whose report recorded
	// that source as not having answered, summed over networks.
	SourceFailures map[string]uint64 `json:"source_failures"`
	// SourceLatencyBucketCounts counts, per source and per latency bucket,
	// how many fetches fell within each fixed-duration bucket, summed over
	// networks.
	// Bucket edges (seconds): 0.1, 0.5, 1, 2, 5, 10, 30.
	// A fetch lasting exactly BucketEdges[i] seconds is counted in bucket i.
	// Fetches longer than the longest bucket edge are counted in the last bucket.
	SourceLatencyBucketCounts map[string][]uint64 `json:"source_latency_bucket_counts"`
	// Networks breaks every counter above down by network short name
	// ("pubnet", "testnet"), so an operator answering both can tell which
	// ledger's sources are failing.
	Networks map[string]NetworkMetrics `json:"networks"`
	// SchedulerLastStartAgeSeconds is seconds since the last scheduled
	// observation round began, or -1 when none has run or the scheduler is
	// not configured.
	SchedulerLastStartAgeSeconds int64 `json:"scheduler_last_start_age_seconds"`
	// SchedulerLastSuccessAgeSeconds is seconds since the last successful
	// scheduled observation round, or -1 when none has succeeded or the
	// scheduler is not configured.
	SchedulerLastSuccessAgeSeconds int64 `json:"scheduler_last_success_age_seconds"`
	// SchedulerFailures is the cumulative count of failed scheduled scans.
	SchedulerFailures uint64 `json:"scheduler_failures"`
}

// handleMetrics serves GET /metrics: the counters this server has collected
// since process start.
//
// By default, it returns JSON over the same HTTP surface as everything else Assay
// serves. When requested via Accept: text/plain; version=0.0.4 or ?format=prometheus,
// it renders the Prometheus text exposition format (version 0.0.4) using only the
// standard library. Every scan and source series carries a network label; the
// scheduler gauges describe the whole server and carry none.
func (s *Server) handleMetrics(w http.ResponseWriter, r *http.Request) {
	body := metricsBody{
		ScanOutcomes:                   map[string]uint64{},
		SourceFailures:                 map[string]uint64{},
		SourceLatencyBucketCounts:      map[string][]uint64{},
		Networks:                       map[string]NetworkMetrics{},
		SchedulerLastStartAgeSeconds:   -1,
		SchedulerLastSuccessAgeSeconds: -1,
	}
	if s.Metrics != nil {
		body.ScanOutcomes = s.Metrics.OutcomeCounts()
		body.SourceFailures = s.Metrics.SourceFailureCounts()
		body.SourceLatencyBucketCounts = s.Metrics.SourceLatencyBucketCounts()
		body.Networks = s.Metrics.ByNetwork()
	}
	sched := s.Scheduler.Snapshot()
	body.SchedulerLastStartAgeSeconds = sched.LastStartAgeSecs
	body.SchedulerLastSuccessAgeSeconds = sched.LastSuccessAgeSecs
	body.SchedulerFailures = sched.Failures
	if wantsPrometheus(r) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		w.WriteHeader(http.StatusOK)
		writeBuildInfo(w, s.scanners())
		writePrometheusMetrics(w, body.Networks, body.SchedulerLastStartAgeSeconds, body.SchedulerLastSuccessAgeSeconds, body.SchedulerFailures)
		return
	}
	writeJSON(w, http.StatusOK, body)
}

func wantsPrometheus(r *http.Request) bool {
	if r.URL.Query().Get("format") == "prometheus" {
		return true
	}
	accept := r.Header.Get("Accept")
	if accept == "" {
		return false
	}
	for _, part := range strings.Split(accept, ",") {
		mediaType, params, err := mime.ParseMediaType(strings.TrimSpace(part))
		if err == nil && mediaType == "text/plain" && params["version"] == "0.0.4" {
			return true
		}
	}
	return false
}

func escapePrometheusLabelValue(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch r {
		case '\\':
			b.WriteString(`\\`)
		case '"':
			b.WriteString(`\"`)
		case '\n':
			b.WriteString(`\n`)
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// writeBuildInfo renders assay_build_info, one series per configured network,
// so a scrape job covering testnet and pubnet instances can tell which build
// and which network a time series came from. The value is always 1; the
// information is carried by the labels.
func writeBuildInfo(w io.Writer, networks []networkScanner) {
	_, _ = fmt.Fprintln(w, "# HELP assay_build_info Build identity: scanner version and commit, per network the server answers.")
	_, _ = fmt.Fprintln(w, "# TYPE assay_build_info gauge")
	ver := escapePrometheusLabelValue(version.Report())
	commit := escapePrometheusLabelValue(version.Commit())
	for _, ns := range networks {
		_, _ = fmt.Fprintf(w, "assay_build_info{version=\"%s\",commit=\"%s\",network=\"%s\"} 1\n",
			ver, commit, escapePrometheusLabelValue(NetworkName(ns.network)))
	}
}

// writePrometheusMetrics renders the counters, one series per (network,
// label), sorted by network and then label so the output is stable, and then
// the scheduler gauges, which describe the server rather than a network.
func writePrometheusMetrics(w io.Writer, byNetwork map[string]NetworkMetrics, schedulerLastStartAge, schedulerLastSuccessAge int64, schedulerFailures uint64) {
	networks := make([]string, 0, len(byNetwork))
	for n := range byNetwork {
		networks = append(networks, n)
	}
	sort.Strings(networks)

	series := func(name, labelName string, pick func(NetworkMetrics) map[string]uint64) {
		for _, n := range networks {
			counts := pick(byNetwork[n])
			labels := make([]string, 0, len(counts))
			for l := range counts {
				labels = append(labels, l)
			}
			sort.Strings(labels)
			for _, l := range labels {
				_, _ = fmt.Fprintf(w, "%s{network=\"%s\",%s=\"%s\"} %d\n", name,
					escapePrometheusLabelValue(n), labelName, escapePrometheusLabelValue(l), counts[l])
			}
		}
	}

	_, _ = fmt.Fprintln(w, "# HELP assay_scan_outcomes_total Scan results per outcome class.")
	_, _ = fmt.Fprintln(w, "# TYPE assay_scan_outcomes_total counter")
	series("assay_scan_outcomes_total", "class", func(nm NetworkMetrics) map[string]uint64 { return nm.ScanOutcomes })

	_, _ = fmt.Fprintln(w, "# HELP assay_source_failures_total Scans whose report recorded that source as not having answered.")
	_, _ = fmt.Fprintln(w, "# TYPE assay_source_failures_total counter")
	series("assay_source_failures_total", "source", func(nm NetworkMetrics) map[string]uint64 { return nm.SourceFailures })

	_, _ = fmt.Fprintln(w, "# HELP assay_scheduler_last_start_age_seconds Seconds since the last scheduled observation started; -1 if none.")
	_, _ = fmt.Fprintln(w, "# TYPE assay_scheduler_last_start_age_seconds gauge")
	_, _ = fmt.Fprintf(w, "assay_scheduler_last_start_age_seconds %d\n", schedulerLastStartAge)

	_, _ = fmt.Fprintln(w, "# HELP assay_scheduler_last_success_age_seconds Seconds since the last successful scheduled observation; -1 if none.")
	_, _ = fmt.Fprintln(w, "# TYPE assay_scheduler_last_success_age_seconds gauge")
	_, _ = fmt.Fprintf(w, "assay_scheduler_last_success_age_seconds %d\n", schedulerLastSuccessAge)

	_, _ = fmt.Fprintln(w, "# HELP assay_scheduler_failures_total Failed scheduled observation scans.")
	_, _ = fmt.Fprintln(w, "# TYPE assay_scheduler_failures_total counter")
	_, _ = fmt.Fprintf(w, "assay_scheduler_failures_total %d\n", schedulerFailures)
}
