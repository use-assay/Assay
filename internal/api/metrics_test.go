package api

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"

	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/scan"
	"github.com/use-assay/assay/internal/version"
)

func TestMetricsJSONDefault(t *testing.T) {
	srv := NewServer(nil)
	srv.Metrics.IncOutcome("pubnet", "complete")
	srv.Metrics.IncSourceFailure("pubnet", "horizon")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}
	contentType := rec.Header().Get("Content-Type")
	if contentType != "application/json; charset=utf-8" {
		t.Errorf("expected application/json; charset=utf-8, got %q", contentType)
	}

	var body metricsBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("failed to unmarshal JSON body: %v", err)
	}
	if body.ScanOutcomes["complete"] != 1 {
		t.Errorf("expected complete=1, got %d", body.ScanOutcomes["complete"])
	}
	if body.SourceFailures["horizon"] != 1 {
		t.Errorf("expected horizon=1, got %d", body.SourceFailures["horizon"])
	}
}

func TestMetricsPrometheusFormatParam(t *testing.T) {
	srv := NewServer(nil)
	srv.Metrics.IncOutcome("pubnet", "complete")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics?format=prometheus", nil)
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}
	contentType := rec.Header().Get("Content-Type")
	if contentType != "text/plain; version=0.0.4; charset=utf-8" {
		t.Errorf("expected text/plain; version=0.0.4; charset=utf-8, got %q", contentType)
	}
}

func TestMetricsPrometheusAcceptHeader(t *testing.T) {
	srv := NewServer(nil)
	srv.Metrics.IncOutcome("pubnet", "complete")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
	req.Header.Set("Accept", "text/plain; version=0.0.4")
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}
	contentType := rec.Header().Get("Content-Type")
	if contentType != "text/plain; version=0.0.4; charset=utf-8" {
		t.Errorf("expected text/plain; version=0.0.4; charset=utf-8, got %q", contentType)
	}
}

func TestMetricsNonPrometheusAcceptDefaultsToJSON(t *testing.T) {
	srv := NewServer(nil)

	for _, accept := range []string{
		"text/plain",
		"text/plain; version=1.0.0",
		"application/json",
		"*/*",
		"",
	} {
		t.Run("accept="+accept, func(t *testing.T) {
			rec := httptest.NewRecorder()
			req := httptest.NewRequest(http.MethodGet, "/metrics", nil)
			if accept != "" {
				req.Header.Set("Accept", accept)
			}
			srv.Handler().ServeHTTP(rec, req)

			if rec.Code != http.StatusOK {
				t.Fatalf("expected status 200, got %d", rec.Code)
			}
			contentType := rec.Header().Get("Content-Type")
			if contentType != "application/json; charset=utf-8" {
				t.Errorf("expected application/json; charset=utf-8, got %q", contentType)
			}
		})
	}
}

// stripBuildInfo removes the assay_build_info block. Its values depend on how
// the test binary was built, so the golden comparisons pin the counter and
// gauge output only; TestMetricsBuildInfoPrometheus checks the build block.
func stripBuildInfo(body string) string {
	var b strings.Builder
	for _, line := range strings.SplitAfter(body, "\n") {
		if strings.Contains(line, "assay_build_info") {
			continue
		}
		b.WriteString(line)
	}
	return b.String()
}

func TestMetricsPrometheusGolden(t *testing.T) {
	srv := NewServer(nil)

	// Populate counts out of order to ensure alphabetical sorting
	srv.Metrics.IncOutcome("pubnet", "undetermined")
	srv.Metrics.IncOutcome("pubnet", "complete")
	srv.Metrics.IncOutcome("pubnet", "complete")
	srv.Metrics.IncOutcome("pubnet", "not_found")
	srv.Metrics.IncOutcome("pubnet", "upstream_failure")

	// Include label value needing escaping: backslash, quotes, and newline
	srv.Metrics.IncSourceFailure("pubnet", "horizon")
	srv.Metrics.IncSourceFailure("pubnet", "custom\\source\"with\nescapes")

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics?format=prometheus", nil)
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}

	const expectedGolden = `# HELP assay_scan_outcomes_total Scan results per outcome class.
# TYPE assay_scan_outcomes_total counter
assay_scan_outcomes_total{network="pubnet",class="complete"} 2
assay_scan_outcomes_total{network="pubnet",class="not_found"} 1
assay_scan_outcomes_total{network="pubnet",class="undetermined"} 1
assay_scan_outcomes_total{network="pubnet",class="upstream_failure"} 1
# HELP assay_source_failures_total Scans whose report recorded that source as not having answered.
# TYPE assay_source_failures_total counter
assay_source_failures_total{network="pubnet",source="custom\\source\"with\nescapes"} 1
assay_source_failures_total{network="pubnet",source="horizon"} 1
# HELP assay_scheduler_last_start_age_seconds Seconds since the last scheduled observation started; -1 if none.
# TYPE assay_scheduler_last_start_age_seconds gauge
assay_scheduler_last_start_age_seconds -1
# HELP assay_scheduler_last_success_age_seconds Seconds since the last successful scheduled observation; -1 if none.
# TYPE assay_scheduler_last_success_age_seconds gauge
assay_scheduler_last_success_age_seconds -1
# HELP assay_scheduler_failures_total Failed scheduled observation scans.
# TYPE assay_scheduler_failures_total counter
assay_scheduler_failures_total 0
`

	body, err := io.ReadAll(rec.Body)
	if err != nil {
		t.Fatalf("failed to read response body: %v", err)
	}

	if got := stripBuildInfo(string(body)); got != expectedGolden {
		t.Errorf("unexpected Prometheus exposition output.\nGot:\n%s\nWant:\n%s", got, expectedGolden)
	}
}

func TestMetricsPrometheusEmpty(t *testing.T) {
	srv := NewServer(nil)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics?format=prometheus", nil)
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}

	const expectedEmpty = `# HELP assay_scan_outcomes_total Scan results per outcome class.
# TYPE assay_scan_outcomes_total counter
# HELP assay_source_failures_total Scans whose report recorded that source as not having answered.
# TYPE assay_source_failures_total counter
# HELP assay_scheduler_last_start_age_seconds Seconds since the last scheduled observation started; -1 if none.
# TYPE assay_scheduler_last_start_age_seconds gauge
assay_scheduler_last_start_age_seconds -1
# HELP assay_scheduler_last_success_age_seconds Seconds since the last successful scheduled observation; -1 if none.
# TYPE assay_scheduler_last_success_age_seconds gauge
assay_scheduler_last_success_age_seconds -1
# HELP assay_scheduler_failures_total Failed scheduled observation scans.
# TYPE assay_scheduler_failures_total counter
assay_scheduler_failures_total 0
`

	body := stripBuildInfo(rec.Body.String())
	if body != expectedEmpty {
		t.Errorf("unexpected empty Prometheus output.\nGot:\n%s\nWant:\n%s", body, expectedEmpty)
	}
}

func TestMetricsBuildInfoPrometheus(t *testing.T) {
	srv := NewServer(nil)

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics?format=prometheus", nil)
	srv.Handler().ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected status 200, got %d", rec.Code)
	}
	re := regexp.MustCompile(`^assay_build_info\{version="([^"]*)",commit="([^"]*)",network="([^"]*)"\} 1$`)
	var found []string
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		m := re.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		found = append(found, m[3])
		if m[1] != version.Report() {
			t.Errorf("build_info version = %q, want %q", m[1], version.Report())
		}
		if m[2] != version.Commit() {
			t.Errorf("build_info commit = %q, want %q", m[2], version.Commit())
		}
	}
	if len(found) != 1 || found[0] != "pubnet" {
		t.Fatalf("expected one assay_build_info series for network pubnet, got networks %v in:\n%s", found, rec.Body.String())
	}
}

func TestMetricsBuildInfoPrometheusForEachServedNetwork(t *testing.T) {
	srv := NewServer(nil)
	srv.Networks = map[horizon.Network]*scan.Scanner{
		horizon.PublicNet: scan.New(),
		horizon.TestNet:   scan.New(),
	}

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/metrics?format=prometheus", nil)
	srv.Handler().ServeHTTP(rec, req)

	re := regexp.MustCompile(`^assay_build_info\{version="[^"]*",commit="[^"]*",network="([^"]*)"\} 1$`)
	var networks []string
	for _, line := range strings.Split(rec.Body.String(), "\n") {
		if m := re.FindStringSubmatch(line); m != nil {
			networks = append(networks, m[1])
		}
	}
	if got, want := strings.Join(networks, ","), "pubnet,testnet"; got != want {
		t.Fatalf("build_info networks = %q, want %q in:\n%s", got, want, rec.Body.String())
	}
}
