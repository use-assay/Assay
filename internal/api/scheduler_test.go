package api_test

import (
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/use-assay/assay/internal/api"
)

type schedulerClock struct {
	now time.Time
}

func (c *schedulerClock) Now() time.Time { return c.now }

func newSchedulerServer(t *testing.T, clk *schedulerClock, interval time.Duration) (*api.Server, http.Handler) {
	t.Helper()
	stub := httptest.NewServer(newUpstreamStub())
	t.Cleanup(stub.Close)

	srv := api.NewServer(slog.New(slog.NewTextHandler(io.Discard, nil)))
	srv.Scanner.Horizon.BaseURL = stub.URL
	srv.Scanner.Expert.BaseURL = stub.URL
	srv.Scheduler = api.NewSchedulerState(interval)
	srv.Scheduler.Now = clk.Now
	// Build the prober with the same clock so /readyz ages match the
	// scheduler's.
	srv.Health = api.NewHealthProber(srv)
	srv.Health.Now = clk.Now
	srv.Health.CacheTTL = time.Minute
	return srv, srv.Handler()
}

func TestReadyzShowsSchedulerLastObservation(t *testing.T) {
	start := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	clk := &schedulerClock{now: start}
	srv, h := newSchedulerServer(t, clk, time.Hour)

	srv.Scheduler.RecordStart()
	clk.now = start.Add(2 * time.Second)
	srv.Scheduler.RecordSuccess()
	clk.now = start.Add(92 * time.Second)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("readyz status = %d, body: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Scheduler struct {
			Status           string     `json:"status"`
			LastStart        *time.Time `json:"last_start"`
			LastSuccess      *time.Time `json:"last_success"`
			LastStartAgeSecs int64      `json:"last_start_age_secs"`
			LastSuccessAge   int64      `json:"last_success_age_secs"`
			Failures         uint64     `json:"failures"`
		} `json:"scheduler"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode readyz: %v", err)
	}
	if body.Scheduler.Status != "ok" {
		t.Errorf("scheduler status = %q, want ok", body.Scheduler.Status)
	}
	if body.Scheduler.LastSuccess == nil || !body.Scheduler.LastSuccess.Equal(start.Add(2*time.Second)) {
		t.Errorf("last_success = %v, want %v", body.Scheduler.LastSuccess, start.Add(2*time.Second))
	}
	if body.Scheduler.LastSuccessAge != 90 {
		t.Errorf("last_success_age_secs = %d, want 90", body.Scheduler.LastSuccessAge)
	}
	if body.Scheduler.LastStartAgeSecs != 92 {
		t.Errorf("last_start_age_secs = %d, want 92", body.Scheduler.LastStartAgeSecs)
	}
}

func TestMetricsExposeSchedulerAgeAndFailures(t *testing.T) {
	start := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	clk := &schedulerClock{now: start}
	srv, h := newSchedulerServer(t, clk, time.Hour)

	srv.Scheduler.RecordStart()
	clk.now = start.Add(time.Second)
	srv.Scheduler.RecordSuccess()
	srv.Scheduler.RecordFailure(errors.New("boom"))
	clk.now = start.Add(60 * time.Second)

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("metrics status = %d", rec.Code)
	}
	var body struct {
		LastStartAge   int64  `json:"scheduler_last_start_age_seconds"`
		LastSuccessAge int64  `json:"scheduler_last_success_age_seconds"`
		Failures       uint64 `json:"scheduler_failures"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode metrics: %v", err)
	}
	if body.LastStartAge != 60 {
		t.Errorf("scheduler_last_start_age_seconds = %d, want 60", body.LastStartAge)
	}
	if body.LastSuccessAge != 59 {
		t.Errorf("scheduler_last_success_age_seconds = %d, want 59", body.LastSuccessAge)
	}
	if body.Failures != 1 {
		t.Errorf("scheduler_failures = %d, want 1", body.Failures)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics?format=prometheus", nil))
	prom := rec.Body.String()
	for _, want := range []string{
		"assay_scheduler_last_start_age_seconds 60",
		"assay_scheduler_last_success_age_seconds 59",
		"assay_scheduler_failures_total 1",
	} {
		if !strings.Contains(prom, want) {
			t.Errorf("Prometheus output missing %q:\n%s", want, prom)
		}
	}
}

func TestSchedulerAgeGrowsAfterSchedulerStops(t *testing.T) {
	start := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	clk := &schedulerClock{now: start}
	srv, h := newSchedulerServer(t, clk, 6*time.Hour)

	srv.Scheduler.RecordStart()
	srv.Scheduler.RecordSuccess()

	readAge := func() int64 {
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
		var body struct {
			Age int64 `json:"scheduler_last_success_age_seconds"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("decode metrics: %v", err)
		}
		return body.Age
	}

	clk.now = start.Add(10 * time.Second)
	first := readAge()
	clk.now = start.Add(70 * time.Second)
	second := readAge()
	if second <= first {
		t.Fatalf("age did not grow after the scheduler stopped: first=%d second=%d", first, second)
	}
	if second != 70 {
		t.Errorf("age = %d, want 70", second)
	}
}

func TestSchedulerNotConfiguredByDefault(t *testing.T) {
	start := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	clk := &schedulerClock{now: start}
	srv, _ := newSchedulerServer(t, clk, time.Hour)
	srv.Scheduler = nil
	srv.Health.Scheduler = nil
	// Rebuild with default (unconfigured) scheduler state.
	srv2 := api.NewServer(nil)
	srv2.Scanner.Horizon.BaseURL = srv.Scanner.Horizon.BaseURL
	srv2.Scanner.Expert.BaseURL = srv.Scanner.Expert.BaseURL
	srv2.Health = api.NewHealthProber(srv2)
	srv2.Health.Now = clk.Now
	h := srv2.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/readyz", nil))
	var ready struct {
		Scheduler struct {
			Status         string `json:"status"`
			LastSuccessAge int64  `json:"last_success_age_secs"`
		} `json:"scheduler"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &ready); err != nil {
		t.Fatalf("decode readyz: %v", err)
	}
	if ready.Scheduler.Status != "not_configured" {
		t.Errorf("scheduler status = %q, want not_configured", ready.Scheduler.Status)
	}
	if ready.Scheduler.LastSuccessAge != -1 {
		t.Errorf("last_success_age_secs = %d, want -1", ready.Scheduler.LastSuccessAge)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/metrics", nil))
	var metrics struct {
		LastSuccessAge int64 `json:"scheduler_last_success_age_seconds"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &metrics); err != nil {
		t.Fatalf("decode metrics: %v", err)
	}
	if metrics.LastSuccessAge != -1 {
		t.Errorf("scheduler_last_success_age_seconds = %d, want -1", metrics.LastSuccessAge)
	}
}
