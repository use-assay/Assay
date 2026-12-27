package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func freeLoopbackAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen 127.0.0.1:0: %v", err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func waitForHealthz(t *testing.T, baseURL string) {
	t.Helper()
	client := &http.Client{Timeout: 500 * time.Millisecond}
	deadline := time.Now().Add(3 * time.Second)
	for {
		resp, err := client.Get(baseURL + "/healthz")
		if err == nil {
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("server at %s did not answer /healthz in time", baseURL)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func fakeHorizonRoot(t *testing.T) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"network_passphrase":"Public Global Stellar Network ; September 2015"}`))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestServeRateLimiterFlagsDefaultOffAndLogLimits(t *testing.T) {
	t.Setenv("ASSAY_HORIZON_URL", "")
	hzURL := fakeHorizonRoot(t)
	addr := freeLoopbackAddr(t)
	var logBuf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logBuf, nil))

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- runServeContext(ctx, []string{"-addr", addr, "-network", "pubnet", "-horizon", hzURL}, log)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-errCh; err != nil {
			t.Errorf("runServeContext: %v", err)
		}
	})

	baseURL := "http://" + addr
	waitForHealthz(t, baseURL)

	// Default scan limiter is off: repeated requests to /api/v1/scan (with an
	// invalid asset so no network call is made) return 400, never 429.
	client := &http.Client{Timeout: 2 * time.Second}
	for i := 0; i < 15; i++ {
		resp, err := client.Get(baseURL + "/api/v1/scan?asset=native")
		if err != nil {
			t.Fatalf("request %d: %v", i+1, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Fatalf("request %d: status = %d, want 400 (default scan rate limiter must stay off)", i+1, resp.StatusCode)
		}
	}

	logged := logBuf.String()
	if !strings.Contains(logged, "scan_limit=off") {
		t.Errorf("startup log missing scan_limit=off:\n%s", logged)
	}
	if !strings.Contains(logged, `exposure_limit="1/s (burst 5)"`) {
		t.Errorf("startup log missing default exposure_limit:\n%s", logged)
	}
}

func TestServeScanAndExposureRateLimiterFlagsEnforce429AndRetryAfter(t *testing.T) {
	t.Setenv("ASSAY_HORIZON_URL", "")
	hzURL := fakeHorizonRoot(t)
	addr := freeLoopbackAddr(t)
	var logBuf bytes.Buffer
	log := slog.New(slog.NewTextHandler(&logBuf, nil))

	ctx, cancel := context.WithCancel(context.Background())
	errCh := make(chan error, 1)
	go func() {
		errCh <- runServeContext(ctx, []string{
			"-addr", addr,
			"-network", "pubnet",
			"-horizon", hzURL,
			"-scan-rate", "5",
			"-scan-burst", "10",
			"-exposure-rate", "2",
			"-exposure-burst", "2",
		}, log)
	}()
	t.Cleanup(func() {
		cancel()
		if err := <-errCh; err != nil {
			t.Errorf("runServeContext: %v", err)
		}
	})

	baseURL := "http://" + addr
	waitForHealthz(t, baseURL)

	logged := logBuf.String()
	if !strings.Contains(logged, `scan_limit="5/s (burst 10)"`) {
		t.Errorf("startup log missing configured scan_limit:\n%s", logged)
	}
	if !strings.Contains(logged, `exposure_limit="2/s (burst 2)"`) {
		t.Errorf("startup log missing configured exposure_limit:\n%s", logged)
	}

	client := &http.Client{Timeout: 2 * time.Second}
	sawScan429 := false
	for i := 0; i < 15; i++ {
		resp, err := client.Get(baseURL + "/api/v1/scan?asset=native")
		if err != nil {
			t.Fatalf("scan request %d: %v", i+1, err)
		}
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			sawScan429 = true
			if got := resp.Header.Get("Retry-After"); got == "" {
				t.Errorf("scan 429 response missing Retry-After header")
			}
			var errBody struct {
				Code string `json:"code"`
			}
			if err := json.Unmarshal(body, &errBody); err != nil || errBody.Code != "rate_limited" {
				t.Errorf("scan 429 body = %s, want code=rate_limited", string(body))
			}
			break
		}
	}
	if !sawScan429 {
		t.Fatal("expected /api/v1/scan to return 429 after exhausting burst of 10")
	}

	// Exposure limiter uses the configured burst of 2.
	sawExposure429 := false
	for i := 0; i < 5; i++ {
		resp, err := client.Get(baseURL + "/api/v1/exposure")
		if err != nil {
			t.Fatalf("exposure request %d: %v", i+1, err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode == http.StatusTooManyRequests {
			sawExposure429 = true
			if got := resp.Header.Get("Retry-After"); got == "" {
				t.Errorf("exposure 429 response missing Retry-After header")
			}
			break
		}
	}
	if !sawExposure429 {
		t.Fatal("expected /api/v1/exposure to return 429 after exhausting burst of 2")
	}
}

func TestServeRateLimiterEnvAndValidation(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	for _, tc := range []struct {
		name string
		args []string
		env  map[string]string
	}{
		{"negative scan-rate", []string{"-scan-rate", "-1"}, nil},
		{"scan-burst without scan-rate", []string{"-scan-burst", "5"}, nil},
		{"zero scan-burst with scan-rate", []string{"-scan-rate", "5", "-scan-burst", "0"}, nil},
		{"zero exposure-rate", []string{"-exposure-rate", "0"}, nil},
		{"negative exposure-rate", []string{"-exposure-rate", "-2"}, nil},
		{"zero exposure-burst", []string{"-exposure-burst", "0"}, nil},
		{"invalid ASSAY_EXPOSURE_RATE", nil, map[string]string{"ASSAY_EXPOSURE_RATE": "nope"}},
		{"invalid ASSAY_EXPOSURE_BURST", nil, map[string]string{"ASSAY_EXPOSURE_BURST": "nope"}},
		{"invalid ASSAY_SCAN_RATE", nil, map[string]string{"ASSAY_SCAN_RATE": "nope"}},
		{"ASSAY_SCAN_BURST without rate", nil, map[string]string{"ASSAY_SCAN_BURST": "5"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for k, v := range tc.env {
				t.Setenv(k, v)
			}
			err := runServeContext(context.Background(), tc.args, log)
			if err == nil {
				t.Fatalf("expected error for %v / %v", tc.args, tc.env)
			}
			if got := exitCodeForError(err); got != exitUsage {
				t.Errorf("exitCodeForError(%v) = %d, want %d", err, got, exitUsage)
			}
		})
	}
}
