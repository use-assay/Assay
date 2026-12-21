package horizon_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/use-assay/assay/internal/horizon"
)

const testIssuer = "GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA"

func TestRetryAfterSecondsSucceeds(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"history_latest_ledger":100}`))
			return
		}
		if attempts.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(horizonAssets("AQUA", testIssuer)))
	}))
	t.Cleanup(srv.Close)

	c := horizon.New(srv.URL)
	start := time.Now()
	stat, err := c.Asset(context.Background(), "AQUA", testIssuer)
	elapsed := time.Since(start)
	if err != nil {
		t.Fatalf("Asset: %v", err)
	}
	if stat.AssetCode != "AQUA" {
		t.Fatalf("AssetCode = %q, want AQUA", stat.AssetCode)
	}
	if got := attempts.Load(); got != 2 {
		t.Fatalf("attempts = %d, want 2", got)
	}
	if elapsed < 900*time.Millisecond {
		t.Fatalf("elapsed = %s, want >= 900ms for Retry-After: 1", elapsed)
	}
}

func TestRetryAfterHTTPDateSucceeds(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"history_latest_ledger":100}`))
			return
		}
		if attempts.Add(1) == 1 {
			// RFC 1123 HTTP-date one second in the future.
			retryAt := time.Now().UTC().Add(1 * time.Second).Format(http.TimeFormat)
			w.Header().Set("Retry-After", retryAt)
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(horizonAssets("AQUA", testIssuer)))
	}))
	t.Cleanup(srv.Close)

	c := horizon.New(srv.URL)
	stat, err := c.Asset(context.Background(), "AQUA", testIssuer)
	if err != nil {
		t.Fatalf("Asset: %v", err)
	}
	if stat.AssetCode != "AQUA" {
		t.Fatalf("AssetCode = %q, want AQUA", stat.AssetCode)
	}
	if got := attempts.Load(); got != 2 {
		t.Fatalf("attempts = %d, want 2", got)
	}
}

func TestRetryAfterMissingHeaderRetriesOnce(t *testing.T) {
	t.Run("succeeds on retry", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/" {
				w.WriteHeader(http.StatusOK)
				_, _ = w.Write([]byte(`{"history_latest_ledger":100}`))
				return
			}
			if attempts.Add(1) == 1 {
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(horizonAssets("AQUA", testIssuer)))
		}))
		t.Cleanup(srv.Close)

		c := horizon.New(srv.URL)
		stat, err := c.Asset(context.Background(), "AQUA", testIssuer)
		if err != nil {
			t.Fatalf("Asset: %v", err)
		}
		if stat.AssetCode != "AQUA" {
			t.Fatalf("AssetCode = %q, want AQUA", stat.AssetCode)
		}
		if got := attempts.Load(); got != 2 {
			t.Fatalf("attempts = %d, want 2", got)
		}
	})

	t.Run("fails with ErrRateLimited when retry also returns 429", func(t *testing.T) {
		var attempts atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			attempts.Add(1)
			w.WriteHeader(http.StatusTooManyRequests)
		}))
		t.Cleanup(srv.Close)

		c := horizon.New(srv.URL)
		_, err := c.Asset(context.Background(), "AQUA", testIssuer)
		if !errors.Is(err, horizon.ErrRateLimited) {
			t.Fatalf("err = %v, want ErrRateLimited", err)
		}
		if got := attempts.Load(); got != 2 {
			t.Fatalf("attempts = %d, want 2", got)
		}
	})
}

func TestRetryAfterExceedsBudgetFailsFast(t *testing.T) {
	var attempts atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		attempts.Add(1)
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	t.Cleanup(srv.Close)

	c := horizon.New(srv.URL)
	c.MaxRetryAfter = 2 * time.Second

	start := time.Now()
	_, err := c.Asset(context.Background(), "AQUA", testIssuer)
	elapsed := time.Since(start)

	if !errors.Is(err, horizon.ErrRateLimited) {
		t.Fatalf("err = %v, want ErrRateLimited", err)
	}
	if !strings.Contains(err.Error(), "2s") || !strings.Contains(err.Error(), "budget") {
		t.Fatalf("err = %q, want message naming the budget limit", err)
	}
	if got := attempts.Load(); got != 1 {
		t.Fatalf("attempts = %d, want 1 (fail fast without retry)", got)
	}
	if elapsed > 500*time.Millisecond {
		t.Fatalf("elapsed = %s, want fast failure without sleeping", elapsed)
	}
}

func TestRetryAfterRespectsContextCancellation(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "4")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	t.Cleanup(srv.Close)

	c := horizon.New(srv.URL)
	c.MaxRetryAfter = 5 * time.Second

	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		time.Sleep(100 * time.Millisecond)
		cancel()
	}()

	start := time.Now()
	_, err := c.Asset(ctx, "AQUA", testIssuer)
	elapsed := time.Since(start)

	if !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if elapsed > 1*time.Second {
		t.Fatalf("elapsed = %s, want prompt return on cancellation", elapsed)
	}
}

func TestRetryAfterOverBudgetFailsOverToNextEndpoint(t *testing.T) {
	srv1 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Retry-After", "120")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	t.Cleanup(srv1.Close)

	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte(`{"history_latest_ledger":100}`))
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(horizonAssets("AQUA", testIssuer)))
	}))
	t.Cleanup(srv2.Close)

	c := horizon.NewWithBaseURLs([]string{srv1.URL, srv2.URL})
	stat, err := c.Asset(context.Background(), "AQUA", testIssuer)
	if err != nil {
		t.Fatalf("Asset: %v", err)
	}
	if stat.AssetCode != "AQUA" {
		t.Fatalf("AssetCode = %q, want AQUA", stat.AssetCode)
	}
	if c.LastURL != srv2.URL {
		t.Fatalf("LastURL = %q, want %q", c.LastURL, srv2.URL)
	}
}
