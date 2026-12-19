package api_test

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/use-assay/assay/internal/api"
)

func TestScanLimiterReturns429WithRetryAfter(t *testing.T) {
	srv := api.NewServer(slog.New(slog.NewTextHandler(io.Discard, nil)))
	srv.ScanLimiter = api.NewRateLimiter(10, 5)
	h := srv.Handler()

	for i := 0; i < 10; i++ {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/scan?asset=native", nil)
		req.RemoteAddr = "203.0.113.9:12345"
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("burst request %d: status = %d, want 400", i+1, rec.Code)
		}
	}

	req := httptest.NewRequest(http.MethodGet, "/api/v1/scan?asset=native", nil)
	req.RemoteAddr = "203.0.113.9:12345"
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("11th request: status = %d, want 429; body=%s", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Retry-After"); got == "" {
		t.Fatal("429 response missing Retry-After header")
	}
	var body struct {
		Error string `json:"error"`
		Code  string `json:"code"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode 429 body: %v", err)
	}
	if body.Code != "rate_limited" {
		t.Errorf("code = %q, want rate_limited", body.Code)
	}

	// A different client keeps its own bucket.
	otherReq := httptest.NewRequest(http.MethodGet, "/api/v1/scan?asset=native", nil)
	otherReq.RemoteAddr = "203.0.113.10:12345"
	otherRec := httptest.NewRecorder()
	h.ServeHTTP(otherRec, otherReq)
	if otherRec.Code != http.StatusBadRequest {
		t.Fatalf("distinct client status = %d, want 400", otherRec.Code)
	}
}
