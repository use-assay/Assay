package api

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/use-assay/assay/internal/attest"
)

func TestAttestErrorKind(t *testing.T) {
	tests := []struct {
		name string
		err  error
		want string
	}{
		{name: "undetermined", err: attest.ErrUndetermined, want: "undetermined"},
		{name: "unevaluated", err: attest.ErrUnevaluated, want: "unevaluated"},
		{name: "stale", err: attest.ErrStale, want: "stale"},
		{name: "inconsistent", err: attest.ErrInconsistent, want: "inconsistent"},
		{name: "partial check set", err: attest.ErrPartialCheckSet, want: "partial_check_set"},
		{name: "unknown", err: errors.New("unknown"), want: "scan_failed"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := attestErrorKind(tt.err); got != tt.want {
				t.Fatalf("attestErrorKind(%v) = %q, want %q", tt.err, got, tt.want)
			}
		})
	}
}

func TestRequestIDStablePerRequestAndInLog(t *testing.T) {
	var logs bytes.Buffer
	s := &Server{
		Log: slog.New(slog.NewTextHandler(&logs, nil)),
	}
	handler := s.withObservability(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := RequestID(r.Context())
		if id == "" {
			t.Error("RequestID returned empty inside observability middleware")
		}
		s.loggerFrom(r.Context()).Info("test request", "request_id_check", id)
		w.WriteHeader(http.StatusNoContent)
	}))

	rec := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/test", nil)
	req.Header.Set(requestIDHeader, "corr-test-123")
	handler.ServeHTTP(rec, req)
	if got := rec.Header().Get(requestIDHeader); got != "corr-test-123" {
		t.Fatalf("response request ID = %q, want corr-test-123", got)
	}
	if !strings.Contains(logs.String(), "request_id=corr-test-123") {
		t.Fatalf("log line %q does not contain request ID", logs.String())
	}
	if got := s.withObservability(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = RequestID(r.Context())
		w.WriteHeader(http.StatusNoContent)
	})); got == nil {
		t.Fatal("withObservability returned nil")
	}

	if got := RequestID(context.Background()); got != "" {
		t.Fatalf("RequestID outside request context = %q, want empty", got)
	}
}
