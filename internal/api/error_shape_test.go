package api

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// assertErrorBody fails unless the response is a JSON error with the documented
// shape: an application/json content type, a non-empty message and a code from
// the OpenAPI enum. Clients branch on code, so a plain-text body breaks them.
func assertErrorBody(t *testing.T, rec *httptest.ResponseRecorder, wantStatus int, wantCode string) errorBody {
	t.Helper()
	if rec.Code != wantStatus {
		t.Fatalf("status = %d, want %d; body %q", rec.Code, wantStatus, rec.Body.String())
	}
	if ct := rec.Header().Get("Content-Type"); !strings.HasPrefix(ct, "application/json") {
		t.Fatalf("Content-Type = %q, want application/json; body %q", ct, rec.Body.String())
	}
	var body errorBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("body is not JSON: %v; body %q", err, rec.Body.String())
	}
	if body.Error == "" || body.Code != wantCode {
		t.Fatalf("body = %+v, want a message and code %q", body, wantCode)
	}
	return body
}

// TestEveryAPIFailureIsStructured walks the failures a client can provoke
// without a working upstream and requires the same JSON error shape from each.
func TestEveryAPIFailureIsStructured(t *testing.T) {
	handler := NewServer(nil).Handler()

	cases := []struct {
		name   string
		method string
		target string
		status int
		code   string
	}{
		{"unknown route", http.MethodGet, "/api/v1/nope", http.StatusNotFound, codeNotFound},
		{"unknown version", http.MethodGet, "/api/v9/scan", http.StatusNotFound, codeNotFound},
		{"wrong method on scan", http.MethodPost, "/api/v1/scan?asset=x", http.StatusMethodNotAllowed, codeMethodNotAllowed},
		{"wrong method on meta", http.MethodDelete, "/api/v1/meta", http.StatusMethodNotAllowed, codeMethodNotAllowed},
		{"missing asset", http.MethodGet, "/api/v1/scan", http.StatusBadRequest, codeMissingParam},
		{"oversize asset", http.MethodGet, "/api/v1/scan?asset=" + strings.Repeat("A", 1<<20), http.StatusBadRequest, codeInvalidAsset},
		{"oversize holder", http.MethodGet, "/api/v1/scan?asset=USDC-GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN&holder=" + strings.Repeat("G", 1<<20), http.StatusBadRequest, codeInvalidHolder},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, httptest.NewRequest(tc.method, tc.target, nil))
			assertErrorBody(t, rec, tc.status, tc.code)
		})
	}
}

// TestHandlerPanicIsStructured forces a panic below the middleware chain and
// checks the caller gets a 500 JSON body that carries the request id, matching
// the X-Request-Id header, instead of a dropped connection.
func TestHandlerPanicIsStructured(t *testing.T) {
	s := NewServer(nil)
	h := s.withObservability(s.withRecover(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		panic("boom")
	})))

	req := httptest.NewRequest(http.MethodGet, "/api/v1/scan", nil)
	req.Header.Set(requestIDHeader, "req-805")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	body := assertErrorBody(t, rec, http.StatusInternalServerError, codeInternal)
	if body.RequestID != "req-805" || rec.Header().Get(requestIDHeader) != "req-805" {
		t.Fatalf("request id: body %q, header %q, want req-805 in both", body.RequestID, rec.Header().Get(requestIDHeader))
	}
	if strings.Contains(rec.Body.String(), "boom") {
		t.Fatalf("panic value leaked to the client: %s", rec.Body.String())
	}
}

// TestPanicAfterWriteAbortsConnection checks that a panic after the response
// began is not papered over with a second body.
func TestPanicAfterWriteAbortsConnection(t *testing.T) {
	s := NewServer(nil)
	h := s.withRecover(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("partial"))
		panic("late")
	}))
	defer func() {
		rec := recover()
		if err, ok := rec.(error); !ok || !errors.Is(err, http.ErrAbortHandler) {
			t.Fatalf("recovered %v, want http.ErrAbortHandler", rec)
		}
	}()
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(http.MethodGet, "/", nil))
}
