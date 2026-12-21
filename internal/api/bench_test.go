package api_test

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// BenchmarkScanHandler exercises the full /api/v1/scan handler over the
// golden fixture stubs (no network), including JSON encoding and headers.
func BenchmarkScanHandler(b *testing.B) {
	h := goldenScanHandler(b)
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		rec := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/api/v1/scan?asset="+goldenAsset, nil)
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			b.Fatalf("status = %d, body = %s", rec.Code, rec.Body.String())
		}
	}
}
