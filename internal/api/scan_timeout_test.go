package api_test

import (
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/use-assay/assay/internal/api"
)

// TestScanTimeoutBoundsTheScanRequest checks that Server.ScanTimeout, set by
// assay serve -scan-timeout, is the deadline a scan request runs under
// (#757). Horizon never answers, so only the deadline can end the request.
func TestScanTimeoutBoundsTheScanRequest(t *testing.T) {
	release := make(chan struct{})
	hang := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-release:
		}
	}))
	t.Cleanup(func() {
		close(release)
		hang.Close()
	})

	srv := api.NewServer(slog.New(slog.NewTextHandler(io.Discard, nil)))
	srv.Scanner.Horizon.BaseURL = hang.URL
	srv.ScanTimeout = 200 * time.Millisecond

	for _, path := range []string{"/api/v1/scan", "/api/v1/attestation"} {
		t.Run(path, func(t *testing.T) {
			start := time.Now()
			rec := httptest.NewRecorder()
			srv.Handler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet,
				path+"?asset=USDC-GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN", nil))
			elapsed := time.Since(start)

			if rec.Code == http.StatusOK {
				t.Fatalf("status = 200 from a Horizon that never answered: %s", rec.Body.String())
			}
			// The scanner gives up on a silent Horizon after about 6s on its
			// own, so the bound sits well below that: only the configured
			// 200ms deadline ends the request this early.
			if elapsed > 3*time.Second {
				t.Fatalf("request took %s; the 200ms scan timeout was not applied", elapsed)
			}
		})
	}
}
