package scan_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/use-assay/assay/internal/horizon"
)

func countedHorizonServer(t *testing.T, passphrase horizon.Network) (*httptest.Server, *atomic.Int32, *atomic.Int32) {
	t.Helper()
	var rootHits, dataHits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		// Set Latest-Ledger so horizon.Client does not trigger LatestLedger() fallback to GET /.
		w.Header().Set("Latest-Ledger", "55678123")
		switch r.URL.Path {
		case "/":
			rootHits.Add(1)
			_, _ = fmt.Fprintf(w, `{"network_passphrase":%q}`, passphrase)
		case "/assets":
			dataHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"_embedded": map[string]any{
					"records": []map[string]any{{
						"asset_type":   "credit_alphanum4",
						"asset_code":   "USDC",
						"asset_issuer": scanIssuer,
						"flags":        horizonFlagsStub,
					}},
				},
			})
		case "/accounts/" + scanIssuer:
			dataHits.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"account_id":  scanIssuer,
				"home_domain": "",
				"flags":       horizonFlagsStub,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, &rootHits, &dataHits
}

func TestPassphraseCheckRunsOncePerStartup(t *testing.T) {
	hz, rootHits, _ := countedHorizonServer(t, horizon.PublicNet)
	sc := networkFixture(t, hz.URL, horizon.PublicNet)
	asset := mustParse(t, "USDC-"+scanIssuer)

	if _, err := sc.Subject(context.Background(), asset); err != nil {
		t.Fatalf("first Subject: %v", err)
	}
	if _, err := sc.Subject(context.Background(), asset); err != nil {
		t.Fatalf("second Subject: %v", err)
	}
	if n := rootHits.Load(); n != 1 {
		t.Fatalf("GET / hits across 2 scans = %d, want 1", n)
	}
}

func TestPassphraseMismatchFailsBeforeAssetFetch(t *testing.T) {
	for _, tc := range []struct {
		name     string
		declared horizon.Network
		served   horizon.Network
	}{
		{"pubnet declared, testnet served", horizon.PublicNet, horizon.TestNet},
		{"testnet declared, pubnet served", horizon.TestNet, horizon.PublicNet},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hz, rootHits, dataHits := countedHorizonServer(t, tc.served)
			sc := networkFixture(t, hz.URL, tc.declared)
			_, err := sc.Subject(context.Background(), mustParse(t, "USDC-"+scanIssuer))
			if !errors.Is(err, horizon.ErrNetworkPassphraseMismatch) {
				t.Fatalf("err = %v, want ErrNetworkPassphraseMismatch", err)
			}
			msg := err.Error()
			if !strings.Contains(msg, string(tc.declared)) || !strings.Contains(msg, string(tc.served)) {
				t.Errorf("error %q must name both %q and %q", msg, tc.declared, tc.served)
			}
			if rootHits.Load() != 1 {
				t.Errorf("root hits = %d, want 1", rootHits.Load())
			}
			if dataHits.Load() != 0 {
				t.Errorf("data hits = %d, want 0 (must fail before fetching assets/accounts)", dataHits.Load())
			}
		})
	}
}

func TestSkipNetworkCheckSkipsRootFetch(t *testing.T) {
	hz, rootHits, dataHits := countedHorizonServer(t, horizon.TestNet)
	sc := networkFixture(t, hz.URL, horizon.PublicNet)
	sc.SkipNetworkCheck = true
	sc.SACAdminRPC = ""

	if _, err := sc.Subject(context.Background(), mustParse(t, "USDC-"+scanIssuer)); err != nil {
		t.Fatalf("Subject with SkipNetworkCheck: %v", err)
	}
	if n := rootHits.Load(); n != 0 {
		t.Errorf("root hits = %d, want 0 when SkipNetworkCheck is true", n)
	}
	if n := dataHits.Load(); n == 0 {
		t.Errorf("expected asset/account fetches to run, got 0")
	}
}
