package scan_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/mechanics"
	"github.com/use-assay/assay/internal/scan"
)

// TestTestnetScanMarksReputationNotApplicable verifies that a testnet scan with
// no home_domain does not call mainnet-only StellarExpert endpoints, marks all
// three reputation sources not_applicable with reasons, and produces a
// determined report (#743).
func TestTestnetScanMarksReputationNotApplicable(t *testing.T) {
	const issuer = "GDVIRAE67YJ23MLZ324SWENX44Q5MYWEY2Z5K36OUEUAGNBWFDWCB2FF"

	hz := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/":
			_, _ = w.Write([]byte(`{"network_passphrase":"Test SDF Network ; September 2015"}`))
		case "/assets":
			_, _ = w.Write([]byte(`{"_embedded":{"records":[{"asset_type":"credit_alphanum4","asset_code":"ZZZ","asset_issuer":"` + issuer + `","flags":{"auth_required":false,"auth_revocable":false,"auth_immutable":false,"auth_clawback_enabled":false}}]}}`))
		case "/accounts/" + issuer:
			_, _ = w.Write([]byte(`{"account_id":"` + issuer + `","flags":{"auth_required":false,"auth_revocable":false,"auth_immutable":false,"auth_clawback_enabled":false},"thresholds":{"low_threshold":0,"med_threshold":0,"high_threshold":0},"signers":[]}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(hz.Close)

	var expertHits atomic.Int32
	expert := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		expertHits.Add(1)
		http.Error(w, "should not be called on testnet", http.StatusInternalServerError)
	}))
	t.Cleanup(expert.Close)

	sc := scan.NewWithOptions(scan.DefaultOptions())
	sc.Horizon = horizon.New(hz.URL)
	sc.Expert.BaseURL = expert.URL
	sc.Network = horizon.TestNet
	sc.SACAdminRPC = hz.URL

	rep, err := sc.Scan(context.Background(), mustParse(t, "ZZZ-"+issuer))
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	if n := expertHits.Load(); n != 0 {
		t.Fatalf("StellarExpert was called %d time(s) on testnet, want 0", n)
	}
	if rep.Undetermined {
		t.Fatalf("rep.Undetermined = true (checks=%v), want false on testnet", rep.UndeterminedChecks)
	}
	if rep.State != mechanics.StateValid {
		t.Fatalf("rep.State = %q, want %q", rep.State, mechanics.StateValid)
	}

	naCount := 0
	for _, src := range rep.Sources {
		if src.Outcome == "not_applicable" {
			naCount++
			if src.Reason == "" {
				t.Errorf("source %s has empty reason", src.Source)
			}
		}
	}
	if naCount != 3 {
		t.Fatalf("got %d not_applicable sources, want 3: %+v", naCount, rep.Sources)
	}
}
