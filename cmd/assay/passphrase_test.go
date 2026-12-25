package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/scan"
)

func fakeCLISources(t *testing.T, passphrase horizon.Network) (*httptest.Server, *httptest.Server, *atomic.Int32) {
	t.Helper()
	var rootHits atomic.Int32
	hz := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Latest-Ledger", "55678123")
		switch r.URL.Path {
		case "/":
			rootHits.Add(1)
			_, _ = fmt.Fprintf(w, `{"network_passphrase":%q}`, passphrase)
		case "/assets":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"_embedded": map[string]any{
					"records": []map[string]any{{
						"asset_type":   "credit_alphanum4",
						"asset_code":   "USDC",
						"asset_issuer": rrIssuer,
						"flags":        horizonFlagsStub,
					}},
				},
			})
		case "/accounts/" + rrIssuer:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"account_id":  rrIssuer,
				"home_domain": "",
				"flags":       horizonFlagsStub,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	expert := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(hz.Close)
	t.Cleanup(expert.Close)
	return hz, expert, &rootHits
}

func TestScanSkipNetworkCheckFlag(t *testing.T) {
	hz, expert, rootHits := fakeCLISources(t, horizon.TestNet)
	t.Setenv("ASSAY_HORIZON_URL", hz.URL)
	t.Setenv("ASSAY_STELLAREXPERT_URL", expert.URL)

	var stdout, stderr bytes.Buffer
	d := commandDeps{
		stdout:  &stdout,
		stderr:  &stderr,
		scanner: newScanner,
	}
	err := runWith([]string{"scan", "-network", "pubnet", "-skip-network-check", "-horizon", hz.URL, "USDC-" + rrIssuer}, d)
	if err != nil {
		t.Fatalf("scan -skip-network-check failed: %v", err)
	}
	if n := rootHits.Load(); n != 0 {
		t.Errorf("Horizon root hits = %d, want 0", n)
	}
	if !strings.Contains(stderr.String(), "warning") || !strings.Contains(stderr.String(), "skip-network-check") {
		t.Errorf("stderr %q does not warn about -skip-network-check", stderr.String())
	}
}

func TestScanFailsOnPassphraseMismatch(t *testing.T) {
	hz, expert, rootHits := fakeCLISources(t, horizon.TestNet)
	t.Setenv("ASSAY_HORIZON_URL", hz.URL)
	t.Setenv("ASSAY_STELLAREXPERT_URL", expert.URL)

	var stdout, stderr bytes.Buffer
	d := commandDeps{
		stdout:  &stdout,
		stderr:  &stderr,
		scanner: newScanner,
	}
	err := runWith([]string{"scan", "-network", "pubnet", "-horizon", hz.URL, "USDC-" + rrIssuer}, d)
	if !errors.Is(err, horizon.ErrNetworkPassphraseMismatch) {
		t.Fatalf("err = %v, want ErrNetworkPassphraseMismatch", err)
	}
	if !strings.Contains(err.Error(), string(horizon.PublicNet)) || !strings.Contains(err.Error(), string(horizon.TestNet)) {
		t.Errorf("error %q does not name both passphrases", err.Error())
	}
	if n := rootHits.Load(); n != 1 {
		t.Errorf("root hits = %d, want 1", n)
	}
}

func TestServeFailsFastOnPassphraseMismatch(t *testing.T) {
	t.Setenv("ASSAY_HORIZON_URL", "")
	hz, _, rootHits := fakeCLISources(t, horizon.TestNet)
	err := runServeContext(context.Background(), []string{
		"-network", "pubnet=" + hz.URL,
		"-addr", "127.0.0.1:0",
	}, quietLog())
	if !errors.Is(err, horizon.ErrNetworkPassphraseMismatch) {
		t.Fatalf("serve err = %v, want ErrNetworkPassphraseMismatch", err)
	}
	if n := rootHits.Load(); n != 1 {
		t.Errorf("root hits = %d, want 1", n)
	}
}

func TestScanReplaySkipsPassphraseCheckAutomatically(t *testing.T) {
	d := declareNetwork(commandDeps{stdout: io.Discard, stderr: io.Discard, scanner: newScanner}, horizon.PublicNet)
	// Reuse the committed e2e replay directory, which has no "/" recording.
	_, _, sc, err := scanFuncForRecording(nil, scan.DefaultOptions(), d, "", e2eReplayDir)
	if err != nil {
		t.Fatalf("scanFuncForRecording: %v", err)
	}
	if !sc.SkipNetworkCheck {
		t.Fatal("expected SkipNetworkCheck=true in replay mode without passing -skip-network-check")
	}
}
