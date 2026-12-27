package scan_test

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/mechanics"
	"github.com/use-assay/assay/internal/replay"
	"github.com/use-assay/assay/internal/scan"
)

// testnetReplayDir is a recording of a live testnet scan of Circle's testnet
// USDC, made with `assay scan -network testnet -record` (#752). See
// testdata/testnet/README.md.
const (
	testnetReplayDir   = "testdata/testnet/replay"
	testnetReplayAsset = "USDC-GBBD47IF6LWK7P7MDEVSCWR7DPUWV3NY3DTQEVFL4NAT4AQH3ZLLFLA5"
)

// TestTestnetReplayScan runs a full scan against recorded testnet responses,
// with no network access: every client the scanner owns is served by the
// replayer, which fails any request it has no recording for. The scanner is
// built the way the CLI builds it, from ASSAY_HORIZON_URL, so if network
// selection regressed to pubnet the scan would ask horizon.stellar.org for
// something that was never recorded and fail here.
func TestTestnetReplayScan(t *testing.T) {
	rp, err := replay.NewReplayer(testnetReplayDir)
	if err != nil {
		t.Fatalf("open recording: %v", err)
	}
	t.Setenv("ASSAY_HORIZON_URL", horizon.DefaultTestnetURL)
	t.Setenv("ASSAY_SAC_ADMIN_RPC_URL", "")
	t.Setenv("ASSAY_STELLAREXPERT_URL", "")

	sc := scan.NewWithOptions(scan.DefaultOptions())
	sc.SkipNetworkCheck = true
	served := &hostCounter{next: rp, hits: map[string]int{}}
	for _, c := range []*http.Client{sc.Horizon.HTTP, sc.Toml.HTTP, sc.Expert.HTTP, sc.Lists.HTTP, sc.RPC} {
		c.Transport = served
	}

	rep, err := sc.Scan(context.Background(), mustParse(t, testnetReplayAsset))
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}

	if rep.Network != horizon.TestNet {
		t.Fatalf("report network = %q, want %q", rep.Network, horizon.TestNet)
	}
	if rep.Severity != mechanics.Medium || rep.Base != mechanics.Medium || rep.Escalated {
		t.Fatalf("severity = %s (base %s, escalated %t), want medium from auth_revocable",
			rep.Severity, rep.Base, rep.Escalated)
	}
	if want := mechanics.MechAuthRevocable | mechanics.MechDomainUnverified; rep.Mechanics != want {
		t.Fatalf("mechanics = %v, want %v", rep.Mechanics, want)
	}
	if rep.Undetermined {
		t.Fatalf("report is undetermined (%v); the recording should answer every source", rep.UndeterminedChecks)
	}

	// Every fetched source is a testnet endpoint (or the issuer's own
	// domain); none is a pubnet one.
	sawSACAdmin := false
	for _, ev := range rep.Evidence {
		if ev.URL == "" {
			continue
		}
		u, err := url.Parse(ev.URL)
		if err != nil {
			t.Fatalf("evidence %s has a bad URL %q: %v", ev.Source, ev.URL, err)
		}
		switch u.Host {
		case "horizon-testnet.stellar.org", "centre.io":
		case "soroban-testnet.stellar.org":
			sawSACAdmin = true
		default:
			t.Errorf("evidence %s came from %s, which is not a testnet source", ev.Source, u.Host)
		}
	}
	// The SAC admin read must go through the scanner's own RPC client, or a
	// -replay run would quietly reach the live network for it.
	if served.count("soroban-testnet.stellar.org") == 0 {
		t.Error("the SAC admin read bypassed the scanner's RPC client")
	}
	if !sawSACAdmin {
		t.Error("no SAC admin evidence from soroban-testnet; the testnet RPC read did not run")
	}
	for _, f := range rep.Findings {
		if f.Check == "capability" && !strings.Contains(f.Reasoning, "is administered by") {
			t.Errorf("capability finding does not name the SAC admin read from the recording: %s", f.Reasoning)
		}
	}
}

// hostCounter passes requests to next and counts them by host.
type hostCounter struct {
	next http.RoundTripper
	mu   sync.Mutex
	hits map[string]int
}

func (h *hostCounter) RoundTrip(req *http.Request) (*http.Response, error) {
	h.mu.Lock()
	h.hits[req.URL.Host]++
	h.mu.Unlock()
	resp, err := h.next.RoundTrip(req)
	if err != nil {
		return nil, fmt.Errorf("replay %s: %w", req.URL, err)
	}
	return resp, nil
}

func (h *hostCounter) count(host string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.hits[host]
}
