package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/use-assay/assay/internal/api"
	historystore "github.com/use-assay/assay/internal/history"
	horizonpkg "github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/mechanics"
	"github.com/use-assay/assay/internal/scan"
	"github.com/use-assay/assay/internal/sep1"
)

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// TestScheduledScanPublishesTransition verifies that a transition found by
// scanAll (the scheduled observation path) reaches a connected SSE client
// (#728).
func TestScheduledScanPublishesTransition(t *testing.T) {
	var clawback atomic.Bool
	horizon := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"history_latest_ledger": 123,
				"network_passphrase":    "Public Global Stellar Network ; September 2015",
			})
		case "/assets":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"_embedded": map[string]any{
					"records": []map[string]any{{
						"asset_type":   "credit_alphanum4",
						"asset_code":   "USDC",
						"asset_issuer": rrIssuer,
						"flags": map[string]bool{
							"auth_required":         false,
							"auth_revocable":        clawback.Load(),
							"auth_immutable":        false,
							"auth_clawback_enabled": clawback.Load(),
						},
					}},
				},
			})
		case "/accounts/" + rrIssuer:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"account_id":  rrIssuer,
				"home_domain": "example.com",
				"flags": map[string]bool{
					"auth_required":         false,
					"auth_revocable":        clawback.Load(),
					"auth_immutable":        false,
					"auth_clawback_enabled": clawback.Load(),
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(horizon.Close)

	expert := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/explorer/directory/" + rrIssuer:
			_, _ = w.Write([]byte(`{"address":"` + rrIssuer + `","name":"USD Coin","domain":"example.com","tags":["anchor"]}`))
		case "/explorer/directory/blocked-domains/example.com":
			_, _ = w.Write([]byte(`{"domain":"example.com","blocked":false}`))
		case "/explorer/public/asset/USDC-" + rrIssuer:
			_, _ = w.Write([]byte(`{}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(expert.Close)

	t.Setenv("ASSAY_HORIZON_URL", horizon.URL)
	t.Setenv("ASSAY_STELLAREXPERT_URL", expert.URL)

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := api.NewServer(log)
	srv.History = historystore.New()
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/events?asset=USDC-"+rrIssuer, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("connect SSE: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	reader := bufio.NewReader(resp.Body)
	line, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(line, "connected") {
		t.Fatalf("initial comment = %q, err=%v", line, err)
	}

	asset, err := scan.ParseAsset("USDC-" + rrIssuer)
	if err != nil {
		t.Fatal(err)
	}
	scanner := scan.New()
	scanner.Network = horizonpkg.PublicNet
	// Serve a minimal stellar.toml for example.com without touching the
	// network; the literal-host guard still sees a public domain name.
	scanner.Toml = &sep1.Fetcher{HTTP: &http.Client{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		body := "VERSION=\"2.3.0\"\nNETWORK_PASSPHRASE=\"Public Global Stellar Network ; September 2015\"\n"
		return &http.Response{
			StatusCode: http.StatusOK,
			Header:     http.Header{"Content-Type": []string{"text/plain"}},
			Body:       io.NopCloser(strings.NewReader(body)),
			Request:    r,
		}, nil
	})}}

	// First scheduled scan: no previous observation, so no event.
	scanAll(ctx, log, scanner, srv, []mechanics.Asset{asset})

	// Second scheduled scan sees clawback enabled: a transition to publish.
	clawback.Store(true)
	scanAll(ctx, log, scanner, srv, []mechanics.Asset{asset})

	eventCh := make(chan string, 4)
	go func() {
		for {
			l, err := reader.ReadString('\n')
			if err != nil {
				close(eventCh)
				return
			}
			if strings.HasPrefix(l, "data: ") {
				eventCh <- l
			}
		}
	}()

	select {
	case ev, ok := <-eventCh:
		if !ok {
			t.Fatal("SSE stream closed before the scheduled transition arrived")
		}
		if !strings.Contains(ev, "auth_clawback_enabled") {
			t.Fatalf("event does not carry the transition: %s", ev)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("timed out waiting for the scheduled transition event")
	}

	select {
	case ev, ok := <-eventCh:
		if ok {
			t.Fatalf("scheduled transition was published more than once: %s", ev)
		}
	case <-time.After(150 * time.Millisecond):
	}
}
