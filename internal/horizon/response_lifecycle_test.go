package horizon_test

import (
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/use-assay/assay/internal/horizon"
)

type countedBody struct {
	io.Reader
	closes int
}

func (b *countedBody) Close() error {
	b.closes++
	return nil
}

type lifecycleTransport struct {
	t      *testing.T
	bodies []*countedBody
}

func (tr *lifecycleTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	tr.t.Helper()
	for i, body := range tr.bodies {
		if body.closes != 1 {
			tr.t.Errorf("before GET %s: body %d closed %d times, want once", req.URL, i, body.closes)
		}
	}
	attempt := len(tr.bodies)
	steps := []struct {
		url     string
		status  int
		payload string
	}{
		{"https://first.test/accounts/holder", http.StatusServiceUnavailable, "unavailable"},
		{"https://second.test/accounts/holder", http.StatusOK, `{"balances":[{"asset_code":"USD","asset_issuer":"issuer"}]}`},
		{"https://second.test/", http.StatusOK, `not JSON`},
		{"https://first.test/", http.StatusOK, `{"history_latest_ledger":42}`},
	}
	if attempt >= len(steps) || req.URL.String() != steps[attempt].url {
		return nil, fmt.Errorf("unexpected request %d to %s", attempt, req.URL)
	}
	step := steps[attempt]
	body := &countedBody{Reader: strings.NewReader(step.payload)}
	tr.bodies = append(tr.bodies, body)
	return &http.Response{StatusCode: step.status, Header: make(http.Header), Body: body, Request: req}, nil
}

// Check the close count at the start of each request, not just on return:
// the record and its ledger lookup can need the same connection.
func TestCloseBodiesBeforeLedgerFallback(t *testing.T) {
	tr := &lifecycleTransport{t: t}
	client := horizon.NewWithBaseURLs([]string{"https://first.test", "https://second.test"})
	client.HTTP = &http.Client{Transport: tr}
	line, err := client.Trustline(t.Context(), "holder", "USD", "issuer")
	if err != nil {
		t.Fatal(err)
	}
	if line.LatestLedger != 42 || client.LastURL != "https://second.test" {
		t.Errorf("ledger = %d, record source = %q; want 42 from fallback and record from second endpoint", line.LatestLedger, client.LastURL)
	}
	if len(tr.bodies) != 4 {
		t.Fatalf("got %d requests, want 4", len(tr.bodies))
	}
	for i, body := range tr.bodies {
		if body.closes != 1 {
			t.Errorf("body %d closed %d times, want once", i, body.closes)
		}
	}
}
