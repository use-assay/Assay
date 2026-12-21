package differential

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/use-assay/assay/internal/horizon"
)

// fakeNetworkRPC answers getNetwork with passphrase, or with status when
// non-zero, so the network guard can be exercised without a network (#750).
func fakeNetworkRPC(t *testing.T, passphrase string, status int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		if status != 0 {
			w.WriteHeader(status)
			return
		}
		var req struct {
			Method string `json:"method"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		if req.Method != "getNetwork" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		out, err := json.Marshal(map[string]any{
			"jsonrpc": "2.0",
			"id":      1,
			"result":  map[string]any{"passphrase": passphrase},
		})
		if err != nil {
			t.Errorf("marshal fake RPC response: %v", err)
			return
		}
		_, _ = w.Write(out)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestVerifyNetworkRefusesMismatch pins #750: a fake RPC that returns the
// wrong passphrase aborts before any comparison, and the error names both
// networks.
func TestVerifyNetworkRefusesMismatch(t *testing.T) {
	srv := fakeNetworkRPC(t, string(horizon.TestNet), 0)
	c := New(srv.URL)

	err := c.VerifyNetwork(context.Background(), horizon.PublicNet)
	if err == nil {
		t.Fatal("VerifyNetwork accepted a testnet RPC for a pubnet scan")
	}
	if !errors.Is(err, ErrNetworkMismatch) {
		t.Errorf("err = %v, want ErrNetworkMismatch", err)
	}
	for _, want := range []string{string(horizon.TestNet), string(horizon.PublicNet)} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error %q does not name %q", err.Error(), want)
		}
	}
}

func TestVerifyNetworkAcceptsMatchingPassphrase(t *testing.T) {
	srv := fakeNetworkRPC(t, string(horizon.TestNet), 0)
	c := New(srv.URL)

	if err := c.VerifyNetwork(context.Background(), horizon.TestNet); err != nil {
		t.Fatalf("VerifyNetwork on a matching RPC: %v", err)
	}
}

func TestVerifyNetworkSkipsWhenNetworkIsUnknown(t *testing.T) {
	// A report that predates network binding declares no network: there is
	// nothing to compare against, so the guard does not call the RPC at all.
	c := New("http://127.0.0.1:1")
	if err := c.VerifyNetwork(context.Background(), ""); err != nil {
		t.Fatalf("VerifyNetwork with empty declared network: %v", err)
	}
}

func TestNetworkPassphraseReportsRPCFailure(t *testing.T) {
	srv := fakeNetworkRPC(t, "", http.StatusServiceUnavailable)
	c := New(srv.URL)

	if _, err := c.NetworkPassphrase(context.Background()); !errors.Is(err, ErrRPC) {
		t.Errorf("err = %v, want ErrRPC for a non-200 RPC", err)
	}
}

// TestDefaultURLForFollowsTheNetwork pins #750: testnet keeps the SDF public
// endpoint, and pubnet has no default rather than silently using testnet.
func TestDefaultURLForFollowsTheNetwork(t *testing.T) {
	if got := DefaultURLFor(horizon.TestNet); got != DefaultURL {
		t.Errorf("DefaultURLFor(testnet) = %q, want %q", got, DefaultURL)
	}
	if got := DefaultURLFor(horizon.PublicNet); got != "" {
		t.Errorf("DefaultURLFor(pubnet) = %q, want empty (explicit URL required)", got)
	}
}
