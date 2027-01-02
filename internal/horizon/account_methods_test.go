package horizon_test

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/use-assay/assay/internal/horizon"
)

func accountServer(t *testing.T, status int, body string) *horizon.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/accounts/holder" {
			t.Errorf("unexpected request to %s", r.URL.Path)
		}
		w.Header().Set("Latest-Ledger", "42")
		w.WriteHeader(status)
		_, _ = fmt.Fprint(w, body)
	}))
	t.Cleanup(srv.Close)
	return horizon.New(srv.URL)
}

func TestTrustlineSelectionAndOrder(t *testing.T) {
	c := accountServer(t, http.StatusOK, `{"balances":[
        {"asset_type":"native"},
        {"asset_code":"USD","asset_issuer":"other"},
        {"asset_code":"EUR","asset_issuer":"issuer"},
        {"asset_code":"USD","asset_issuer":"issuer","is_authorized":true}
    ]}`)
	want := []horizon.TrustlineBalance{
		{AssetCode: "USD", AssetIssuer: "other", LatestLedger: 42},
		{AssetCode: "EUR", AssetIssuer: "issuer", LatestLedger: 42},
		{AssetCode: "USD", AssetIssuer: "issuer", LatestLedger: 42, IsAuthorized: true},
	}
	all, err := c.Trustlines(t.Context(), "holder")
	if err != nil || !slices.Equal(all, want) {
		t.Fatalf("Trustlines = (%+v, %v), want %+v", all, err, want)
	}
	got, err := c.Trustline(t.Context(), "holder", "USD", "issuer")
	if err != nil || got == nil || *got != want[2] {
		t.Errorf("Trustline = (%+v, %v), want %+v", got, err, want[2])
	}
	if _, err := c.Trustline(t.Context(), "holder", "EUR", "other"); !errors.Is(err, horizon.ErrNotFound) {
		t.Errorf("missing pair: got %v, want ErrNotFound", err)
	}
}

func TestTrustlineAccountErrors(t *testing.T) {
	for _, tc := range []struct {
		name   string
		status int
		body   string
	}{
		{"missing account", http.StatusNotFound, `{}`},
		{"invalid JSON", http.StatusOK, `{"balances":`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := accountServer(t, tc.status, tc.body)
			_, one := c.Trustline(t.Context(), "holder", "USD", "issuer")
			_, all := c.Trustlines(t.Context(), "holder")
			for method, err := range map[string]error{"Trustline": one, "Trustlines": all} {
				if err == nil || errors.Is(err, horizon.ErrNotFound) != (tc.status == http.StatusNotFound) {
					t.Errorf("%s: unexpected error %v", method, err)
				}
			}
		})
	}
}

func TestParseNetworkAndDefaultURL(t *testing.T) {
	for _, tc := range []struct {
		names    []string
		network  horizon.Network
		endpoint string
	}{
		{[]string{"pubnet", "public", " MAINNET ", string(horizon.PublicNet)}, horizon.PublicNet, horizon.DefaultURL},
		{[]string{"testnet", string(horizon.TestNet)}, horizon.TestNet, horizon.DefaultTestnetURL},
		{[]string{"private ledger"}, "private ledger", ""},
	} {
		for _, name := range tc.names {
			got, err := horizon.ParseNetwork(name)
			if err != nil || got != tc.network || horizon.DefaultURLFor(got) != tc.endpoint {
				t.Errorf("ParseNetwork(%q) = (%q, %v), endpoint %q; want %q, %q", name, got, err, horizon.DefaultURLFor(got), tc.network, tc.endpoint)
			}
		}
	}
	for _, name := range []string{" ", "bad\nnetwork"} {
		if _, err := horizon.ParseNetwork(name); !errors.Is(err, horizon.ErrUnknownNetwork) {
			t.Errorf("ParseNetwork(%q): got %v, want ErrUnknownNetwork", name, err)
		}
	}
}

func TestNewWithBaseURLsTrimsAndDefaults(t *testing.T) {
	urls := []string{"", " https://one.example ", " ", "https://two.example"}
	if got := horizon.NewWithBaseURLs(urls).BaseURLs; !slices.Equal(got, []string{"https://one.example", "https://two.example"}) {
		t.Errorf("unexpected failover order: %q", got)
	}
	if got := horizon.NewWithBaseURLs([]string{" "}).BaseURL; got != horizon.DefaultURL {
		t.Errorf("empty list: got %q, want %q", got, horizon.DefaultURL)
	}
}
