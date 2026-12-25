package api_test

import (
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/use-assay/assay/internal/api"
	"github.com/use-assay/assay/internal/history"
	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/scan"
	"github.com/use-assay/assay/internal/temporal"
)

// steppingClock returns a clock that advances one hour per call, so every scan
// is a distinct observation.
func steppingClock(start time.Time) func() time.Time {
	var mu sync.Mutex
	next := start
	return func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		now := next
		next = next.Add(time.Hour)
		return now
	}
}

// serveTestnetRoot makes a stub Horizon transport answer GET / with the
// testnet passphrase while forwarding all other paths to the fixture host.
func serveTestnetRoot(sc *scan.Scanner) {
	baseRT := sc.Horizon.HTTP.Transport
	sc.Horizon.HTTP.Transport = roundTripFunc(func(req *http.Request) (*http.Response, error) {
		if req.URL.Path == "/" {
			return &http.Response{
				StatusCode: http.StatusOK,
				Status:     "200 OK",
				Header:     http.Header{"Content-Type": {"application/json"}},
				Body:       io.NopCloser(strings.NewReader(`{"network_passphrase":"Test SDF Network ; September 2015"}`)),
				Request:    req,
			}, nil
		}
		return baseRT.RoundTrip(req)
	})
}

// twoNetworkServer answers pubnet and testnet from one process, both replaying
// the same fixture captures: the same CODE-ISSUER on two ledgers.
func twoNetworkServer(t *testing.T) (*api.Server, http.Handler) {
	t.Helper()
	pub := goldenScanner(t, steppingClock(goldenClock))

	test := goldenScanner(t, steppingClock(goldenClock.Add(30*time.Minute)))
	// The stub transport routes every request to the fixture host whatever
	// the base URL says, so only the network identity changes.
	test.Horizon.BaseURL = horizon.DefaultTestnetURL
	test.Network = horizon.TestNet
	serveTestnetRoot(test)

	pubHistory := history.New()
	srv := &api.Server{
		Networks: map[horizon.Network]*scan.Scanner{
			horizon.PublicNet: pub,
			horizon.TestNet:   test,
		},
		History: pubHistory,
		Histories: map[horizon.Network]*history.Store{
			horizon.PublicNet: pubHistory,
			horizon.TestNet:   history.New(),
		},
		Metrics: api.NewMetrics(),
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	return srv, srv.Handler()
}

func get(t *testing.T, h http.Handler, target string) *httptest.ResponseRecorder {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, target, nil))
	return rec
}

type networkHistory struct {
	Network      string                 `json:"network"`
	State        string                 `json:"state"`
	Count        int                    `json:"count"`
	Observations []temporal.Observation `json:"observations"`
	Transitions  []temporal.Transition  `json:"transitions"`
}

func readHistory(t *testing.T, h http.Handler, query string) (networkHistory, *httptest.ResponseRecorder) {
	t.Helper()
	rec := get(t, h, "/api/v1/history?asset="+goldenAsset+query)
	if rec.Code != http.StatusOK {
		t.Fatalf("history%s: status %d, body %s", query, rec.Code, rec.Body.String())
	}
	var body networkHistory
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode history: %v", err)
	}
	return body, rec
}

// The acceptance test for #632: the same asset scanned on both networks
// produces two independent histories, and no transition is ever derived
// between a pubnet observation and a testnet one.
func TestSameAssetOnTwoNetworksHasIndependentHistories(t *testing.T) {
	srv, h := twoNetworkServer(t)

	// Interleave the scans so a store keyed by asset alone would interleave
	// them too: pub, test, pub, test, pub.
	for i, network := range []string{"pubnet", "testnet", "pubnet", "testnet", "pubnet"} {
		rec := get(t, h, "/api/v1/scan?asset="+goldenAsset+"&network="+network)
		if rec.Code != http.StatusOK {
			t.Fatalf("scan %d on %s: status %d, body %s", i, network, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("X-Assay-Network"); got != network {
			t.Fatalf("scan on %s answered X-Assay-Network %q", network, got)
		}
	}

	for _, tc := range []struct {
		network string
		want    horizon.Network
		count   int
	}{
		{"pubnet", horizon.PublicNet, 3},
		{"testnet", horizon.TestNet, 2},
	} {
		body, rec := readHistory(t, h, "&network="+tc.network)
		if got := rec.Header().Get("X-Assay-Network"); got != tc.network {
			t.Errorf("%s history header = %q", tc.network, got)
		}
		if body.Network != tc.network {
			t.Errorf("%s history body names network %q", tc.network, body.Network)
		}
		if body.Count != tc.count {
			t.Fatalf("%s history count = %d, want %d", tc.network, body.Count, tc.count)
		}
		if len(body.Transitions) != body.Count-1 {
			t.Fatalf("%s history has %d transitions for %d observations", tc.network, len(body.Transitions), body.Count)
		}
		for _, o := range body.Observations {
			if o.Network != tc.want {
				t.Fatalf("%s history holds an observation from %q", tc.network, o.Network)
			}
		}
		for _, tr := range body.Transitions {
			if tr.From.Network != tc.want || tr.To.Network != tc.want || tr.Network != tc.want {
				t.Fatalf("%s history derived a cross-network transition: %s -> %s",
					tc.network, tr.From.Network, tr.To.Network)
			}
		}
	}

	for n, store := range srv.Histories {
		if got := store.AssetCount(); got != 1 {
			t.Fatalf("%s store holds %d assets, want 1", api.NetworkName(n), got)
		}
	}

	// The default is pubnet, exactly as before the parameter existed.
	body, _ := readHistory(t, h, "")
	if body.Network != "pubnet" || body.Count != 3 {
		t.Fatalf("history without ?network= = %s/%d, want pubnet/3", body.Network, body.Count)
	}

	// Metrics carry the network: three pubnet scans, two testnet scans.
	byNet := srv.Metrics.ByNetwork()
	sum := func(m map[string]uint64) (n uint64) {
		for _, v := range m {
			n += v
		}
		return n
	}
	if got := sum(byNet["pubnet"].ScanOutcomes); got != 3 {
		t.Errorf("pubnet scan outcomes = %d, want 3", got)
	}
	if got := sum(byNet["testnet"].ScanOutcomes); got != 2 {
		t.Errorf("testnet scan outcomes = %d, want 2", got)
	}
}

// A network the server does not answer is a 400 with a stable code, on every
// network-scoped endpoint, and never a fallback to another network.
func TestUnconfiguredNetworkIsRefused(t *testing.T) {
	// A server built the pre-#632 way: one pubnet scanner.
	srv := &api.Server{
		Scanner: goldenScanner(t, func() time.Time { return goldenClock }),
		History: history.New(),
		Log:     slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	h := srv.Handler()

	for _, target := range []string{
		"/api/v1/scan?asset=" + goldenAsset + "&network=testnet",
		"/api/v1/history?asset=" + goldenAsset + "&network=testnet",
		"/api/v1/attestation?asset=" + goldenAsset + "&network=testnet",
		"/api/v1/exposure?account=" + goldenIssuer + "&network=testnet",
		"/api/v1/events?asset=" + goldenAsset + "&network=testnet",
		"/api/v1/history?asset=" + goldenAsset + "&network=futurenet",
	} {
		rec := get(t, h, target)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s: status %d, want 400", target, rec.Code)
			continue
		}
		var e struct{ Code string }
		if err := json.Unmarshal(rec.Body.Bytes(), &e); err != nil || e.Code != "network_not_configured" {
			t.Errorf("%s: error code %q (%v), want network_not_configured", target, e.Code, err)
		}
	}

	// Default behaviour is unchanged for an existing client: no parameter
	// means pubnet, and naming pubnet explicitly is the same request.
	for _, q := range []string{"", "&network=pubnet", "&network=public"} {
		rec := get(t, h, "/api/v1/scan?asset="+goldenAsset+q)
		if rec.Code != http.StatusOK {
			t.Fatalf("scan%s: status %d, body %s", q, rec.Code, rec.Body.String())
		}
		if got := rec.Header().Get("X-Assay-Network"); got != "pubnet" {
			t.Fatalf("scan%s: X-Assay-Network %q, want pubnet", q, got)
		}
	}
}

// A server configured for testnet alone defaults to testnet: it is the only
// answer it can give, and a request that names nothing must not be refused.
func TestSingleTestnetServerDefaultsToTestnet(t *testing.T) {
	sc := goldenScanner(t, func() time.Time { return goldenClock })
	sc.Horizon.BaseURL = horizon.DefaultTestnetURL
	sc.Network = horizon.TestNet
	serveTestnetRoot(sc)
	srv := &api.Server{Scanner: sc, History: history.New(), Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	h := srv.Handler()

	rec := get(t, h, "/api/v1/scan?asset="+goldenAsset)
	if rec.Code != http.StatusOK || rec.Header().Get("X-Assay-Network") != "testnet" {
		t.Fatalf("scan without ?network= on a testnet server: status %d, network %q",
			rec.Code, rec.Header().Get("X-Assay-Network"))
	}
	if rec := get(t, h, "/api/v1/scan?asset="+goldenAsset+"&network=pubnet"); rec.Code != http.StatusBadRequest {
		t.Fatalf("pubnet on a testnet-only server: status %d, want 400", rec.Code)
	}
}

// Readiness reports each configured network's upstreams under its name.
func TestReadyzReportsEachNetwork(t *testing.T) {
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(up.Close)
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	t.Cleanup(down.Close)

	pub := scan.New()
	pub.Horizon.BaseURL = up.URL
	pub.Network = horizon.PublicNet
	pub.Expert.BaseURL = up.URL
	test := scan.New()
	test.Horizon.BaseURL = down.URL
	test.Network = horizon.TestNet
	test.Expert.BaseURL = up.URL

	srv := &api.Server{
		Networks: map[horizon.Network]*scan.Scanner{horizon.PublicNet: pub, horizon.TestNet: test},
		Log:      slog.New(slog.NewTextHandler(io.Discard, nil)),
	}
	rec := get(t, srv.Handler(), "/readyz")

	var body struct {
		Status   string
		Reason   string
		Networks []struct{ Network, Status string }
		Upstream []struct {
			Network, Name string
			Reachable     bool
		} `json:"upstreams"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("decode readyz: %v\n%s", err, rec.Body.String())
	}
	// Testnet's Horizon is down while pubnet serves: degraded, not
	// unavailable, so a server that still answers pubnet stays in rotation —
	// and not ready, because it cannot answer everything it claims to.
	if body.Status != "degraded" || rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %s (%d), want degraded (503); reason %q", body.Status, rec.Code, body.Reason)
	}
	if len(body.Networks) != 2 || body.Networks[0].Network != "pubnet" || body.Networks[0].Status != "ready" ||
		body.Networks[1].Network != "testnet" || body.Networks[1].Status != "unavailable" {
		t.Fatalf("networks = %+v, want pubnet ready then testnet unavailable", body.Networks)
	}
	if len(body.Upstream) != 4 {
		t.Fatalf("upstreams = %+v, want two per network", body.Upstream)
	}
	for _, u := range body.Upstream {
		if u.Network != "pubnet" && u.Network != "testnet" {
			t.Fatalf("upstream %s carries no network: %+v", u.Name, u)
		}
	}
}
