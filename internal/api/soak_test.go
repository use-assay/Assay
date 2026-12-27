//go:build soak

package api_test

import (
	"encoding/base32"
	"encoding/binary"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"runtime"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/use-assay/assay/internal/api"
	"github.com/use-assay/assay/internal/history"
	"github.com/use-assay/assay/internal/stellarexpert"
)

// The soak test drives the real handler over a real listener with mixed
// traffic against misbehaving stub upstreams, and fails if what the server
// retains keeps growing (#618). It is behind a build tag because it runs for
// -soak.duration rather than until an assertion is settled:
//
//	go test -tags soak ./internal/api/ -run Soak -soak.duration=60s
//
// docs/serving.md ("Soak test") explains how to read a failure.
var soakDuration = flag.Duration("soak.duration", 60*time.Second, "how long the soak test samples under load")

// soakTolerance is how far the median of the last third of a run may sit above
// the median of the first third. Samples are taken with no request in flight
// and after a GC, so they measure retained state and not load. What is left
// is noise: a few connection goroutines and descriptors mid-teardown, and
// maps that rehash at slightly different fill levels.
var soakTolerance = soakSample{goroutines: 20, heapBytes: 2 << 20, fds: 10}

const (
	// soakSamples is a multiple of three, so the thirds are equal.
	soakSamples = 18
	// soakClients is the number of concurrent clients running mixed traffic.
	soakClients = 16
	// soakUpstreamTimeout bounds each upstream fetch, so an upstream that never
	// answers costs a fraction of a second rather than the production 10 s.
	soakUpstreamTimeout = 200 * time.Millisecond
	// soakCacheTTL is short so that cached answers expire many times in a run;
	// a cache that only ever fills would look the same as one that leaks.
	soakCacheTTL = time.Second
	// soakWarmupClients exceeds the rate limiter's 4096-client cap, so the
	// limiters are full before the first sample.
	soakWarmupClients = 5000
)

// soakSample is one reading of the process, or a tolerance on one.
type soakSample struct {
	goroutines int
	heapBytes  int
	// fds is -1 where /proc/self/fd does not exist.
	fds int
}

func (s soakSample) String() string {
	return fmt.Sprintf("goroutines=%d heap=%.2fMiB fds=%d", s.goroutines, float64(s.heapBytes)/(1<<20), s.fds)
}

func TestSoak(t *testing.T) {
	requests, samples := soak(t, *soakDuration, nil)
	for _, problem := range soakGrowth(samples, soakTolerance) {
		t.Error(problem)
	}
	// A soak that did not reach every endpoint, or whose upstreams never
	// failed, proves nothing about them.
	for _, want := range []string{
		"scan 200", "scan 502", "history 200", "exposure 200", "exposure 429",
		"readyz 200", "readyz 503", "metrics 200",
	} {
		if requests[want] == 0 {
			t.Errorf("no %q response in the whole run: %v", want, requests)
		}
	}
}

// TestSoakDetectsLeaks runs the same harness over a handler that leaks one
// goroutine, one descriptor and one KiB per few requests. If this passes
// without reporting all three, a green TestSoak means nothing.
func TestSoakDetectsLeaks(t *testing.T) {
	var (
		mu     sync.Mutex
		held   [][]byte
		files  []*os.File
		n      int
		stop   = make(chan struct{})
		leaked sync.WaitGroup
	)
	t.Cleanup(func() {
		close(stop)
		leaked.Wait()
		for _, f := range files {
			_ = f.Close()
		}
	})
	leaky := func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			mu.Lock()
			n++
			held = append(held, make([]byte, 1<<10))
			if n%50 == 0 && len(files) < 400 {
				if f, err := os.Open(os.DevNull); err == nil {
					files = append(files, f)
				}
				leaked.Add(1)
				go func() { defer leaked.Done(); <-stop }()
			}
			mu.Unlock()
			next.ServeHTTP(w, r)
		})
	}

	_, samples := soak(t, 9*time.Second, leaky)
	runtime.KeepAlive(held)
	got := strings.Join(soakGrowth(samples, soakTolerance), "\n")
	want := []string{"goroutines", "heap"}
	if samples[0].fds >= 0 {
		want = append(want, "file descriptors")
	}
	for _, resource := range want {
		if !strings.Contains(got, resource) {
			t.Errorf("a deliberate %s leak was not reported; got:\n%s", resource, got)
		}
	}
}

// soakGrowth compares the last third of samples with the first and describes
// every resource that grew past its tolerance.
func soakGrowth(samples []soakSample, tolerance soakSample) []string {
	third := len(samples) / 3
	first, last := samples[:third], samples[len(samples)-third:]
	var problems []string
	check := func(name string, allowed int, value func(soakSample) int) {
		before, after := soakMedian(first, value), soakMedian(last, value)
		if after-before > allowed {
			problems = append(problems, fmt.Sprintf(
				"%s grew from %d (median of the first third) to %d (last third), tolerance %d",
				name, before, after, allowed))
		}
	}
	check("goroutines", tolerance.goroutines, func(s soakSample) int { return s.goroutines })
	check("heap bytes in use", tolerance.heapBytes, func(s soakSample) int { return s.heapBytes })
	check("file descriptors", tolerance.fds, func(s soakSample) int { return s.fds })
	return problems
}

func soakMedian(samples []soakSample, value func(soakSample) int) int {
	values := make([]int, len(samples))
	for i, s := range samples {
		values[i] = value(s)
	}
	slices.Sort(values)
	return values[len(values)/2]
}

// soak runs mixed traffic for duration and returns how many responses each
// endpoint gave per status, and the samples. wrap, when set, wraps the handler.
func soak(t *testing.T, duration time.Duration, wrap func(http.Handler) http.Handler) (map[string]int, []soakSample) {
	t.Helper()
	handler := newSoakHandler(t)
	if wrap != nil {
		handler = wrap(handler)
	}
	front := httptest.NewServer(handler)
	t.Cleanup(front.Close)

	transport := &http.Transport{MaxIdleConnsPerHost: soakClients + 1}
	t.Cleanup(transport.CloseIdleConnections)
	d := &soakDriver{
		base:   front.URL,
		client: &http.Client{Transport: transport, Timeout: 30 * time.Second},
		counts: map[string]int{},
	}

	for range soakWarmupClients {
		d.newClientRequest(t)
	}

	var (
		// gate is held shared around every request and exclusively around a
		// sample, so a sample sees no request in flight.
		gate    sync.RWMutex
		stop    atomic.Bool
		workers sync.WaitGroup
	)
	work := func(step func(*testing.T)) {
		workers.Add(1)
		go func() {
			defer workers.Done()
			for !stop.Load() {
				gate.RLock()
				step(t)
				gate.RUnlock()
			}
		}()
	}
	for range soakClients {
		work(d.mixedRequest)
	}
	// One worker only ever arrives as a client nobody has seen before.
	work(d.newClientRequest)

	samples := make([]soakSample, 0, soakSamples)
	interval := duration / soakSamples
	for range soakSamples {
		time.Sleep(interval)
		gate.Lock()
		samples = append(samples, takeSoakSample())
		gate.Unlock()
	}
	stop.Store(true)
	workers.Wait()

	for i, s := range samples {
		t.Logf("sample %2d: %s", i+1, s)
	}
	t.Logf("responses: %v", d.counts)
	return d.counts, samples
}

// takeSoakSample reads the process once the goroutines of finished requests
// have had a moment to exit.
func takeSoakSample() soakSample {
	time.Sleep(100 * time.Millisecond)
	// Twice: the first run only moves sync.Pool contents to the victim cache.
	runtime.GC()
	runtime.GC()
	var m runtime.MemStats
	runtime.ReadMemStats(&m)
	s := soakSample{goroutines: runtime.NumGoroutine(), heapBytes: int(m.HeapInuse), fds: -1}
	if entries, err := os.ReadDir("/proc/self/fd"); err == nil {
		s.fds = len(entries)
	}
	return s
}

// soakDriver issues requests and counts what came back.
type soakDriver struct {
	base   string
	client *http.Client
	nextIP atomic.Uint32

	mu     sync.Mutex
	counts map[string]int
}

// mixedRequest sends one request to a randomly chosen endpoint, about an asset
// and from a client that are usually new.
func (d *soakDriver) mixedRequest(t *testing.T) {
	asset := "SOAK-" + soakAccount()
	switch n := rand.IntN(100); {
	case n < 60:
		d.get(t, "scan", "/api/v1/scan?asset="+asset, d.freshIP())
	case n < 75:
		d.get(t, "history", "/api/v1/history?asset="+asset, d.freshIP())
	case n < 85:
		d.get(t, "exposure", "/api/v1/exposure?limit=2&account="+soakAccount(), d.freshIP())
	case n < 90:
		// One client that keeps coming back, so refusals are exercised too.
		d.get(t, "exposure", "/api/v1/exposure?limit=2&account="+soakAccount(), "192.0.2.1")
	case n < 95:
		d.get(t, "readyz", "/readyz", d.freshIP())
	default:
		d.get(t, "metrics", "/metrics", d.freshIP())
	}
}

// newClientRequest costs the server an entry in each rate limiter and nothing
// else: the limiters run before the parameters are validated.
func (d *soakDriver) newClientRequest(t *testing.T) {
	ip := d.freshIP()
	d.get(t, "invalid", "/api/v1/exposure?account=invalid", ip)
	d.get(t, "invalid", "/api/v1/scan?asset=invalid", ip)
}

// freshIP returns an address no earlier request used.
func (d *soakDriver) freshIP() string {
	ip := binary.BigEndian.AppendUint32(nil, 10<<24|d.nextIP.Add(1))
	return net.IP(ip).String()
}

func (d *soakDriver) get(t *testing.T, name, path, clientIP string) {
	req, err := http.NewRequest(http.MethodGet, d.base+path, nil)
	if err != nil {
		t.Errorf("build request %s: %v", path, err)
		return
	}
	req.Header.Set("X-Forwarded-For", clientIP)
	resp, err := d.client.Do(req)
	if err != nil {
		t.Errorf("GET %s: %v", path, err)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	if _, err := io.Copy(io.Discard, resp.Body); err != nil {
		t.Errorf("read %s: %v", path, err)
	}
	d.mu.Lock()
	d.counts[fmt.Sprintf("%s %d", name, resp.StatusCode)]++
	d.mu.Unlock()
}

// newSoakHandler wires the production handler to stub upstreams. Bounds that
// would take longer than the run to reach are lowered, so that the run
// exercises the eviction behind them and not only the filling up.
func newSoakHandler(t *testing.T) http.Handler {
	t.Helper()
	srv := api.NewServer(slog.New(slog.NewTextHandler(io.Discard, nil)))
	srv.History = history.NewWithLimits(4, 64)
	srv.TrustedProxies = []*net.IPNet{{IP: net.IPv4(127, 0, 0, 1), Mask: net.CIDRMask(32, 32)}}
	srv.ScanLimiter = api.NewRateLimiter(10, 1)

	horizon := httptest.NewServer(flakyUpstream(soakHorizon))
	t.Cleanup(horizon.Close)
	expert := httptest.NewServer(flakyUpstream(soakExpert))
	t.Cleanup(expert.Close)
	toml := httptest.NewServer(flakyUpstream(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "[[CURRENCIES]]\n")
	}))
	t.Cleanup(toml.Close)

	srv.Scanner.FetchTimeout = soakUpstreamTimeout
	srv.Scanner.Horizon.BaseURL = horizon.URL
	srv.Scanner.Horizon.HTTP = soakUpstreamClient(t, nil)
	srv.Scanner.Expert = stellarexpert.NewWithOptions(expert.URL, stellarexpert.Options{
		DirectoryTTL: soakCacheTTL, BlocklistTTL: soakCacheTTL,
	})
	srv.Scanner.Expert.HTTP = soakUpstreamClient(t, nil)
	// Issuer domains are https and public by policy, so every one is dialled
	// to the stub instead.
	stub, err := url.Parse(toml.URL)
	if err != nil {
		t.Fatalf("parse stub URL: %v", err)
	}
	srv.Scanner.Toml.HTTP = soakUpstreamClient(t, stub)

	srv.Health = api.NewHealthProber(srv)
	srv.Health.HTTP = soakUpstreamClient(t, nil)
	srv.Health.CacheTTL = time.Millisecond
	srv.Health.MinInterval = time.Millisecond
	return srv.Handler()
}

// soakUpstreamClient returns a client with its own connection pool. When to is
// set, every request is sent there whatever its URL says.
func soakUpstreamClient(t *testing.T, to *url.URL) *http.Client {
	transport := &http.Transport{MaxIdleConnsPerHost: 4}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{
		Timeout: soakUpstreamTimeout,
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			if to != nil {
				r = r.Clone(r.Context())
				r.URL.Scheme, r.URL.Host = to.Scheme, to.Host
			}
			return transport.RoundTrip(r)
		}),
	}
}

// flakyUpstream answers most requests through next, and the rest slowly, with
// a 429, with a 5xx, or not at all.
func flakyUpstream(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch n := rand.IntN(100); {
		case n < 5:
			select {
			case <-time.After(soakUpstreamTimeout / 4):
			case <-r.Context().Done():
				return
			}
		case n < 8:
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		case n < 11:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		case n < 13:
			// Until the client gives up.
			<-r.Context().Done()
			return
		}
		next(w, r)
	}
}

// soakHorizon knows every asset and account it is asked about. Each issuer has
// its own home domain, so per-domain state is exercised as well.
func soakHorizon(w http.ResponseWriter, r *http.Request) {
	const flags = `"flags":{"auth_required":false,"auth_revocable":true,"auth_immutable":false,"auth_clawback_enabled":false}`
	w.Header().Set("Content-Type", "application/json")
	switch {
	case r.URL.Path == "/":
		_, _ = io.WriteString(w, `{"network_passphrase":"Public Global Stellar Network ; September 2015"}`)
	case strings.HasPrefix(r.URL.Path, "/assets"):
		q := r.URL.Query()
		_, _ = fmt.Fprintf(w, `{"_embedded":{"records":[{"asset_type":"credit_alphanum4","asset_code":%q,"asset_issuer":%q,%s}]}}`,
			q.Get("asset_code"), q.Get("asset_issuer"), flags)
	case strings.HasPrefix(r.URL.Path, "/accounts/"):
		id := strings.TrimPrefix(r.URL.Path, "/accounts/")
		_, _ = fmt.Fprintf(w, `{"account_id":%q,"home_domain":"%s.example.com",%s,"balances":[`+
			`{"asset_type":"credit_alphanum4","asset_code":"ONE","asset_issuer":%q,"is_authorized":true},`+
			`{"asset_type":"credit_alphanum4","asset_code":"TWO","asset_issuer":%q,"is_authorized":true}]}`,
			id, strings.ToLower(id), flags, soakAccount(), soakAccount())
	default:
		w.WriteHeader(http.StatusNotFound)
	}
}

// soakExpert lists nothing.
func soakExpert(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = io.WriteString(w, `{}`)
}

// soakAccount returns a random, validly encoded Stellar account (SEP-23).
func soakAccount() string {
	raw := make([]byte, 0, 35)
	raw = append(raw, 6<<3)
	for range 4 {
		raw = binary.LittleEndian.AppendUint64(raw, rand.Uint64())
	}
	var crc uint16
	for _, b := range raw {
		crc ^= uint16(b) << 8
		for range 8 {
			if crc&0x8000 != 0 {
				crc = crc<<1 ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return base32.StdEncoding.EncodeToString(binary.LittleEndian.AppendUint16(raw, crc))
}
