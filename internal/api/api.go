// Package api serves the Assay HTTP interface and the single-file UI.
package api

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/use-assay/assay/internal/history"
	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/mechanics"
	"github.com/use-assay/assay/internal/scan"
	"github.com/use-assay/assay/internal/stellarexpert"
	"github.com/use-assay/assay/internal/temporal"
	"github.com/use-assay/assay/internal/version"
)

//go:embed ui/index.html ui/verify.html
var uiFS embed.FS

// Request deadlines for the scan endpoints. The production HTTP server's
// WriteTimeout must exceed DefaultExposureTimeout with room to encode the
// partial page and write it back to the client.
const (
	DefaultScanTimeout     = 30 * time.Second
	DefaultExposureTimeout = 90 * time.Second
)

// Scanner describes what the API server needs from a scanner.
type Scanner interface {
	ScanWithHolder(ctx context.Context, a mechanics.Asset, holder string) (*mechanics.Report, error)
}

// BatchScanner resolves and scans assets for POST /api/v1/scan/batch.
// BatchScanner is injectable so batch behavior can be tested without network
// access; production leaves it nil and uses Server.Scanner.
type BatchScanner interface {
	ResolveAsset(ctx context.Context, raw string) (mechanics.Asset, error)
	ScanWithHolder(ctx context.Context, a mechanics.Asset, holder string) (*mechanics.Report, error)
}

// Server serves scan results and recorded observation history.
type Server struct {
	// Scanner answers a server built for one network: the network it reads is
	// the only one served, and a request naming another is refused. It is
	// ignored when Networks is set.
	Scanner *scan.Scanner
	// Networks maps each network this server answers to the scanner that reads
	// it (#632). A request selects one with ?network=; when it names none, the
	// default is pubnet if configured, else the only configured network. Each
	// scanner owns its own reputation and asset-list caches, so a cached answer
	// read for one network is never served for another.
	Networks map[horizon.Network]*scan.Scanner
	// BatchScanner is the resolver/scanner used by the batch endpoint.
	// Nil uses Scanner.
	BatchScanner BatchScanner
	// History stores one observation per successful scan. It is a pointer so a
	// caller can replace the default in-memory store with a file-backed one
	// (history.Open) or with a pre-seeded store in a test.
	History *history.Store
	// Histories holds one history store per network when the server answers
	// several (#632). Each store is single-network, as the on-disk log format
	// is, so one network's observations can never reach another's sequence. It
	// is nil for a single-network server, where History serves every request.
	Histories map[horizon.Network]*history.Store
	// Health reports per-upstream reachability for GET /readyz. It is a
	// pointer so a test can wire the prober to a stub upstream; when nil,
	// handleReadyz builds one from the server's own clients.
	Health *HealthProber
	// RegistryStaleness reads the configured attested set for /readyz. Its
	// result is informational and does not affect scan readiness.
	RegistryStaleness *RegistryStalenessProber
	// Scheduler records the scheduled observation loop's last start, last
	// success and failures. It is exposed in /readyz and /metrics; nil means
	// scheduled observation is not configured.
	Scheduler *SchedulerState
	// Metrics holds the scan outcome and per-source failure counters served
	// at GET /metrics. Nil-safe: the handlers treat a nil Metrics as
	// "nothing counted", never as a crash.
	Metrics *Metrics
	// ScanTimeout bounds each /api/v1/scan and /api/v1/attestation request
	// (#757); assay serve -scan-timeout sets it. Zero or negative uses
	// DefaultScanTimeout.
	ScanTimeout time.Duration
	// Verifier is the built in-browser bundle verifier GET /verify loads from
	// VerifierPath (#631). Nil serves the page with a 404 for the module, which
	// the page explains; assay serve -verifier-dir sets it.
	Verifier *VerifierModule
	// ExposureLimiter rate-limits GET /api/v1/exposure per client address.
	// When nil, Handler installs a default bucket — nil means "apply the
	// default", never "allow unlimited"; an exposure endpoint without a
	// bound would be N scans per request with nothing between them.
	ExposureLimiter *RateLimiter
	// ExposureTimeout bounds one exposure page. Zero uses
	// DefaultExposureTimeout; the field also lets tests exercise deadline
	// behavior with short, deterministic durations.
	ExposureTimeout time.Duration
	// ExposureConcurrency is how many of a page's assets one exposure request
	// scans at once. Zero uses DefaultExposureConcurrency; 1 scans the page
	// sequentially. The page order and the deadline semantics are the same at
	// every value.
	ExposureConcurrency int
	// ScanLimiter rate-limits GET /api/v1/scan per client address.
	// When nil, no rate limit is applied — nil means "off", not "default".
	// The limit is intentionally off by default for local use and development;
	// public deployments should configure this to protect upstream services
	// (Horizon, StellarExpert) from being hammered under Assay's User-Agent.
	ScanLimiter *RateLimiter
	// BatchConcurrency bounds concurrent item scans in one batch request.
	// Zero uses DefaultBatchConcurrency.
	BatchConcurrency int
	// BatchTimeout bounds the whole batch request. Zero uses
	// DefaultBatchTimeout.
	BatchTimeout time.Duration
	// EventsLimiter bounds concurrent SSE connections for GET /api/v1/events.
	// When nil, Handler installs a default limiter.
	EventsLimiter *EventsLimiter
	// TrustedProxies contains the CIDRs of reverse proxies whose X-Forwarded-For
	// headers are trusted for client key extraction in rate limiters.
	// When empty, X-Forwarded-For is never trusted and RemoteAddr is used directly.
	TrustedProxies []*net.IPNet
	// eventsClients holds active SSE client channels and the network each one
	// subscribed to, so a testnet stream never carries a pubnet transition.
	eventsClients map[chan []byte]horizon.Network
	// eventsMu protects eventsClients.
	eventsMu sync.Mutex
	// recordMu serializes RecordObservation so the previous observation read
	// and the append that follows it cannot interleave with another writer.
	// Without it two concurrent scans of the same asset could both compute a
	// transition from the same predecessor and publish it twice.
	recordMu sync.Mutex
	// shutdownCh is closed by Shutdown so open SSE handlers can end their
	// stream instead of holding http.Server.Shutdown until its deadline.
	shutdownCh   chan struct{}
	shutdownInit sync.Once
	shutdownOnce sync.Once
	// instrumentOnce makes Handler idempotent about wrapping the scanner's
	// transports with latency timing.
	instrumentOnce sync.Once
	Log            *slog.Logger
}

// NewServer returns a Server backed by the production scanner and an in-memory
// observation history that does not survive a restart.
func NewServer(log *slog.Logger) *Server {
	return &Server{Scanner: scan.New(), History: history.New(), Metrics: NewMetrics(), Log: log}
}

// Routes lists every route Handler registers, in the "METHOD /path" form
// http.ServeMux accepts. Handler builds its mux from this list, so a route
// cannot be registered without appearing here; the OpenAPI coverage test uses
// the same list to hold openapi.yaml to the surface the server actually serves.
var Routes = []string{
	"GET /api/v1/meta",
	"GET /api/v1/checks",
	"GET /api/v1/scan",
	"POST /api/v1/scan/batch",
	"GET /api/v1/history",
	"GET /api/v1/events",
	"GET /api/v1/exposure",
	"GET /api/v1/attestation",
	"GET /metrics",
	"GET /healthz",
	"GET /readyz",
	"GET /verify",
	"GET /verifier/v1/assay.wasm",
	"GET /verifier/v1/wasm_exec.js",
	"GET /",
}

// Handler returns the configured HTTP routes.
//
// Every route runs through the observability middleware, which assigns the
// request identifier, records the response status, and gives handlers a
// per-request logger — the correlation the outcome log line depends on is
// installed once, here, rather than remembered per handler.
func (s *Server) Handler() http.Handler {
	s.instrumentOnce.Do(s.instrumentSources)
	// Build the prober once after callers have had a chance to configure the
	// scanner and registry reader. Rebuilding it per request would bypass its
	// cache and turn /readyz scrapes into upstream and RPC traffic.
	if s.Health == nil {
		s.Health = NewHealthProber(s)
	}
	mux := http.NewServeMux()
	// Exposure is one request to many scans, so it is wrapped in the rate
	// limit at registration — the bucket is built once per Handler, not per
	// request, or every request would start with a full burst.
	limiter := s.ExposureLimiter
	if limiter == nil {
		limiter = NewRateLimiter(defaultExposureBurst, defaultExposureRate)
	}
	// Events limiter bounds concurrent SSE connections.
	if s.EventsLimiter == nil {
		s.EventsLimiter = NewEventsLimiter(defaultEventsMaxClients)
	}
	s.eventsClients = make(map[chan []byte]horizon.Network)
	s.initShutdown()

	// Liveness and readiness are separate endpoints on purpose: /healthz says
	// the process is up and checks nothing, /readyz asks the upstreams. A
	// failing probe must never report healthy; a dying process must still be
	// able to answer /healthz.
	scanHandler := http.HandlerFunc(s.handleScan)
	if s.ScanLimiter != nil {
		scanHandler = s.withScanLimit(s.ScanLimiter, s.handleScan)
	}

	handlers := map[string]http.HandlerFunc{
		"GET /api/v1/meta":        s.handleMeta,
		"GET /api/v1/checks":      s.handleChecks,
		"GET /api/v1/scan":        scanHandler,
		"POST /api/v1/scan/batch": s.handleBatchScan,
		"GET /api/v1/history":     s.handleHistory,
		"GET /api/v1/events":      s.handleEvents,
		"GET /api/v1/exposure":    s.withExposureLimit(limiter, s.handleExposure),
		"GET /api/v1/attestation": s.handleAttestation,
		"GET /metrics":            s.handleMetrics,
		"GET /healthz": func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("ok"))
		},
		"GET /readyz":                   s.handleReadyz,
		"GET /verify":                   s.handleVerifyPage,
		"GET /verifier/v1/assay.wasm":   s.handleVerifierWASM,
		"GET /verifier/v1/wasm_exec.js": s.handleVerifierLoader,
		"GET /":                         s.handleUI,
	}

	for _, route := range Routes {
		handler, ok := handlers[route]
		if !ok {
			// Routes and handlers are two views of one table; a route without
			// a handler is a programming error, caught before serving traffic.
			panic("api: no handler for route " + route)
		}
		mux.HandleFunc(route, handler)
	}
	allowed := make(map[string]string, len(Routes))
	for _, route := range Routes {
		if method, path, ok := strings.Cut(route, " "); ok {
			allowed[path] = method
		}
	}
	return s.withObservability(s.withRecover(s.withCacheControl(s.withCORS(s.withAPIErrors(mux, allowed)))))
}

// Meta is the body of GET /api/v1/meta. It lets a client — the embedded UI in
// particular — learn which report shape the server speaks before it renders
// one. The two versions are independent: RouteVersion names the /api/vN
// namespace, SchemaVersion names the Report JSON shape carried inside it.
type Meta struct {
	SchemaVersion  int    `json:"schema_version"`
	RouteVersion   string `json:"route_version"`
	ScannerVersion string `json:"scanner_version"`
	// Network is the network the server's scans read from by default. A
	// client can use it to decide which ?network= value to send first.
	Network string `json:"network"`
}

func (s *Server) handleMeta(w http.ResponseWriter, _ *http.Request) {
	ns, _ := s.defaultNetwork()
	writeJSON(w, http.StatusOK, Meta{
		SchemaVersion:  mechanics.ReportSchemaVersion,
		RouteVersion:   "v1",
		ScannerVersion: version.Report(),
		Network:        NetworkName(ns.network),
	})
}

// withAPIErrors rewrites the plain-text 404 and 405 answers the router and the
// UI fallback produce for /api/ paths into the JSON errorBody the rest of the
// API uses. A typo in a path, or the wrong method on a real one, reaches no
// handler, so without this pass an API client gets text/plain. Non-API paths
// are passed through untouched, keeping the UI's own 404 as it was.
func (s *Server) withAPIErrors(next http.Handler, allowed map[string]string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		ew := &apiErrorWriter{ResponseWriter: w}
		next.ServeHTTP(ew, r)
		if !ew.rewrite {
			return
		}
		if ew.status == http.StatusMethodNotAllowed {
			// The router advertises HEAD alongside GET because a GET pattern
			// serves it implicitly. The API documents GET, so name that.
			allow := allowed[r.URL.Path]
			if allow == "" {
				allow = w.Header().Get("Allow")
			}
			w.Header().Set("Allow", allow)
			writeJSON(w, ew.status, apiErr(codeMethodNotAllowed, "method "+r.Method+" not allowed; allowed: "+allow))
			return
		}
		writeJSON(w, ew.status, apiErr(codeNotFound, "unknown API path: "+r.URL.Path))
	})
}

// apiErrorWriter decides, at WriteHeader time, whether the response is one the
// router generated that should be rewritten. Rewriting depends on the body not
// already being JSON: handler errors (asset_not_found, account_not_found) set
// their JSON content type first and are left alone.
type apiErrorWriter struct {
	http.ResponseWriter
	rewrite bool
	status  int
}

func (w *apiErrorWriter) WriteHeader(status int) {
	if w.rewrite {
		return
	}
	if status == http.StatusNotFound || status == http.StatusMethodNotAllowed {
		if !strings.HasPrefix(w.Header().Get("Content-Type"), "application/json") {
			w.rewrite = true
			w.status = status
			return
		}
	}
	w.ResponseWriter.WriteHeader(status)
}

func (w *apiErrorWriter) Write(p []byte) (int, error) {
	if w.rewrite {
		return len(p), nil
	}
	n, err := w.ResponseWriter.Write(p)
	if err != nil {
		return n, fmt.Errorf("api: write response: %w", err)
	}
	return n, nil
}

// Flush keeps the SSE handler's http.Flusher assertion working through the
// wrapper; without it the events endpoint would answer 500.
func (w *apiErrorWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (s *Server) handleUI(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		http.NotFound(w, r)
		return
	}
	b, err := uiFS.ReadFile("ui/index.html")
	if err != nil {
		http.Error(w, "ui unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", UICSP)
	_, _ = w.Write(b)
}

// Error codes. These are the stable identifiers API consumers should branch on;
// the human-readable error message may change, the code will not.
const (
	codeNotFound         = "not_found"
	codeMethodNotAllowed = "method_not_allowed"
	codeAssetNotFound    = "asset_not_found"
	codeAccountNotFound  = "account_not_found"
	codeInvalidAsset     = "invalid_asset"
	codeInvalidHolder    = "invalid_holder"
	codeInvalidParam     = "invalid_param"
	codeMissingParam     = "missing_param"
	codeUpstreamUnavail  = "upstream_unavailable"
	codeRateLimited      = "rate_limited"
	codeInternal         = "internal_error"
)

// maxAgeSecsLimit is the largest max_age_secs accepted. It keeps the seconds to
// time.Duration conversion from overflowing; any larger bound is, in effect,
// "no bound" beyond the cache's own TTL, so nothing legitimate is lost.
const maxAgeSecsLimit = 1 << 31

type errorBody struct {
	Error string `json:"error"`
	Code  string `json:"code"`
	// RequestID is set only on internal_error, where the caller has nothing else
	// to quote to an operator. Every response also carries it in X-Request-Id.
	RequestID string `json:"request_id,omitempty"`
}

func apiErr(code, message string) errorBody {
	return errorBody{Error: message, Code: code}
}

// Default limits for SSE connections.
const (
	defaultEventsMaxClients = 100
	eventsHeartbeatInterval = 15 * time.Second
	eventsWriteTimeout      = 10 * time.Second
)

// EventsLimiter is a simple semaphore for bounding concurrent SSE connections.
type EventsLimiter struct {
	sem chan struct{}
}

// NewEventsLimiter returns a limiter allowing up to max concurrent connections.
func NewEventsLimiter(max int) *EventsLimiter {
	return &EventsLimiter{sem: make(chan struct{}, max)}
}

// Acquire attempts to reserve a connection slot. Returns false if at capacity.
func (l *EventsLimiter) Acquire() bool {
	select {
	case l.sem <- struct{}{}:
		return true
	default:
		return false
	}
}

// Release returns a connection slot.
func (l *EventsLimiter) Release() {
	<-l.sem
}

// eventMessage is the JSON structure sent over SSE.
type eventMessage struct {
	Asset      string              `json:"asset"`
	Network    string              `json:"network"`
	Transition temporal.Transition `json:"transition"`
	Timestamp  time.Time           `json:"timestamp"`
}

func (s *Server) handleScan(w http.ResponseWriter, r *http.Request) {
	raw := r.URL.Query().Get("asset")
	if raw == "" {
		writeJSON(w, http.StatusBadRequest, apiErr(codeMissingParam, "missing ?asset=CODE-ISSUER"))
		return
	}

	ns, ok := s.requestNetwork(w, r)
	if !ok {
		return
	}
	scanner := ns.scanner

	ctx, cancel := context.WithTimeout(r.Context(), s.scanTimeout())
	defer cancel()

	// A CODE-ISSUER input is parsed locally; a C… contract input is resolved
	// through Stellar RPC and accepted only after its SAC address round-trips.
	asset, err := scanner.ResolveAsset(ctx, raw)
	if err != nil {
		if errors.Is(err, scan.ErrBadAsset) || errors.Is(err, scan.ErrNativeAsset) || errors.Is(err, scan.ErrNotSAC) {
			writeJSON(w, http.StatusBadRequest, apiErr(codeInvalidAsset, err.Error()))
			return
		}
		writeJSON(w, http.StatusBadGateway, apiErr(codeUpstreamUnavail, "resolve asset: "+err.Error()))
		return
	}

	holder := r.URL.Query().Get("holder")
	if holder != "" {
		if err := scan.ValidateHolder(holder); err != nil {
			writeJSON(w, http.StatusBadRequest, apiErr(codeInvalidHolder, err.Error()))
			return
		}
	}

	maxAgeParam := r.URL.Query().Get("max_age_secs")
	if maxAgeParam == "" {
		maxAgeParam = r.URL.Query().Get("max_age")
	}
	var maxAge *time.Duration
	if maxAgeParam != "" {
		secs, err := strconv.ParseInt(maxAgeParam, 10, 64)
		if err != nil || secs < 0 || secs > maxAgeSecsLimit {
			writeJSON(w, http.StatusBadRequest, apiErr(codeInvalidParam, "invalid max_age_secs"))
			return
		}
		d := time.Duration(secs) * time.Second
		maxAge = &d
	}

	if maxAge != nil {
		// The caller's upper bound on reused reputation answers. It reaches
		// only the StellarExpert lookups; ledger reads are never cached.
		ctx = stellarexpert.WithMaxAge(ctx, *maxAge)
	}

	report, err := scanner.ScanWithHolder(ctx, asset, holder)

	// One outcome line per scan, exactly once, with the request identifier
	// the middleware stamped on this request. The status recorded here is
	// the one the handler is about to write for this scan — derived by the
	// same decision the answer below makes, so the log joins against the
	// access log without guessing.
	s.logScanOutcome(r.Context(), report, err, s.scanStatusFor(report, err), asset.String(), ns.network)

	if err != nil {
		if errors.Is(err, horizon.ErrNotFound) {
			writeJSON(w, http.StatusNotFound, apiErr(codeAssetNotFound, "asset not found on the ledger"))
			return
		}
		// The per-request logger is used so this line carries the same
		// request identifier as the outcome line above it.
		s.loggerFrom(r.Context()).Error("scan failed", "asset", asset.String(), "err", err)
		// The upstream error is returned rather than a generic message: a user
		// deciding whether to trust an asset needs to know the difference
		// between "safe" and "we could not check".
		writeJSON(w, http.StatusBadGateway, apiErr(codeUpstreamUnavail, "scan failed: "+err.Error()))
		return
	}

	if s.History != nil {
		obs := temporal.ObservationFromReport(report)
		if obs.Network == "" {
			// The scanner that produced the report reads exactly this network
			// (resolveNetwork guarantees it for every successful scan), so
			// this names the ledger rather than guessing one.
			obs.Network = ns.network
		}
		if err := s.RecordObservation(asset.String(), obs); err != nil {
			s.Log.Error("history append failed", "asset", asset.String(),
				"network", NetworkName(obs.Network), "err", err)
		}
	}

	if report.Undetermined {
		w.Header().Set("X-Assay-Undetermined", "true")
	} else {
		w.Header().Set("X-Assay-Undetermined", "false")
	}
	s.setScanFreshnessHeaders(w, report)
	writeJSON(w, http.StatusOK, report)
}

// historyFor returns the store that holds network n's observations: the
// per-network store when the server answers several networks, otherwise the
// single History. It is nil when no history is configured, or when several
// networks are served and none is kept for n.
func (s *Server) historyFor(n horizon.Network) *history.Store {
	if len(s.Histories) > 0 {
		return s.Histories[n]
	}
	return s.History
}

// RecordObservation appends one observation to the history store and, when it
// differs from the previous observation for the same asset on the same
// network, publishes the transition to the SSE clients subscribed to that
// network. It is the single write path for both manual scans and scheduled
// observation, so every recorded transition is published exactly once
// regardless of which path recorded it.
//
// obs.Network must name the ledger the observation was read from: the history
// is keyed by (network, asset), and the store refuses an observation without
// one rather than guessing, so a testnet scan never derives a transition from
// a pubnet observation.
func (s *Server) RecordObservation(asset string, obs temporal.Observation) error {
	store := s.historyFor(obs.Network)
	if store == nil {
		return nil
	}
	s.recordMu.Lock()
	defer s.recordMu.Unlock()

	var prev temporal.Observation
	prevList := store.List(obs.Asset)
	if len(prevList) > 0 {
		prev = prevList[len(prevList)-1]
	}
	if err := store.Append(obs); err != nil {
		return fmt.Errorf("append observation history: %w", err)
	}
	if !prev.At.IsZero() {
		transition, err := temporal.Between(prev, obs)
		if err == nil && transition.State == temporal.Valid {
			s.broadcastEvent(obs.Network, asset, transition)
		}
	}
	return nil
}

// initShutdown creates the shutdown channel once, before any handler or
// Shutdown call can observe it.
func (s *Server) initShutdown() {
	s.shutdownInit.Do(func() { s.shutdownCh = make(chan struct{}) })
}

// Shutdown asks every open SSE handler to end its stream cleanly. It is safe to
// call more than once and before Handler. Wire it with
// http.Server.RegisterOnShutdown so http.Server.Shutdown does not wait for
// long-lived event streams until its deadline.
func (s *Server) Shutdown() {
	s.initShutdown()
	s.shutdownOnce.Do(func() { close(s.shutdownCh) })
}

// handleEvents serves an SSE stream that pushes a message whenever a stored
// observation produces a capability, severity, or accountability transition.
//
// The endpoint implements standard SSE with:
// - Bounded concurrent clients (default 100, configurable via Server.EventsLimiter)
// - Heartbeats every 15 seconds to keep connections alive through proxies
// - Per-client write timeout of 10 seconds
// - Automatic cleanup on client disconnect
//
// Each message names the asset, the transition, and the observation pair.
func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request) {
	raw := r.URL.Query().Get("asset")
	if raw == "" {
		writeJSON(w, http.StatusBadRequest, apiErr(codeMissingParam, "missing ?asset=CODE-ISSUER"))
		return
	}

	_, err := scan.ParseAsset(raw)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, apiErr(codeInvalidAsset, err.Error()))
		return
	}

	ns, ok := s.requestNetwork(w, r)
	if !ok {
		return
	}

	// Enforce client cap.
	if !s.EventsLimiter.Acquire() {
		// A semaphore cannot say when a slot frees. The heartbeat is when a
		// dead stream is noticed and its slot released, so wait one interval.
		w.Header().Set("Retry-After", strconv.Itoa(int(eventsHeartbeatInterval/time.Second)))
		writeJSON(w, http.StatusTooManyRequests, apiErr(codeRateLimited, "too many SSE connections"))
		return
	}
	defer s.EventsLimiter.Release()

	// Set SSE headers.
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.Header().Set("X-Accel-Buffering", "no") // disable nginx buffering

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSON(w, http.StatusInternalServerError, apiErr(codeUpstreamUnavail, "SSE not supported"))
		return
	}

	// Create a channel for this client.
	clientCh := make(chan []byte, 10)

	s.eventsMu.Lock()
	s.eventsClients[clientCh] = ns.network
	s.eventsMu.Unlock()

	// Clean up on disconnect.
	ctx := r.Context()
	defer func() {
		s.eventsMu.Lock()
		delete(s.eventsClients, clientCh)
		s.eventsMu.Unlock()
		close(clientCh)
	}()

	// Send initial comment to establish the connection.
	_, _ = w.Write([]byte(": connected\n\n"))
	flusher.Flush()

	heartbeat := time.NewTicker(eventsHeartbeatInterval)
	defer heartbeat.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-s.shutdownCh:
			// Tell the client the stream ended because the server is stopping,
			// not because of a fault, then close the response cleanly.
			_, _ = w.Write([]byte(": shutdown\n\n"))
			flusher.Flush()
			return
		case <-heartbeat.C:
			// Send heartbeat comment.
			_, _ = w.Write([]byte(": heartbeat\n\n"))
			flusher.Flush()
		case data := <-clientCh:
			_, _ = w.Write(data)
			flusher.Flush()
		}
	}
}

// broadcastEvent sends a transition event to every connected SSE client
// subscribed to the network the transition was observed on.
func (s *Server) broadcastEvent(network horizon.Network, asset string, transition temporal.Transition) {
	s.eventsMu.Lock()
	clients := make([]chan []byte, 0, len(s.eventsClients))
	for ch, subscribed := range s.eventsClients {
		if subscribed == network {
			clients = append(clients, ch)
		}
	}
	s.eventsMu.Unlock()

	msg := eventMessage{
		Asset:      asset,
		Network:    NetworkName(network),
		Transition: transition,
		Timestamp:  time.Now().UTC(),
	}
	data, err := json.Marshal(msg)
	if err != nil {
		s.Log.Error("events: marshal event", "err", err)
		return
	}
	// SSE format: "data: <json>\n\n"
	sseData := append([]byte("data: "), append(data, '\n', '\n')...)

	for _, ch := range clients {
		select {
		case ch <- sseData:
		default:
			// Client buffer full — drop this event for this client.
			// The client will receive subsequent events.
		}
	}
}

// BroadcastEventForTest allows tests to broadcast a transition event.
// This is a test-only helper that calls the internal broadcastEvent. The event
// goes to the transition's network, or to the default network when the
// transition names none.
func (s *Server) BroadcastEventForTest(asset string, transition temporal.Transition) {
	network := transition.Network
	if network == "" {
		if ns, ok := s.defaultNetwork(); ok {
			network = ns.network
		}
	}
	s.broadcastEvent(network, asset, transition)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	_ = enc.Encode(v)
}

// scanStatusFor returns the HTTP status the handler will answer the scan
// with, from the same decision the handler makes. The outcome line carries
// it so the log can be joined against the access log without guessing.
func (s *Server) scanStatusFor(report *mechanics.Report, err error) int {
	if err != nil {
		if errors.Is(err, horizon.ErrNotFound) {
			return http.StatusNotFound
		}
		return http.StatusBadGateway
	}
	return http.StatusOK
}

// scanTimeout is the deadline for one scan or attestation request.
func (s *Server) scanTimeout() time.Duration {
	if s.ScanTimeout > 0 {
		return s.ScanTimeout
	}
	return DefaultScanTimeout
}
