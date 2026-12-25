package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/use-assay/assay/internal/api"
	historystore "github.com/use-assay/assay/internal/history"
	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/mechanics"
	"github.com/use-assay/assay/internal/registry"
	"github.com/use-assay/assay/internal/replay"
	"github.com/use-assay/assay/internal/scan"
	"github.com/use-assay/assay/internal/temporal"
)

const defaultScanBurst = 10

type serveRateLimits struct {
	scanLimiter     *api.RateLimiter
	scanSummary     string
	exposureLimiter *api.RateLimiter
	exposureSummary string
}

func envFloat64(key string, def float64) (float64, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def, nil
	}
	v, err := strconv.ParseFloat(raw, 64)
	if err != nil {
		return 0, usagef("serve: %s=%q: %w", key, raw, err)
	}
	return v, nil
}

func envInt(key string, def int) (int, error) {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return def, nil
	}
	v, err := strconv.Atoi(raw)
	if err != nil {
		return 0, usagef("serve: %s=%q: %w", key, raw, err)
	}
	return v, nil
}

func buildServeRateLimits(scanRate float64, scanBurst int, scanBurstSet bool, exposureRate float64, exposureBurst int) (serveRateLimits, error) {
	if scanRate < 0 {
		return serveRateLimits{}, usagef("serve: -scan-rate must be >= 0, got %g", scanRate)
	}
	if scanRate == 0 && scanBurstSet {
		return serveRateLimits{}, usagef("serve: -scan-burst requires -scan-rate > 0")
	}
	if scanRate > 0 && scanBurst < 1 {
		return serveRateLimits{}, usagef("serve: -scan-burst must be at least 1, got %d", scanBurst)
	}
	if exposureRate <= 0 {
		return serveRateLimits{}, usagef("serve: -exposure-rate must be > 0, got %g", exposureRate)
	}
	if exposureBurst < 1 {
		return serveRateLimits{}, usagef("serve: -exposure-burst must be at least 1, got %d", exposureBurst)
	}

	out := serveRateLimits{
		scanSummary:     "off",
		exposureLimiter: api.NewRateLimiter(exposureBurst, exposureRate),
		exposureSummary: fmt.Sprintf("%g/s (burst %d)", exposureRate, exposureBurst),
	}
	if scanRate > 0 {
		out.scanLimiter = api.NewRateLimiter(scanBurst, scanRate)
		out.scanSummary = fmt.Sprintf("%g/s (burst %d)", scanRate, scanBurst)
	}
	return out, nil
}

func runServe(args []string, log *slog.Logger) error {
	return runServeContext(context.Background(), args, log)
}

func runServeContext(parentCtx context.Context, args []string, log *slog.Logger) error {
	fs := newFlagSet("serve")
	assetLists := assetListFlags(fs)
	horizonFlag := fs.String("horizon", "",
		"Horizon base URL to use for scanning (overrides ASSAY_HORIZON_URL)")
	scanName := os.Getenv("ASSAY_SCAN_NETWORK")
	if scanName == "" && os.Getenv("ASSAY_NETWORK") != "" {
		scanName = os.Getenv("ASSAY_NETWORK")
		fmt.Fprintln(os.Stderr, "ASSAY_NETWORK is deprecated for serve; use ASSAY_SCAN_NETWORK or -network")
	}
	var networks serveNetworks
	fs.Var(&networks, "network",
		"network to serve, as NAME or NAME=HORIZON_URL; repeat to serve several (pubnet, testnet, or a private "+
			"passphrase with a URL). Default: the one the Horizon URL serves (env ASSAY_SCAN_NETWORK)")
	cache := cacheFlags(fs)
	skipNetworkCheck := skipNetworkCheckFlag(fs)
	addr := fs.String("addr", ":8080", "listen address")
	historyPath := fs.String("history", "",
		"path to the observation history log (JSON Lines); empty keeps history in memory only")
	historyRetention := fs.Int("history-retention", historystore.DefaultRetention,
		"observations retained per asset (minimum 1)")
	observeFile := fs.String("observe", "",
		"path to asset list file (one CODE-ISSUER per line, or attested.json format) for scheduled observation")
	observeInterval := fs.Duration("observe-interval", 6*time.Hour,
		"interval between scheduled scans of the asset list")
	scanTimeout := fs.Duration("scan-timeout", api.DefaultScanTimeout,
		"deadline for one /api/v1/scan or /api/v1/attestation request; must be positive")
	scanRateDefault, scanRateEnvErr := envFloat64("ASSAY_SCAN_RATE", 0)
	scanBurstDefault, scanBurstEnvErr := envInt("ASSAY_SCAN_BURST", defaultScanBurst)
	exposureRateDefault, exposureRateEnvErr := envFloat64("ASSAY_EXPOSURE_RATE", api.DefaultExposureRate)
	exposureBurstDefault, exposureBurstEnvErr := envInt("ASSAY_EXPOSURE_BURST", api.DefaultExposureBurst)
	scanRate := fs.Float64("scan-rate", scanRateDefault,
		"per-client /api/v1/scan refill rate in requests per second (0 disables; env ASSAY_SCAN_RATE)")
	scanBurst := fs.Int("scan-burst", scanBurstDefault,
		"per-client /api/v1/scan burst size when -scan-rate > 0 (env ASSAY_SCAN_BURST)")
	exposureRate := fs.Float64("exposure-rate", exposureRateDefault,
		"per-client /api/v1/exposure refill rate in requests per second (env ASSAY_EXPOSURE_RATE)")
	exposureBurst := fs.Int("exposure-burst", exposureBurstDefault,
		"per-client /api/v1/exposure burst size (env ASSAY_EXPOSURE_BURST)")
	trustedProxies := fs.String("trusted-proxies", "",
		"comma-separated CIDRs of trusted reverse proxies whose X-Forwarded-For headers are trusted")
	corsOrigin := fs.String("cors-origin", envOr("ASSAY_CORS_ORIGIN", "*"),
		"allowed CORS origin for /api/ paths: \"*\" (default) allows any, empty disables, a specific origin is echoed only when it matches")
	attestedPath := fs.String("attested", "",
		"attested-set file (attested.json format) whose registry freshness /readyz reports; empty leaves it unconfigured")
	registryRPC := fs.String("registry-rpc", envOr("ASSAY_RPC_URL", registry.DefaultRPCURL),
		"Soroban RPC endpoint -attested reads the registry through (env ASSAY_RPC_URL)")
	stalenessWindow := fs.Duration("staleness-window", 0,
		"age after which an attestation in the -attested set counts as stale; 0 uses the file's cadence")
	verifierDir := fs.String("verifier-dir", os.Getenv("ASSAY_VERIFIER_DIR"),
		"directory holding the bundle verifier (assay.wasm and wasm_exec.js, from make verifier-wasm) "+
			"served at /verify; empty serves the page without the module (env ASSAY_VERIFIER_DIR)")
	recordDir := fs.String("record", "",
		"save every upstream response the server fetches into DIR, written on shutdown, for later -replay")
	replayDir := fs.String("replay", "",
		"serve every upstream response from a recording made with -record; an unrecorded request fails instead of reaching the network")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	flagSet := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { flagSet[f.Name] = true })
	if !flagSet["scan-rate"] && scanRateEnvErr != nil {
		return scanRateEnvErr
	}
	if !flagSet["scan-burst"] && scanBurstEnvErr != nil {
		return scanBurstEnvErr
	}
	if !flagSet["exposure-rate"] && exposureRateEnvErr != nil {
		return exposureRateEnvErr
	}
	if !flagSet["exposure-burst"] && exposureBurstEnvErr != nil {
		return exposureBurstEnvErr
	}
	scanBurstExplicit := flagSet["scan-burst"] || strings.TrimSpace(os.Getenv("ASSAY_SCAN_BURST")) != ""
	limits, err := buildServeRateLimits(*scanRate, *scanBurst, scanBurstExplicit, *exposureRate, *exposureBurst)
	if err != nil {
		return err
	}
	if *recordDir != "" && *replayDir != "" {
		return usagef("serve: -record and -replay are mutually exclusive")
	}
	if *historyRetention < 1 {
		return usagef("serve: -history-retention must be at least 1, got %d", *historyRetention)
	}
	if err := checkTimeout("serve", "scan-timeout", *scanTimeout); err != nil {
		return err
	}

	if len(networks) == 0 && scanName != "" {
		// ASSAY_SCAN_NETWORK is the default for a single -network.
		if err := networks.Set(scanName); err != nil {
			return usagef("ASSAY_SCAN_NETWORK: %v", err)
		}
	}
	lists, cacheOpts := assetLists(), cache()
	scanners, defaultNetwork, err := serveScanners(networks, *horizonFlag,
		os.Getenv("ASSAY_HORIZON_URL"), os.Getenv("ASSAY_SAC_ADMIN_RPC_URL"),
		func() *scan.Scanner { return newScanner(lists, cacheOpts) })
	if err != nil {
		return err
	}
	if len(scanners) > 1 && (*recordDir != "" || *replayDir != "") {
		return usagef("serve: -record and -replay capture one upstream and cannot be combined with several -network values")
	}
	if len(scanners) == 1 {
		// Keep the single-network process environment exactly as before, so
		// anything else in this process that reads ASSAY_HORIZON_URL sees the
		// Horizon serve is reading.
		os.Setenv("ASSAY_HORIZON_URL", scanners[defaultNetwork].Horizon.BaseURL) // nolint:errcheck
	}

	// The server is where a list configuration matters most: every scan it
	// serves consults the same configured lists, attributed the same way, and
	// records them in the observation history like any other evidence.
	srv := api.NewServer(log)
	srv.ScanTimeout = *scanTimeout
	srv.ScanLimiter = limits.scanLimiter
	srv.ExposureLimiter = limits.exposureLimiter
	if *trustedProxies != "" {
		proxies, err := api.ParseTrustedProxies(*trustedProxies)
		if err != nil {
			return fmt.Errorf("serve: trusted-proxies: %w", err)
		}
		srv.TrustedProxies = proxies
	}
	srv.CORSOrigin = *corsOrigin
	srv.Scanner = scanners[defaultNetwork]
	if *verifierDir != "" {
		module, err := api.LoadVerifierModule(*verifierDir)
		if err != nil {
			return usagef("serve: -verifier-dir: %v", err)
		}
		srv.Verifier = module
	}
	if len(scanners) > 1 {
		srv.Networks = scanners
	}
	finishRecording, err := serveRecording(srv.Scanner, *recordDir, *replayDir, log)
	if err != nil {
		return err
	}
	// Runs on every exit path, including a failed listen, so a recording is
	// written whenever the server stops.
	defer finishRecording()
	if *skipNetworkCheck {
		fmt.Fprintln(os.Stderr, "assay: warning: skipping Horizon network_passphrase check (-skip-network-check); evidence is not verified against the Horizon root document")
		for _, sc := range scanners {
			sc.SkipNetworkCheck = true
		}
	} else if *replayDir == "" {
		verifyCtx, cancel := context.WithTimeout(parentCtx, 15*time.Second)
		for n, sc := range scanners {
			if err := sc.Horizon.EnsureVerified(verifyCtx, n); err != nil {
				cancel()
				return fmt.Errorf("serve: verify Horizon network passphrase for %s: %w", api.NetworkName(n), err)
			}
		}
		cancel()
	}
	// Set before srv.Handler(), which builds the readiness prober once and
	// captures the registry prober then.
	srv.RegistryStaleness = registryStalenessProber(*attestedPath, *registryRPC, *stalenessWindow)
	if p := srv.RegistryStaleness; p != nil && p.ConfigurationError != "" {
		log.Warn("serve: registry staleness misconfigured; /readyz will report it as unknown", "err", p.ConfigurationError)
	}
	historyStore, err := openHistoryForNetwork(*historyPath, *historyRetention, string(srv.Scanner.Network))
	if err != nil {
		return err
	}
	srv.History = historyStore
	defer func() { _ = historyStore.Close() }()
	if len(scanners) > 1 {
		// Each network keeps its own single-network history, in the log format
		// every history file uses. The default network keeps -history PATH, so
		// an existing log is still read by the same server; every other network
		// is kept in PATH.<name> (in memory when -history is not set).
		srv.Histories = map[horizon.Network]*historystore.Store{defaultNetwork: historyStore}
		for _, spec := range networks {
			if spec.network == defaultNetwork {
				continue
			}
			path := ""
			if *historyPath != "" {
				path = *historyPath + "." + spec.name
			}
			st, err := openHistoryForNetwork(path, *historyRetention, string(spec.network))
			if err != nil {
				return err
			}
			srv.Histories[spec.network] = st
			defer func() { _ = st.Close() }()
		}
	}

	// Parse the observation list before Handler builds the readiness prober,
	// so the prober captures the scheduler state it reports on.
	var observeAssets []mechanics.Asset
	if *observeFile != "" {
		assets, err := parseAssetListFile(*observeFile)
		if err != nil {
			return fmt.Errorf("serve: observe: %w", err)
		}
		observeAssets = assets
		if len(assets) > 0 {
			srv.Scheduler = api.NewSchedulerState(*observeInterval)
		}
	}

	httpSrv := newHTTPServer(*addr, srv.Handler(), *scanTimeout)
	// Open SSE streams only watch the request context, which Shutdown does not
	// cancel. Registering the server's shutdown hook ends those streams so
	// Shutdown returns promptly instead of hitting its ten-second deadline.
	httpSrv.RegisterOnShutdown(srv.Shutdown)

	ctx, stop := signal.NotifyContext(parentCtx, syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	// Start scheduled observation if configured.
	if *observeFile != "" {
		if len(observeAssets) == 0 {
			log.Info("serve: observe: asset list is empty, no scheduled scans")
		} else {
			log.Info("serve: observe: scheduled scans enabled", "assets", len(observeAssets), "interval", *observeInterval)
			go runScheduledObservation(ctx, log, srv.Scanner, srv, observeAssets, *observeInterval)
		}
	}

	errChan := make(chan error, 1)
	go func() {
		for n, sc := range scanners {
			log.Info("assay serving network", "network", api.NetworkName(n),
				"horizon", sc.Horizon.BaseURL, "default", n == defaultNetwork)
		}
		log.Info("assay listening", "addr", *addr, "history", *historyPath,
			"network", srv.Scanner.Network, "horizon", srv.Scanner.Horizon.BaseURL,
			"scan_limit", limits.scanSummary, "exposure_limit", limits.exposureSummary)
		if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
			errChan <- err
		}
	}()

	select {
	case err := <-errChan:
		return err
	case <-ctx.Done():
		log.Info("shutting down server gracefully")
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := httpSrv.Shutdown(shutdownCtx); err != nil {
			return fmt.Errorf("serve: shutdown: %w", err)
		}
		return nil
	}
}

// serveRecording wires -record or -replay into the server's scanner, through
// the same transport seam `scan -record/-replay` uses, so every scan the server
// runs (single-asset, holder, exposure, attestation, scheduled observation)
// fetches through it. The returned func must run when the server stops: a
// recorder writes its manifest and bodies only then.
//
// Replay is what makes the browser end-to-end tests offline (#612): the UI is
// exercised against real recorded responses, and an unrecorded request is an
// error the scan reports rather than a silent trip to the network.
func serveRecording(s *scan.Scanner, recordDir, replayDir string, log *slog.Logger) (func(), error) {
	switch {
	case recordDir != "":
		rec, err := replay.NewRecorder(recordDir, s.Horizon.HTTP.Transport)
		if err != nil {
			return func() {}, fmt.Errorf("serve: record: %w", err)
		}
		wireTransport(s, rec)
		log.Info("serve: recording upstream responses; written on shutdown", "dir", recordDir)
		return func() {
			if err := rec.Close(); err != nil {
				log.Error("serve: recording not written", "dir", recordDir, "err", err)
				return
			}
			log.Info("serve: recording written", "dir", recordDir)
		}, nil
	case replayDir != "":
		rp, err := replay.NewReplayer(replayDir)
		if err != nil {
			return func() {}, fmt.Errorf("serve: replay: %w", err)
		}
		wireTransport(s, rp)
		// Replay mode serves recorded responses with no network access; skip the
		// Horizon root passphrase fetch so recordings without "/" still replay.
		s.SkipNetworkCheck = true
		log.Info("serve: replaying upstream responses; the network is never reached", "dir", replayDir)
		return func() {}, nil
	}
	return func() {}, nil
}

const serverWriteTimeoutMargin = 30 * time.Second

// newHTTPServer builds the production server. Its WriteTimeout must outlast
// the longest handler deadline, the exposure page or a configured scan
// timeout, or a slow scan's answer would be cut off mid-write.
func newHTTPServer(addr string, handler http.Handler, scanTimeout time.Duration) *http.Server {
	longest := max(api.DefaultExposureTimeout, scanTimeout)
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      longest + serverWriteTimeoutMargin,
		IdleTimeout:       120 * time.Second,
	}
}

func parseAssetListFile(path string) ([]mechanics.Asset, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read asset list: %w", err)
	}
	text := strings.TrimPrefix(string(data), "\ufeff")
	trimmed := strings.TrimSpace(text)
	if trimmed == "" {
		return nil, nil
	}
	if strings.HasPrefix(trimmed, "{") || strings.HasPrefix(trimmed, "[") {
		return parseAttestedAssetList([]byte(trimmed))
	}
	return parseTextAssetList(text)
}

func parseTextAssetList(text string) ([]mechanics.Asset, error) {
	var assets []mechanics.Asset
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		asset, err := scan.ParseAsset(line)
		if err != nil {
			return nil, fmt.Errorf("line %d: parse asset %q: %w", i+1, line, err)
		}
		assets = append(assets, asset)
	}
	return assets, nil
}

func parseAttestedAssetList(data []byte) ([]mechanics.Asset, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return nil, fmt.Errorf("parse attested JSON: expected an object with an \"assets\" array: %w", err)
	}
	rawAssets, ok := top["assets"]
	if !ok {
		return nil, fmt.Errorf("parse attested JSON: missing \"assets\" key")
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(rawAssets, &entries); err != nil {
		return nil, fmt.Errorf("parse attested JSON: \"assets\" must be an array: %w", err)
	}
	assets := make([]mechanics.Asset, 0, len(entries))
	for i, raw := range entries {
		var entry map[string]json.RawMessage
		if err := json.Unmarshal(raw, &entry); err != nil {
			return nil, fmt.Errorf("parse attested JSON: assets[%d]: expected an object: %w", i, err)
		}
		rawAsset, ok := entry["asset"]
		if !ok {
			return nil, fmt.Errorf("parse attested JSON: assets[%d]: missing \"asset\" key", i)
		}
		var name string
		if err := json.Unmarshal(rawAsset, &name); err != nil {
			return nil, fmt.Errorf("parse attested JSON: assets[%d].asset: expected a string: %w", i, err)
		}
		asset, err := scan.ParseAsset(name)
		if err != nil {
			return nil, fmt.Errorf("parse attested JSON: assets[%d].asset %q: %w", i, name, err)
		}
		assets = append(assets, asset)
	}
	return assets, nil
}

type scheduledScanner interface {
	Scan(ctx context.Context, a mechanics.Asset) (*mechanics.Report, error)
}

func runScheduledObservation(ctx context.Context, log *slog.Logger, scanner scheduledScanner, srv *api.Server, assets []mechanics.Asset, interval time.Duration) {
	var state *api.SchedulerState
	if srv != nil {
		state = srv.Scheduler
	}
	runRound := func() {
		if state != nil {
			state.RecordStart()
		}
		failures := scanAll(ctx, log, scanner, srv, assets)
		if state == nil {
			return
		}
		if ctx.Err() != nil {
			// The round was cancelled mid-flight; do not record it as a
			// success or a failure.
			return
		}
		if failures > 0 {
			state.RecordFailure(fmt.Errorf("%d of %d scheduled scans failed", failures, len(assets)))
			return
		}
		state.RecordSuccess()
	}

	// Run an initial scan immediately.
	runRound()

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			runRound()
		}
	}
}

func scanAll(ctx context.Context, log *slog.Logger, scanner scheduledScanner, srv *api.Server, assets []mechanics.Asset) int {
	failures := 0
	for _, asset := range assets {
		select {
		case <-ctx.Done():
			return failures
		default:
		}

		scanCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
		report, err := scanner.Scan(scanCtx, asset)
		cancel()

		if err != nil {
			log.Error("scheduled scan failed", "asset", asset.String(), "err", err)
			failures++
			continue
		}

		// Record observation through the server so any transition is
		// published to SSE clients exactly once.
		if srv != nil && srv.History != nil {
			obs := temporal.ObservationFromReport(report)
			if err := srv.RecordObservation(asset.String(), obs); err != nil {
				log.Error("scheduled scan: history append failed", "asset", asset.String(), "err", err)
				failures++
				continue
			}
		}

		log.Info("scheduled scan completed", "asset", asset.String(), "severity", report.Severity.String())
	}
	return failures
}
