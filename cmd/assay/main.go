// Command assay scans Stellar assets for issuer trap mechanics.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/use-assay/assay/internal/api"
	"github.com/use-assay/assay/internal/attest"
	"github.com/use-assay/assay/internal/bundle"
	// Aliased because this file already has a local history() for the CLI's
	// evidence view; this package is the persisted observation store behind the
	// HTTP endpoint, a different thing.
	historystore "github.com/use-assay/assay/internal/history"
	"github.com/use-assay/assay/internal/mechanics"
	"github.com/use-assay/assay/internal/registry"
	"github.com/use-assay/assay/internal/replay"
	"github.com/use-assay/assay/internal/scan"
	"github.com/use-assay/assay/internal/temporal"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		var exitErr *commandExitError
		if errors.As(err, &exitErr) {
			if exitErr.err == nil {
				os.Exit(exitErr.code)
			}
			fmt.Fprintln(os.Stderr, "assay:", exitErr.err)
			os.Exit(exitErr.code)
		}
		fmt.Fprintln(os.Stderr, "assay:", err)
		os.Exit(exitCodeForError(err))
	}
}

// commandDeps are the process-level dependencies the subcommands use. They are
// grouped so dispatch, flag handling and output formatting can be tested
// without a network or a real server. The CLI is how the attestation pipeline
// is driven — `make attest` shells out to `assay attestation -raw` and pipes
// the output into a transaction — so its parsing and formatting is a contract
// worth pinning.
type commandDeps struct {
	stdout io.Writer
	stderr io.Writer
	// scan fetches and classifies one asset. It is injected so tests never
	// touch the network.
	scan func(context.Context, mechanics.Asset) (*mechanics.Report, error)
	// scanner builds a production Scanner for the given SEP-0042 lists and
	// cache policy. It is injected so a test can observe what a command wires
	// without constructing a transport.
	scanner func([]string, scan.Options) *scan.Scanner
	// serve starts the HTTP API. It is injected so dispatch can be tested
	// without binding a port.
	serve func([]string, *slog.Logger) error
	// registryReader builds the on-chain reader verify compares a scan with,
	// for an RPC URL, a registry contract and a registry network. It is
	// injected so verify can run without a chain.
	registryReader func(rpcURL, contract, network string) registryReader
}

// defaultDeps wires the real production sources.
func defaultDeps() commandDeps {
	return commandDeps{
		stdout: os.Stdout,
		stderr: os.Stderr,
		scan: func(ctx context.Context, a mechanics.Asset) (*mechanics.Report, error) {
			return scan.New().Scan(ctx, a)
		},
		scanner:        newScanner,
		serve:          runServe,
		registryReader: newRegistryReader,
	}
}

// flagSetOutput is where a command's flag list is printed. It is a variable so
// a test can capture the flags a command registers without starting it.
var flagSetOutput io.Writer = os.Stderr

// newFlagSet is the one place a command's FlagSet is built, so every command
// reports help to the same writer.
func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(flagSetOutput)
	return fs
}

func usage(w io.Writer) {
	_, _ = fmt.Fprint(w, `usage:
  assay scan CODE-ISSUER|C...     classify one asset and print the report as JSON
                                  (a C... SAC address is resolved via Stellar RPC)
  assay attestation CODE-ISSUER   print the on-chain attest() arguments for one asset
  assay verify [-json] [-max-age SECS] [-differential [-rpc URL]]
               [-registry-rpc URL] [-contract C...] [-registry-network NETWORK] [-scan-network NETWORK] CODE-ISSUER
                                  compare a live scan with the on-chain attestation
                                  (with -differential, also re-read issuer flags via RPC)
  assay verify -bundle IN [-json]
                                  verify an offline bundle without a network
  assay diff [-json] A.json B.json
                                  compare two saved reports and print what changed
  assay history [-guarantee] [-raw] [-server URL] CODE-ISSUER
                                  print the asset's observation history
  assay registry-history [-registry-rpc URL] [-rpc URL] [-contract C...] [-registry-network NETWORK] [-json] ASSET
                                  print the registry's attest/revoke events for an asset
                                  (CODE-ISSUER or SAC address), bounded by RPC event retention
  assay verify-preimage [-version VERSION] HASH PREIMAGE
                                  compare a stored hash with canonical preimage bytes
  assay checks                    print every check's ID and description
  assay serve [-addr] [-history PATH] [-history-retention N] [-observe FILE] [-observe-interval DURATION]
              [-attested FILE [-registry-rpc URL] [-staleness-window D]]
                                  serve the HTTP API and UI
  assay healthcheck [-url URL]
                                  probe a running server's /healthz endpoint
  assay doctor [-network testnet|pubnet] [-horizon URL] [-rpc URL]
                [-stellar-expert URL] [-timeout D]
                                  check the runtime configuration and endpoints
  assay version                   print scanner identity, preimage encodings
                                  and build (VCS, Go) information

Commands that scan also accept:
  -cache-directory-ttl D   reuse a curated directory answer for D (0 disables)
  -cache-blocklist-ttl D   reuse a blocklist answer for D (0 disables)
  -cache-asset-ttl D       reuse an asset metadata answer for D (0 disables)
  -no-cache                re-fetch curated sources and asset lists on every scan

Commands that scan the live ledger (scan, attestation, history, serve) accept:
  -network NAME            pubnet (default), testnet or a passphrase with a Horizon URL
                           serve also reads ASSAY_SCAN_NETWORK (formerly ASSAY_NETWORK)

Commands that consume SEP-0042 asset lists (scan, attestation, history, serve)
also accept:
  -asset-lists URL[,URL...]
                           SEP-0042 Stellar Asset Lists to consume
                           (repeatable). No list is used by default.

A C... contract address is accepted by scan in place of CODE-ISSUER: the
contract's name() is read through Stellar RPC and accepted only if re-deriving
its SAC address reproduces the input.

The scan command additionally accepts:
  -record DIR             save every upstream response into DIR with a
                          manifest, for later -replay
  -replay DIR             serve every upstream response from a recording;
                          an unrecorded request fails loudly instead of
                          reaching the network

The attestation command additionally accepts:
  -preimage-version V     render the preimage under encoding V (v1, v2, v3,
                          v4 or assay-evidence-vN) instead of the one the
                          report binds, so an already-recorded hash can be
                          reproduced from a fresh scan
  -bundle OUT             also write an offline verification bundle (raw
                          source bytes, report, preimage, digest) to OUT

The history command additionally accepts:
  -server URL             fetch history from a running assay server instead of
                          computing from a local scan (e.g. http://localhost:8080)

The verify command additionally accepts:
  -registry-rpc URL       Soroban RPC endpoint for the registry (env ASSAY_RPC_URL)
  -contract ID            registry contract id (env ASSAY_CONTRACT_ID)
  -scan-network NAME      live Horizon scan network (env ASSAY_SCAN_NETWORK)
  -registry-network NAME  registry SAC network (env ASSAY_REGISTRY_NETWORK)
  -network NAME           legacy alias for -registry-network

The serve command additionally accepts:
  -history-retention N    observations kept per asset (default 256)
  -observe FILE           path to asset list file (text lines or attested.json) for scheduled observation
  -observe-interval DURATION
                          interval between scheduled scans (default 6h)
  -scan-rate RPS          per-client /api/v1/scan refill rate in requests/s (default 0: off; env ASSAY_SCAN_RATE)
  -scan-burst N           per-client /api/v1/scan burst size when -scan-rate > 0 (default 10; env ASSAY_SCAN_BURST)
  -exposure-rate RPS      per-client /api/v1/exposure refill rate in requests/s (default 1; env ASSAY_EXPOSURE_RATE)
  -exposure-burst N       per-client /api/v1/exposure burst size (default 5; env ASSAY_EXPOSURE_BURST)
  -trusted-proxies CIDR[,CIDR...]
                          trusted reverse proxy CIDRs for rate limiting
  -attested FILE          attested-set file (attested.json format); /readyz
                          then reports the registry's attested, unattested
                          and stale counts for that set
  -registry-rpc URL       Soroban RPC endpoint -attested reads through
                          (env ASSAY_RPC_URL)
  -staleness-window D     attestation age that counts as stale (default: the
                          file's cadence)
`)
}

func run(args []string) error { return runWith(args, defaultDeps()) }

// runWith is the testable entry point: it performs dispatch only, consuming
// output writers and a scan function from d.
func runWith(args []string, d commandDeps) error {
	if len(args) == 0 {
		usage(d.stderr)
		return usagef("no command given")
	}

	log := slog.New(slog.NewTextHandler(d.stderr, nil))

	switch args[0] {
	case "scan":
		return runScan(args[1:], d)
	case "attestation":
		return runAttestation(args[1:], d)
	case "history":
		return runHistory(args[1:], d)
	case "verify":
		return runVerify(args[1:], d)
	case "diff":
		return runDiff(args[1:], d)
	case "registry-history":
		return runRegistryHistory(args[1:], d)
	case "verify-preimage":
		return runVerifyPreimageWith(args[1:], d.stdout)
	case "checks":
		return runChecks(args[1:], d)
	case "serve":
		return d.serve(args[1:], log)
	case "doctor":
		return runDoctor(args[1:], d)
	case "healthcheck":
		return runHealthcheck(args[1:])
	case "version", "-version", "--version":
		// The identity form works both as a subcommand and as the
		// conventional top-level flag, so `assay version`, `assay -version`
		// and `assay --version` all answer the same thing.
		return runVersion(args[1:], d)
	default:
		usage(d.stderr)
		return usagef("unknown command %q", args[0])
	}
}

func runScan(args []string, d commandDeps) error {
	fs := newFlagSet("scan")
	assetLists := assetListFlags(fs)
	horizonURL := fs.String("horizon", "",
		"Horizon base URL to use for scanning (overrides ASSAY_HORIZON_URL)")
	network := networkFlag(fs, "")
	cache := cacheFlags(fs)
	recordDir := fs.String("record", "",
		"save every upstream response into DIR for later -replay")
	replayDir := fs.String("replay", "",
		"serve every upstream response from a recording made with -record")
	fromPath := fs.String("from", "",
		"read assets from PATH, one per line (- for stdin); prints NDJSON in input order")
	parallel := fs.Int("parallel", 2, "with -from, number of concurrent scans (1-8)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if *fromPath != "" {
		if fs.NArg() != 0 {
			return usagef("scan: -from cannot be combined with a positional asset")
		}
		if *parallel < 1 || *parallel > 8 {
			return usagef("scan: -parallel must be between 1 and 8")
		}
	} else if fs.NArg() != 1 {
		return usagef("scan takes exactly one asset (CODE-ISSUER or a C… SAC address)")
	}
	if *recordDir != "" && *replayDir != "" {
		return fmt.Errorf("-record and -replay are mutually exclusive")
	}

	// Resolve the Horizon URL: flag takes precedence, then environment variable.
	hz := *horizonURL
	if hz == "" {
		hz = os.Getenv("ASSAY_HORIZON_URL")
	}
	hz, declare, err := selectNetwork(*network, hz)
	if err != nil {
		return err
	}
	d = declareNetwork(d, declare)
	// Set the env var so that scan.New() picks it up.
	os.Setenv("ASSAY_HORIZON_URL", hz) // nolint:errcheck

	scanFn, finish, scanner, err := scanFuncForRecording(assetLists(), cache(), d, *recordDir, *replayDir)
	if err != nil {
		return err
	}
	// A recording is closed even when the scan fails: a failed live scan is
	// exactly the case worth reproducing, so everything it did fetch is kept.
	defer finish()

	if *fromPath != "" {
		return runScanFrom(*fromPath, *parallel, d, scanFn, scanner, assetLists(), cache())
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	input := fs.Arg(0)
	var asset mechanics.Asset
	if scan.IsContractAddress(input) {
		// A C… input is resolved through Stellar RPC before it can be scanned.
		if scanner == nil {
			scanner = d.scanner(assetLists(), cache())
		}
		asset, err = scanner.ResolveAsset(ctx, input)
	} else {
		asset, err = scan.ParseAsset(input)
	}
	if err != nil {
		return fmt.Errorf("scan: %w", err)
	}

	report, err := scanFn(ctx, asset)
	if err != nil {
		return err
	}

	enc := json.NewEncoder(d.stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(report); err != nil {
		return fmt.Errorf("scan: write report: %w", err)
	}
	return nil
}

// scanLineResult is one NDJSON line from scan -from: either a report or a
// per-asset failure with its classified exit code.
type scanLineResult struct {
	Asset    string            `json:"asset"`
	Report   *mechanics.Report `json:"report,omitempty"`
	Error    string            `json:"error,omitempty"`
	ExitCode int               `json:"exit_code,omitempty"`
}

// runScanFrom scans many assets with bounded concurrency, keeps output in
// input order and returns a commandExitError carrying the most severe class
// seen when any line failed. Blank lines and # comments are skipped.
func runScanFrom(path string, parallel int, d commandDeps, scanFn func(context.Context, mechanics.Asset) (*mechanics.Report, error), scanner *scan.Scanner, lists []string, opts scan.Options) error {
	var reader io.Reader
	if path == "-" {
		reader = os.Stdin
	} else {
		f, err := os.Open(path)
		if err != nil {
			return fmt.Errorf("scan -from: %w", err)
		}
		defer func() { _ = f.Close() }()
		reader = f
	}

	var inputs []string
	sc := bufio.NewScanner(reader)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		inputs = append(inputs, line)
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("scan -from: %w", err)
	}
	if scanner == nil {
		scanner = d.scanner(lists, opts)
	}

	results := make([]scanLineResult, len(inputs))
	jobs := make(chan int)
	var wg sync.WaitGroup
	workers := parallel
	if workers > len(inputs) {
		workers = len(inputs)
	}
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				results[i] = scanOneFrom(inputs[i], scanFn, scanner)
			}
		}()
	}
	for i := range inputs {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	enc := json.NewEncoder(d.stdout)
	worst := exitSuccess
	for _, r := range results {
		if err := enc.Encode(r); err != nil {
			return fmt.Errorf("scan -from: write result: %w", err)
		}
		if r.ExitCode > worst {
			worst = r.ExitCode
		}
	}
	if worst != exitSuccess {
		return &commandExitError{code: worst}
	}
	return nil
}

func scanOneFrom(line string, scanFn func(context.Context, mechanics.Asset) (*mechanics.Report, error), scanner *scan.Scanner) scanLineResult {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	var (
		asset mechanics.Asset
		err   error
	)
	if scan.IsContractAddress(line) {
		asset, err = scanner.ResolveAsset(ctx, line)
	} else {
		asset, err = scan.ParseAsset(line)
	}
	if err != nil {
		return scanLineResult{Asset: line, Error: "scan: " + err.Error(), ExitCode: exitCodeForError(fmt.Errorf("scan: %w", err))}
	}
	report, err := scanFn(ctx, asset)
	if err != nil {
		return scanLineResult{Asset: line, Error: err.Error(), ExitCode: exitCodeForError(err)}
	}
	return scanLineResult{Asset: line, Report: report}
}

// scanFuncForRecording returns the scan function for the scanning subcommands
// plus a finish hook that must run after the scan, whatever its outcome.
//
// With neither flag it returns the injected dependency unchanged, so dispatch
// tests never construct a scanner or touch a transport. -record wraps the
// fetchers' transport in a recorder; -replay replaces it with the recording.
// Nothing else about the scan changes — same fetches, same engine — which is
// what makes a replayed report comparable to the recorded one.
func scanFuncForRecording(lists []string, opts scan.Options, d commandDeps, recordDir, replayDir string) (func(context.Context, mechanics.Asset) (*mechanics.Report, error), func(), *scan.Scanner, error) {
	if recordDir == "" && replayDir == "" {
		return scanFuncFor(lists, opts, d), func() {}, nil, nil
	}
	scanner := d.scanner(lists, opts)

	if recordDir != "" {
		rec, err := replay.NewRecorder(recordDir, scanner.Horizon.HTTP.Transport)
		if err != nil {
			return nil, func() {}, nil, fmt.Errorf("record: %w", err)
		}
		wireTransport(scanner, rec)
		return scanner.Scan, func() {
			if err := rec.Close(); err != nil {
				// The scan's report is already on stdout or already failed;
				// the recording failing must not mask either, but it must be
				// said out loud — a silently missing recording turns the
				// next -replay into a confusing "unrecorded request".
				_, _ = fmt.Fprintln(d.stderr, "assay: recording not written:", err)
			}
		}, scanner, nil
	}

	rp, err := replay.NewReplayer(replayDir)
	if err != nil {
		return nil, func() {}, nil, fmt.Errorf("replay: %w", err)
	}
	wireTransport(scanner, rp)
	return scanner.Scan, func() {}, scanner, nil
}

// wireTransport points every fetcher's client at the same transport. The
// fetchers build their http.Clients with the default transport and a timeout;
// replacing the transport is the one seam every source shares.
func wireTransport(s *scan.Scanner, rt http.RoundTripper) {
	for _, c := range []*http.Client{
		s.Horizon.HTTP, s.Toml.HTTP, s.Expert.HTTP, s.Lists.HTTP, s.RPC,
	} {
		if c == nil {
			continue
		}
		c.Transport = rt
	}
}

// scanFuncFor returns the scan function the scanning subcommands use. When no
// SEP-0042 list is configured it returns the injected dependency, so dispatch
// tests never touch the network; when lists are named it wires a production
// scanner configured to consult them.
func scanFuncFor(lists []string, opts scan.Options, d commandDeps) func(context.Context, mechanics.Asset) (*mechanics.Report, error) {
	if len(lists) == 0 && opts == scan.DefaultOptions() {
		return d.scan
	}
	return d.scanner(lists, opts).Scan
}

// assetListFlags registers the -asset-lists flag shared by every command that
// scans, and returns a constructor for the URLs it names.
//
// No list is a default, and that is deliberate: shipping one would hard-code a
// provider's curation as authoritative for every scan, and would add evidence
// to every report — which changes every evidence_hash, including for assets
// already attested. A caller opts in, and each list it names is attributed
// separately by name and URL. See docs/asset-lists.md.
func assetListFlags(fs *flag.FlagSet) func() []string {
	var urls listFlag
	fs.Var(&urls, "asset-lists",
		"SEP-0042 Stellar Asset List URLs to consume, comma-separated or repeated; none by default")
	return func() []string {
		return append([]string(nil), urls...)
	}
}

// newScanner returns a production Scanner configured to consult the given
// SEP-0042 asset lists under the given reputation cache policy.
func newScanner(lists []string, opts scan.Options) *scan.Scanner {
	sc := scan.NewWithOptions(opts)
	sc.AssetListURLs = lists
	return sc
}

// cacheFlags registers the reputation-cache flags shared by every command that
// scans, and returns the policy they describe. docs/caching.md tells an operator
// to reach for these flags, so every command the document names has to register
// them.
func cacheFlags(fs *flag.FlagSet) func() scan.Options {
	defaults := scan.DefaultOptions()
	directoryTTL := fs.Duration("cache-directory-ttl", defaults.ReputationDirectoryTTL,
		"reuse a curated directory answer for this long (0 disables)")
	blocklistTTL := fs.Duration("cache-blocklist-ttl", defaults.ReputationBlocklistTTL,
		"reuse a blocklist answer for this long (0 disables)")
	assetTTL := fs.Duration("cache-asset-ttl", defaults.ReputationAssetTTL,
		"reuse an asset metadata answer for this long (0 disables)")
	noCache := fs.Bool("no-cache", false, "re-fetch curated sources and asset lists on every scan")
	return func() scan.Options {
		opts := scan.Options{
			ReputationDirectoryTTL: *directoryTTL,
			ReputationBlocklistTTL: *blocklistTTL,
			ReputationAssetTTL:     *assetTTL,
			NoReputationCache:      *noCache,
			AssetListTTL:           defaults.AssetListTTL,
		}
		// -no-cache means every consumed signal is re-read, not only the
		// reputation endpoints; a cached asset list would contradict its help.
		if *noCache {
			opts.AssetListTTL = 0
		}
		return opts
	}
}

// listFlag collects repeated -asset-lists values as well as comma-separated
// ones, so both forms work:
//
//	-asset-lists=a,b -asset-lists=c
//	-asset-lists a -asset-lists b
type listFlag []string

func (l *listFlag) String() string { return strings.Join(*l, ",") }

func (l *listFlag) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		if p := strings.TrimSpace(part); p != "" {
			*l = append(*l, p)
		}
	}
	return nil
}

// runAttestation prints the arguments of an on-chain attest() call for one
// asset, derived from a live scan.
//
// It deliberately does not submit anything. Signing belongs to whoever holds
// the attester key, and keeping derivation separate from submission means the
// numbers going on-chain can be inspected — and the evidence hash independently
// recomputed from -preimage — before a key ever touches them.
//
// -preimage-version renders the report under a historical encoding instead of
// the newest one it binds: reproducing an attestation already on chain means
// re-deriving the bytes it was actually hashed over. The flag takes v1 … v4
// or the full assay-evidence-vN line; an empty value keeps the default
// (newest binding wins). A verifier compares like with like because of it.
func runAttestation(args []string, d commandDeps) error {
	fs := newFlagSet("attestation")
	assetLists := assetListFlags(fs)
	horizonFlag := fs.String("horizon", "",
		"Horizon base URL to use for scanning (overrides ASSAY_HORIZON_URL)")
	network := networkFlag(fs, "")
	cache := cacheFlags(fs)
	preimage := fs.Bool("preimage", false, "include the canonical bytes evidence_hash commits to")
	raw := fs.Bool("raw", false, "print only the attest() arguments, tab-separated, for scripting")
	preimageVersion := fs.String("preimage-version", "",
		"render the preimage under this encoding: v1, v2, v3, v4 or a full assay-evidence-vN line (default: the one the report binds)")
	bundleOut := fs.String("bundle", "",
		"also write an offline verification bundle (raw source bytes, report, preimage, digest) to this path")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("attestation takes exactly one asset (CODE-ISSUER)")
	}
	// The encoding is validated before the live scan: a mistyped version is a
	// usage error, and discovering it after a 30-second fetch would waste the
	// fetch and muddy the error.
	if *preimageVersion != "" {
		if _, err := attest.NormalizePreimageVersion(*preimageVersion); err != nil {
			return fmt.Errorf("attestation: %w", err)
		}
	}
	asset, err := scan.ParseAsset(fs.Arg(0))
	if err != nil {
		return fmt.Errorf("attestation: %w", err)
	}

	// Resolve the Horizon URL: flag takes precedence, then environment variable.
	hz := *horizonFlag
	if hz == "" {
		hz = os.Getenv("ASSAY_HORIZON_URL")
	}
	hz, declare, err := selectNetwork(*network, hz)
	if err != nil {
		return err
	}
	d = declareNetwork(d, declare)
	// Set the env var so that scan.New() picks it up.
	os.Setenv("ASSAY_HORIZON_URL", hz) // nolint:errcheck

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	scanFn := scanFuncFor(assetLists(), cache(), d)
	finish := func() {}
	recordingDir := ""
	if *bundleOut != "" {
		dir, err := os.MkdirTemp("", "assay-bundle-*")
		if err != nil {
			return fmt.Errorf("create bundle recording directory: %w", err)
		}
		defer func() { _ = os.RemoveAll(dir) }()
		recordingDir = dir
		// Record into a private directory first; the archive is written only
		// after the report is derived, so a failed scan leaves no half bundle.
		scanFn, finish, _, err = scanFuncForRecording(assetLists(), cache(), d, recordingDir, "")
		if err != nil {
			return err
		}
	}

	report, err := scanFn(ctx, asset)
	if err != nil {
		return err
	}
	// Derivation happens before any output. An undetermined scan has no
	// attestation to print, and nothing may reach stdout that a pipeline could
	// mistake for values.
	params, err := attest.FromReportAs(report, *preimageVersion)
	if err != nil {
		return fmt.Errorf("attestation: %w", err)
	}

	if *bundleOut != "" {
		// Close the recording before packaging: the manifest and bodies are
		// written by Close, and a bundle built from a still-open recorder would
		// be missing every response.
		finish()
		if err := bundle.Write(*bundleOut, report, params, recordingDir); err != nil {
			return fmt.Errorf("write verification bundle %s: %w", *bundleOut, err)
		}
		_, _ = fmt.Fprintf(d.stderr, "assay: wrote verification bundle %s\n", *bundleOut)
	}

	if *raw {
		// Without a requested version the format is unchanged: SEVERITY,
		// FLAGS, HASH. With one, a fourth field carries the hash the report
		// renders under the version the current binary would pick, so a
		// caller can tell "the evidence changed" (neither matches the
		// recorded hash) apart from "the recorded hash belongs to another
		// encoding" (only the current rendering matches it).
		if *preimageVersion == "" {
			if _, err := fmt.Fprintf(d.stdout, "%d\t%d\t%s\n", params.Severity, params.Flags, params.EvidenceHash); err != nil {
				return fmt.Errorf("attestation: write: %w", err)
			}
			return nil
		}
		current, err := attest.FromReport(report)
		if err != nil {
			return fmt.Errorf("attestation: %w", err)
		}
		if _, err := fmt.Fprintf(d.stdout, "%d\t%d\t%s\t%s\n",
			params.Severity, params.Flags, params.EvidenceHash, current.EvidenceHash); err != nil {
			return fmt.Errorf("attestation: write: %w", err)
		}
		return nil
	}
	if !*preimage {
		params.Preimage = ""
	}

	enc := json.NewEncoder(d.stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(params); err != nil {
		return fmt.Errorf("attestation: write: %w", err)
	}
	return nil
}

func runHistory(args []string, d commandDeps) error {
	fs := newFlagSet("history")
	assetLists := assetListFlags(fs)
	network := networkFlag(fs, "")
	cache := cacheFlags(fs)
	guarantee := fs.Bool("guarantee", false, "exit non-zero when there is no history")
	raw := fs.Bool("raw", false, "print only the history, tab-separated, for scripting")
	serverURL := fs.String("server", "", "fetch history from a running assay server (e.g. http://localhost:8080)")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("history takes exactly one asset (CODE-ISSUER)")
	}

	asset, err := scan.ParseAsset(fs.Arg(0))
	if err != nil {
		return fmt.Errorf("history: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	var hist []historyEntry

	if *serverURL != "" {
		// Fetch history from server.
		var summary temporal.Summary
		hist, summary, err = fetchHistoryFromServer(ctx, *serverURL, asset.String())
		if err != nil {
			return err
		}
		if len(hist) > 0 {
			printHistorySummary(d.stderr, summary)
		}
	} else {
		// Compute history from local scan (existing behavior).
		hz, declare, err := selectNetwork(*network, os.Getenv("ASSAY_HORIZON_URL"))
		if err != nil {
			return err
		}
		d = declareNetwork(d, declare)
		os.Setenv("ASSAY_HORIZON_URL", hz) // nolint:errcheck
		report, err := scanFuncFor(assetLists(), cache(), d)(ctx, asset)
		if err != nil {
			return err
		}
		hist = history(report)
	}

	if len(hist) == 0 {
		msg := "assay history: no observations for " + asset.String()
		_, _ = fmt.Fprintln(d.stdout, msg)
		if *guarantee {
			return fmt.Errorf("no history")
		}
		return nil
	}

	if *raw {
		for _, h := range hist {
			_, _ = fmt.Fprintf(d.stdout, "%s\t%s\t%s\t%s\n", h.Asset, h.Severity, h.Transition, h.Reason)
		}
		return nil
	}

	enc := json.NewEncoder(d.stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(hist); err != nil {
		return fmt.Errorf("history: write: %w", err)
	}
	return nil
}

// fetchHistoryFromServer fetches history from a running assay server's
// /api/v1/history endpoint and derives, from the recorded observations, the
// transition into each one and a summary of the whole sequence.
//
// The transitions are recomputed with temporal.All over the returned page
// rather than read from the response, so every adjacent pair is compared —
// including a capability added and removed again before the latest scan, which
// a last-pair comparison would show as no change.
func fetchHistoryFromServer(ctx context.Context, serverURL, asset string) ([]historyEntry, temporal.Summary, error) {
	// Ensure serverURL has a scheme.
	if !strings.HasPrefix(serverURL, "http://") && !strings.HasPrefix(serverURL, "https://") {
		serverURL = "http://" + serverURL
	}
	// Trim trailing slash.
	serverURL = strings.TrimSuffix(serverURL, "/")

	reqURL := serverURL + "/api/v1/history?asset=" + url.QueryEscape(asset)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, temporal.Summary{}, fmt.Errorf("history: build request: %w", err)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, temporal.Summary{}, fmt.Errorf("history: request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, temporal.Summary{}, fmt.Errorf("history: server returned %d: %s", resp.StatusCode, string(body))
	}

	// The server returns observations in the temporal.Observation shape, so
	// they decode into that type directly and feed the same detectors the API
	// uses. Only the fields the CLI reads are declared.
	var serverResp struct {
		Observations []temporal.Observation `json:"observations"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&serverResp); err != nil {
		return nil, temporal.Summary{}, fmt.Errorf("history: decode response: %w", err)
	}

	obs := append([]temporal.Observation(nil), serverResp.Observations...)
	sort.SliceStable(obs, func(i, j int) bool { return obs[i].At.Before(obs[j].At) })
	transitions := temporal.All(obs)

	hist := make([]historyEntry, 0, len(obs))
	for i, o := range obs {
		entry := historyEntry{
			Asset:    o.Asset.String(),
			Severity: o.Severity.String(),
			Time:     o.At,
		}
		if i == 0 {
			entry.Transition = "first"
			entry.Reason = "earliest observation returned; there is nothing earlier to compare it with"
		} else {
			entry.Transition, entry.Reason = describeTransition(transitions[i-1])
		}
		if o.Undetermined {
			entry.Reason = "undetermined (" + strings.Join(o.UndeterminedChecks, ", ") + "): " + entry.Reason
		}
		hist = append(hist, entry)
	}
	return hist, temporal.Summarize(obs), nil
}

// describeTransition reduces a derived transition to the term and reason the
// history view prints. A transition that could not be derived prints its state
// (unknown or missing), never "no change".
func describeTransition(t temporal.Transition) (string, string) {
	if t.State != temporal.Valid {
		return string(t.State), t.Reason
	}
	var parts []string
	if len(t.AddedNames) > 0 {
		parts = append(parts, "added "+strings.Join(t.AddedNames, ", "))
	}
	if len(t.RemovedNames) > 0 {
		parts = append(parts, "removed "+strings.Join(t.RemovedNames, ", "))
	}
	if len(parts) == 0 {
		return "no change", "no capability bit moved; severity " +
			t.SeverityBefore.String() + " -> " + t.SeverityAfter.String()
	}
	return strings.Join(parts, "; "), "severity " +
		t.SeverityBefore.String() + " -> " + t.SeverityAfter.String() +
		" (" + string(t.Attribution) + ")"
}

// printHistorySummary writes the whole-sequence capability summary. It goes to
// stderr so the JSON and -raw output on stdout keep their shape.
func printHistorySummary(w io.Writer, s temporal.Summary) {
	none := func(n []string) string {
		if len(n) == 0 {
			return "none"
		}
		return strings.Join(n, ", ")
	}
	_, _ = fmt.Fprintf(w, "assay history: %d observations, state %s\n", s.Count, s.State)
	_, _ = fmt.Fprintf(w, "  capabilities held at any point: %s\n", none(s.HeldNames))
	_, _ = fmt.Fprintf(w, "  held now:                       %s\n", none(s.LatestNames))
	if len(s.WithdrawnNames) > 0 {
		_, _ = fmt.Fprintf(w, "  held earlier, not now:          %s "+
			"(trustlines opened while held may still carry them; see CAP-0035)\n",
			none(s.WithdrawnNames))
	}
	if s.Reason != "" {
		_, _ = fmt.Fprintf(w, "  %s\n", s.Reason)
	}
}

// history extracts the observation history from a report. The observations are
// the evidence entries, in time order. When there are none, it returns an empty
// slice so the caller can print the clear message.
func history(rep *mechanics.Report) []historyEntry {
	if rep == nil {
		return nil
	}
	hist := make([]historyEntry, 0, len(rep.Evidence))
	for _, finding := range rep.Findings {
		for _, e := range finding.Evidence {
			hist = append(hist, historyEntry{
				Asset:      rep.Asset.String(),
				Severity:   rep.Severity.String(),
				Transition: transition(finding, e),
				Reason:     e.Claim,
				Time:       e.RetrievedAt.Time(),
			})
		}
	}
	return hist
}

// transition classifies an observation from the check and source that
// produced it. Claim text may contain issuer-controlled values, so it is
// preserved as the reason but never used to choose the transition.
func transition(finding mechanics.Finding, evidence mechanics.Evidence) string {
	if evidence.Attempted {
		return "not retrievable"
	}
	if finding.Check == "reputation" {
		switch evidence.Source {
		case "stellar.expert/directory":
			switch evidence.Outcome {
			case mechanics.EvidenceOutcomeMalicious:
				return "malicious"
			case mechanics.EvidenceOutcomeListed:
				return "listed as"
			}
		case "stellar.expert/blocked-domains":
			if evidence.Outcome == mechanics.EvidenceOutcomeBlocked {
				return "blocked"
			}
		}
	}
	return "unknown"
}

type historyEntry struct {
	Asset      string    `json:"asset"`
	Severity   string    `json:"severity"`
	Transition string    `json:"transition"`
	Reason     string    `json:"reason"`
	Time       time.Time `json:"time"`
}

// openHistory returns the store serve records into: in memory when no path is
// configured, file-backed when one is, and in both cases bounded by retention
// observations per asset.
func openHistory(path string, retention int) (*historystore.Store, error) {
	return openHistoryForNetwork(path, retention, "")
}

// openHistoryForNetwork is openHistory scoped to the network passphrase the
// server scans, so a history log written on another network is refused on
// startup rather than mixed into this server's observations.
func openHistoryForNetwork(path string, retention int, network string) (*historystore.Store, error) {
	if path == "" {
		return historystore.NewWithRetention(retention), nil
	}
	store, err := historystore.OpenForNetwork(path, retention, historystore.DefaultMaxAssets, network)
	if err != nil {
		return nil, fmt.Errorf("serve: history: %w", err)
	}
	return store, nil
}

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
	network := networkFlag(fs, scanName)
	cache := cacheFlags(fs)
	addr := fs.String("addr", ":8080", "listen address")
	historyPath := fs.String("history", "",
		"path to the observation history log (JSON Lines); empty keeps history in memory only")
	historyRetention := fs.Int("history-retention", historystore.DefaultRetention,
		"observations retained per asset (minimum 1)")
	observeFile := fs.String("observe", "",
		"path to asset list file (one CODE-ISSUER per line, or attested.json format) for scheduled observation")
	observeInterval := fs.Duration("observe-interval", 6*time.Hour,
		"interval between scheduled scans of the asset list")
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
	attestedPath := fs.String("attested", "",
		"attested-set file (attested.json format) whose registry freshness /readyz reports; empty leaves it unconfigured")
	registryRPC := fs.String("registry-rpc", envOr("ASSAY_RPC_URL", registry.DefaultRPCURL),
		"Soroban RPC endpoint -attested reads the registry through (env ASSAY_RPC_URL)")
	stalenessWindow := fs.Duration("staleness-window", 0,
		"age after which an attestation in the -attested set counts as stale; 0 uses the file's cadence")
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
	if *historyRetention < 1 {
		return usagef("serve: -history-retention must be at least 1, got %d", *historyRetention)
	}

	// Resolve the Horizon URL: flag takes precedence, then environment variable.
	hz := *horizonFlag
	if hz == "" {
		hz = os.Getenv("ASSAY_HORIZON_URL")
	}
	hz, declare, err := selectNetwork(*network, hz)
	if err != nil {
		return err
	}
	// Set the env var so that newScanner() / scan.New() picks it up.
	os.Setenv("ASSAY_HORIZON_URL", hz) // nolint:errcheck

	// The server is where a list configuration matters most: every scan it
	// serves consults the same configured lists, attributed the same way, and
	// records them in the observation history like any other evidence.
	srv := api.NewServer(log)
	srv.ScanLimiter = limits.scanLimiter
	srv.ExposureLimiter = limits.exposureLimiter
	if *trustedProxies != "" {
		proxies, err := api.ParseTrustedProxies(*trustedProxies)
		if err != nil {
			return fmt.Errorf("serve: trusted-proxies: %w", err)
		}
		srv.TrustedProxies = proxies
	}
	srv.Scanner = newScanner(assetLists(), cache())
	if declare != "" {
		srv.Scanner.Network = declare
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

	httpSrv := newHTTPServer(*addr, srv.Handler())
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

const serverWriteTimeoutMargin = 30 * time.Second

// newHTTPServer keeps the server-level write deadline beyond every handler
// deadline. In particular, exposure may spend 90 seconds assembling a page;
// the additional margin leaves time to encode and send its partial response.
func newHTTPServer(addr string, handler http.Handler) *http.Server {
	return &http.Server{
		Addr:              addr,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		WriteTimeout:      api.DefaultExposureTimeout + serverWriteTimeoutMargin,
		IdleTimeout:       120 * time.Second,
	}
}

// parseAssetListFile reads an observation asset list and returns the parsed
// assets. Two formats are accepted:
//
//   - plain text: one CODE-ISSUER per line; empty lines and lines starting with
//     # are ignored.
//   - attested.json: a JSON object with an "assets" array of objects carrying
//     an "asset" string.
//
// The format is detected by content: a file whose first non-space character is
// { or [ is parsed as JSON. Errors name the line for text and the key or index
// for JSON.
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

// parseTextAssetList parses the one-asset-per-line format.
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

// parseAttestedAssetList parses the attested.json format: an object with an
// "assets" array whose entries carry an "asset" string.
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

// scheduledScanner is the part of *scan.Scanner the scheduler needs. It is an
// interface so a test can drive the scheduler without network access.
type scheduledScanner interface {
	Scan(ctx context.Context, a mechanics.Asset) (*mechanics.Report, error)
}

// runScheduledObservation runs periodic scans of the given assets, records
// observations through the server, and updates the server's scheduler state.
// It runs until the context is cancelled.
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

// scanAll scans all assets sequentially and records observations through the
// server, so a transition found by a scheduled scan reaches SSE clients the
// same way a manual scan does. It returns the number of asset scans that
// failed.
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
