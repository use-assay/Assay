package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/use-assay/assay/internal/api"
	"github.com/use-assay/assay/internal/attest"
	"github.com/use-assay/assay/internal/mechanics"
	"github.com/use-assay/assay/internal/replay"
	"github.com/use-assay/assay/internal/scan"
)

// scanLineResult is one NDJSON line from scan -from: either a report or a
// per-asset failure with its classified exit code.
type scanLineResult struct {
	Asset    string            `json:"asset"`
	Report   *mechanics.Report `json:"report,omitempty"`
	Error    string            `json:"error,omitempty"`
	ExitCode int               `json:"exit_code,omitempty"`
}

type scanOutput struct {
	*mechanics.Report
	Exposure *api.ExposureAsset `json:"exposure,omitempty"`
}

func runScan(args []string, d commandDeps) error {
	fs := newFlagSet("scan")
	assetLists := assetListFlags(fs)
	horizonURL := fs.String("horizon", "",
		"Horizon base URL to use for scanning (overrides ASSAY_HORIZON_URL)")
	network := networkFlag(fs, "")
	skipNetworkCheck := skipNetworkCheckFlag(fs)
	cache := cacheFlags(fs)
	recordDir := fs.String("record", "",
		"save every upstream response into DIR for later -replay")
	replayDir := fs.String("replay", "",
		"serve every upstream response from a recording made with -record")
	fromPath := fs.String("from", "",
		"read assets from PATH, one per line (- for stdin); prints NDJSON in input order")
	fileFlag := fs.String("f", "",
		"read assets from FILE, one per line (- for stdin); prints NDJSON in input order (alias for -from)")
	parallel := fs.Int("parallel", 2, "with -from/-f or several positional assets, number of concurrent scans (1-8)")
	holder := fs.String("holder", "",
		"holder account to add trustline exposure for (G..., M..., or C...)")
	format := fs.String("format", "json", "output format: json or text")
	timeout := timeoutFlag(fs)
	gate := failOnFlags(fs)
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if err := checkTimeout("scan", "timeout", *timeout); err != nil {
		return err
	}
	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })
	if err := gate.parse(set); err != nil {
		return err
	}
	if *format != "json" && *format != "text" {
		return usagef("scan: -format must be json or text")
	}
	if *holder != "" {
		if err := scan.ValidateHolder(*holder); err != nil {
			return fmt.Errorf("scan: %w", err)
		}
	}
	batchPath := *fromPath
	if *fileFlag != "" {
		if batchPath != "" {
			return usagef("scan: -from and -f are mutually exclusive")
		}
		batchPath = *fileFlag
	}

	var batchInputs []string
	if batchPath != "" {
		if fs.NArg() != 0 {
			return usagef("scan: -from/-f cannot be combined with a positional asset")
		}
		if *holder != "" {
			return usagef("scan: -holder cannot be combined with -from/-f")
		}
		if *format == "text" {
			return usagef("scan: -format text cannot be combined with -from/-f")
		}
		if *parallel < 1 || *parallel > 8 {
			return usagef("scan: -parallel must be between 1 and 8")
		}
		inputs, err := readScanInputs(batchPath)
		if err != nil {
			return err
		}
		batchInputs = inputs
	} else if fs.NArg() == 0 {
		return usagef("scan takes at least one asset (CODE-ISSUER or a C… SAC address)")
	} else if fs.NArg() == 1 {
		// single-asset mode: output is unchanged
	} else {
		if *holder != "" {
			return usagef("scan: -holder cannot be combined with several assets")
		}
		if *format == "text" {
			return usagef("scan: -format text cannot be combined with several assets")
		}
		if *parallel < 1 || *parallel > 8 {
			return usagef("scan: -parallel must be between 1 and 8")
		}
		batchInputs = fs.Args()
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
	d = applySkipNetworkCheck(d, *skipNetworkCheck)
	// Set the env var so that scan.New() picks it up.
	os.Setenv("ASSAY_HORIZON_URL", hz) // nolint:errcheck

	scanFn, finish, scanner, err := scanFuncForRecording(assetLists(), cache(), d, *recordDir, *replayDir)
	if err != nil {
		return err
	}
	// A recording is closed even when the scan fails: a failed live scan is
	// exactly the case worth reproducing, so everything it did fetch is kept.
	defer finish()

	if batchInputs != nil {
		return runScanInputs(batchInputs, *parallel, *timeout, gate, d, scanFn, scanner, assetLists(), cache())
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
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

	var report *mechanics.Report
	if *holder != "" {
		if scanner != nil {
			report, err = scanner.ScanWithHolder(ctx, asset, *holder)
		} else if d.scanWithHolder != nil {
			report, err = d.scanWithHolder(ctx, asset, *holder)
		} else {
			report, err = d.scan(ctx, asset)
		}
	} else {
		report, err = scanFn(ctx, asset)
	}
	if err != nil {
		return err
	}

	var exposure *api.ExposureAsset
	if *holder != "" {
		v := api.ExposureFromReport(report)
		exposure = &v
	}
	if *format == "text" {
		if err := renderScanText(d.stdout, report, exposure); err != nil {
			return fmt.Errorf("scan: write report: %w", err)
		}
		return gate.err(report)
	}

	enc := json.NewEncoder(d.stdout)
	enc.SetIndent("", "  ")
	var output any = report
	if exposure != nil {
		output = scanOutput{Report: report, Exposure: exposure}
	}
	if err := enc.Encode(output); err != nil {
		return fmt.Errorf("scan: write report: %w", err)
	}
	return gate.err(report)
}

func renderScanText(w io.Writer, report *mechanics.Report, exposure *api.ExposureAsset) error {
	if err := writeScanText(w, "Asset: %s\n", report.Asset.String()); err != nil {
		return err
	}
	if err := writeScanText(w, "Severity: %s\n", report.Severity.String()); err != nil {
		return err
	}
	if err := writeScanText(w, "Undetermined: %t\n", report.Undetermined); err != nil {
		return err
	}
	if err := writeScanText(w, "Fired mechanics:\n"); err != nil {
		return err
	}
	fired := 0
	for _, finding := range report.Findings {
		for _, name := range finding.MechanicNames {
			if name == "" {
				continue
			}
			fired++
			if err := writeScanText(w, "  %s: %s\n", name, oneLine(finding.Reasoning)); err != nil {
				return err
			}
		}
	}
	if fired == 0 {
		if err := writeScanText(w, "  none\n"); err != nil {
			return err
		}
	}

	hash := "unavailable"
	if params, err := attest.FromReport(report); err == nil {
		hash = params.EvidenceHash
	}
	if err := writeScanText(w, "Evidence hash: %s\n", hash); err != nil {
		return err
	}

	if exposure != nil {
		if err := writeScanText(w, "Exposure:\n"); err != nil {
			return err
		}
		if err := writeScanText(w, "  Severity: %s\n", exposure.Severity.String()); err != nil {
			return err
		}
		if err := writeScanText(w, "  Undetermined: %t\n", exposure.Undetermined); err != nil {
			return err
		}
		if exposure.Finding != nil {
			if err := writeScanText(w, "  Finding: %s - %s\n",
				exposure.Finding.Check, oneLine(exposure.Finding.Reasoning)); err != nil {
				return err
			}
		}
	}
	return nil
}

func writeScanText(w io.Writer, format string, args ...any) error {
	if _, err := fmt.Fprintf(w, format, args...); err != nil {
		return fmt.Errorf("write text: %w", err)
	}
	return nil
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func readScanInputs(path string) ([]string, error) {
	var reader io.Reader
	if path == "-" {
		reader = os.Stdin
	} else {
		f, err := os.Open(path)
		if err != nil {
			return nil, fmt.Errorf("scan -from: %w", err)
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
		return nil, fmt.Errorf("scan -from: %w", err)
	}
	return inputs, nil
}

func runScanInputs(inputs []string, parallel int, timeout time.Duration, gate *failOnGate, d commandDeps, scanFn func(context.Context, mechanics.Asset) (*mechanics.Report, error), scanner *scan.Scanner, lists []string, opts scan.Options) error {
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
				results[i] = scanOneFrom(inputs[i], timeout, scanFn, scanner)
			}
		}()
	}
	for i := range inputs {
		jobs <- i
	}
	close(jobs)
	wg.Wait()
	// A line whose report trips -fail-on keeps its report and is marked with
	// the gate's code, so the worst code below accounts for it.
	for i := range results {
		if results[i].Report != nil && gate.check(results[i].Report) != "" {
			results[i].ExitCode = exitThresholdMet
		}
	}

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

func scanOneFrom(line string, timeout time.Duration, scanFn func(context.Context, mechanics.Asset) (*mechanics.Report, error), scanner *scan.Scanner) scanLineResult {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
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
	// Replay mode serves recorded responses with no network access; skip the
	// Horizon root passphrase fetch so recordings without "/" still replay.
	scanner.SkipNetworkCheck = true
	return scanner.Scan, func() {}, scanner, nil
}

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

func scanFuncFor(lists []string, opts scan.Options, d commandDeps) func(context.Context, mechanics.Asset) (*mechanics.Report, error) {
	if len(lists) == 0 && opts == scan.DefaultOptions() {
		return d.scan
	}
	return d.scanner(lists, opts).Scan
}

func assetListFlags(fs *flag.FlagSet) func() []string {
	var urls listFlag
	fs.Var(&urls, "asset-lists",
		"SEP-0042 Stellar Asset List URLs to consume, comma-separated or repeated; none by default")
	return func() []string {
		return append([]string(nil), urls...)
	}
}

func newScanner(lists []string, opts scan.Options) *scan.Scanner {
	sc := scan.NewWithOptions(opts)
	sc.AssetListURLs = lists
	return sc
}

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
