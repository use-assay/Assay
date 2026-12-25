package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"

	"github.com/use-assay/assay/internal/mechanics"
	"github.com/use-assay/assay/internal/scan"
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

type commandDeps struct {
	stdout io.Writer
	stderr io.Writer
	// scan fetches and classifies one asset. It is injected so tests never
	// touch the network.
	scan func(context.Context, mechanics.Asset) (*mechanics.Report, error)
	// scanWithHolder fetches and classifies one asset with holder exposure.
	scanWithHolder func(context.Context, mechanics.Asset, string) (*mechanics.Report, error)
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

func defaultDeps() commandDeps {
	return commandDeps{
		stdout: os.Stdout,
		stderr: os.Stderr,
		scan: func(ctx context.Context, a mechanics.Asset) (*mechanics.Report, error) {
			return scan.New().Scan(ctx, a)
		},
		scanWithHolder: func(ctx context.Context, a mechanics.Asset, holder string) (*mechanics.Report, error) {
			return scan.New().ScanWithHolder(ctx, a, holder)
		},
		scanner:        newScanner,
		serve:          runServe,
		registryReader: newRegistryReader,
	}
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(flagSetOutput)
	return fs
}

var flagSetOutput io.Writer = os.Stderr

func usage(w io.Writer) {
	_, _ = fmt.Fprint(w, `usage:
  assay scan [-format json|text] [-holder G...] CODE-ISSUER|C...
                                  classify one asset and print the report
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
              [-attested FILE [-registry-rpc URL] [-staleness-window D]] [-record DIR | -replay DIR]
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
  -skip-network-check      skip the Horizon root network_passphrase check at
                           startup (for offline replay; host-based checks still run)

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
  -format json|text       output JSON (default) or a human-readable summary
  -holder G...            add the holder's trustline exposure to the report
  -record DIR             save every upstream response into DIR with a
                          manifest, for later -replay
  -replay DIR             serve every upstream response from a recording;
                          an unrecorded request fails loudly instead of
                          reaching the network
  -timeout D              deadline for each scan (default 30s; must be
                          positive)
  -fail-on LEVEL          exit 3 when the severity is at or above LEVEL (low,
                          medium, high or critical); an unevaluated severity
                          always fails
  -fail-on-undetermined   exit 3 when any check could not reach a conclusion

The attestation command additionally accepts:
  -preimage-version V     render the preimage under encoding V (v1, v2, v3,
                          v4 or assay-evidence-vN) instead of the one the
                          report binds, so an already-recorded hash can be
                          reproduced from a fresh scan
  -bundle OUT             also write an offline verification bundle (raw
                          source bytes, report, preimage, digest) to OUT
  -timeout D              deadline for the scan (default 30s; must be
                          positive)

The history command additionally accepts:
  -server URL             fetch history from a running assay server instead of
                          computing from a local scan (e.g. http://localhost:8080)
  -timeout D              deadline for the scan or server request (default
                          30s; must be positive)

The verify command additionally accepts:
  -registry-rpc URL       Soroban RPC endpoint for the registry (env ASSAY_RPC_URL)
  -contract ID            registry contract id (env ASSAY_CONTRACT_ID)
  -scan-network NAME      live Horizon scan network (env ASSAY_SCAN_NETWORK)
  -registry-network NAME  registry SAC network (env ASSAY_REGISTRY_NETWORK)
  -network NAME           legacy alias for -registry-network

The serve command additionally accepts:
  -history-retention N    observations kept per asset (default 256)
  -network NAME[=URL]     network to serve; repeat to serve several (-network
                          pubnet -network testnet), each optionally with its own
                          Horizon URL (env ASSAY_SCAN_NETWORK for one)
  -verifier-dir DIR       serve the in-browser bundle verifier at /verify from
                          DIR's assay.wasm and wasm_exec.js (make verifier-wasm;
                          env ASSAY_VERIFIER_DIR)
  -observe FILE           path to asset list file (text lines or attested.json) for scheduled observation
  -observe-interval DURATION
                          interval between scheduled scans (default 6h)
  -scan-timeout D         deadline for one /api/v1/scan or /api/v1/attestation
                          request (default 30s; must be positive)
  -scan-rate RPS          per-client /api/v1/scan refill rate in requests/s (default 0: off; env ASSAY_SCAN_RATE)
  -scan-burst N           per-client /api/v1/scan burst size when -scan-rate > 0 (default 10; env ASSAY_SCAN_BURST)
  -exposure-rate RPS      per-client /api/v1/exposure refill rate in requests/s (default 1; env ASSAY_EXPOSURE_RATE)
  -exposure-burst N       per-client /api/v1/exposure burst size (default 5; env ASSAY_EXPOSURE_BURST)
  -trusted-proxies CIDR[,CIDR...]
                          trusted reverse proxy CIDRs for rate limiting
  -cors-origin ORIGIN     allowed CORS origin for /api/ paths (* default, empty disables)
  -attested FILE          attested-set file (attested.json format); /readyz
                          then reports the registry's attested, unattested
                          and stale counts for that set
  -registry-rpc URL       Soroban RPC endpoint -attested reads through
                          (env ASSAY_RPC_URL)
  -staleness-window D     attestation age that counts as stale (default: the
                          file's cadence)
  -record DIR             save every upstream response into DIR with a
                          manifest, written when the server shuts down
  -replay DIR             serve every upstream response from a recording;
                          an unrecorded request fails instead of reaching
                          the network
`)
}

func run(args []string) error { return runWith(args, defaultDeps()) }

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
