package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/mechanics"
	"github.com/use-assay/assay/internal/scan"
)

// networkFlag registers -network. def is the value used when the flag is not
// given; empty leaves the network to follow the Horizon URL.
func networkFlag(fs *flag.FlagSet, def string) *string {
	return fs.String("network", def,
		"network to scan: pubnet, testnet, or a private passphrase with -horizon (default: the one the Horizon URL serves)")
}

// skipNetworkCheckFlag registers -skip-network-check, which skips ONLY the
// Horizon root document network_passphrase fetch (for offline replay).
func skipNetworkCheckFlag(fs *flag.FlagSet) *bool {
	return fs.Bool("skip-network-check", false,
		"skip the Horizon root network_passphrase check at startup (for offline replay; host-based checks still run)")
}

// applySkipNetworkCheck configures d's scanners to skip the Horizon root
// passphrase fetch and emits a clear warning to stderr so evidence produced
// under the opt-out is visibly unverified.
func applySkipNetworkCheck(d commandDeps, skip bool) commandDeps {
	if !skip {
		return d
	}
	if d.stderr != nil {
		_, _ = fmt.Fprintln(d.stderr, "assay: warning: skipping Horizon network_passphrase check (-skip-network-check); evidence is not verified against the Horizon root document")
	}
	build := d.scanner
	if build != nil {
		d.scanner = func(lists []string, opts scan.Options) *scan.Scanner {
			sc := build(lists, opts)
			sc.SkipNetworkCheck = true
			return sc
		}
		d.scan = func(ctx context.Context, a mechanics.Asset) (*mechanics.Report, error) {
			sc := d.scanner(nil, scan.DefaultOptions())
			return sc.Scan(ctx, a)
		}
		d.scanWithHolder = func(ctx context.Context, a mechanics.Asset, holder string) (*mechanics.Report, error) {
			sc := d.scanner(nil, scan.DefaultOptions())
			return sc.ScanWithHolder(ctx, a, holder)
		}
	}
	return d
}

// selectNetwork reconciles -network with the Horizon URL. With no URL given,
// the network chooses the SDF endpoint. When a custom (non-SDF) Horizon URL is
// given without -network, startup fails rather than guessing pubnet.
//
// declare is non-empty only when the URL is not an SDF host, so the scanner
// cannot work the network out itself and must be told.
func selectNetwork(name, horizonURL string) (hz string, declare horizon.Network, err error) {
	if name == "" {
		if horizonURL != "" {
			if _, err := horizon.NetworkFor(horizonURL); err != nil {
				return "", "", usagef("Horizon at %s is not a known SDF host; pass -network pubnet or -network testnet to declare which ledger it serves", horizonURL)
			}
		}
		return horizonURL, "", nil
	}
	want, err := horizon.ParseNetwork(name)
	if err != nil {
		return "", "", usagef("-network: %v", err)
	}
	if horizonURL == "" {
		if endpoint := horizon.DefaultURLFor(want); endpoint != "" {
			return endpoint, "", nil
		}
		return "", "", usagef("a custom network passphrase requires -horizon or ASSAY_HORIZON_URL")
	}
	served, err := horizon.NetworkFor(horizonURL)
	if err != nil {
		return horizonURL, want, nil
	}
	if served != want {
		return "", "", usagef("-network %s contradicts Horizon at %s, which serves %q", name, horizonURL, served)
	}
	return horizonURL, "", nil
}

// declareNetwork makes every scanner built from d name n. An empty n changes
// nothing.
func declareNetwork(d commandDeps, n horizon.Network) commandDeps {
	if n == "" {
		return d
	}
	build := d.scanner
	d.scanner = func(lists []string, opts scan.Options) *scan.Scanner {
		sc := build(lists, opts)
		sc.Network = n
		return sc
	}
	d.scan = func(ctx context.Context, a mechanics.Asset) (*mechanics.Report, error) {
		report, err := d.scanner(nil, scan.DefaultOptions()).Scan(ctx, a)
		if err != nil {
			return nil, fmt.Errorf("scan on %q: %w", n, err)
		}
		return report, nil
	}
	return d
}

// registryNetworkFlags keeps the historical SAC derivation default for one
// release. A scan network must never silently retarget a registry lookup.
func registryNetworkFlags(fs *flag.FlagSet, stderr io.Writer) *string {
	name := os.Getenv("ASSAY_REGISTRY_NETWORK")
	if name == "" {
		name = "testnet"
		if old := os.Getenv("ASSAY_NETWORK"); old != "" {
			name = old
			_, _ = fmt.Fprintln(stderr, "ASSAY_NETWORK is deprecated for registry reads; use ASSAY_REGISTRY_NETWORK or -registry-network")
		}
	}
	fs.StringVar(&name, "network", name, "legacy alias for -registry-network")
	fs.StringVar(&name, "registry-network", name, "registry SAC network (env ASSAY_REGISTRY_NETWORK)")
	return &name
}

func verifyScanNetwork(fs *flag.FlagSet) *string {
	return fs.String("scan-network", os.Getenv("ASSAY_SCAN_NETWORK"), "network for the live Horizon scan (env ASSAY_SCAN_NETWORK)")
}
