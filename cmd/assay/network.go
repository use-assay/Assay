package main

import (
	"context"
	"flag"
	"fmt"

	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/mechanics"
	"github.com/use-assay/assay/internal/scan"
)

// networkFlag registers -network. def is the value used when the flag is not
// given; empty leaves the network to follow the Horizon URL.
func networkFlag(fs *flag.FlagSet, def string) *string {
	return fs.String("network", def,
		"network to scan: pubnet or testnet (default: the one the Horizon URL serves)")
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
		return horizon.DefaultURLFor(want), "", nil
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
