package main

import (
	"fmt"
	"strings"

	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/scan"
)

// serveNetwork is one -network value given to serve: a network name and,
// optionally, the Horizon URL that serves it.
type serveNetwork struct {
	name    string
	network horizon.Network
	url     string
}

// serveNetworks is serve's -network flag. It is repeatable, and each value is
// NAME or NAME=HORIZON_URL (#632):
//
//	serve -network pubnet                       one network, as before
//	serve -network pubnet=URL -network testnet=URL
//	serve -network pubnet -network testnet      both, on the SDF Horizons
//
// One value keeps serve's original single-network behaviour exactly, so every
// existing deployment and ASSAY_NETWORK setting is unchanged.
type serveNetworks []serveNetwork

func (s *serveNetworks) String() string {
	if s == nil {
		return ""
	}
	parts := make([]string, 0, len(*s))
	for _, n := range *s {
		if n.url != "" {
			parts = append(parts, n.name+"="+n.url)
		} else {
			parts = append(parts, n.name)
		}
	}
	return strings.Join(parts, ",")
}

func (s *serveNetworks) Set(v string) error {
	name, url, _ := strings.Cut(strings.TrimSpace(v), "=")
	network, err := horizon.ParseNetwork(name)
	if err != nil {
		return fmt.Errorf("%w (want NAME or NAME=HORIZON_URL)", err)
	}
	for _, have := range *s {
		if have.network == network {
			return fmt.Errorf("network %s given twice", name)
		}
	}
	*s = append(*s, serveNetwork{name: name, network: network, url: strings.TrimSpace(url)})
	return nil
}

// serveScanners builds the scanners serve answers with.
//
// With at most one -network value it returns a single scanner, built exactly
// as serve always built it: hz (-horizon, else ASSAY_HORIZON_URL) and the
// network are reconciled by selectNetwork. With several it returns one scanner
// per network, each reading its own Horizon, and every combination that could
// send a network's scans to another network's Horizon is refused rather than
// guessed:
//
//   - -horizon names one Horizon, so it cannot be combined with several
//     networks; each network's URL is given as NAME=URL instead.
//   - ASSAY_HORIZON_URL is likewise one URL; it is refused unless every
//     network names its own URL, in which case it is not consulted.
//   - ASSAY_SAC_ADMIN_RPC_URL is one Soroban RPC endpoint, and an admin read
//     against the other network's RPC would attribute the wrong contract.
//
// newScanner is the command's scanner constructor (lists and cache options
// already applied); each call returns independent clients, so each network
// has its own reputation and asset-list caches.
func serveScanners(specs serveNetworks, horizonFlag, horizonEnv, sacAdminEnv string,
	newScanner func() *scan.Scanner) (map[horizon.Network]*scan.Scanner, horizon.Network, error) {
	if len(specs) <= 1 {
		hz := horizonFlag
		if hz == "" {
			hz = horizonEnv
		}
		name := ""
		if len(specs) == 1 {
			name = specs[0].name
			if specs[0].url != "" {
				if horizonFlag != "" && horizonFlag != specs[0].url {
					return nil, "", usagef("serve: -horizon %s contradicts -network %s=%s", horizonFlag, name, specs[0].url)
				}
				hz = specs[0].url
			}
		}
		hz, declare, err := selectNetwork(name, hz)
		if err != nil {
			return nil, "", err
		}
		sc := newScanner()
		if hz != "" && hz != sc.Horizon.BaseURL {
			sc.Horizon = horizon.New(hz)
			// The network follows the Horizon endpoint exactly as
			// scan.NewWithOptions derives it: an SDF host names its own
			// network, any other host is taken to be pubnet unless declared.
			sc.Network = horizon.PublicNet
			if served, err := sc.Horizon.Network(); err == nil {
				sc.Network = served
			}
		}
		if declare != "" {
			sc.Network = declare
		}
		network, err := sc.ResolveNetwork()
		if err != nil {
			return nil, "", usagef("serve: %v", err)
		}
		return map[horizon.Network]*scan.Scanner{network: sc}, network, nil
	}

	if horizonFlag != "" {
		return nil, "", usagef("serve: -horizon names one Horizon and cannot be combined with %d -network values; "+
			"give each network its own URL as -network NAME=URL", len(specs))
	}
	if sacAdminEnv != "" {
		return nil, "", usagef("serve: ASSAY_SAC_ADMIN_RPC_URL names one Soroban RPC endpoint and cannot serve " +
			"several networks; unset it to use each network's default")
	}
	out := make(map[horizon.Network]*scan.Scanner, len(specs))
	for _, spec := range specs {
		url := spec.url
		if url == "" {
			if horizonEnv != "" {
				return nil, "", usagef("serve: ASSAY_HORIZON_URL names one Horizon; with several networks give "+
					"each its URL as -network NAME=URL (network %s has none)", spec.name)
			}
			url = horizon.DefaultURLFor(spec.network)
		}
		hz, declare, err := selectNetwork(spec.name, url)
		if err != nil {
			return nil, "", err
		}
		sc := newScanner()
		sc.Horizon = horizon.New(hz)
		sc.Network = spec.network
		if declare != "" {
			sc.Network = declare
		}
		if _, err := sc.ResolveNetwork(); err != nil {
			return nil, "", usagef("serve: -network %s: %v", spec.name, err)
		}
		out[spec.network] = sc
	}
	def := specs[0].network
	if _, ok := out[horizon.PublicNet]; ok {
		def = horizon.PublicNet
	}
	return out, def, nil
}
