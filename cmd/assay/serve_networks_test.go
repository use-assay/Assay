package main

import (
	"testing"

	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/scan"
)

func parseServeNetworks(t *testing.T, values ...string) serveNetworks {
	t.Helper()
	var s serveNetworks
	for _, v := range values {
		if err := s.Set(v); err != nil {
			t.Fatalf("-network %s: %v", v, err)
		}
	}
	return s
}

func buildServe(t *testing.T, specs serveNetworks, horizonFlag, horizonEnv, sacEnv string) (map[horizon.Network]*scan.Scanner, horizon.Network, error) {
	t.Helper()
	t.Setenv("ASSAY_HORIZON_URL", "")
	return serveScanners(specs, horizonFlag, horizonEnv, sacEnv, func() *scan.Scanner {
		return newScanner(nil, scan.DefaultOptions())
	})
}

// No -network keeps serve's original behaviour: one pubnet scanner on the SDF
// Horizon.
func TestServeScannersDefaultIsPubnet(t *testing.T) {
	scanners, def, err := buildServe(t, nil, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if def != horizon.PublicNet || len(scanners) != 1 || scanners[def].Horizon.BaseURL != horizon.DefaultURL {
		t.Fatalf("default serve = %v on %v, want pubnet on %s", def, scanners, horizon.DefaultURL)
	}
}

// One -network value is the pre-#632 single-network serve.
func TestServeScannersSingleNetwork(t *testing.T) {
	scanners, def, err := buildServe(t, parseServeNetworks(t, "testnet"), "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if def != horizon.TestNet || len(scanners) != 1 || scanners[def].Horizon.BaseURL != horizon.DefaultTestnetURL {
		t.Fatalf("-network testnet = %v, want one testnet scanner on %s", def, horizon.DefaultTestnetURL)
	}
}

// Several -network values give one scanner per network, each on its own
// Horizon, with pubnet the default.
func TestServeScannersBothNetworks(t *testing.T) {
	specs := parseServeNetworks(t, "testnet=https://testnet-mirror.example", "pubnet")
	scanners, def, err := buildServe(t, specs, "", "", "")
	if err != nil {
		t.Fatal(err)
	}
	if def != horizon.PublicNet {
		t.Fatalf("default = %v, want pubnet whenever pubnet is served", def)
	}
	if len(scanners) != 2 {
		t.Fatalf("got %d scanners, want 2", len(scanners))
	}
	if got := scanners[horizon.PublicNet].Horizon.BaseURL; got != horizon.DefaultURL {
		t.Errorf("pubnet Horizon = %s, want %s", got, horizon.DefaultURL)
	}
	test := scanners[horizon.TestNet]
	if got := test.Horizon.BaseURL; got != "https://testnet-mirror.example" {
		t.Errorf("testnet Horizon = %s, want the mirror", got)
	}
	// A mirror cannot name its own network, so the declared one is used —
	// and it must be testnet, never the pubnet default.
	if n, err := test.ResolveNetwork(); err != nil || n != horizon.TestNet {
		t.Errorf("testnet scanner resolves to %v (%v), want testnet", n, err)
	}
	if scanners[horizon.PublicNet].Expert == test.Expert {
		t.Error("the two networks share one StellarExpert client, and with it one reputation cache")
	}
}

// Every configuration that could send one network's scans to another
// network's endpoint is refused rather than guessed.
func TestServeScannersRefusesAmbiguousEndpoints(t *testing.T) {
	both := func() serveNetworks { return parseServeNetworks(t, "pubnet", "testnet") }
	for name, tc := range map[string]struct {
		specs               serveNetworks
		flag, hzEnv, sacEnv string
	}{
		"-horizon with two networks":           {specs: both(), flag: "https://horizon.stellar.org"},
		"ASSAY_HORIZON_URL without URLs":       {specs: both(), hzEnv: "https://mirror.example"},
		"ASSAY_SAC_ADMIN_RPC_URL two networks": {specs: both(), sacEnv: "https://rpc.example"},
		"URL serving the other network":        {specs: parseServeNetworks(t, "pubnet=https://horizon-testnet.stellar.org", "testnet")},
		"-horizon contradicts NAME=URL":        {specs: parseServeNetworks(t, "pubnet=https://a.example"), flag: "https://b.example"},
	} {
		t.Run(name, func(t *testing.T) {
			if _, _, err := buildServe(t, tc.specs, tc.flag, tc.hzEnv, tc.sacEnv); err == nil {
				t.Fatal("accepted an ambiguous network configuration")
			} else if got := exitCodeForError(err); got != exitUsage {
				t.Fatalf("exit code %d, want usage (%d): %v", got, exitUsage, err)
			}
		})
	}

	// With every network naming its own URL, ASSAY_HORIZON_URL is not
	// consulted and nothing is ambiguous.
	specs := parseServeNetworks(t, "pubnet=https://horizon.stellar.org", "testnet=https://horizon-testnet.stellar.org")
	if _, _, err := buildServe(t, specs, "", "https://mirror.example", ""); err != nil {
		t.Fatalf("explicit URLs with ASSAY_HORIZON_URL set: %v", err)
	}
}

func TestServeNetworksFlagParsing(t *testing.T) {
	var s serveNetworks
	if err := s.Set("futurenet"); err == nil {
		t.Error("accepted an unknown network")
	}
	if err := s.Set("pubnet"); err != nil {
		t.Fatal(err)
	}
	if err := s.Set("mainnet=https://horizon.stellar.org"); err == nil {
		t.Error("accepted pubnet twice under an alias")
	}
	if got := s.String(); got != "pubnet" {
		t.Errorf("String = %q", got)
	}
}
