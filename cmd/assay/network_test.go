package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"strings"
	"testing"

	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/scan"
)

func TestSelectNetwork(t *testing.T) {
	const mirror = "https://horizon.example.org"
	for _, tc := range []struct {
		name, network, url string
		wantURL            string
		wantDeclare        horizon.Network
		wantErr            bool
		wantErrContains    string
	}{
		{name: "nothing chosen", wantURL: ""},
		{name: "sdf pubnet without flag", url: horizon.DefaultURL, wantURL: horizon.DefaultURL},
		{name: "sdf testnet without flag", url: horizon.DefaultTestnetURL, wantURL: horizon.DefaultTestnetURL},
		{name: "testnet picks its Horizon", network: "testnet", wantURL: horizon.DefaultTestnetURL},
		{name: "pubnet picks its Horizon", network: "pubnet", wantURL: horizon.DefaultURL},
		{name: "matching URL", network: "testnet", url: horizon.DefaultTestnetURL, wantURL: horizon.DefaultTestnetURL},
		{name: "unknown host requires -network", url: mirror, wantErr: true, wantErrContains: "-network"},
		{name: "unknown host declared testnet", network: "testnet", url: mirror, wantURL: mirror, wantDeclare: horizon.TestNet},
		{name: "unknown host declared pubnet", network: "pubnet", url: mirror, wantURL: mirror, wantDeclare: horizon.PublicNet},
		{name: "contradiction", network: "testnet", url: horizon.DefaultURL, wantErr: true, wantErrContains: "contradicts Horizon"},
		{name: "private", network: "Local Test", url: mirror, wantURL: mirror, wantDeclare: "Local Test"},
		{name: "pubnet on testnet", network: "pubnet", url: horizon.DefaultTestnetURL, wantErr: true, wantErrContains: "-network pubnet contradicts"},
		{name: "private on public host", network: "Local Test", url: horizon.DefaultURL, wantErr: true, wantErrContains: "contradicts Horizon"},
		{name: "typo", network: "testnett", wantErr: true, wantErrContains: "requires -horizon"},
		{name: "blank passphrase", network: "   ", url: mirror, wantErr: true, wantErrContains: "invalid network passphrase"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			url, declare, err := selectNetwork(tc.network, tc.url)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, wantErr %v", err, tc.wantErr)
			}
			if tc.wantErrContains != "" && !strings.Contains(err.Error(), tc.wantErrContains) {
				t.Errorf("err = %q, want it to mention %q", err.Error(), tc.wantErrContains)
			}
			if url != tc.wantURL || declare != tc.wantDeclare {
				t.Errorf("got (%q, %q), want (%q, %q)", url, declare, tc.wantURL, tc.wantDeclare)
			}
		})
	}
}

// A known SDF Horizon URL binds its own network; an unrecognized host leaves
// Network empty so Subject refuses rather than guessing pubnet.
func TestScannerNetworkFollowsHorizonURL(t *testing.T) {
	for url, want := range map[string]horizon.Network{
		"":                            horizon.PublicNet,
		horizon.DefaultURL:            horizon.PublicNet,
		horizon.DefaultTestnetURL:     horizon.TestNet,
		"https://horizon.example.org": "",
	} {
		t.Setenv("ASSAY_HORIZON_URL", url)
		if got := scan.New().Network; got != want {
			t.Errorf("ASSAY_HORIZON_URL=%q: network = %q, want %q", url, got, want)
		}
	}
}

func TestRegistryAndScanNetworks(t *testing.T) {
	t.Setenv("ASSAY_NETWORK", "pubnet")
	t.Setenv("ASSAY_SCAN_NETWORK", "")
	t.Setenv("ASSAY_REGISTRY_NETWORK", "")
	var warning bytes.Buffer
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	reg, live := registryNetworkFlags(fs, &warning), verifyScanNetwork(fs)
	if *reg != "pubnet" || *live != "" || !strings.Contains(warning.String(), "ASSAY_REGISTRY_NETWORK") {
		t.Fatalf("legacy registry=%q scan=%q warning=%q", *reg, *live, warning.String())
	}

	t.Setenv("ASSAY_SCAN_NETWORK", "testnet")
	t.Setenv("ASSAY_REGISTRY_NETWORK", "pubnet")
	warning.Reset()
	fs = flag.NewFlagSet("verify", flag.ContinueOnError)
	reg, live = registryNetworkFlags(fs, &warning), verifyScanNetwork(fs)
	if *reg != "pubnet" || *live != "testnet" || warning.Len() != 0 {
		t.Fatalf("registry=%q scan=%q warning=%q", *reg, *live, warning.String())
	}
	if err := fs.Parse([]string{"-scan-network", "pubnet", "-registry-network", "testnet"}); err != nil {
		t.Fatal(err)
	}
	if *reg != "testnet" || *live != "pubnet" {
		t.Fatalf("registry=%q scan=%q", *reg, *live)
	}
}

func TestDeclareNetworkOnMirror(t *testing.T) {
	hz, expert := rrSources(t)
	t.Setenv("ASSAY_HORIZON_URL", hz.URL)
	t.Setenv("ASSAY_STELLAREXPERT_URL", expert.URL)
	t.Setenv("ASSAY_SAC_ADMIN_RPC_URL", "")
	asset, err := scan.ParseAsset("USDC-" + rrIssuer)
	if err != nil {
		t.Fatal(err)
	}

	deps := commandDeps{scanner: newScanner}
	declared := declareNetwork(deps, horizon.PublicNet)
	report, err := declared.scan(t.Context(), asset)
	if err != nil {
		t.Fatal(err)
	}
	if report.Network != horizon.PublicNet {
		t.Errorf("report network = %q, want %q", report.Network, horizon.PublicNet)
	}
	if got := declareNetwork(deps, "").scanner(nil, scan.DefaultOptions()).Network; got != "" {
		t.Errorf("undeclared mirror inherited network %q", got)
	}

	// The replacement scan function must preserve both the declared network
	// in its diagnostic and the underlying error for callers.
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := declared.scan(ctx, asset); !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), string(horizon.PublicNet)) {
		t.Fatalf("canceled scan: got %v, want cancellation annotated with network", err)
	}
}

func TestServeNetworkPrecedence(t *testing.T) {
	for _, key := range []string{"ASSAY_SCAN_RATE", "ASSAY_SCAN_BURST", "ASSAY_EXPOSURE_RATE", "ASSAY_EXPOSURE_BURST", "ASSAY_HORIZON_URL", "ASSAY_SAC_ADMIN_RPC_URL"} {
		t.Setenv(key, "")
	}
	// Supply the opposite SDF endpoint so the selected network is observable
	// during argument validation, before the server starts listening.
	for _, tc := range []struct {
		name, legacy, current, flag, url, want string
	}{
		{"legacy default", "testnet", "", "", horizon.DefaultURL, "-network testnet contradicts"},
		{"scan env beats legacy", "pubnet", "testnet", "", horizon.DefaultURL, "-network testnet contradicts"},
		{"flag beats scan env", "", "testnet", "pubnet", horizon.DefaultTestnetURL, "-network pubnet contradicts"},
		{"invalid default", "", "bad\tname", "", horizon.DefaultURL, "ASSAY_SCAN_NETWORK:"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("ASSAY_NETWORK", tc.legacy)
			t.Setenv("ASSAY_SCAN_NETWORK", tc.current)
			args := []string{"-horizon", tc.url, "-addr", "bad::addr"}
			if tc.flag != "" {
				args = append(args, "-network", tc.flag)
			}
			if err := runServe(args, quietLog()); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("serve: got %v, want error containing %q", err, tc.want)
			}
		})
	}
}
