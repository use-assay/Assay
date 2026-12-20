package main

import (
	"bytes"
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
		{name: "contradiction", network: "testnet", url: horizon.DefaultURL, wantErr: true},
		{name: "private", network: "Local Test", url: mirror, wantURL: mirror, wantDeclare: "Local Test"},
		{name: "unknown host needs declaration", url: mirror, wantErr: true},
		{name: "private on public host", network: "Local Test", url: horizon.DefaultURL, wantErr: true},
		{name: "typo", network: "testnett", wantErr: true},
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
