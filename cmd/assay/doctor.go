package main

import (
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

	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/stellarexpert"
)

const (
	defaultTestnetRPC = "https://soroban-testnet.stellar.org"
	defaultPubnetRPC  = "https://mainnet.sorobanrpc.com"
	doctorTimeout     = 3 * time.Second
)

// doctorConfig is the effective configuration resolved from flags and
// environment, with the source of each value kept so the output can say where
// it came from.
type doctorConfig struct {
	networkName string
	network     horizon.Network
	networkSrc  string
	horizonURL  string
	horizonSrc  string
	rpcURL      string
	rpcSrc      string
	expertURL   string
	expertSrc   string
}

type doctorCheck struct {
	name   string
	ok     bool
	detail string
	fix    string
}

// runDoctor checks the runtime configuration against the configured
// endpoints. It prints one line per effective configuration value (with its
// source) and one line per check (with a fix hint on failure), and returns a
// non-zero error when any check fails.
func runDoctor(args []string, d commandDeps) error {
	fs := newFlagSet("doctor")
	networkFlag := fs.String("network", "", "network name (testnet or pubnet) or full passphrase (env ASSAY_NETWORK; default testnet)")
	horizonFlag := fs.String("horizon", "", "Horizon base URL (env ASSAY_HORIZON_URL; default for the selected network)")
	rpcFlag := fs.String("rpc", "", "Soroban RPC endpoint (env ASSAY_RPC_URL; default for the selected network)")
	expertFlag := fs.String("stellar-expert", "", "StellarExpert API root (env ASSAY_STELLAREXPERT_URL; default "+stellarexpert.DefaultURL+")")
	timeoutFlag := fs.Duration("timeout", doctorTimeout, "timeout for each endpoint probe")
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return usagef("doctor takes no positional arguments")
	}
	if *timeoutFlag <= 0 {
		return usagef("doctor: invalid value %v for -timeout: must be positive", *timeoutFlag)
	}

	set := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { set[f.Name] = true })

	rawNetwork, networkSrc := resolveDoctorValue("network", set["network"], *networkFlag, "ASSAY_NETWORK", "testnet")
	networkName, network, err := doctorNetwork(rawNetwork)
	if err != nil {
		return err
	}

	defHorizon, defRPC := networkDefaults(networkName)
	horizonURL, horizonSrc := resolveDoctorValue("horizon", set["horizon"], *horizonFlag, "ASSAY_HORIZON_URL", defHorizon)
	rpcURL, rpcSrc := resolveDoctorValue("rpc", set["rpc"], *rpcFlag, "ASSAY_RPC_URL", defRPC)
	expertURL, expertSrc := resolveDoctorValue("stellar-expert", set["stellar-expert"], *expertFlag, "ASSAY_STELLAREXPERT_URL", stellarexpert.DefaultURL)

	cfg := doctorConfig{
		networkName: networkName,
		network:     network,
		networkSrc:  networkSrc,
		horizonURL:  horizonURL,
		horizonSrc:  horizonSrc,
		rpcURL:      rpcURL,
		rpcSrc:      rpcSrc,
		expertURL:   expertURL,
		expertSrc:   expertSrc,
	}

	_, _ = fmt.Fprintln(d.stdout, "effective configuration:")
	_, _ = fmt.Fprintf(d.stdout, "  network        %s (%s) [source: %s]\n", cfg.networkName, cfg.network, cfg.networkSrc)
	_, _ = fmt.Fprintf(d.stdout, "  horizon        %s [source: %s]\n", valueOrEmpty(cfg.horizonURL), cfg.horizonSrc)
	_, _ = fmt.Fprintf(d.stdout, "  soroban-rpc    %s [source: %s]\n", valueOrEmpty(cfg.rpcURL), cfg.rpcSrc)
	_, _ = fmt.Fprintf(d.stdout, "  stellar-expert %s [source: %s]\n", valueOrEmpty(cfg.expertURL), cfg.expertSrc)

	ctx := context.Background()
	checks := make([]doctorCheck, 3)
	var wg sync.WaitGroup
	wg.Add(3)
	go func() {
		defer wg.Done()
		checks[0] = probeHorizon(ctx, *timeoutFlag, cfg.horizonURL, cfg.networkName, cfg.network)
	}()
	go func() {
		defer wg.Done()
		checks[1] = probeRPC(ctx, *timeoutFlag, cfg.rpcURL, cfg.networkName, cfg.network)
	}()
	go func() {
		defer wg.Done()
		checks[2] = probeExpert(ctx, *timeoutFlag, cfg.expertURL)
	}()
	wg.Wait()

	_, _ = fmt.Fprintln(d.stdout, "checks:")
	failed := 0
	for _, c := range checks {
		status := "PASS"
		if !c.ok {
			status = "FAIL"
			failed++
		}
		line := fmt.Sprintf("  %s  %-14s %s", status, c.name, c.detail)
		if !c.ok && c.fix != "" {
			line += "; fix: " + c.fix
		}
		_, _ = fmt.Fprintln(d.stdout, line)
	}
	if failed > 0 {
		return fmt.Errorf("doctor: %d check(s) failed", failed)
	}
	return nil
}

func valueOrEmpty(v string) string {
	if strings.TrimSpace(v) == "" {
		return "<unset>"
	}
	return v
}

// resolveDoctorValue applies the CLI precedence: an explicitly set flag,
// then the environment variable, then the default.
func resolveDoctorValue(name string, flagSet bool, flagValue, envName, def string) (string, string) {
	if flagSet {
		return flagValue, "flag -" + name
	}
	if v := os.Getenv(envName); v != "" {
		return v, "env " + envName
	}
	return def, "default"
}

func doctorNetwork(raw string) (string, horizon.Network, error) {
	s := strings.TrimSpace(raw)
	switch strings.ToLower(s) {
	case "testnet":
		return "testnet", horizon.TestNet, nil
	case "pubnet", "public", "mainnet", "publicnet":
		return "pubnet", horizon.PublicNet, nil
	}
	switch horizon.Network(s) {
	case horizon.TestNet:
		return "testnet", horizon.TestNet, nil
	case horizon.PublicNet:
		return "pubnet", horizon.PublicNet, nil
	}
	return "", "", usagef("doctor: invalid value %q for -network: use testnet or pubnet", raw)
}

func networkDefaults(name string) (horizonURL, rpcURL string) {
	if name == "pubnet" {
		return horizon.DefaultURL, defaultPubnetRPC
	}
	return horizon.DefaultTestnetURL, defaultTestnetRPC
}

func probeHorizon(parent context.Context, timeout time.Duration, baseURL, networkName string, expected horizon.Network) doctorCheck {
	c := doctorCheck{name: "horizon"}
	if strings.TrimSpace(baseURL) == "" {
		c.detail = "no Horizon URL is configured"
		c.fix = "set -horizon or ASSAY_HORIZON_URL"
		return c
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(baseURL, "/"), nil)
	if err != nil {
		c.detail = fmt.Sprintf("invalid Horizon URL: %v", err)
		c.fix = "set -horizon or ASSAY_HORIZON_URL to a valid URL"
		return c
	}
	req.Header.Set("Accept", "application/json")
	resp, err := (&http.Client{Timeout: timeout}).Do(req)
	if err != nil {
		c.detail = fmt.Sprintf("unreachable at %s: %v", baseURL, err)
		c.fix = "check -horizon / ASSAY_HORIZON_URL and your network connection"
		return c
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
		c.detail = fmt.Sprintf("returned status %s from %s", resp.Status, baseURL)
		c.fix = "check -horizon / ASSAY_HORIZON_URL points at a Horizon server"
		return c
	}
	var root struct {
		Passphrase string `json:"network_passphrase"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&root); err != nil {
		c.detail = fmt.Sprintf("could not decode Horizon response: %v", err)
		c.fix = "check -horizon / ASSAY_HORIZON_URL points at a Horizon server"
		return c
	}
	if root.Passphrase == "" {
		c.detail = "Horizon response has no network_passphrase"
		c.fix = "check -horizon / ASSAY_HORIZON_URL points at a Horizon server"
		return c
	}
	if horizon.Network(root.Passphrase) != expected {
		c.detail = fmt.Sprintf("network mismatch: expected %q (network %s) but Horizon serves %q", expected, networkName, root.Passphrase)
		c.fix = fmt.Sprintf("point -horizon / ASSAY_HORIZON_URL at the %s Horizon, or change -network", networkName)
		return c
	}
	c.ok = true
	c.detail = fmt.Sprintf("reachable and serves %s", expected)
	return c
}

func probeRPC(parent context.Context, timeout time.Duration, rpcURL, networkName string, expected horizon.Network) doctorCheck {
	c := doctorCheck{name: "soroban-rpc"}
	if strings.TrimSpace(rpcURL) == "" {
		c.detail = "no Soroban RPC URL is configured"
		c.fix = "set -rpc or ASSAY_RPC_URL"
		return c
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	var out struct {
		Passphrase string `json:"passphrase"`
	}
	client := &http.Client{Timeout: timeout}
	if err := rpcCall(ctx, client, rpcURL, "getNetwork", nil, &out); err != nil {
		c.detail = fmt.Sprintf("unreachable at %s: %v", rpcURL, err)
		c.fix = "check -rpc / ASSAY_RPC_URL and your network connection"
		return c
	}
	if out.Passphrase == "" {
		c.detail = "RPC getNetwork response has no passphrase"
		c.fix = "check -rpc / ASSAY_RPC_URL points at a Soroban RPC server"
		return c
	}
	if horizon.Network(out.Passphrase) != expected {
		c.detail = fmt.Sprintf("network mismatch: expected %q (network %s) but RPC serves %q", expected, networkName, out.Passphrase)
		c.fix = fmt.Sprintf("point -rpc / ASSAY_RPC_URL at the %s Soroban RPC, or change -network", networkName)
		return c
	}
	c.ok = true
	c.detail = fmt.Sprintf("reachable and serves %s", expected)
	return c
}

func probeExpert(parent context.Context, timeout time.Duration, baseURL string) doctorCheck {
	c := doctorCheck{name: "stellar-expert"}
	if strings.TrimSpace(baseURL) == "" {
		c.detail = "no StellarExpert URL is configured"
		c.fix = "set -stellar-expert or ASSAY_STELLAREXPERT_URL"
		return c
	}
	ctx, cancel := context.WithTimeout(parent, timeout)
	defer cancel()
	target := strings.TrimRight(baseURL, "/") + "/explorer/directory/blocked-domains/example.com"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		c.detail = fmt.Sprintf("invalid StellarExpert URL: %v", err)
		c.fix = "set -stellar-expert or ASSAY_STELLAREXPERT_URL to a valid URL"
		return c
	}
	req.Header.Set("Accept", "application/json")
	resp, err := (&http.Client{Timeout: timeout}).Do(req)
	if err != nil {
		c.detail = fmt.Sprintf("unreachable at %s: %v", baseURL, err)
		c.fix = "check -stellar-expert / ASSAY_STELLAREXPERT_URL and your network connection"
		return c
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode == http.StatusOK || resp.StatusCode == http.StatusNotFound {
		c.ok = true
		c.detail = fmt.Sprintf("reachable at %s (status %s)", baseURL, resp.Status)
		return c
	}
	c.detail = fmt.Sprintf("returned status %s from %s", resp.Status, baseURL)
	c.fix = "check -stellar-expert / ASSAY_STELLAREXPERT_URL points at the StellarExpert API"
	return c
}
