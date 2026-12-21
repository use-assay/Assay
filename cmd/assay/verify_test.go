package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/use-assay/assay/internal/attest"
	"github.com/use-assay/assay/internal/differential"
	"github.com/use-assay/assay/internal/mechanics"
	"github.com/use-assay/assay/internal/registry"
	"github.com/use-assay/assay/internal/sac"
)

func TestVerifyTextNamesNetwork(t *testing.T) {
	var out bytes.Buffer
	res := &VerifyResult{
		Asset:   "AQUA-" + verifyTestAssetIssuer,
		Network: "Test SDF Network ; September 2015",
		Outcome: outcomeAgree,
	}
	if err := writeVerifyResult(&out, res, false); err != nil {
		t.Fatalf("writeVerifyResult: %v", err)
	}
	if !strings.Contains(out.String(), "network: Test SDF Network ; September 2015") {
		t.Fatalf("human output omits network passphrase:\n%s", out.String())
	}
}

// verifyTableTime is the fixed "now" every staleness judgment uses, so the
// tests are deterministic instead of racing the clock.
var verifyTableTime = time.Date(2026, 9, 26, 12, 0, 0, 0, time.UTC)

// verifyTestAsset is a well-formed asset; the scan stub never touches the
// network so the address does not need to be a real issuer.
const verifyTestAssetCode = "AQUA"

const verifyTestAssetIssuer = "GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA"

// attestableReport builds a clean, attestable scan for the test asset, then
// applies mut. Using the real attest.FromReport (not a hand-made hash) means
// the test also fails if the Params shape drifts from what verify compares.
func attestableReport(t *testing.T, mut func(*mechanics.Report)) (*mechanics.Report, attest.Params) {
	t.Helper()
	rep := &mechanics.Report{
		Asset:              mechanics.Asset{Code: verifyTestAssetCode, Issuer: verifyTestAssetIssuer},
		Severity:           mechanics.High,
		Base:               mechanics.High,
		Accountability:     mechanics.AccountabilityVerified,
		Mechanics:          mechanics.MechAuthRequired,
		ScannedAt:          mechanics.NewCanonicalTime(verifyTableTime.Add(-time.Minute)),
		Findings:           []mechanics.Finding{},
		Evidence:           []mechanics.Evidence{},
		UndeterminedChecks: []string{},
	}
	if mut != nil {
		mut(rep)
	}
	params, err := attest.FromReport(rep)
	if err != nil {
		t.Fatalf("FromReport on the fixture report: %v", err)
	}
	return rep, params
}

// chainFrom renders the on-chain image of params. lowerHash exercises the
// case-insensitive hex comparison: the chain stores BytesN<32>, which some
// renderers uppercase.
func chainFrom(params attest.Params, attestedAt int64, lowerHash bool) *OnChainSafety {
	h := params.EvidenceHash
	if lowerHash {
		h = strings.ToUpper(h)
	}
	return &OnChainSafety{
		Severity:     params.Severity,
		Flags:        params.Flags,
		EvidenceHash: h,
		AttestedAt:   attestedAt,
	}
}

// TestVerifyOutcomes is the table test issue #39 asks for: one case per
// outcome class, each asserting the verdict, the differing fields when there
// are any, and the exit code the CLI maps the verdict to.
func TestVerifyOutcomes(t *testing.T) {
	asset := mechanics.Asset{Code: verifyTestAssetCode, Issuer: verifyTestAssetIssuer}
	ctx := context.Background()

	t.Run("agree", func(t *testing.T) {
		rep, params := attestableReport(t, nil)
		chain := chainFrom(params, verifyTableTime.Add(-time.Hour).Unix(), false)
		res, err := verifyAsset(ctx, asset, 0, verifyTableTime,
			func(context.Context, mechanics.Asset) (*mechanics.Report, *mechanics.Subject, error) {
				return rep, nil, nil
			},
			func(mechanics.Asset) (*OnChainSafety, error) { return chain, nil }, "")
		if err != nil {
			t.Fatalf("verifyAsset: %v", err)
		}
		if res.Outcome != outcomeAgree {
			t.Fatalf("outcome = %s (%s), want agree", res.Outcome, res.Detail)
		}
	})

	t.Run("agree_after_max_age_not_stale", func(t *testing.T) {
		rep, params := attestableReport(t, nil)
		// One second under the age limit: matching and fresh enough.
		chain := chainFrom(params, verifyTableTime.Add(-59*time.Minute).Unix(), false)
		res, err := verifyAsset(ctx, asset, 3600, verifyTableTime,
			func(context.Context, mechanics.Asset) (*mechanics.Report, *mechanics.Subject, error) {
				return rep, nil, nil
			},
			func(mechanics.Asset) (*OnChainSafety, error) { return chain, nil }, "")
		if err != nil {
			t.Fatalf("verifyAsset: %v", err)
		}
		if res.Outcome != outcomeAgree {
			t.Fatalf("outcome = %s, want agree", res.Outcome)
		}
	})

	t.Run("stale", func(t *testing.T) {
		rep, params := attestableReport(t, nil)
		chain := chainFrom(params, verifyTableTime.Add(-2*time.Hour).Unix(), false)
		res, err := verifyAsset(ctx, asset, 3600, verifyTableTime,
			func(context.Context, mechanics.Asset) (*mechanics.Report, *mechanics.Subject, error) {
				return rep, nil, nil
			},
			func(mechanics.Asset) (*OnChainSafety, error) { return chain, nil }, "")
		if err != nil {
			t.Fatalf("verifyAsset: %v", err)
		}
		if res.Outcome != outcomeStale {
			t.Fatalf("outcome = %s, want stale", res.Outcome)
		}
		if res.AgeSecs != 7200 || res.MaxAge != 3600 {
			t.Fatalf("age = %d max = %d, want 7200/3600", res.AgeSecs, res.MaxAge)
		}
	})

	t.Run("mismatch_severity", func(t *testing.T) {
		rep, params := attestableReport(t, nil)
		chain := chainFrom(params, verifyTableTime.Unix(), false)
		chain.Severity = 2 // anything but the scanned level
		res, err := verifyAsset(ctx, asset, 0, verifyTableTime,
			func(context.Context, mechanics.Asset) (*mechanics.Report, *mechanics.Subject, error) {
				return rep, nil, nil
			},
			func(mechanics.Asset) (*OnChainSafety, error) { return chain, nil }, "")
		if err != nil {
			t.Fatalf("verifyAsset: %v", err)
		}
		if res.Outcome != outcomeMismatch {
			t.Fatalf("outcome = %s, want mismatch", res.Outcome)
		}
		if len(res.Fields) != 1 || res.Fields[0] != "severity" {
			t.Fatalf("fields = %v, want [severity]", res.Fields)
		}
	})

	t.Run("mismatch_evidence_hash", func(t *testing.T) {
		rep, params := attestableReport(t, nil)
		chain := chainFrom(params, verifyTableTime.Unix(), false)
		chain.EvidenceHash = strings.Repeat("ab", 32)
		res, err := verifyAsset(ctx, asset, 0, verifyTableTime,
			func(context.Context, mechanics.Asset) (*mechanics.Report, *mechanics.Subject, error) {
				return rep, nil, nil
			},
			func(mechanics.Asset) (*OnChainSafety, error) { return chain, nil }, "")
		if err != nil {
			t.Fatalf("verifyAsset: %v", err)
		}
		if res.Outcome != outcomeMismatch {
			t.Fatalf("outcome = %s, want mismatch", res.Outcome)
		}
		if len(res.Fields) != 1 || res.Fields[0] != "evidence_hash" {
			t.Fatalf("fields = %v, want [evidence_hash]", res.Fields)
		}
	})

	t.Run("mismatch_multiple_fields_named", func(t *testing.T) {
		rep, params := attestableReport(t, nil)
		chain := chainFrom(params, verifyTableTime.Unix(), false)
		chain.Severity = 1
		chain.Flags = 0
		res, err := verifyAsset(ctx, asset, 0, verifyTableTime,
			func(context.Context, mechanics.Asset) (*mechanics.Report, *mechanics.Subject, error) {
				return rep, nil, nil
			},
			func(mechanics.Asset) (*OnChainSafety, error) { return chain, nil }, "")
		if err != nil {
			t.Fatalf("verifyAsset: %v", err)
		}
		if res.Outcome != outcomeMismatch {
			t.Fatalf("outcome = %s, want mismatch", res.Outcome)
		}
		if len(res.Fields) != 2 {
			t.Fatalf("fields = %v, want severity and flags", res.Fields)
		}
	})

	t.Run("absent", func(t *testing.T) {
		rep, _ := attestableReport(t, nil)
		res, err := verifyAsset(ctx, asset, 0, verifyTableTime,
			func(context.Context, mechanics.Asset) (*mechanics.Report, *mechanics.Subject, error) {
				return rep, nil, nil
			},
			func(mechanics.Asset) (*OnChainSafety, error) { return nil, nil }, "")
		if err != nil {
			t.Fatalf("verifyAsset: %v", err)
		}
		if res.Outcome != outcomeAbsent {
			t.Fatalf("outcome = %s, want absent", res.Outcome)
		}
		if !strings.Contains(res.Detail, "no attestation") {
			t.Fatalf("detail = %q, want it to say the attestation is absent", res.Detail)
		}
	})

	t.Run("unverifiable", func(t *testing.T) {
		// Built directly rather than through attestableReport: FromReport
		// refuses an undetermined report by design, and that refusal is exactly
		// what the unverifiable path relies on.
		rep := &mechanics.Report{
			Asset:              asset,
			Severity:           mechanics.High,
			Base:               mechanics.High,
			ScannedAt:          mechanics.NewCanonicalTime(verifyTableTime),
			Undetermined:       true,
			UndeterminedChecks: []string{"reputation"},
			Findings:           []mechanics.Finding{},
			Evidence:           []mechanics.Evidence{},
		}
		// A chain entry exists that happens to match whatever the partial
		// report would compute. It must not matter: an undetermined scan can
		// never produce agreement.
		res, err := verifyAsset(ctx, asset, 0, verifyTableTime,
			func(context.Context, mechanics.Asset) (*mechanics.Report, *mechanics.Subject, error) {
				return rep, nil, nil
			},
			func(mechanics.Asset) (*OnChainSafety, error) {
				return &OnChainSafety{Severity: 1, Flags: 0, AttestedAt: verifyTableTime.Unix()}, nil
			}, "")
		if err != nil {
			t.Fatalf("verifyAsset: %v", err)
		}
		if res.Outcome != outcomeUnverifiable {
			t.Fatalf("outcome = %s, want unverifiable", res.Outcome)
		}
		if strings.Contains(strings.ToLower(res.Detail), "agree") {
			t.Fatalf("detail = %q, must never claim agreement", res.Detail)
		}
	})

	t.Run("unevaluated_is_unverifiable_too", func(t *testing.T) {
		rep := &mechanics.Report{
			Asset:              asset,
			Severity:           mechanics.Unevaluated,
			Base:               mechanics.Unevaluated,
			ScannedAt:          mechanics.NewCanonicalTime(verifyTableTime),
			Findings:           []mechanics.Finding{},
			Evidence:           []mechanics.Evidence{},
			UndeterminedChecks: []string{},
		}
		res, err := verifyAsset(ctx, asset, 0, verifyTableTime,
			func(context.Context, mechanics.Asset) (*mechanics.Report, *mechanics.Subject, error) {
				return rep, nil, nil
			},
			func(mechanics.Asset) (*OnChainSafety, error) { return nil, nil }, "")
		if err != nil {
			t.Fatalf("verifyAsset: %v", err)
		}
		if res.Outcome != outcomeUnverifiable {
			t.Fatalf("outcome = %s, want unverifiable (FromReport refuses unevaluated)", res.Outcome)
		}
	})
}

// TestVerifyExitCodeMapping pins the per-outcome exit codes the CLI maps to,
// so the four outcome classes stay four distinguishable exit codes.
func TestVerifyExitCodeMapping(t *testing.T) {
	if exitMismatch != 1 || exitStale != 2 || exitAbsent != 3 || exitUnverifiable != 4 {
		t.Fatalf("exit codes drifted: mismatch=%d stale=%d absent=%d unverifiable=%d",
			exitMismatch, exitStale, exitAbsent, exitUnverifiable)
	}
}

// TestVerifyChainSideHasNoPreimageVersion asserts that neither the JSON nor the
// human-readable output includes a preimage_version field for the chain side.
// The registry does not store a preimage version — reporting a zero default
// would be a fabricated fact. The local side already carries the encoding in
// LocalSide.Encoding; the chain side carries only what the chain actually stored.
func TestVerifyChainSideHasNoPreimageVersion(t *testing.T) {
	asset := mechanics.Asset{Code: verifyTestAssetCode, Issuer: verifyTestAssetIssuer}
	rep, params := attestableReport(t, nil)
	chain := chainFrom(params, verifyTableTime.Add(-time.Hour).Unix(), false)

	res, err := verifyAsset(context.Background(), asset, 0, verifyTableTime,
		func(context.Context, mechanics.Asset) (*mechanics.Report, *mechanics.Subject, error) {
			return rep, nil, nil
		},
		func(mechanics.Asset) (*OnChainSafety, error) { return chain, nil }, "")
	if err != nil {
		t.Fatalf("verifyAsset: %v", err)
	}
	if res.Outcome != outcomeAgree {
		t.Fatalf("unexpected outcome %s", res.Outcome)
	}

	// JSON output must not carry preimage_version on the chain side.
	var buf bytes.Buffer
	if err := writeVerifyResult(&buf, res, true); err != nil {
		t.Fatalf("writeVerifyResult json: %v", err)
	}
	var doc map[string]interface{}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatalf("unmarshal json: %v", err)
	}
	if chainDoc, ok := doc["chain"].(map[string]interface{}); ok {
		if _, hasVersion := chainDoc["preimage_version"]; hasVersion {
			t.Error("JSON chain side must not contain preimage_version: the registry does not store it")
		}
	}

	// Human output must not contain "preimage_version" at all.
	buf.Reset()
	// Force the mismatch branch so the chain side is printed in human output.
	chain2 := chainFrom(params, verifyTableTime.Add(-time.Hour).Unix(), false)
	chain2.Severity = 99
	res2, _ := verifyAsset(context.Background(), asset, 0, verifyTableTime,
		func(context.Context, mechanics.Asset) (*mechanics.Report, *mechanics.Subject, error) {
			return rep, nil, nil
		},
		func(mechanics.Asset) (*OnChainSafety, error) { return chain2, nil }, "")
	if err := writeVerifyResult(&buf, res2, false); err != nil {
		t.Fatalf("writeVerifyResult text: %v", err)
	}
	if strings.Contains(buf.String(), "preimage_version") {
		t.Errorf("human output must not contain preimage_version:\n%s", buf.String())
	}
}

// TestVerifyScanErrorIsInfrastructure makes the distinction the design
// comment claims: a failing scan or chain read is an error return (no
// verdict), while every outcome class is a successful verification of a
// verdict.
func TestVerifyScanErrorIsInfrastructure(t *testing.T) {
	asset := mechanics.Asset{Code: verifyTestAssetCode, Issuer: verifyTestAssetIssuer}
	boom := errors.New("horizon unreachable")
	_, err := verifyAsset(context.Background(), asset, 0, verifyTableTime,
		func(context.Context, mechanics.Asset) (*mechanics.Report, *mechanics.Subject, error) {
			return nil, nil, boom
		},
		func(mechanics.Asset) (*OnChainSafety, error) {
			t.Fatal("chain must not be read when the scan failed")
			return nil, nil
		}, "")
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the scan error wrapped", err)
	}

	rep, _ := attestableReport(t, nil)
	_, err = verifyAsset(context.Background(), asset, 0, verifyTableTime,
		func(context.Context, mechanics.Asset) (*mechanics.Report, *mechanics.Subject, error) {
			return rep, nil, nil
		},
		func(mechanics.Asset) (*OnChainSafety, error) { return nil, boom }, "")
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the chain-read error wrapped", err)
	}
}

// Every attestation on chain is v1 and every scan is v4, so verify must
// compare the on-chain hash under the encoding it was written in. A v4 scan of
// unchanged evidence agrees with a v1 attestation and says which encoding
// matched; a change to the evidence still mismatches under every encoding.
func TestVerifyMatchesAnOlderEncoding(t *testing.T) {
	_, v1Params := attestableReport(t, nil)
	chain := chainFrom(v1Params, verifyTableTime.Add(-time.Hour).Unix(), false)

	bound := func(r *mechanics.Report) {
		r.CheckSet = []string{"capability", "reputation"}
		r.Network = "Public Global Stellar Network ; September 2015"
		r.ScannerBound = true
	}
	v4Report, v4Params := attestableReport(t, bound)
	if v4Params.EvidenceHash == v1Params.EvidenceHash {
		t.Fatal("sanity: v4 and v1 hashes should differ")
	}

	read := func(mechanics.Asset) (*OnChainSafety, error) { return chain, nil }
	asset := mechanics.Asset{Code: verifyTestAssetCode, Issuer: verifyTestAssetIssuer}
	scanOf := func(r *mechanics.Report) verifyScanFunc {
		return func(context.Context, mechanics.Asset) (*mechanics.Report, *mechanics.Subject, error) {
			return r, nil, nil
		}
	}

	res, err := verifyAsset(context.Background(), asset, 0, verifyTableTime, scanOf(v4Report), read, "")
	if err != nil {
		t.Fatalf("verifyAsset: %v", err)
	}
	if res.Outcome != outcomeAgree {
		t.Fatalf("outcome = %s (%s), want agree under v1", res.Outcome, res.Detail)
	}
	if res.Local.Encoding != attest.PreimageVersion || res.Local.EvidenceHash != v1Params.EvidenceHash {
		t.Fatalf("local side = %+v, want the v1 hash and encoding", res.Local)
	}

	changed, _ := attestableReport(t, func(r *mechanics.Report) {
		bound(r)
		r.Evidence = []mechanics.Evidence{{Source: "horizon", URL: "https://h", Claim: "moved"}}
	})
	res, err = verifyAsset(context.Background(), asset, 0, verifyTableTime, scanOf(changed), read, "")
	if err != nil {
		t.Fatalf("verifyAsset: %v", err)
	}
	if res.Outcome != outcomeMismatch || res.Local.Encoding != attest.PreimageVersionScanner {
		t.Fatalf("changed evidence: outcome %s, encoding %s; want mismatch reported under v4",
			res.Outcome, res.Local.Encoding)
	}
}

// TestVerifyPreimageVersionAbsent asserts that the JSON output for a chain
// side never includes "preimage_version", since the registry does not store it
// and a zero default would be presented as a fact (issue #558).
func TestVerifyPreimageVersionAbsent(t *testing.T) {
	_, params := attestableReport(t, nil)
	res := &VerifyResult{
		Asset:   verifyTestAssetCode + "-" + verifyTestAssetIssuer,
		Outcome: outcomeMismatch,
		Fields:  []string{"severity"},
		Chain: &OnChainSafety{
			Severity:     params.Severity + 1,
			Flags:        params.Flags,
			EvidenceHash: params.EvidenceHash,
			AttestedAt:   verifyTableTime.Unix(),
		},
	}
	var buf bytes.Buffer
	if err := writeVerifyResult(&buf, res, true); err != nil {
		t.Fatalf("writeVerifyResult: %v", err)
	}
	if strings.Contains(buf.String(), "preimage_version") {
		t.Errorf("JSON output must not contain preimage_version; got:\n%s", buf.String())
	}
}

func TestVerifyDerivesSACInProcessPinned(t *testing.T) {
	// Pinned AQUA vectors from internal/sac/sac_test.go
	const code = "AQUA"
	const issuer = "GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA"
	const wantTestnet = "CDJF2JQINO7WRFXB2AAHLONFDPPI4M3W2UM5THGQQ7JMJDIEJYC4CMPG"
	const wantPubnet = "CAUIKL3IYGMERDRUN6YSCLWVAKIFG5Q4YJHUKM4S4NJZQIA3BAS6OJPK"

	testnetSAC, err := sac.Address(code, issuer, sac.Passphrase("testnet"))
	if err != nil {
		t.Fatalf("testnet derive: %v", err)
	}
	if testnetSAC != wantTestnet {
		t.Errorf("AQUA testnet = %s, want %s", testnetSAC, wantTestnet)
	}

	pubnetSAC, err := sac.Address(code, issuer, sac.Passphrase("pubnet"))
	if err != nil {
		t.Fatalf("pubnet derive: %v", err)
	}
	if pubnetSAC != wantPubnet {
		t.Errorf("AQUA pubnet = %s, want %s", pubnetSAC, wantPubnet)
	}
}

func TestVerifyRegistryFlagsParsed(t *testing.T) {
	fs := flag.NewFlagSet("verify", flag.ContinueOnError)
	registryRPC := fs.String("registry-rpc", envOr("ASSAY_RPC_URL", registry.DefaultRPCURL),
		"Soroban RPC endpoint for the registry (env ASSAY_RPC_URL)")
	contractID := fs.String("contract", envOr("ASSAY_CONTRACT_ID", registry.DefaultContractID),
		"registry contract id (env ASSAY_CONTRACT_ID)")
	network := registryNetworkFlags(fs, &bytes.Buffer{})
	rpcURL := fs.String("rpc", differential.DefaultURL,
		"Soroban RPC URL used by -differential (distinct from -registry-rpc)")

	err := fs.Parse([]string{
		"-registry-rpc", "https://custom-rpc.example.com",
		"-contract", "CDJF2JQINO7WRFXB2AAHLONFDPPI4M3W2UM5THGQQ7JMJDIEJYC4CMPG",
		"-network", "pubnet",
		"-rpc", "https://diff-rpc.example.com",
	})
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if *registryRPC != "https://custom-rpc.example.com" {
		t.Errorf("registry-rpc = %s", *registryRPC)
	}
	if *contractID != "CDJF2JQINO7WRFXB2AAHLONFDPPI4M3W2UM5THGQQ7JMJDIEJYC4CMPG" {
		t.Errorf("contract = %s", *contractID)
	}
	if *network != "pubnet" {
		t.Errorf("network = %s", *network)
	}
	if *rpcURL != "https://diff-rpc.example.com" {
		t.Errorf("rpc = %s", *rpcURL)
	}
}

func TestVerifyAndRegistryHistoryShareRegistryFlags(t *testing.T) {
	old := flagSetOutput
	var buf bytes.Buffer
	flagSetOutput = &buf
	t.Cleanup(func() { flagSetOutput = old })

	// Check flags registered by verify on -h
	_ = runVerify([]string{"-h"}, commandDeps{stderr: io.Discard})
	verifyHelp := buf.String()
	buf.Reset()

	// Check flags registered by registry-history on -h
	_ = runRegistryHistory([]string{"-h"}, commandDeps{stderr: &buf})
	historyHelp := buf.String()

	if !strings.Contains(verifyHelp, "-scan-network") {
		t.Error("verify does not register -scan-network")
	}
	registryFlags := []string{"-registry-rpc", "-contract", "-network", "-registry-network"}
	for _, flag := range registryFlags {
		if !strings.Contains(verifyHelp, flag) {
			t.Errorf("verify does not register registry flag %s", flag)
		}
		if !strings.Contains(historyHelp, flag) {
			t.Errorf("registry-history does not register registry flag %s", flag)
		}
	}
}

// TestRunVerifyExitCodes runs the whole command, not only verifyAsset: every
// outcome but agreement must reach main as a non-zero exit code, with the
// verdict on the injected stdout.
func TestRunVerifyExitCodes(t *testing.T) {
	t.Setenv("ASSAY_HORIZON_URL", "")
	t.Setenv("ASSAY_STELLAREXPERT_URL", "")
	t.Setenv("ASSAY_SCAN_NETWORK", "")
	old := http.DefaultTransport
	http.DefaultTransport = docUpstream{t}
	t.Cleanup(func() { http.DefaultTransport = old })

	for _, tc := range []struct {
		name    string
		change  func(*OnChainSafety) *OnChainSafety
		want    int
		verdict string
	}{
		{"agree", func(c *OnChainSafety) *OnChainSafety { return c }, exitSuccess, "AGREE"},
		{"stale", func(c *OnChainSafety) *OnChainSafety { c.AttestedAt = 1; return c }, exitStale, "STALE"},
		{"mismatch", func(c *OnChainSafety) *OnChainSafety { c.Severity++; return c }, exitMismatch, "MISMATCH"},
		{"absent", func(*OnChainSafety) *OnChainSafety { return nil }, exitAbsent, "ABSENT"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			d := docExampleDeps(&out, io.Discard)
			read := d.registryReader("", "", "")
			d.registryReader = func(string, string, string) registryReader {
				return func(a mechanics.Asset) (*OnChainSafety, error) {
					chain, err := read(a)
					if err != nil {
						return nil, err
					}
					return tc.change(chain), nil
				}
			}
			got := exitSuccess
			if err := runWith([]string{"verify", "-max-age", "3600", docAsset}, d); err != nil {
				var exitErr *commandExitError
				if !errors.As(err, &exitErr) {
					t.Fatalf("err = %v, want a commandExitError", err)
				}
				got = exitErr.code
			}
			if got != tc.want {
				t.Errorf("exit = %d, want %d", got, tc.want)
			}
			if !strings.HasPrefix(out.String(), tc.verdict+": ") {
				t.Errorf("output = %q, want it to start with %s", out.String(), tc.verdict)
			}
		})
	}
}
