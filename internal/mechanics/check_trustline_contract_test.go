package mechanics_test

import (
	"context"
	"strings"
	"testing"

	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/mechanics"
)

// These tests cover issue #619: a Soroban contract (C…) holder's balance is
// an entry in the asset's SAC storage, read over RPC. The trustline check
// reasons over its authorized and clawback fields with the same CAP-0035
// branches, attributes it to RPC, and never moves severity.

const (
	tlTestContractHolder = "CAYBMZYJCOMMOHOGOGBK7ANIKF3JPZAL4D7SWAPVPHC4WBMOUT5DJN5B"
	tlTestSAC            = "CBIELTK6YBZJU5UP2WWQEUCYKLPU6AUNZ2BQ4WWFEIE3USCIHMXQDAMA"
	tlTestRPC            = "https://soroban-testnet.stellar.org"
)

func contractSubject(bal *horizon.TrustlineBalance, readErr string) *mechanics.Subject {
	s := tlSubject(tlTestContractHolder, bal, readErr)
	s.HolderContract = true
	s.HolderSAC = tlTestSAC
	s.HolderSourceURL = tlTestRPC
	s.HolderLedger = 6305229
	return s
}

func sacBalance(authorized, clawback bool) *horizon.TrustlineBalance {
	return &horizon.TrustlineBalance{
		AssetCode: "TESTTKN", AssetIssuer: tlTestIssuer,
		IsAuthorized: authorized, IsClawbackEnabled: clawback,
	}
}

func TestContractHolderBranches(t *testing.T) {
	for _, tc := range []struct {
		name                     string
		authorized, clawback     bool
		wantClawback, wantDeauth bool
		reasoning                string
	}{
		{"exposed", true, true, true, false, "can claw back this contract's balance"},
		{"exposed and deauthorized", false, true, true, true, "also deauthorized"},
		{"grandfathered", true, false, false, false, "grandfathered out of the issuer's clawback power"},
		{"deauthorized", false, false, false, true, "deauthorized balance entry"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := runTL(t, contractSubject(sacBalance(tc.authorized, tc.clawback), ""))
			if f.Undetermined {
				t.Fatal("a read balance entry must not be undetermined")
			}
			if f.Severity != mechanics.Clear {
				t.Errorf("severity = %v, want clear (informational)", f.Severity)
			}
			if got := f.Mechanics&mechanics.MechTrustlineClawbackEnabled != 0; got != tc.wantClawback {
				t.Errorf("clawback mechanic = %v, want %v", got, tc.wantClawback)
			}
			if got := f.Mechanics&mechanics.MechTrustlineDeauthorized != 0; got != tc.wantDeauth {
				t.Errorf("deauthorized mechanic = %v, want %v", got, tc.wantDeauth)
			}
			if f.Mechanics&mechanics.MechTrustlineMaintainLiabilities != 0 {
				t.Error("a SAC balance has no maintain-liabilities state")
			}
			if !strings.Contains(f.Reasoning, tc.reasoning) || !strings.Contains(f.Reasoning, tlTestContractHolder) {
				t.Errorf("reasoning = %q, want it to name the holder and say %q", f.Reasoning, tc.reasoning)
			}
			if len(f.Evidence) != 1 {
				t.Fatalf("evidence = %d items, want 1", len(f.Evidence))
			}
			ev := f.Evidence[0]
			if ev.Source != "soroban-rpc/sac-balance" || ev.URL != tlTestRPC || ev.Attempted || ev.LatestLedger != 6305229 {
				t.Errorf("evidence = %+v", ev)
			}
			if !strings.Contains(ev.Claim, tlTestSAC) || !strings.Contains(ev.Claim, tlTestContractHolder) {
				t.Errorf("claim %q must name the SAC and the holder", ev.Claim)
			}
		})
	}
}

func TestContractHolderWithoutBalance(t *testing.T) {
	f := runTL(t, contractSubject(nil, ""))
	if f.Undetermined || f.Mechanics != 0 {
		t.Fatalf("undetermined=%v mechanics=%v, want a clean not-held answer", f.Undetermined, f.Mechanics)
	}
	if !strings.Contains(f.Reasoning, "does not hold this asset") {
		t.Errorf("reasoning = %q", f.Reasoning)
	}
	if ev := f.Evidence[0]; ev.Source != "soroban-rpc/sac-balance" || ev.Attempted {
		t.Errorf("evidence = %+v", ev)
	}
}

func TestContractHolderReadFailureIsUndetermined(t *testing.T) {
	f := runTL(t, contractSubject(nil, "rpc unreachable"))
	if !f.Undetermined || f.UndeterminedSource != "soroban-rpc/sac-balance" {
		t.Fatalf("undetermined=%v source=%q, want undetermined from soroban-rpc/sac-balance", f.Undetermined, f.UndeterminedSource)
	}
	if ev := f.Evidence[0]; !ev.Attempted || !strings.HasPrefix(ev.Claim, "not retrievable: ") {
		t.Errorf("evidence = %+v, want an attempt", ev)
	}
}

// Severity unaffected: the engine's severity is the same with an exposed
// contract holder as with no holder at all.
func TestContractHolderDoesNotAffectReportSeverity(t *testing.T) {
	ctx := context.Background()
	withHolder := contractSubject(sacBalance(false, true), "")
	noHolder := tlSubject("", nil, "")

	eng := &mechanics.Engine{
		Checks:               append(mechanics.NewEngine().Checks, mechanics.TrustlineCheck{}),
		AllowPartialCheckSet: true,
	}
	a, err := eng.Run(ctx, withHolder)
	if err != nil {
		t.Fatal(err)
	}
	b, err := eng.Run(ctx, noHolder)
	if err != nil {
		t.Fatal(err)
	}
	if a.Severity != b.Severity || a.Base != b.Base || a.Escalated != b.Escalated {
		t.Fatalf("with contract holder %v/%v, without %v/%v", a.Severity, a.Base, b.Severity, b.Base)
	}
}
