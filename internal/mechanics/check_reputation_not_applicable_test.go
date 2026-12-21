package mechanics_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/use-assay/assay/internal/attest"
	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/mechanics"
)

// TestReputationNotApplicableOnTestnet verifies that a testnet asset with no
// home_domain and only network-inapplicable reputation sources produces a
// determined report, reports each source as not_applicable with a reason, and
// binds those choices into the evidence preimage (#743).
func TestReputationNotApplicableOnTestnet(t *testing.T) {
	const issuer = "GDVIRAE67YJ23MLZ324SWENX44Q5MYWEY2Z5K36OUEUAGNBWFDWCB2FF"
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	flags := horizon.Flags{}

	sub := &mechanics.Subject{
		Asset:                    mechanics.Asset{Code: "ZZZ", Issuer: issuer},
		Network:                  horizon.TestNet,
		HorizonURL:               horizon.DefaultTestnetURL,
		ScannedAt:                now,
		Stat:                     &horizon.AssetStat{AssetCode: "ZZZ", AssetIssuer: issuer, Flags: flags},
		StatFetchedAt:            now,
		Issuer:                   &horizon.Account{AccountID: issuer, Flags: flags},
		IssuerFetchedAt:          now,
		DirectoryNotApplicable:   mechanics.TestnetDirectoryNotApplicable,
		BlockedNotApplicable:     mechanics.TestnetBlockedNotApplicable,
		ExpertAssetNotApplicable: mechanics.TestnetExpertAssetNotApplicable,
	}

	rep, err := mechanics.NewEngine().Run(context.Background(), sub)
	if err != nil {
		t.Fatalf("Engine.Run: %v", err)
	}
	if rep.Undetermined {
		t.Fatalf("rep.Undetermined = true (checks=%v, by_source=%v), want false on testnet",
			rep.UndeterminedChecks, rep.UndeterminedBySource)
	}
	if rep.State != mechanics.StateValid {
		t.Fatalf("rep.State = %q, want %q", rep.State, mechanics.StateValid)
	}

	wantSources := map[string]string{
		"stellar.expert/directory":       mechanics.TestnetDirectoryNotApplicable,
		"stellar.expert/blocked-domains": mechanics.TestnetBlockedNotApplicable,
		"stellar.expert/asset":           mechanics.TestnetExpertAssetNotApplicable,
	}
	seenSources := map[string]bool{}
	for _, src := range rep.Sources {
		wantReason, ok := wantSources[src.Source]
		if !ok {
			continue
		}
		seenSources[src.Source] = true
		if src.Outcome != "not_applicable" {
			t.Errorf("source %s: outcome = %q, want not_applicable", src.Source, src.Outcome)
		}
		if src.Reason != wantReason {
			t.Errorf("source %s: reason = %q, want %q", src.Source, src.Reason, wantReason)
		}
	}
	for name := range wantSources {
		if !seenSources[name] {
			t.Errorf("report.Sources missing %s", name)
		}
	}

	// Evidence must carry the not-applicable claims so they enter evidence_hash.
	seenEvidence := map[string]bool{}
	for _, ev := range rep.Evidence {
		wantReason, ok := wantSources[ev.Source]
		if !ok {
			continue
		}
		seenEvidence[ev.Source] = true
		if ev.Attempted {
			t.Errorf("evidence %s: Attempted = true, want false for not_applicable", ev.Source)
		}
		if !strings.Contains(ev.Claim, "not applicable:") || !strings.Contains(ev.Claim, wantReason) {
			t.Errorf("evidence %s: claim = %q, want not-applicable reason", ev.Source, ev.Claim)
		}
	}
	for name := range wantSources {
		if !seenEvidence[name] {
			t.Errorf("report.Evidence missing not-applicable entry for %s", name)
		}
	}

	// Verify the not-applicable evidence is bound into the attestation preimage.
	params, err := attest.FromReport(rep)
	if err != nil {
		t.Fatalf("attest.FromReport: %v", err)
	}
	for name := range wantSources {
		if !strings.Contains(params.Preimage, "evidence\t"+name+"\t\tnot applicable:") {
			t.Errorf("preimage missing bound not-applicable evidence for %s:\n%s", name, params.Preimage)
		}
	}
}

// TestReputationPubnetNoHomeDomainRemainsUndetermined ensures the testnet
// not-applicable rule never relaxes pubnet's fail-closed behavior.
func TestReputationPubnetNoHomeDomainRemainsUndetermined(t *testing.T) {
	const issuer = "GDVIRAE67YJ23MLZ324SWENX44Q5MYWEY2Z5K36OUEUAGNBWFDWCB2FF"
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	flags := horizon.Flags{}

	sub := &mechanics.Subject{
		Asset:           mechanics.Asset{Code: "ZZZ", Issuer: issuer},
		Network:         horizon.PublicNet,
		HorizonURL:      horizon.DefaultURL,
		ScannedAt:       now,
		Stat:            &horizon.AssetStat{AssetCode: "ZZZ", AssetIssuer: issuer, Flags: flags},
		StatFetchedAt:   now,
		Issuer:          &horizon.Account{AccountID: issuer, Flags: flags},
		IssuerFetchedAt: now,
		BlockedSkipped:  "the issuer advertises no home_domain to key the lookup on",
	}

	rep, err := mechanics.NewEngine().Run(context.Background(), sub)
	if err != nil {
		t.Fatalf("Engine.Run: %v", err)
	}
	if !rep.Undetermined {
		t.Fatal("pubnet asset with no home_domain must remain undetermined")
	}
}
