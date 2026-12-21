package mechanics

import (
	"context"
	"strings"
	"testing"

	"github.com/use-assay/assay/internal/horizon"
)

func TestCapabilityImpossibleIssuerFlags(t *testing.T) {
	cases := []struct {
		name         string
		assetFlags   horizon.Flags
		accountFlags horizon.Flags
		wantSource   string
	}{
		{
			name:         "asset record has clawback without revocable",
			assetFlags:   horizon.Flags{AuthClawbackEnabled: true, AuthRevocable: false},
			accountFlags: horizon.Flags{AuthClawbackEnabled: true, AuthRevocable: true},
			wantSource:   "asset record",
		},
		{
			name:         "account record has clawback without revocable",
			assetFlags:   horizon.Flags{AuthClawbackEnabled: false, AuthRevocable: false},
			accountFlags: horizon.Flags{AuthClawbackEnabled: true, AuthRevocable: false},
			wantSource:   "account record",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			subj := &Subject{
				Asset:  Asset{Code: "TEST", Issuer: "GTEST"},
				Stat:   &horizon.AssetStat{Flags: tc.assetFlags},
				Issuer: &horizon.Account{Flags: tc.accountFlags},
			}

			f, err := (CapabilityCheck{}).Run(context.Background(), subj)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if !f.Undetermined {
				t.Fatalf("expected Undetermined=true, got false")
			}
			if f.Severity != Unevaluated {
				t.Fatalf("expected Severity=Unevaluated, got %v", f.Severity)
			}
			if !strings.Contains(f.Reasoning, "auth_clawback_enabled") || !strings.Contains(f.Reasoning, tc.wantSource) {
				t.Fatalf("unexpected reasoning: %q", f.Reasoning)
			}
			if len(f.Evidence) < 2 {
				t.Fatalf("expected both source URLs in evidence, got %d", len(f.Evidence))
			}
		})
	}
}
