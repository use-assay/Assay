package temporal_test

import (
	"strings"
	"testing"

	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/mechanics"
	"github.com/use-assay/assay/internal/temporal"
	"github.com/use-assay/assay/internal/version"
)

// on returns a copy of o recorded on network n.
func on(n horizon.Network, o temporal.Observation) temporal.Observation {
	o.Network = n
	return o
}

// by returns a copy of o taken by a scanner build running checks.
func by(scanner string, checks []string, o temporal.Observation) temporal.Observation {
	o.Scanner, o.CheckSet = scanner, checks
	return o
}

// Only a pair that records the same network on both sides, or on neither, can
// be Valid. Every detector is built on Between, so this covers them all.
func TestCrossNetworkPairsAreNeverValid(t *testing.T) {
	networks := []horizon.Network{"", horizon.PublicNet, horizon.TestNet, "Standalone Network ; February 2017"}
	for _, a := range networks {
		for _, b := range networks {
			tr := temporal.Between(
				on(a, obs(at(1), 0, mechanics.Clear, mechanics.Clear)),
				on(b, obs(at(2), mechanics.MechClawbackEnabled, mechanics.High, mechanics.High)))
			if a == b {
				if tr.State != temporal.Valid || tr.Added != mechanics.MechClawbackEnabled {
					t.Errorf("%q -> %q: state %q, added %v; want a valid addition", a, b, tr.State, tr.AddedNames)
				}
				continue
			}
			if tr.State != temporal.Unknown || tr.Added != 0 || tr.Attribution != "" || tr.Accountability.State != temporal.Unknown {
				t.Errorf("%q -> %q: got %+v, want unknown with no movement", a, b, tr)
			}
			if !strings.Contains(tr.Reason, string(a)) || !strings.Contains(tr.Reason, string(b)) {
				t.Errorf("%q -> %q: reason %q does not name the networks", a, b, tr.Reason)
			}
		}
	}
}

func TestScannerChangeAttribution(t *testing.T) {
	all := []string{"capability", "reputation"}
	clear := obs(at(1), 0, mechanics.Clear, mechanics.Clear)
	clawback := obs(at(2), mechanics.MechClawbackEnabled, mechanics.High, mechanics.High)
	listed := obs(at(2), mechanics.MechBlocklisted, mechanics.Clear, mechanics.Critical)
	unmoved := obs(at(2), 0, mechanics.Clear, mechanics.Clear)

	for _, tc := range []struct {
		name     string
		from, to temporal.Observation
		want     temporal.Attribution
		changed  bool
	}{
		{"same scanner, capability", by("v1", all, clear), by("v1", all, clawback), temporal.AttributionCapability, false},
		{"same scanner, reputation", by("v1", all, clear), by("v1", all, listed), temporal.AttributionReputation, false},
		{"check order is not a change", by("v1", all, clear), by("v1", []string{"reputation", "capability"}, clawback), temporal.AttributionCapability, false},
		{"new build, capability", by("v1", all, clear), by("v2", all, clawback), temporal.AttributionScanner, true},
		{"new build, reputation", by("v1", all, clear), by("v2", all, listed), temporal.AttributionScanner, true},
		{"check added", by("v1", all[:1], clear), by("v1", all, listed), temporal.AttributionScanner, true},
		{"identity not recorded before", clear, by("v1", all, clawback), temporal.AttributionScanner, true},
		{"new build, nothing moved", by("v1", all, clear), by("v2", all, unmoved), temporal.AttributionNone, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tr := temporal.Between(tc.from, tc.to)
			if tr.State != temporal.Valid {
				t.Fatalf("state = %q: %s", tr.State, tr.Reason)
			}
			if tr.Attribution != tc.want || tr.ScannerChanged != tc.changed {
				t.Errorf("attribution %q, scanner changed %t; want %q, %t",
					tr.Attribution, tr.ScannerChanged, tc.want, tc.changed)
			}
			// Attribution is about cause. What moved is still reported.
			if want := tc.to.Mechanics & temporal.CapabilityMask; tr.Added != want {
				t.Errorf("added = %v, want %v", tr.AddedNames, want.Names())
			}
		})
	}
}

func TestSummarizeLeavesOutOtherNetworks(t *testing.T) {
	elsewhere := on(horizon.TestNet, obs(at(1), mechanics.MechClawbackEnabled, mechanics.High, mechanics.High))
	here := on(horizon.PublicNet, obs(at(2), mechanics.MechAuthRequired, mechanics.Low, mechanics.Low))

	sum := temporal.Summarize([]temporal.Observation{elsewhere, here})
	if sum.Held != mechanics.MechAuthRequired || sum.Withdrawn != 0 || sum.Count != 1 {
		t.Errorf("held %v, withdrawn %v, count %d; a testnet power was credited to pubnet",
			sum.HeldNames, sum.WithdrawnNames, sum.Count)
	}
	if sum.State != temporal.Unknown || !strings.Contains(sum.Reason, "different network") {
		t.Errorf("state %q, reason %q; want unknown naming the other network", sum.State, sum.Reason)
	}

	// Not knowing the network is not evidence the power was held elsewhere.
	sum = temporal.Summarize([]temporal.Observation{on("", elsewhere), here})
	if sum.Withdrawn != mechanics.MechClawbackEnabled || sum.Count != 2 || sum.State != temporal.Unknown {
		t.Errorf("withdrawn %v, count %d, state %q; an unrecorded network must be kept and flagged",
			sum.WithdrawnNames, sum.Count, sum.State)
	}
}

func TestObservationFromReportRecordsWhatTookIt(t *testing.T) {
	rep := &mechanics.Report{Network: horizon.TestNet, CheckSet: []string{"capability"}, ScannerBound: true}
	o := temporal.ObservationFromReport(rep)
	if o.Network != horizon.TestNet || len(o.CheckSet) != 1 || o.Scanner != version.Current() {
		t.Errorf("network %q, checks %v, scanner %q", o.Network, o.CheckSet, o.Scanner)
	}
	rep.CheckSet[0] = "changed"
	if o.CheckSet[0] != "capability" {
		t.Error("the observation shares the report's check set")
	}
	rep.ScannerBound = false
	if o := temporal.ObservationFromReport(rep); o.Scanner != "" {
		t.Errorf("an unbound report was given scanner identity %q", o.Scanner)
	}
}
