package mechanics_test

import (
	"strings"
	"testing"
	"time"

	"github.com/use-assay/assay/internal/mechanics"
)

// These tests cover issue #613: a verdict is only as fresh as its oldest
// input. A scan that serves a cached directory answer carries evidence older
// than its scanned_at, and freshness must be measured from that evidence.

func reportWithEvidence(scannedAt time.Time, evs ...mechanics.Evidence) *mechanics.Report {
	rep := newClearReport(scannedAt)
	rep.Evidence = evs
	rep.Findings[0].Evidence = evs
	return rep
}

func ev(source string, at time.Time) mechanics.Evidence {
	return mechanics.Evidence{
		Source:      source,
		URL:         "https://example.invalid/" + source,
		Claim:       "claim from " + source,
		RetrievedAt: mechanics.NewCanonicalTime(at),
	}
}

// The scenario from the issue: a scan one hour ago served a directory answer
// cached 23 hours before that. Measured from scanned_at it is one hour old and
// fresh; measured from its oldest input it is 24h+ old and stale.
func TestFreshnessMeasuredFromOldestCachedEvidence(t *testing.T) {
	now := time.Date(2026, 9, 25, 12, 0, 0, 0, time.UTC)
	scanned := now.Add(-1 * time.Hour)
	cached := scanned.Add(-23*time.Hour - time.Minute)

	rep := reportWithEvidence(scanned,
		ev("horizon", scanned.Add(time.Second)),
		ev("stellar.expert/directory", cached),
	)
	mechanics.EvaluateFreshness(rep, now, mechanics.DefaultFreshnessWindow)

	if !rep.IsStale() || rep.State != mechanics.StateStale {
		t.Fatalf("report with a 24h+ old cached input: stale=%v state=%q, want stale", rep.Stale, rep.State)
	}
	if !strings.Contains(rep.StaleReason, "stellar.expert/directory") {
		t.Errorf("StaleReason = %q, want it to name the input that set the age", rep.StaleReason)
	}
	if !strings.Contains(rep.StaleReason, cached.Format(mechanics.TimeFormat)) {
		t.Errorf("StaleReason = %q, want it to carry the input's retrieved_at %s", rep.StaleReason, cached.Format(mechanics.TimeFormat))
	}

	anchor := mechanics.OldestInput(rep)
	if anchor.Input != "stellar.expert/directory" || !anchor.At.Equal(cached) {
		t.Errorf("OldestInput = %+v, want stellar.expert/directory at %s", anchor, cached)
	}
}

// The same report with the cached input inside the window stays valid: the
// rule moves the anchor, it does not shrink the window.
func TestFreshnessCachedEvidenceWithinWindowStaysValid(t *testing.T) {
	now := time.Date(2026, 9, 25, 12, 0, 0, 0, time.UTC)
	scanned := now.Add(-1 * time.Hour)

	rep := reportWithEvidence(scanned,
		ev("horizon", scanned),
		ev("stellar.expert/directory", scanned.Add(-5*time.Minute)),
	)
	mechanics.EvaluateFreshness(rep, now, mechanics.DefaultFreshnessWindow)

	if rep.IsStale() || rep.State != mechanics.StateValid || rep.StaleReason != "" {
		t.Fatalf("stale=%v state=%q reason=%q, want valid", rep.Stale, rep.State, rep.StaleReason)
	}
}

// A failed fetch records an attempt time, not the age of any fact. It must not
// set the anchor, even when it is the oldest timestamp in the report.
func TestFreshnessIgnoresFailedEvidence(t *testing.T) {
	now := time.Date(2026, 9, 25, 12, 0, 0, 0, time.UTC)
	scanned := now.Add(-1 * time.Hour)

	failed := ev("stellar.expert/blocked-domains", now.Add(-72*time.Hour))
	failed.Attempted = true
	failed.Claim = "not retrievable: timeout"

	rep := reportWithEvidence(scanned, ev("horizon", scanned), failed)
	if got := mechanics.OldestInput(rep); got.Input != "scanned_at" {
		t.Fatalf("OldestInput = %+v, want scanned_at (failed evidence skipped)", got)
	}
	mechanics.EvaluateFreshness(rep, now, mechanics.DefaultFreshnessWindow)
	if rep.IsStale() {
		t.Fatalf("failed evidence made the report stale: %q", rep.StaleReason)
	}
}

// Evidence newer than scanned_at (sources fetched later in the same scan)
// never moves the anchor forward: scanned_at names the age, and the reason
// says so.
func TestFreshnessNamesScannedAtWhenItIsOldest(t *testing.T) {
	now := time.Date(2026, 9, 25, 12, 0, 0, 0, time.UTC)
	scanned := now.Add(-25 * time.Hour)

	rep := reportWithEvidence(scanned, ev("horizon", scanned.Add(2*time.Second)))
	mechanics.EvaluateFreshness(rep, now, mechanics.DefaultFreshnessWindow)

	if !rep.IsStale() {
		t.Fatal("expected a 25h old report to be stale")
	}
	if !strings.Contains(rep.StaleReason, "oldest input: scanned_at") {
		t.Errorf("StaleReason = %q, want it to name scanned_at", rep.StaleReason)
	}
}

// Evidence that only a finding carries (a report assembled outside
// Engine.Run) still counts.
func TestFreshnessReadsFindingEvidence(t *testing.T) {
	now := time.Date(2026, 9, 25, 12, 0, 0, 0, time.UTC)
	scanned := now.Add(-1 * time.Hour)

	rep := newClearReport(scanned)
	rep.Findings[0].Evidence = []mechanics.Evidence{ev("stellar.expert/asset", now.Add(-30*time.Hour))}

	mechanics.EvaluateFreshness(rep, now, mechanics.DefaultFreshnessWindow)
	if !rep.IsStale() || !strings.Contains(rep.StaleReason, "stellar.expert/asset") {
		t.Fatalf("stale=%v reason=%q, want stale naming stellar.expert/asset", rep.Stale, rep.StaleReason)
	}
}
