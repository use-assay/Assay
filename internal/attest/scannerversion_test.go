package attest_test

import (
	"testing"

	"github.com/use-assay/assay/internal/attest"
	"github.com/use-assay/assay/internal/mechanics"
)

// TestScannerVersionDoesNotChangeEvidenceHash pins #764's acceptance
// criterion: scanner_version is report metadata outside the evidence
// preimage, so setting it must not move the hash.
func TestScannerVersionDoesNotChangeEvidenceHash(t *testing.T) {
	without, err := attest.FromReport(report(nil))
	if err != nil {
		t.Fatalf("FromReport: %v", err)
	}
	with, err := attest.FromReport(report(func(r *mechanics.Report) {
		r.ScannerVersion = "dev+38b5825719ba"
	}))
	if err != nil {
		t.Fatalf("FromReport with scanner_version: %v", err)
	}
	if without.EvidenceHash != with.EvidenceHash {
		t.Errorf("evidence hash moved after setting scanner_version: %s != %s",
			without.EvidenceHash, with.EvidenceHash)
	}
	if without.Preimage != with.Preimage {
		t.Error("evidence preimage moved after setting scanner_version")
	}
}
