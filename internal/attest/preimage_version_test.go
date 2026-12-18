package attest_test

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/use-assay/assay/internal/attest"
	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/mechanics"
)

// TestPreimageVersionNumber pins the mapping from encoding tag to the number
// the registry stores, in both spellings, and refuses anything else (#609).
func TestPreimageVersionNumber(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want uint32
	}{
		{"v1", 1}, {attest.PreimageVersion, 1},
		{"v2", 2}, {attest.PreimageVersionCheckSet, 2},
		{"v3", 3}, {attest.PreimageVersionNetwork, 3},
		{"v4", 4}, {attest.PreimageVersionScanner, 4},
	} {
		got, err := attest.PreimageVersionNumber(tc.in)
		if err != nil {
			t.Fatalf("PreimageVersionNumber(%q): %v", tc.in, err)
		}
		if got != tc.want {
			t.Errorf("PreimageVersionNumber(%q) = %d, want %d", tc.in, got, tc.want)
		}
		if got < attest.MinPreimageVersion || got > attest.MaxPreimageVersion {
			t.Errorf("%q maps to %d, outside the registry's accepted range %d..=%d",
				tc.in, got, attest.MinPreimageVersion, attest.MaxPreimageVersion)
		}
	}
	for _, bad := range []string{"", "v0", "v5", "assay-evidence-v5", "4"} {
		if _, err := attest.PreimageVersionNumber(bad); !errors.Is(err, attest.ErrUnknownPreimageVersion) {
			t.Errorf("PreimageVersionNumber(%q) err = %v, want ErrUnknownPreimageVersion", bad, err)
		}
	}
}

// TestMaxPreimageVersionIsTheNewestEncoding keeps the registry bound in step
// with the encodings this package can write: a new encoding that is not
// accepted on-chain, or a bound naming an encoding that does not exist, fails
// here before it can fail a write.
func TestMaxPreimageVersionIsTheNewestEncoding(t *testing.T) {
	newest, err := attest.PreimageVersionNumber(attest.PreimageVersionScanner)
	if err != nil {
		t.Fatal(err)
	}
	if attest.MaxPreimageVersion != newest {
		t.Errorf("MaxPreimageVersion = %d, but the newest encoding is v%d", attest.MaxPreimageVersion, newest)
	}
	if attest.MinPreimageVersion != 1 {
		t.Errorf("MinPreimageVersion = %d, want 1 (assay-evidence-v1)", attest.MinPreimageVersion)
	}
}

// TestStoredVersionMatchesEncoding is the end-to-end statement of #609: for
// every binding combination a report can carry, the version Params hands the
// registry is the encoding the hash was computed under. A verifier that reads
// (evidence_hash, preimage_version) from chain and re-renders the report under
// that version gets the stored hash back; under any other version it does not.
//
// Before #609 the contract stamped 4 on every write, so the v1–v3 rows below
// were stored as v4 and the "render under the stored version" step failed.
func TestStoredVersionMatchesEncoding(t *testing.T) {
	const network = horizon.Network("Test SDF Network ; September 2015")
	checks := []string{"capability", "domain"}

	for _, tc := range []struct {
		name string
		mut  func(*mechanics.Report)
		want uint32
	}{
		{"v1: no bindings", nil, 1},
		{"v2: check set", func(r *mechanics.Report) { r.CheckSet = checks }, 2},
		{"v3: check set and network", func(r *mechanics.Report) {
			r.CheckSet, r.Network = checks, network
		}, 3},
		{"v4: check set, network and scanner", func(r *mechanics.Report) {
			r.CheckSet, r.Network, r.ScannerBound = checks, network, true
		}, 4},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rep := report(tc.mut)
			params, err := attest.FromReport(rep)
			if err != nil {
				t.Fatalf("FromReport: %v", err)
			}
			if params.PreimageVersion != tc.want {
				t.Fatalf("Params.PreimageVersion = %d, want %d", params.PreimageVersion, tc.want)
			}

			// The version line of the bytes that were hashed names the same
			// encoding as the number the registry will store.
			first := strings.SplitN(params.Preimage, "\n", 2)[0]
			if n, err := attest.PreimageVersionNumber(first); err != nil || n != params.PreimageVersion {
				t.Fatalf("preimage version line %q maps to %d (%v), Params carries %d",
					first, n, err, params.PreimageVersion)
			}

			// What a verifier does with the on-chain pair: render under the
			// stored version and compare hashes.
			pre, err := attest.PreimageAs(rep, fmt.Sprintf("v%d", params.PreimageVersion))
			if err != nil {
				t.Fatalf("render under stored version: %v", err)
			}
			v, err := attest.VerifyPreimage([]byte(pre), params.EvidenceHash)
			if err != nil || !v.Match {
				t.Fatalf("re-rendering under the stored version does not reproduce the hash: %v", err)
			}

			// And under any other encoding the report supports, it does not:
			// the stored version is load-bearing, not decorative.
			for other := attest.MinPreimageVersion; other < params.PreimageVersion; other++ {
				alt, err := attest.PreimageAs(rep, fmt.Sprintf("v%d", other))
				if err != nil {
					t.Fatalf("render under v%d: %v", other, err)
				}
				if _, err := attest.VerifyPreimage([]byte(alt), params.EvidenceHash); !errors.Is(err, attest.ErrHashMismatch) {
					t.Errorf("v%d rendering also matches the v%d hash: the version would not be needed", other, params.PreimageVersion)
				}
			}
		})
	}
}

// TestFromReportAsCarriesTheRequestedVersion covers the reproduction path: a
// v4 report rendered down to an older encoding carries that older version in
// Params, so re-attesting a historical hash names the encoding it really is.
func TestFromReportAsCarriesTheRequestedVersion(t *testing.T) {
	rep := report(func(r *mechanics.Report) {
		r.CheckSet = []string{"capability"}
		r.Network = horizon.Network("Public Global Stellar Network ; September 2015")
		r.ScannerBound = true
	})
	for want := attest.MinPreimageVersion; want <= attest.MaxPreimageVersion; want++ {
		params, err := attest.FromReportAs(rep, fmt.Sprintf("v%d", want))
		if err != nil {
			t.Fatalf("FromReportAs v%d: %v", want, err)
		}
		if params.PreimageVersion != want {
			t.Errorf("FromReportAs v%d: PreimageVersion = %d", want, params.PreimageVersion)
		}
	}
}
