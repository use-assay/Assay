package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"flag"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/use-assay/assay/internal/attest"
	"github.com/use-assay/assay/internal/bundle"
	"github.com/use-assay/assay/internal/mechanics"
	recordindex "github.com/use-assay/assay/internal/replay/recording"
)

// The conformance fixtures (testdata/) are one valid bundle and copies of it
// tampered in each way a verifier must notice, plus inputs it must refuse to
// judge. testdata/cases.json lists every case with the result the native
// verifier produces. Three tests hold three implementations to that file:
//
//   - TestConformanceFixtures (here): bundle.Check, run natively.
//   - TestVerifyBundleMatchesConformanceFixtures (cmd/assay): the CLI's
//     `assay verify -bundle`, by exit code and JSON verdict.
//   - conformance.mjs (here, run under Node in CI): the WebAssembly build.
//
// So wasm == native is checked through a file both sides must reproduce.
// Regenerate the fixtures (only when the bundle format or verdict changes on
// purpose) with:
//
//	go test ./cmd/assay-wasm/ -run TestConformanceFixtures -update

var update = flag.Bool("update", false, "rewrite testdata/ conformance fixtures")

// conformanceCase is one row of testdata/cases.json.
type conformanceCase struct {
	Name     string          `json:"name"`
	File     string          `json:"file"`
	OnChain  string          `json:"on_chain,omitempty"`
	Outcome  bundle.Outcome  `json:"outcome"`
	Expected json.RawMessage `json:"expected"`
}

func fixtureReport() *mechanics.Report {
	at := mechanics.NewCanonicalTime(time.Date(2026, 9, 27, 12, 0, 0, 0, time.UTC))
	m := mechanics.MechAuthRevocable | mechanics.MechDomainUnverified
	return &mechanics.Report{
		SchemaVersion:  mechanics.ReportSchemaVersion,
		Asset:          mechanics.Asset{Code: "USDC", Issuer: "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN"},
		Severity:       mechanics.Medium,
		Base:           mechanics.Medium,
		Accountability: mechanics.AccountabilityVerified,
		CheckSet:       []string{"capability", "mutability", "reputation", "sep1-domain"},
		Network:        "Test SDF Network ; September 2015",
		ScannerBound:   true,
		Mechanics:      m,
		MechanicNames:  m.Names(),
		Evidence: []mechanics.Evidence{{
			Source:      "horizon",
			URL:         "https://horizon.stellar.org/assets?asset_code=USDC",
			Claim:       "issuer flags: auth_required=false auth_revocable=true auth_immutable=false auth_clawback_enabled=false",
			RetrievedAt: at,
		}},
		ScannedAt: at,
	}
}

// writeFixtureBundle writes a valid bundle with one recorded response.
func writeFixtureBundle(t *testing.T) []byte {
	t.Helper()
	rec := t.TempDir()
	if err := os.WriteFile(filepath.Join(rec, "body0.body"), []byte(`{"asset_code":"USDC"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	man, err := json.Marshal(recordindex.Manifest{
		Version:    recordindex.ManifestVersion,
		RecordedAt: "2026-09-27T12:00:00Z",
		Entries: []recordindex.Entry{{
			Method: "GET", URL: "https://horizon.stellar.org/assets?asset_code=USDC", Status: 200,
			ContentType: "application/json", Body: "body0.body", RecordedAt: "2026-09-27T12:00:00Z",
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(rec, recordindex.ManifestName), man, 0o644); err != nil {
		t.Fatal(err)
	}
	rep := fixtureReport()
	params, err := attest.FromReport(rep)
	if err != nil {
		t.Fatal(err)
	}
	out := filepath.Join(t.TempDir(), "valid.tar.gz")
	if err := bundle.Write(out, rep, params, rec); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	// The manifest records when the bundle was made; pin it so regenerating
	// the fixtures changes nothing unless the format did.
	return rewrite(t, b, func(files map[string][]byte) {
		var m map[string]any
		if err := json.Unmarshal(files[bundle.ManifestName], &m); err != nil {
			t.Fatal(err)
		}
		m["created_at"] = "2026-09-27T12:00:00Z"
		files[bundle.ManifestName] = mustJSON(t, m)
	})
}

func mustJSON(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// rewrite reads an archive, lets edit change its files, and writes it back
// with the same deterministic layout bundle.Write uses.
func rewrite(t *testing.T, archive []byte, edit func(map[string][]byte)) []byte {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		t.Fatal(err)
	}
	tr := tar.NewReader(gz)
	files := map[string][]byte{}
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(tr)
		if err != nil {
			t.Fatal(err)
		}
		files[hdr.Name] = b
	}
	edit(files)
	names := make([]string, 0, len(files))
	for n := range files {
		names = append(names, n)
	}
	sort.Strings(names)
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.ModTime = time.Unix(0, 0)
	tw := tar.NewWriter(zw)
	for _, n := range names {
		hdr := &tar.Header{Name: n, Mode: 0o644, Size: int64(len(files[n])), ModTime: time.Unix(0, 0), Typeflag: tar.TypeReg}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(files[n]); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// fixtureFiles builds every fixture archive from the valid bundle.
func fixtureFiles(t *testing.T) map[string][]byte {
	valid := writeFixtureBundle(t)
	man := func(files map[string][]byte) map[string]any {
		var m map[string]any
		if err := json.Unmarshal(files[bundle.ManifestName], &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	return map[string][]byte{
		"valid.tar.gz": valid,
		// One byte of the preimage changed: the digest no longer matches.
		"tampered-preimage.tar.gz": rewrite(t, valid, func(f map[string][]byte) {
			f[bundle.PreimageName] = bytes.Replace(f[bundle.PreimageName], []byte("severity\t2"), []byte("severity\t0"), 1)
		}),
		// The report rewritten to claim a lower severity, preimage untouched.
		"tampered-report.tar.gz": rewrite(t, valid, func(f map[string][]byte) {
			f[bundle.ReportName] = bytes.Replace(f[bundle.ReportName], []byte(`"severity": "medium"`), []byte(`"severity": "clear"`), 1)
		}),
		// An archived upstream body altered after the scan.
		"tampered-response.tar.gz": rewrite(t, valid, func(f map[string][]byte) {
			for n := range f {
				if strings.HasPrefix(n, bundle.ResponsesDir+"/") {
					f[n] = []byte(`{"asset_code":"USDC","flags":{}}`)
				}
			}
		}),
		// A file the manifest names is gone: refused, not half-verified.
		"missing-preimage.tar.gz": rewrite(t, valid, func(f map[string][]byte) {
			delete(f, bundle.PreimageName)
		}),
		// A format this build does not read: refused, not guessed at.
		"unknown-version.tar.gz": rewrite(t, valid, func(f map[string][]byte) {
			m := man(f)
			m["version"] = bundle.FormatVersion + 1
			f[bundle.ManifestName] = mustJSON(t, m)
		}),
		// Not an archive at all.
		"not-a-bundle.bin": []byte("this is not a gzip archive\n"),
	}
}

// fixtureCases lists the cases; the expected results are filled in from the
// native verifier when -update regenerates them.
func fixtureCases(validDigest string) []conformanceCase {
	other := strings.Repeat("ab", 32)
	return []conformanceCase{
		{Name: "valid", File: "valid.tar.gz"},
		{Name: "valid, matching on-chain hash", File: "valid.tar.gz", OnChain: validDigest},
		{Name: "valid, on-chain hash pasted with 0x and upper case", File: "valid.tar.gz", OnChain: "0x" + strings.ToUpper(validDigest)},
		{Name: "valid, different on-chain hash", File: "valid.tar.gz", OnChain: other},
		{Name: "valid, malformed on-chain hash", File: "valid.tar.gz", OnChain: "not-a-hash"},
		{Name: "tampered preimage", File: "tampered-preimage.tar.gz"},
		{Name: "tampered preimage, on-chain hash of the original", File: "tampered-preimage.tar.gz", OnChain: validDigest},
		{Name: "tampered report", File: "tampered-report.tar.gz"},
		{Name: "tampered response body", File: "tampered-response.tar.gz"},
		{Name: "missing preimage", File: "missing-preimage.tar.gz"},
		{Name: "unknown format version", File: "unknown-version.tar.gz"},
		{Name: "not a bundle", File: "not-a-bundle.bin"},
	}
}

func TestConformanceFixtures(t *testing.T) {
	if *update {
		files := fixtureFiles(t)
		for name, b := range files {
			if err := os.WriteFile(filepath.Join("testdata", name), b, 0o644); err != nil {
				t.Fatal(err)
			}
		}
		valid := bundle.Check(files["valid.tar.gz"], "")
		if valid.Outcome != bundle.OutcomeOK {
			t.Fatalf("the valid fixture does not verify: %+v", valid)
		}
		cases := fixtureCases(valid.Verification.ComputedDigest)
		for i := range cases {
			raw := verifyJSON(files[cases[i].File], cases[i].OnChain)
			var r bundle.Result
			if err := json.Unmarshal([]byte(raw), &r); err != nil {
				t.Fatal(err)
			}
			cases[i].Outcome, cases[i].Expected = r.Outcome, json.RawMessage(raw)
		}
		if err := os.WriteFile(filepath.Join("testdata", "cases.json"), append(mustJSON(t, cases), '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	cases := loadCases(t)
	want := map[string]bundle.Outcome{
		"valid": bundle.OutcomeOK, "tampered preimage": bundle.OutcomeMismatch,
		"tampered report": bundle.OutcomeMismatch, "tampered response body": bundle.OutcomeMismatch,
		"missing preimage": bundle.OutcomeUnverifiable, "unknown format version": bundle.OutcomeUnverifiable,
		"not a bundle": bundle.OutcomeUnverifiable, "valid, matching on-chain hash": bundle.OutcomeOK,
		"valid, on-chain hash pasted with 0x and upper case": bundle.OutcomeOK,
		"valid, different on-chain hash":                     bundle.OutcomeMismatch,
		"valid, malformed on-chain hash":                     bundle.OutcomeUnverifiable,
		"tampered preimage, on-chain hash of the original":   bundle.OutcomeMismatch,
	}
	if len(cases) != len(want) {
		t.Fatalf("testdata/cases.json has %d cases, want %d", len(cases), len(want))
	}
	for _, c := range cases {
		t.Run(c.Name, func(t *testing.T) {
			// The fixture says what each case must be, independently of
			// what the verifier happened to produce when it was recorded.
			if c.Outcome != want[c.Name] {
				t.Fatalf("recorded outcome %q, the case requires %q", c.Outcome, want[c.Name])
			}
			archive, err := os.ReadFile(filepath.Join("testdata", c.File))
			if err != nil {
				t.Fatal(err)
			}
			got := verifyJSON(archive, c.OnChain)
			if !sameJSON(t, []byte(got), c.Expected) {
				t.Fatalf("native verifier disagrees with testdata/cases.json\n got: %s\nwant: %s", got, c.Expected)
			}
			if code := exitCode(got); code != map[bundle.Outcome]int{bundle.OutcomeOK: 0, bundle.OutcomeMismatch: 1, bundle.OutcomeUnverifiable: 4}[c.Outcome] {
				t.Fatalf("exit code %d for outcome %s", code, c.Outcome)
			}
		})
	}
}

func loadCases(t *testing.T) []conformanceCase {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "cases.json"))
	if err != nil {
		t.Fatalf("read conformance cases (regenerate with -update): %v", err)
	}
	var cases []conformanceCase
	if err := json.Unmarshal(b, &cases); err != nil {
		t.Fatal(err)
	}
	return cases
}

func sameJSON(t *testing.T, a, b []byte) bool {
	t.Helper()
	var x, y any
	if err := json.Unmarshal(a, &x); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(b, &y); err != nil {
		t.Fatal(err)
	}
	return string(mustJSON(t, x)) == string(mustJSON(t, y))
}
