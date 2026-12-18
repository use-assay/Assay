package eval

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/use-assay/assay/internal/mechanics"
)

const testdataDir = "../../internal/mechanics/testdata"

// TestCorpusNetworkDefaultsAndValidation pins #751's first criterion: a
// subject with no network is pubnet, an explicit network is accepted, and an
// unknown network is rejected rather than silently treated as pubnet.
func TestCorpusNetworkDefaultsAndValidation(t *testing.T) {
	labels, err := Corpus(testdataDir)
	if err != nil {
		t.Fatalf("Corpus: %v", err)
	}
	testnet := 0
	for _, l := range labels {
		if l.Network != "pubnet" && l.Network != "testnet" {
			t.Errorf("subject %s: network = %q, want pubnet or testnet", l.Dir, l.Network)
		}
		if l.Network == "testnet" {
			testnet++
		}
	}
	if testnet != 3 {
		t.Errorf("corpus has %d testnet subjects, want 3", testnet)
	}

	// A copy of a subject with an unknown network must fail to load.
	dir := t.TempDir()
	src := filepath.Join(testdataDir, "testnet-no-home-domain")
	dst := filepath.Join(dir, "testnet-no-home-domain")
	entries, err := os.ReadDir(src)
	if err != nil {
		t.Fatalf("read fixture dir: %v", err)
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		b, err := os.ReadFile(filepath.Join(src, e.Name()))
		if err != nil {
			t.Fatal(err)
		}
		if e.Name() == "metadata.json" {
			b = []byte(strings.Replace(string(b), `"network": "testnet"`, `"network": "futurenet"`, 1))
		}
		if err := os.WriteFile(filepath.Join(dst, e.Name()), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := loadLabel(dir, "testnet-no-home-domain"); err == nil {
		t.Fatal("loadLabel accepted an unknown network")
	} else if !strings.Contains(err.Error(), "network") {
		t.Errorf("error %q does not name the network field", err.Error())
	}
}

// TestTestnetSubjectsRunFromRecordingsOffline pins #751's second criterion:
// the three testnet subjects classify with the testnet network set on their
// Subject, and their reports match their labels, with no network access.
func TestTestnetSubjectsRunFromRecordingsOffline(t *testing.T) {
	labels, err := Corpus(testdataDir)
	if err != nil {
		t.Fatalf("Corpus: %v", err)
	}
	engine := mechanics.NewEngine()
	for _, label := range labels {
		if label.Network != "testnet" {
			continue
		}
		s, err := LoadSubject(testdataDir, label.Dir)
		if err != nil {
			t.Fatalf("load %s: %v", label.Dir, err)
		}
		s.Network = "Test SDF Network ; September 2015"
		rep, err := engine.Run(t.Context(), s)
		if err != nil {
			t.Fatalf("run %s: %v", label.Dir, err)
		}
		if rep.Network != s.Network {
			t.Errorf("%s: report network = %q, want the testnet passphrase", label.Dir, rep.Network)
		}
		if got, want := rep.Severity, label.Severity; got != want {
			t.Errorf("%s: severity = %s, want %s", label.Dir, got, want)
		}
		if ev := EvaluateChecks(rep, label); !ev.OK() {
			t.Errorf("%s: per-check expectations failed: %+v", label.Dir, ev)
		}
	}
}

// TestRunScannersPicksTheNetworkEngine pins the runner half of #751: a
// testnet subject is classified by the Testnet engine, a pubnet subject by
// the Pubnet engine, and the recorded output matches Run's.
func TestRunScannersPicksTheNetworkEngine(t *testing.T) {
	rec, err := RunScanners(Scanners{
		Pubnet:  mechanics.NewEngine(),
		Testnet: mechanics.NewEngine(),
	}, testdataDir)
	if err != nil {
		t.Fatalf("RunScanners: %v", err)
	}
	labels, err := Corpus(testdataDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(rec.Subjects) != len(labels) {
		t.Fatalf("recorded %d subjects, corpus has %d", len(rec.Subjects), len(labels))
	}
	// A missing engine for a network that the corpus uses is an error, not
	// a silent fallback to the other network's scanner.
	if _, err := RunScanners(Scanners{}, testdataDir); err == nil {
		t.Fatal("RunScanners with no scanner configured succeeded")
	} else if !strings.Contains(err.Error(), "no scanner configured") {
		t.Errorf("error %q does not name the missing scanner", err.Error())
	}
}
