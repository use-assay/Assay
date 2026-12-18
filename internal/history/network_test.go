package history_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/use-assay/assay/internal/history"
	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/mechanics"
	"github.com/use-assay/assay/internal/temporal"
)

// The same CODE-ISSUER observed on pubnet and testnet is two sequences, not
// one: neither network's history may contain the other's observations, and
// neither may lose an observation to the other's retention bound (#632).
func TestStoreKeepsNetworksSeparate(t *testing.T) {
	s := history.NewWithRetention(2)
	aqua := mechanics.Asset{Code: "AQUA", Issuer: aquaIssuer}

	onTest := func(o temporal.Observation) temporal.Observation {
		o.Network = horizon.TestNet
		return o
	}
	mustAppend(t, s, obs("AQUA", aquaIssuer, at(1), 0))
	mustAppend(t, s, onTest(obs("AQUA", aquaIssuer, at(2), mechanics.MechClawbackEnabled)))
	mustAppend(t, s, onTest(obs("AQUA", aquaIssuer, at(3), mechanics.MechClawbackEnabled)))
	mustAppend(t, s, onTest(obs("AQUA", aquaIssuer, at(4), mechanics.MechClawbackEnabled)))

	pubList := s.List(horizon.PublicNet, aqua)
	if len(pubList) != 1 || !pubList[0].At.Equal(at(1)) || pubList[0].Network != horizon.PublicNet {
		t.Fatalf("pubnet history = %+v, want the single pubnet observation", pubList)
	}
	testList := s.List(horizon.TestNet, aqua)
	if len(testList) != 2 || !testList[0].At.Equal(at(3)) || !testList[1].At.Equal(at(4)) {
		t.Fatalf("testnet history = %+v, want its own two most recent observations", testList)
	}
	for _, o := range testList {
		if o.Network != horizon.TestNet {
			t.Fatalf("testnet history holds an observation from %q", o.Network)
		}
	}
	if got := s.AssetCount(); got != 2 {
		t.Fatalf("AssetCount = %d, want 2 series (one per network)", got)
	}
}

// An observation that names no network has nowhere honest to go, so Append
// refuses it and stores nothing.
func TestStoreRefusesObservationWithoutNetwork(t *testing.T) {
	s := history.New()
	o := obs("AQUA", aquaIssuer, at(1), 0)
	o.Network = ""
	err := s.Append(o)
	if !errors.Is(err, history.ErrNoNetwork) {
		t.Fatalf("Append error = %v, want ErrNoNetwork", err)
	}
	if n := s.AssetCount(); n != 0 {
		t.Fatalf("a refused observation was stored: AssetCount = %d", n)
	}
}

// legacyLog is a v2 log as main wrote it before #632: two records with no
// network field.
const legacyLog = `{"v":2,"asset":{"code":"AQUA","issuer":"` + aquaIssuer + `"},"at":"2026-09-01T00:00:00Z","mechanics":0,"base_severity":0,"severity":0,"undetermined":false}
{"v":2,"asset":{"code":"AQUA","issuer":"` + aquaIssuer + `"},"at":"2026-09-02T00:00:00Z","mechanics":4,"base_severity":3,"severity":3,"undetermined":false}
`

func writeLegacyLog(t *testing.T) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "history.jsonl")
	if err := os.WriteFile(path, []byte(legacyLog), 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// A log written before records named their network fails loudly: the store
// cannot know which ledger those observations were read from, and guessing
// pubnet would be a false statement about where the facts came from.
func TestOpenRefusesUnnetworkedLog(t *testing.T) {
	path := writeLegacyLog(t)
	s, err := history.Open(path)
	if err == nil {
		_ = s.Close()
		t.Fatal("Open loaded an un-networked log without a migration")
	}
	if !errors.Is(err, history.ErrUnnetworked) {
		t.Fatalf("Open error = %v, want ErrUnnetworked", err)
	}
	if !strings.Contains(err.Error(), "-history-migrate-network") {
		t.Fatalf("error does not tell the operator how to migrate: %v", err)
	}
	// The refusal must not have touched the file.
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != legacyLog {
		t.Fatal("a refused open rewrote the log")
	}
}

// With an explicit migration the old records are stamped with the declared
// network, the file is rewritten at once, and a later open needs no flag.
func TestOpenMigratesUnnetworkedLog(t *testing.T) {
	path := writeLegacyLog(t)
	s, err := history.OpenWithOptions(path, history.Options{MigrateNetwork: horizon.TestNet})
	if err != nil {
		t.Fatalf("migrating open: %v", err)
	}
	if got := s.Migrated(); got != 2 {
		t.Fatalf("Migrated = %d, want 2", got)
	}
	aqua := mechanics.Asset{Code: "AQUA", Issuer: aquaIssuer}
	if got := s.List(horizon.TestNet, aqua); len(got) != 2 {
		t.Fatalf("testnet history after migration = %d observations, want 2", len(got))
	}
	if got := s.List(horizon.PublicNet, aqua); len(got) != 0 {
		t.Fatalf("migration to testnet left %d observations on pubnet", len(got))
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"v":3`) || !strings.Contains(string(b), string(horizon.TestNet)) {
		t.Fatalf("migrated log was not rewritten as v3 with its network:\n%s", b)
	}

	reopened, err := history.Open(path)
	if err != nil {
		t.Fatalf("reopen after migration without the flag: %v", err)
	}
	defer func() { _ = reopened.Close() }()
	if got := reopened.Migrated(); got != 0 {
		t.Fatalf("second open migrated %d records; the first migration was not durable", got)
	}
	if got := reopened.Len(horizon.TestNet, aqua); got != 2 {
		t.Fatalf("reopened testnet history = %d, want 2", got)
	}
}

// A networked log round-trips each observation's network.
func TestStoreFilePersistsNetwork(t *testing.T) {
	path := filepath.Join(t.TempDir(), "history.jsonl")
	s, err := history.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	o := obs("AQUA", aquaIssuer, at(1), 0)
	o.Network = horizon.TestNet
	mustAppend(t, s, o)
	mustAppend(t, s, obs("AQUA", aquaIssuer, at(2), 0))
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	reopened, err := history.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = reopened.Close() }()
	aqua := mechanics.Asset{Code: "AQUA", Issuer: aquaIssuer}
	if got := reopened.List(horizon.TestNet, aqua); len(got) != 1 || got[0].Network != horizon.TestNet {
		t.Fatalf("testnet after reopen = %+v", got)
	}
	if got := reopened.List(horizon.PublicNet, aqua); len(got) != 1 || got[0].Network != horizon.PublicNet {
		t.Fatalf("pubnet after reopen = %+v", got)
	}
}
