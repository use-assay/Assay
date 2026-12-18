package history_test

import (
	"fmt"
	"math/rand"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/use-assay/assay/internal/history"
	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/mechanics"
	"github.com/use-assay/assay/internal/temporal"
)

// This file is a model-based test of the history store (#630). Random sequences
// of appends and restarts are run against the real file-backed store and,
// side by side, against a reference model that is small enough to be obviously
// right: a map from series to a sorted, truncated slice. After every operation
// every series the model knows is compared with what the store returns.
//
// A failing sequence is shrunk (operations are removed while it still fails)
// and reported with the seed that produced it, so a failure found once in CI
// is reproducible locally with
//
//	ASSAY_MODEL_SEED=<seed> go test ./internal/history/ -run Model -count=1
//
// docs/testing.md describes the pattern.

// modelSeries are the series the generator draws from: three assets on each of
// two networks, so the same CODE-ISSUER on both networks is exercised as two
// independent histories, and more series than the smallest asset bound, so the
// global bound evicts.
var modelSeries = func() []series {
	assets := []mechanics.Asset{
		{Code: "AQUA", Issuer: aquaIssuer},
		{Code: "USDC", Issuer: usdcIssuer},
		{Code: "USDZ", Issuer: aquaIssuer},
	}
	var out []series
	for _, n := range []horizon.Network{horizon.PublicNet, horizon.TestNet} {
		for _, a := range assets {
			out = append(out, series{network: n, asset: a})
		}
	}
	return out
}()

type series struct {
	network horizon.Network
	asset   mechanics.Asset
}

func (s series) String() string {
	name := "pubnet"
	if s.network == horizon.TestNet {
		name = "testnet"
	}
	return name + "/" + s.asset.Code
}

// less is the documented tie-break for whole-asset eviction: network, then
// asset key (docs/history.md, "Bounds: two of them").
func (s series) less(o series) bool {
	if s.network != o.network {
		return s.network < o.network
	}
	return s.asset.String() < o.asset.String()
}

// modelBase anchors generated timestamps. Minutes are drawn from a small range
// so that equal timestamps, and observations arriving out of time order, are
// common rather than rare.
var modelBase = time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)

const modelMinutes = 40

// storeOp is one generated operation: an append to one series, or a restart
// of the store (close, reopen the same file) with possibly different bounds.
type storeOp struct {
	reopen bool

	// append
	series       int
	minute       int
	bits         mechanics.Mechanic
	severity     mechanics.Severity
	undetermined bool

	// reopen
	retention, maxAssets int
}

func (o storeOp) String() string {
	if o.reopen {
		return fmt.Sprintf("reopen(retention=%d, max_assets=%d)", o.retention, o.maxAssets)
	}
	s := fmt.Sprintf("append(%s, t+%dm, bits=%d, sev=%d", modelSeries[o.series], o.minute, o.bits, o.severity)
	if o.undetermined {
		s += ", undetermined"
	}
	return s + ")"
}

func (o storeOp) observation() temporal.Observation {
	s := modelSeries[o.series]
	obs := temporal.Observation{
		Asset:          s.asset,
		Network:        s.network,
		At:             modelBase.Add(time.Duration(o.minute) * time.Minute),
		Mechanics:      o.bits,
		Base:           o.severity,
		Severity:       o.severity,
		Accountability: mechanics.AccountabilityUnknown,
		Undetermined:   o.undetermined,
	}
	if o.undetermined {
		obs.UndeterminedChecks = []string{"reputation"}
	}
	return obs
}

// genStoreOps draws n operations. When restartEvery is positive, about one in
// restartEvery is a restart, and a restart changes the bounds a third of the
// time (a deployment that lowers -history-retention, or a build with a
// different asset cap). An in-memory sequence passes 0: it cannot restart.
func genStoreOps(rng *rand.Rand, n, restartEvery, retention, maxAssets int) []storeOp {
	ops := make([]storeOp, 0, n)
	for i := 0; i < n; i++ {
		if restartEvery > 0 && rng.Intn(restartEvery) == 0 {
			op := storeOp{reopen: true, retention: retention, maxAssets: maxAssets}
			if rng.Intn(3) == 0 {
				op.retention = 1 + rng.Intn(6)
				op.maxAssets = 1 + rng.Intn(len(modelSeries))
				retention, maxAssets = op.retention, op.maxAssets
			}
			ops = append(ops, op)
			continue
		}
		ops = append(ops, storeOp{
			series:       rng.Intn(len(modelSeries)),
			minute:       rng.Intn(modelMinutes),
			bits:         mechanics.Mechanic(rng.Intn(8)),
			severity:     mechanics.Severity(rng.Intn(5)),
			undetermined: rng.Intn(5) == 0,
		})
	}
	return ops
}

// storeModel is the reference: what the store is specified to hold.
type storeModel struct {
	retention, maxAssets int
	lists                map[int][]temporal.Observation
}

func newStoreModel(retention, maxAssets int) *storeModel {
	return &storeModel{retention: retention, maxAssets: maxAssets, lists: map[int][]temporal.Observation{}}
}

// insert appends, keeps the series in time order (same-instant observations in
// arrival order), keeps the newest retention of them, and then applies the
// global bound.
func (m *storeModel) insert(i int, o temporal.Observation) {
	list := append(m.lists[i], o)
	sort.SliceStable(list, func(a, b int) bool { return list[a].At.Before(list[b].At) })
	m.lists[i] = truncate(list, m.retention)
	m.evict()
}

// reopen applies new bounds to everything retained. The bounds are a property
// of the retained set, not of the order records happen to be read back in, so
// they are applied to each series' whole history.
func (m *storeModel) reopen(retention, maxAssets int) {
	m.retention, m.maxAssets = retention, maxAssets
	for i, list := range m.lists {
		m.lists[i] = truncate(list, retention)
	}
	m.evict()
}

// evict drops whole series, the one whose newest observation is oldest first,
// ties broken by series key, until at most maxAssets remain.
func (m *storeModel) evict() {
	for len(m.lists) > m.maxAssets {
		victim := -1
		for i, list := range m.lists {
			if victim < 0 {
				victim = i
				continue
			}
			latest, best := list[len(list)-1].At, m.lists[victim][len(m.lists[victim])-1].At
			if latest.Before(best) || (latest.Equal(best) && modelSeries[i].less(modelSeries[victim])) {
				victim = i
			}
		}
		delete(m.lists, victim)
	}
}

func truncate(list []temporal.Observation, n int) []temporal.Observation {
	if len(list) > n {
		return append([]temporal.Observation(nil), list[len(list)-n:]...)
	}
	return list
}

// sameObservation compares the fields the store is responsible for keeping.
// Slices are compared by content: a reloaded record has an empty slice where
// the appended observation may have had nil, and that is not a difference.
func sameObservation(a, b temporal.Observation) bool {
	return a.Asset == b.Asset && a.Network == b.Network && a.At.Equal(b.At) &&
		a.Mechanics == b.Mechanics && a.Base == b.Base && a.Severity == b.Severity &&
		a.Accountability == b.Accountability && a.Undetermined == b.Undetermined &&
		strings.Join(a.UndeterminedChecks, ",") == strings.Join(b.UndeterminedChecks, ",")
}

func describe(list []temporal.Observation) string {
	parts := make([]string, len(list))
	for i, o := range list {
		parts[i] = fmt.Sprintf("%s/bits=%d", o.At.Sub(modelBase), o.Mechanics)
	}
	return "[" + strings.Join(parts, " ") + "]"
}

// runStoreOps runs ops against a fresh store and the model, and returns the
// first disagreement. With dir set the store is file-backed in dir and a
// restart closes and reopens that log; with dir empty it is in memory and ops
// must contain no restart. It never calls t.Fatal, so the shrinker can rerun it
// on smaller sequences.
func runStoreOps(dir string, ops []storeOp, retention, maxAssets int) error {
	path := filepath.Join(dir, "history.jsonl")
	store := history.NewWithLimits(retention, maxAssets)
	if dir != "" {
		var err error
		if store, err = history.OpenWithLimits(path, retention, maxAssets); err != nil {
			return fmt.Errorf("open: %w", err)
		}
	}
	defer func() { _ = store.Close() }()
	model := newStoreModel(retention, maxAssets)

	for step, op := range ops {
		if op.reopen {
			if err := store.Close(); err != nil {
				return fmt.Errorf("step %d %s: close: %w", step, op, err)
			}
			var err error
			store, err = history.OpenWithLimits(path, op.retention, op.maxAssets)
			if err != nil {
				return fmt.Errorf("step %d %s: reopen: %w", step, op, err)
			}
			model.reopen(op.retention, op.maxAssets)
		} else {
			o := op.observation()
			if err := store.Append(o); err != nil {
				return fmt.Errorf("step %d %s: append: %w", step, op, err)
			}
			model.insert(op.series, o)
		}
		if err := compareStore(store, model); err != nil {
			return fmt.Errorf("after step %d %s: %w", step, op, err)
		}
	}
	return nil
}

func compareStore(store *history.Store, model *storeModel) error {
	if got, want := store.RetentionLimit(), model.retention; got != want {
		return fmt.Errorf("retention %d, model %d", got, want)
	}
	if got, want := store.MaxAssets(), model.maxAssets; got != want {
		return fmt.Errorf("max_assets %d, model %d", got, want)
	}
	if got, want := store.AssetCount(), len(model.lists); got != want {
		return fmt.Errorf("asset count %d, model %d", got, want)
	}
	for i, s := range modelSeries {
		got, want := store.List(s.network, s.asset), model.lists[i]
		if len(got) != store.Len(s.network, s.asset) {
			return fmt.Errorf("%s: Len %d disagrees with List (%d)", s, store.Len(s.network, s.asset), len(got))
		}
		if len(got) != len(want) {
			return fmt.Errorf("%s: store holds %d observations %s, model %d %s",
				s, len(got), describe(got), len(want), describe(want))
		}
		for j := range got {
			if !sameObservation(got[j], want[j]) {
				return fmt.Errorf("%s: observation %d differs: store %s, model %s",
					s, j, describe(got), describe(want))
			}
			if got[j].Network != s.network {
				return fmt.Errorf("%s: observation %d is from %q", s, j, got[j].Network)
			}
		}
	}
	return nil
}

// shrink removes operations from a failing sequence while it keeps failing,
// first in large chunks and then one at a time, and returns the smallest
// sequence found with the error it produces.
func shrink[Op any](ops []Op, fails func([]Op) error) ([]Op, error) {
	last := fails(ops)
	for chunk := len(ops) / 2; chunk >= 1; chunk /= 2 {
		for start := 0; start+chunk <= len(ops); {
			candidate := append(append([]Op(nil), ops[:start]...), ops[start+chunk:]...)
			if err := fails(candidate); err != nil {
				ops, last = candidate, err
				continue
			}
			start += chunk
		}
	}
	return ops, last
}

// modelSeed is the seed a model test starts from: ASSAY_MODEL_SEED when set,
// so a reported failure can be replayed, and otherwise a fresh one, so every
// run explores sequences no earlier run tried. The seed is always logged.
func modelSeed(t *testing.T) int64 {
	t.Helper()
	if raw := os.Getenv("ASSAY_MODEL_SEED"); raw != "" {
		seed, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			t.Fatalf("ASSAY_MODEL_SEED=%q: %v", raw, err)
		}
		return seed
	}
	return time.Now().UnixNano()
}

func TestStoreMatchesModel(t *testing.T) {
	seed := modelSeed(t)
	t.Logf("seed %d (rerun with ASSAY_MODEL_SEED=%d)", seed, seed)

	// Two kinds of sequence share the seed. File-backed sequences restart
	// about one operation in five, so every restart path (same bounds, lower
	// bounds, higher bounds after lower) is hit many times per run; each
	// append rewrites the log, which costs milliseconds on some platforms, so
	// they are kept short. In-memory sequences run the same insert and
	// eviction code with no I/O and carry the bulk of the operations.
	// Together: 6×50 + 16×250 = 4300 operations, about 60 of them restarts.
	fileSeqs, fileLen, memSeqs, memLen := 6, 50, 16, 250
	if testing.Short() {
		fileSeqs, memSeqs = 2, 4
	}
	for i := 0; i < fileSeqs+memSeqs; i++ {
		fileBacked := i < fileSeqs
		rng := rand.New(rand.NewSource(seed + int64(i)))
		retention, maxAssets := 1+rng.Intn(6), 1+rng.Intn(len(modelSeries))
		var ops []storeOp
		if fileBacked {
			ops = genStoreOps(rng, fileLen, 5, retention, maxAssets)
		} else {
			ops = genStoreOps(rng, memLen, 0, retention, maxAssets)
		}

		run := func(ops []storeOp) error {
			if !fileBacked {
				return runStoreOps("", ops, retention, maxAssets)
			}
			dir, err := os.MkdirTemp(t.TempDir(), "model")
			if err != nil {
				return fmt.Errorf("model temp dir: %w", err)
			}
			return runStoreOps(dir, ops, retention, maxAssets)
		}
		if err := run(ops); err != nil {
			small, smallErr := shrink(ops, run)
			t.Fatalf("store disagrees with the model (seed %d, sequence %d, file-backed %t; rerun with ASSAY_MODEL_SEED=%d)\n"+
				"initial bounds: retention=%d max_assets=%d\n"+
				"original failure (%d ops): %v\n"+
				"shrunk to %d ops: %v\n%s",
				seed, i, fileBacked, seed, retention, maxAssets, len(ops), err, len(small), smallErr, listOps(small))
		}
	}
}

// listOps renders a shrunk sequence one numbered operation per line, the form
// a failure report prints so it can be turned straight into a regression test.
func listOps[Op fmt.Stringer](ops []Op) string {
	lines := make([]string, len(ops))
	for j, op := range ops {
		lines[j] = fmt.Sprintf("  %2d. %s", j, op)
	}
	return strings.Join(lines, "\n")
}

// TestModelShrinkerFindsMinimalSequence keeps the shrinker honest: a property
// that fails only when two particular operations are both present must shrink
// to exactly those two, wherever they sit in a long sequence.
func TestModelShrinkerFindsMinimalSequence(t *testing.T) {
	ops := make([]int, 200)
	for i := range ops {
		ops[i] = i
	}
	fails := func(ops []int) error {
		has := map[int]bool{}
		for _, op := range ops {
			has[op] = true
		}
		if has[37] && has[151] {
			return fmt.Errorf("37 and 151")
		}
		return nil
	}
	small, err := shrink(ops, fails)
	if err == nil || len(small) != 2 || small[0] != 37 || small[1] != 151 {
		t.Fatalf("shrink = %v (%v), want [37 151]", small, err)
	}
}

// TestReopenWithLowerAssetBoundKeepsWholeHistories is the counterexample the
// model test shrank to, kept as a fixed regression. Reopening a log with a
// lower asset bound used to apply the bound record by record while loading:
// testnet/USDC's 09:00 record was read while pubnet/USDZ (12:00) looked newer,
// so USDC was evicted, then re-created from its 26:00 record, and pubnet/USDZ
// evicted in turn. USDC survived with half its history, which reads as
// complete. The bound must judge each asset by its whole history.
func TestReopenWithLowerAssetBoundKeepsWholeHistories(t *testing.T) {
	ops := []storeOp{
		{series: 2, minute: 12, severity: mechanics.Low}, // pubnet/USDZ
		{series: 4, minute: 26, bits: 5},                 // testnet/USDC
		{series: 4, minute: 9, bits: 1},                  // testnet/USDC, arriving late
		{reopen: true, retention: 5, maxAssets: 1},
	}
	if err := runStoreOps(t.TempDir(), ops, 3, 2); err != nil {
		t.Fatal(err)
	}
}
