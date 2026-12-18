package api_test

import (
	"encoding/json"
	"fmt"
	"math/rand"
	"net/http"
	"net/url"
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

// This file is the HTTP half of the model-based history test (#630); the store
// half is internal/history/model_test.go and docs/testing.md describes both.
// Random sequences of appends, restarts (the server's file-backed store closed
// and reopened) and GET /api/v1/history queries run against a two-network
// server, and every response is checked field by field against a reference
// model of the store plus the handler's documented paging rules: state,
// count, observation order, the transitions (len == count-1 on a page with no
// predecessor, count when the page carries the transition into it), the
// cursor, retention and max_assets, and the clamped age of the latest
// observation. A failure prints the seed and the shrunk operation list.
//
//	ASSAY_MODEL_SEED=<seed> go test ./internal/api/ -run Model -count=1

// apiModelSeries: the same three CODE-ISSUERs on both networks, more series
// than the asset bound, so whole-series eviction happens through the API too.
var apiModelSeries = func() []apiSeries {
	assets := []mechanics.Asset{
		{Code: "AQUA", Issuer: aquaIssuer},
		{Code: "USDC", Issuer: goldenIssuer},
		{Code: "USDZ", Issuer: aquaIssuer},
	}
	var out []apiSeries
	for _, n := range []horizon.Network{horizon.PublicNet, horizon.TestNet} {
		for _, a := range assets {
			out = append(out, apiSeries{network: n, asset: a})
		}
	}
	return out
}()

type apiSeries struct {
	network horizon.Network
	asset   mechanics.Asset
}

func (s apiSeries) name() string {
	if s.network == horizon.TestNet {
		return "testnet"
	}
	return "pubnet"
}

func (s apiSeries) String() string { return s.name() + "/" + s.asset.Code }

func (s apiSeries) less(o apiSeries) bool {
	if s.network != o.network {
		return s.network < o.network
	}
	return s.asset.String() < o.asset.String()
}

type apiOpKind int

const (
	opAppend apiOpKind = iota
	opRestart
	opQuery
	opWalk
)

// apiOp is one generated operation. Minutes are relative to a base a little
// in the past, and the range runs past "now", so some observations are in the
// future and latest_age_secs must be clamped to zero rather than negative.
type apiOp struct {
	kind   apiOpKind
	series int

	// append
	minute       int
	bits         mechanics.Mechanic
	severity     mechanics.Severity
	undetermined bool

	// query and walk
	networkForm int // 0 omitted (pubnet only), 1 short name, 2 passphrase
	limit       int // 0 means the parameter is omitted
	before      int // -1 omitted, otherwise a minute
}

func (o apiOp) String() string {
	s := apiModelSeries[o.series]
	switch o.kind {
	case opRestart:
		return "restart"
	case opAppend:
		out := fmt.Sprintf("append(%s, t+%dm, bits=%d, sev=%d", s, o.minute, o.bits, o.severity)
		if o.undetermined {
			out += ", undetermined"
		}
		return out + ")"
	case opWalk:
		return fmt.Sprintf("walk(%s, limit=%d)", s, o.limit)
	default:
		before := "-"
		if o.before >= 0 {
			before = fmt.Sprintf("t+%dm", o.before)
		}
		return fmt.Sprintf("query(%s, network-form=%d, limit=%d, before=%s)", s, o.networkForm, o.limit, before)
	}
}

const (
	apiModelRetention = 6
	apiModelMaxAssets = 4
	apiModelMinutes   = 50
)

// genAPIOps draws n operations; restarts only when the store is file-backed.
func genAPIOps(rng *rand.Rand, n int, restarts bool) []apiOp {
	ops := make([]apiOp, 0, n)
	for i := 0; i < n; i++ {
		op := apiOp{series: rng.Intn(len(apiModelSeries)), before: -1}
		r := rng.Intn(20)
		if r == 9 && !restarts {
			r = 12 // an in-memory store cannot restart: query instead
		}
		switch {
		case r < 9:
			op.kind = opAppend
			op.minute = rng.Intn(apiModelMinutes)
			op.bits = mechanics.Mechanic(rng.Intn(8))
			op.severity = mechanics.Severity(rng.Intn(5))
			op.undetermined = rng.Intn(6) == 0
		case r < 10:
			op.kind = opRestart
		case r < 12:
			op.kind = opWalk
			op.limit = 1 + rng.Intn(3)
		default:
			op.kind = opQuery
			op.networkForm = rng.Intn(3)
			if apiModelSeries[op.series].network != horizon.PublicNet && op.networkForm == 0 {
				op.networkForm = 1 // omitting the parameter means pubnet
			}
			if rng.Intn(3) > 0 {
				op.limit = 1 + rng.Intn(apiModelRetention+2)
			}
			if rng.Intn(2) == 0 {
				op.before = rng.Intn(apiModelMinutes + 2)
			}
		}
		ops = append(ops, op)
	}
	return ops
}

// apiModel is the store, as specified: per series a time-ordered slice
// (same-instant observations in arrival order) truncated to the newest
// retention, and whole series evicted oldest-latest-first beyond maxAssets.
type apiModel map[int][]temporal.Observation

func (m apiModel) insert(i int, o temporal.Observation) {
	list := append(m[i], o)
	sort.SliceStable(list, func(a, b int) bool { return list[a].At.Before(list[b].At) })
	if len(list) > apiModelRetention {
		list = append([]temporal.Observation(nil), list[len(list)-apiModelRetention:]...)
	}
	m[i] = list
	for len(m) > apiModelMaxAssets {
		victim := -1
		for j, l := range m {
			if victim < 0 {
				victim = j
				continue
			}
			latest, best := l[len(l)-1].At, m[victim][len(m[victim])-1].At
			if latest.Before(best) || (latest.Equal(best) && apiModelSeries[j].less(apiModelSeries[victim])) {
				victim = j
			}
		}
		delete(m, victim)
	}
}

// expectedPage is the handler's paging rule applied to the model: the page is
// the newest limit observations strictly before the cursor, widened backwards
// so observations sharing an instant are never split across pages, and the
// transitions are computed over the page plus its predecessor.
type expectedPage struct {
	page, compared []temporal.Observation
	start          int
}

func pageOf(all []temporal.Observation, limit int, before *time.Time) expectedPage {
	end := len(all)
	if before != nil {
		end = 0
		for end < len(all) && all[end].At.Before(*before) {
			end++
		}
	}
	start := end - limit
	if start < 0 {
		start = 0
	}
	for start > 0 && all[start-1].At.Equal(all[start].At) {
		start--
	}
	p := expectedPage{page: all[start:end], start: start}
	p.compared = p.page
	if start > 0 {
		p.compared = append([]temporal.Observation{all[start-1]}, p.page...)
	}
	return p
}

// modelHistoryBody is the wire shape the model reads, declared here so the
// test fails if the shape changes rather than tracking it.
type modelHistoryBody struct {
	Network      string `json:"network"`
	State        string `json:"state"`
	Reason       string `json:"reason"`
	Count        int    `json:"count"`
	Observations []struct {
		At           time.Time `json:"at"`
		Network      string    `json:"network"`
		Mechanics    int       `json:"mechanics"`
		Undetermined bool      `json:"undetermined"`
	} `json:"observations"`
	Transitions []struct {
		From    struct{ At time.Time } `json:"from"`
		To      struct{ At time.Time } `json:"to"`
		Network string                 `json:"network"`
		State   string                 `json:"state"`
	} `json:"transitions"`
	Limit         int        `json:"limit"`
	NextBefore    *time.Time `json:"next_before"`
	LatestAt      *time.Time `json:"latest_at"`
	LatestAgeSecs *int64     `json:"latest_age_secs"`
	Retention     int        `json:"retention"`
	MaxAssets     int        `json:"max_assets"`
}

type apiModelRun struct {
	t     *testing.T
	base  time.Time
	path  string
	model apiModel
}

func (r *apiModelRun) at(minute int) time.Time {
	return r.base.Add(time.Duration(minute) * time.Minute)
}

// run executes ops against a fresh two-network server and returns the first
// disagreement with the model. It never calls t.Fatal, so it can be shrunk.
func (r *apiModelRun) run(ops []apiOp) (err error) {
	srv, h := twoNetworkServer(r.t)
	srv.History = history.NewWithLimits(apiModelRetention, apiModelMaxAssets)
	if r.path != "" {
		if srv.History, err = history.OpenWithLimits(r.path, apiModelRetention, apiModelMaxAssets); err != nil {
			return fmt.Errorf("open: %w", err)
		}
	}
	defer func() { _ = srv.History.Close() }()

	for step, op := range ops {
		var stepErr error
		switch op.kind {
		case opAppend:
			s := apiModelSeries[op.series]
			o := temporal.Observation{
				Asset: s.asset, Network: s.network, At: r.at(op.minute),
				Mechanics: op.bits, Base: op.severity, Severity: op.severity,
				Accountability: mechanics.AccountabilityUnknown, Undetermined: op.undetermined,
			}
			if op.undetermined {
				o.UndeterminedChecks = []string{"reputation"}
			}
			if stepErr = srv.History.Append(o); stepErr == nil {
				r.model.insert(op.series, o)
			}
		case opRestart:
			if stepErr = srv.History.Close(); stepErr == nil {
				srv.History, stepErr = history.OpenWithLimits(r.path, apiModelRetention, apiModelMaxAssets)
			}
		case opQuery:
			var before *time.Time
			if op.before >= 0 {
				b := r.at(op.before)
				before = &b
			}
			_, stepErr = r.check(h, op, before)
		case opWalk:
			stepErr = r.walk(h, op)
		}
		if stepErr != nil {
			return fmt.Errorf("step %d %s: %w", step, op, stepErr)
		}
	}
	return nil
}

func (r *apiModelRun) query(op apiOp, before *time.Time) string {
	s := apiModelSeries[op.series]
	q := url.Values{"asset": {s.asset.String()}}
	switch op.networkForm {
	case 1:
		q.Set("network", s.name())
	case 2:
		q.Set("network", string(s.network))
	}
	if op.limit > 0 {
		q.Set("limit", strconv.Itoa(op.limit))
	}
	if before != nil {
		q.Set("before", before.Format(time.RFC3339Nano))
	}
	return "/api/v1/history?" + q.Encode()
}

// check issues one query and compares the whole response with the model.
func (r *apiModelRun) check(h http.Handler, op apiOp, before *time.Time) (modelHistoryBody, error) {
	var body modelHistoryBody
	s := apiModelSeries[op.series]
	rec := get(r.t, h, r.query(op, before))
	now := time.Now()
	if rec.Code != http.StatusOK {
		return body, fmt.Errorf("HTTP %d: %s", rec.Code, rec.Body.String())
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		return body, fmt.Errorf("decode: %w", err)
	}
	if got := rec.Header().Get("X-Assay-Network"); got != s.name() {
		return body, fmt.Errorf("X-Assay-Network %q, want %q", got, s.name())
	}
	if body.Network != s.name() {
		return body, fmt.Errorf("network %q, want %q", body.Network, s.name())
	}
	if body.Retention != apiModelRetention || body.MaxAssets != apiModelMaxAssets {
		return body, fmt.Errorf("bounds retention=%d max_assets=%d, want %d and %d",
			body.Retention, body.MaxAssets, apiModelRetention, apiModelMaxAssets)
	}
	limit := op.limit
	if limit == 0 {
		limit = 100
	}
	if body.Limit != limit {
		return body, fmt.Errorf("limit %d, want %d", body.Limit, limit)
	}

	all := r.model[op.series]
	if len(all) == 0 {
		if body.State != "missing" || body.Count != 0 || len(body.Observations) != 0 ||
			len(body.Transitions) != 0 || body.NextBefore != nil || body.LatestAt != nil {
			return body, fmt.Errorf("model has no history but response is state=%s count=%d next_before=%v latest_at=%v",
				body.State, body.Count, body.NextBefore, body.LatestAt)
		}
		return body, nil
	}

	want := pageOf(all, limit, before)
	if body.Count != len(want.page) || len(body.Observations) != len(want.page) {
		return body, fmt.Errorf("count %d (%d observations), model page %d of %d",
			body.Count, len(body.Observations), len(want.page), len(all))
	}
	for i, o := range body.Observations {
		w := want.page[i]
		if !o.At.Equal(w.At) || o.Mechanics != int(w.Mechanics) || o.Undetermined != w.Undetermined {
			return body, fmt.Errorf("observation %d is %s/bits=%d, model %s/bits=%d",
				i, o.At.Sub(r.base), o.Mechanics, w.At.Sub(r.base), w.Mechanics)
		}
		if o.Network != string(s.network) {
			return body, fmt.Errorf("observation %d is from network %q", i, o.Network)
		}
		if i > 0 && o.At.Before(body.Observations[i-1].At) {
			return body, fmt.Errorf("observations out of time order at %d", i)
		}
	}

	// The issue's invariant: a page that starts the history has exactly
	// count-1 transitions; a page with a predecessor also carries the
	// transition into it, so it has count.
	wantTransitions := 0
	if len(want.compared) > 0 {
		wantTransitions = len(want.compared) - 1
	}
	if want.start == 0 && body.Count > 0 && wantTransitions != body.Count-1 {
		return body, fmt.Errorf("model error: first page transitions %d != count-1", wantTransitions)
	}
	if len(body.Transitions) != wantTransitions {
		return body, fmt.Errorf("%d transitions for count %d (page start %d), want %d",
			len(body.Transitions), body.Count, want.start, wantTransitions)
	}
	for i, tr := range body.Transitions {
		from, to := want.compared[i], want.compared[i+1]
		if !tr.From.At.Equal(from.At) || !tr.To.At.Equal(to.At) {
			return body, fmt.Errorf("transition %d is %s→%s, model %s→%s", i,
				tr.From.At.Sub(r.base), tr.To.At.Sub(r.base), from.At.Sub(r.base), to.At.Sub(r.base))
		}
		if tr.Network != string(s.network) {
			return body, fmt.Errorf("transition %d names network %q", i, tr.Network)
		}
	}

	wantState := "valid"
	for _, o := range want.compared {
		if o.Undetermined {
			wantState = "unknown"
		}
	}
	if body.State != wantState {
		return body, fmt.Errorf("state %q, model %q", body.State, wantState)
	}

	if want.start > 0 && len(want.page) > 0 {
		if body.NextBefore == nil || !body.NextBefore.Equal(want.page[0].At) {
			return body, fmt.Errorf("next_before %v, want %s", body.NextBefore, want.page[0].At)
		}
	} else if body.NextBefore != nil {
		return body, fmt.Errorf("next_before %v on the last page", body.NextBefore)
	}

	latest := all[len(all)-1].At
	if body.LatestAt == nil || !body.LatestAt.Equal(latest) {
		return body, fmt.Errorf("latest_at %v, model %s", body.LatestAt, latest)
	}
	age := now.Sub(latest).Seconds()
	if body.LatestAgeSecs == nil || *body.LatestAgeSecs < 0 {
		return body, fmt.Errorf("latest_age_secs %v must be present and never negative", body.LatestAgeSecs)
	}
	if age <= 0 && *body.LatestAgeSecs != 0 {
		return body, fmt.Errorf("latest_age_secs %d for a future observation, want 0", *body.LatestAgeSecs)
	}
	if age > 0 && (float64(*body.LatestAgeSecs) > age+1 || float64(*body.LatestAgeSecs) < age-5) {
		return body, fmt.Errorf("latest_age_secs %d, model about %.0f", *body.LatestAgeSecs, age)
	}
	return body, nil
}

// walk follows next_before from the newest page to the oldest and checks that
// the pages, put back together, are exactly the model's history: nothing
// skipped, nothing repeated, however the page boundaries fall.
func (r *apiModelRun) walk(h http.Handler, op apiOp) error {
	op.networkForm = 1
	var pages [][]time.Time
	var before *time.Time
	for i := 0; ; i++ {
		if i > apiModelRetention+1 {
			return fmt.Errorf("walk did not end after %d pages", i)
		}
		body, err := r.check(h, op, before)
		if err != nil {
			return fmt.Errorf("page %d: %w", i, err)
		}
		var at []time.Time
		for _, o := range body.Observations {
			at = append(at, o.At)
		}
		pages = append(pages, at)
		if body.NextBefore == nil {
			break
		}
		before = body.NextBefore
	}
	var joined []time.Time
	for i := len(pages) - 1; i >= 0; i-- {
		joined = append(joined, pages[i]...)
	}
	all := r.model[op.series]
	if len(joined) != len(all) {
		return fmt.Errorf("walk returned %d observations over %d pages, model %d", len(joined), len(pages), len(all))
	}
	for i := range all {
		if !joined[i].Equal(all[i].At) {
			return fmt.Errorf("walk observation %d at %s, model %s", i, joined[i].Sub(r.base), all[i].At.Sub(r.base))
		}
	}
	return nil
}

// shrinkAPIOps removes operations from a failing sequence while it keeps
// failing, in halving chunks down to single operations.
func shrinkAPIOps(ops []apiOp, fails func([]apiOp) error) ([]apiOp, error) {
	last := fails(ops)
	for chunk := len(ops) / 2; chunk >= 1; chunk /= 2 {
		for start := 0; start+chunk <= len(ops); {
			candidate := append(append([]apiOp(nil), ops[:start]...), ops[start+chunk:]...)
			if err := fails(candidate); err != nil {
				ops, last = candidate, err
				continue
			}
			start += chunk
		}
	}
	return ops, last
}

func TestHistoryHandlerMatchesModel(t *testing.T) {
	seed := time.Now().UnixNano()
	if raw := os.Getenv("ASSAY_MODEL_SEED"); raw != "" {
		var err error
		if seed, err = strconv.ParseInt(raw, 10, 64); err != nil {
			t.Fatalf("ASSAY_MODEL_SEED=%q: %v", raw, err)
		}
	}
	t.Logf("seed %d (rerun with ASSAY_MODEL_SEED=%d)", seed, seed)

	// File-backed sequences restart the store about one operation in twenty;
	// in-memory ones run the same handler with no I/O and carry the bulk.
	// Together: 4×100 + 8×150 = 1600 operations, about 900 of them queries
	// or walks, each checked field by field.
	fileSeqs, fileLen, memSeqs, memLen := 4, 100, 8, 150
	if testing.Short() {
		fileSeqs, memSeqs = 1, 2
	}
	// Whole seconds, so the cursor round-trips through RFC 3339 exactly, and
	// a base 40 minutes back so the newest observations lie in the future.
	base := time.Now().UTC().Truncate(time.Second).Add(-40 * time.Minute)
	for i := 0; i < fileSeqs+memSeqs; i++ {
		fileBacked := i < fileSeqs
		rng := rand.New(rand.NewSource(seed + int64(i)))
		length := memLen
		if fileBacked {
			length = fileLen
		}
		ops := genAPIOps(rng, length, fileBacked)
		run := func(ops []apiOp) error {
			r := &apiModelRun{t: t, base: base, model: apiModel{}}
			if fileBacked {
				dir, err := os.MkdirTemp(t.TempDir(), "model")
				if err != nil {
					return fmt.Errorf("model temp dir: %w", err)
				}
				r.path = filepath.Join(dir, "history.jsonl")
			}
			return r.run(ops)
		}
		if err := run(ops); err != nil {
			small, smallErr := shrinkAPIOps(ops, run)
			lines := make([]string, len(small))
			for j, op := range small {
				lines[j] = fmt.Sprintf("  %2d. %s", j, op)
			}
			t.Fatalf("GET /api/v1/history disagrees with the model (seed %d, sequence %d; rerun with ASSAY_MODEL_SEED=%d)\n"+
				"original failure (%d ops): %v\nshrunk to %d ops: %v\n%s",
				seed, i, seed, len(ops), err, len(small), smallErr, strings.Join(lines, "\n"))
		}
	}
}
