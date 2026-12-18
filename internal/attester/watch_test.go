package attester

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"sync"
	"testing"

	"github.com/use-assay/assay/internal/horizon"
)

const (
	watchedIssuer = "GA22QHSHQEHDJS2ZOINSC77XPPQ24G5EFRJGVEIZLKC5FAW3PQ5XNSDQ"
	otherAccount  = "GB7TAYRUZGE6TVT7NHP5SMIZRNQA6PLM423EYISAOAP3MKYIQMVYP2JO"
)

func TestApplyOperation(t *testing.T) {
	start := horizon.Flags{AuthRequired: true}
	for name, tc := range map[string]struct {
		op          horizon.Operation
		want        horizon.Flags
		wantChanged bool
	}{
		"not set_options": {
			horizon.Operation{Type: "payment", TransactionSuccessful: true, SourceAccount: watchedIssuer},
			start, false,
		},
		"failed transaction": {
			horizon.Operation{Type: "set_options", SetFlags: []int{8}, SourceAccount: watchedIssuer},
			start, false,
		},
		"another account's set_options": {
			horizon.Operation{Type: "set_options", TransactionSuccessful: true, SetFlags: []int{8}, SourceAccount: otherAccount},
			start, false,
		},
		"no-op: sets a flag already set": {
			horizon.Operation{Type: "set_options", TransactionSuccessful: true, SetFlags: []int{1}, SourceAccount: watchedIssuer},
			start, false,
		},
		"no-op: clears a flag already clear": {
			horizon.Operation{Type: "set_options", TransactionSuccessful: true, ClearFlags: []int{8}, SourceAccount: watchedIssuer},
			start, false,
		},
		"sets clawback": {
			horizon.Operation{Type: "set_options", TransactionSuccessful: true, SetFlags: []int{8}, SourceAccount: watchedIssuer},
			horizon.Flags{AuthRequired: true, AuthClawbackEnabled: true}, true,
		},
		"clears required, sets revocable and immutable": {
			horizon.Operation{Type: "set_options", TransactionSuccessful: true, ClearFlags: []int{1}, SetFlags: []int{2, 4}, SourceAccount: watchedIssuer},
			horizon.Flags{AuthRevocable: true, AuthImmutable: true}, true,
		},
	} {
		got, changed := ApplyOperation(start, watchedIssuer, tc.op)
		if got != tc.want || changed != tc.wantChanged {
			t.Errorf("%s: got %+v changed=%v, want %+v changed=%v", name, got, changed, tc.want, tc.wantChanged)
		}
	}
}

// fakeHorizon serves a fixture operation stream for one issuer.
type fakeHorizon struct {
	mu       sync.Mutex
	pages    map[string][]byte // cursor -> page served for an ascending request
	requests []string
}

func newFixtureHorizon(t *testing.T) (*httptest.Server, *fakeHorizon) {
	t.Helper()
	page, err := os.ReadFile("testdata/operations-after-cursor.json")
	if err != nil {
		t.Fatal(err)
	}
	empty := []byte(`{"_embedded":{"records":[]}}`)
	f := &fakeHorizon{pages: map[string][]byte{
		"250000000000000000": page,
		"250000000000000005": empty,
	}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.requests = append(f.requests, r.URL.RequestURI())
		f.mu.Unlock()
		q := r.URL.Query()
		switch {
		case r.URL.Path == "/accounts/"+watchedIssuer:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"account_id": watchedIssuer,
				// Horizon always publishes all four flags, and the decoder
				// refuses a partial set (#530), so the fixture does too.
				"flags": map[string]bool{
					"auth_required":         true,
					"auth_revocable":        false,
					"auth_immutable":        false,
					"auth_clawback_enabled": false,
				},
			})
		case r.URL.Path == "/accounts/"+watchedIssuer+"/operations" && q.Get("order") == "desc":
			_, _ = w.Write([]byte(`{"_embedded":{"records":[{"id":"250000000000000000","paging_token":"250000000000000000","type":"payment","transaction_successful":true}]}}`))
		case r.URL.Path == "/accounts/"+watchedIssuer+"/operations":
			body, ok := f.pages[q.Get("cursor")]
			if !ok {
				http.Error(w, "unexpected cursor "+q.Get("cursor"), http.StatusBadRequest)
				return
			}
			_, _ = w.Write(body)
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, f
}

func watchConfig(t *testing.T) *Config {
	t.Helper()
	cfg, err := ParseConfig([]byte(`{
		"network": "testnet",
		"contract_id": "CBK4FBIHMDTXCUPE4E3ZDVSFJSCY5FJETTKNIQPN4LFJIKKIBLKIXQ73",
		"assets": [
			{"asset": "BERKSHIRE-GA22QHSHQEHDJS2ZOINSC77XPPQ24G5EFRJGVEIZLKC5FAW3PQ5XNSDQ"},
			{"asset": "BRK-GA22QHSHQEHDJS2ZOINSC77XPPQ24G5EFRJGVEIZLKC5FAW3PQ5XNSDQ"}
		]
	}`))
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestWatcherDetectsFlagChangeOnFixtureStream(t *testing.T) {
	srv, fake := newFixtureHorizon(t)
	w := NewWatcher(watchConfig(t), horizon.New(srv.URL))
	ctx := context.Background()
	if err := w.Init(ctx); err != nil {
		t.Fatal(err)
	}

	polled, err := w.Poll(ctx)
	if err != nil {
		t.Fatal(err)
	}
	got := polled.Flags
	want := []FlagTransition{{
		Issuer: watchedIssuer,
		Assets: []string{
			"BERKSHIRE-" + watchedIssuer,
			"BRK-" + watchedIssuer,
		},
		From:        horizon.Flags{AuthRequired: true},
		To:          horizon.Flags{AuthRequired: true, AuthRevocable: true, AuthClawbackEnabled: true},
		Added:       []string{"auth_clawback_enabled", "auth_revocable"},
		OperationID: "250000000000000005",
		TxHash:      "aa00000000000000000000000000000000000000000000000000000000000005",
		At:          "2026-10-20T09:20:00Z",
	}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("transitions:\n got %+v\nwant %+v", got, want)
	}

	// The cursor advanced past the whole page: the next poll asks from the
	// last operation and, with nothing new, reports nothing.
	again, err := w.Poll(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(again.Flags) != 0 || len(again.HomeDomains) != 0 {
		t.Fatalf("second poll reported %+v, want nothing", again)
	}
	if len(polled.HomeDomains) != 0 {
		t.Fatalf("home_domain transitions %+v from a flag-only stream, want none", polled.HomeDomains)
	}

	// One issuer backs both assets, so it is polled once per pass, and no
	// request ever relies on Horizon's unreliable server-side type filter.
	for _, req := range fake.requests {
		if strings.Contains(req, "type=") {
			t.Errorf("request %s uses a server-side type filter", req)
		}
	}
	var opsRequests int
	for _, req := range fake.requests {
		if strings.Contains(req, "/operations?") && strings.Contains(req, "order=asc") {
			opsRequests++
		}
	}
	if opsRequests != 2 {
		t.Errorf("ascending operations requests = %d, want 2 (one per poll)", opsRequests)
	}
}

func TestWatcherKeepsCursorWhenPollFails(t *testing.T) {
	srv, fake := newFixtureHorizon(t)
	w := NewWatcher(watchConfig(t), horizon.New(srv.URL))
	ctx := context.Background()
	if err := w.Init(ctx); err != nil {
		t.Fatal(err)
	}

	// Horizon fails for the first poll: nothing is reported and nothing is
	// skipped, because the cursor does not move.
	fake.mu.Lock()
	page := fake.pages["250000000000000000"]
	delete(fake.pages, "250000000000000000")
	fake.mu.Unlock()
	if _, err := w.Poll(ctx); err == nil {
		t.Fatal("poll against a failing Horizon returned no error")
	}

	fake.mu.Lock()
	fake.pages["250000000000000000"] = page
	fake.mu.Unlock()
	got, err := w.Poll(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Flags) != 1 || got.Flags[0].OperationID != "250000000000000005" {
		t.Fatalf("after recovery got %+v, want the one flag change", got)
	}
}

// memHorizon is an in-process HorizonReader: one issuer's operation log,
// effects, current flags and home_domain, which a test appends to while the
// watcher is "down".
type memHorizon struct {
	flags        horizon.Flags
	homeDomain   string
	ops          []horizon.Operation
	effects      map[string][]horizon.Effect // operation ID -> its effects
	effectsErr   error
	effectsReads []string
}

func (m *memHorizon) Account(_ context.Context, id string) (*horizon.Account, error) {
	return &horizon.Account{AccountID: id, Flags: m.flags, HomeDomain: m.homeDomain}, nil
}

func (m *memHorizon) OperationEffects(_ context.Context, opID string) ([]horizon.Effect, error) {
	m.effectsReads = append(m.effectsReads, opID)
	if m.effectsErr != nil {
		return nil, m.effectsErr
	}
	return m.effects[opID], nil
}

func (m *memHorizon) Operations(_ context.Context, _ string, cursor string, order horizon.Order, limit int) ([]horizon.Operation, error) {
	if order == horizon.Descending {
		if len(m.ops) == 0 {
			return nil, nil
		}
		return []horizon.Operation{m.ops[len(m.ops)-1]}, nil
	}
	var out []horizon.Operation
	for _, op := range m.ops {
		if cursor == "" || op.PagingToken > cursor {
			out = append(out, op)
		}
		if len(out) == limit {
			break
		}
	}
	return out, nil
}

// setOptions appends a successful set_options by the issuer and applies it to
// the current flags, as the ledger would.
func (m *memHorizon) setOptions(token string, set, clear []int) {
	op := horizon.Operation{
		ID: token, PagingToken: token, Type: "set_options", TransactionSuccessful: true,
		SourceAccount: watchedIssuer, SetFlags: set, ClearFlags: clear,
	}
	m.flags, _ = ApplyOperation(m.flags, watchedIssuer, op)
	m.ops = append(m.ops, op)
}

// setHomeDomain appends a successful set_options by the issuer that sets its
// home_domain (with flag bits, if any), recorded the way Horizon records it:
// the operation carries home_domain only when the new value is non-empty,
// and an account_home_domain_updated effect always carries it.
func (m *memHorizon) setHomeDomain(token, domain string, setFlags []int) {
	op := horizon.Operation{
		ID: token, PagingToken: token, Type: "set_options", TransactionSuccessful: true,
		SourceAccount: watchedIssuer, SetFlags: setFlags,
	}
	if domain != "" {
		op.HomeDomain = &domain
	}
	if m.effects == nil {
		m.effects = map[string][]horizon.Effect{}
	}
	d := domain
	m.effects[token] = append(m.effects[token], horizon.Effect{
		ID: token + "-1", Type: "account_home_domain_updated", Account: watchedIssuer, HomeDomain: &d,
	})
	m.flags, _ = ApplyOperation(m.flags, watchedIssuer, op)
	m.homeDomain = domain
	m.ops = append(m.ops, op)
}

func TestWatcherStateReplaysOperationsMissedDuringDowntime(t *testing.T) {
	ctx := context.Background()
	statePath := filepath.Join(t.TempDir(), "watch-state.json")
	h := &memHorizon{flags: horizon.Flags{AuthRequired: true}}
	h.ops = append(h.ops, horizon.Operation{ID: "100", PagingToken: "100", Type: "payment", TransactionSuccessful: true})

	first := NewWatcher(watchConfig(t), h)
	first.SetStatePath(statePath)
	if err := first.Init(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(statePath); err != nil {
		t.Fatalf("Init did not write the baseline: %v", err)
	}

	// The watcher is down while the issuer sets and then clears clawback:
	// the current flags end where they started, so only the replay sees it.
	h.setOptions("101", []int{flagAuthClawbackEnabled}, nil)
	h.setOptions("102", nil, []int{flagAuthClawbackEnabled})

	restarted := NewWatcher(watchConfig(t), h)
	restarted.SetStatePath(statePath)
	if err := restarted.Init(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := restarted.Poll(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Flags) != 2 ||
		!reflect.DeepEqual(got.Flags[0].Added, []string{"auth_clawback_enabled"}) || got.Flags[0].OperationID != "101" ||
		!reflect.DeepEqual(got.Flags[1].Removed, []string{"auth_clawback_enabled"}) || got.Flags[1].OperationID != "102" {
		t.Fatalf("after restart got %+v, want clawback set at 101 and cleared at 102", got)
	}
	if err := restarted.Checkpoint(); err != nil {
		t.Fatal(err)
	}

	// Without a state path the same restart is blind to both.
	blind := NewWatcher(watchConfig(t), h)
	h.setOptions("103", []int{flagAuthClawbackEnabled}, nil)
	h.setOptions("104", nil, []int{flagAuthClawbackEnabled})
	if err := blind.Init(ctx); err != nil {
		t.Fatal(err)
	}
	if ts, err := blind.Poll(ctx); err != nil || len(ts.Flags) != 0 {
		t.Fatalf("stateless restart got %+v, %v; want nothing (the documented blind spot)", ts, err)
	}

	// The checkpoint after the replay resumes at 102, so 103 and 104 replay
	// once and 101 and 102 are not reported again.
	again := NewWatcher(watchConfig(t), h)
	again.SetStatePath(statePath)
	if err := again.Init(ctx); err != nil {
		t.Fatal(err)
	}
	got, err = again.Poll(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Flags) != 2 || got.Flags[0].OperationID != "103" || got.Flags[1].OperationID != "104" {
		t.Fatalf("second restart got %+v, want only 103 and 104", got)
	}
}

func TestWatcherStateFileIsAtomicAndValidated(t *testing.T) {
	ctx := context.Background()
	dir := t.TempDir()
	statePath := filepath.Join(dir, "watch-state.json")
	h := &memHorizon{flags: horizon.Flags{AuthRequired: true}}
	h.setOptions("200", []int{flagAuthRevocable}, nil)

	w := NewWatcher(watchConfig(t), h)
	w.SetStatePath(statePath)
	if err := w.Init(ctx); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	var s watchState
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	empty := ""
	want := issuerCheckpoint{Cursor: "200", Flags: horizon.Flags{AuthRequired: true, AuthRevocable: true}, HomeDomain: &empty}
	if s.Version != watchStateVersion || len(s.Issuers) != 1 || !reflect.DeepEqual(s.Issuers[watchedIssuer], want) {
		t.Fatalf("state = %+v, want version %d and %s at %+v", s, watchStateVersion, watchedIssuer, want)
	}
	// No temporary file is left beside the state.
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 1 {
		t.Errorf("state directory holds %d entries, want only the state file", len(entries))
	}

	// A corrupt or unknown-version file is refused, not silently reset.
	for name, body := range map[string]string{
		"corrupt":         `{"version":1,"issuers":`,
		"unknown version": `{"version":3,"issuers":{}}`,
	} {
		if err := os.WriteFile(statePath, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		w := NewWatcher(watchConfig(t), h)
		w.SetStatePath(statePath)
		if err := w.Init(ctx); err == nil {
			t.Errorf("%s state file: Init succeeded, want an error", name)
		}
	}
}

func strPtr(s string) *string { return &s }

func TestApplyHomeDomain(t *testing.T) {
	for name, tc := range map[string]struct {
		prev          string
		op            horizon.Operation
		want          string
		wantChanged   bool
		wantAmbiguous bool
	}{
		"not set_options": {
			"a.example", horizon.Operation{Type: "payment", TransactionSuccessful: true, SourceAccount: watchedIssuer},
			"a.example", false, false,
		},
		"failed transaction": {
			"a.example", horizon.Operation{Type: "set_options", HomeDomain: strPtr("b.example"), SourceAccount: watchedIssuer},
			"a.example", false, false,
		},
		"another account's set_options": {
			"a.example", horizon.Operation{Type: "set_options", TransactionSuccessful: true, HomeDomain: strPtr("b.example"), SourceAccount: otherAccount},
			"a.example", false, false,
		},
		"sets a first domain": {
			"", horizon.Operation{Type: "set_options", TransactionSuccessful: true, HomeDomain: strPtr("a.example"), SourceAccount: watchedIssuer},
			"a.example", true, false,
		},
		"changes the domain": {
			"a.example", horizon.Operation{Type: "set_options", TransactionSuccessful: true, HomeDomain: strPtr("b.example"), SourceAccount: watchedIssuer},
			"b.example", true, false,
		},
		"no-op: sets the domain it already has": {
			"a.example", horizon.Operation{Type: "set_options", TransactionSuccessful: true, HomeDomain: strPtr("a.example"), SourceAccount: watchedIssuer},
			"a.example", false, false,
		},
		"no field, no domain to clear": {
			"", horizon.Operation{Type: "set_options", TransactionSuccessful: true, SetFlags: []int{8}, SourceAccount: watchedIssuer},
			"", false, false,
		},
		"no field with a domain: may be a clear": {
			"a.example", horizon.Operation{Type: "set_options", TransactionSuccessful: true, SetFlags: []int{8}, SourceAccount: watchedIssuer},
			"a.example", false, true,
		},
	} {
		got, changed, ambiguous := ApplyHomeDomain(tc.prev, watchedIssuer, tc.op)
		if got != tc.want || changed != tc.wantChanged || ambiguous != tc.wantAmbiguous {
			t.Errorf("%s: got %q changed=%v ambiguous=%v, want %q changed=%v ambiguous=%v",
				name, got, changed, ambiguous, tc.want, tc.wantChanged, tc.wantAmbiguous)
		}
	}
}

func TestResolveHomeDomain(t *testing.T) {
	cleared := []horizon.Effect{{Type: "account_home_domain_updated", Account: watchedIssuer, HomeDomain: strPtr("")}}
	if got, changed := ResolveHomeDomain("a.example", watchedIssuer, cleared); got != "" || !changed {
		t.Errorf("clear effect: got %q changed=%v, want \"\" changed=true", got, changed)
	}
	flagsOnly := []horizon.Effect{{Type: "account_flags_updated", Account: watchedIssuer}}
	if got, changed := ResolveHomeDomain("a.example", watchedIssuer, flagsOnly); got != "a.example" || changed {
		t.Errorf("no domain effect: got %q changed=%v, want unchanged", got, changed)
	}
	other := []horizon.Effect{{Type: "account_home_domain_updated", Account: otherAccount, HomeDomain: strPtr("")}}
	if got, changed := ResolveHomeDomain("a.example", watchedIssuer, other); got != "a.example" || changed {
		t.Errorf("another account's effect: got %q changed=%v, want unchanged", got, changed)
	}
}

func TestWatcherReportsHomeDomainChanges(t *testing.T) {
	ctx := context.Background()
	h := &memHorizon{flags: horizon.Flags{AuthRequired: true}, homeDomain: "a.example"}
	h.ops = append(h.ops, horizon.Operation{ID: "300", PagingToken: "300", Type: "payment", TransactionSuccessful: true})
	w := NewWatcher(watchConfig(t), h)
	if err := w.Init(ctx); err != nil {
		t.Fatal(err)
	}

	h.setHomeDomain("301", "b.example", nil)                            // changed
	h.setHomeDomain("302", "b.example", nil)                            // no-op
	h.setOptions("303", []int{flagAuthRevocable}, nil)                  // flags only
	h.setHomeDomain("304", "", nil)                                     // cleared: no field on the op
	h.setHomeDomain("305", "c.example", []int{flagAuthClawbackEnabled}) // both at once

	got, err := w.Poll(ctx)
	if err != nil {
		t.Fatal(err)
	}
	assets := []string{"BERKSHIRE-" + watchedIssuer, "BRK-" + watchedIssuer}
	want := []HomeDomainTransition{
		{Issuer: watchedIssuer, Assets: assets, From: "a.example", To: "b.example", OperationID: "301"},
		{Issuer: watchedIssuer, Assets: assets, From: "b.example", To: "", OperationID: "304"},
		{Issuer: watchedIssuer, Assets: assets, From: "", To: "c.example", OperationID: "305"},
	}
	if !reflect.DeepEqual(got.HomeDomains, want) {
		t.Fatalf("home_domain transitions:\n got %+v\nwant %+v", got.HomeDomains, want)
	}
	// Flags are reported exactly as before, the combined operation included.
	if len(got.Flags) != 2 || got.Flags[0].OperationID != "303" || got.Flags[1].OperationID != "305" ||
		!reflect.DeepEqual(got.Flags[1].Added, []string{"auth_clawback_enabled"}) {
		t.Fatalf("flag transitions %+v, want revocable at 303 and clawback at 305", got.Flags)
	}
	// Effects are read only where the record is ambiguous: the flag-only
	// set_options (303) and the clear (304), while a domain was set.
	if !reflect.DeepEqual(h.effectsReads, []string{"303", "304"}) {
		t.Errorf("effects read for %v, want [303 304]", h.effectsReads)
	}
}

func TestWatcherRetriesOperationWhenEffectsFail(t *testing.T) {
	ctx := context.Background()
	h := &memHorizon{flags: horizon.Flags{AuthRequired: true}, homeDomain: "a.example"}
	h.ops = append(h.ops, horizon.Operation{ID: "400", PagingToken: "400", Type: "payment", TransactionSuccessful: true})
	w := NewWatcher(watchConfig(t), h)
	if err := w.Init(ctx); err != nil {
		t.Fatal(err)
	}
	h.setHomeDomain("401", "b.example", nil)
	// Clears the domain and sets clawback in one operation.
	h.setHomeDomain("402", "", []int{flagAuthClawbackEnabled})

	h.effectsErr = errors.New("horizon down")
	got, err := w.Poll(ctx)
	if err == nil {
		t.Fatal("poll with failing effects returned no error")
	}
	// 401 needed no effects and is reported; nothing of 402 is applied.
	if len(got.HomeDomains) != 1 || got.HomeDomains[0].OperationID != "401" || len(got.Flags) != 0 {
		t.Fatalf("failed poll reported %+v, want only the change at 401", got)
	}

	h.effectsErr = nil
	got, err = w.Poll(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.HomeDomains) != 1 || got.HomeDomains[0].OperationID != "402" || got.HomeDomains[0].To != "" ||
		len(got.Flags) != 1 || got.Flags[0].OperationID != "402" {
		t.Fatalf("retried poll reported %+v, want the clear and the clawback at 402", got)
	}
}

func TestWatcherStatePersistsHomeDomain(t *testing.T) {
	ctx := context.Background()
	statePath := filepath.Join(t.TempDir(), "watch-state.json")
	h := &memHorizon{flags: horizon.Flags{AuthRequired: true}, homeDomain: "a.example"}
	h.ops = append(h.ops, horizon.Operation{ID: "500", PagingToken: "500", Type: "payment", TransactionSuccessful: true})

	first := NewWatcher(watchConfig(t), h)
	first.SetStatePath(statePath)
	if err := first.Init(ctx); err != nil {
		t.Fatal(err)
	}
	// Down while the domain moves away and back: only the replay sees it.
	h.setHomeDomain("501", "evil.example", nil)
	h.setHomeDomain("502", "a.example", nil)

	restarted := NewWatcher(watchConfig(t), h)
	restarted.SetStatePath(statePath)
	if err := restarted.Init(ctx); err != nil {
		t.Fatal(err)
	}
	got, err := restarted.Poll(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.HomeDomains) != 2 ||
		got.HomeDomains[0].From != "a.example" || got.HomeDomains[0].To != "evil.example" ||
		got.HomeDomains[1].From != "evil.example" || got.HomeDomains[1].To != "a.example" {
		t.Fatalf("after restart got %+v, want a->evil at 501 and evil->a at 502", got.HomeDomains)
	}
}

func TestWatcherReadsVersion1State(t *testing.T) {
	ctx := context.Background()
	statePath := filepath.Join(t.TempDir(), "watch-state.json")
	v1 := `{"version":1,"issuers":{"` + watchedIssuer + `":{"cursor":"600","flags":{"auth_required":true,"auth_revocable":false,"auth_immutable":false,"auth_clawback_enabled":false}}}}`
	if err := os.WriteFile(statePath, []byte(v1), 0o600); err != nil {
		t.Fatal(err)
	}
	h := &memHorizon{flags: horizon.Flags{AuthRequired: true}, homeDomain: "a.example"}
	h.ops = append(h.ops, horizon.Operation{ID: "600", PagingToken: "600", Type: "payment", TransactionSuccessful: true})
	// Missed while down: replayed from the version 1 cursor as before.
	h.setOptions("601", []int{flagAuthRevocable}, nil)

	w := NewWatcher(watchConfig(t), h)
	w.SetStatePath(statePath)
	if err := w.Init(ctx); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(statePath)
	if err != nil {
		t.Fatal(err)
	}
	var s watchState
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatal(err)
	}
	cp := s.Issuers[watchedIssuer]
	if s.Version != watchStateVersion || cp.Cursor != "600" || cp.HomeDomain == nil || *cp.HomeDomain != "a.example" {
		t.Fatalf("migrated state = %+v, want version %d, cursor 600 and the current home_domain", s, watchStateVersion)
	}
	got, err := w.Poll(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Flags) != 1 || got.Flags[0].OperationID != "601" || len(got.HomeDomains) != 0 {
		t.Fatalf("after migration got %+v, want only the flag change at 601", got)
	}
}
