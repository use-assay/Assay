package attester

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/use-assay/assay/internal/horizon"
)

// These tests cover issue #617: the watcher reports an attested issuer
// actually using clawback or freeze, and the report never touches severity.

func boolPtr(b bool) *bool { return &b }

func TestDetectPowerExercised(t *testing.T) {
	base := func(typ string) horizon.Operation {
		return horizon.Operation{
			ID: "1", Type: typ, TransactionSuccessful: true, SourceAccount: watchedIssuer,
			TransactionHash: "aa", CreatedAt: "2026-11-02T10:00:00Z",
			AssetCode: "BRK", AssetIssuer: watchedIssuer, AssetType: "credit_alphanum4",
		}
	}
	with := func(op horizon.Operation, mut func(*horizon.Operation)) horizon.Operation {
		mut(&op)
		return op
	}

	for name, tc := range map[string]struct {
		op   horizon.Operation
		want *PowerExercised
	}{
		"clawback": {
			with(base("clawback"), func(o *horizon.Operation) { o.From = otherAccount; o.Amount = "5.0000000" }),
			&PowerExercised{Power: PowerClawback, Operation: "clawback", Asset: "BRK-" + watchedIssuer, Account: otherAccount, Amount: "5.0000000"},
		},
		"clawback_claimable_balance": {
			with(base("clawback_claimable_balance"), func(o *horizon.Operation) {
				o.AssetCode, o.AssetIssuer, o.AssetType = "", "", ""
				o.BalanceID = "00000000ab"
			}),
			&PowerExercised{Power: PowerClawback, Operation: "clawback_claimable_balance", BalanceID: "00000000ab"},
		},
		"set_trust_line_flags clears authorized": {
			with(base("set_trust_line_flags"), func(o *horizon.Operation) { o.Trustor = otherAccount; o.ClearFlags = []int{1} }),
			&PowerExercised{Power: PowerFreeze, Operation: "set_trust_line_flags", Asset: "BRK-" + watchedIssuer, Account: otherAccount, Authorization: "unauthorized"},
		},
		"set_trust_line_flags partial freeze": {
			with(base("set_trust_line_flags"), func(o *horizon.Operation) {
				o.Trustor = otherAccount
				o.ClearFlags = []int{1}
				o.SetFlags = []int{2}
			}),
			&PowerExercised{Power: PowerFreeze, Operation: "set_trust_line_flags", Asset: "BRK-" + watchedIssuer, Account: otherAccount, Authorization: "authorized_to_maintain_liabilities"},
		},
		"allow_trust revokes": {
			with(base("allow_trust"), func(o *horizon.Operation) { o.Trustor = otherAccount; o.Authorize = boolPtr(false) }),
			&PowerExercised{Power: PowerFreeze, Operation: "allow_trust", Asset: "BRK-" + watchedIssuer, Account: otherAccount, Authorization: "unauthorized"},
		},
		"allow_trust revokes to maintain liabilities": {
			with(base("allow_trust"), func(o *horizon.Operation) {
				o.Trustor = otherAccount
				o.Authorize = boolPtr(false)
				o.AuthorizeToMaintainLiabilities = boolPtr(true)
			}),
			&PowerExercised{Power: PowerFreeze, Operation: "allow_trust", Asset: "BRK-" + watchedIssuer, Account: otherAccount, Authorization: "authorized_to_maintain_liabilities"},
		},

		"failed transaction": {
			with(base("clawback"), func(o *horizon.Operation) { o.TransactionSuccessful = false }), nil,
		},
		"another account's clawback": {
			with(base("clawback"), func(o *horizon.Operation) { o.SourceAccount = otherAccount }), nil,
		},
		"missing source account": {
			with(base("clawback"), func(o *horizon.Operation) { o.SourceAccount = "" }), nil,
		},
		"set_trust_line_flags authorizes": {
			with(base("set_trust_line_flags"), func(o *horizon.Operation) { o.SetFlags = []int{1}; o.ClearFlags = []int{2} }), nil,
		},
		"set_trust_line_flags clears only trustline clawback": {
			with(base("set_trust_line_flags"), func(o *horizon.Operation) { o.ClearFlags = []int{4} }), nil,
		},
		"set_trust_line_flags clears only maintain-liabilities": {
			with(base("set_trust_line_flags"), func(o *horizon.Operation) { o.ClearFlags = []int{2} }), nil,
		},
		"allow_trust authorizes": {
			with(base("allow_trust"), func(o *horizon.Operation) { o.Authorize = boolPtr(true) }), nil,
		},
		"allow_trust without authorize field": {
			base("allow_trust"), nil,
		},
		"set_options": {
			with(base("set_options"), func(o *horizon.Operation) { o.SetFlags = []int{flagAuthClawbackEnabled} }), nil,
		},
		"payment": {base("payment"), nil},
	} {
		got, ok := DetectPowerExercised(watchedIssuer, tc.op)
		if tc.want == nil {
			if ok {
				t.Errorf("%s: detected %+v, want nothing", name, got)
			}
			continue
		}
		if !ok {
			t.Errorf("%s: not detected", name)
			continue
		}
		want := *tc.want
		want.Issuer = watchedIssuer
		want.OperationID, want.TxHash, want.At = "1", "aa", "2026-11-02T10:00:00Z"
		if !reflect.DeepEqual(got, want) {
			t.Errorf("%s:\n got %+v\nwant %+v", name, got, want)
		}
	}
}

// newPowersHorizon serves the powers fixture as the issuer's operation stream.
func newPowersHorizon(t *testing.T) *httptest.Server {
	t.Helper()
	page, err := os.ReadFile("testdata/operations-powers.json")
	if err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case r.URL.Path == "/accounts/"+watchedIssuer:
			_ = json.NewEncoder(w).Encode(map[string]any{
				"account_id": watchedIssuer,
				"flags": map[string]bool{
					"auth_required": true, "auth_revocable": true,
					"auth_immutable": false, "auth_clawback_enabled": true,
				},
			})
		case r.URL.Path == "/accounts/"+watchedIssuer+"/operations" && q.Get("order") == "desc":
			_, _ = w.Write([]byte(`{"_embedded":{"records":[{"id":"260000000000000000","paging_token":"260000000000000000","type":"payment","transaction_successful":true}]}}`))
		case r.URL.Path == "/accounts/"+watchedIssuer+"/operations" && q.Get("cursor") == "260000000000000000":
			_, _ = w.Write(page)
		case r.URL.Path == "/accounts/"+watchedIssuer+"/operations":
			_, _ = w.Write([]byte(`{"_embedded":{"records":[]}}`))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// The fixture stream holds one of each of the four operation types, a failed
// clawback and an allow_trust that authorizes. Decoded through the real
// Horizon client, each of the four is reported once, in stream order, and the
// other two are not.
func TestWatcherReportsPowersFromFixtureStream(t *testing.T) {
	srv := newPowersHorizon(t)
	w := NewWatcher(watchConfig(t), horizon.New(srv.URL))
	ctx := context.Background()
	if err := w.Init(ctx); err != nil {
		t.Fatal(err)
	}

	got, err := w.PollEvents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	assets := []string{"BERKSHIRE-" + watchedIssuer, "BRK-" + watchedIssuer}
	want := []PowerExercised{
		{
			Issuer: watchedIssuer, Assets: assets, Power: PowerClawback, Operation: "clawback",
			Asset: "BERKSHIRE-" + watchedIssuer, Account: otherAccount, Amount: "125.5000000",
			OperationID: "260000000000000001", TxHash: "bb00000000000000000000000000000000000000000000000000000000000001", At: "2026-11-02T10:00:00Z",
		},
		{
			Issuer: watchedIssuer, Assets: assets, Power: PowerClawback, Operation: "clawback_claimable_balance",
			BalanceID:   "00000000da0d57da7d4850e7fc10d2a9d0ebc731f7afb40574c03395b17d49149b91f5be",
			OperationID: "260000000000000002", TxHash: "bb00000000000000000000000000000000000000000000000000000000000002", At: "2026-11-02T10:05:00Z",
		},
		{
			Issuer: watchedIssuer, Assets: assets, Power: PowerFreeze, Operation: "set_trust_line_flags",
			Asset: "BRK-" + watchedIssuer, Account: otherAccount, Authorization: "authorized_to_maintain_liabilities",
			OperationID: "260000000000000003", TxHash: "bb00000000000000000000000000000000000000000000000000000000000003", At: "2026-11-02T10:10:00Z",
		},
		{
			Issuer: watchedIssuer, Assets: assets, Power: PowerFreeze, Operation: "allow_trust",
			Asset: "BRK-" + watchedIssuer, Account: otherAccount, Authorization: "unauthorized",
			OperationID: "260000000000000004", TxHash: "bb00000000000000000000000000000000000000000000000000000000000004", At: "2026-11-02T10:15:00Z",
		},
	}
	if !reflect.DeepEqual(got.Exercised, want) {
		t.Fatalf("exercised:\n got %+v\nwant %+v", got.Exercised, want)
	}

	// Poll, the transitions-only view, sees nothing: using a power is not a
	// flag change.
	if len(got.Transitions) != 0 {
		t.Fatalf("power uses produced flag transitions: %+v", got.Transitions)
	}
}

// Severity unaffected: a use of a power changes none of the flags the watcher
// tracks (the flags are what severity derives from), the checkpointed flags
// are the baseline, and the event type has no severity to carry.
func TestPowerExercisedLeavesSeverityInputsUnchanged(t *testing.T) {
	srv := newPowersHorizon(t)
	statePath := filepath.Join(t.TempDir(), "state.json")
	w := NewWatcher(watchConfig(t), horizon.New(srv.URL))
	w.SetStatePath(statePath)
	ctx := context.Background()
	if err := w.Init(ctx); err != nil {
		t.Fatal(err)
	}
	baseline := w.issuers[0].flags

	r, err := w.PollEvents(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Exercised) != 4 {
		t.Fatalf("exercised = %d events, want 4", len(r.Exercised))
	}
	if got := w.issuers[0].flags; got != baseline {
		t.Fatalf("flags after power uses = %+v, want the baseline %+v", got, baseline)
	}
	if err := w.Checkpoint(); err != nil {
		t.Fatal(err)
	}
	saved, err := loadWatchState(statePath)
	if err != nil {
		t.Fatal(err)
	}
	if got := saved.Issuers[watchedIssuer].Flags; got != baseline {
		t.Fatalf("checkpointed flags = %+v, want the baseline %+v", got, baseline)
	}

	typ := reflect.TypeOf(PowerExercised{})
	for i := 0; i < typ.NumField(); i++ {
		if name := strings.ToLower(typ.Field(i).Name); strings.Contains(name, "severity") {
			t.Fatalf("PowerExercised has field %s: a power use must not carry a severity", typ.Field(i).Name)
		}
	}
}

// RunEvents hands each power use to its callback; Run, the transitions-only
// form, still works without one.
func TestRunEventsEmitsPowerUses(t *testing.T) {
	srv := newPowersHorizon(t)
	w := NewWatcher(watchConfig(t), horizon.New(srv.URL))
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if err := w.Init(ctx); err != nil {
		t.Fatal(err)
	}

	var got []PowerExercised
	done := make(chan error, 1)
	go func() {
		done <- w.RunEvents(ctx, 5*time.Millisecond,
			func(FlagTransition) {},
			nil,
			func(e PowerExercised) {
				got = append(got, e)
				if len(got) == 4 {
					cancel()
				}
			},
			func(err error) { t.Errorf("poll error: %v", err) },
		)
	}()
	<-done
	if len(got) != 4 {
		t.Fatalf("RunEvents emitted %d power uses, want 4", len(got))
	}
}
