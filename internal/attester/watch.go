package attester

import (
	"context"
	"fmt"
	"sort"
	"time"

	"github.com/use-assay/assay/internal/horizon"
)

// The protocol's AccountFlags bits, as set_options carries them.
const (
	flagAuthRequired        = 1
	flagAuthRevocable       = 2
	flagAuthImmutable       = 4
	flagAuthClawbackEnabled = 8
)

// operationsPageSize is how many operations one poll request asks for. A
// backlog larger than this is drained page by page within the same poll.
const operationsPageSize = 200

// FlagTransition is one observed change in an attested issuer's authorization
// flags: the capability transition the writer design's --watch reacts to.
// Flag names are Horizon's wire names, the vocabulary the scan reports in.
type FlagTransition struct {
	Issuer      string        `json:"issuer"`
	Assets      []string      `json:"assets"`
	From        horizon.Flags `json:"from"`
	To          horizon.Flags `json:"to"`
	Added       []string      `json:"added,omitempty"`
	Removed     []string      `json:"removed,omitempty"`
	OperationID string        `json:"operation_id"`
	TxHash      string        `json:"transaction_hash"`
	At          string        `json:"at"`
}

// HomeDomainTransition is one observed change in an attested issuer's
// home_domain. It is reported separately from FlagTransition: the domain moves
// no capability, but it decides accountability and keys the blocklist lookup
// (#81), so changing it changes the reputation inputs without touching flags
// (docs/freshness.md). An empty From or To means the issuer had no domain.
type HomeDomainTransition struct {
	Issuer      string   `json:"issuer"`
	Assets      []string `json:"assets"`
	From        string   `json:"from"`
	To          string   `json:"to"`
	OperationID string   `json:"operation_id"`
	TxHash      string   `json:"transaction_hash"`
	At          string   `json:"at"`
}

// Transitions is what one poll observed, each kind oldest first.
type Transitions struct {
	Flags       []FlagTransition
	HomeDomains []HomeDomainTransition
}

// ApplyOperation returns the flags an issuer has after op, and whether they
// changed.
//
// Only successful set_options operations sourced by the issuer itself can
// move its flags. A set_options that sets a flag the issuer already has, or
// clears one it does not, is a no-op: Horizon still records it (and emits an
// account_flags_updated effect for it, docs/freshness.md), so value changes
// are computed here rather than counted from records.
func ApplyOperation(prev horizon.Flags, issuer string, op horizon.Operation) (horizon.Flags, bool) {
	if op.Type != "set_options" || !op.TransactionSuccessful {
		return prev, false
	}
	if op.SourceAccount != "" && op.SourceAccount != issuer {
		return prev, false
	}
	next := prev
	set := func(bit int, v bool) {
		switch bit {
		case flagAuthRequired:
			next.AuthRequired = v
		case flagAuthRevocable:
			next.AuthRevocable = v
		case flagAuthImmutable:
			next.AuthImmutable = v
		case flagAuthClawbackEnabled:
			next.AuthClawbackEnabled = v
		}
	}
	for _, b := range op.ClearFlags {
		set(b, false)
	}
	for _, b := range op.SetFlags {
		set(b, true)
	}
	return next, next != prev
}

// ApplyHomeDomain returns the home_domain an issuer has after op, whether it
// changed, and whether the operation record alone cannot say.
//
// The same filter as ApplyOperation applies: only the issuer's own successful
// set_options can move its domain. Horizon writes home_domain on the record
// only when the new value is non-empty, so a record without the field either
// left the domain alone or cleared it. That is ambiguous only while the issuer
// has a domain to clear; the caller then resolves it from the operation's
// effects (ResolveHomeDomain). Setting the domain it already has is a no-op.
func ApplyHomeDomain(prev, issuer string, op horizon.Operation) (next string, changed, ambiguous bool) {
	if op.Type != "set_options" || !op.TransactionSuccessful {
		return prev, false, false
	}
	if op.SourceAccount != "" && op.SourceAccount != issuer {
		return prev, false, false
	}
	if op.HomeDomain != nil {
		return *op.HomeDomain, *op.HomeDomain != prev, false
	}
	if prev == "" {
		return prev, false, false
	}
	return prev, false, true
}

// ResolveHomeDomain reads the issuer's home_domain after an operation from
// that operation's effects: an account_home_domain_updated effect on the
// issuer carries the new value, empty included. Without one, the domain did
// not change.
func ResolveHomeDomain(prev, issuer string, effects []horizon.Effect) (next string, changed bool) {
	for _, e := range effects {
		if e.Type == "account_home_domain_updated" && e.Account == issuer && e.HomeDomain != nil {
			return *e.HomeDomain, *e.HomeDomain != prev
		}
	}
	return prev, false
}

// flagNames maps each flag's wire name to whether f has it set.
func flagNames(f horizon.Flags) map[string]bool {
	return map[string]bool{
		"auth_required":         f.AuthRequired,
		"auth_revocable":        f.AuthRevocable,
		"auth_immutable":        f.AuthImmutable,
		"auth_clawback_enabled": f.AuthClawbackEnabled,
	}
}

func flagDelta(from, to horizon.Flags) (added, removed []string) {
	a, b := flagNames(from), flagNames(to)
	for name := range b {
		switch {
		case b[name] && !a[name]:
			added = append(added, name)
		case !b[name] && a[name]:
			removed = append(removed, name)
		}
	}
	sort.Strings(added)
	sort.Strings(removed)
	return added, removed
}

// HorizonReader is the part of horizon.Client the watcher uses.
type HorizonReader interface {
	Account(ctx context.Context, id string) (*horizon.Account, error)
	Operations(ctx context.Context, account, cursor string, order horizon.Order, limit int) ([]horizon.Operation, error)
	OperationEffects(ctx context.Context, operationID string) ([]horizon.Effect, error)
}

type issuerState struct {
	issuer     string
	assets     []string
	flags      horizon.Flags
	homeDomain string
	cursor     string
}

// Watcher polls each attested issuer's operations and reports authorization
// flag changes and home_domain changes. It is read-only: it detects and emits, and nothing more. It
// does not re-attest, because nothing in this package can sign.
type Watcher struct {
	h       HorizonReader
	issuers []*issuerState
	// statePath, when set, is where the cursor and flags are persisted, so
	// a restart resumes instead of starting from the current head.
	statePath string
}

// SetStatePath makes the watcher persist its position to path and resume
// from it on Init. Call it before Init. Without a state path, operations that
// land while the watcher is down are never seen (docs/attester.md).
func (w *Watcher) SetStatePath(path string) { w.statePath = path }

// NewWatcher groups the configured assets by issuer (one issuer can back
// several attested assets) and prepares one watch per issuer.
func NewWatcher(cfg *Config, h HorizonReader) *Watcher {
	byIssuer := map[string]*issuerState{}
	var order []string
	for _, a := range cfg.ParsedAssets() {
		st, ok := byIssuer[a.Issuer]
		if !ok {
			st = &issuerState{issuer: a.Issuer}
			byIssuer[a.Issuer] = st
			order = append(order, a.Issuer)
		}
		st.assets = append(st.assets, a.String())
	}
	w := &Watcher{h: h}
	for _, id := range order {
		w.issuers = append(w.issuers, byIssuer[id])
	}
	return w
}

// Init establishes each issuer's baseline.
//
// An issuer with a checkpoint in the state file resumes from it: its stored
// cursor and flags are restored, and the next Poll replays every operation
// that landed since, so transitions made during downtime are still reported.
//
// Any other issuer (no state path, no file yet, or an issuer newly added to
// the config) starts from its current flags and the newest operation's cursor,
// so polling reports only changes made after this point. The cursor is read
// before the flags: an operation landing in between is then already in the
// baseline flags and replays as a no-op, rather than being missed.
//
// A checkpoint from a version 1 state file has a cursor and flags but no
// home_domain. Its issuer resumes flags as usual and takes the current
// home_domain as its domain baseline, so domain changes made while a version 1
// watcher was running or down are not replayed. The next checkpoint writes
// version 2.
//
// With a state path, the baseline is written out before Init returns, so a
// crash before the first poll still resumes from here.
func (w *Watcher) Init(ctx context.Context) error {
	var saved *watchState
	if w.statePath != "" {
		var err error
		if saved, err = loadWatchState(w.statePath); err != nil {
			return fmt.Errorf("watch: %w", err)
		}
	}
	for _, st := range w.issuers {
		if saved != nil {
			if cp, ok := saved.Issuers[st.issuer]; ok {
				st.cursor, st.flags = cp.Cursor, cp.Flags
				if cp.HomeDomain != nil {
					st.homeDomain = *cp.HomeDomain
					continue
				}
				acct, err := w.h.Account(ctx, st.issuer)
				if err != nil {
					return fmt.Errorf("watch %s: read home_domain: %w", st.issuer, err)
				}
				st.homeDomain = acct.HomeDomain
				continue
			}
		}
		latest, err := w.h.Operations(ctx, st.issuer, "", horizon.Descending, 1)
		if err != nil {
			return fmt.Errorf("watch %s: read latest operation: %w", st.issuer, err)
		}
		if len(latest) > 0 {
			st.cursor = latest[0].PagingToken
		}
		acct, err := w.h.Account(ctx, st.issuer)
		if err != nil {
			return fmt.Errorf("watch %s: read flags: %w", st.issuer, err)
		}
		st.flags = acct.Flags
		st.homeDomain = acct.HomeDomain
	}
	return w.Checkpoint()
}

// Checkpoint atomically writes every issuer's cursor, flags and home_domain to the state
// path. It is a no-op without one. Run calls it after each poll's transitions
// have been emitted, so a crash between the two replays them on restart
// (at-least-once) rather than dropping them.
func (w *Watcher) Checkpoint() error {
	if w.statePath == "" {
		return nil
	}
	s := &watchState{Version: watchStateVersion, Issuers: make(map[string]issuerCheckpoint, len(w.issuers))}
	for _, st := range w.issuers {
		domain := st.homeDomain
		s.Issuers[st.issuer] = issuerCheckpoint{Cursor: st.cursor, Flags: st.flags, HomeDomain: &domain}
	}
	if err := saveWatchState(w.statePath, s); err != nil {
		return fmt.Errorf("watch: %w", err)
	}
	return nil
}

// PollResult is everything one poll observed: flag transitions, home_domain
// transitions, and uses of clawback or freeze (issue #617). Each list is
// oldest first per issuer.
type PollResult struct {
	Transitions []FlagTransition
	HomeDomains []HomeDomainTransition
	Exercised   []PowerExercised
}

// Poll reads every operation each issuer gained since the last poll, filters
// them client-side, and returns the flag and home_domain transitions they
// caused, oldest first. An issuer whose fetch fails keeps the cursor of the
// last operation it fully applied, so the next poll retries from that point
// instead of skipping operations.
//
// Poll drops the PowerExercised events the same operations produced; use
// PollEvents to receive them too.
func (w *Watcher) Poll(ctx context.Context) (Transitions, error) {
	r, err := w.PollEvents(ctx)
	return Transitions{Flags: r.Transitions, HomeDomains: r.HomeDomains}, err
}

// PollEvents is Poll, also returning each use of clawback or freeze by an
// attested issuer. All come from the same pass over the same operations, so
// the cursor, retry and checkpoint behavior is the same for each: an event
// is reported at least once.
func (w *Watcher) PollEvents(ctx context.Context) (PollResult, error) {
	var out PollResult
	var firstErr error
	for _, st := range w.issuers {
		r, err := w.pollIssuer(ctx, st)
		out.Transitions = append(out.Transitions, r.Transitions...)
		out.HomeDomains = append(out.HomeDomains, r.HomeDomains...)
		out.Exercised = append(out.Exercised, r.Exercised...)
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return out, firstErr
}

func (w *Watcher) pollIssuer(ctx context.Context, st *issuerState) (PollResult, error) {
	var out PollResult
	for {
		ops, err := w.h.Operations(ctx, st.issuer, st.cursor, horizon.Ascending, operationsPageSize)
		if err != nil {
			return out, fmt.Errorf("watch %s: %w", st.issuer, err)
		}
		for _, op := range ops {
			// The domain is resolved first: if its effects cannot be read,
			// nothing of this operation is applied and the cursor stays
			// before it, so the next poll retries the whole operation.
			domain, domainChanged, ambiguous := ApplyHomeDomain(st.homeDomain, st.issuer, op)
			if ambiguous {
				effects, err := w.h.OperationEffects(ctx, op.ID)
				if err != nil {
					return out, fmt.Errorf("watch %s: effects of operation %s: %w", st.issuer, op.ID, err)
				}
				domain, domainChanged = ResolveHomeDomain(st.homeDomain, st.issuer, effects)
			}
			if domainChanged {
				out.HomeDomains = append(out.HomeDomains, HomeDomainTransition{
					Issuer:      st.issuer,
					Assets:      append([]string(nil), st.assets...),
					From:        st.homeDomain,
					To:          domain,
					OperationID: op.ID,
					TxHash:      op.TransactionHash,
					At:          op.CreatedAt,
				})
				st.homeDomain = domain
			}
			if ev, ok := DetectPowerExercised(st.issuer, op); ok {
				ev.Assets = append([]string(nil), st.assets...)
				out.Exercised = append(out.Exercised, ev)
			}
			next, changed := ApplyOperation(st.flags, st.issuer, op)
			if changed {
				added, removed := flagDelta(st.flags, next)
				out.Transitions = append(out.Transitions, FlagTransition{
					Issuer:      st.issuer,
					Assets:      append([]string(nil), st.assets...),
					From:        st.flags,
					To:          next,
					Added:       added,
					Removed:     removed,
					OperationID: op.ID,
					TxHash:      op.TransactionHash,
					At:          op.CreatedAt,
				})
				st.flags = next
			}
			st.cursor = op.PagingToken
		}
		if len(ops) < operationsPageSize {
			return out, nil
		}
	}
}

// Run polls every interval until ctx is done, calling emit for each flag
// transition, emitDomain for each home_domain transition, and onErr for each failed poll or checkpoint. A failure is
// reported, not fatal: a Horizon blip must not stop the watch. After each
// poll's transitions are emitted, the position is checkpointed; an issuer
// whose fetch failed kept its cursor, so checkpointing it is safe.
//
// Run reports neither home_domain transitions nor uses of clawback or
// freeze; RunEvents does.
func (w *Watcher) Run(ctx context.Context, interval time.Duration, emit func(FlagTransition), onErr func(error)) error {
	return w.RunEvents(ctx, interval, emit, nil, nil, onErr)
}

// RunEvents is Run, also calling emitDomain for each home_domain transition
// and emitPower for each use of clawback or freeze by an attested issuer. A
// nil callback drops its events. Each poll's events are emitted before the
// checkpoint, so they are at least once, like transitions.
func (w *Watcher) RunEvents(ctx context.Context, interval time.Duration, emit func(FlagTransition), emitDomain func(HomeDomainTransition), emitPower func(PowerExercised), onErr func(error)) error {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("watch stopped: %w", ctx.Err())
		case <-t.C:
			r, err := w.PollEvents(ctx)
			for _, tr := range r.Transitions {
				emit(tr)
			}
			if emitDomain != nil {
				for _, tr := range r.HomeDomains {
					emitDomain(tr)
				}
			}
			if emitPower != nil {
				for _, ev := range r.Exercised {
					emitPower(ev)
				}
			}
			if err != nil && ctx.Err() == nil {
				onErr(err)
			}
			if err := w.Checkpoint(); err != nil {
				onErr(err)
			}
		}
	}
}
