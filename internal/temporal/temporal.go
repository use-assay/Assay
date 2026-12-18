// Package temporal compares two observations of the same asset to answer what
// changed between them.
//
// Every check in internal/mechanics answers a prospective question: what can
// this issuer do to a trustline opened now. That is the right question for
// someone deciding whether to open one, and it is exactly what current issuer
// flags answer. It is the wrong question for a holder who already holds the
// asset and wants to know what moved since they last looked.
//
// Nothing here re-derives a verdict. An Observation carries the bitset and the
// severity a mechanics.Report already produced; this package only subtracts one
// observation from another. The comparison is a pure function over two
// observations — no storage, no I/O, no network. Where observations come from
// is a separate decision, written down in docs/transitions.md.
//
// Two distinctions are load-bearing, and the types enforce them rather than
// leaving them to prose:
//
//   - An empty difference is not the same as no answer. A comparison that was
//     made and found nothing returns State Valid with an empty bitset; a
//     comparison that could not be made returns State Unknown or Missing. A
//     consumer that reads only the bitset would collapse the two, so a caller
//     has to read State.
//   - A single observation yields no transition. That is State Missing, and it
//     is not "no change": there was never a second point to compare against.
//
// The representation was reviewed against internal/mechanics/mechanics.go. Every
// field of Observation is a copy of a field that file already defines on Report
// or Subject; no new severity semantics are introduced here. See
// docs/transitions.md for the mapping and the reasoning.
package temporal

import (
	"errors"
	"fmt"
	"time"

	horizon "github.com/use-assay/assay/internal/horizon/horizondata"
	"github.com/use-assay/assay/internal/mechanics"
)

// Observation is one asset's capability at one time.
//
// It is a value captured from a mechanics.Report rather than something this
// package fetches: the comparison has no source of its own, and an observation
// that could reach the network would make the transition it feeds
// non-deterministic.
type Observation struct {
	Asset mechanics.Asset `json:"asset"`
	// Network is the Stellar network the observation's facts were read from,
	// named by its full passphrase, exactly as the report carried it. The same
	// CODE-ISSUER can exist on pubnet and testnet with different flags (#41),
	// so an observation is identified by (Network, Asset), never by the asset
	// alone: Between refuses to compare two observations from different
	// networks, and the history store keys its sequences by both (#632).
	//
	// It is not part of any preimage. The evidence preimage binds the network
	// from v3 on through the report; this field only scopes where a stored
	// observation belongs. Empty means the observation predates network
	// scoping (or was built by hand without one) and is undeclared, not
	// "pubnet".
	Network horizon.Network `json:"network,omitempty"`
	// At is when the observation was taken. Two observations are comparable
	// only when their times are distinct; see Between.
	At time.Time `json:"at"`
	// Mechanics is the full mechanic bitset the report carried, not only the
	// capability bits. It is kept whole so that a later question about a bit
	// this package does not yet compare does not require the observation to be
	// re-taken.
	Mechanics mechanics.Mechanic `json:"mechanics"`
	// Base is capability-only severity, before reputation escalation.
	Base mechanics.Severity `json:"base_severity"`
	// Severity is the final severity the report produced.
	Severity mechanics.Severity `json:"severity"`
	// Accountability is who, if anyone, publicly claims the asset. It is kept
	// beside severity rather than folded into it, exactly as Report reports it,
	// so a diff between two saved reports can say whether the claim changed
	// without re-reading a domain.
	Accountability mechanics.Accountability `json:"accountability"`
	// Undetermined reports that a source the observation depends on did not
	// answer, so the observation is a partial answer and nothing may be
	// concluded from what it omits.
	Undetermined bool `json:"undetermined"`
	// UndeterminedChecks names the checks that did not complete, so a consumer
	// can see which axis is missing rather than only that one is.
	UndeterminedChecks []string `json:"undetermined_checks,omitempty"`
	// Evidence is the attributed evidence the report carried, one entry per
	// consumed signal. It is kept so a later comparison can answer "did our
	// view of the asset change, or did the asset change" — the question a
	// verifier is left with when an evidence_hash matches no re-scan. See
	// EvidenceTransition in evidence.go.
	Evidence []mechanics.Evidence `json:"evidence,omitempty"`
}

// ObservationFromReport captures an Observation from a completed scan.
//
// It copies rather than references: a stored observation must not change when a
// later report is produced, or a transition would be computed against a moving
// target.
func ObservationFromReport(rep *mechanics.Report) Observation {
	return Observation{
		Asset:              rep.Asset,
		Network:            rep.Network,
		At:                 rep.ScannedAt.Time(),
		Mechanics:          rep.Mechanics,
		Base:               rep.Base,
		Severity:           rep.Severity,
		Accountability:     rep.Accountability,
		Undetermined:       rep.Undetermined,
		UndeterminedChecks: append([]string{}, rep.UndeterminedChecks...),
		Evidence:           append([]mechanics.Evidence{}, rep.Evidence...),
	}
}

// State says whether a transition could be derived at all.
//
// It is a separate axis from the difference itself, because "nothing changed"
// and "I cannot tell you" are different answers and must never render the same.
// That rule is repo-wide; it was stated first in docs/checks.md and is repeated
// here as a type rather than as a convention.
type State string

const (
	// Valid means two complete observations with distinct times. A Valid
	// transition may still carry an empty difference; that is "no change".
	Valid State = "valid"
	// Unknown means one or both observations are undetermined, so no transition
	// can be derived. It is not "no change": a source that did not answer could
	// have hidden exactly the change being asked about.
	Unknown State = "unknown"
	// Missing means fewer than two observations exist, so there is nothing to
	// compare. It is not "no change" either; there was no second point.
	Missing State = "missing"
)

// Transition is an ordered pair of observations and the difference derived
// between them.
//
// The pair is kept whole rather than reduced to the difference, because the
// difference alone cannot be audited: a consumer has to be able to see what each
// observation actually said, and a State of Unknown or Missing has to be
// explainable in terms of which input was incomplete.
type Transition struct {
	Asset mechanics.Asset `json:"asset"`
	// Network is the network both observations were read from. It is empty
	// when neither declared one, and when they declared different networks —
	// that pair is refused, State is Unknown, and Between returns
	// ErrCrossNetwork.
	Network horizon.Network `json:"network,omitempty"`
	From    Observation     `json:"from"`
	To      Observation     `json:"to"`
	State   State           `json:"state"`
	// Reason explains a non-Valid state in plain language, so a reader is never
	// told "unknown" without being told what was missing.
	Reason string `json:"reason,omitempty"`

	// Added and Removed are the capability bits that appeared and disappeared
	// between the two observations. Reported-only bits, auth_immutable, and the
	// trustline bits are not capabilities and never appear in either; see
	// CapabilityMask.
	Added        mechanics.Mechanic `json:"added"`
	Removed      mechanics.Mechanic `json:"removed"`
	AddedNames   []string           `json:"added_names"`
	RemovedNames []string           `json:"removed_names"`

	// BaseBefore/BaseAfter and SeverityBefore/SeverityAfter carry the two
	// severity axes across the pair. Base is capability-only; Severity is after
	// reputation escalation. They are reported both ways so that a movement can
	// be attributed rather than merely observed.
	BaseBefore     mechanics.Severity `json:"base_before"`
	BaseAfter      mechanics.Severity `json:"base_after"`
	SeverityBefore mechanics.Severity `json:"severity_before"`
	SeverityAfter  mechanics.Severity `json:"severity_after"`
	// Attribution names which axis moved severity, if any.
	Attribution Attribution `json:"attribution"`
	// Deescalation is set exactly when final severity fell between the two
	// observations. It is the typed, attributed form of a severity decrease:
	// it names the source whose claim was withdrawn, so a consumer does not
	// have to diff evidence by hand to see why an asset came down. Absent means
	// severity did not fall, not that the comparison could not be made (State
	// says that). See Deescalation.
	Deescalation *Deescalation `json:"deescalation,omitempty"`

	// Accountability is the change in who publicly claims the asset, independent
	// of severity. It carries from/to values and the same State as the pair, so
	// an undetermined observation yields no verdict on this axis either.
	Accountability AccountabilityMovement `json:"accountability"`
}

// ErrCrossNetwork reports a pair of observations read from two different
// networks. Match it with errors.Is; the concrete error is a
// *CrossNetworkError naming both networks.
//
// The same CODE-ISSUER can exist on pubnet and testnet with different flags
// (#41), so a "transition" between a testnet observation and a pubnet one
// would report a change that never happened on either ledger. The pair is
// refused rather than compared.
var ErrCrossNetwork = errors.New("temporal: observations are from different networks")

// CrossNetworkError is the typed form of ErrCrossNetwork.
type CrossNetworkError struct {
	From, To horizon.Network
}

func (e *CrossNetworkError) Error() string {
	return fmt.Sprintf("temporal: cannot compare an observation from %q with one from %q", e.From, e.To)
}

// Is makes errors.Is(err, ErrCrossNetwork) match.
func (e *CrossNetworkError) Is(target error) bool { return target == ErrCrossNetwork }

// crossNetwork reports whether two observations declare different networks.
// An observation with no declared network predates network scoping; it is not
// treated as either network, so it never makes a pair cross-network on its
// own. The history store never holds one (it refuses undeclared observations
// and un-networked logs), so this leniency only reaches hand-built pairs and
// reports saved before the field existed.
func crossNetwork(a, b Observation) bool {
	return a.Network != "" && b.Network != "" && a.Network != b.Network
}

// Between derives the transition from one observation to the next.
//
// The pair is ordered by time, so a caller that passes the newest observation
// first still gets a difference in the right direction rather than an inverted
// one. Two observations at the same instant are not ordered and cannot define a
// change, so that is reported as Unknown rather than as "no change".
//
// Two observations from different networks are refused: the transition is
// returned with State Unknown and a reason, and the error is a
// *CrossNetworkError (errors.Is(err, ErrCrossNetwork)). No other condition
// returns an error; Missing and Unknown are answers, not failures.
func Between(from, to Observation) (Transition, error) {
	t := between(from, to)
	if crossNetwork(t.From, t.To) {
		return t, &CrossNetworkError{From: t.From.Network, To: t.To.Network}
	}
	return t, nil
}

// between is Between without the error, for the helpers in this package that
// reduce a transition to one axis. A cross-network pair still yields State
// Unknown there, so no helper can read a difference out of it.
func between(from, to Observation) Transition {
	t := Transition{Asset: to.Asset, From: from, To: to}

	if to.At.Before(from.At) {
		t.From, t.To = to, from
	}
	if t.From.Network == t.To.Network {
		t.Network = t.To.Network
	}

	switch {
	case t.From.At.IsZero() || t.To.At.IsZero():
		t.State = Missing
		t.Reason = "fewer than two observations: a transition is the difference " +
			"between two points in time, and only one is present here. This is " +
			"not a no-change result."
		return finish(t)
	case crossNetwork(t.From, t.To):
		t.State = Unknown
		t.Reason = "the observations were read from different networks (" +
			string(t.From.Network) + " and " + string(t.To.Network) + "). The " +
			"same asset can exist on both with different flags, so no change " +
			"can be derived between them. This is not a no-change result."
		return finish(t)
	case t.From.At.Equal(t.To.At):
		t.State = Unknown
		t.Reason = "both observations carry the same timestamp, so neither is " +
			"later than the other and the direction of the change is undefined. " +
			"This is not a no-change result."
		return finish(t)
	case t.From.Undetermined || t.To.Undetermined:
		t.State = Unknown
		t.Reason = "an observation is undetermined because a source did not " +
			"answer, so what it omits must not be read as unchanged. " +
			undeterminedReason(t.From, t.To)
		return finish(t)
	}

	t.State = Valid
	before := t.From.Mechanics & CapabilityMask
	after := t.To.Mechanics & CapabilityMask
	t.Added = after &^ before
	t.Removed = before &^ after
	t.AddedNames = t.Added.Names()
	t.RemovedNames = t.Removed.Names()
	t.BaseBefore, t.BaseAfter = t.From.Base, t.To.Base
	t.SeverityBefore, t.SeverityAfter = t.From.Severity, t.To.Severity
	t.Attribution = attribution(t.From, t.To)
	t.Deescalation = deescalation(t)
	return finish(t)
}

// finish attaches the accountability movement to a transition whose state and
// pair are already settled. It is the single exit from Between so every state,
// including the ones where no comparison could be made, carries the axis.
func finish(t Transition) Transition {
	t.Accountability = accountabilityMovement(t)
	return t
}

// Of derives the transition between the two most recent observations in a
// series, ordering the series by time first.
//
// Fewer than two observations is State Missing, so an asset that has only ever
// been seen once does not present as unchanged. This is the shape a caller has
// after reading history that turns out to contain a single entry, which is the
// difference between "we have looked twice and nothing moved" and "we have
// looked once".
//
// Of sees only the last pair. A change older than that — a capability added
// and removed again before the latest scan — is invisible here; All returns
// every adjacent transition and Summarize names every bit held at any point.
func Of(observations []Observation) Transition {
	if len(observations) < 2 {
		var only Observation
		if len(observations) == 1 {
			only = observations[0]
		}
		return between(only, Observation{})
	}

	ordered := ordered(observations)
	return between(ordered[len(ordered)-2], ordered[len(ordered)-1])
}

// undeterminedReason names the incomplete side and the checks that did not
// complete, so the missing axis is visible rather than inferred.
func undeterminedReason(from, to Observation) string {
	side := func(o Observation) string {
		checks := "an unnamed check"
		if len(o.UndeterminedChecks) > 0 {
			checks = joinChecks(o.UndeterminedChecks)
		}
		return checks
	}
	switch {
	case from.Undetermined && to.Undetermined:
		return "Both observations are partial (" + side(from) + " and " +
			side(to) + " did not complete), so neither side is a full picture."
	case from.Undetermined:
		return "The earlier observation is partial (" + side(from) +
			" did not complete), so a bit absent there may only be unread."
	default:
		return "The later observation is partial (" + side(to) +
			" did not complete), so a bit absent there may only be unread."
	}
}

func joinChecks(checks []string) string {
	out := ""
	for i, c := range checks {
		switch {
		case i == 0:
			out = c
		case i == len(checks)-1:
			out += " and " + c
		default:
			out += ", " + c
		}
	}
	return out
}
