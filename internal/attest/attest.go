// Package attest turns a scan report into the exact arguments of an on-chain
// attest() call, and specifies the bytes that evidence_hash commits to.
//
// The registry contract stores a severity number that a caller has to trust.
// evidence_hash is what makes that trust checkable: it is a SHA-256 over a
// canonical encoding of the report, so anyone can re-run the scanner and prove
// an on-chain attestation corresponds to specific evidence rather than to a
// number someone typed. The encoding therefore has to be specified precisely
// enough to reimplement, which is what this package is for.
package attest

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/use-assay/assay/internal/mechanics"
	"github.com/use-assay/assay/internal/version"
)

// The preimage encodings. Each version tag names exactly one byte layout
// (#270): the tag alone tells a verifier which lines follow it, in which order,
// so a reimplementation never has to guess whether a line is present.
//
//	tag                 lines after the version line (evidence lines follow all)
//	assay-evidence-v1   asset … accountability
//	assay-evidence-v2   asset … accountability, checks
//	assay-evidence-v3   asset … accountability, checks, network
//	assay-evidence-v4   scanner, asset … accountability, checks, network
//
// The bindings are cumulative. A report that binds a network must also bind
// its check set, and a report that binds the scanner must bind both. Any other
// combination has no tag and is refused with ErrUnencodable rather than
// written under a tag that would describe a different layout.

// PreimageVersion is the original encoding: no check set, no network, no
// scanner identity. Every attestation on chain today was hashed under it, so
// its bytes are frozen. It carries no `checks` line at all — not an empty one —
// because the attestations it describes were hashed without one (#269).
const PreimageVersion = "assay-evidence-v1"

// PreimageVersionCheckSet adds a `checks` line naming the checks the engine
// actually ran, so a report produced by an engine with a check removed cannot
// hash the same as one produced by the full engine.
//
// It is a v2 rather than an edit to v1 for the same reason the version line
// exists: every attestation already on-chain was hashed under v1, and must
// keep reproducing.
const PreimageVersionCheckSet = "assay-evidence-v2"

// PreimageVersionNetwork adds a `network` line, after `checks`, carrying the
// full network passphrase, so a pubnet scan and a testnet scan of the same
// CODE-ISSUER can no longer produce indistinguishable preimages (#41): the same
// identifier can exist on both networks with different flags, and Assay's
// attestations are currently written to testnet while scanning pubnet, which
// made the ambiguity concrete. A v3 preimage always carries both the checks
// line and the network line.
const PreimageVersionNetwork = "assay-evidence-v3"

// PreimageVersionScanner adds a `scanner` line immediately after the version
// line (identity before content) naming the code that produced the report
// (#40), on top of everything v3 binds. It is a tag of its own rather than a
// variant of v3 (#270): before this split, "assay-evidence-v3" covered
// scanner-only, network-only and both, so the tag did not determine the bytes.
// Every report produced by scan.Scanner is written under it (#271).
const PreimageVersionScanner = "assay-evidence-v4"

// ErrUnencodable reports a report whose combination of bindings has no
// version tag — a network without a check set, or a scanner identity without a
// network and a check set — or a request to render a report under an encoding
// that binds something the report does not carry. Either could only produce
// bytes under a tag that describes a different layout, which is the ambiguity
// #270 removed, so it is refused instead. No production code path produces an
// unencodable report: Engine.Run binds the check set, and scan.Scanner binds
// the network and the scanner.
var ErrUnencodable = errors.New("attest: report's bindings match no preimage encoding")

// MinPreimageVersion and MaxPreimageVersion bound the numeric preimage version
// the registry accepts in attest() and attest_many(): the N of
// assay-evidence-vN. They mirror the contract's MIN_PREIMAGE_VERSION and
// MAX_PREIMAGE_VERSION, and TestABIDriftPreimageVersionRange fails the build
// if the two sides disagree. Adding an encoding means raising both together;
// a writer that names a version the deployed registry does not know is
// refused on-chain with InvalidPreimageVersion rather than stored (#609).
const (
	MinPreimageVersion uint32 = 1
	MaxPreimageVersion uint32 = 4
)

// PreimageVersionNumber returns the numeric version the registry stores for an
// encoding tag: 1 for assay-evidence-v1 … 4 for assay-evidence-v4. It accepts
// the same spellings as NormalizePreimageVersion and refuses an unknown one, so
// the number written on-chain is always derived from the tag that produced the
// hash, never assumed (#609).
func PreimageVersionNumber(version string) (uint32, error) {
	enc, err := NormalizePreimageVersion(version)
	if err != nil {
		return 0, err
	}
	return uint32(encodingRank[enc]), nil
}

// ErrUnknownPreimageVersion reports a request to render a report under an
// encoding this package does not know. Guessing would produce bytes under
// rules nobody specified, which is exactly what the version line exists to
// prevent, so the request is refused rather than approximated.
var ErrUnknownPreimageVersion = errors.New("attest: unknown preimage version")

// NormalizePreimageVersion accepts either the short name the deployment record
// uses (v1, v2, v3, v4) or the full version line (assay-evidence-v1, …), and
// returns the full line. Only the versions that have existed are accepted: a
// future version cannot be rendered by an older binary, and pretending
// otherwise would emit bytes under the wrong rules.
func NormalizePreimageVersion(version string) (string, error) {
	switch v := strings.TrimSpace(version); v {
	case PreimageVersion, "v1":
		return PreimageVersion, nil
	case PreimageVersionCheckSet, "v2":
		return PreimageVersionCheckSet, nil
	case PreimageVersionNetwork, "v3":
		return PreimageVersionNetwork, nil
	case PreimageVersionScanner, "v4":
		return PreimageVersionScanner, nil
	default:
		return "", fmt.Errorf("%w: %q (want v1, v2, v3, v4 or a full assay-evidence-vN line)",
			ErrUnknownPreimageVersion, version)
	}
}

// ScannerIdentity identifies the code that produced a report, for the v4
// preimage's `scanner` line (issue #40).
//
// The choice of WHAT identifies a scanner was the decision this issue asked
// to be made. A build-stamped commit hash was rejected: it makes every local
// dev build produce a different hash for the same evidence, which would make
// the hash useless for exactly the cross-machine and cross-version comparison
// the field exists for. The module version — the same string
// `go install github.com/use-assay/assay/cmd/assay@v1.2.3` records in Go's
// `runtime/debug.BuildInfo` — was chosen instead: it is stable across
// machines for a given release, changes
// exactly when the code changes, and is verifiable by anyone who can run the
// module. Development builds (no version stamped by the build system) report
// as "devel", the same sentinel `go version -m` prints, so a hash produced by
// an unstamped build is distinguishable from any tagged release rather than
// silently pretending to be one.
//
// The value comes from internal/version, which computes it once from the
// binary's module build info and reports pseudo-versions (the commit stamp
// `go build` adds in a git checkout) as "devel" too; initializing from that variable rather than
// repeating the computation is what keeps the eval recorder's version and this
// identity from ever disagreeing for a tagged build (issue #278). It is a var
// rather than a constant so tests can pin a known identity and so a future
// build-stamping scheme can override it deliberately — with a PreimageVersion
// review, as any identity change is a hash change.
var ScannerIdentity = version.Current()

// Params is one attest() call: the arguments, and nothing else.
//
// Asset is the classic identifier the scanner read. The contract keys on the
// asset's Stellar Asset Contract address, which is network-scoped and derived
// separately (see docs/deployment.md) — deriving it is not this package's job,
// because it needs a network passphrase and this package needs no I/O at all.
type Params struct {
	Asset        mechanics.Asset `json:"asset"`
	Severity     uint32          `json:"severity"`
	SeverityName string          `json:"severity_name"`
	Flags        uint32          `json:"flags"`
	Mechanics    []string        `json:"mechanics"`
	// Checks is the sorted check set the scan ran, and is the set the preimage
	// binds under v2. It is reported here so an attestation can be checked
	// against the set a verifier expects without re-reading the report; empty
	// means pre-binding, which is reported as unknown rather than complete.
	Checks []string `json:"checks,omitempty"`
	// Network is the full network passphrase of the ledger the facts were read
	// from, bound into the preimage under v3. Empty means the scan predates
	// network binding, which is reported as such rather than guessed.
	Network      string `json:"network,omitempty"`
	EvidenceHash string `json:"evidence_hash"`
	// PreimageVersion is the numeric encoding version (the N of
	// assay-evidence-vN) of the preimage EvidenceHash was computed over. It is
	// the registry's preimage_version argument: the contract stores what the
	// writer names rather than stamping a constant, so this is set from the
	// encoding that was actually rendered and nowhere else (#609).
	PreimageVersion uint32 `json:"preimage_version"`
	ScannedAt       string `json:"scanned_at"`
	Preimage        string `json:"preimage,omitempty"`
}

// ErrInconsistent reports a report whose severity the contract would reject.
var ErrInconsistent = errors.New("attest: attestation violates the confiscation invariant")

// ErrUndetermined reports a scan that could not complete, and so must not be
// written on-chain at all.
var ErrUndetermined = errors.New("attest: scan is undetermined, so there is nothing to attest")

// ErrUnevaluated reports a report whose capability axis was never evaluated:
// it carries mechanics.Unevaluated, not a severity level. This is the specific
// case behind most undetermined reports — the flags were never read — and it
// is refused with its own error so a caller can tell "no capability statement
// exists" apart from "a source was down". Like ErrUndetermined, it means there
// is nothing to attest.
var ErrUnevaluated = errors.New("attest: capability axis was never evaluated, so there is no severity to attest")

// ProvenanceStatus represents the result of evaluating scanner version binding.
type ProvenanceStatus string

// ProvenanceValid, ProvenanceInvalid and ProvenanceUnknown are the three
// outcomes of evaluating a report's bound scanner version against the caller's
// minimum.
const (
	// ProvenanceValid means the scanner version meets the caller's minimum.
	ProvenanceValid ProvenanceStatus = "valid"
	// ProvenanceInvalid means the recorded version is below the caller's minimum.
	ProvenanceInvalid ProvenanceStatus = "invalid"
	// ProvenanceUnknown means no scanner version was recorded.
	ProvenanceUnknown ProvenanceStatus = "unknown"
)

// ErrUnknownProvenance reports an attestation produced without version binding (pre-v2).
var ErrUnknownProvenance = errors.New("attest: unknown provenance, attestation has no recorded scanner version")

// ErrScannerDowngrade reports an attestation carrying a scanner version below the caller's minimum acceptable version.
var ErrScannerDowngrade = errors.New("attest: scanner version is below caller's minimum acceptable version")

// VerifyVersion checks whether a recorded scanner version meets a caller's minimum version requirement.
// An absent (empty) recorded version or unversioned build ("devel") is reported as unknown provenance
// rather than silently accepted or invalidated. Malformed versions return an error.
func VerifyVersion(recordedVersion string, minVersion string) (ProvenanceStatus, error) {
	recorded := strings.TrimSpace(recordedVersion)
	if recorded == "" || recorded == "devel" {
		return ProvenanceUnknown, ErrUnknownProvenance
	}
	cmp, err := CompareVersions(recorded, minVersion)
	if err != nil {
		return ProvenanceInvalid, err
	}
	if cmp < 0 {
		return ProvenanceInvalid, fmt.Errorf("%w: recorded %q < minimum %q", ErrScannerDowngrade, recorded, minVersion)
	}
	return ProvenanceValid, nil
}

// ErrStale reports that the report is stale and cannot be attested as fresh.
// Contract precedent: AttestationStale is error #2 in the example gate.
var ErrStale = errors.New("attest: report is stale, so it cannot be attested as fresh")

// ErrPartialCheckSet reports that a report was produced with a partial check
// set under AllowPartialCheckSet, so it cannot be attested (issue #404).
var ErrPartialCheckSet = errors.New("attest: report was produced with a partial check set, so it cannot be attested")

// FromReport derives the attest() arguments for a scan report, under the
// newest encoding the report's bindings select.
//
// It re-checks the confiscation invariant that the contract enforces at write
// time. Catching it here is not redundant: a submitter should find out that an
// attestation is inconsistent before spending a transaction on it, and a report
// that trips this is a bug in the engine rather than a fee to pay.
func FromReport(rep *mechanics.Report) (Params, error) {
	return FromReportAs(rep, "")
}

// FromReportAs is FromReport with an explicit encoding version.
//
// An empty version keeps the encoding the report's bindings select, which is
// what a fresh attestation should use. A named version (v1 … v4 or the full
// `assay-evidence-vN` line) renders the report under that historical encoding
// instead: reproducing an attestation already on chain means recomputing the
// hash over the bytes it was actually written under, not over whatever the
// current scanner emits. A named version may withhold bindings the report
// carries but never invent one: asking for v3 from a report with no network is
// ErrUnencodable. Rendering never mutates the report, so the same scan can be
// derived under several versions.
func FromReportAs(rep *mechanics.Report, version string) (Params, error) {
	flags := uint32(rep.Mechanics)
	sev := uint32(rep.Severity)

	// A report produced with a partial check set is refused outright (issue #404).
	// Allowing an engine to run with a subset of checks requires explicit opt-in,
	// but the resulting report cannot be attested on-chain because check suppression
	// must never be attested as a complete verdict.
	if rep.PartialCheckSet || rep.AllowPartialCheckSet {
		return Params{}, fmt.Errorf("%w: report was produced with a partial check set", ErrPartialCheckSet)
	}

	// The version is validated before any other work so an unknown encoding
	// fails with its own error rather than after an expensive derivation.
	enc, err := encodingFor(rep, version)
	if err != nil {
		return Params{}, err
	}

	// An unevaluated capability axis is refused before the generic undetermined
	// refusal so the canonical case (a Subject whose Stat was never loaded)
	// reports the specific error. The sentinel is deliberately outside the
	// ABI's 0..4 range: the contract would reject it as InvalidSeverity, but
	// catching it here names the actual problem and keeps it out of the
	// preimage entirely.
	if rep.Severity == mechanics.Unevaluated || rep.Base == mechanics.Unevaluated {
		return Params{}, fmt.Errorf("%w: capability was never derived from issuer flags", ErrUnevaluated)
	}

	// A stale report was complete when made, but is older than the freshness
	// policy window. On-chain gates refuse stale attestations (AttestationStale
	// is error #2 in the example gate), and FromReport refuses it with a distinct
	// error so an expired verdict cannot be attested as fresh.
	if rep.Stale || rep.State == mechanics.StateStale {
		msg := "verdict is older than freshness policy window"
		if rep.StaleReason != "" {
			msg = rep.StaleReason
		}
		return Params{}, fmt.Errorf("%w: %s", ErrStale, msg)
	}

	// A partial scan is refused outright rather than attested with the severity
	// it managed to reach. On-chain there is nowhere to put the caveat: a
	// consumer calling get_safety sees a severity and a timestamp, and has no
	// way to discover that the reputation axis was never read. Writing a level
	// derived from half the evidence would be indistinguishable, to every
	// downstream gate, from one derived from all of it.
	//
	// So the honest options are to attest a complete scan or to attest nothing,
	// and the contract already treats "nothing" correctly — get_safety returns
	// None and every gate fails closed on it.
	if rep.Undetermined {
		return Params{}, fmt.Errorf("%w: %s could not complete",
			ErrUndetermined, strings.Join(rep.UndeterminedChecks, ", "))
	}

	if flags&uint32(mechanics.ConfiscationMask) != 0 && sev < uint32(mechanics.High) {
		return Params{}, fmt.Errorf("%w: clawback bit set at severity %d", ErrInconsistent, sev)
	}

	pre := renderPreimage(rep, enc)
	sum := sha256.Sum256([]byte(pre))
	// The version is read from the same tag the bytes were rendered under, so
	// the pair (hash, version) cannot disagree.
	versionNumber := uint32(encodingRank[enc])

	checks := append([]string(nil), rep.CheckSet...)
	sort.Strings(checks)

	return Params{
		Asset:           rep.Asset,
		Severity:        sev,
		SeverityName:    rep.Severity.String(),
		Flags:           flags,
		Mechanics:       rep.MechanicNames,
		Checks:          checks,
		Network:         string(rep.Network),
		EvidenceHash:    hex.EncodeToString(sum[:]),
		PreimageVersion: versionNumber,
		ScannedAt:       rep.ScannedAt.String(), // canonical whole-second UTC (issue #52)
		Preimage:        pre,
	}, nil
}

// Preimage renders the canonical bytes that evidence_hash commits to, under
// the one encoding the report's bindings select.
//
// The format is line-oriented, tab-separated, LF-terminated, UTF-8. The
// version line names one fixed layout (see the table above PreimageVersion):
//
//	assay-evidence-vN
//	scanner	VERSION                  (v4 only: module version, or "devel")
//	asset	CODE-ISSUER
//	severity	N
//	base_severity	N
//	escalated	true|false
//	mechanics	N
//	accountability	NAME
//	checks	ID,ID,...                (v2, v3, v4: checks the engine ran, sorted)
//	network	PASSPHRASE               (v3, v4: ledger the facts were read from)
//	evidence	SOURCE	URL	CLAIM      (one per claim, sorted)
//
// A line a layout does not include is absent, never present and empty. In
// particular a v1 preimage has no `checks` line (#269).
//
// It returns ErrUnencodable for a report whose bindings match no layout.
//
// Two decisions in here are worth stating outright.
//
// Retrieval timestamps are excluded. If they were hashed, the same unchanged
// evidence would produce a different hash on every scan, and the field would be
// unverifiable by anyone who was not present for the original fetch. Excluding
// them means the hash commits to what the sources claimed, not to when they
// were asked; the on-chain attested_at carries the time dimension, and a
// verifier re-scans and compares hashes. The cost is that the hash cannot
// distinguish a fresh confirmation from a stale one, which is exactly why
// is_safe takes max_age_secs against attested_at rather than trusting this.
//
// Evidence lines are sorted bytewise rather than left in check order, so
// reordering checks does not change the hash for evidence that did not change.
// Adding or removing a check does change it, by design: the `checks` line
// binds the check set, so a check removed from the engine cannot hide behind an
// otherwise identical report.
func Preimage(rep *mechanics.Report) (string, error) {
	return PreimageAs(rep, "")
}

// PreimageAs renders a report under an explicitly requested encoding version.
// It is how a historical attestation is reproduced: a fresh scan carrying v4
// bindings is rendered back down to the v1 bytes the registry actually stores
// a hash over, by withholding the bindings v1 predates.
//
// Version accepts v1 … v4 or the full `assay-evidence-vN` line, and an empty
// version means the encoding the report's bindings select. An unknown version
// is ErrUnknownPreimageVersion; a version that binds something the report does
// not carry is ErrUnencodable.
func PreimageAs(rep *mechanics.Report, version string) (string, error) {
	enc, err := encodingFor(rep, version)
	if err != nil {
		return "", err
	}
	return renderPreimage(rep, enc), nil
}

// encodingRank orders the tags by the bindings they carry; each tag binds
// everything the tags below it bind.
var encodingRank = map[string]int{
	PreimageVersion:         1,
	PreimageVersionCheckSet: 2,
	PreimageVersionNetwork:  3,
	PreimageVersionScanner:  4,
}

// encodingFor resolves the encoding a report is rendered under: the one its
// bindings select when version is empty, otherwise the named version, as long
// as the report carries every binding that version writes.
func encodingFor(rep *mechanics.Report, version string) (string, error) {
	own, err := preimageVersion(rep)
	if version == "" {
		return own, err
	}
	enc, verr := NormalizePreimageVersion(version)
	if verr != nil {
		return "", verr
	}
	if err != nil {
		return "", err
	}
	if encodingRank[enc] > encodingRank[own] {
		return "", fmt.Errorf("%w: the report supports at most %s, not %s", ErrUnencodable, own, enc)
	}
	return enc, nil
}

// renderPreimage writes a report under the rules of one encoding version.
//
// The version alone decides which lines are written, and encodingFor has
// already checked that the report carries every binding that version needs.
// A rendering under an older version than the report's own withholds the newer
// lines: a v1 rendering carries no checks, network or scanner line because a v1
// attestation was hashed without them.
func renderPreimage(rep *mechanics.Report, version string) string {
	rank := encodingRank[version]

	var b strings.Builder
	b.WriteString(version)
	b.WriteByte('\n')
	// Identity before content (#40). The value is escaped once, by line, like
	// every other field.
	if rank >= 4 {
		line(&b, "scanner", ScannerIdentity)
	}
	line(&b, "asset", rep.Asset.String())
	line(&b, "severity", strconv.FormatUint(uint64(rep.Severity), 10))
	line(&b, "base_severity", strconv.FormatUint(uint64(rep.Base), 10))
	line(&b, "escalated", strconv.FormatBool(rep.Escalated))
	line(&b, "mechanics", strconv.FormatUint(uint64(rep.Mechanics), 10))
	line(&b, "accountability", string(rep.Accountability))

	if rank >= 2 {
		checks := append([]string(nil), rep.CheckSet...)
		sort.Strings(checks)
		line(&b, "checks", strings.Join(checks, ","))
	}
	if rank >= 3 {
		line(&b, "network", string(rep.Network))
	}

	ev := make([]string, 0, len(rep.Evidence))
	for _, e := range rep.Evidence {
		ev = append(ev, "evidence\t"+escape(e.Source)+"\t"+escape(e.URL)+"\t"+escape(e.Claim))
	}
	sort.Strings(ev)
	for _, l := range ev {
		b.WriteString(l)
		b.WriteByte('\n')
	}

	return b.String()
}

// preimageVersion returns the one encoding whose layout matches the bindings a
// report carries, or ErrUnencodable when none does.
//
// The mapping is injective by construction: each tag corresponds to exactly
// one combination of (check set, network, scanner), and the four allowed
// combinations are the cumulative ones. TestPreimageVersionIsInjective
// enumerates all eight combinations.
func preimageVersion(rep *mechanics.Report) (string, error) {
	cs, net, sb := len(rep.CheckSet) > 0, rep.Network != "", rep.ScannerBound
	switch {
	case !cs && !net && !sb:
		return PreimageVersion, nil
	case cs && !net && !sb:
		return PreimageVersionCheckSet, nil
	case cs && net && !sb:
		return PreimageVersionNetwork, nil
	case cs && net && sb:
		return PreimageVersionScanner, nil
	}
	return "", fmt.Errorf("%w: check set %t, network %t, scanner %t "+
		"(a network needs a check set; a scanner needs both)", ErrUnencodable, cs, net, sb)
}

// CheckSetStatus describes whether a report's bound check set can be compared
// against what a verifier expects.
type CheckSetStatus string

const (
	// CheckSetUnknown means the report carries no bound check set: it was
	// produced before check-set binding. It is reported as unknown rather than
	// failed, because there is nothing to compare — and never as complete.
	CheckSetUnknown CheckSetStatus = "unknown"
	// CheckSetComplete means every expected check is present in the report.
	CheckSetComplete CheckSetStatus = "complete"
	// CheckSetIncomplete means at least one expected check is absent.
	CheckSetIncomplete CheckSetStatus = "incomplete"
)

// CheckSetVerification is the result of comparing a report's bound check set
// against the set a verifier requires.
type CheckSetVerification struct {
	Status CheckSetStatus
	// Present is the report's bound check set, sorted, or nil when unknown.
	Present []string
	// Missing names the expected checks the report does not carry. It is
	// populated only for an incomplete set, so a verifier can say which check
	// is absent rather than only that something is.
	Missing []string
}

// VerifyCheckSet checks that a report was produced by an engine running at
// least the expected checks.
//
// A report with no bound check set is CheckSetUnknown: it predates check-set
// binding, so there is nothing to compare, and failing it would reject every
// historical attestation. A report with a bound set that is missing an
// expected check is CheckSetIncomplete, with the absent checks named.
func VerifyCheckSet(rep *mechanics.Report, expected []string) CheckSetVerification {
	return verifyChecks(rep.CheckSet, expected)
}

// VerifyParams checks an attestation's bound check set against the set a
// verifier expects. It is the same check as VerifyCheckSet applied to the
// derived attest() arguments, so a verifier holding only the params can flag an
// attestation whose check set is smaller than expected.
func VerifyParams(p Params, expected []string) CheckSetVerification {
	return verifyChecks(p.Checks, expected)
}

// HashStatus describes the result of comparing a report's evidence hash with a
// claimed digest.
type HashStatus string

const (
	// HashUnknown means there is no authoritative digest to compare, such as an
	// undetermined or unevaluated report.
	HashUnknown HashStatus = "unknown"
	// HashMatched means the report reproduces the claimed digest exactly.
	HashMatched HashStatus = "matched"
	// HashMismatch means the report differs in a way that constitutes tampering or
	// drift from the claimed evidence bundle.
	HashMismatch HashStatus = "mismatch"
)

// HashVerification is the result of comparing a report's recomputed evidence
// hash against a claimed digest.
type HashVerification struct {
	Status  HashStatus
	Got     string
	Want    string
	Reason  string
	Present []string
}

// VerifyHash checks whether a report reproduces the claimed evidence hash.
//
// An undetermined report never has a valid digest to compare and is reported as
// unknown rather than as tampered. Any material difference in the canonical
// preimage returns a mismatch status with the recomputed digest, so callers can
// distinguish an attestation whose evidence changed from one whose auth state is
// merely unresolved.
func VerifyHash(rep *mechanics.Report, expected string) HashVerification {
	if rep == nil || rep.Undetermined || rep.Severity == mechanics.Unevaluated || rep.Base == mechanics.Unevaluated {
		return HashVerification{Status: HashUnknown, Want: expected, Reason: "report is undetermined or unevaluated"}
	}
	if expected == "" {
		return HashVerification{Status: HashUnknown, Want: expected, Reason: "no evidence hash was supplied"}
	}
	p, err := FromReport(rep)
	if err != nil {
		return HashVerification{Status: HashUnknown, Want: expected, Reason: err.Error()}
	}
	if p.EvidenceHash == expected {
		return HashVerification{Status: HashMatched, Got: p.EvidenceHash, Want: expected, Reason: "evidence hash matches the canonical preimage"}
	}
	return HashVerification{Status: HashMismatch, Got: p.EvidenceHash, Want: expected, Reason: "recomputed evidence hash differs from the claimed digest"}
}

func verifyChecks(present, expected []string) CheckSetVerification {
	if len(present) == 0 {
		return CheckSetVerification{Status: CheckSetUnknown}
	}
	have := make(map[string]bool, len(present))
	for _, id := range present {
		have[id] = true
	}
	v := CheckSetVerification{
		Status:  CheckSetComplete,
		Present: append([]string(nil), present...),
	}
	sort.Strings(v.Present)
	for _, id := range expected {
		if !have[id] {
			v.Missing = append(v.Missing, id)
		}
	}
	if len(v.Missing) > 0 {
		v.Status = CheckSetIncomplete
		sort.Strings(v.Missing)
	}
	return v
}

// line writes one key/value record.
func line(b *strings.Builder, key, val string) {
	b.WriteString(key)
	b.WriteByte('\t')
	b.WriteString(escape(val))
	b.WriteByte('\n')
}

// escape makes a field unambiguous inside a tab-separated line.
//
// Claims embed third-party text — a directory name, a domain, a toml error —
// so a field can contain anything an issuer chose to publish. Without escaping,
// an issuer could put a tab or a newline in its directory name and forge the
// preimage of a different report. The replacement order matters: backslash
// first, or the escapes introduced below would themselves be escaped.
func escape(s string) string {
	r := strings.NewReplacer(
		`\`, `\\`,
		"\t", `\t`,
		"\n", `\n`,
		"\r", `\r`,
	)
	return r.Replace(s)
}
