// Package mechanics classifies trap risk for a Stellar asset from the
// ledger's own rules.
//
// The design rule here is that checks perform no I/O. Everything a check needs
// is fetched once, up front, into a Subject; a check is then a pure function
// from Subject to Finding. That keeps checks deterministic, makes them testable
// from fixtures with no network, and confines every fetcher to its own package
// where it can be extracted later.
package mechanics

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	assetlist "github.com/use-assay/assay/internal/assetlist/listdata"
	clockskew "github.com/use-assay/assay/internal/clockskew/skewdata"
	horizon "github.com/use-assay/assay/internal/horizon/horizondata"
	sep1 "github.com/use-assay/assay/internal/sep1/sep1data"
	stellarexpert "github.com/use-assay/assay/internal/stellarexpert/expertdata"
)

// ErrPartialCheckSet reports that an engine has a subset of default checks
// without the required AllowPartialCheckSet option (issue #404).
var ErrPartialCheckSet = errors.New("mechanics: partial check set requires explicit AllowPartialCheckSet")

// TimeFormat is the one wire format for every time value Assay emits (issue
// #52): UTC, RFC 3339, whole-second precision (RFC 3339 "Z" form, no
// fractional digits). Precision is stated here and enforced by CanonicalTime's
// marshaler; the attest package formats the hashed/report stream with the same
// layout, so `scan` and `attestation` emit identical bytes for the same
// instant instead of RFC3339Nano in one and truncated seconds in the other.
const TimeFormat = "2006-01-02T15:04:05Z"

// CanonicalTime is a time.Time that marshals through TimeFormat: one wire
// format, UTC, whole-second precision, for every time value Assay emits
// (issue #52). Non-UTC input is normalised to UTC, never rejected; fractional
// seconds are accepted on input for forward compatibility but re-emission is
// always whole-second, so a stored document round-trips to canonical bytes.
type CanonicalTime time.Time

// NewCanonicalTime normalises any instant into the canonical representation.
func NewCanonicalTime(t time.Time) CanonicalTime {
	return CanonicalTime(t.UTC().Truncate(time.Second))
}

// Time returns the underlying instant.
func (c CanonicalTime) Time() time.Time { return time.Time(c) }

// Equal reports whether c and t represent the same instant.
func (c CanonicalTime) Equal(t time.Time) bool { return c.Time().Equal(t) }

// Format renders the underlying time with the requested layout.
func (c CanonicalTime) Format(layout string) string { return c.Time().Format(layout) }

// IsZero reports whether the instant is the zero time, mirroring
// time.Time.IsZero for callers that treat a missing stamp as unknown.
func (c CanonicalTime) IsZero() bool { return c.Time().IsZero() }

// String renders the canonical wire format.
func (c CanonicalTime) String() string { return c.Time().UTC().Format(TimeFormat) }

// MarshalJSON renders the canonical string form.
func (c CanonicalTime) MarshalJSON() ([]byte, error) {
	return []byte(`"` + c.String() + `"`), nil
}

// UnmarshalJSON parses the quoted format MarshalJSON emits.
func (c *CanonicalTime) UnmarshalJSON(b []byte) error {
	s := string(b)
	if len(s) < 2 || s[0] != '"' || s[len(s)-1] != '"' {
		return fmt.Errorf("mechanics: time must be a quoted RFC 3339 string, got %s", s)
	}
	s = s[1 : len(s)-1]
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		return fmt.Errorf("mechanics: invalid RFC 3339 timestamp %q: %w", s, err)
	}
	*c = NewCanonicalTime(t)
	return nil
}

// Asset identifies a classic Stellar asset.
type Asset struct {
	Code   string `json:"code"`
	Issuer string `json:"issuer"`
}

// String renders the canonical CODE-ISSUER form.
func (a Asset) String() string { return a.Code + "-" + a.Issuer }

// Evidence is a single attributed claim from a named source.
//
// Every consumed signal enters the report through this type. Attribution is
// structural rather than conventional: because a check can only surface an
// outside claim by constructing an Evidence with its source and URL, there is
// no code path that renders someone else's data as an Assay conclusion.
type Evidence struct {
	Source string `json:"source"`
	// URL is the location the claim is attributed to. It keeps its original
	// per-path meaning so that no attestation already on chain moves: on a
	// successful fetch it is the FINAL location, after redirects; on a failed
	// fetch it is the REQUESTED location, because no final document existed.
	// RequestedURL carries the other half.
	URL string `json:"url"`
	// RequestedURL is the SEP-1 well-known location derived from home_domain —
	// the URL Assay asked for. It is recorded alongside URL so an auditor can
	// see whether a claim came from the requested host or from somewhere a
	// redirect moved it to, which URL alone cannot express. On a failed fetch
	// it equals URL (the request never produced a final location).
	//
	// It is deliberately OUTSIDE the evidence_hash preimage, which renders only
	// Source/URL/Claim: adding it must not change the hash of a report whose
	// claim did not change, or every existing attestation would stop
	// reproducing. A future encoding may bind it; that would be a version bump.
	RequestedURL string `json:"requested_url,omitempty"`
	Claim        string `json:"claim"`
	// Outcome is a machine-readable result used by consumers such as the
	// history view. It is deliberately outside the evidence_hash preimage,
	// which encodes only Source, URL and Claim.
	Outcome EvidenceOutcome `json:"-"`
	// RetrievedAt is when this specific fact was observed from the source (or
	// when the attempt was made, if the fetch failed).
	//
	// Clock source: scanner host wall clock (time.Now().UTC()).
	// Precision: nanoseconds in memory (time.Time); on the wire it marshals
	// through the canonical whole-second UTC format (issue #52), not
	// time.Time's default RFC3339Nano.
	//
	// When a fetch fails, RetrievedAt carries the attempt time, Attempted is
	// true, and Claim reads "not retrievable: <reason>". An absent retrieval
	// time is never represented as a zero timestamp. See docs/timestamps.md.
	RetrievedAt CanonicalTime `json:"retrieved_at"`
	// Attempted marks evidence whose RetrievedAt is the time the fetch was
	// ATTEMPTED, not the time the source answered: the fetch failed, so there
	// is no completion time to record. The Claim of such evidence always reads
	// "not retrievable: <reason>", but a consumer must not have to parse
	// English to distinguish "this source said so at T" from "we asked at T
	// and got nothing" — the same programmatic distinguishability rule the
	// Undetermined flag follows for findings.
	Attempted bool `json:"attempted"`
	// Refused marks evidence whose failure is a host-policy refusal rather
	// than an ordinary fetch failure. A refusal says the scanner declined to
	// make the request at all; an ordinary failure says the request was made
	// and did not complete. Both are attempts, but they are different facts
	// and must be distinguishable by a program, not only by the wording of
	// Claim.
	Refused bool `json:"refused,omitempty"`
	// LatestLedger is the ledger sequence Horizon reported when answering
	// (issue #402). Observation time (RetrievedAt) is wall-clock; the ledger
	// sequence is the ledger's own clock and lets a verifier ask "what did the
	// ledger say at ledger N" from an archive node.
	//
	// It is metadata outside the evidence_hash preimage, matching RequestedURL:
	// adding it does not change the digest of an otherwise unchanged report.
	LatestLedger int64 `json:"latest_ledger,omitempty"`
	// LedgerSequence is an alias for LatestLedger.
	LedgerSequence int64 `json:"ledger_sequence,omitempty"`
}

// EvidenceOutcome classifies a result that must not be reconstructed from
// claim text, which can contain issuer-controlled values.
type EvidenceOutcome string

// EvidenceOutcome values classify structured evidence results for consumers.
const (
	EvidenceOutcomeListed    EvidenceOutcome = "listed"
	EvidenceOutcomeMalicious EvidenceOutcome = "malicious"
	EvidenceOutcomeBlocked   EvidenceOutcome = "blocked"
)

// UnmarshalJSON decodes an Evidence object, ensuring LatestLedger and
// LedgerSequence remain synchronized if either was emitted in JSON.
func (e *Evidence) UnmarshalJSON(b []byte) error {
	type wire Evidence
	var w wire
	if err := json.Unmarshal(b, &w); err != nil {
		return fmt.Errorf("evidence: %w", err)
	}
	*e = Evidence(w)
	if e.LatestLedger == 0 && e.LedgerSequence > 0 {
		e.LatestLedger = e.LedgerSequence
	} else if e.LedgerSequence == 0 && e.LatestLedger > 0 {
		e.LedgerSequence = e.LatestLedger
	}
	return nil
}

// Finding is one check's result.
type Finding struct {
	Check    string   `json:"check"`
	Title    string   `json:"title"`
	Severity Severity `json:"severity"`
	// Escalation marks a finding whose severity comes from reputation rather
	// than from issuer capability. The engine keeps these separate so that the
	// capability-only base severity stays auditable.
	Escalation bool `json:"escalation"`
	// Undetermined marks a check that could not reach a conclusion because a
	// source it depends on was unreachable. It is not the same as a check that
	// looked and found nothing, and the two must stay distinguishable by a
	// program, not only by a human reading Reasoning.
	//
	// A check sets this only for the part of its answer that is missing. A
	// positive signal that did arrive is still valid: reputation that reaches
	// a source and finds a malicious listing escalates normally, because
	// evidence of abuse does not become less true when a second source is
	// down.
	Undetermined bool `json:"undetermined"`
	// UndeterminedSource names the source (or comma-joined sources) that caused
	// this finding to be undetermined. Set explicitly by each check at the point
	// where Undetermined is set, so attribution never depends on parsing Reasoning.
	UndeterminedSource string `json:"undetermined_source,omitempty"`
	// UndeterminedBySource records which source caused this finding to be
	// undetermined. This distinguishes a source failing (e.g. StellarExpert
	// unreachable) from a source being skipped (e.g. home_domain empty).
	UndeterminedBySource map[string]int `json:"undetermined_by_source,omitempty"`
	// UndeterminedRate is the rate for this specific finding, expressed as
	// "numerator/denominator" where denominator is the total number of checks
	// run. When the sample is small (fewer than 20 scans), the rate is reported
	// with its sample size noted, never as a general claim.
	UndeterminedRate string `json:"undetermined_rate,omitempty"`
	// Reasoning always states the raw capability in plain language, whatever
	// the severity works out to.
	Reasoning string `json:"reasoning"`
	// Mechanics are the bits this check observed.
	Mechanics Mechanic `json:"-"`
	// MechanicNames is the human-readable form of Mechanics.
	MechanicNames []string `json:"mechanics"`
	// Accountability is set only by the check that establishes it.
	Accountability *Accountability `json:"accountability,omitempty"`
	// AccountabilityReason classifies why the accountability verdict was
	// reached, so consumers can distinguish "could not fetch" from "fetched
	// but not claimed" from JSON alone. Absent when the check did not
	// classify the verdict (for example a verified claim).
	AccountabilityReason *AccountabilityReason `json:"accountability_reason,omitempty"`
	Evidence             []Evidence            `json:"evidence"`
}

// Subject is the pre-fetched state a check reasons over. Checks must not reach
// outside it.
//
// Every fetch records its own completion time, and every failed fetch records
// its attempt time. Evidence.RetrievedAt must therefore come from the field
// matching the source the evidence attributes — a claim is only as fresh as
// the source that actually made it, and a StellarExpert answer that arrived
// twenty seconds after the Horizon one must not report Horizon's instant.
type Subject struct {
	Asset Asset
	// HorizonURL is the base URL of the Horizon instance that answered this
	// scan (e.g. "https://horizon.stellar.org" or "https://horizon-testnet.stellar.org").
	// When empty, Horizon evidence URLs fall back to the DefaultURL for the
	// Subject's Network.
	HorizonURL string
	Stat       *horizon.AssetStat
	// StatFetchedAt is when Horizon answered the /assets lookup.
	StatFetchedAt time.Time
	// StatLedger is the ledger sequence Horizon reported for the /assets query.
	StatLedger int64
	Issuer     *horizon.Account
	// IssuerFetchedAt is when Horizon answered the issuer /accounts lookup.
	IssuerFetchedAt time.Time
	// IssuerLedger is the ledger sequence Horizon reported for the /accounts query.
	IssuerLedger int64
	// IssuerMerged is set when the issuer account returned 404 from Horizon's
	// /accounts endpoint, indicating the account has been merged. The asset
	// record (Stat) may still exist. The capability check is undetermined in
	// this case because the second copy of flags is unavailable.
	IssuerMerged bool

	// SACAdmin is the administrator of the asset's Stellar Asset Contract, as a
	// G… or C… strkey, when it could be read (#356). It defaults to the issuer
	// when the SAC is first enabled and can be moved with the SAC's set_admin
	// (CAP-46-06). Once moved, the issuer flags no longer describe who can mint,
	// claw back or set_authorized through the contract.
	//
	// It is evidence only: nothing in the severity rules reads it. When it was
	// not read, SACAdmin is empty and SACAdminErr/SACAdminSkipped says why — the
	// two are distinct, because "the RPC failed" and "no RPC endpoint was
	// configured" are different facts from "the admin is the issuer".
	SACAdmin string
	// SACAddress is the SAC whose admin was read, so the statement can be
	// re-checked against a specific contract.
	SACAddress string
	// SACAdminURL attributes the admin read to the RPC endpoint or explorer page.
	SACAdminURL string
	// SACAdminErr records why the admin could not be read, verbatim.
	SACAdminErr string
	// SACAdminSkipped records that the lookup was not attempted at all (no RPC
	// endpoint configured for this network), which is not the same as a failed
	// fetch.
	SACAdminSkipped     string
	SACAdminFetchedAt   time.Time
	SACAdminAttemptedAt time.Time
	SACAdminLedger      int64

	// Toml is the issuer's stellar.toml if it resolved. TomlErr records why it
	// did not, and is reported verbatim rather than being smoothed over.
	// A resolved Doc carries its own FetchedAt; TomlAttemptedAt is when the
	// fetch was attempted, used for failure evidence where no Doc exists.
	// TomlRefused reports that TomlErr is a host-policy refusal rather than an
	// ordinary fetch failure, so a refusal can be recorded as one.
	Toml            *sep1.Doc
	TomlURL         string
	TomlErr         string
	TomlRefused     bool
	TomlAttemptedAt time.Time

	// TomlLinked is the result of following the per-currency TOML links the
	// resolved Doc delegates to, bounded by sep1.MaxLinkedDocuments and subject
	// to the same host policy as the main fetch. It is nil when there were no
	// links to follow, which is how "nothing was delegated" stays distinct
	// from "a linked document was read and did not match".
	TomlLinked *sep1.LinkedResolution

	// Directory and Blocked are the curated reputation signals. Each has an Err
	// field for the same reason TomlErr exists: a nil entry means "not listed"
	// only when the source actually answered. A nil entry with a non-empty Err
	// means the source was never reached, which is a different fact and must
	// not be allowed to render as the same one.
	//
	// The FetchedAt fields are when the source answered; the AttemptedAt fields
	// are when it was asked and did not. AttemptedAt is always set (the attempt
	// happened whether or not it succeeded), so failure evidence always has a
	// time to carry.
	Directory              *stellarexpert.DirectoryEntry
	DirectoryURL           string
	DirectoryErr           string
	DirectoryNotApplicable string
	DirectoryFetchedAt     time.Time
	DirectoryAttemptedAt   time.Time
	Blocked                *stellarexpert.BlockedDomain
	BlockedURL             string
	BlockedErr             string
	BlockedNotApplicable   string
	BlockedFetchedAt       time.Time
	BlockedAttemptedAt     time.Time
	// BlockedSkipped is set when the malicious-domain blocklist could not be
	// consulted at all, because there was no domain to key the lookup on: the
	// issuer advertises no home_domain. It is distinct from BlockedErr (the
	// lookup was attempted and failed) and from a nil Blocked with no error
	// (the lookup was made and found no entry). When set, Blocked is nil and
	// BlockedErr is empty.
	//
	// The distinction is load-bearing because a blocklist hit escalates
	// severity: a report that could not run the lookup must not read as one
	// that ran it and found nothing.
	BlockedSkipped string

	// ReputationSkipped records why public reputation providers do not apply.
	ReputationSkipped string

	// ExpertAsset is StellarExpert's asset-level metadata (supply, trustline
	// counters and the published rating) when it could be retrieved.
	// ExpertAssetErr records why it could not, and ExpertAssetURL attributes
	// either statement to the exact endpoint that made it. It is best-effort:
	// an outage leaves ExpertAsset nil with a non-empty Err, and the reputation
	// check records the failure as evidence. The values are descriptive source
	// data, never an Assay score, so they are not consulted by the severity
	// rules and their absence does not make a finding undetermined.
	//
	// FetchedAt is when the endpoint answered; AttemptedAt is when it was
	// asked, for failure evidence, which has no completion time to carry.
	ExpertAsset              *stellarexpert.Asset
	ExpertAssetURL           string
	ExpertAssetErr           string
	ExpertAssetNotApplicable string
	ExpertAssetFetchedAt     time.Time
	ExpertAssetAttemptedAt   time.Time

	// AssetLists are the SEP-0042 curated lists consulted for this asset, one
	// entry per configured list, in configuration order. Empty when no list is
	// configured — which is the default, because shipping a default list would
	// both hard-code someone's curation as authoritative and add evidence to
	// every report.
	//
	// They are kept as a slice rather than folded into one verdict because
	// each list is a different provider: presence on list A and absence from
	// list B are two statements by two sources, and merging them would assert a
	// determination neither made. A list that could not be read records Err and
	// carries no absence, so an unreachable source cannot render as silence.
	AssetLists []AssetListSignal

	// Holder is the account ID of a specific holder when per-trustline analysis
	// was requested. Empty when no holder was specified; the trustline check is
	// not run in that case and behavior is identical to a no-holder scan.
	//
	// When the caller supplied a muxed address (M…), Holder is the base G…
	// account the muxed address resolves to, because a muxed account has no
	// ledger entry of its own (SEP-23). HolderMuxed then carries the address the
	// caller actually asked about, so the report can state the resolution.
	Holder string
	// HolderMuxed is the original M… address a caller supplied as the holder,
	// when it was muxed. Empty for a plain G… holder. It is reported as
	// attributed evidence by the trustline check and never affects severity.
	HolderMuxed string
	// HolderMuxedID is the 64-bit multiplexing id decoded from HolderMuxed. It
	// is meaningful only when HolderMuxed is set.
	HolderMuxedID uint64
	// HolderTrustline is the holder's balance entry for this asset. Populated
	// when Holder is non-empty and the holder holds the asset.
	// HolderTrustlineErr records why it was not available.
	// HolderTrustline    *horizon.TrustlineBalance
	// HolderTrustlineErr records why it was not available.
	HolderTrustline    *horizon.TrustlineBalance
	HolderTrustlineErr string
	// HolderFetchedAt is when Horizon answered the holder /accounts lookup;
	// HolderAttemptedAt is when it was asked. The same success/failure split
	// as above: an absent trustline (a nil entry with no error) still has a
	// completion time — the source did answer, "not listed".
	HolderFetchedAt   time.Time
	HolderAttemptedAt time.Time
	// HolderLedger is the ledger sequence Horizon reported for the holder trustline query.
	HolderLedger int64

	// HolderContract marks a C… contract holder (issue #619). A contract
	// cannot hold a trustline: its balance of a classic asset is an entry in
	// the asset's Stellar Asset Contract storage, read over Stellar RPC rather
	// than Horizon. HolderTrustline then carries that entry's authorized and
	// clawback fields (IsAuthorizedToMaintainLiabilities is always false: a
	// SAC balance has no partial-freeze state), and the other Holder* fields
	// keep their meaning with RPC as the source.
	HolderContract bool
	// HolderSAC is the SAC address the contract holder's balance was read
	// from. Set only with HolderContract.
	HolderSAC string
	// HolderSourceURL is the RPC endpoint the contract holder's balance was
	// read through, cited as the evidence URL. Set only with HolderContract.
	HolderSourceURL string

	// ScannedAt is when the scan started. It is the report-level timestamp:
	// evidence carries the time of the source it came from, and the report
	// carries the time the subject assembly began.
	//
	// Clock source: scanner host wall clock (time.Now().UTC()).
	// Precision: nanoseconds in memory (time.Time), formatted as RFC 3339 in JSON.
	//
	// Because data sources are fetched sequentially over an outer context
	// timeout of up to 30 seconds, ScannedAt is an approximation across the
	// sequential fetch window; individual facts may have been retrieved up
	// to 30 seconds after ScannedAt. See docs/timestamps.md.
	ScannedAt time.Time
	// FetchedAt is a legacy alias for ScannedAt, retained for backwards
	// compatibility with earlier callers. It is populated with the same
	// scan start timestamp.
	FetchedAt time.Time
	// Network is the Stellar network every fact in this Subject was read
	// from, named by the full network passphrase. It is a scan-level fact
	// for the same reason ScannedAt is: individual checks cannot know it
	// (checks do no I/O), yet an attestation must commit to which ledger its
	// facts came from, because the same CODE-ISSUER can exist on two networks
	// with different flags (#41). An empty Network means the scan never
	// declared one — reports written before network binding keep hashing
	// exactly as they did, and preimage versioning handles the rest.
	Network horizon.Network
}

// AssetListSignal is one configured SEP-0042 list's result for the asset under
// scan, attributed to the list that published it: its own name, its own URL and
// its own retrieval time, never merged with another source's answer.
//
// It is evidence only. SEP-0042 states that "inclusion of any particular asset
// in a list should not be considered as endorsement or recommendation of any
// kind", so presence never moves severity in either direction — see
// docs/severity-model.md: severity is capability-only, and absence from a list
// is not an observation at all.
type AssetListSignal struct {
	// Name and Provider are the list's own self-description, and identify the
	// source in the report. Both are empty when the list could not be read, in
	// which case only URL identifies it.
	Name     string
	Provider string
	// URL is where the list was fetched from, so the reader can re-fetch
	// exactly what was read.
	URL string
	// Version and Network are recorded as published and are not checked
	// against the ledger.
	Version string
	Network string

	// Entry is the list's own entry for this asset, populated only when a match
	// was found in a list that was actually read.
	Entry *assetlist.Asset
	// Listed is meaningful only when Err is empty: a list that could not be
	// read gave no answer, and no answer must never render as absence.
	Listed bool

	// FetchedAt is when this list was retrieved — the time of the fetch, not
	// the time of the scan.
	FetchedAt time.Time
	// AttemptedAt is when the list was asked. Always set, so failure evidence
	// always has a time to carry.
	AttemptedAt time.Time
	// Err records why the list could not be read, verbatim. Empty means it was
	// read.
	Err string
}

// Network-inapplicable reputation source reasons on testnet (#743).
// StellarExpert's curated directory and domain blocklists cover mainnet assets,
// and its testnet asset directory has sparse or no ratings. Reporting these
// explicitly as not applicable separates a network property from a source outage
// so testnet scans are not forced into undetermined.
const (
	// TestnetDirectoryNotApplicable explains why stellar.expert/directory is
	// not applicable on testnet.
	TestnetDirectoryNotApplicable = "StellarExpert curated directory covers mainnet issuers only; not applicable on testnet"
	// TestnetBlockedNotApplicable explains why stellar.expert/blocked-domains
	// is not applicable on testnet.
	TestnetBlockedNotApplicable = "StellarExpert malicious-domain blocklist covers mainnet assets only; not applicable on testnet"
	// TestnetExpertAssetNotApplicable explains why stellar.expert/asset is
	// not applicable on testnet.
	TestnetExpertAssetNotApplicable = "StellarExpert testnet asset directory has sparse or no ratings; not applicable on testnet"
)

func (s *Subject) directoryNotApplicable() string {
	if s.DirectoryNotApplicable != "" {
		return s.DirectoryNotApplicable
	}
	if s.Network == horizon.TestNet && s.Directory == nil && s.DirectoryErr == "" {
		return TestnetDirectoryNotApplicable
	}
	return ""
}

func (s *Subject) blockedNotApplicable() string {
	if s.BlockedNotApplicable != "" {
		return s.BlockedNotApplicable
	}
	if s.Network == horizon.TestNet && s.Blocked == nil && s.BlockedErr == "" {
		return TestnetBlockedNotApplicable
	}
	return ""
}

func (s *Subject) expertAssetNotApplicable() string {
	if s.ExpertAssetNotApplicable != "" {
		return s.ExpertAssetNotApplicable
	}
	if s.Network == horizon.TestNet && s.ExpertAsset == nil && s.ExpertAssetErr == "" {
		return TestnetExpertAssetNotApplicable
	}
	return ""
}

// SourceOutcome is one data source consulted during a scan: its name, the URL
// that was requested, the outcome, and when it was attempted or answered.
type SourceOutcome struct {
	// Source is the stable identifier used elsewhere in the report
	// (e.g. "horizon", "stellar.toml", "stellar.expert/directory").
	Source string `json:"source"`
	// URL is the endpoint that was consulted (or would have been, for skipped).
	URL string `json:"url,omitempty"`
	// Outcome is one of: "answered", "not_listed", "failed", "skipped", "not_applicable".
	//   answered       – the source returned data for this asset.
	//   not_listed     – the source answered but had no entry for the asset.
	//   failed         – the fetch or parse failed; details are in Evidence.
	//   skipped        – the source was not consulted (e.g. no home_domain).
	//   not_applicable – the source does not apply to this network (e.g. mainnet-only
	//                    reputation sources on testnet); Reason explains why.
	Outcome string `json:"outcome"`
	// Reason explains why an optional source was skipped, failed, or is not
	// applicable on the scanned network.
	Reason string `json:"reason,omitempty"`
	// RetrievedAt is when the source answered or when the attempt was made
	// for a failed fetch. Zero for skipped or not_applicable sources.
	RetrievedAt CanonicalTime `json:"retrieved_at,omitempty"`
}

// DistributionAccounts summarises Horizon's per-authorization trustline holder
// counts on the /assets record (#766). Restricted is the sum of holders in
// partial freeze (authorized_to_maintain_liabilities) and full freeze
// (unauthorized).
type DistributionAccounts struct {
	Authorized                      int `json:"authorized"`
	AuthorizedToMaintainLiabilities int `json:"authorized_to_maintain_liabilities"`
	Unauthorized                    int `json:"unauthorized"`
	Restricted                      int `json:"restricted"`
}

// DistributionBalances summarises Horizon's per-authorization balance totals on
// the /assets record (#766), kept as the exact decimal strings Horizon returns.
type DistributionBalances struct {
	Authorized                      string `json:"authorized"`
	AuthorizedToMaintainLiabilities string `json:"authorized_to_maintain_liabilities"`
	Unauthorized                    string `json:"unauthorized"`
}

// Distribution reports the asset's trustline holder counts and balances across
// authorization states from Horizon's /assets record (#766). It is JSON-only
// report metadata outside the evidence_hash preimage and does not alter
// severity (whether restricted counts produce a finding is deferred until a
// severity rule is settled).
type Distribution struct {
	Accounts DistributionAccounts `json:"accounts"`
	Balances DistributionBalances `json:"balances"`
}

// ReportSchemaVersion is the current value Report.SchemaVersion marshals as
// (issue #44). Bump it on any breaking change to the report JSON shape; see
// the compatibility rule on the field.
const ReportSchemaVersion = 1

// HomeDomain returns the issuer's advertised home_domain, if any.
func (s *Subject) HomeDomain() string {
	if s.Issuer == nil {
		return ""
	}
	return s.Issuer.HomeDomain
}

// DomainVerified reports whether the issuer's advertised home_domain
// reciprocally claims this exact asset: the stellar.toml resolved and its
// CURRENCIES list names both this code and this issuer. It is the same test the
// sep1-domain check performs, exposed as a predicate so a check can say whether
// a domain-keyed claim rests on a verified or an unverified link. It does not
// establish that the domain's operator is who they appear to be; it establishes
// only that the domain published the claim.
func (s *Subject) DomainVerified() bool {
	if s.HomeDomain() == "" || s.Toml == nil {
		return false
	}
	return s.Toml.Claims(s.Asset.Code, s.Asset.Issuer)
}

func (s *Subject) statLedger() int64 {
	if s.StatLedger > 0 {
		return s.StatLedger
	}
	if s.Stat != nil && s.Stat.LatestLedger > 0 {
		return s.Stat.LatestLedger
	}
	return 0
}

func (s *Subject) issuerLedger() int64 {
	if s.IssuerLedger > 0 {
		return s.IssuerLedger
	}
	if s.Issuer != nil && s.Issuer.LatestLedger > 0 {
		return s.Issuer.LatestLedger
	}
	return 0
}

func (s *Subject) holderLedger() int64 {
	if s.HolderLedger > 0 {
		return s.HolderLedger
	}
	if s.HolderTrustline != nil && s.HolderTrustline.LatestLedger > 0 {
		return s.HolderTrustline.LatestLedger
	}
	return 0
}

// Check is a single mechanic classifier. Implementations are pure functions
// over the Subject and must not perform I/O.
type Check interface {
	// ID is the stable identifier used in reports and issue tracking.
	ID() string
	// Describe states what the check concludes, and what it does not.
	Describe() string
	// Inputs names the Subject fields the check reads, by their Go field name
	// (for example "Stat" or "Toml").
	//
	// It is a declaration, not a mechanism: Run can still read anything
	// reachable from the Subject. What it buys is auditability and a test.
	// Severity derives only from capability checks, and that property is easier
	// to keep when each check's inputs are explicit; the list also documents
	// which sources a check depends on, which is what decides undetermined
	// (#413). A test in this package (TestChecksDeclareTheirInputs) fails when
	// varying an undeclared field changes the check's finding, so the list
	// cannot quietly go stale.
	Inputs() []string
	// Run classifies the subject.
	Run(ctx context.Context, s *Subject) (Finding, error)
}

// Report is the aggregated result of running every check over one asset.
type Report struct {
	// SchemaVersion is the version of the report JSON shape (issue #44).
	// Consumers read it to know which shape they are parsing — the /api/v1 in
	// the URL is a route namespace, not a payload contract.
	//
	// Compatibility rule: ADDITIVE changes (a new optional field, a new enum
	// member consumers must already tolerate) do NOT bump this value.
	// REMOVALS, renames, type changes, and semantic changes to an existing
	// field DO bump it. The current value is 1.
	SchemaVersion int `json:"schema_version"`

	Asset Asset `json:"asset"`

	// Severity is the final level: the capability base, raised by any
	// reputation escalation.
	Severity Severity `json:"severity"`
	// Base is the capability-only severity before escalation. Base and
	// Severity differ only when a curated source flagged this issuer, which
	// makes every escalation visible and auditable.
	Base Severity `json:"base_severity"`
	// Escalated reports whether reputation raised the level.
	Escalated bool `json:"escalated"`

	// Accountability is reported alongside severity, never folded into it.
	Accountability Accountability `json:"accountability"`
	// AccountabilityReason classifies why the accountability verdict was
	// reached. It is report metadata, not part of the hashed evidence
	// preimage; see docs/contract-interface.md for the encoding decision.
	AccountabilityReason *AccountabilityReason `json:"accountability_reason,omitempty"`

	// State is the overall verdict state of the report:
	//   - "valid": a fresh, complete verdict.
	//   - "unknown": a check could not conclude (undetermined or unevaluated).
	//   - "stale": the verdict was complete when made, but is older than the
	//     freshness policy window.
	State State `json:"state"`

	// Stale reports whether this verdict is older than the policy window.
	// Kept distinct from Undetermined: a stale report was complete when made,
	// whereas an undetermined report was never complete.
	Stale bool `json:"stale"`

	// StaleReason explains why the report is considered stale, if set.
	StaleReason string `json:"stale_reason,omitempty"`

	// Undetermined reports that at least one check could not complete because
	// a source it depends on was unreachable, so this report is a partial answer.
	//
	// Severity is still whatever the checks that did complete established, and
	// it is never inflated to compensate — inventing a level would be its own
	// dishonesty. What this says is that the level may be too low, and that
	// nobody should read the absence of an escalation as evidence there is
	// nothing to escalate on.
	Undetermined bool `json:"undetermined"`
	// UndeterminedChecks names the checks that could not complete, so a
	// consumer can see which axis is missing rather than only that one is.
	UndeterminedChecks []string `json:"undetermined_checks"`
	// UndeterminedBySource reports, for each source, how many checks could not
	// complete because that source was unreachable. The keys are source names
	// such as "horizon", "stellar.expert/directory", and "stellar.expert/blocked-domains".
	// This distinguishes a source failing (unreachable) from a source being skipped
	// (e.g. home_domain empty, not attempted).
	UndeterminedBySource map[string]int `json:"undetermined_by_source,omitempty"`
	// UndeterminedRate is the undetermined rate for this report, expressed as
	// "numerator/denominator" where denominator is the total number of checks
	// run for this asset. When the sample is small (fewer than 20 scans), the
	// rate is reported with its sample size noted, never as a general claim.
	UndeterminedRate string `json:"undetermined_rate,omitempty"`

	// Network is the Stellar network the facts were read from, named by the
	// full network passphrase. It is bound into the evidence preimage from v3
	// on, so an attestation proves which ledger it describes; empty means the
	// scan predates network binding and the report keeps its earlier encoding.
	Network horizon.Network `json:"network,omitempty"`

	// CheckSet is the sorted IDs of the checks the engine that produced this
	// report actually ran. It is what makes a suppressed check — one removed
	// from the engine — distinguishable from a check that ran and found
	// nothing: without it, a report from a smaller engine is byte-identical to
	// one from the full engine whenever the removed check moved no other
	// field, and the resulting attestation hashes the same.
	//
	// It is committed to by evidence_hash under the v2 preimage encoding (see
	// internal/attest), so a verifier can name the check a report is missing
	// rather than report a generic mismatch. Reports written before
	// check-set binding carry no CheckSet and are read as "unknown", never as
	// "complete".
	CheckSet []string `json:"checks,omitempty"`
	// Checks is retained for the legacy evidence preimage encoding.
	Checks []string `json:"-"`

	// PartialCheckSet reports that the engine ran with a check set smaller than
	// the default under the explicit AllowPartialCheckSet option (issue #404).
	// Such reports are refused by attest.FromReport.
	PartialCheckSet bool `json:"partial_check_set,omitempty"`
	// AllowPartialCheckSet records that the partial check set was explicitly allowed.
	AllowPartialCheckSet bool `json:"allow_partial_check_set,omitempty"`

	// ScannerBound opts this report into the v4 preimage encoding, which
	// adds a `scanner` line naming the code that produced the report
	// (issue #40). scan.Scanner sets it on every report it produces (#271);
	// Engine.Run does not, so fixture-driven reports keep whatever encoding
	// their other bindings select. The identity itself is
	// attest.ScannerIdentity (the module version); the flag only decides
	// whether the hashed bytes name it. Serialized so a report document can
	// carry the fact that it was produced under identity binding.
	ScannerBound bool `json:"scanner_bound,omitempty"`

	// ScannerVersion names the build that produced this report (#764): the
	// release tag, or "dev+<commit>" for a development build. It is report
	// metadata outside the evidence preimage (like AccountabilityReason and
	// Sources), so adding it changes no existing evidence hash. A consumer
	// comparing two verdicts can tell whether the scanner changed between
	// them, which scanner_bound alone cannot say.
	ScannerVersion string `json:"scanner_version,omitempty"`

	// Distribution summarises Horizon's per-authorization trustline holder
	// counts and balances (#766), including maintain-liabilities-only and
	// unauthorized (frozen) trustlines. JSON-only metadata outside the
	// evidence preimage; absent when Horizon returned no asset stat record.
	Distribution *Distribution `json:"distribution,omitempty"`

	// Sources summarises each data source consulted during the scan: its URL,
	// outcome and retrieval time. It is JSON-only and outside the evidence
	// preimage (like RequestedURL and LatestLedger), so adding it does not
	// change the hash of any existing report. Its purpose is to let a
	// consumer answer "which source failed?" without parsing Evidence claims
	// in English — the first debugging step docs/debugging-a-verdict.md
	// currently asks the reader to perform by hand.
	//
	// Outcome values: "answered" (source returned data), "not_listed" (source
	// answered but the asset was not found), "failed" (fetch or parse error),
	// "skipped" (source was not consulted — e.g. blocklist needs home_domain).
	Sources []SourceOutcome `json:"sources,omitempty"`

	Mechanics     Mechanic                `json:"-"`
	MechanicNames []string                `json:"mechanics"`
	Findings      []Finding               `json:"findings"`
	Evidence      []Evidence              `json:"evidence"`
	ClockSkews    []clockskew.Observation `json:"clock_skews,omitempty"`

	// ObservationWindowStart is the start of the observation window for this report.
	ObservationWindowStart time.Time `json:"observation_window_start,omitempty"`
	// ObservationWindowEnd is the end of the observation window for this report.
	ObservationWindowEnd time.Time `json:"observation_window_end,omitempty"`
	// ScannedAt is when the scan run started (the Subject.ScannedAt timestamp).
	// It is the report-level timestamp.
	//
	// Clock source: scanner host wall clock (time.Now().UTC()).
	// Precision: nanoseconds in memory (time.Time), formatted as RFC 3339 in JSON.
	//
	// Because individual sources are fetched sequentially over an outer context
	// timeout of up to 30 seconds, ScannedAt is an approximation across the
	// sequential fetch window; individual Evidence items carry their own
	// RetrievedAt completion times. See docs/timestamps.md.
	ScannedAt CanonicalTime `json:"scanned_at"`
}

// Option configures an Engine.
type Option func(*Engine)

// AllowPartialCheckSet explicitly permits an engine to run with a check set
// smaller than the default or a subset of default checks (issue #404). Reports
// produced by such an engine will have PartialCheckSet set to true and will be
// refused by attest.FromReport.
func AllowPartialCheckSet() Option {
	return func(e *Engine) {
		e.AllowPartialCheckSet = true
	}
}

// WithChecks configures an Engine with specific checks.
func WithChecks(checks ...Check) Option {
	return func(e *Engine) {
		e.Checks = checks
	}
}

// Engine runs a set of checks over a Subject.
type Engine struct {
	Checks               []Check
	AllowPartialCheckSet bool
}

// defaultCheckIDs lists the stable IDs of the full default check set.
var defaultCheckIDs = []string{"capability", "mutability", "reputation", "sep1-domain"}

// IsPartialCheckSet reports whether the engine runs a check set smaller than
// the default or a subset of the default checks (issue #404).
func (e *Engine) IsPartialCheckSet() bool {
	if len(e.Checks) < len(defaultCheckIDs) {
		return true
	}
	have := make(map[string]bool, len(e.Checks))
	for _, c := range e.Checks {
		have[c.ID()] = true
	}
	for _, id := range defaultCheckIDs {
		if !have[id] {
			return true
		}
	}
	return false
}

// NewEngine returns an Engine. With no options, it uses the default check set.
func NewEngine(opts ...Option) *Engine {
	e := &Engine{Checks: []Check{
		CapabilityCheck{},
		MutabilityCheck{},
		DomainCheck{},
		ReputationCheck{},
	}}
	for _, opt := range opts {
		opt(e)
	}
	return e
}

// CheckIDs returns the stable IDs of the checks this engine runs, sorted so
// the set is comparable and hash-stable regardless of registration order.
//
// The engine's check set is part of what a report claims: a report says "these
// checks ran" as well as "here is what they found". Returning the set lets a
// verifier detect a check that was removed rather than one that found nothing.
func (e *Engine) CheckIDs() []string {
	ids := make([]string, 0, len(e.Checks))
	for _, c := range e.Checks {
		ids = append(ids, c.ID())
	}
	sort.Strings(ids)
	return ids
}

// Run executes every check and aggregates the results.
//
// Aggregation rules, which are the judgment model in code:
//
//   - Base severity is the maximum over non-escalation findings. That is pure
//     capability.
//   - Final severity is the maximum over all findings, so reputation can only
//     ever raise the level.
//   - Accountability is taken from whichever check establishes it and is not
//     permitted to influence either severity.
//
// Undetermined tracking:
//   - UndeterminedBySource records, for each source, how many checks could not
//     complete because that source was unreachable. This distinguishes a source
//     failing (e.g. StellarExpert unreachable) from a source being skipped
//     (e.g. home_domain empty, not attempted).
//   - UndeterminedRate is the undetermined rate expressed as "numerator/denominator"
//     where denominator is the total number of checks run for this asset.
//     When the sample is small (fewer than 20 scans), the rate is reported with
//     its sample size noted, never as a general claim.
//   - ObservationWindowStart/End records the start and end of the observation
//     window for the scan.
func (e *Engine) Run(ctx context.Context, s *Subject) (*Report, error) {
	scannedAt := s.ScannedAt
	if scannedAt.IsZero() && !s.FetchedAt.IsZero() {
		scannedAt = s.FetchedAt
	}
	rep := &Report{
		SchemaVersion:        ReportSchemaVersion,
		Asset:                s.Asset,
		Accountability:       AccountabilityUnknown,
		ScannedAt:            CanonicalTime(scannedAt),
		Network:              s.Network,
		CheckSet:             e.CheckIDs(),
		Findings:             []Finding{},
		Evidence:             []Evidence{},
		UndeterminedChecks:   []string{},
		UndeterminedBySource: make(map[string]int),
	}

	if e.IsPartialCheckSet() {
		if !e.AllowPartialCheckSet {
			return nil, fmt.Errorf("%w: engine check set is smaller than default without explicit AllowPartialCheckSet", ErrPartialCheckSet)
		}
		rep.PartialCheckSet = true
		rep.AllowPartialCheckSet = true
	}

	totalChecks := len(e.Checks)
	undeterminedCount := 0

	for _, c := range e.Checks {
		f, err := c.Run(ctx, s)
		if err != nil {
			return nil, fmt.Errorf("check %s: %w", c.ID(), err)
		}
		f.MechanicNames = f.Mechanics.Names()

		if f.Escalation {
			if f.Severity > rep.Severity {
				rep.Severity = f.Severity
			}
		} else if f.Severity > rep.Base {
			rep.Base = f.Severity
		}

		// A degraded check is recorded, never averaged away. One unreachable
		// source is enough to make the whole report partial, because a caller
		// cannot know which axis mattered for the asset in front of them.
		if f.Undetermined {
			rep.Undetermined = true
			rep.UndeterminedChecks = append(rep.UndeterminedChecks, f.Check)
			undeterminedCount++

			src := f.UndeterminedSource
			if src == "" {
				src = "unknown"
			}
			for _, s := range strings.Split(src, ",") {
				rep.UndeterminedBySource[strings.TrimSpace(s)]++
			}
		}

		if f.Accountability != nil {
			rep.Accountability = *f.Accountability
		}
		if f.AccountabilityReason != nil {
			rep.AccountabilityReason = f.AccountabilityReason
		}
		// The escalation invariant, enforced here rather than left as
		// convention: a finding marked Escalation may raise the level and set
		// non-capability bits (blocklisted), but must never set a capability
		// bit. The on-chain gate masks CapabilityMask out of this bitset and
		// trusts what it sees; an escalation finding carrying a capability bit
		// would make the report assert a power the issuer does not hold on the
		// ledger. Fail loudly instead of masking the bits away — silently
		// dropping them would hide exactly the bug this guard exists to catch.
		if f.Escalation && f.Mechanics&CapabilityMask != 0 {
			return nil, fmt.Errorf(
				"check %s: escalation finding sets capability bits %v; "+
					"escalation must never grant a capability the issuer does not hold",
				c.ID(), (f.Mechanics & CapabilityMask).Names())
		}
		rep.Mechanics |= f.Mechanics
		rep.Findings = append(rep.Findings, f)
		rep.Evidence = append(rep.Evidence, f.Evidence...)
	}

	// Calculate undetermined rate as "numerator/denominator".
	// denominator = total number of checks run (len(e.Checks)).
	// numerator = number of checks that were undetermined.
	if undeterminedCount > 0 && totalChecks > 0 {
		rep.UndeterminedRate = fmt.Sprintf("%d/%d", undeterminedCount, totalChecks)
	}

	// Set observation window: start from the scan start time, end at scanned at.
	rep.ObservationWindowStart = s.ScannedAt
	rep.ObservationWindowEnd = s.ScannedAt

	if rep.Base > rep.Severity {
		rep.Severity = rep.Base
	}
	rep.Escalated = rep.Severity > rep.Base
	rep.MechanicNames = rep.Mechanics.Names()

	if rep.Undetermined || rep.Base == Unevaluated || rep.Severity == Unevaluated {
		rep.State = StateUnknown
	} else {
		rep.State = StateValid
	}

	sort.SliceStable(rep.Findings, func(i, j int) bool {
		return rep.Findings[i].Severity > rep.Findings[j].Severity
	})
	sort.Strings(rep.CheckSet)
	rep.Distribution = distributionFromSubject(s)
	rep.Sources = sourcesFromSubject(s)
	return rep, nil
}

// distributionFromSubject projects Horizon's per-authorization holder counts
// and balance totals onto the report (#766). Nil when the Subject has no Stat
// record (for example a synthetic unit-test subject that never populated Stat).
func distributionFromSubject(s *Subject) *Distribution {
	if s == nil || s.Stat == nil {
		return nil
	}
	maint := s.Stat.Accounts.AuthorizedToMaintainLiabilities
	unauth := s.Stat.Accounts.Unauthorized
	return &Distribution{
		Accounts: DistributionAccounts{
			Authorized:                      s.Stat.Accounts.Authorized,
			AuthorizedToMaintainLiabilities: maint,
			Unauthorized:                    unauth,
			Restricted:                      maint + unauth,
		},
		Balances: DistributionBalances{
			Authorized:                      s.Stat.Balances.Authorized,
			AuthorizedToMaintainLiabilities: s.Stat.Balances.AuthorizedToMaintainLiabilities,
			Unauthorized:                    s.Stat.Balances.Unauthorized,
		},
	}
}

// sourcesFromSubject derives the per-source outcome summary from a Subject.
// It is called after all checks run and is JSON-only: its output is not part
// of any evidence preimage.
func sourcesFromSubject(s *Subject) []SourceOutcome {
	var out []SourceOutcome

	// Horizon — asset stat (URL not stored in Subject; see Evidence for the full endpoint)
	statOutcome := "failed"
	statAt := NewCanonicalTime(s.StatFetchedAt)
	if s.Stat != nil {
		statOutcome = "answered"
	}
	out = append(out, SourceOutcome{
		Source:      "horizon",
		Outcome:     statOutcome,
		RetrievedAt: statAt,
	})

	// Horizon — issuer account
	issuerOutcome := "failed"
	issuerAt := NewCanonicalTime(s.IssuerFetchedAt)
	if s.Issuer != nil {
		issuerOutcome = "answered"
	}
	out = append(out, SourceOutcome{
		Source:      "horizon/account",
		Outcome:     issuerOutcome,
		RetrievedAt: issuerAt,
	})

	// stellar.toml
	tomlOutcome := "failed"
	tomlAt := NewCanonicalTime(s.TomlAttemptedAt)
	if s.TomlErr == "" && s.Toml != nil {
		tomlOutcome = "answered"
		if !s.Toml.FetchedAt.IsZero() {
			tomlAt = NewCanonicalTime(s.Toml.FetchedAt)
		}
	}
	out = append(out, SourceOutcome{
		Source:      "stellar.toml",
		URL:         s.TomlURL,
		Outcome:     tomlOutcome,
		RetrievedAt: tomlAt,
	})

	if s.ReputationSkipped != "" {
		for _, source := range []string{"stellar.expert/directory", "stellar.expert/blocked-domains", "stellar.expert/asset"} {
			out = append(out, SourceOutcome{Source: source, Outcome: "skipped", Reason: s.ReputationSkipped})
		}
		return appendAdminSource(out, s)
	}

	// stellar.expert/directory
	if reason := s.directoryNotApplicable(); reason != "" {
		out = append(out, SourceOutcome{
			Source:  "stellar.expert/directory",
			URL:     s.DirectoryURL,
			Outcome: "not_applicable",
			Reason:  reason,
		})
	} else {
		dirOutcome := "failed"
		dirAt := NewCanonicalTime(s.DirectoryAttemptedAt)
		if s.DirectoryErr == "" {
			if s.Directory != nil {
				dirOutcome = "answered"
			} else {
				dirOutcome = "not_listed"
			}
			if !s.DirectoryFetchedAt.IsZero() {
				dirAt = NewCanonicalTime(s.DirectoryFetchedAt)
			}
		}
		out = append(out, SourceOutcome{
			Source:      "stellar.expert/directory",
			URL:         s.DirectoryURL,
			Outcome:     dirOutcome,
			RetrievedAt: dirAt,
		})
	}

	// stellar.expert/blocked-domains
	if reason := s.blockedNotApplicable(); reason != "" {
		out = append(out, SourceOutcome{
			Source:  "stellar.expert/blocked-domains",
			URL:     s.BlockedURL,
			Outcome: "not_applicable",
			Reason:  reason,
		})
	} else if s.BlockedSkipped != "" {
		out = append(out, SourceOutcome{
			Source:  "stellar.expert/blocked-domains",
			URL:     s.BlockedURL,
			Outcome: "skipped",
		})
	} else {
		blockedOutcome := "failed"
		blockedAt := NewCanonicalTime(s.BlockedAttemptedAt)
		if s.BlockedErr == "" {
			if s.Blocked != nil {
				blockedOutcome = "answered"
			} else {
				blockedOutcome = "not_listed"
			}
			if !s.BlockedFetchedAt.IsZero() {
				blockedAt = NewCanonicalTime(s.BlockedFetchedAt)
			}
		}
		out = append(out, SourceOutcome{
			Source:      "stellar.expert/blocked-domains",
			URL:         s.BlockedURL,
			Outcome:     blockedOutcome,
			RetrievedAt: blockedAt,
		})
	}

	// stellar.expert/asset (best-effort, omitted when not attempted on pubnet,
	// recorded explicitly when not applicable on this network)
	if reason := s.expertAssetNotApplicable(); reason != "" {
		out = append(out, SourceOutcome{
			Source:  "stellar.expert/asset",
			URL:     s.ExpertAssetURL,
			Outcome: "not_applicable",
			Reason:  reason,
		})
	} else if s.ExpertAssetURL != "" {
		expertOutcome := "failed"
		expertAt := NewCanonicalTime(s.ExpertAssetAttemptedAt)
		if s.ExpertAssetErr == "" && s.ExpertAsset != nil {
			expertOutcome = "answered"
			if !s.ExpertAssetFetchedAt.IsZero() {
				expertAt = NewCanonicalTime(s.ExpertAssetFetchedAt)
			}
		}
		out = append(out, SourceOutcome{
			Source:      "stellar.expert/asset",
			URL:         s.ExpertAssetURL,
			Outcome:     expertOutcome,
			RetrievedAt: expertAt,
		})
	}

	// SEP-0042 asset lists — one entry per configured list
	for _, al := range s.AssetLists {
		listOutcome := "failed"
		listAt := NewCanonicalTime(al.AttemptedAt)
		if al.Err == "" {
			if al.Listed {
				listOutcome = "answered"
			} else {
				listOutcome = "not_listed"
			}
			if !al.FetchedAt.IsZero() {
				listAt = NewCanonicalTime(al.FetchedAt)
			}
		}
		source := "asset-list"
		if al.Name != "" {
			source = "asset-list/" + al.Name
		}
		out = append(out, SourceOutcome{
			Source:      source,
			URL:         al.URL,
			Outcome:     listOutcome,
			RetrievedAt: listAt,
		})
	}

	return appendAdminSource(out, s)
}

func appendAdminSource(out []SourceOutcome, s *Subject) []SourceOutcome {
	// Admin reads are optional evidence. An absent endpoint is not a clean read.
	if s.SACAdminSkipped != "" || s.SACAdminErr != "" || s.SACAdmin != "" {
		admin := SourceOutcome{Source: "sac_admin", URL: s.SACAdminURL}
		switch {
		case s.SACAdminSkipped != "":
			admin.Outcome, admin.Reason = "skipped", s.SACAdminSkipped
		case s.SACAdminErr != "":
			admin.Outcome, admin.Reason = "failed", s.SACAdminErr
			admin.RetrievedAt = NewCanonicalTime(s.SACAdminAttemptedAt)
		default:
			admin.Outcome = "answered"
			admin.RetrievedAt = NewCanonicalTime(s.SACAdminFetchedAt)
		}
		out = append(out, admin)
	}
	return out
}
