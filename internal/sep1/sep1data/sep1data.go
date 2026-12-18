// Package sep1data holds the parsed stellar.toml types Assay reasons about,
// without the fetcher that retrieves them.
//
// They live apart from package sep1 so code that only reads a parsed document
// — the mechanics engine, the offline bundle verifier, and the WebAssembly
// build of that verifier (cmd/assay-wasm) — does not link net/http. Package
// sep1 re-exports every name here as an alias, so sep1.Doc and sep1data.Doc
// are the same type and no existing caller changes.
package sep1data

import (
	"strings"
	"time"
)

// MaxLinkedDocuments bounds how many per-currency TOML links Assay follows for
// a single issuer stellar.toml. SEP-0001 allows a CURRENCIES entry to carry
// `toml="https://DOMAIN/.well-known/CURRENCY.toml"` as its only field, and a
// hostile or merely large issuer can publish thousands of them. The scanner is
// a network client, so the number of follow-up fetches one issuer can make it
// perform has to be finite and small. When the bound is hit the answer is left
// unresolved rather than refuted, because the documents past this point were
// never read.
const MaxLinkedDocuments = 8

// Currency is one [[CURRENCIES]] entry.
type Currency struct {
	Code   string `toml:"code"`
	Issuer string `toml:"issuer"`
	Name   string `toml:"name"`
	Status string `toml:"status"`
	// Toml is set when the entry links to another stellar.toml. SEP-0001 does
	// not require such an entry to be link-only: it may also carry a code and
	// issuer, and both fields are then meaningful.
	Toml string `toml:"toml"`
}

// Documentation is the toml's [DOCUMENTATION] table: where SEP-0001 puts the
// organisation's own description of itself. Assay reads only the two fields a
// report attributes — ORG_NAME and ORG_URL — and reads them exactly as
// published.
type Documentation struct {
	// OrgName is the name the organisation gives itself (ORG_NAME).
	OrgName string `toml:"ORG_NAME"`
	// OrgURL is where it points readers for more about itself (ORG_URL). It is
	// deliberately not validated as a URL: this is a relay of the document's
	// own words, not a fetch target, and Assay never dereferences it.
	OrgURL string `toml:"ORG_URL"`
}

// Doc is the subset of stellar.toml that Assay reads.
type Doc struct {
	Currencies []Currency `toml:"CURRENCIES"`
	// Documentation is the [DOCUMENTATION] table, which is where SEP-0001
	// defines the organisation fields (ORG_NAME / ORG_URL) — not the document
	// root. They are parsed so the domain check can relay them as attributed
	// evidence — the report should say who claims to be behind an asset, and
	// that claim is the toml's, not Assay's — and for no other purpose. Both
	// fields are issuer-controlled free text, quoted and escaped downstream
	// like every other issuer-controlled string, and never interpreted by
	// Assay; each is empty when the document does not declare it.
	Documentation Documentation `toml:"DOCUMENTATION"`
	// NetworkPassphrase is the network the document declares itself published
	// for (NETWORK_PASSPHRASE), read verbatim. SEP-0001 lists it as a
	// recommended root key: a document is written for exactly one network, and
	// the passphrase is how it says which.
	//
	// It is parsed so the domain check can contradict it when it disagrees with
	// the network the scan actually read from — a pubnet asset whose toml
	// declares the testnet passphrase is a misconfiguration or an
	// impersonation attempt, and either is worth surfacing (#370). Empty when
	// the document does not declare the key, and an absence is never a
	// mismatch: the field is optional, so silence claims nothing. Nothing
	// interprets the value beyond that comparison.
	NetworkPassphrase string `toml:"NETWORK_PASSPHRASE"`
	// URL is the location the document was actually fetched from, after
	// redirects. It can differ from the requested URL.
	URL string `toml:"-"`
	// FetchedAt records when this document was retrieved.
	FetchedAt time.Time `toml:"-"`
}

// matches reports whether this entry declares the given asset inline.
//
// It is the single implementation of the matching rule so that "an entry that
// matches" means exactly the same thing to Claims and to LinkedCurrencies:
// code AND issuer, never code alone. If the two ever disagreed, an entry could
// be counted as an unresolved link at the same time as it satisfies Claims,
// and the domain check would hedge on an asset it had already verified.
func (c Currency) matches(code, issuer string) bool {
	return strings.EqualFold(c.Code, code) && strings.EqualFold(c.Issuer, issuer)
}

// Claims reports whether the document declares the given asset, matching on
// both code and issuer. Matching on code alone would let any domain claim any
// asset code, which is the exact failure this check exists to prevent.
func (d *Doc) Claims(code, issuer string) bool {
	if d == nil {
		return false
	}
	for _, c := range d.Currencies {
		if c.matches(code, issuer) {
			return true
		}
	}
	return false
}

// Status returns the status field of the currency entry that declares the
// given asset inline, or the empty string when the asset is not declared
// inline or its entry sets no status.
//
// It matches on both code and issuer, the same rule Claims applies, for the
// same reason: a status is a statement about one asset, and matching on code
// alone would let any domain attach a status to any asset code — the exact
// impersonation the round trip exists to prevent. SEP-0001 allows more than
// one entry to name the same code and issuer, so the first matching entry
// wins, mirroring Claims' first-match semantics.
//
// The value is returned exactly as published. Assay relays it as an
// attributed claim and never interprets it: an issuer may write any string,
// and "dead" from an issuer is a fact about what that issuer says, not a
// determination Assay makes.
func (d *Doc) Status(code, issuer string) string {
	if d == nil {
		return ""
	}
	for _, c := range d.Currencies {
		if c.matches(code, issuer) {
			return c.Status
		}
	}
	return ""
}

// LinkedCurrencies counts entries that delegate to a separate per-currency
// TOML file — entries carrying a `toml` link — and that do not themselves
// already declare this asset inline.
//
// SEP-0001 lets a currency entry carry
// `toml="https://DOMAIN/.well-known/CURRENCY.toml"`, and does not require that
// link to be the entry's only field: one entry may carry the link alongside a
// code and issuer. What matters here is not the shape of the entry but whether
// the link is a claim Assay has not read: an entry that already matches inline
// is a claim we did see and needs no hedge, while an entry that does not match
// inline may be pointing at a document that does claim the asset. Because
// Assay does not follow those links yet, a non-zero count is the difference
// between "this domain did not claim the asset" and "this domain may have
// claimed it in a document we did not read". Those must never be reported the
// same way, so the count must not depend on the entry happening to also carry
// a code.
func (d *Doc) LinkedCurrencies(code, issuer string) int {
	if d == nil {
		return 0
	}
	n := 0
	for _, c := range d.Currencies {
		if c.Toml == "" {
			continue
		}
		// Already claimed inline: the link cannot make this asset any more
		// claimed than it already is, so it is not an unresolved delegation.
		if c.matches(code, issuer) {
			continue
		}
		n++
	}
	return n
}

// LinkedDoc is the outcome of following one per-currency TOML link.
type LinkedDoc struct {
	// URL is the link that was followed.
	URL string
	// Doc is the parsed document, when the link resolved.
	Doc *Doc
	// Err records why the link did not resolve, verbatim. It is empty on
	// success.
	Err string
	// Refused reports that Err is a host-policy refusal rather than an
	// ordinary fetch failure. It is the programmatic form of the distinction
	// HostRefusedError carries.
	Refused bool
}

// LinkedResolution is the outcome of following the per-currency TOML links in
// a stellar.toml. A nil resolution means links were not followed at all, which
// is deliberately distinct from an empty one.
type LinkedResolution struct {
	// Attempted is how many links were followed.
	Attempted int
	// Deferred is how many links were left unfollowed because
	// MaxLinkedDocuments was reached.
	Deferred int
	// Claimed reports that a followed document names the asset.
	Claimed bool
	// ClaimedURL is the URL of the document that claimed the asset, when
	// Claimed is set.
	ClaimedURL string
	// Docs records each followed document and its outcome, in link order.
	Docs []LinkedDoc
}
