// Package listdata holds the SEP-0042 asset-list entry type Assay reasons
// about, without the client that fetches lists.
//
// It lives apart from package assetlist so code that only reads an entry —
// the mechanics engine, the offline bundle verifier, and the WebAssembly build
// of that verifier (cmd/assay-wasm) — does not link net/http. Package
// assetlist re-exports the type as an alias, so assetlist.Asset and
// listdata.Asset are the same type and no existing caller changes.
package listdata

// Asset is one entry of a list's "assets" array.
//
// The JSON names are the SEP-0042 schema's, verified against the published
// StellarExpert Top 50 list: code, issuer, contract, name, org, domain, icon,
// decimals, comment. Do not rename them to something tidier — a list is
// external data and these are the fields its publisher wrote.
//
// A conforming entry carries either a Soroban `contract` address or the classic
// `code`+`issuer` pair, and may carry both. Fields absent from an entry are the
// empty string (or nil Decimals), which is a property of the list, not an error.
type Asset struct {
	// Contract is the asset's Soroban contract address (StrKey), when the list
	// publishes one. For a classic asset this is its Stellar Asset Contract.
	Contract string `json:"contract"`
	// Code and Issuer identify a classic asset.
	Code   string `json:"code"`
	Issuer string `json:"issuer"`
	// Name and Org are the list's own labels for the asset and its issuer.
	Name string `json:"name"`
	Org  string `json:"org"`
	// Domain is the FQDN the list says hosts the asset's stellar.toml.
	Domain string `json:"domain"`
	// Icon is an HTTPS URL or an IPFS hash.
	Icon string `json:"icon"`
	// Decimals is a pointer because 0 is a meaningful value ("no decimals to
	// display") and must stay distinguishable from "the list did not say".
	Decimals *int `json:"decimals"`
	// Comment is the list provider's free-text note. It is carried through for
	// display and is never parsed for judgment: treating prose as a verdict
	// would be re-deriving a consumed signal, which is the one thing this
	// project does not do with someone else's curation.
	Comment string `json:"comment"`
}
