// Package expertdata holds the StellarExpert record types Assay reasons about,
// without the client that fetches them.
//
// They live apart from package stellarexpert so code that only reads a record
// — the mechanics engine, the offline bundle verifier, and the WebAssembly
// build of that verifier (cmd/assay-wasm) — does not link net/http. Package
// stellarexpert re-exports every name here as an alias, so the types are
// identical and no existing caller changes.
package expertdata

// DirectoryEntry is a curated entry from StellarExpert's address directory,
// the data set standardized by SEP-0037.
type DirectoryEntry struct {
	Address string   `json:"address"`
	Name    string   `json:"name"`
	Domain  string   `json:"domain"`
	Tags    []string `json:"tags"`
}

// HasTag reports whether the entry carries the given tag.
func (e *DirectoryEntry) HasTag(tag string) bool {
	if e == nil {
		return false
	}
	for _, t := range e.Tags {
		if t == tag {
			return true
		}
	}
	return false
}

// BlockedDomain is the response from the blocked-domains lookup.
type BlockedDomain struct {
	Domain  string `json:"domain"`
	Blocked bool   `json:"blocked"`
}

// Asset is the asset-level metadata published by StellarExpert. These values
// are descriptive source data and are not an Assay score.
type Asset struct {
	Asset      string          `json:"asset"`
	Code       string          `json:"code"`
	Issuer     string          `json:"issuer"`
	Supply     string          `json:"supply"`
	Trustlines TrustlineCounts `json:"trustlines"`
	Rating     AssetRating     `json:"rating"`
}

// TrustlineCounts are the counters returned by the public asset endpoint.
type TrustlineCounts struct {
	Total      int `json:"total"`
	Authorized int `json:"authorized"`
	Funded     int `json:"funded"`
}

// AssetRating is StellarExpert's component rating data.
type AssetRating struct {
	Age        int `json:"age"`
	Activity   int `json:"activity"`
	Trustlines int `json:"trustlines"`
	Liquidity  int `json:"liquidity"`
	Volume7d   int `json:"volume7d"`
	Interop    int `json:"interop"`
	// Average is fractional on some assets (0.3 on a freshly issued one), and
	// decoding it as an integer would fail the whole response.
	Average float64 `json:"average"`
}
