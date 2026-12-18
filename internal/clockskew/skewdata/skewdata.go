// Package skewdata holds the clock-skew observation type a report carries,
// without the HTTP transport that records it.
//
// It lives apart from package clockskew so code that only reads a report —
// the mechanics engine, the offline bundle verifier, and the WebAssembly build
// of that verifier (cmd/assay-wasm) — does not link net/http. Package
// clockskew re-exports the type as an alias.
package skewdata

// Observation describes one upstream Date header beyond the skew threshold.
// Times use Assay's canonical UTC, whole-second representation.
type Observation struct {
	Source           string `json:"source"`
	URL              string `json:"url"`
	ServerTime       string `json:"server_time"`
	ObservedAt       string `json:"observed_at"`
	SkewSeconds      int64  `json:"skew_seconds"`
	ThresholdSeconds int64  `json:"threshold_seconds"`
}
