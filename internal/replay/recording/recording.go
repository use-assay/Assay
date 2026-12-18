// Package recording defines the on-disk index of a replay recording
// directory, without the HTTP round-trippers that write and serve it.
//
// It lives apart from package replay so the offline bundle writer and
// verifier can read a recording's index without linking net/http, which keeps
// the WebAssembly build of the verifier (cmd/assay-wasm) free of it. Package
// replay re-exports every name here, so replay.Manifest and
// recording.Manifest are the same type.
package recording

// ManifestVersion is the on-disk format version. A reader that does not
// recognize the version refuses rather than guessing: a mis-decoded response
// is a silently wrong scan.
const ManifestVersion = 1

// ManifestName is the manifest's fixed filename inside a recording directory.
const ManifestName = "manifest.json"

// Entry is one recorded request/response pair.
//
// Only what a replay needs to answer identically is stored: method, URL,
// status, content type and the exact response body bytes. Request and
// response headers beyond the content type are not stored — no fetcher in
// Assay reads them, and keeping the recording minimal keeps it reviewable.
type Entry struct {
	Method      string `json:"method"`
	URL         string `json:"url"`
	Status      int    `json:"status"`
	ContentType string `json:"content_type,omitempty"`
	Body        string `json:"body"`
	RecordedAt  string `json:"recorded_at"`
}

// Manifest is the index of a recording directory.
type Manifest struct {
	Version    int     `json:"version"`
	RecordedAt string  `json:"recorded_at"`
	Entries    []Entry `json:"entries"`
}
