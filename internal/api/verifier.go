package api

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// The in-browser bundle verifier (#631): GET /verify serves a page that loads
// the WebAssembly build of `assay verify -bundle` (cmd/assay-wasm) from a
// versioned path and runs it on a file the user picks. The bundle is read by
// the browser and never sent to this server.

// VerifierPath is where the module and its Go loader are served. The version
// is the bundle format the module reads (bundle.FormatVersion), so a future
// format gets a new path and a cached old module can never be asked to judge
// a bundle it does not understand. TestVerifierPathTracksBundleFormat holds
// the two together.
const VerifierPath = "/verifier/v1/"

const (
	// VerifyScriptSHA256 pins the single inline <script> of ui/verify.html,
	// as UIScriptSHA256 pins index.html's. Recompute it when the page
	// changes; init refuses to start on a mismatch.
	VerifyScriptSHA256 = "ImV2AJDwmrLk4mgG2bmwAmhIpym6edkeaId7L7mm+Zs="
	// VerifyStyleSHA256 pins the single inline <style> of ui/verify.html, as
	// UIStyleSHA256 pins index.html's. Recompute it when the page changes;
	// init refuses to start on a mismatch.
	VerifyStyleSHA256 = "3t0PApkTxQ1OoWjEzzn853lJ6wMAE3anV7PifE4MPxA="
)

// VerifyCSP is the policy for GET /verify, and the only policy that allows
// 'wasm-unsafe-eval': compiling WebAssembly needs it, and only this page runs
// any. Scripts are this page's pinned inline script and same-origin files (the
// Go loader); connect-src 'self' is the module fetch; form-action 'none'
// because nothing on the page is ever submitted. The scanner UI keeps UICSP,
// which allows neither.
const VerifyCSP = "default-src 'none'; script-src 'self' 'wasm-unsafe-eval' 'sha256-" + VerifyScriptSHA256 +
	"'; style-src 'sha256-" + VerifyStyleSHA256 + "'; connect-src 'self'; img-src 'self'; base-uri 'none'; " +
	"form-action 'none'; frame-ancestors 'none'"

// verifyLoaderTag is the only external script ui/verify.html may load.
const verifyLoaderTag = `<script src="` + VerifierPath + VerifierWasmExecName + `"></script>`

func init() {
	b, err := uiFS.ReadFile("ui/verify.html")
	if err != nil {
		panic("api: embedded verify page unavailable: " + err.Error())
	}
	// The page has one external script, the same-origin Go loader; it is
	// removed before the inline blocks are counted, so any other script tag,
	// inline or external, still fails the exactly-one rule.
	page := strings.Replace(string(b), verifyLoaderTag, "", 1)
	scriptH, styleH, err := ExtractInlineHashes(page)
	if err != nil {
		panic("api: verify page: " + err.Error())
	}
	if scriptH != VerifyScriptSHA256 || styleH != VerifyStyleSHA256 {
		panic(fmt.Sprintf("api: ui/verify.html inline hashes do not match policy: script got %s want %s; style got %s want %s",
			scriptH, VerifyScriptSHA256, styleH, VerifyStyleSHA256))
	}
}

// VerifierModule is the built verifier: the module and the Go toolchain's
// loader it was built with (they must match, so they are served together).
type VerifierModule struct {
	WASM     []byte
	WasmExec []byte
	loaded   time.Time
}

// Verifier file names, as `make verifier-wasm` writes them.
const (
	VerifierWASMName     = "assay.wasm"
	VerifierWasmExecName = "wasm_exec.js"
)

// LoadVerifierModule reads assay.wasm and wasm_exec.js from dir. Both must be
// present: a module without its loader, or the reverse, cannot run.
func LoadVerifierModule(dir string) (*VerifierModule, error) {
	wasm, err := os.ReadFile(filepath.Join(dir, VerifierWASMName))
	if err != nil {
		return nil, fmt.Errorf("verifier: %w (build it with `make verifier-wasm`)", err)
	}
	if !bytes.HasPrefix(wasm, []byte("\x00asm")) {
		return nil, fmt.Errorf("verifier: %s is not a WebAssembly module", filepath.Join(dir, VerifierWASMName))
	}
	loader, err := os.ReadFile(filepath.Join(dir, VerifierWasmExecName))
	if err != nil {
		return nil, fmt.Errorf("verifier: %w (copy it from $(go env GOROOT)/lib/wasm/)", err)
	}
	return &VerifierModule{WASM: wasm, WasmExec: loader, loaded: time.Now()}, nil
}

func (s *Server) handleVerifyPage(w http.ResponseWriter, _ *http.Request) {
	b, err := uiFS.ReadFile("ui/verify.html")
	if err != nil {
		http.Error(w, "verify page unavailable", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Content-Security-Policy", VerifyCSP)
	w.Header().Set("Cache-Control", "no-cache")
	_, _ = w.Write(b)
}

func (s *Server) handleVerifierWASM(w http.ResponseWriter, r *http.Request) {
	s.serveVerifierFile(w, r, "application/wasm", func(m *VerifierModule) []byte { return m.WASM })
}

func (s *Server) handleVerifierLoader(w http.ResponseWriter, r *http.Request) {
	s.serveVerifierFile(w, r, "text/javascript; charset=utf-8", func(m *VerifierModule) []byte { return m.WasmExec })
}

// serveVerifierFile serves one verifier file with a content-hash ETag and
// revalidation on every use, so a rebuilt module is picked up at once and an
// unchanged one costs a 304. Without a configured module it is a 404 the page
// explains.
func (s *Server) serveVerifierFile(w http.ResponseWriter, r *http.Request, contentType string, pick func(*VerifierModule) []byte) {
	if s.Verifier == nil {
		writeJSON(w, http.StatusNotFound, apiErr(codeNotFound,
			"this server does not serve the bundle verifier; start assay serve with -verifier-dir"))
		return
	}
	b := pick(s.Verifier)
	sum := sha256.Sum256(b)
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("ETag", `"`+hex.EncodeToString(sum[:16])+`"`)
	http.ServeContent(w, r, "", s.Verifier.loaded, bytes.NewReader(b))
}
