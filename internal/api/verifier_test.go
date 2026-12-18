package api_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/use-assay/assay/internal/api"
	"github.com/use-assay/assay/internal/bundle"
)

// A real module is built by make verifier-wasm; the server only needs bytes
// that start with the WebAssembly magic number.
var fakeModule = &api.VerifierModule{WASM: []byte("\x00asm\x01\x00\x00\x00"), WasmExec: []byte("globalThis.Go = class {};\n")}

func TestVerifyPageHasItsOwnPolicy(t *testing.T) {
	h := newHistoryServer().Handler()
	rec := get(t, h, "/verify")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /verify: %d", rec.Code)
	}
	if got := rec.Header().Get("Content-Security-Policy"); got != api.VerifyCSP {
		t.Fatalf("CSP %q, want VerifyCSP", got)
	}
	if !strings.Contains(api.VerifyCSP, "'wasm-unsafe-eval'") || strings.Contains(api.VerifyCSP, "'unsafe-eval'") ||
		strings.Contains(api.VerifyCSP, "'unsafe-inline'") {
		t.Fatalf("VerifyCSP must allow wasm-unsafe-eval and nothing broader: %s", api.VerifyCSP)
	}
	if !strings.Contains(api.VerifyCSP, "form-action 'none'") {
		t.Fatal("nothing on the verify page is submitted; form-action must be 'none'")
	}
	// wasm-unsafe-eval is allowed only where the verifier runs.
	for _, path := range []string{"/", "/api/v1/meta", "/healthz", api.VerifierPath + "assay.wasm"} {
		if csp := get(t, h, path).Header().Get("Content-Security-Policy"); strings.Contains(csp, "wasm") {
			t.Errorf("%s carries a policy allowing WebAssembly: %s", path, csp)
		}
	}
}

func TestVerifierModuleIsServedFromItsVersionedPath(t *testing.T) {
	srv := newHistoryServer()
	h := srv.Handler()

	// Not configured: a 404 the page explains, not a crash or an empty 200.
	if rec := get(t, h, api.VerifierPath+api.VerifierWASMName); rec.Code != http.StatusNotFound {
		t.Fatalf("unconfigured module: %d, want 404", rec.Code)
	}

	srv.Verifier = fakeModule
	rec := get(t, h, api.VerifierPath+api.VerifierWASMName)
	if rec.Code != http.StatusOK || rec.Header().Get("Content-Type") != "application/wasm" {
		t.Fatalf("module: %d %q (WebAssembly.instantiateStreaming requires application/wasm)", rec.Code, rec.Header().Get("Content-Type"))
	}
	if rec.Body.String() != string(fakeModule.WASM) {
		t.Fatal("module body differs from the loaded module")
	}
	etag := rec.Header().Get("ETag")
	if etag == "" || rec.Header().Get("Cache-Control") != "no-cache" {
		t.Fatalf("module must revalidate by ETag: etag %q cache-control %q", etag, rec.Header().Get("Cache-Control"))
	}
	req := httptest.NewRequest(http.MethodGet, api.VerifierPath+api.VerifierWASMName, nil)
	req.Header.Set("If-None-Match", etag)
	cond := httptest.NewRecorder()
	h.ServeHTTP(cond, req)
	if cond.Code != http.StatusNotModified {
		t.Fatalf("unchanged module: %d, want 304", cond.Code)
	}

	loader := get(t, h, api.VerifierPath+api.VerifierWasmExecName)
	if loader.Code != http.StatusOK || !strings.HasPrefix(loader.Header().Get("Content-Type"), "text/javascript") {
		t.Fatalf("loader: %d %q", loader.Code, loader.Header().Get("Content-Type"))
	}
}

// The path's version is the bundle format the module reads: a format change
// must move the module, so a cached old one is never asked to judge a bundle
// it cannot read.
func TestVerifierPathTracksBundleFormat(t *testing.T) {
	if want := fmt.Sprintf("/verifier/v%d/", bundle.FormatVersion); api.VerifierPath != want {
		t.Fatalf("VerifierPath %q, bundle format %d wants %q", api.VerifierPath, bundle.FormatVersion, want)
	}
	routes := strings.Join(api.Routes, "\n")
	for _, name := range []string{api.VerifierWASMName, api.VerifierWasmExecName} {
		if !strings.Contains(routes, "GET "+api.VerifierPath+name) {
			t.Errorf("Routes does not serve %s%s", api.VerifierPath, name)
		}
	}
	page := readUIFile(t, "verify.html")
	if !strings.Contains(page, `const MODULE_URL = '`+api.VerifierPath+api.VerifierWASMName+`'`) ||
		!strings.Contains(page, `<script src="`+api.VerifierPath+api.VerifierWasmExecName+`"></script>`) {
		t.Fatal("ui/verify.html does not load the module from VerifierPath")
	}
	if !strings.Contains(page, fmt.Sprintf("const EXPECTED_BUNDLE_FORMAT = %d;", bundle.FormatVersion)) {
		t.Fatal("ui/verify.html expects a different bundle format than this build writes")
	}
}

// The verify page is held to the scanner UI's rules: text is inserted with
// textContent only, there is exactly one inline script and style (pinned by
// the CSP), the only external script is the same-origin loader, and the
// bundle is never sent anywhere — there is no form and no request but the
// module fetch.
func TestVerifyPageIsSafeAndLocal(t *testing.T) {
	page := readUIFile(t, "verify.html")
	for _, sink := range []string{"innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "eval(", "new Function"} {
		if strings.Contains(page, sink) {
			t.Errorf("ui/verify.html uses %s", sink)
		}
	}
	if strings.Contains(page, "<form") {
		t.Error("ui/verify.html has a form; the bundle must never be submitted")
	}
	srcs := regexp.MustCompile(`<script src="([^"]+)"`).FindAllStringSubmatch(page, -1)
	if len(srcs) != 1 || srcs[0][1] != api.VerifierPath+api.VerifierWasmExecName {
		t.Errorf("external scripts %v, want only the same-origin Go loader", srcs)
	}
	fetches := regexp.MustCompile(`fetch\(([^)]*)\)`).FindAllStringSubmatch(page, -1)
	if len(fetches) != 1 || fetches[0][1] != "MODULE_URL" {
		t.Errorf("fetch calls %v, want only the module fetch", fetches)
	}
}

func TestLoadVerifierModule(t *testing.T) {
	dir := t.TempDir()
	if _, err := api.LoadVerifierModule(dir); err == nil {
		t.Fatal("an empty directory loaded")
	}
	if err := os.WriteFile(filepath.Join(dir, api.VerifierWASMName), []byte("<html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := api.LoadVerifierModule(dir); err == nil || !strings.Contains(err.Error(), "not a WebAssembly module") {
		t.Fatalf("a non-wasm module loaded: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, api.VerifierWASMName), fakeModule.WASM, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := api.LoadVerifierModule(dir); err == nil || !strings.Contains(err.Error(), "wasm_exec.js") {
		t.Fatalf("a module without its loader loaded: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, api.VerifierWasmExecName), fakeModule.WasmExec, 0o644); err != nil {
		t.Fatal(err)
	}
	if m, err := api.LoadVerifierModule(dir); err != nil || string(m.WASM) != string(fakeModule.WASM) {
		t.Fatalf("LoadVerifierModule: %v", err)
	}
}

func readUIFile(t *testing.T, name string) string {
	t.Helper()
	src, err := os.ReadFile(filepath.Join("ui", name))
	if err != nil {
		t.Fatalf("read ui/%s: %v", name, err)
	}
	return string(src)
}
