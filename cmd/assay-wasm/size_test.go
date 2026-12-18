package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// sizeBaseline is size-baseline.json: the module's size when it was last
// recorded, the Go release it was recorded with, and the budget.
type sizeBaseline struct {
	Go               string `json:"go"`
	Build            string `json:"build"`
	RawBytes         int    `json:"raw_bytes"`
	GzipBytes        int    `json:"gzip_bytes"`
	BudgetGzipBytes  int    `json:"budget_gzip_bytes"`
	TolerancePercent int    `json:"tolerance_percent"`
}

// goRelease is the Go release a toolchain version belongs to, without its
// patch number: "go1.27.3" is "go1.27". The baseline records the release
// rather than the exact toolchain so it does not repeat go.mod's patch
// version (TestGoVersionSingleSource), and a patch update, which barely moves
// the module, does not turn the growth check off.
func goRelease(v string) string {
	parts := strings.SplitN(v, ".", 3)
	if len(parts) < 2 {
		return v
	}
	return parts[0] + "." + parts[1]
}

// buildFlags are the flags the module is shipped with; the baseline is only
// comparable to a build made the same way.
var buildFlags = []string{"build", "-trimpath", "-ldflags=-s -w"}

// TestModuleSizeWithinBaseline builds the WebAssembly module and compares its
// gzipped size, which is what a browser downloads, with size-baseline.json.
// It fails when the module exceeds the budget (3 MiB gzipped, #631) or grows
// beyond the recorded size by more than the tolerance; a deliberate change
// is recorded with UPDATE_WASM_SIZE_BASELINE=1. Building takes a while, so it
// runs only when asked: `make verifier-wasm-size`, or ASSAY_WASM_SIZE=1.
func TestModuleSizeWithinBaseline(t *testing.T) {
	record := os.Getenv("UPDATE_WASM_SIZE_BASELINE") == "1"
	if os.Getenv("ASSAY_WASM_SIZE") != "1" && !record {
		t.Skip("set ASSAY_WASM_SIZE=1 (or run make verifier-wasm-size) to build the module and check its size")
	}
	out := filepath.Join(t.TempDir(), "assay.wasm")
	cmd := exec.Command("go", append(buildFlags, "-o", out, ".")...)
	cmd.Env = append(os.Environ(), "GOOS=js", "GOARCH=wasm")
	if b, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, b)
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	var gz bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&gz, gzip.BestCompression)
	_, _ = zw.Write(raw)
	_ = zw.Close()
	got := sizeBaseline{
		Go:               goRelease(runtime.Version()),
		Build:            "GOOS=js GOARCH=wasm go build -trimpath -ldflags='-s -w' ./cmd/assay-wasm",
		RawBytes:         len(raw),
		GzipBytes:        gz.Len(),
		BudgetGzipBytes:  3 << 20,
		TolerancePercent: 10,
	}
	t.Logf("module: %d bytes, %d gzipped (%s)", got.RawBytes, got.GzipBytes, got.Go)

	if record {
		b, _ := json.MarshalIndent(got, "", "  ")
		if err := os.WriteFile("size-baseline.json", append(b, '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
		return
	}
	b, err := os.ReadFile("size-baseline.json")
	if err != nil {
		t.Fatal(err)
	}
	var base sizeBaseline
	if err := json.Unmarshal(b, &base); err != nil {
		t.Fatal(err)
	}
	if got.GzipBytes > base.BudgetGzipBytes {
		t.Fatalf("module is %d bytes gzipped, over the %d-byte budget", got.GzipBytes, base.BudgetGzipBytes)
	}
	if base.Go != got.Go {
		// Different toolchains produce different modules; the budget still
		// holds, but growth is only measured against a like-for-like build.
		t.Logf("baseline was recorded with %s, this is %s: checked against the budget only", base.Go, got.Go)
		return
	}
	limit := base.GzipBytes * (100 + base.TolerancePercent) / 100
	if got.GzipBytes > limit {
		t.Fatalf("module grew to %d bytes gzipped from a baseline of %d (limit %d at %d%%); "+
			"if the growth is intended, record it with UPDATE_WASM_SIZE_BASELINE=1 and say why in the PR",
			got.GzipBytes, base.GzipBytes, limit, base.TolerancePercent)
	}
}
