package main

import (
	"bytes"
	"encoding/json"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/use-assay/assay/internal/sbom"
)

// TestSBOMOfTheAssayBinary builds the real scanner and checks what #782 asks
// the release SBOM to show: the toml dependency and the Go toolchain version.
func TestSBOMOfTheAssayBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("builds cmd/assay")
	}
	bin := filepath.Join(t.TempDir(), "assay")
	build := exec.Command("go", "build", "-trimpath", "-o", bin, "github.com/use-assay/assay/cmd/assay")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("go build: %v\n%s", err, out)
	}
	want, err := exec.Command("go", "version", bin).Output()
	if err != nil {
		t.Fatal(err)
	}
	toolchain := strings.Fields(string(want))[1] // "<bin>: goN.N.N"

	var stdout, stderr bytes.Buffer
	if code := run([]string{bin}, &stdout, &stderr); code != 0 {
		t.Fatalf("exit %d: %s", code, stderr.String())
	}
	var doc sbom.Document
	if err := json.Unmarshal(stdout.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	found := map[string]sbom.Component{}
	for _, c := range doc.Components {
		found[c.Name] = c
	}
	if c, ok := found["github.com/BurntSushi/toml"]; !ok || c.Version == "" {
		t.Errorf("toml is not listed with a version: %+v", doc.Components)
	}
	if c := found[sbom.StdlibName]; "go"+c.Version != toolchain {
		t.Errorf("stdlib version %q, binary was built with %s", c.Version, toolchain)
	}
}

func TestUsage(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run(nil, &stdout, &stderr); code != 2 || !strings.Contains(stderr.String(), "usage") {
		t.Errorf("no args: exit %d, %q", code, stderr.String())
	}
	stderr.Reset()
	if code := run([]string{"main.go"}, &stdout, &stderr); code != 1 || !strings.Contains(stderr.String(), "main.go") {
		t.Errorf("not a binary: exit %d, %q", code, stderr.String())
	}
	if stdout.Len() != 0 {
		t.Errorf("wrote to stdout on error: %q", stdout.String())
	}
}
