package main_test

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// TestGoVersionSingleSource enforces that go.mod is the only place the Go
// patch version is written. CI derives its matrix from go.mod and every other
// job reads go-version-file; a literal version repeated elsewhere would drift
// silently and could leave CI testing a different toolchain than users build
// with (#778).
func TestGoVersionSingleSource(t *testing.T) {
	repoRoot := getRepoRoot(t)

	goMod, err := os.ReadFile(filepath.Join(repoRoot, "go.mod"))
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	versionRE := regexp.MustCompile(`(?m)^go\s+([0-9]+\.[0-9]+\.[0-9]+)\s*$`)
	m := versionRE.FindSubmatch(goMod)
	if m == nil {
		t.Fatal("go.mod has no `go MAJOR.MINOR.PATCH` directive")
	}
	version := string(m[1])

	err = filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", ".freebuff", "node_modules", "target":
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(repoRoot, path)
		if err != nil {
			return fmt.Errorf("rel %s: %w", path, err)
		}
		rel = filepath.ToSlash(rel)
		if rel == "go.mod" {
			return nil
		}
		b, err := os.ReadFile(path)
		if err != nil {
			return fmt.Errorf("read %s: %w", rel, err)
		}
		if strings.Contains(string(b), version) {
			t.Errorf("%s repeats the Go patch version %q from go.mod; derive it instead", rel, version)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk repository: %v", err)
	}

	ci, err := os.ReadFile(filepath.Join(repoRoot, ".github", "workflows", "ci.yml"))
	if err != nil {
		t.Fatalf("read ci.yml: %v", err)
	}
	ciText := string(ci)
	if !strings.Contains(ciText, "go-version-file: go.mod") {
		t.Error("ci.yml no longer pins jobs with `go-version-file: go.mod`")
	}
	if !strings.Contains(ciText, "fromJSON(needs.go-versions.outputs.matrix)") {
		t.Error("ci.yml does not derive the attest-reproducibility matrix from go.mod via scripts/go-version.sh")
	}
	literal := regexp.MustCompile(`(?m)^\s*go-version:\s*["']?[0-9]`)
	if literal.MatchString(ciText) {
		t.Error("ci.yml writes a literal go-version; use go-version-file: go.mod or the derived matrix")
	}
}
