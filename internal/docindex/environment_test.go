package docindex

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// envName matches an ASSAY_* variable as Go code spells it: a string literal.
var envName = regexp.MustCompile(`"(ASSAY_[A-Z0-9_]+)"`)

// assayEnvReads returns every ASSAY_* name quoted in Go source under the
// given repo-relative directories.
func assayEnvReads(t *testing.T, root string, dirs ...string) map[string]string {
	t.Helper()
	found := map[string]string{}
	for _, dir := range dirs {
		err := filepath.WalkDir(filepath.Join(root, dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil {
				return err
			}
			if d.IsDir() {
				// This package's own tests quote made-up names as fixtures.
				if d.Name() == "docindex" {
					return filepath.SkipDir
				}
				return nil
			}
			if !strings.HasSuffix(path, ".go") {
				return nil
			}
			src, err := os.ReadFile(path)
			if err != nil {
				return fmt.Errorf("read %s: %w", path, err)
			}
			for _, m := range envName.FindAllStringSubmatch(string(src), -1) {
				if _, ok := found[m[1]]; !ok {
					rel, _ := filepath.Rel(root, path)
					found[m[1]] = filepath.ToSlash(rel)
				}
			}
			return nil
		})
		if err != nil {
			t.Fatalf("walk %s: %v", dir, err)
		}
	}
	return found
}

// undocumented lists the names that do not appear as `NAME` in doc.
func undocumented(names map[string]string, doc string) []string {
	var missing []string
	for name := range names {
		if !strings.Contains(doc, "`"+name+"`") {
			missing = append(missing, name)
		}
	}
	sort.Strings(missing)
	return missing
}

// TestEveryEnvVarDocumented fails when Go code reads an ASSAY_* variable
// that docs/environment.md does not list (#790).
func TestEveryEnvVarDocumented(t *testing.T) {
	root := repoRoot(t)
	doc, err := os.ReadFile(filepath.Join(root, "docs", "environment.md"))
	if err != nil {
		t.Fatalf("read docs/environment.md: %v", err)
	}
	reads := assayEnvReads(t, root, "cmd", "internal", "scripts")
	if len(reads) < 10 {
		t.Fatalf("found only %d ASSAY_* names; the scan is broken", len(reads))
	}
	for _, name := range undocumented(reads, string(doc)) {
		t.Errorf("%s is read in %s but missing from docs/environment.md", name, reads[name])
	}
}

// TestUndocumentedCatchesNewVariable proves the check fails for a new name.
func TestUndocumentedCatchesNewVariable(t *testing.T) {
	doc := "| `ASSAY_HORIZON_URL` | ... |"
	got := undocumented(map[string]string{"ASSAY_HORIZON_URL": "a.go", "ASSAY_NEW_THING": "b.go"}, doc)
	if len(got) != 1 || got[0] != "ASSAY_NEW_THING" {
		t.Fatalf("undocumented = %v, want [ASSAY_NEW_THING]", got)
	}
	// A bare mention without code formatting does not count as documented.
	if got := undocumented(map[string]string{"ASSAY_X": "c.go"}, "ASSAY_X is mentioned"); len(got) != 1 {
		t.Fatalf("plain-text mention should not document a variable, got %v", got)
	}
}

// TestEnvPageExplainsNetworkAmbiguity pins the ASSAY_NETWORK callout.
func TestEnvPageExplainsNetworkAmbiguity(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join(repoRoot(t), "docs", "environment.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(doc), "## `ASSAY_NETWORK` means two different things") {
		t.Fatal("docs/environment.md must call out ASSAY_NETWORK's two meanings")
	}
}
