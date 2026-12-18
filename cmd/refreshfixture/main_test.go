package main

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/use-assay/assay/internal/fixtures"
)

type fakeRefresher struct {
	result *fixtures.Result
	err    error
}

func (f *fakeRefresher) Refresh(context.Context, string, string, bool) (*fixtures.Result, error) {
	return f.result, f.err
}

func TestRunMissingSubject(t *testing.T) {
	var stdout, stderr bytes.Buffer
	code := run(nil, &stdout, &stderr, &fakeRefresher{})
	if code != 2 {
		t.Fatalf("exit = %d, want 2", code)
	}
	if !bytes.Contains(stderr.Bytes(), []byte("-subject")) {
		t.Fatalf("missing usage: %s", stderr.String())
	}
}

func TestRunDryRunWritesNothing(t *testing.T) {
	r := &fakeRefresher{result: &fixtures.Result{Changed: []fixtures.Change{
		{File: "demo/asset.json", Old: []byte("old"), New: []byte("new")},
	}}}
	var stdout, stderr bytes.Buffer
	code := run([]string{"-subject", "demo", "-dry-run"}, &stdout, &stderr, r)
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, stderr.String())
	}
	if !bytes.Contains(stdout.Bytes(), []byte("would change")) {
		t.Fatalf("dry-run output: %s", stdout.String())
	}
}

func TestRunRefresherError(t *testing.T) {
	r := &fakeRefresher{err: errors.New("source unavailable")}
	var stdout, stderr bytes.Buffer
	code := run([]string{"-subject", "demo"}, &stdout, &stderr, r)
	if code != 1 {
		t.Fatalf("exit = %d, want 1", code)
	}
	if !bytes.Contains(stderr.Bytes(), []byte("source unavailable")) {
		t.Fatalf("missing error: %s", stderr.String())
	}
}

func TestRunDryRunWritesNothingWithHTTPSource(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"asset_code":"TEST","changed":true}`))
	}))
	t.Cleanup(srv.Close)

	root := t.TempDir()
	subjectDir := filepath.Join(root, "demo")
	if err := os.MkdirAll(subjectDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subjectDir, "asset.json"), []byte(`{"asset_code":"TEST","changed":false}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	provenance := "# Fixture provenance\n\n| file | source URL |\n| --- | --- |\n| `demo/asset.json` | " + srv.URL + "/asset |\n"
	if err := os.WriteFile(filepath.Join(root, "PROVENANCE.md"), []byte(provenance), 0o644); err != nil {
		t.Fatal(err)
	}
	manifest := `{"subjects":[{"fixture":"demo","capture_date":"2026-01-01"}]}`
	if err := os.WriteFile(filepath.Join(root, "manifest.json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}

	r := &fixtures.Refresher{Client: srv.Client(), Now: func() time.Time {
		return time.Date(2026, 2, 2, 0, 0, 0, 0, time.UTC)
	}}
	var stdout, stderr bytes.Buffer
	code := run([]string{"-subject", "demo", "-root", root, "-dry-run"}, &stdout, &stderr, r)
	if code != 0 {
		t.Fatalf("exit = %d, stderr=%s", code, stderr.String())
	}
	got, err := os.ReadFile(filepath.Join(subjectDir, "asset.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(got), "changed\":true") {
		t.Fatal("dry-run wrote the HTTP source change")
	}
	if !strings.Contains(stdout.String(), "would change") {
		t.Fatalf("dry-run output missing diff: %s", stdout.String())
	}
}

// fixtureRoot lays out a minimal subject that eval.LoadSubject can load: an
// asset and issuer account with no home_domain, so no stellar.toml is needed.
func fixtureRoot(t *testing.T, clawback bool) string {
	t.Helper()
	root := t.TempDir()
	subject := filepath.Join(root, "demo")
	if err := os.MkdirAll(subject, 0o755); err != nil {
		t.Fatal(err)
	}
	flags := `{"auth_required":false,"auth_revocable":false,"auth_immutable":false,"auth_clawback_enabled":` + boolStr(clawback) + `}`
	asset := `{"asset_type":"credit_alphanum4","asset_code":"DEMO","asset_issuer":"GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA","flags":` + flags + `}`
	account := `{"account_id":"GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA","home_domain":"","flags":` + flags + `}`
	if err := os.WriteFile(filepath.Join(subject, "asset.json"), []byte(asset), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(subject, "account.json"), []byte(account), 0o644); err != nil {
		t.Fatal(err)
	}
	prov := "# Fixture provenance\n\n| file | source URL |\n| --- | --- |\n| `demo/asset.json` | https://example.test/asset |\n"
	if err := os.WriteFile(filepath.Join(root, "PROVENANCE.md"), []byte(prov), 0o644); err != nil {
		t.Fatal(err)
	}
	manifest := `{"subjects":[{"fixture":"demo","capture_date":"2026-01-01"}]}`
	if err := os.WriteFile(filepath.Join(root, "manifest.json"), []byte(manifest), 0o644); err != nil {
		t.Fatal(err)
	}
	return root
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

func TestCheckVerdictChangeSame(t *testing.T) {
	root := fixtureRoot(t, false)
	asset, err := os.ReadFile(filepath.Join(root, "demo", "asset.json"))
	if err != nil {
		t.Fatal(err)
	}
	oldV, newV, err := checkVerdictChange(context.Background(), root, "demo", []fixtures.Change{
		{File: "demo/asset.json", Old: asset, New: asset},
	})
	if err != nil {
		t.Fatalf("checkVerdictChange: %v", err)
	}
	if oldV == "" || oldV != newV {
		t.Fatalf("verdicts = %q -> %q, want same non-empty verdict", oldV, newV)
	}
}

func TestCheckVerdictChangeChanged(t *testing.T) {
	root := fixtureRoot(t, false)
	asset, err := os.ReadFile(filepath.Join(root, "demo", "asset.json"))
	if err != nil {
		t.Fatal(err)
	}
	changed := []byte(strings.Replace(string(asset), `"auth_clawback_enabled":false`, `"auth_clawback_enabled":true`, 1))
	oldV, newV, err := checkVerdictChange(context.Background(), root, "demo", []fixtures.Change{
		{File: "demo/asset.json", Old: asset, New: changed},
	})
	if err != nil {
		t.Fatalf("checkVerdictChange: %v", err)
	}
	if oldV == newV {
		t.Fatalf("verdict did not change after enabling clawback: %q -> %q", oldV, newV)
	}
	// The original fixture on disk must be untouched by the check.
	onDisk, err := os.ReadFile(filepath.Join(root, "demo", "asset.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(onDisk) != string(asset) {
		t.Fatal("checkVerdictChange modified the fixture on disk")
	}
}

func TestCheckVerdictChangeMissingSubject(t *testing.T) {
	root := fixtureRoot(t, false)
	if _, _, err := checkVerdictChange(context.Background(), root, "missing", nil); err == nil {
		t.Fatal("expected an error for a subject that cannot be loaded")
	}
}

func TestCopyDirNestedAndExistingTarget(t *testing.T) {
	src := t.TempDir()
	if err := os.MkdirAll(filepath.Join(src, "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "top.txt"), []byte("top"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(src, "a", "b", "deep.txt"), []byte("deep"), 0o644); err != nil {
		t.Fatal(err)
	}

	dst := t.TempDir()
	// Pre-existing target file and directory must be overwritten cleanly.
	if err := os.MkdirAll(filepath.Join(dst, "a", "b"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dst, "top.txt"), []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := copyDir(src, dst); err != nil {
		t.Fatalf("copyDir: %v", err)
	}
	for rel, want := range map[string]string{
		"top.txt":      "top",
		"a/b/deep.txt": "deep",
	} {
		got, err := os.ReadFile(filepath.Join(dst, filepath.FromSlash(rel)))
		if err != nil {
			t.Fatalf("read %s: %v", rel, err)
		}
		if string(got) != want {
			t.Errorf("%s = %q, want %q", rel, got, want)
		}
	}
}

func TestAnnotateVerdictChange(t *testing.T) {
	root := fixtureRoot(t, false)
	if err := annotateVerdictChange(root, "demo", "clear", "high"); err != nil {
		t.Fatalf("annotateVerdictChange: %v", err)
	}
	prov, err := os.ReadFile(filepath.Join(root, "PROVENANCE.md"))
	if err != nil {
		t.Fatal(err)
	}
	want := "`demo` verdict changed clear → high on refresh"
	if !strings.Contains(string(prov), want) {
		t.Fatalf("provenance missing %q:\n%s", want, prov)
	}
}

type fakeApplier struct {
	result  *fixtures.Result
	applied []fixtures.Change
}

func (f *fakeApplier) Refresh(context.Context, string, string, bool) (*fixtures.Result, error) {
	return f.result, nil
}

func (f *fakeApplier) Apply(_ string, _ string, changes []fixtures.Change) error {
	f.applied = append(f.applied, changes...)
	return nil
}

func TestRunRefusesUnexpectedVerdictChange(t *testing.T) {
	root := fixtureRoot(t, false)
	asset, err := os.ReadFile(filepath.Join(root, "demo", "asset.json"))
	if err != nil {
		t.Fatal(err)
	}
	changed := []byte(strings.Replace(string(asset), `"auth_clawback_enabled":false`, `"auth_clawback_enabled":true`, 1))
	r := &fakeApplier{result: &fixtures.Result{Changed: []fixtures.Change{
		{File: "demo/asset.json", Old: asset, New: changed},
	}}}

	var stdout, stderr bytes.Buffer
	code := run([]string{"-subject", "demo", "-root", root}, &stdout, &stderr, r)
	if code != 1 {
		t.Fatalf("exit = %d, want 1; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	if len(r.applied) != 0 {
		t.Fatalf("Apply was called despite a refused verdict change: %+v", r.applied)
	}
	if !strings.Contains(stderr.String(), "-accept-verdict-change") {
		t.Fatalf("stderr does not explain how to accept: %s", stderr.String())
	}
	onDisk, err := os.ReadFile(filepath.Join(root, "demo", "asset.json"))
	if err != nil {
		t.Fatal(err)
	}
	if string(onDisk) != string(asset) {
		t.Fatal("refused refresh modified the fixture on disk")
	}
}

func TestRunAcceptsVerdictChangeAndAnnotates(t *testing.T) {
	root := fixtureRoot(t, false)
	asset, err := os.ReadFile(filepath.Join(root, "demo", "asset.json"))
	if err != nil {
		t.Fatal(err)
	}
	changed := []byte(strings.Replace(string(asset), `"auth_clawback_enabled":false`, `"auth_clawback_enabled":true`, 1))
	r := &fakeApplier{result: &fixtures.Result{Changed: []fixtures.Change{
		{File: "demo/asset.json", Old: asset, New: changed},
	}}}

	var stdout, stderr bytes.Buffer
	code := run([]string{"-subject", "demo", "-root", root, "-accept-verdict-change"}, &stdout, &stderr, r)
	if code != 0 {
		t.Fatalf("exit = %d, want 0; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	if len(r.applied) != 1 {
		t.Fatalf("Apply called with %d changes, want 1", len(r.applied))
	}
	prov, err := os.ReadFile(filepath.Join(root, "PROVENANCE.md"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(prov), "verdict changed") {
		t.Fatalf("accepted verdict change was not recorded in PROVENANCE.md:\n%s", prov)
	}
}

func TestRunAppliesWithoutVerdictChange(t *testing.T) {
	root := fixtureRoot(t, false)
	asset, err := os.ReadFile(filepath.Join(root, "demo", "asset.json"))
	if err != nil {
		t.Fatal(err)
	}
	// A change that does not move the verdict: reformat the same JSON.
	reformatted := []byte(strings.Replace(string(asset), `,"`, `, "`, 1))
	r := &fakeApplier{result: &fixtures.Result{Changed: []fixtures.Change{
		{File: "demo/asset.json", Old: asset, New: reformatted},
	}}}

	var stdout, stderr bytes.Buffer
	code := run([]string{"-subject", "demo", "-root", root}, &stdout, &stderr, r)
	if code != 0 {
		t.Fatalf("exit = %d, want 0; stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	if len(r.applied) != 1 {
		t.Fatalf("Apply called with %d changes, want 1", len(r.applied))
	}
	prov, err := os.ReadFile(filepath.Join(root, "PROVENANCE.md"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(prov), "verdict changed") {
		t.Fatalf("unchanged verdict was annotated:\n%s", prov)
	}
}
