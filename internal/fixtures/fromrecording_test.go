package fixtures

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/use-assay/assay/internal/eval"
	"github.com/use-assay/assay/internal/replay"
)

func TestConvertRecordingBuildsReviewRequiredSubject(t *testing.T) {
	src := filepath.Join("..", "mechanics", "testdata", "aqua-clear-verified")
	rec := t.TempDir()
	root := t.TempDir()

	files := []struct {
		name, url string
		status    int
	}{
		{"asset.json", "https://horizon.stellar.org/assets?asset_code=AQUA&asset_issuer=GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA", 200},
		{"account.json", "https://horizon.stellar.org/accounts/GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA", 200},
		{"stellar.toml", "https://aqua.network/.well-known/stellar.toml", 200},
		{"blocked.json", "https://api.stellar.expert/explorer/directory/blocked-domains/aqua.network", 200},
		{"directory.json", "https://api.stellar.expert/explorer/directory/GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA", 200},
	}
	manifest := replay.Manifest{Version: replay.ManifestVersion, RecordedAt: "2026-12-01T00:00:00Z"}
	for i, f := range files {
		body, err := os.ReadFile(filepath.Join(src, f.name))
		if err != nil {
			t.Fatal(err)
		}
		bodyName := "body-" + f.name
		if err := os.WriteFile(filepath.Join(rec, bodyName), body, 0o644); err != nil {
			t.Fatal(err)
		}
		manifest.Entries = append(manifest.Entries, replay.Entry{
			Method: "GET", URL: f.url, Status: f.status, Body: bodyName, RecordedAt: "2026-12-01T10:00:00Z",
		})
		_ = i
	}
	raw, _ := json.Marshal(manifest)
	if err := os.WriteFile(filepath.Join(rec, replay.ManifestName), raw, 0o644); err != nil {
		t.Fatal(err)
	}

	// Seed provenance and manifest so row generation is exercised.
	if err := os.WriteFile(filepath.Join(root, "PROVENANCE.md"), []byte("# Fixture provenance\n\n| file | source URL |\n| --- | --- |\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "manifest.json"), []byte(`{"schema_version":"1.0","subjects":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}

	if err := ConvertRecording(rec, "usdz-new", root); err != nil {
		t.Fatalf("ConvertRecording: %v", err)
	}
	subj, err := eval.LoadSubject(root, "usdz-new")
	if err != nil {
		t.Fatalf("LoadSubject on converted subject: %v", err)
	}
	if subj.Asset.Code != "AQUA" {
		t.Fatalf("converted asset code = %q, want AQUA", subj.Asset.Code)
	}
	metaRaw, err := os.ReadFile(filepath.Join(root, "usdz-new", "metadata.json"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(metaRaw), `"review": "required"`) {
		t.Fatalf("metadata does not mark review required: %s", metaRaw)
	}
	prov, _ := os.ReadFile(filepath.Join(root, "PROVENANCE.md"))
	if !strings.Contains(string(prov), "`usdz-new/asset.json`") || !strings.Contains(string(prov), "(captured 2026-12-01)") {
		t.Fatalf("provenance rows not generated:\n%s", prov)
	}
	man, _ := os.ReadFile(filepath.Join(root, "manifest.json"))
	if !strings.Contains(string(man), `"fixture": "usdz-new"`) {
		t.Fatalf("manifest subject not generated:\n%s", man)
	}

	if err := ConvertRecording(rec, "usdz-new", root); err == nil {
		t.Fatal("second conversion overwrote an existing subject")
	}
}
