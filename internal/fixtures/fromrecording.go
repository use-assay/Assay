package fixtures

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/use-assay/assay/internal/eval"
	"github.com/use-assay/assay/internal/mechanics"
	"github.com/use-assay/assay/internal/replay"
)

// ConvertRecording turns a directory written by `assay scan -record` into a
// corpus subject laid out the way eval.LoadSubject expects. It refuses to
// overwrite an existing subject, marks metadata.json with review: "required",
// and generates PROVENANCE.md / manifest.json rows when those files exist.
func ConvertRecording(recordingDir, subject, root string) error {
	if strings.TrimSpace(subject) == "" {
		return fmt.Errorf("from-recording: subject name is required")
	}
	dest := filepath.Join(root, subject)
	if _, err := os.Stat(dest); err == nil {
		return fmt.Errorf("from-recording: subject %q already exists at %s; refusing to overwrite", subject, dest)
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("from-recording: stat %s: %w", dest, err)
	}

	raw, err := os.ReadFile(filepath.Join(recordingDir, replay.ManifestName))
	if err != nil {
		return fmt.Errorf("from-recording: read manifest: %w", err)
	}
	var manifest replay.Manifest
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return fmt.Errorf("from-recording: decode manifest: %w", err)
	}
	if manifest.Version != replay.ManifestVersion {
		return fmt.Errorf("from-recording: unsupported manifest version %d", manifest.Version)
	}

	if err := os.MkdirAll(dest, 0o755); err != nil {
		return fmt.Errorf("from-recording: create subject dir: %w", err)
	}
	var rows []recRow
	var assetEntry *replay.Entry
	for i := range manifest.Entries {
		e := &manifest.Entries[i]
		body, err := os.ReadFile(filepath.Join(recordingDir, e.Body))
		if err != nil {
			return fmt.Errorf("from-recording: read body for %s: %w", e.URL, err)
		}
		u, err := url.Parse(e.URL)
		if err != nil {
			continue
		}
		path := u.Path
		captured := e.RecordedAt
		if t, err := time.Parse(time.RFC3339, e.RecordedAt); err == nil {
			captured = t.UTC().Format("2006-01-02")
		}
		writeFile := func(name string, data []byte) error {
			if err := os.WriteFile(filepath.Join(dest, name), data, 0o644); err != nil {
				return fmt.Errorf("from-recording: write %s: %w", name, err)
			}
			rows = append(rows, recRow{File: subject + "/" + name, URL: e.URL, Captured: captured})
			return nil
		}
		switch {
		case strings.HasSuffix(path, "/assets") || path == "/assets":
			if e.Status == 200 {
				if err := writeFile("asset.json", normalizeJSON(body, nil)); err != nil {
					return err
				}
				assetEntry = e
			}
		case strings.Contains(path, "/accounts/"):
			switch e.Status {
			case 200:
				if err := writeFile("account.json", normalizeJSON(body, nil)); err != nil {
					return err
				}
			case 404:
				if err := writeFile("account.404", []byte("HTTP 404\n")); err != nil {
					return err
				}
			default:
				if err := writeFile("account.json.err", []byte(fmt.Sprintf("HTTP %d\n", e.Status))); err != nil {
					return err
				}
			}
		case strings.Contains(path, "/.well-known/stellar.toml"):
			if e.Status == 200 {
				if err := writeFile("stellar.toml", body); err != nil {
					return err
				}
			} else {
				if err := writeFile("stellar.toml.status", []byte(fmt.Sprintf("%d\n", e.Status))); err != nil {
					return err
				}
			}
		case strings.Contains(path, "/blocked-domains/"):
			if e.Status == 200 {
				if err := writeFile("blocked.json", normalizeJSON(body, nil)); err != nil {
					return err
				}
			} else {
				if err := writeFile("blocked.err", []byte(fmt.Sprintf("HTTP %d\n", e.Status))); err != nil {
					return err
				}
			}
		case strings.Contains(path, "/explorer/directory/"):
			if e.Status == 200 {
				if err := writeFile("directory.json", normalizeJSON(body, nil)); err != nil {
					return err
				}
			} else {
				if err := writeFile("directory.err", []byte(fmt.Sprintf("HTTP %d\n", e.Status))); err != nil {
					return err
				}
			}
		}
	}
	if assetEntry == nil {
		_ = os.RemoveAll(dest)
		return fmt.Errorf("from-recording: recording has no 200 /assets response, so no subject can be built")
	}

	subj, err := eval.LoadSubject(root, subject)
	if err != nil {
		return fmt.Errorf("from-recording: converted fixtures do not load: %w", err)
	}
	rep, err := mechanics.NewEngine().Run(context.Background(), subj)
	if err != nil {
		return fmt.Errorf("from-recording: run engine on converted subject: %w", err)
	}

	expectedChecks := map[string]any{}
	for _, f := range rep.Findings {
		if f.Undetermined {
			expectedChecks[f.Check] = map[string]any{"undetermined": true}
			continue
		}
		expectedChecks[f.Check] = map[string]any{
			"severity":   f.Severity.String(),
			"escalation": f.Escalation,
			"mechanics":  f.MechanicNames,
		}
	}
	files := make([]map[string]string, 0, len(rows))
	for _, row := range rows {
		files = append(files, map[string]string{
			"file":     strings.TrimPrefix(row.File, subject+"/"),
			"url":      row.URL,
			"captured": row.Captured,
		})
	}
	metadata := map[string]any{
		"schema_version": 1,
		"subject":        subject,
		"why":            "Converted from a scan -record capture; review the fixtures and labels before adding to the corpus.",
		"review":         "required",
		"files":          files,
		"expected": map[string]any{
			"state":          "valid",
			"base":           rep.Base.String(),
			"severity":       rep.Severity.String(),
			"escalated":      rep.Escalated,
			"undetermined":   rep.Undetermined,
			"accountability": string(rep.Accountability),
			"checks":         expectedChecks,
		},
	}
	mb, err := json.MarshalIndent(metadata, "", "  ")
	if err != nil {
		return fmt.Errorf("from-recording: encode metadata.json: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dest, "metadata.json"), append(mb, '\n'), 0o644); err != nil {
		return fmt.Errorf("from-recording: write metadata.json: %w", err)
	}

	if err := appendProvenance(root, rows); err != nil {
		return err
	}
	assetID := ""
	var assetStat struct {
		AssetCode   string `json:"asset_code"`
		AssetIssuer string `json:"asset_issuer"`
	}
	if b, rerr := os.ReadFile(filepath.Join(dest, "asset.json")); rerr == nil {
		if json.Unmarshal(b, &assetStat) == nil && assetStat.AssetCode != "" {
			assetID = assetStat.AssetCode + "-" + assetStat.AssetIssuer
		}
	}
	if err := appendManifestSubject(root, subject, assetID, rep, rows, assetEntry.RecordedAt); err != nil {
		return err
	}
	return nil
}

type recRow struct{ File, URL, Captured string }

func appendProvenance(root string, rows []recRow) error {
	path := filepath.Join(root, "PROVENANCE.md")
	var b strings.Builder
	if raw, err := os.ReadFile(path); err == nil {
		b.Write(raw)
		if len(raw) > 0 && raw[len(raw)-1] != '\n' {
			b.WriteByte('\n')
		}
	} else if os.IsNotExist(err) {
		b.WriteString("# Fixture provenance\n\n| file | source URL |\n| --- | --- |\n")
	} else {
		return fmt.Errorf("from-recording: read PROVENANCE.md: %w", err)
	}
	for _, r := range rows {
		fmt.Fprintf(&b, "| `%s` | %s (captured %s) |\n", r.File, r.URL, r.Captured)
	}
	if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
		return fmt.Errorf("from-recording: write PROVENANCE.md: %w", err)
	}
	return nil
}

func appendManifestSubject(root, subject, assetID string, rep *mechanics.Report, rows []recRow, recordedAt string) error {
	path := filepath.Join(root, "manifest.json")
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("from-recording: read manifest.json: %w", err)
	}
	var manifest map[string]any
	if err := json.Unmarshal(raw, &manifest); err != nil {
		return fmt.Errorf("from-recording: decode manifest.json: %w", err)
	}
	subjects, _ := manifest["subjects"].([]any)
	for _, existing := range subjects {
		if m, ok := existing.(map[string]any); ok && m["fixture"] == subject {
			return fmt.Errorf("from-recording: manifest.json already lists subject %q", subject)
		}
	}
	urls := make([]string, 0, len(rows))
	captureDate := recordedAt
	if len(rows) > 0 {
		captureDate = rows[0].Captured
	}
	for _, r := range rows {
		urls = append(urls, r.URL)
	}
	entry := map[string]any{
		"fixture":        subject,
		"asset":          assetID,
		"label":          "unreviewed",
		"base_severity":  rep.Base.String(),
		"severity":       rep.Severity.String(),
		"escalated":      rep.Escalated,
		"accountability": string(rep.Accountability),
		"mechanics":      rep.MechanicNames,
		"capture_date":   captureDate,
		"source_urls":    urls,
	}
	manifest["subjects"] = append(subjects, entry)
	out, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return fmt.Errorf("from-recording: encode manifest.json: %w", err)
	}
	if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
		return fmt.Errorf("from-recording: write manifest.json: %w", err)
	}
	return nil
}
