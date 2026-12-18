package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/use-assay/assay/internal/attest"
	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/mechanics"
)

func TestScanFromNDJSONOrderAndExitPrecedence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "assets.txt")
	content := "# comment\n\nUSDC-" + cliIssuer + "\nAQUA-" + cliIssuer + "\nnot-an-asset\nDOGE-" + cliIssuer + "\n"
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	d := commandDeps{
		stdout: &out,
		stderr: &errOut,
		scan: func(_ context.Context, a mechanics.Asset) (*mechanics.Report, error) {
			switch a.Code {
			case "USDC":
				time.Sleep(20 * time.Millisecond)
				return &mechanics.Report{Asset: a}, nil
			case "AQUA":
				return nil, fmt.Errorf("reputation: %w", attest.ErrUndetermined)
			case "DOGE":
				return nil, fmt.Errorf("lookup: %w", horizon.ErrNotFound)
			}
			return &mechanics.Report{Asset: a}, nil
		},
		scanner: newScanner,
		serve:   func([]string, *slog.Logger) error { return nil },
	}

	err := runWith([]string{"scan", "-from", path, "-parallel", "3"}, d)
	var exitErr *commandExitError
	if !errors.As(err, &exitErr) || exitErr.code != exitUnknown {
		t.Fatalf("exit err = %v, want commandExitError code %d (undetermined outranks unavailable/missing/usage)", err, exitUnknown)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 4 {
		t.Fatalf("got %d NDJSON lines, want 4:\n%s", len(lines), out.String())
	}
	type row struct {
		Asset    string            `json:"asset"`
		Report   *mechanics.Report `json:"report"`
		Error    string            `json:"error"`
		ExitCode int               `json:"exit_code"`
	}
	var rows []row
	for _, line := range lines {
		var r row
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatalf("line is not JSON: %q: %v", line, err)
		}
		rows = append(rows, r)
	}
	wantOrder := []string{"USDC-" + cliIssuer, "AQUA-" + cliIssuer, "not-an-asset", "DOGE-" + cliIssuer}
	for i, want := range wantOrder {
		if rows[i].Asset != want {
			t.Errorf("line %d asset = %q, want %q", i, rows[i].Asset, want)
		}
	}
	if rows[0].Report == nil || rows[0].ExitCode != 0 {
		t.Errorf("USDC line = %+v, want report and exit 0", rows[0])
	}
	if rows[1].ExitCode != exitUnknown || rows[1].Error == "" {
		t.Errorf("AQUA line = %+v, want exit %d", rows[1], exitUnknown)
	}
	if rows[2].ExitCode != exitUsage || rows[2].Error == "" {
		t.Errorf("malformed line = %+v, want exit %d", rows[2], exitUsage)
	}
	if rows[3].ExitCode != exitMissing || rows[3].Error == "" {
		t.Errorf("DOGE line = %+v, want exit %d", rows[3], exitMissing)
	}
}

func TestScanFromAllSuccessReturnsNil(t *testing.T) {
	path := filepath.Join(t.TempDir(), "assets.txt")
	if err := os.WriteFile(path, []byte("USDC-"+cliIssuer+"\nAQUA-"+cliIssuer+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	var out, errOut bytes.Buffer
	d := commandDeps{
		stdout: &out, stderr: &errOut,
		scan: func(_ context.Context, a mechanics.Asset) (*mechanics.Report, error) {
			return &mechanics.Report{Asset: a}, nil
		},
		scanner: newScanner,
		serve:   func([]string, *slog.Logger) error { return nil },
	}
	if err := runWith([]string{"scan", "-from", path}, d); err != nil {
		t.Fatalf("runWith = %v, want nil", err)
	}
	if got := len(strings.Split(strings.TrimSpace(out.String()), "\n")); got != 2 {
		t.Fatalf("got %d lines, want 2", got)
	}
}

func TestScanFromRejectsPositionalAndBadParallel(t *testing.T) {
	var out, errOut bytes.Buffer
	d := commandDeps{
		stdout: &out, stderr: &errOut,
		scan: func(_ context.Context, a mechanics.Asset) (*mechanics.Report, error) {
			return &mechanics.Report{Asset: a}, nil
		},
		scanner: newScanner,
		serve:   func([]string, *slog.Logger) error { return nil },
	}
	if err := runWith([]string{"scan", "-from", "x", "USDC-" + cliIssuer}, d); err == nil {
		t.Fatal("expected an error for -from with a positional asset")
	}
	if err := runWith([]string{"scan", "-from", "x", "-parallel", "9"}, d); err == nil {
		t.Fatal("expected an error for -parallel above 8")
	}
}
