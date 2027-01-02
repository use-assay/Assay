package main

import (
	"bytes"
	"encoding/json"
	"path/filepath"
	"testing"
)

func TestJSONStdoutIsOneDocument(t *testing.T) {
	fixtures := filepath.Join("..", "..", "internal", "mechanics", "testdata")
	record := filepath.Join(t.TempDir(), "baseline.json")
	var text, diagnostics bytes.Buffer
	if err := run([]string{"-fixtures", fixtures, "-out", record}, &text, &diagnostics); err != nil {
		t.Fatal(err)
	}
	for _, marker := range []string{"fixture age:", "recorded "} {
		if !bytes.Contains(text.Bytes(), []byte(marker)) {
			t.Fatalf("text output missing %q", marker)
		}
	}
	for _, tc := range []struct {
		name string
		args []string
		keys []string
	}{
		{"matrix", []string{"-confusion"}, []string{"version", "sample_size", "severity_rows", "check_rows"}},
		{"diff", []string{"-compare", record}, []string{"severity_movements", "mechanics_movements", "evidence_movements"}},
		{"combined", []string{"-compare", record, "-confusion", "-precision-recall", "-out", filepath.Join(t.TempDir(), "current.json")}, []string{"compare", "precision_recall", "severity_rows"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			args := append([]string{"-fixtures", fixtures, "-json"}, tc.args...)
			if err := run(args, &stdout, &stderr); err != nil {
				t.Fatal(err)
			}
			if !bytes.Contains(stderr.Bytes(), []byte("fixture age:")) {
				t.Error("missing fixture ages on stderr")
			}
			if tc.name == "combined" && !bytes.Contains(stderr.Bytes(), []byte("recorded ")) {
				t.Error("missing record confirmation on stderr")
			}
			// Decode the entire stream: a valid object with a text prefix or suffix is not JSON.
			var got map[string]json.RawMessage
			if err := json.Unmarshal(stdout.Bytes(), &got); err != nil {
				t.Fatalf("invalid stdout: %v", err)
			}
			for _, key := range tc.keys {
				if _, ok := got[key]; !ok {
					t.Errorf("missing %q in JSON output", key)
				}
			}
		})
	}
}
