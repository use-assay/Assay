package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// TestVerifyBundleMatchesConformanceFixtures holds `assay verify -bundle` to
// the conformance fixtures the WebAssembly verifier is held to
// (cmd/assay-wasm/testdata/cases.json): the same exit code for the same
// outcome class, and the same per-check verdict. Cases that compare with an
// on-chain hash are the module's alone; the CLI takes no such argument.
func TestVerifyBundleMatchesConformanceFixtures(t *testing.T) {
	dir := filepath.Join("..", "assay-wasm", "testdata")
	raw, err := os.ReadFile(filepath.Join(dir, "cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var cases []struct {
		Name     string `json:"name"`
		File     string `json:"file"`
		OnChain  string `json:"on_chain"`
		Outcome  string `json:"outcome"`
		Expected struct {
			Verification json.RawMessage `json:"verification"`
		} `json:"expected"`
	}
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	exit := map[string]int{"ok": exitSuccess, "mismatch": exitMismatch, "unverifiable": exitUnverifiable}
	ran := 0
	for _, c := range cases {
		if c.OnChain != "" {
			continue
		}
		ran++
		t.Run(c.Name, func(t *testing.T) {
			var out bytes.Buffer
			code, err := verifyBundle(filepath.Join(dir, c.File), true, &out)
			if code != exit[c.Outcome] {
				t.Fatalf("exit %d (err %v), the fixture's outcome %q is exit %d", code, err, c.Outcome, exit[c.Outcome])
			}
			if c.Outcome == "unverifiable" {
				if err == nil {
					t.Fatal("an unverifiable bundle returned no error")
				}
				return
			}
			var got, want any
			if err := json.Unmarshal(out.Bytes(), &got); err != nil {
				t.Fatal(err)
			}
			if err := json.Unmarshal(c.Expected.Verification, &want); err != nil {
				t.Fatal(err)
			}
			g, _ := json.Marshal(got)
			w, _ := json.Marshal(want)
			if !bytes.Equal(g, w) {
				t.Fatalf("CLI verdict differs from the fixture\n got: %s\nwant: %s", g, w)
			}
		})
	}
	if ran < 7 {
		t.Fatalf("only %d CLI-comparable cases in cases.json", ran)
	}
}
