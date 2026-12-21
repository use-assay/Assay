package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/use-assay/assay/internal/attest"
	"github.com/use-assay/assay/internal/mechanics"
)

func TestScanTextGolden(t *testing.T) {
	clear := testReport()
	clear.Severity = mechanics.Clear
	clear.Base = mechanics.Clear

	medium := testReport()
	medium.Findings = []mechanics.Finding{{
		Check:         "capability",
		Reasoning:     "issuer can freeze balances",
		MechanicNames: []string{"auth_revocable"},
	}}

	undetermined := testReport()
	undetermined.Undetermined = true
	undetermined.UndeterminedChecks = []string{"reputation"}
	undetermined.Findings = []mechanics.Finding{{
		Check:         "capability",
		Reasoning:     "issuer can confiscate balances",
		MechanicNames: []string{"auth_clawback_enabled"},
	}}

	for _, tc := range []struct {
		name   string
		report *mechanics.Report
	}{
		{name: "clear", report: clear},
		{name: "medium", report: medium},
		{name: "undetermined", report: undetermined},
	} {
		t.Run(tc.name, func(t *testing.T) {
			hash := "unavailable"
			if params, err := attest.FromReport(tc.report); err == nil {
				hash = params.EvidenceHash
			}
			want := fmt.Sprintf(
				"Asset: %s\nSeverity: %s\nUndetermined: %t\nFired mechanics:\n",
				tc.report.Asset.String(), tc.report.Severity.String(), tc.report.Undetermined)
			if len(tc.report.Findings) == 0 {
				want += "  none\n"
			} else {
				want += fmt.Sprintf("  %s: %s\n",
					tc.report.Findings[0].MechanicNames[0],
					tc.report.Findings[0].Reasoning)
			}
			want += "Evidence hash: " + hash + "\n"

			var out bytes.Buffer
			if err := renderScanText(&out, tc.report, nil); err != nil {
				t.Fatal(err)
			}
			if got := out.String(); got != want {
				t.Errorf("text output mismatch\n--- got ---\n%s--- want ---\n%s", got, want)
			}
		})
	}
}

func TestScanHolderAddsExposureAndValidatesBeforeScan(t *testing.T) {
	rep := testReport()
	rep.Findings = []mechanics.Finding{{
		Check:         "trustline",
		Reasoning:     "trustline is deauthorized",
		MechanicNames: []string{"trustline_deauthorized"},
	}}
	d, out, _, _ := deps(rep, nil)
	var holderCalled bool
	d.scanWithHolder = func(_ context.Context, _ mechanics.Asset, holder string) (*mechanics.Report, error) {
		holderCalled = true
		if holder != cliIssuer {
			t.Errorf("holder = %q, want %q", holder, cliIssuer)
		}
		return rep, nil
	}
	if err := runWith([]string{"scan", "-holder", cliIssuer, "USDC-" + cliIssuer}, d); err != nil {
		t.Fatal(err)
	}
	if !holderCalled {
		t.Fatal("-holder did not call ScanWithHolder")
	}
	var got struct {
		Exposure struct {
			Asset              mechanics.Asset    `json:"asset"`
			Severity           string             `json:"severity"`
			Undetermined       bool               `json:"undetermined"`
			UndeterminedChecks []string           `json:"undetermined_checks"`
			Finding            *mechanics.Finding `json:"finding"`
		} `json:"exposure"`
	}
	if err := json.Unmarshal(out.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Exposure.Asset.String() != rep.Asset.String() ||
		got.Exposure.Severity != rep.Severity.String() ||
		got.Exposure.Finding == nil ||
		got.Exposure.Finding.Check != "trustline" {
		t.Errorf("exposure = %+v", got.Exposure)
	}

	d, _, _, _ = deps(rep, nil)
	holderCalled = false
	d.scanWithHolder = func(context.Context, mechanics.Asset, string) (*mechanics.Report, error) {
		holderCalled = true
		return rep, nil
	}
	err := runWith([]string{"scan", "-holder", "BAD", "USDC-" + cliIssuer}, d)
	if err == nil || !strings.Contains(err.Error(), "holder") {
		t.Fatalf("invalid holder error = %v", err)
	}
	if holderCalled {
		t.Fatal("invalid holder reached a scan")
	}
}

func TestScanFormatJSONIsUnchangedAndUnknownFormatListsValues(t *testing.T) {
	rep := testReport()
	d1, out1, _, _ := deps(rep, nil)
	if err := runWith([]string{"scan", "USDC-" + cliIssuer}, d1); err != nil {
		t.Fatal(err)
	}
	d2, out2, _, _ := deps(rep, nil)
	if err := runWith([]string{"scan", "-format", "json", "USDC-" + cliIssuer}, d2); err != nil {
		t.Fatal(err)
	}
	if out1.String() != out2.String() {
		t.Errorf("-format json changed JSON output\ndefault:\n%s\njson:\n%s", out1, out2)
	}

	d3, _, _, _ := deps(rep, nil)
	err := runWith([]string{"scan", "-format", "yaml", "USDC-" + cliIssuer}, d3)
	if err == nil || !strings.Contains(err.Error(), "json or text") {
		t.Fatalf("unknown format error = %v", err)
	}
}
