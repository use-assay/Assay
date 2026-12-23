package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/use-assay/assay/internal/mechanics"
)

// reportWith returns the standard test report at the given severity.
func reportWith(sev mechanics.Severity) *mechanics.Report {
	r := testReport()
	r.Severity = sev
	r.Base = sev
	return r
}

// exitCodeOf is the exit code main would use for err.
func exitCodeOf(err error) int {
	var exitErr *commandExitError
	if errors.As(err, &exitErr) {
		return exitErr.code
	}
	return exitCodeForError(err)
}

func TestFailOnExitsThreeAtOrAboveThreshold(t *testing.T) {
	asset := "USDC-" + cliIssuer
	levels := []mechanics.Severity{mechanics.Clear, mechanics.Low, mechanics.Medium, mechanics.High, mechanics.Critical}
	for _, threshold := range []mechanics.Severity{mechanics.Low, mechanics.Medium, mechanics.High, mechanics.Critical} {
		for _, sev := range levels {
			name := "fail-on " + threshold.String() + " with " + sev.String()
			t.Run(name, func(t *testing.T) {
				d, out, _, _ := deps(reportWith(sev), nil)
				err := runWith([]string{"scan", "-fail-on", threshold.String(), asset}, d)
				want := exitSuccess
				if sev >= threshold {
					want = exitThresholdMet
				}
				if got := exitCodeOf(err); got != want {
					t.Fatalf("exit code = %d (err %v), want %d", got, err, want)
				}
				// The report is printed whether or not the gate trips, so a
				// pipeline log shows why it failed.
				if !strings.Contains(out.String(), `"severity": "`+sev.String()+`"`) {
					t.Fatalf("report not printed:\n%s", out.String())
				}
			})
		}
	}
}

func TestFailOnTextFormatStillGates(t *testing.T) {
	d, out, _, _ := deps(reportWith(mechanics.High), nil)
	err := runWith([]string{"scan", "-format", "text", "-fail-on", "high", "USDC-" + cliIssuer}, d)
	if got := exitCodeOf(err); got != exitThresholdMet {
		t.Fatalf("exit code = %d (err %v), want %d", got, err, exitThresholdMet)
	}
	if out.Len() == 0 {
		t.Fatal("text report not printed")
	}
}

// An unevaluated severity means the issuer's flags were never read. It is not
// a level below the threshold, so it must never pass a -fail-on gate.
func TestFailOnUnevaluatedFailsClosed(t *testing.T) {
	for _, threshold := range []string{"low", "critical"} {
		d, _, _, _ := deps(reportWith(mechanics.Unevaluated), nil)
		err := runWith([]string{"scan", "-fail-on", threshold, "USDC-" + cliIssuer}, d)
		if got := exitCodeOf(err); got != exitThresholdMet {
			t.Fatalf("-fail-on %s on an unevaluated report: exit %d (err %v), want %d", threshold, got, err, exitThresholdMet)
		}
	}
}

func TestFailOnUndeterminedIsOptIn(t *testing.T) {
	asset := "USDC-" + cliIssuer
	undetermined := func() *mechanics.Report {
		r := reportWith(mechanics.Low)
		r.Undetermined = true
		r.UndeterminedChecks = []string{"reputation"}
		return r
	}

	d, _, _, _ := deps(undetermined(), nil)
	if err := runWith([]string{"scan", "-fail-on", "critical", asset}, d); err != nil {
		t.Fatalf("-fail-on critical alone failed on a low undetermined report: %v", err)
	}

	for _, args := range [][]string{
		{"scan", "-fail-on-undetermined", asset},
		{"scan", "-fail-on", "critical", "-fail-on-undetermined", asset},
	} {
		d, _, _, _ := deps(undetermined(), nil)
		if got := exitCodeOf(runWith(args, d)); got != exitThresholdMet {
			t.Fatalf("%v: exit %d, want %d", args, got, exitThresholdMet)
		}
	}

	d, _, _, _ = deps(reportWith(mechanics.High), nil)
	if err := runWith([]string{"scan", "-fail-on-undetermined", asset}, d); err != nil {
		t.Fatalf("-fail-on-undetermined failed a determined report: %v", err)
	}

	d, _, _, _ = deps(reportWith(mechanics.Unevaluated), nil)
	if got := exitCodeOf(runWith([]string{"scan", "-fail-on-undetermined", asset}, d)); got != exitThresholdMet {
		t.Fatalf("-fail-on-undetermined on an unevaluated report: exit %d, want %d", got, exitThresholdMet)
	}
}

func TestFailOnRejectsUnknownLevels(t *testing.T) {
	for _, level := range []string{"clear", "unevaluated", "HIGH-ish", "", "4"} {
		d, _, _, _ := deps(testReport(), nil)
		called := false
		d.scan = func(context.Context, mechanics.Asset) (*mechanics.Report, error) {
			called = true
			return testReport(), nil
		}
		err := runWith([]string{"scan", "-fail-on", level, "USDC-" + cliIssuer}, d)
		if got := exitCodeOf(err); got != exitUsage {
			t.Fatalf("-fail-on %q: exit %d (err %v), want %d", level, got, err, exitUsage)
		}
		if called {
			t.Fatalf("-fail-on %q scanned before rejecting the flag", level)
		}
	}
}

func TestFailOnKeepsErrorExitCodes(t *testing.T) {
	asset := "USDC-" + cliIssuer
	unreachable := &net.OpError{Op: "dial", Net: "tcp", Err: errors.New("connection refused")}
	d, _, _, _ := deps(nil, unreachable)
	if got := exitCodeOf(runWith([]string{"scan", "-fail-on", "low", "-fail-on-undetermined", asset}, d)); got != exitUnavailable {
		t.Fatalf("network failure with -fail-on: exit %d, want %d", got, exitUnavailable)
	}

	d, _, _, _ = deps(testReport(), nil)
	if got := exitCodeOf(runWith([]string{"scan", "-fail-on", "low", "-holder", "nope", asset}, d)); got != exitUsage {
		t.Fatalf("bad -holder with -fail-on: exit %d, want %d", got, exitUsage)
	}
}

func TestFailOnAppliesToEveryBatchLine(t *testing.T) {
	high := "HIGH-" + cliIssuer
	clear := "CLR-" + cliIssuer
	byCode := map[string]mechanics.Severity{"HIGH": mechanics.High, "CLR": mechanics.Clear}
	newDeps := func() commandDeps {
		d, _, _, _ := deps(testReport(), nil)
		d.scan = func(_ context.Context, a mechanics.Asset) (*mechanics.Report, error) {
			r := reportWith(byCode[a.Code])
			r.Asset = a
			return r, nil
		}
		return d
	}

	path := filepath.Join(t.TempDir(), "assets.txt")
	if err := os.WriteFile(path, []byte(high+"\n"+clear+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{
		{"scan", "-fail-on", "high", high, clear},
		{"scan", "-fail-on", "high", "-from", path},
	} {
		d := newDeps()
		var buf strings.Builder
		d.stdout = &buf
		err := runWith(args, d)
		if got := exitCodeOf(err); got != exitThresholdMet {
			t.Fatalf("%v: exit %d (err %v), want %d", args, got, err, exitThresholdMet)
		}
		codes := map[string]int{}
		sc := bufio.NewScanner(strings.NewReader(buf.String()))
		for sc.Scan() {
			var line scanLineResult
			if err := json.Unmarshal(sc.Bytes(), &line); err != nil {
				t.Fatalf("bad NDJSON line %q: %v", sc.Text(), err)
			}
			if line.Report == nil {
				t.Fatalf("line for %s lost its report: %s", line.Asset, sc.Text())
			}
			codes[line.Asset] = line.ExitCode
		}
		if codes[high] != exitThresholdMet || codes[clear] != exitSuccess {
			t.Fatalf("%v: per-line exit codes = %v, want %s=3 and %s=0", args, codes, high, clear)
		}
	}

	d := newDeps()
	d.stdout = &strings.Builder{}
	if err := runWith([]string{"scan", "-fail-on", "critical", high, clear}, d); err != nil {
		t.Fatalf("batch below the threshold failed: %v", err)
	}
}

func TestFailOnIsDocumented(t *testing.T) {
	var usageText strings.Builder
	usage(&usageText)
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "cli.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"-fail-on LEVEL", "-fail-on-undetermined"} {
		if !strings.Contains(usageText.String(), want) {
			t.Errorf("usage() does not mention %s", want)
		}
		if !strings.Contains(string(doc), want) {
			t.Errorf("docs/cli.md does not mention %s", want)
		}
	}
	if !strings.Contains(string(doc), "| 3 | Not found") || !strings.Contains(string(doc), "-fail-on") {
		t.Error("docs/cli.md exit-code table does not describe code 3 for -fail-on")
	}
}
