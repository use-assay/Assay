package main

import (
	"flag"
	"fmt"

	"github.com/use-assay/assay/internal/mechanics"
)

// failOnGate is scan's CI gate (#756): -fail-on LEVEL and
// -fail-on-undetermined turn a printed report into a non-zero exit, so a
// pipeline no longer has to parse the JSON to decide whether to stop.
type failOnGate struct {
	level        *string
	undetermined *bool
	threshold    mechanics.Severity
	enabled      bool
}

func failOnFlags(fs *flag.FlagSet) *failOnGate {
	return &failOnGate{
		level: fs.String("fail-on", "",
			"exit 3 when the severity is at or above LEVEL (low, medium, high or critical)"),
		undetermined: fs.Bool("fail-on-undetermined", false,
			"exit 3 when any check could not reach a conclusion"),
	}
}

// parse validates -fail-on after the flags are read. Only the four
// capability levels are thresholds: "clear" would fail every asset, and
// "unevaluated" is not a level at all.
func (g *failOnGate) parse(set map[string]bool) error {
	if !set["fail-on"] {
		return nil
	}
	switch *g.level {
	case "low":
		g.threshold = mechanics.Low
	case "medium":
		g.threshold = mechanics.Medium
	case "high":
		g.threshold = mechanics.High
	case "critical":
		g.threshold = mechanics.Critical
	default:
		return usagef("scan: -fail-on must be low, medium, high or critical, got %q", *g.level)
	}
	g.enabled = true
	return nil
}

// check reports why the gate trips for report, or "" when it passes.
//
// An unevaluated severity fails any -fail-on threshold: the issuer's flags
// were never read, so nothing shows the asset is below the threshold, and a
// gate that let it through would pass exactly the asset it cannot judge.
func (g *failOnGate) check(report *mechanics.Report) string {
	if g.enabled {
		if report.Severity == mechanics.Unevaluated {
			return fmt.Sprintf("severity is unevaluated, so it cannot be shown to be below -fail-on %s", g.threshold)
		}
		if report.Severity >= g.threshold {
			return fmt.Sprintf("severity %s meets -fail-on %s", report.Severity, g.threshold)
		}
	}
	if *g.undetermined && (report.Undetermined || report.Severity == mechanics.Unevaluated) {
		return "the report is undetermined and -fail-on-undetermined is set"
	}
	return ""
}

// err is the command's result for a report already written to stdout.
func (g *failOnGate) err(report *mechanics.Report) error {
	if reason := g.check(report); reason != "" {
		return &commandExitError{code: exitThresholdMet, err: fmt.Errorf("scan: %s", reason)}
	}
	return nil
}
