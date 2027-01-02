package eval

import (
	"reflect"
	"testing"

	"github.com/use-assay/assay/internal/mechanics"
)

func TestEvaluateChecks(t *testing.T) {
	const required = mechanics.MechAuthRequired
	want := CheckLabel{Severity: mechanics.Low, Mechanics: required}
	match := mechanics.Finding{Check: "flags", Severity: mechanics.Low, Mechanics: required}
	const description = "severity low, mechanics [auth_required], escalation=false"

	for _, tc := range []struct {
		name      string
		label     CheckLabel
		finding   mechanics.Finding
		want, got string
	}{
		{"match", want, match, "", ""},
		{"both undetermined", CheckLabel{Undetermined: true},
			mechanics.Finding{Undetermined: true, Severity: mechanics.Unevaluated}, "", ""},
		{"unexpected determination", CheckLabel{Undetermined: true}, match,
			"undetermined", "undetermined=false, want true"},
		{"unexpected uncertainty", want, mechanics.Finding{Undetermined: true},
			description, "undetermined=true, want false"},
		{"severity", want, mechanics.Finding{Severity: mechanics.High, Mechanics: required},
			description, "severity high, want low"},
		{"escalation", want, mechanics.Finding{Severity: mechanics.Low, Mechanics: required, Escalation: true},
			description, "escalation=true, want false"},
		{"missing bit", want, mechanics.Finding{Severity: mechanics.Low},
			description, "mechanics [], want [auth_required]"},
		{"extra bit", want, mechanics.Finding{Severity: mechanics.Low, Mechanics: required | mechanics.MechAuthRevocable},
			description, "mechanics [auth_required auth_revocable], want [auth_required]"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := tc.finding
			f.Check = "flags"
			label := Label{Dir: "subject", Checks: map[string]CheckLabel{"flags": tc.label}}
			result := EvaluateChecks(&mechanics.Report{Findings: []mechanics.Finding{f}}, label)
			expected := CheckEvaluation{Dir: label.Dir}
			if tc.got == "" {
				expected.Agreed = []string{"flags"}
			} else {
				expected.Mismatches = []CheckMismatch{{Check: "flags", Want: tc.want, Got: tc.got}}
			}
			if result.OK() != (tc.got == "") || !reflect.DeepEqual(result, expected) {
				t.Errorf("EvaluateChecks = %+v (OK=%t), want %+v", result, result.OK(), expected)
			}
		})
	}
}

func TestEvaluateChecksPartial(t *testing.T) {
	// A subject with neither findings nor labels is not a vacuous success.
	if got := EvaluateChecks(&mechanics.Report{}, Label{}); !got.Partial || got.OK() {
		t.Errorf("empty subject = %+v, want partial", got)
	}

	label := Label{Checks: map[string]CheckLabel{"match": {}}}
	match := mechanics.Finding{Check: "match"}
	for _, tc := range []struct {
		name     string
		findings []mechanics.Finding
		want     CheckEvaluation
	}{
		{"missing", nil, CheckEvaluation{Partial: true, Missing: []string{"match"}}},
		{"extra", []mechanics.Finding{match, {Check: "extra"}},
			CheckEvaluation{Partial: true, Unlabelled: []string{"extra"}, Agreed: []string{"match"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got := EvaluateChecks(&mechanics.Report{Findings: tc.findings}, label)
			if got.OK() || !reflect.DeepEqual(got, tc.want) {
				t.Errorf("EvaluateChecks = %+v, want %+v", got, tc.want)
			}
		})
	}
}

func TestEvaluateChecksOrdersMismatchesByCheck(t *testing.T) {
	label := Label{Checks: map[string]CheckLabel{"z": {}, "a": {}}}
	report := &mechanics.Report{Findings: []mechanics.Finding{
		{Check: "z", Severity: mechanics.High},
		{Check: "a", Severity: mechanics.Medium},
	}}
	got := EvaluateChecks(report, label).Mismatches
	if len(got) != 2 || got[0].Check != "a" || got[1].Check != "z" {
		t.Errorf("mismatches = %+v, want a then z", got)
	}
}
