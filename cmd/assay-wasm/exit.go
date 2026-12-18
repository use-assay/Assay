package main

import (
	"encoding/json"

	"github.com/use-assay/assay/internal/bundle"
)

// exitCode maps a result to the exit code `assay verify -bundle` uses for the
// same outcome class.
func exitCode(resultJSON string) int {
	var r bundle.Result
	if err := json.Unmarshal([]byte(resultJSON), &r); err != nil {
		return 4
	}
	switch r.Outcome {
	case bundle.OutcomeOK:
		return 0
	case bundle.OutcomeMismatch:
		return 1
	default:
		return 4
	}
}
