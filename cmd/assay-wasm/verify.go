// Command assay-wasm is the offline bundle verifier compiled to WebAssembly
// (#631). Built with GOOS=js GOARCH=wasm it registers one JavaScript object,
// assayVerifier, whose verifyBundle(bytes[, onChainHash]) runs exactly the
// checks `assay verify -bundle` runs, in the browser, on bytes that never leave
// the machine. Built for the host it is a small command printing the same
// result as JSON, the native side of the conformance fixtures.
//
// The verifier must not be able to reach a network: a check that could fetch
// something could be made to agree with whatever it fetched. The import graph
// of this command is held free of net, net/http and os/exec by
// TestVerifierImportGraphHasNoNetwork, and docs/offline-bundle.md states the
// threat model.
package main

import (
	"encoding/json"

	"github.com/use-assay/assay/internal/bundle"
)

// verifyJSON verifies archive (and, when onChainHash is not empty, compares
// its digest with that on-chain evidence_hash) and returns the bundle.Result
// as JSON. It is the whole of the verifier; the js and host mains only move
// bytes in and the JSON out.
func verifyJSON(archive []byte, onChainHash string) string {
	b, err := json.Marshal(bundle.Check(archive, onChainHash))
	if err != nil {
		// A Result is plain data; this cannot fail. If it ever did, say so
		// in the same shape rather than returning something unparseable.
		b, _ = json.Marshal(bundle.Result{Outcome: bundle.OutcomeUnverifiable, Error: "encode result: " + err.Error()})
	}
	return string(b)
}
