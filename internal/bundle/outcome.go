package bundle

import (
	"fmt"

	"github.com/use-assay/assay/internal/attest"
)

// Outcome is the class of a bundle verification. There are exactly three, and
// every verifier Assay ships (assay verify -bundle, whose exit codes are 0, 1
// and 4, and the WebAssembly build in cmd/assay-wasm) reports the same one for
// the same bytes: the classes are defined here, once.
type Outcome string

const (
	// OutcomeOK means every check passed. The archived preimage hashes to the
	// digest, every file matches the manifest, the report agrees with the
	// preimage, and an on-chain hash, when one was given, is that digest.
	OutcomeOK Outcome = "ok"
	// OutcomeMismatch means the bundle was read and something in it does not
	// match: a tampered file, a swapped report, or a digest that is not the
	// on-chain evidence_hash. This is a verdict about the bundle.
	OutcomeMismatch Outcome = "mismatch"
	// OutcomeUnverifiable means no verdict could be reached. The bytes are not a
	// bundle this build reads (not gzip, no manifest, an unknown format
	// version), or the on-chain hash given to compare with is malformed. It
	// is never reported as a mismatch: "could not check" and "checked and it
	// is wrong" are different answers.
	OutcomeUnverifiable Outcome = "unverifiable"
)

// Result is one verification, in the shape the WebAssembly verifier returns
// to JavaScript and that its conformance fixtures record.
type Result struct {
	Outcome Outcome `json:"outcome"`
	// Error is why an unverifiable bundle could not be checked.
	Error string `json:"error,omitempty"`
	// Verification is the full per-check verdict; absent when unverifiable.
	Verification *Verification `json:"verification,omitempty"`
	// OnChain is the comparison with an evidence_hash read from the registry,
	// present only when one was given.
	OnChain *OnChainComparison `json:"on_chain,omitempty"`
	// Errors lists every failed check, the bundle's own and the on-chain
	// comparison's, so a caller can show them without merging two lists.
	Errors []string `json:"errors,omitempty"`
}

// OnChainComparison records the comparison of the bundle's recomputed digest
// with an evidence_hash the caller read from the registry. Reading the chain
// is the caller's job: the verifier itself never touches a network, so the
// hash arrives as an argument and the result says only whether it matches.
type OnChainComparison struct {
	EvidenceHash   string `json:"evidence_hash"`
	ComputedDigest string `json:"computed_digest"`
	Match          bool   `json:"match"`
}

// Check verifies an archive held in memory and classifies the result. When
// onChainHash is not empty it is compared with the digest recomputed from the
// archived preimage, so a bundle can be tied to the attestation actually on
// chain rather than only to its own manifest.
func Check(archive []byte, onChainHash string) Result {
	var want string
	if onChainHash != "" {
		var err error
		if want, err = attest.NormalizeEvidenceHash(onChainHash); err != nil {
			return Result{Outcome: OutcomeUnverifiable, Error: fmt.Sprintf("on-chain evidence_hash: %v", err)}
		}
	}
	b, err := OpenBytes(archive)
	if err != nil {
		return Result{Outcome: OutcomeUnverifiable, Error: err.Error()}
	}
	v := b.Verify()
	res := Result{Outcome: Classify(v), Verification: &v, Errors: append([]string(nil), v.Errors...)}
	if want != "" {
		res.OnChain = &OnChainComparison{EvidenceHash: want, ComputedDigest: v.ComputedDigest, Match: v.ComputedDigest == want}
		if !res.OnChain.Match {
			res.Outcome = OutcomeMismatch
			res.Errors = append(res.Errors, fmt.Sprintf(
				"preimage hashes to %s, the on-chain evidence_hash is %s: this bundle is not the evidence behind that attestation",
				v.ComputedDigest, want))
		}
	}
	return res
}

// Classify maps a completed verification to its outcome. A bundle that could
// not be opened never reaches here: it is OutcomeUnverifiable.
func Classify(v Verification) Outcome {
	if v.OK {
		return OutcomeOK
	}
	return OutcomeMismatch
}
