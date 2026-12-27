package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"

	"github.com/use-assay/assay/internal/attest"
	"github.com/use-assay/assay/internal/bundle"
	"github.com/use-assay/assay/internal/scan"
)

func runAttestation(args []string, d commandDeps) error {
	fs := newFlagSet("attestation")
	assetLists := assetListFlags(fs)
	horizonFlag := fs.String("horizon", "",
		"Horizon base URL to use for scanning (overrides ASSAY_HORIZON_URL)")
	network := networkFlag(fs, "")
	skipNetworkCheck := skipNetworkCheckFlag(fs)
	cache := cacheFlags(fs)
	preimage := fs.Bool("preimage", false, "include the canonical bytes evidence_hash commits to")
	raw := fs.Bool("raw", false, "print only the attest() arguments, tab-separated, for scripting")
	preimageVersion := fs.String("preimage-version", "",
		"render the preimage under this encoding: v1, v2, v3, v4 or a full assay-evidence-vN line (default: the one the report binds)")
	bundleOut := fs.String("bundle", "",
		"also write an offline verification bundle (raw source bytes, report, preimage, digest) to this path")
	timeout := timeoutFlag(fs)
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if err := checkTimeout("attestation", "timeout", *timeout); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("attestation takes exactly one asset (CODE-ISSUER)")
	}
	// The encoding is validated before the live scan: a mistyped version is a
	// usage error, and discovering it after a long fetch would waste the
	// fetch and muddy the error.
	if *preimageVersion != "" {
		if _, err := attest.NormalizePreimageVersion(*preimageVersion); err != nil {
			return fmt.Errorf("attestation: %w", err)
		}
	}
	asset, err := scan.ParseAsset(fs.Arg(0))
	if err != nil {
		return fmt.Errorf("attestation: %w", err)
	}

	// Resolve the Horizon URL: flag takes precedence, then environment variable.
	hz := *horizonFlag
	if hz == "" {
		hz = os.Getenv("ASSAY_HORIZON_URL")
	}
	hz, declare, err := selectNetwork(*network, hz)
	if err != nil {
		return err
	}
	d = declareNetwork(d, declare)
	d = applySkipNetworkCheck(d, *skipNetworkCheck)
	// Set the env var so that scan.New() picks it up.
	os.Setenv("ASSAY_HORIZON_URL", hz) // nolint:errcheck

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	scanFn := scanFuncFor(assetLists(), cache(), d)
	finish := func() {}
	recordingDir := ""
	if *bundleOut != "" {
		dir, err := os.MkdirTemp("", "assay-bundle-*")
		if err != nil {
			return fmt.Errorf("create bundle recording directory: %w", err)
		}
		defer func() { _ = os.RemoveAll(dir) }()
		recordingDir = dir
		// Record into a private directory first; the archive is written only
		// after the report is derived, so a failed scan leaves no half bundle.
		scanFn, finish, _, err = scanFuncForRecording(assetLists(), cache(), d, recordingDir, "")
		if err != nil {
			return err
		}
	}

	report, err := scanFn(ctx, asset)
	if err != nil {
		return err
	}
	// Derivation happens before any output. An undetermined scan has no
	// attestation to print, and nothing may reach stdout that a pipeline could
	// mistake for values.
	params, err := attest.FromReportAs(report, *preimageVersion)
	if err != nil {
		return fmt.Errorf("attestation: %w", err)
	}

	if *bundleOut != "" {
		// Close the recording before packaging: the manifest and bodies are
		// written by Close, and a bundle built from a still-open recorder would
		// be missing every response.
		finish()
		if err := bundle.Write(*bundleOut, report, params, recordingDir); err != nil {
			return fmt.Errorf("write verification bundle %s: %w", *bundleOut, err)
		}
		_, _ = fmt.Fprintf(d.stderr, "assay: wrote verification bundle %s\n", *bundleOut)
	}

	if *raw {
		// Without a requested version the format is the attest() argument
		// list: SEVERITY, FLAGS, HASH, PREIMAGE_VERSION. The fourth field is
		// the numeric encoding the hash was computed under, which the
		// registry stores as given (#609); it is appended last so a caller
		// cutting the first three fields is unaffected. With a requested
		// version, the fourth field instead carries the hash the report
		// renders under the version the current binary would pick, so a
		// caller can tell "the evidence changed" (neither matches the
		// recorded hash) apart from "the recorded hash belongs to another
		// encoding" (only the current rendering matches it).
		if *preimageVersion == "" {
			if _, err := fmt.Fprintf(d.stdout, "%d\t%d\t%s\t%d\n",
				params.Severity, params.Flags, params.EvidenceHash, params.PreimageVersion); err != nil {
				return fmt.Errorf("attestation: write: %w", err)
			}
			return nil
		}
		current, err := attest.FromReport(report)
		if err != nil {
			return fmt.Errorf("attestation: %w", err)
		}
		if _, err := fmt.Fprintf(d.stdout, "%d\t%d\t%s\t%s\n",
			params.Severity, params.Flags, params.EvidenceHash, current.EvidenceHash); err != nil {
			return fmt.Errorf("attestation: write: %w", err)
		}
		return nil
	}
	if !*preimage {
		params.Preimage = ""
	}

	enc := json.NewEncoder(d.stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(params); err != nil {
		return fmt.Errorf("attestation: write: %w", err)
	}
	return nil
}
