package main

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/use-assay/assay/internal/attest"
)

func TestVerifyPreimageSameEvidenceDifferentVersion(t *testing.T) {
	versions := []string{
		attest.PreimageVersion,
		attest.PreimageVersionCheckSet,
		attest.PreimageVersionNetwork,
		attest.PreimageVersionScanner,
	}
	for sourceIndex, sourceVersion := range versions {
		source := testPreimage(sourceVersion)
		for _, targetVersion := range versions[:sourceIndex] {
			shortVersion := strings.TrimPrefix(targetVersion, "assay-evidence-")
			for _, expectedVersion := range []string{"", targetVersion, shortVersion} {
				outcome, err := verifyPreimage(hashPreimage(testPreimage(targetVersion)), source, expectedVersion)
				if err != nil {
					t.Fatalf("verifyPreimage(%q, %q): %v", sourceVersion, expectedVersion, err)
				}
				if outcome != verifyEncodingDiffers {
					t.Errorf("%s input against %s hash (expected %q): outcome = %q, want %q",
						sourceVersion, targetVersion, expectedVersion, outcome, verifyEncodingDiffers)
				}
			}
		}
	}
}

func TestVerifyPreimageMatching(t *testing.T) {
	versions := []string{
		attest.PreimageVersion,
		attest.PreimageVersionCheckSet,
		attest.PreimageVersionNetwork,
		attest.PreimageVersionScanner,
	}
	for _, version := range versions {
		preimage := testPreimage(version)
		outcome, err := verifyPreimage(hashPreimage(preimage), preimage, "")
		if err != nil {
			t.Fatalf("verifyPreimage(%q): %v", version, err)
		}
		if outcome != verifyMatch {
			t.Errorf("version %q: outcome = %q, want %q", version, outcome, verifyMatch)
		}
	}
}

func TestVerifyPreimageDifferentEvidenceIsMismatch(t *testing.T) {
	preimage := testPreimage(attest.PreimageVersion)
	other := strings.Replace(preimage, "claim", "changed", 1)
	outcome, err := verifyPreimage(hashPreimage(other), preimage, "")
	if err != nil {
		t.Fatalf("verifyPreimage: %v", err)
	}
	if outcome != verifyMismatch {
		t.Fatalf("outcome = %q, want %q", outcome, verifyMismatch)
	}
}

func TestRunVerifyPreimageGoodAndTamperedRecords(t *testing.T) {
	preimage := testPreimage(attest.PreimageVersionScanner)
	hash := hashPreimage(preimage)

	goodPath := filepath.Join(t.TempDir(), "preimage.txt")
	if err := os.WriteFile(goodPath, []byte(preimage), 0o600); err != nil {
		t.Fatalf("write preimage: %v", err)
	}

	t.Run("passes on a good record", func(t *testing.T) {
		var stdout, stderr bytes.Buffer
		d := defaultDeps()
		d.stdout = &stdout
		d.stderr = &stderr

		if err := runWith([]string{"verify-preimage", hash, goodPath}, d); err != nil {
			t.Fatalf("runWith(verify-preimage good): %v", err)
		}
		if got := strings.TrimSpace(stdout.String()); got != verifyMatch {
			t.Errorf("stdout = %q, want %q", got, verifyMatch)
		}
	})

	t.Run("fails with a clear message on a tampered record", func(t *testing.T) {
		tampered := strings.Replace(preimage, "severity\t0", "severity\t3", 1)
		tamperedPath := filepath.Join(t.TempDir(), "tampered.txt")
		if err := os.WriteFile(tamperedPath, []byte(tampered), 0o600); err != nil {
			t.Fatalf("write tampered preimage: %v", err)
		}

		var stdout, stderr bytes.Buffer
		d := defaultDeps()
		d.stdout = &stdout
		d.stderr = &stderr

		err := runWith([]string{"verify-preimage", hash, tamperedPath}, d)
		if err == nil {
			t.Fatal("expected tampered preimage to fail")
		}
		var exitErr *commandExitError
		if !errors.As(err, &exitErr) {
			t.Fatalf("error = %T (%v), want *commandExitError", err, err)
		}
		if exitErr.code != 1 {
			t.Errorf("exit code = %d, want 1", exitErr.code)
		}
		if exitErr.err == nil || !strings.Contains(exitErr.err.Error(), "does not match stored evidence hash") || !strings.Contains(exitErr.err.Error(), hash) {
			t.Errorf("tampered error = %v, want clear mismatch message naming %s", exitErr.err, hash)
		}
		if got := strings.TrimSpace(stdout.String()); got != verifyMismatch {
			t.Errorf("stdout = %q, want %q", got, verifyMismatch)
		}
	})

	t.Run("detects encoding version difference", func(t *testing.T) {
		v1Hash := hashPreimage(testPreimage(attest.PreimageVersion))
		var stdout bytes.Buffer
		err := runVerifyPreimageWith([]string{v1Hash, goodPath}, &stdout)
		var exitErr *commandExitError
		if !errors.As(err, &exitErr) || exitErr.code != 2 {
			t.Fatalf("err = %v, want exit code 2 (ENCODING_DIFFERS)", err)
		}
		if got := strings.TrimSpace(stdout.String()); got != verifyEncodingDiffers {
			t.Errorf("stdout = %q, want %q", got, verifyEncodingDiffers)
		}
	})

	t.Run("rejects bad arguments and malformed hash with exit code 3", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			args []string
			want string
		}{
			{"missing args", []string{"only-one"}, "takes a hash and preimage path"},
			{"bad hash", []string{"not-a-sha256", goodPath}, "64 hexadecimal"},
			{"missing file", []string{hash, filepath.Join(t.TempDir(), "missing.txt")}, "read preimage"},
			{"unknown flag", []string{"-nope", hash, goodPath}, "flag provided but not defined"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var stdout bytes.Buffer
				err := runVerifyPreimageWith(tc.args, &stdout)
				var exitErr *commandExitError
				if !errors.As(err, &exitErr) || exitErr.code != 3 {
					t.Fatalf("err = %v, want exit code 3", err)
				}
				if exitErr.err == nil || !strings.Contains(exitErr.err.Error(), tc.want) {
					t.Errorf("err = %v, want substring %q", exitErr.err, tc.want)
				}
			})
		}
	})
}

func testPreimage(version string) string {
	lines := []string{version}
	if version == attest.PreimageVersionScanner {
		lines = append(lines, "scanner\tdevel")
	}
	lines = append(lines,
		"asset\tAQUA",
		"severity\t0",
		"base_severity\t0",
		"escalated\tfalse",
		"mechanics\t0",
		"accountability\tverified",
	)
	if version != attest.PreimageVersion {
		lines = append(lines, "checks\tdomain,horizon")
	}
	if version == attest.PreimageVersionNetwork || version == attest.PreimageVersionScanner {
		lines = append(lines, "network\tPublic Global Stellar Network ; September 2015")
	}
	lines = append(lines, "evidence\thorizon\turl\tclaim")
	return strings.Join(lines, "\n") + "\n"
}
