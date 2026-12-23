package main

import (
	"flag"
	"time"

	"github.com/use-assay/assay/internal/api"
)

// defaultCommandTimeout bounds one scan, attestation or history run when
// -timeout is not given. It matches the server's per-request scan deadline.
const defaultCommandTimeout = api.DefaultScanTimeout

// timeoutFlag registers -timeout on a command that scans the live ledger.
func timeoutFlag(fs *flag.FlagSet) *time.Duration {
	return fs.Duration("timeout", defaultCommandTimeout,
		"deadline for the scan, as a Go duration such as 45s or 2m; must be positive")
}

// checkTimeout refuses a zero or negative deadline as a usage error: such a
// context is already expired, so every scan would fail as "unavailable" and
// hide the real mistake.
func checkTimeout(cmd, flagName string, d time.Duration) error {
	if d <= 0 {
		return usagef("%s: -%s must be positive, got %s", cmd, flagName, d)
	}
	return nil
}
