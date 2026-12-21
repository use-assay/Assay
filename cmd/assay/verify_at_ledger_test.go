package main

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// verify -at-ledger must fail with an error, never an answer, when the ledger is
// out of range, the archive cannot serve the checkpoint, or a bundle is named.
func TestVerifyAtLedgerFailsClosed(t *testing.T) {
	missing := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(missing.Close)
	const asset = "USDC-GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN"

	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"out of range", []string{"verify", "-at-ledger", "4294967296", asset}, "out of range"},
		{"archive missing", []string{"verify", "-at-ledger", "127", "-archive-url", missing.URL, asset}, "HTTP 404"},
		{"with a bundle", []string{"verify", "-at-ledger", "127", "-bundle", "x.tar.gz"}, "bundle"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := defaultDeps()
			d.stdout, d.stderr = io.Discard, io.Discard
			err := runWith(tc.args, d)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("err = %v, want one mentioning %q", err, tc.want)
			}
		})
	}
}
