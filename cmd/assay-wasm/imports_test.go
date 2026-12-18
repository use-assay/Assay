package main

import (
	"bytes"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// pureNet are the net packages that only parse values and cannot open a
// connection; the verifier's report types carry URLs and addresses as data.
var pureNet = map[string]bool{"net/url": true, "net/netip": true}

// TestVerifierImportGraphHasNoNetwork is the architecture test for the
// offline verifier (#631). A verifier that can reach a network can be made to
// agree with whatever it fetches, so nothing in this command's import graph,
// for the browser build or the host build, may be able to open a connection
// or start a process: no net (beyond pure parsing), net/http, crypto/tls or
// os/exec. internal/bundle, internal/attest and internal/mechanics are in
// that graph; they read Horizon, SEP-1, StellarExpert, asset-list, clock-skew
// and replay data through the net-free data packages (internal/*/…data,
// internal/replay/recording) for exactly this reason.
func TestVerifierImportGraphHasNoNetwork(t *testing.T) {
	for _, target := range []struct{ goos, goarch string }{
		{"js", "wasm"},
		{"", ""}, // the host build
	} {
		name := "host"
		if target.goos != "" {
			name = target.goos + "/" + target.goarch
		}
		t.Run(name, func(t *testing.T) {
			cmd := exec.Command("go", "list", "-deps", ".")
			cmd.Env = os.Environ()
			if target.goos != "" {
				cmd.Env = append(cmd.Env, "GOOS="+target.goos, "GOARCH="+target.goarch)
			}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			out, err := cmd.Output()
			if err != nil {
				t.Fatalf("go list -deps: %v\n%s", err, stderr.String())
			}
			deps := strings.Fields(string(out))
			if len(deps) < 20 {
				t.Fatalf("go list -deps returned %d packages; the check would prove nothing", len(deps))
			}
			for _, p := range deps {
				forbidden := p == "os/exec" || p == "crypto/tls" || p == "plugin" ||
					((p == "net" || strings.HasPrefix(p, "net/")) && !pureNet[p])
				if forbidden {
					t.Errorf("the offline verifier imports %s; run `go list -deps -f '{{.ImportPath}}: {{.Imports}}' ./cmd/assay-wasm` to find the path", p)
				}
			}
		})
	}
}
