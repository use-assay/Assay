// Command sbom prints a CycloneDX SBOM for a Go binary, read from the build
// information embedded in it. The release workflow runs it on the published
// binary (#782):
//
//	go run ./cmd/sbom dist/assay > dist/assay.cdx.json
package main

import (
	"fmt"
	"io"
	"os"

	"github.com/use-assay/assay/internal/sbom"
)

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 {
		_, _ = fmt.Fprintln(stderr, "usage: sbom BINARY")
		return 2
	}
	doc, err := sbom.FromFile(args[0])
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "sbom:", err)
		return 1
	}
	out, err := doc.Marshal()
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "sbom:", err)
		return 1
	}
	if _, err := stdout.Write(out); err != nil {
		_, _ = fmt.Fprintln(stderr, "sbom:", err)
		return 1
	}
	return 0
}
