//go:build !(js && wasm)

package main

import (
	"fmt"
	"os"
)

// main on the host verifies a bundle file and prints the same JSON the
// WebAssembly build returns to JavaScript:
//
//	assay-wasm BUNDLE [ON_CHAIN_EVIDENCE_HASH]
//
// Exit codes follow `assay verify -bundle`: 0 ok, 1 mismatch, 4 unverifiable.
func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	if len(args) < 1 || len(args) > 2 {
		fmt.Fprintln(os.Stderr, "usage: assay-wasm BUNDLE [ON_CHAIN_EVIDENCE_HASH]\n\n"+
			"Build for the browser with: GOOS=js GOARCH=wasm go build ./cmd/assay-wasm")
		return 2
	}
	archive, err := os.ReadFile(args[0])
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 4
	}
	onChain := ""
	if len(args) == 2 {
		onChain = args[1]
	}
	out := verifyJSON(archive, onChain)
	fmt.Println(out)
	return exitCode(out)
}
