//go:build js && wasm

package main

import (
	"encoding/json"
	"syscall/js"

	"github.com/use-assay/assay/internal/bundle"
)

// main registers assayVerifier on the JavaScript global object and then
// blocks, so the registered function stays callable:
//
//	assayVerifier.verifyBundle(bytes: Uint8Array, onChainHash?: string) -> Result
//	assayVerifier.info -> { verifier, bundle_format }
//
// If the page defined assayVerifierReady before starting the module, it is
// called once registration is done.
func main() {
	verify := js.FuncOf(func(_ js.Value, args []js.Value) any {
		if len(args) < 1 || !args[0].InstanceOf(js.Global().Get("Uint8Array")) {
			return parse(`{"outcome":"unverifiable","error":"verifyBundle takes the bundle as a Uint8Array"}`)
		}
		archive := make([]byte, args[0].Get("length").Int())
		js.CopyBytesToGo(archive, args[0])
		onChain := ""
		if len(args) > 1 && args[1].Type() == js.TypeString {
			onChain = args[1].String()
		}
		return parse(verifyJSON(archive, onChain))
	})
	infoJSON, _ := json.Marshal(info)
	js.Global().Set("assayVerifier", js.ValueOf(map[string]any{
		"verifyBundle": verify,
		"info":         parse(string(infoJSON)),
	}))
	if ready := js.Global().Get("assayVerifierReady"); ready.Type() == js.TypeFunction {
		ready.Invoke()
	}
	select {}
}

func parse(s string) js.Value { return js.Global().Get("JSON").Call("parse", s) }

// moduleInfo identifies the module to a page that loads it, so the page can
// refuse a module that reads a different bundle format than it expects.
type moduleInfo struct {
	Verifier     string `json:"verifier"`
	BundleFormat int    `json:"bundle_format"`
}

var info = moduleInfo{Verifier: "assay-wasm", BundleFormat: bundle.FormatVersion}
