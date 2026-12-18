// Conformance test for the WebAssembly bundle verifier (#631): the module,
// loaded the way a browser loads it, must return for every fixture in
// testdata/cases.json exactly the result the native verifier recorded there.
// The native side of the same file is TestConformanceFixtures and
// TestVerifyBundleMatchesConformanceFixtures, so wasm == native.
//
//   GOOS=js GOARCH=wasm go build -trimpath -ldflags='-s -w' -o assay.wasm ./cmd/assay-wasm
//   node cmd/assay-wasm/conformance.mjs "$(go env GOROOT)/lib/wasm/wasm_exec.js" assay.wasm
//
// `make verifier-wasm-conformance` does both. Node 20 or later.

import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const [wasmExec, wasmPath] = process.argv.slice(2);
if (!wasmExec || !wasmPath) {
  console.error("usage: node conformance.mjs WASM_EXEC_JS ASSAY_WASM");
  process.exit(2);
}

// wasm_exec.js is the Go toolchain's loader; it defines globalThis.Go.
await import(pathToFileURL(resolve(wasmExec)).href);

const ready = new Promise((resolveReady) => {
  globalThis.assayVerifierReady = resolveReady;
});
const go = new globalThis.Go();
const { instance } = await WebAssembly.instantiate(readFileSync(wasmPath), go.importObject);
go.run(instance); // never resolves: the module blocks to keep verifyBundle callable
await ready;

const verifier = globalThis.assayVerifier;
assert.equal(typeof verifier?.verifyBundle, "function", "module did not register assayVerifier.verifyBundle");
assert.equal(verifier.info.verifier, "assay-wasm");

const testdata = join(dirname(fileURLToPath(import.meta.url)), "testdata");
const cases = JSON.parse(readFileSync(join(testdata, "cases.json"), "utf8"));
assert.ok(cases.length >= 10, `only ${cases.length} conformance cases`);

let failed = 0;
for (const c of cases) {
  const bytes = new Uint8Array(readFileSync(join(testdata, c.file)));
  const got = c.on_chain === undefined ? verifier.verifyBundle(bytes) : verifier.verifyBundle(bytes, c.on_chain);
  try {
    assert.equal(got.outcome, c.outcome, "outcome class");
    assert.deepStrictEqual(got, c.expected);
    console.log(`ok    ${c.name} (${got.outcome})`);
  } catch (err) {
    failed++;
    console.log(`FAIL  ${c.name}\n${err.message}`);
  }
}

// Not a Uint8Array: refused as unverifiable, never a crash.
const refused = verifier.verifyBundle("not bytes");
assert.equal(refused.outcome, "unverifiable");
// The page refuses a module reading a different format; the module must say.
assert.ok(Number.isInteger(verifier.info.bundle_format) && verifier.info.bundle_format >= 1, "info.bundle_format");

if (failed > 0) {
  console.error(`${failed} of ${cases.length} conformance cases failed: the WebAssembly verifier disagrees with the native one`);
  process.exit(1);
}
console.log(`all ${cases.length} conformance cases agree with the native verifier`);
process.exit(0);
