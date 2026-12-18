import { describe, it } from 'node:test';
import assert from 'node:assert';
import { readFileSync } from 'node:fs';
import { xdr, nativeToScVal } from '@stellar/stellar-sdk';
import { parseSafetyOption } from './reader.js';

const HASH = 'abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789';

// One sample per Safety field: what the contract stores, and what the reader
// must return for it. No sample is a value the reader could produce by default.
const SAMPLES: Record<string, { stored: unknown; read: unknown }> = {
  severity: { stored: 1, read: 1 },
  flags: { stored: 2, read: 2 },
  evidence_hash: { stored: Buffer.from(HASH, 'hex'), read: HASH },
  attested_at: { stored: 1727352000n, read: 1727352000n },
  preimage_version: { stored: 4, read: 4 },
};

function storedSafety(fields = Object.keys(SAMPLES)): xdr.ScVal {
  return nativeToScVal(Object.fromEntries(fields.map((f) => [f, SAMPLES[f].stored])));
}

/** The field names of `pub struct Safety` in a file, relative to the repository root. */
function safetyFields(path: string): string[] {
  // This file runs from examples/typescript-frontend/dist.
  const source = readFileSync(new URL(`../../../${path}`, import.meta.url), 'utf8');
  const body = source.match(/pub struct Safety \{([^}]*)\}/);
  assert.ok(body, `no "pub struct Safety" in ${path}`);
  return [...body[1].matchAll(/^\s*pub (\w+):/gm)].map((m) => m[1]);
}

describe('Safety layout', () => {
  // The contract source is the layout; docs/contract-interface.md is what
  // integrators copy it from. A field in either that the reader drops fails here.
  for (const path of [
    'assay-contracts/contracts/safety-registry/src/lib.rs',
    'docs/contract-interface.md',
  ]) {
    it(`handles every field in ${path}`, () => {
      const fields = safetyFields(path);
      assert.deepStrictEqual(
        [...fields].sort(),
        Object.keys(SAMPLES).sort(),
        'Safety changed: update the reader, then add a sample for the new field'
      );
      assert.deepStrictEqual(
        { ...parseSafetyOption(storedSafety(fields)) },
        Object.fromEntries(fields.map((f) => [f, SAMPLES[f].read]))
      );
    });
  }
});

describe('parseSafetyOption', () => {
  it('parses scvVoid as null (unattested / None)', () => {
    const voidVal = xdr.ScVal.scvVoid();
    const result = parseSafetyOption(voidVal);
    assert.strictEqual(result, null);
  });

  it('parses the four-field record the live testnet registry returns', () => {
    const fields = ['severity', 'flags', 'evidence_hash', 'attested_at'];
    assert.deepStrictEqual(parseSafetyOption(storedSafety(fields)), {
      severity: 1,
      flags: 2,
      evidence_hash: HASH,
      attested_at: 1727352000n,
      preimage_version: null,
    });
  });

  it('refuses a record with a missing field instead of reading it as clear', () => {
    for (const missing of ['severity', 'flags', 'evidence_hash', 'attested_at']) {
      const fields = Object.keys(SAMPLES).filter((f) => f !== missing);
      assert.throws(() => parseSafetyOption(storedSafety(fields)), new RegExp(`no ${missing}`));
    }
  });
});
