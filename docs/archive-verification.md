# Point-in-time flag verification from history archives

`assay verify -at-ledger <N>` reads an issuer account's authorization flags
from a Stellar history archive checkpoint instead of from a live scan
(issue #627). It answers: "what were this issuer's flags at ledger N?"

## Usage

```sh
assay verify -at-ledger 12345678 -archive-url https://history.stellar.org/prd/core-testnet/core_testnet_001 GABC...ISSUER
assay verify -at-ledger 12345678 -json GABC...ISSUER
```

`-archive-url` defaults to the SDF testnet archive and can also be set with
`ASSAY_ARCHIVE_URL`. The command exits non-zero with a clear error if the
archive is unreachable, the checkpoint header is malformed, a bucket file
does not hash to its name, or the issuer account is absent from the
checkpoint.

## What is verified and what is trusted

1. **Checkpoint math**: ledger N maps to the checkpoint ledger that contains
   it (every 64 ledgers, ending at `N | 63`). The archive path
   `history/xx/xx/xx/xx/checkpoint-xxxxxxxx/` is derived from that ledger.
2. **Header**: `ledger-<checkpoint>.xdr` is fetched and parsed through
   `bucketListHash`, and the checkpoint ledger sequence is checked to match.
3. **Bucket hashes**: every bucket file downloaded for the checkpoint is hashed
   with SHA-256 and must equal the hash in its `bucket-<64hex>` file name.
   A tampered bucket is refused before any entry is decoded.
4. **Account flags**: the verified bucket bytes are searched for the exact
   ACCOUNT ledger-entry frame (`LedgerEntryData` discriminant 0, ED25519
   PublicKey discriminant 0, then the 32-byte issuer key) and the flags are
   decoded with `differential.ParseAccountFlags`, the same parser used for
   Soroban RPC. No flag is fabricated if the frame is not found.

Trusted inputs, stated plainly: the archive URL itself, TLS to that host, and
the SHA-256 collision resistance of bucket names. The command verifies bucket
content against bucket names, but it does not recursively verify the
`bucketListHash` against the individual bucket hashes (a follow-up), and it
uses the archive server's directory listing to discover bucket files. An
archive that selectively hides a bucket would make the account appear absent
rather than returning wrong flags.

## Relationship to `-differential`

`-differential` compares live Horizon and Soroban RPC readings. `-at-ledger`
is for disputes about what the ledger said at a past point: it reads the
archive directly, bypasses Horizon and the registry contract, and reports the
checkpoint and flags as JSON or text. It does not write an attestation.

## Tests

`internal/archive/archive_test.go` covers checkpoint boundaries, rejection of
a mismatched bucket hash, header/flags decoding from synthetic XDR, and an
end-to-end `FlagsAtLedger` run against a local HTTP archive. No network is
used in tests.
