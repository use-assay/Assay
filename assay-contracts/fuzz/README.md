# Registry sequence fuzzer

`registry_sequences` drives random sequences of every state-changing registry
entrypoint (`attest`, `attest_many`, `revoke`, `revoke_many`, `transfer_admin`,
`accept_admin`, `cancel_admin_transfer`, a repeated `init`) interleaved with
ledger-time advances and gate reads (`is_safe`, `is_safe_masked`, `quorum`,
`get_safety_many`) against one registry, using the SDK's `arbitrary` support
and testutils host ([#611](https://github.com/use-assay/Assay/issues/611)).

The registry's property tests cover one entrypoint at a time. The fail-closed
claim is about orderings: an attestation is revoked, the admin moves, a batch
fails, then a gate reads. This target finds orderings nobody wrote a test for.

## Invariants

A plain-Rust reference model runs alongside the contract. After **every**
step the harness checks (see the module docs in [`src/lib.rs`](src/lib.rs)):

1. **Never attested is refused.** Every asset the model holds nothing for reads
   `None`, and `is_safe(asset, u32::MAX, 0)` and `is_safe_masked(asset, 0, 0)`
   (the most permissive arguments) both return `false`.
2. **Clawback below high never reaches storage.** Every stored `Safety` with
   `MECH_CLAWBACK_ENABLED` has `severity >= SEVERITY_HIGH`, and its
   `preimage_version` is in `MIN_PREIMAGE_VERSION..=MAX_PREIMAGE_VERSION`.
3. **Only the current admin's writes succeed.** A successful admin-gated write
   was authorized by the address that was admin when it was called;
   `accept_admin` succeeds only for the pending admin; `admin()` and
   `pending_admin()` always match the model.
4. **Rejected calls change nothing.** Storage equals the model after every
   step, and the model only changes on a predicted success.

Each call's outcome (success, the exact contract error, or an authorization
abort) is also predicted and compared, so a change in which typed error a
caller sees is caught as well.

Addresses come from a small fixed pool (four assets, the three principals that
can be admin, the registry itself and an account address), so operations
collide on the same state. A principal is an invalid asset exactly while it is
the admin.

## Running

    cd assay-contracts/fuzz
    cargo +nightly fuzz run registry_sequences -- -max_total_time=60

CI pins `nightly-2026-12-17` and `cargo-fuzz 0.13.2` and runs the target for
60 seconds with `--sanitizer none`: the contract and the harness are safe Rust
with no `unsafe`, so AddressSanitizer finds nothing extra and halves
throughput.

**macOS.** The registry crate is also a `cdylib`, and Apple's linker refuses
the instrumented dylib cargo builds for it. Disable the sanitizer and let the
dylib resolve coverage symbols at load time:

    RUSTFLAGS="-Clink-arg=-undefined -Clink-arg=dynamic_lookup" \
      cargo +nightly fuzz run -s none registry_sequences -- -max_total_time=60

## Regressions

Committed crash inputs live in [`regressions/registry_sequences/`](regressions/registry_sequences/)
and replay under plain `cargo test` (stable, no cargo-fuzz):

    cd assay-contracts/fuzz && cargo test --locked

The same test file also runs the hand-written sequences #611 describes.
