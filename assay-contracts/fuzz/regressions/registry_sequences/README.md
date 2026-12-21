# Regression inputs for `registry_sequences`

Every file here (other than this README) is a raw libFuzzer input that
`tests/regressions.rs` replays through the harness on every CI run, with plain
`cargo test` on the pinned stable toolchain.

When the fuzzer finds a crash, it writes the input to
`artifacts/registry_sequences/crash-<sha1>`. Fix the bug, then commit that file
here under a name that says what it caught, so the ordering can never regress
unnoticed. Reproduce one directly with:

    cargo +nightly fuzz run registry_sequences regressions/registry_sequences/<file>

## Inputs

| File | Origin | What it pins |
| --- | --- | --- |
| `canary-clawback-below-high-a1df65df` | Found by the fuzzer in seconds against a deliberately broken registry with the confiscation check removed from `validate_attestation`. No crash has been found against the real contract. | An `attest` of clawback below `SEVERITY_HIGH` must be refused with `InconsistentAttestation`. Kept as a canary: it replays cleanly against the real contract and fails if that check regresses. |
