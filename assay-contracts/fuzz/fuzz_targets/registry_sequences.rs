//! cargo-fuzz entry point. All logic, including the invariants, is in the
//! library so `cargo test` can replay regressions without libFuzzer.
#![no_main]

use assay_registry_fuzz::{run, Input};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|input: Input| {
    run(&input);
});
