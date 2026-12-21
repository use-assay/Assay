//! Replays every committed regression input through the fuzz harness as an
//! ordinary test.
//!
//! `regressions/registry_sequences/` holds every crash input the fuzzer has
//! found, committed once the bug is fixed so it can never come back. This test
//! runs on the pinned stable toolchain with plain `cargo test`: no nightly, no
//! cargo-fuzz, no libFuzzer runtime.
//!
//! The named sequences below are the orderings #611 calls out, written by hand
//! so they run even before the fuzzer has found anything.

use std::fs;
use std::path::Path;

use assay_registry_fuzz::{run, run_bytes, Input, Item, Op};

fn item(asset: u8, severity: u8, flags: u8, version: u8) -> Item {
    Item {
        asset,
        severity,
        flags,
        hash: asset,
        version,
    }
}

/// Plain asset slots are 0..4; principals 0..3; principal 0 starts as admin.
#[test]
fn revoked_then_admin_moves_then_batch_fails_then_gate_reads() {
    run(&Input {
        ops: vec![
            Op::Attest {
                caller: 0,
                item: item(0, 0, 0, 4),
            },
            Op::Revoke {
                caller: 0,
                asset: 0,
            },
            Op::TransferAdmin { caller: 0, to: 1 },
            Op::AcceptAdmin { caller: 1 },
            // The old admin can no longer write.
            Op::Attest {
                caller: 0,
                item: item(0, 0, 0, 4),
            },
            // A batch with one clawback-below-high element writes nothing.
            Op::AttestMany {
                caller: 1,
                items: vec![item(0, 0, 0, 4), item(1, 1, 4, 4), item(2, 0, 0, 4)],
            },
            Op::Gate {
                asset: 0,
                max_severity: 255,
                mask: 0,
                max_age: 0,
            },
            Op::Gate {
                asset: 2,
                max_severity: 255,
                mask: 0,
                max_age: 0,
            },
        ],
    });
}

/// A former admin's address becomes attestable once it is no longer admin,
/// and the new admin's address stops being attestable.
#[test]
fn admin_address_validity_follows_the_role() {
    run(&Input {
        ops: vec![
            // Slot 4 is principal 0, the admin: refused.
            Op::Attest {
                caller: 0,
                item: item(4, 0, 0, 4),
            },
            Op::TransferAdmin { caller: 0, to: 1 },
            Op::AcceptAdmin { caller: 1 },
            // Principal 0 is no longer admin, so its address is a valid asset.
            Op::Attest {
                caller: 1,
                item: item(4, 0, 0, 4),
            },
            // Slot 5 is principal 1, now the admin: refused.
            Op::Attest {
                caller: 1,
                item: item(5, 0, 0, 4),
            },
            Op::Gate {
                asset: 4,
                max_severity: 0,
                mask: 0,
                max_age: 0,
            },
        ],
    });
}

/// Pending transfers: a stranger cannot accept, a cancelled proposal cannot be
/// accepted, and the proposing admin keeps writing throughout.
#[test]
fn cancelled_transfer_cannot_be_accepted() {
    run(&Input {
        ops: vec![
            Op::TransferAdmin { caller: 0, to: 2 },
            Op::AcceptAdmin { caller: 1 },
            Op::CancelAdminTransfer { caller: 2 },
            Op::CancelAdminTransfer { caller: 0 },
            Op::AcceptAdmin { caller: 2 },
            Op::Attest {
                caller: 0,
                item: item(3, 3, 6, 1),
            },
            Op::Reinit { to: 2 },
        ],
    });
}

/// Freshness and versions over time: stale reads refuse, a re-attestation
/// under another encoding replaces the stored version (#609), and out-of-range
/// versions and oversized batches are refused without side effects.
#[test]
fn time_versions_and_batch_bounds() {
    run(&Input {
        ops: vec![
            Op::Attest {
                caller: 0,
                item: item(0, 2, 2, 3),
            },
            Op::AdvanceTime { secs: 600 },
            Op::Gate {
                asset: 0,
                max_severity: 2,
                mask: 4,
                max_age: 599,
            },
            Op::Gate {
                asset: 0,
                max_severity: 2,
                mask: 4,
                max_age: 600,
            },
            Op::Attest {
                caller: 0,
                item: item(0, 2, 2, 4),
            },
            Op::Attest {
                caller: 0,
                item: item(1, 0, 0, 0),
            },
            Op::Attest {
                caller: 0,
                item: item(1, 0, 0, 5),
            },
            Op::AttestMany {
                caller: 0,
                items: (0..31).map(|i| item(i % 4, 0, 0, 4)).collect(),
            },
            Op::RevokeMany {
                caller: 0,
                assets: vec![0, 1],
            },
            Op::RevokeMany {
                caller: 0,
                assets: vec![0, 0],
            },
        ],
    });
}

fn replay_dir(dir: &Path) -> usize {
    let Ok(entries) = fs::read_dir(dir) else {
        return 0;
    };
    let mut n = 0;
    let mut paths: Vec<_> = entries.filter_map(|e| e.ok().map(|e| e.path())).collect();
    paths.sort();
    for path in paths {
        if !path.is_file() || path.extension().is_some_and(|e| e == "md") {
            continue;
        }
        let data = fs::read(&path).expect("read regression input");
        eprintln!("replaying {}", path.display());
        run_bytes(&data);
        n += 1;
    }
    n
}

/// Every committed regression input replays cleanly. The fuzzer's working
/// corpus (`corpus/`) is not committed and not replayed here: it is large,
/// machine-specific and already covered by the fuzzing run itself.
#[test]
fn committed_inputs_replay() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let n = replay_dir(&root.join("regressions/registry_sequences"));
    assert!(
        n > 0,
        "no committed regression inputs found; the canary should be there"
    );
    eprintln!("replayed {n} committed input(s)");
}
