#![cfg(test)]

extern crate std;

pub mod fail_closed;

use super::*;
use soroban_sdk::{
    symbol_short,
    testutils::{Address as _, EnvTestConfig, Events as _, Ledger as _, MockAuth, MockAuthInvoke},
    vec, BytesN, Env, IntoVal, Map, Symbol, Vec,
};

fn setup() -> (Env, SafetyRegistryClient<'static>, Address) {
    let env = Env::default();
    env.mock_all_auths();

    let contract_id = env.register(SafetyRegistry, ());
    let client = SafetyRegistryClient::new(&env, &contract_id);
    let admin = Address::generate(&env);
    client.init(&admin);

    (env, client, admin)
}

fn cost_setup() -> (Env, SafetyRegistryClient<'static>, Address) {
    let env = Env::new_with_config(EnvTestConfig {
        capture_snapshot_at_drop: false,
    });
    env.mock_all_auths();

    let contract_id = env.register(SafetyRegistry, ());
    let client = SafetyRegistryClient::new(&env, &contract_id);
    let admin = Address::generate(&env);
    client.init(&admin);

    (env, client, admin)
}

fn hash(env: &Env) -> BytesN<32> {
    BytesN::from_array(env, &[7u8; 32])
}

/// The encoding every Go scan report is written under today
/// (`assay-evidence-v4`). The registry stores whatever version the writer
/// names (#609); the tests that are not about the version name this one.
const PREIMAGE_V4: u32 = 4;

#[test]
fn unattested_asset_returns_none() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    assert_eq!(client.get_safety(&asset), None);
}

/// The most important test in this contract. An asset nobody has ever scanned
/// must never be treated as safe.
#[test]
fn gate_fails_closed_on_unattested_asset() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    assert!(!client.is_safe(&asset, &SEVERITY_CRITICAL, &0));
    assert!(!client.is_safe(&asset, &SEVERITY_CLEAR, &0));
}

#[test]
fn attest_then_read_roundtrips() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);
    env.ledger().set_timestamp(1_000);

    client.attest(
        &asset,
        &SEVERITY_MEDIUM,
        &MECH_AUTH_REVOCABLE,
        &hash(&env),
        &PREIMAGE_V4,
    );

    let got = client.get_safety(&asset).expect("attestation should exist");
    assert_eq!(got.severity, SEVERITY_MEDIUM);
    assert_eq!(got.flags, MECH_AUTH_REVOCABLE);
    assert_eq!(got.attested_at, 1_000);
    assert_eq!(got.evidence_hash, hash(&env));
    assert_eq!(got.preimage_version, 4);
}

#[test]
fn gate_admits_within_threshold_and_blocks_above() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    client.attest(
        &asset,
        &SEVERITY_MEDIUM,
        &MECH_AUTH_REVOCABLE,
        &hash(&env),
        &PREIMAGE_V4,
    );

    assert!(client.is_safe(&asset, &SEVERITY_MEDIUM, &0));
    assert!(client.is_safe(&asset, &SEVERITY_HIGH, &0));
    assert!(!client.is_safe(&asset, &SEVERITY_LOW, &0));
    assert!(!client.is_safe(&asset, &SEVERITY_CLEAR, &0));
}

#[test]
fn stale_attestation_fails_closed() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    env.ledger().set_timestamp(1_000);
    client.attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);
    assert!(client.is_safe(&asset, &SEVERITY_MEDIUM, &600));

    env.ledger().set_timestamp(1_000 + 601);
    assert!(!client.is_safe(&asset, &SEVERITY_MEDIUM, &600));

    // max_age_secs = 0 disables the freshness requirement.
    assert!(client.is_safe(&asset, &SEVERITY_MEDIUM, &0));
}

/// The registry's deployed contract uses zero to opt out of freshness checks
/// on every read gate. `assay_gate::check_policy` intentionally uses a strict
/// zero-second window instead; the cross-API difference is documented in
/// `docs/contract-interface.md`.
#[test]
fn zero_max_age_disables_freshness_across_registry_gates() {
    let (env, client, admin) = setup();
    let asset = Address::generate(&env);

    env.ledger().set_timestamp(1_000);
    client.attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);
    env.ledger().set_timestamp(1_601);

    assert!(client.is_safe(&asset, &SEVERITY_CLEAR, &0));
    assert!(client.is_safe_masked(&asset, &0, &0));

    match client.quorum(&asset, &vec![&env, admin.clone()], &1, &0) {
        Quorum::Met(safety) => assert_eq!(safety.attested_at, 1_000),
        other => panic!("expected stale attestation to count at zero age, got {other:?}"),
    }
    assert!(client.is_safe_quorum(&asset, &vec![&env, admin], &1, &SEVERITY_CLEAR, &0,));
}

#[test]
fn attestation_from_the_future_does_not_underflow() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    env.ledger().set_timestamp(5_000);
    client.attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);
    env.ledger().set_timestamp(1_000);

    assert!(client.is_safe(&asset, &SEVERITY_MEDIUM, &600));
}

/// Confiscation capability must not be expressible below High. The writer
/// rejects it so a reader can rely on the invariant.
#[test]
fn attest_rejects_clawback_below_high() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    let err = client
        .try_attest(
            &asset,
            &SEVERITY_MEDIUM,
            &MECH_CLAWBACK_ENABLED,
            &hash(&env),
            &PREIMAGE_V4,
        )
        .expect_err("clawback below high must be rejected");

    assert_eq!(err, Ok(Error::InconsistentAttestation));
}

#[test]
fn attest_rejects_out_of_range_severity() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    let err = client
        .try_attest(
            &asset,
            &(SEVERITY_CRITICAL + 1),
            &0,
            &hash(&env),
            &PREIMAGE_V4,
        )
        .expect_err("severity above critical must be rejected");

    assert_eq!(err, Ok(Error::InvalidSeverity));
}

// ---------------------------------------------------------------------------
// Asset address validation (#349)
// ---------------------------------------------------------------------------

/// The registry is not an asset. A write keyed on the registry's own address
/// would store `DataKey::Safety(registry)` inside the registry, and its event
/// would read as the registry attesting itself — so it is refused outright
/// rather than left to be harmless-looking pollution.
#[test]
fn attest_rejects_the_registrys_own_address() {
    let (env, client, _) = setup();

    let err = client
        .try_attest(
            &client.address.clone(),
            &SEVERITY_CLEAR,
            &0,
            &hash(&env),
            &PREIMAGE_V4,
        )
        .expect_err("the registry must not attest itself");

    assert_eq!(err, Ok(Error::InvalidAsset));
    assert_eq!(client.get_safety(&client.address), None);
    assert_eq!(
        env.events().all().filter_by_contract(&client.address),
        vec![&env],
        "a rejected address must publish no event"
    );
}

/// The admin is the writer, never the subject. The admin is usually an
/// account, which the type check below already covers, so this pins the direct
/// comparison too — `init` accepts any `Address`, including a contract.
#[test]
fn attest_rejects_the_admin_address() {
    let (env, client, admin) = setup();

    let err = client
        .try_attest(&admin, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4)
        .expect_err("the admin address is not an asset");

    assert_eq!(err, Ok(Error::InvalidAsset));
    assert_eq!(client.get_safety(&admin), None);
}

/// A Stellar Asset Contract is a contract, so an account address can be ruled
/// out by reading the address's type tag alone. This is the fat-finger case
/// the check exists for: pasting an issuer account where a SAC address belongs
/// would otherwise be keyed, rented and published as if it were the asset.
#[test]
fn attest_rejects_a_non_contract_address() {
    let (env, client, _) = setup();
    // The live attester/admin account from docs/deployment.md: a real G… key,
    // the exact string a mis-paste would produce.
    let issuer_account = Address::from_str(
        &env,
        "GALIEUOBDLTFJHTVH5E3MT2BMDTQ3PKMX2U6BRXVKLEB7ARFORFNNMVY",
    );

    let err = client
        .try_attest(
            &issuer_account,
            &SEVERITY_CLEAR,
            &0,
            &hash(&env),
            &PREIMAGE_V4,
        )
        .expect_err("an account address can never be a Stellar Asset Contract");

    assert_eq!(err, Ok(Error::InvalidAsset));
    // Nothing keyed and nothing published: refused, not recorded.
    assert_eq!(client.get_safety(&issuer_account), None);
    assert_eq!(
        env.events().all().filter_by_contract(&client.address),
        vec![&env]
    );
}

/// The address rule is enforced on the batch path by the same shared
/// validation, so a bad address in the middle of a batch writes nothing —
/// not the elements before it, not the elements after it, not itself.
#[test]
fn batch_with_an_invalid_asset_address_writes_nothing() {
    let (env, client, admin) = setup();
    let before = Address::generate(&env);
    let after = Address::generate(&env);

    for offender in [
        admin.clone(),
        client.address.clone(),
        Address::from_str(
            &env,
            "GALIEUOBDLTFJHTVH5E3MT2BMDTQ3PKMX2U6BRXVKLEB7ARFORFNNMVY",
        ),
    ] {
        let err = client
            .try_attest_many(&vec![
                &env,
                att(&env, &before, SEVERITY_CLEAR, 0),
                att(&env, &offender, SEVERITY_CLEAR, 0),
                att(&env, &after, SEVERITY_CLEAR, 0),
            ])
            .expect_err("a batch containing an invalid address must be rejected");

        assert_eq!(err, Ok(Error::InvalidAsset));

        assert_eq!(
            client.get_safety(&before),
            None,
            "element before the bad one"
        );
        assert_eq!(client.get_safety(&after), None, "element after the bad one");
        assert_eq!(
            client.get_safety(&offender),
            None,
            "the invalid element itself"
        );
        assert_eq!(
            env.events().all().filter_by_contract(&client.address),
            vec![&env],
            "a rejected batch must publish no events"
        );
    }
}

/// Even if a bad attestation somehow existed, a gate below High must not admit
/// a confiscation-capable asset.
#[test]
fn gate_blocks_confiscation_below_high_threshold() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    client.attest(
        &asset,
        &SEVERITY_HIGH,
        &(MECH_CLAWBACK_ENABLED | MECH_AUTH_REVOCABLE),
        &hash(&env),
        &PREIMAGE_V4,
    );

    assert!(!client.is_safe(&asset, &SEVERITY_MEDIUM, &0));
    assert!(client.is_safe(&asset, &SEVERITY_HIGH, &0));
}

#[test]
fn init_is_single_shot() {
    let (env, client, _) = setup();
    let other = Address::generate(&env);

    let err = client.try_init(&other).expect_err("second init must fail");
    assert_eq!(err, Ok(Error::AlreadyInitialized));
}

/// attest() requires auth from the admin set at init time. An unsigned call
/// without authorization must be rejected.
/// An empty forbidden_mask must NOT become a blanket allow for unattested
/// assets. The gate still requires that an attestation exists.
#[test]
fn masked_gate_fails_closed_on_unattested_asset() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    assert!(!client.is_safe_masked(&asset, &0, &0));
    assert!(!client.is_safe_masked(&asset, &u32::MAX, &0));
}

#[test]
fn masked_gate_admits_when_no_forbidden_bit_is_set() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    // Freeze-capable but not confiscation-capable.
    client.attest(
        &asset,
        &SEVERITY_MEDIUM,
        &MECH_AUTH_REVOCABLE,
        &hash(&env),
        &PREIMAGE_V4,
    );

    // A policy that only refuses confiscation admits this asset.
    assert!(client.is_safe_masked(&asset, &POLICY_MASK_CONFISCATION_ONLY, &0));
    // A freeze-inclusive policy refuses it.
    assert!(!client.is_safe_masked(&asset, &POLICY_MASK_FREEZE_INCLUSIVE, &0));
}

#[test]
fn masked_gate_blocks_confiscation_capable_asset() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    client.attest(
        &asset,
        &SEVERITY_HIGH,
        &(MECH_AUTH_REVOCABLE | MECH_CLAWBACK_ENABLED),
        &hash(&env),
        &PREIMAGE_V4,
    );

    assert!(!client.is_safe_masked(&asset, &POLICY_MASK_CONFISCATION_ONLY, &0));
    assert!(!client.is_safe_masked(&asset, &POLICY_MASK_FREEZE_INCLUSIVE, &0));
}

#[test]
fn masked_gate_all_bits_blocks_any_attested_flag() {
    let (env, client, _) = setup();
    let clean = Address::generate(&env);
    let dirty = Address::generate(&env);

    // Zero flags: an all-bits mask admits it (no forbidden bit is set).
    client.attest(&clean, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);
    assert!(client.is_safe_masked(&clean, &u32::MAX, &0));

    // Any flag set: an all-bits mask refuses it.
    client.attest(
        &dirty,
        &SEVERITY_LOW,
        &MECH_AUTH_REQUIRED,
        &hash(&env),
        &PREIMAGE_V4,
    );
    assert!(!client.is_safe_masked(&dirty, &u32::MAX, &0));
}

#[test]
fn masked_gate_stale_attestation_fails_closed() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    env.ledger().set_timestamp(1_000);
    client.attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);
    assert!(client.is_safe_masked(&asset, &POLICY_MASK_CONFISCATION_ONLY, &600));

    env.ledger().set_timestamp(1_000 + 601);
    assert!(!client.is_safe_masked(&asset, &POLICY_MASK_CONFISCATION_ONLY, &600));

    // max_age_secs = 0 disables the freshness requirement.
    assert!(client.is_safe_masked(&asset, &POLICY_MASK_CONFISCATION_ONLY, &0));
}

/// A successful attest emits one event with topics ("attest", asset) and every
/// remaining field needed to reconstruct the stored Safety. Events published
/// by this contract are isolated with filter_by_contract so auth-machinery
/// events elsewhere in the environment do not confuse the assertion.
#[test]
fn attest_emits_reconstructable_event_on_success() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);
    env.ledger().set_timestamp(1_234);

    client.attest(
        &asset,
        &SEVERITY_MEDIUM,
        &MECH_AUTH_REVOCABLE,
        &hash(&env),
        &PREIMAGE_V4,
    );

    // Data is the Map produced by #[contractevent]: field-name Symbols to
    // their values. Building it this way makes what a consumer decoding the
    // event will see explicit.
    let mut data = Map::<Symbol, soroban_sdk::Val>::new(&env);
    data.set(Symbol::new(&env, "attested_at"), 1_234u64.into_val(&env));
    data.set(
        Symbol::new(&env, "evidence_hash"),
        hash(&env).into_val(&env),
    );
    data.set(
        Symbol::new(&env, "flags"),
        MECH_AUTH_REVOCABLE.into_val(&env),
    );
    data.set(Symbol::new(&env, "preimage_version"), 4u32.into_val(&env));
    data.set(
        Symbol::new(&env, "severity"),
        SEVERITY_MEDIUM.into_val(&env),
    );

    assert_eq!(
        env.events().all().filter_by_contract(&client.address),
        vec![
            &env,
            (
                client.address.clone(),
                (symbol_short!("attest"), asset).into_val(&env),
                data.into_val(&env),
            ),
        ],
    );
}

/// A rejected attestation must not publish an event; otherwise observers see
/// writes that never happened.
#[test]
fn attest_publishes_no_event_on_rejection() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    // InvalidSeverity.
    let _ = client.try_attest(
        &asset,
        &(SEVERITY_CRITICAL + 1),
        &0,
        &hash(&env),
        &PREIMAGE_V4,
    );
    // InconsistentAttestation.
    let _ = client.try_attest(
        &asset,
        &SEVERITY_MEDIUM,
        &MECH_CLAWBACK_ENABLED,
        &hash(&env),
        &PREIMAGE_V4,
    );
    // InvalidAsset.
    let _ = client.try_attest(
        &client.address.clone(),
        &SEVERITY_CLEAR,
        &0,
        &hash(&env),
        &PREIMAGE_V4,
    );

    assert_eq!(
        env.events().all().filter_by_contract(&client.address),
        vec![&env, /* empty: rejected attest calls must not emit events */],
    );
}

/// attest() requires auth from the admin set at init time. A non-admin
/// caller must be rejected. This test does not use mock_all_auths(), so
/// require_auth() on the admin address actually enforces.
#[test]
fn attest_rejects_no_auth_caller() {
    let env = Env::default();
    let contract_id = env.register(SafetyRegistry, ());
    let client = SafetyRegistryClient::new(&env, &contract_id);
    let admin = Address::generate(&env);
    client.init(&admin);

    let asset = Address::generate(&env);

    let err = client
        .try_attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4)
        .expect_err("unauthorized call must be rejected");

    assert!(err.is_err());
}

/// Verifies host behavior for archived persistent entries. An archived entry
/// is one whose TTL has expired (live_until < current ledger sequence).
/// Per CAP-0066 / Protocol 23, the host automatically restores archived entries
/// when they are accessed during a transaction (including simulation). The
/// restored entry receives a fresh TTL (current_sequence + min_persistent_ttl - 1).
/// This test documents the actual behavior: archived entries return the data
/// (Some(Safety)) with the original attested_at timestamp, making them
/// distinguishable from never-attested entries (which return None).
#[test]
fn archived_entry_auto_restored_and_readable() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    // Write an attestation at ledger 0 (default sequence)
    env.ledger().set_timestamp(1_000);
    client.attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);

    // Verify it's readable initially
    let initial = client.get_safety(&asset);
    assert!(
        initial.is_some(),
        "entry should be readable before archival"
    );
    let original_attested_at = initial.unwrap().attested_at;

    // Default min_persistent_entry_ttl is 4096, so live_until = 4095.
    // Advance sequence to 4096 to expire the entry.
    env.ledger().set_sequence_number(4096);

    // Read the archived entry via contract function.
    // In test mode with soroban-sdk 27.0.5, the host auto-restores the entry
    // and extends its TTL. The original attested_at is preserved.
    let archived = client.get_safety(&asset);

    // Archived entries are distinguishable from never-attested:
    // - Never attested: get_safety returns None
    // - Archived: get_safety returns Some(Safety) with original attested_at
    assert!(
        archived.is_some(),
        "archived entry should be auto-restored and readable"
    );
    assert_eq!(
        archived.unwrap().attested_at,
        original_attested_at,
        "attested_at preserved after restoration"
    );

    // The entry now has a fresh TTL (live_until = 4096 + 4095 = 8191)
    // This is verified by the test snapshot.
}

// ---------------------------------------------------------------------------
// Revocation (#86)
// ---------------------------------------------------------------------------

/// Revoking restores the never-attested state exactly: get_safety returns
/// None and both gates fail closed, even with their most permissive arguments.
#[test]
fn admin_revokes_attestation() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    client.attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);
    assert!(client.is_safe(&asset, &SEVERITY_CRITICAL, &0));

    client.revoke(&asset);

    assert_eq!(client.get_safety(&asset), None);
    assert!(!client.is_safe(&asset, &SEVERITY_CRITICAL, &0));
    assert!(!client.is_safe_masked(&asset, &0, &0));
}

/// Revocation only touches the named asset.
#[test]
fn revoke_leaves_other_assets_attested() {
    let (env, client, _) = setup();
    let revoked = Address::generate(&env);
    let kept = Address::generate(&env);

    client.attest(&revoked, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);
    client.attest(
        &kept,
        &SEVERITY_LOW,
        &MECH_AUTH_REQUIRED,
        &hash(&env),
        &PREIMAGE_V4,
    );
    client.revoke(&revoked);

    assert_eq!(client.get_safety(&revoked), None);
    assert!(client.get_safety(&kept).is_some());
}

/// A revoked asset can be attested again, and the new attestation is read
/// normally with its own timestamp.
#[test]
fn revoke_then_reattest() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    env.ledger().set_timestamp(1_000);
    client.attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);
    client.revoke(&asset);

    env.ledger().set_timestamp(2_000);
    client.attest(
        &asset,
        &SEVERITY_MEDIUM,
        &MECH_AUTH_REVOCABLE,
        &hash(&env),
        &PREIMAGE_V4,
    );

    let got = client
        .get_safety(&asset)
        .expect("re-attestation should exist");
    assert_eq!(got.severity, SEVERITY_MEDIUM);
    assert_eq!(got.flags, MECH_AUTH_REVOCABLE);
    assert_eq!(got.attested_at, 2_000);
}

/// Revoking an asset with no attestation is an error, not a silent success:
/// a revocation aimed at the wrong address must not report that it worked.
/// The same holds for a second revoke of the same asset.
#[test]
fn revoke_nonexistent_returns_not_attested() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    let err = client
        .try_revoke(&asset)
        .expect_err("revoking a never-attested asset must fail");
    assert_eq!(err, Ok(Error::NotAttested));

    client.attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);
    client.revoke(&asset);
    let err = client
        .try_revoke(&asset)
        .expect_err("a second revoke must fail");
    assert_eq!(err, Ok(Error::NotAttested));
}

#[test]
fn revoke_before_init_returns_not_initialized() {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register(SafetyRegistry, ());
    let client = SafetyRegistryClient::new(&env, &contract_id);

    let err = client
        .try_revoke(&Address::generate(&env))
        .expect_err("revoke before init must fail");
    assert_eq!(err, Ok(Error::NotInitialized));
}

/// revoke() requires the admin's authorization, exactly as attest() does. The
/// attestation is written with the admin's auth mocked for that one call; the
/// revoke is then signed by a different address, which must be rejected and
/// must leave the attestation in place.
#[test]
fn revoke_rejects_unauthorized_caller() {
    let env = Env::default();
    let contract_id = env.register(SafetyRegistry, ());
    let client = SafetyRegistryClient::new(&env, &contract_id);
    let admin = Address::generate(&env);
    client.init(&admin);

    let asset = Address::generate(&env);

    client
        .mock_auths(&[MockAuth {
            address: &admin,
            invoke: &MockAuthInvoke {
                contract: &contract_id,
                fn_name: "attest",
                args: (&asset, SEVERITY_CLEAR, 0u32, hash(&env), PREIMAGE_V4).into_val(&env),
                sub_invokes: &[],
            },
        }])
        .attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);

    let got = client.get_safety(&asset).expect("attestation should exist");
    assert_eq!(got.severity, SEVERITY_CLEAR);

    let caller = Address::generate(&env);
    let err = client
        .mock_auths(&[MockAuth {
            address: &caller,
            invoke: &MockAuthInvoke {
                contract: &contract_id,
                fn_name: "revoke",
                args: (&asset,).into_val(&env),
                sub_invokes: &[],
            },
        }])
        .try_revoke(&asset)
        .expect_err("non-admin must be rejected");

    // As in attest_rejects_unauthorized_caller, the error is the host's auth
    // error rather than a contract Error; what matters is that it is one.
    assert!(err.is_err());
    assert!(client.get_safety(&asset).is_some());
}

/// Property test: is_safe MUST return false for any unattested asset across all threshold/age arguments.
#[test]
fn is_safe_property_unattested() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    for max_sev in 0..=5 {
        for max_age in [0, 60, 600, 3600] {
            assert!(
                !client.is_safe(&asset, &max_sev, &max_age),
                "unattested asset must be false for max_sev={}, max_age={}",
                max_sev,
                max_age
            );
        }
    }
}

/// Exhaustive property test for is_safe over the conjunction of all four conditions:
/// 1. Attested state (true)
/// 2. Severity within threshold (attested_severity <= max_severity)
/// 3. Confiscation invariant intact (flags & CONFISCATION_MASK == 0 || max_severity >= SEVERITY_HIGH)
/// 4. Freshness window met (max_age_secs == 0 || age <= max_age_secs)
#[test]
fn is_safe_property_exhaustive() {
    let (env, client, _) = setup();

    let severities = [0, 1, 2, 3, 4, 5]; // Severity values 0..=5 (including out-of-range 5)
    let flag_sets = [
        0u32,
        MECH_AUTH_REQUIRED,
        MECH_CLAWBACK_ENABLED,
        MECH_AUTH_REQUIRED | MECH_CLAWBACK_ENABLED,
        0b111111u32,
    ];
    let max_severities = [0, 1, 2, 3, 4, 5];
    let max_ages = [0u64, 300, 600];
    let nows = [1_000u64, 1_300, 1_600, 2_000]; // ages: 0, 300, 600, 1000

    let attested_at = 1_000u64;

    for &attested_sev in &severities {
        for &attested_flags in &flag_sets {
            for &now in &nows {
                for &max_sev in &max_severities {
                    for &max_age in &max_ages {
                        let asset = Address::generate(&env);
                        env.ledger().set_timestamp(attested_at);

                        // If severity is valid (<= 4) and flags do not violate clawback invariant, write attestation
                        // Note: If clawback bit set and severity < 3, try_attest will reject write, so we manually test stored safety
                        if attested_flags & MECH_CLAWBACK_ENABLED != 0
                            && attested_sev < SEVERITY_HIGH
                        {
                            // Invalid write time invariant; cannot attest on chain directly, skipped from valid store
                            continue;
                        }
                        if attested_sev > SEVERITY_CRITICAL {
                            // Invalid severity; cannot attest on chain directly, skipped from valid store
                            continue;
                        }

                        client.attest(
                            &asset,
                            &attested_sev,
                            &attested_flags,
                            &hash(&env),
                            &PREIMAGE_V4,
                        );
                        env.ledger().set_timestamp(now);

                        let age = now.saturating_sub(attested_at);

                        let cond_severity = attested_sev <= max_sev;
                        let cond_confiscation =
                            (attested_flags & CONFISCATION_MASK) == 0 || max_sev >= SEVERITY_HIGH;
                        let cond_freshness = max_age == 0 || age <= max_age;

                        let expected = cond_severity && cond_confiscation && cond_freshness;
                        let actual = client.is_safe(&asset, &max_sev, &max_age);

                        assert_eq!(
                            actual, expected,
                            "is_safe mismatch for sev={}, flags={}, max_sev={}, age={}, max_age={}",
                            attested_sev, attested_flags, max_sev, age, max_age
                        );
                    }
                }
            }
        }
    }
}

/// Deterministic generator for the u64-extreme property tests below.
///
/// A seeded generator keeps a failure reproducible without adding a property-
/// testing dependency (and therefore without changing Cargo.lock). splitmix64
/// is used because it is tiny, stable, and produces a different value for
/// every call from one seed.
fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
    let mut z = *state;
    z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
    z ^ (z >> 31)
}

/// Draw a value from the top of the u64 range, where freshness arithmetic is
/// most likely to wrap, with occasional small values so the same test also
/// covers the ordinary path.
fn extreme_u64(state: &mut u64) -> u64 {
    match splitmix64(state) % 5 {
        0 => u64::MAX,
        1 => u64::MAX - 1,
        2 => u64::MAX - 600,
        3 => u64::MAX / 2,
        _ => splitmix64(state) % 2_000,
    }
}

/// Property: `is_safe` must not admit anything because freshness arithmetic
/// wrapped. Every generated case is compared with the saturating model the
/// contract documents. The cases deliberately include `max_age_secs` and
/// `attested_at` at `u64::MAX`, and an `attested_at` ahead of ledger time.
///
/// A wrapping subtraction is never smaller than a saturating one, so a wrap
/// can only turn a fresh attestation into a refused one, never the reverse.
/// The explicit assertions below pin that direction: the future-attestation
/// cases difference is safe-direction only, and the result still matches the
/// saturating model.
#[test]
fn is_safe_property_u64_extremes_seeded() {
    let (env, client, _) = setup();
    let seed = 0x5EED_0352_0000_0001u64;
    let mut state = seed;

    for case in 0..256u32 {
        let asset = Address::generate(&env);
        let attested_at = extreme_u64(&mut state);
        let max_age = extreme_u64(&mut state);
        let now = match splitmix64(&mut state) % 6 {
            0 => attested_at,
            1 => attested_at.saturating_sub(1),
            2 => attested_at.saturating_add(1),
            3 => u64::MAX,
            4 => u64::MAX - 1,
            _ => splitmix64(&mut state) % 2_000,
        };

        env.ledger().set_timestamp(attested_at);
        client.attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);
        env.ledger().set_timestamp(now);

        let age = now.saturating_sub(attested_at);
        let expected = max_age == 0 || age <= max_age;
        let actual = client.is_safe(&asset, &SEVERITY_CRITICAL, &max_age);

        assert_eq!(
            actual, expected,
            "seed={seed:#x} case={case} attested_at={attested_at} now={now} max_age={max_age} age={age}"
        );

        // The only cases where wrapping and saturating arithmetic differ are
        // future attestations, where wrapping yields a huge age and
        // saturating yields zero. That difference can only refuse more, so
        // no admission is attributable to a wrap.
        let wrapped_age = now.wrapping_sub(attested_at);
        if wrapped_age != age {
            assert!(
                now < attested_at,
                "seed={seed:#x} case={case} unexpected wrap direction"
            );
            assert!(
                wrapped_age > age,
                "seed={seed:#x} case={case} wrap was smaller than saturating age"
            );
            assert_eq!(
                actual, expected,
                "seed={seed:#x} case={case} wrap changed the answer"
            );
        }
    }
}

/// The same property for `is_safe_masked`. The forbidden mask varies across the
/// named policies as well as the arithmetic inputs, so a fresh-but-forbidden
/// attestation must still be refused. No generated case may be admitted because
/// of an arithmetic wrap.
#[test]
fn is_safe_masked_property_u64_extremes_seeded() {
    let (env, client, _) = setup();
    let seed = 0x5EED_0352_0000_0002u64;
    let mut state = seed;
    let masks = [
        0u32,
        POLICY_MASK_CONFISCATION_ONLY,
        POLICY_MASK_FREEZE_INCLUSIVE,
        u32::MAX,
    ];

    for case in 0..256u32 {
        let asset = Address::generate(&env);
        let attested_at = extreme_u64(&mut state);
        let max_age = extreme_u64(&mut state);
        let now = match splitmix64(&mut state) % 6 {
            0 => attested_at,
            1 => attested_at.saturating_sub(1),
            2 => attested_at.saturating_add(1),
            3 => u64::MAX,
            4 => u64::MAX - 1,
            _ => splitmix64(&mut state) % 2_000,
        };
        let flags = match splitmix64(&mut state) % 3 {
            0 => 0u32,
            1 => MECH_AUTH_REQUIRED,
            _ => MECH_AUTH_REVOCABLE,
        };
        let forbidden = masks[(splitmix64(&mut state) % masks.len() as u64) as usize];

        env.ledger().set_timestamp(attested_at);
        client.attest(&asset, &SEVERITY_CLEAR, &flags, &hash(&env), &PREIMAGE_V4);
        env.ledger().set_timestamp(now);

        let age = now.saturating_sub(attested_at);
        let fresh = max_age == 0 || age <= max_age;
        let expected = fresh && flags & forbidden == 0;
        let actual = client.is_safe_masked(&asset, &forbidden, &max_age);

        assert_eq!(
            actual, expected,
            "seed={seed:#x} case={case} attested_at={attested_at} now={now} max_age={max_age} flags={flags} forbidden={forbidden} age={age}"
        );

        let wrapped_age = now.wrapping_sub(attested_at);
        if wrapped_age != age {
            assert!(
                now < attested_at,
                "seed={seed:#x} case={case} unexpected wrap direction"
            );
            assert!(
                wrapped_age > age,
                "seed={seed:#x} case={case} wrap was smaller than saturating age"
            );
            assert_eq!(
                actual, expected,
                "seed={seed:#x} case={case} wrap changed the answer"
            );
        }
    }
}

/// Contract error discriminants are ABI documented in docs/integrating.md and live results.
/// Reordering or changing discriminants silently breaks integrator error handling.
#[test]
fn error_code_values_are_abi() {
    assert_eq!(Error::AlreadyInitialized as u32, 1);
    assert_eq!(Error::NotInitialized as u32, 2);
    assert_eq!(Error::InvalidSeverity as u32, 3);
    assert_eq!(Error::InconsistentAttestation as u32, 4);
    assert_eq!(Error::NotAttested as u32, 5);
    assert_eq!(Error::NoPendingAdmin as u32, 6);
    assert_eq!(Error::BatchTooLarge as u32, 7);
    assert_eq!(Error::InvalidAsset as u32, 8);
    assert_eq!(Error::InvalidPreimageVersion as u32, 9);
}

/// A successful revoke emits one event with topics ("revoke", asset).
#[test]
fn revoke_emits_event_on_success() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    client.attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);
    env.ledger().set_timestamp(4_321);
    client.revoke(&asset);

    let mut data = Map::<Symbol, soroban_sdk::Val>::new(&env);
    data.set(Symbol::new(&env, "revoked_at"), 4_321u64.into_val(&env));

    assert_eq!(
        env.events().all().filter_by_contract(&client.address),
        vec![
            &env,
            (
                client.address.clone(),
                (symbol_short!("revoke"), asset).into_val(&env),
                data.into_val(&env),
            ),
        ],
    );
}

/// A failed revoke publishes nothing.
#[test]
fn revoke_publishes_no_event_on_rejection() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    let _ = client.try_revoke(&asset);

    assert_eq!(
        env.events().all().filter_by_contract(&client.address),
        vec![&env, /* empty: a failed revoke must not emit an event */],
    );
}

/// revoke_many is all-or-nothing: if any asset in the batch is not currently
/// attested, the entire batch fails with Error::NotAttested and no attestation is removed.
#[test]
fn revoke_many_all_or_nothing_if_one_missing() {
    let (env, client, _) = setup();
    let a1 = Address::generate(&env);
    let a2 = Address::generate(&env);
    let a3 = Address::generate(&env);
    let missing = Address::generate(&env);

    client.attest(&a1, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);
    client.attest(&a2, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);
    client.attest(&a3, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);

    let batch = vec![&env, a1.clone(), a2.clone(), missing, a3.clone()];
    let res = client.try_revoke_many(&batch);
    assert_eq!(res, Err(Ok(Error::NotAttested)));

    // None were removed
    assert!(client.get_safety(&a1).is_some());
    assert!(client.get_safety(&a2).is_some());
    assert!(client.get_safety(&a3).is_some());
}

/// A batch larger than MAX_BATCH_SIZE is rejected with BatchTooLarge.
#[test]
fn revoke_many_over_cap_is_rejected() {
    let (env, client, _) = setup();
    let mut batch = Vec::new(&env);
    for _ in 0..MAX_BATCH_SIZE + 1 {
        batch.push_back(Address::generate(&env));
    }
    let res = client.try_revoke_many(&batch);
    assert_eq!(res, Err(Ok(Error::BatchTooLarge)));
}

/// revoke_many emits exactly one Revoked event per revoked asset.
#[test]
fn revoke_many_emits_one_event_per_element() {
    let (env, client, _) = setup();
    let a1 = Address::generate(&env);
    let a2 = Address::generate(&env);

    client.attest(&a1, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);
    client.attest(&a2, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);

    env.ledger().set_timestamp(9_999);
    let batch = vec![&env, a1.clone(), a2.clone()];
    client.revoke_many(&batch);

    let mut d1 = Map::<Symbol, soroban_sdk::Val>::new(&env);
    d1.set(Symbol::new(&env, "revoked_at"), 9_999u64.into_val(&env));
    let mut d2 = Map::<Symbol, soroban_sdk::Val>::new(&env);
    d2.set(Symbol::new(&env, "revoked_at"), 9_999u64.into_val(&env));

    assert_eq!(
        env.events().all().filter_by_contract(&client.address),
        vec![
            &env,
            (
                client.address.clone(),
                (symbol_short!("revoke"), a1).into_val(&env),
                d1.into_val(&env),
            ),
            (
                client.address.clone(),
                (symbol_short!("revoke"), a2).into_val(&env),
                d2.into_val(&env),
            ),
        ],
    );
}

/// An empty batch succeeds and writes nothing.
#[test]
fn revoke_many_empty_batch_succeeds_and_does_nothing() {
    let (env, client, _) = setup();
    let empty = Vec::new(&env);
    client.revoke_many(&empty);

    assert_eq!(
        env.events().all().filter_by_contract(&client.address),
        vec![&env],
    );
}

#[test]
fn revoke_many_before_init_returns_not_initialized() {
    let env = Env::default();
    let contract_id = env.register(SafetyRegistry, ());
    let client = SafetyRegistryClient::new(&env, &contract_id);

    let res = client.try_revoke_many(&Vec::new(&env));
    assert_eq!(res, Err(Ok(Error::NotInitialized)));
}

#[test]
fn revoke_many_rejects_unauthorized_caller() {
    let env = Env::default();
    let contract_id = env.register(SafetyRegistry, ());
    let client = SafetyRegistryClient::new(&env, &contract_id);
    let admin = Address::generate(&env);
    client.init(&admin);

    let caller = Address::generate(&env);
    let asset = Address::generate(&env);
    let batch = vec![&env, asset.clone()];

    let err = client
        .mock_auths(&[MockAuth {
            address: &caller,
            invoke: &MockAuthInvoke {
                contract: &contract_id,
                fn_name: "revoke_many",
                args: (&batch,).into_val(&env),
                sub_invokes: &[],
            },
        }])
        .try_revoke_many(&batch)
        .expect_err("non-admin must be rejected");

    assert!(err.is_err());
}

/// A batch of exactly MAX_BATCH_SIZE is accepted and extends the instance TTL.
#[test]
fn revoke_many_size_bound_is_measured_and_holds_headroom() {
    let (env, client, _) = setup();
    let mut batch = Vec::new(&env);
    for _ in 0..MAX_BATCH_SIZE {
        let asset = Address::generate(&env);
        client.attest(&asset, &SEVERITY_MEDIUM, &0, &hash(&env), &PREIMAGE_V4);
        batch.push_back(asset);
    }

    client.revoke_many(&batch);

    let r = env.cost_estimate().resources();
    let footprint = r.disk_read_entries + r.memory_read_entries + r.write_entries;

    assert!(
        r.contract_events_size_bytes <= 16_384,
        "event bytes {} exceed the 16 384 budget",
        r.contract_events_size_bytes
    );
    assert!(
        r.write_entries <= 200,
        "write entries {} exceed 200",
        r.write_entries
    );
    assert!(footprint <= 400, "footprint entries {footprint} exceed 400");
    assert!(
        r.write_bytes <= 132_096,
        "write bytes {} exceed 132 096",
        r.write_bytes
    );
    assert!(
        r.instructions <= 400_000_000,
        "instructions exceed 400 000 000"
    );
    assert!(r.mem_bytes <= 41_943_040, "memory exceeds 41 943 040");

    let max = max_ttl(&env, &client);
    assert_eq!(instance_ttl(&env, &client), max);
}

// ---------------------------------------------------------------------------
// TTL and archival (#87)
// ---------------------------------------------------------------------------

use soroban_sdk::testutils::storage::{Instance as _, Persistent as _};

fn safety_ttl(env: &Env, client: &SafetyRegistryClient, asset: &Address) -> u32 {
    env.as_contract(&client.address, || {
        env.storage()
            .persistent()
            .get_ttl(&DataKey::Safety(asset.clone()))
    })
}

fn instance_ttl(env: &Env, client: &SafetyRegistryClient) -> u32 {
    env.as_contract(&client.address, || env.storage().instance().get_ttl())
}

fn max_ttl(env: &Env, client: &SafetyRegistryClient) -> u32 {
    env.as_contract(&client.address, || env.storage().max_ttl())
}

/// attest extends the attestation entry and the contract instance to the
/// network's maximum TTL, read from the host rather than hard-coded.
#[test]
fn attest_extends_ttl_to_network_max() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    client.attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);

    let max = max_ttl(&env, &client);
    assert!(
        max > env.ledger().get().min_persistent_entry_ttl,
        "test is meaningless if the max equals the default"
    );
    assert_eq!(safety_ttl(&env, &client, &asset), max);
    assert_eq!(instance_ttl(&env, &client), max);
}

/// init extends the contract instance to the network maximum, so the admin and
/// the deployed wasm stay live before any attestation exists. This is the one
/// write that happens before there is an entry to keep alive.
#[test]
fn ttl_init_extends_instance_to_network_max() {
    let (env, client, _) = setup();

    assert_eq!(instance_ttl(&env, &client), max_ttl(&env, &client));
}

/// revoke is a write and extends the instance TTL exactly as attest does.
/// Without this, retracting the last attestation would leave the contract
/// instance to age out even though a caller had just written to it.
#[test]
fn ttl_revoke_extends_instance_to_network_max() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    client.attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);
    let max = max_ttl(&env, &client);

    let seq = env.ledger().sequence();
    env.ledger().set_sequence_number(seq + 10_000);
    assert_eq!(instance_ttl(&env, &client), max - 10_000);

    client.revoke(&asset);
    assert_eq!(instance_ttl(&env, &client), max);
}

/// transfer_admin and accept_admin are writes and extend the instance TTL
/// to the network maximum, matching the other write entrypoints.
#[test]
fn ttl_admin_transfer_entrypoints_extend_instance_to_network_max() {
    let env = Env::default();
    let contract_id = env.register(SafetyRegistry, ());
    let client = SafetyRegistryClient::new(&env, &contract_id);
    let a = Address::generate(&env);
    let b = Address::generate(&env);
    client.init(&a);

    let max = max_ttl(&env, &client);

    // Advance sequence: instance TTL decays.
    let seq = env.ledger().sequence();
    env.ledger().set_sequence_number(seq + 10_000);
    assert_eq!(instance_ttl(&env, &client), max - 10_000);

    // transfer_admin extends instance TTL to max.
    client
        .mock_auths(&[MockAuth {
            address: &a,
            invoke: &MockAuthInvoke {
                contract: &contract_id,
                fn_name: "transfer_admin",
                args: (&b,).into_val(&env),
                sub_invokes: &[],
            },
        }])
        .transfer_admin(&b);
    assert_eq!(instance_ttl(&env, &client), max);

    // Advance sequence again.
    let seq2 = env.ledger().sequence();
    env.ledger().set_sequence_number(seq2 + 10_000);
    assert_eq!(instance_ttl(&env, &client), max - 10_000);

    // accept_admin extends instance TTL to max.
    client
        .mock_auths(&[MockAuth {
            address: &b,
            invoke: &MockAuthInvoke {
                contract: &contract_id,
                fn_name: "accept_admin",
                args: ().into_val(&env),
                sub_invokes: &[],
            },
        }])
        .accept_admin();
    assert_eq!(instance_ttl(&env, &client), max);
}

/// Re-attesting renews the TTL: an entry that has aged is pushed back out to
/// the maximum by the next write.
#[test]
fn reattest_renews_ttl() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    client.attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);
    let max = max_ttl(&env, &client);

    let seq = env.ledger().sequence();
    env.ledger().set_sequence_number(seq + 10_000);
    assert_eq!(safety_ttl(&env, &client, &asset), max - 10_000);

    client.attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);
    assert_eq!(safety_ttl(&env, &client, &asset), max);
}

/// Reads do not extend TTL. Retention follows writes, so an attestation nobody
/// refreshes ages out rather than being kept alive by the gates reading it.
#[test]
fn reads_do_not_extend_ttl() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    client.attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);
    let max = max_ttl(&env, &client);

    let seq = env.ledger().sequence();
    env.ledger().set_sequence_number(seq + 10_000);
    let _ = client.get_safety(&asset);
    let _ = client.is_safe(&asset, &SEVERITY_CRITICAL, &0);
    let _ = client.is_safe_masked(&asset, &0, &0);

    assert_eq!(safety_ttl(&env, &client, &asset), max - 10_000);
}

/// Documents what the host does when an attestation's TTL has run out, which
/// is not what the obvious guess says. The read does not return `None` and does
/// not trap: since protocol 23 an archived persistent entry is restored on
/// access, so the read returns the original attestation with its original
/// `attested_at`. The test host models this, and the same behaviour was
/// observed on testnet on 2026-09-27, where simulating `get_safety` against an
/// archived entry returned it and marked it for restoration in the footprint
/// (see "Entry lifetime" in docs/deployment.md).
///
/// So archival is not an expiry control. What stops a gate trusting a
/// months-old attestation is `max_age_secs`, which still sees the original
/// timestamp; a caller passing `max_age_secs = 0` gets no such protection.
#[test]
fn read_after_archival_returns_original_attestation() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    env.ledger().set_timestamp(1_000);
    client.attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);
    let entry_ttl = safety_ttl(&env, &client, &asset);

    // Keep the instance and code live so only the attestation has expired,
    // then move past its live-until ledger, advancing the clock with it.
    env.as_contract(&client.address, || {
        let max = env.storage().max_ttl();
        env.storage().instance().extend_ttl(max, max);
    });
    let seq = env.ledger().sequence();
    env.ledger().set_sequence_number(seq + entry_ttl + 1);
    let aged = 1_000 + u64::from(entry_ttl + 1) * 5;
    env.ledger().set_timestamp(aged);

    let got = client
        .get_safety(&asset)
        .expect("an archived attestation is restored, not read as None");
    assert_eq!(got.attested_at, 1_000, "the original timestamp survives");

    // A freshness window shorter than the entry's age refuses it...
    assert!(!client.is_safe(&asset, &SEVERITY_CRITICAL, &86_400));
    assert!(!client.is_safe_masked(&asset, &0, &86_400));
    // ...and a caller that disabled freshness is served it as-is.
    assert!(client.is_safe(&asset, &SEVERITY_CRITICAL, &0));
}

// ---------------------------------------------------------------------------
// Re-attestation (#91)
// ---------------------------------------------------------------------------

/// Re-attestation with identical evidence must move only the timestamp.
///
/// This is the property that makes routine re-attestation safe: re-scanning an
/// asset whose severity, flags and evidence hash have not changed must overwrite
/// the stored attestation with the same values and a fresh `attested_at`, and
/// nothing a gate reads may move. It was observed by hand on AQUA and DOGE on
/// 2026-09-16 (both reproduced their original hashes exactly; only the timestamp
/// advanced) and is pinned here so a regression names the field that changed.
#[test]
fn re_attestation_identical_evidence_moves_only_timestamp() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    env.ledger().set_timestamp(1_000);
    client.attest(
        &asset,
        &SEVERITY_MEDIUM,
        &MECH_AUTH_REVOCABLE,
        &hash(&env),
        &PREIMAGE_V4,
    );

    let first = client
        .get_safety(&asset)
        .expect("first attestation should exist");
    assert_eq!(
        first.attested_at, 1_000,
        "first write carries its ledger time"
    );

    // Advance the ledger, then re-attest with byte-identical inputs.
    let later = 1_000 + 86_400;
    env.ledger().set_timestamp(later);
    client.attest(
        &asset,
        &SEVERITY_MEDIUM,
        &MECH_AUTH_REVOCABLE,
        &hash(&env),
        &PREIMAGE_V4,
    );

    let second = client
        .get_safety(&asset)
        .expect("second attestation should exist");

    // Each field is compared on its own so a failure names the one that moved,
    // rather than reporting that two whole structs differ.
    assert_eq!(second.severity, first.severity, "severity must not move");
    assert_eq!(second.flags, first.flags, "flags must not move");
    assert_eq!(
        second.evidence_hash, first.evidence_hash,
        "evidence_hash must not move"
    );
    assert_eq!(
        second.attested_at, later,
        "attested_at must advance to the re-attestation time"
    );
}

// ---------------------------------------------------------------------------
// Batched attestation (#10)
// ---------------------------------------------------------------------------

/// Builds one batch element carrying the same evidence hash the single-write
/// tests use, so a batched write and a single write can be compared for
/// equality field by field.
fn att(env: &Env, asset: &Address, severity: u32, flags: u32) -> Attestation {
    Attestation {
        asset: asset.clone(),
        severity,
        flags,
        evidence_hash: hash(env),
        preimage_version: PREIMAGE_V4,
    }
}

/// What the single-write path leaves, the batch path must leave identically:
/// the same stored `Safety` and the same gate answers. This is the parity
/// criterion from the issue, asserted on the value rather than on the calls.
#[test]
fn batch_reads_match_single_write_path() {
    let (env, client, _) = setup();
    env.ledger().set_timestamp(1_000);

    let single = Address::generate(&env);
    let batched = Address::generate(&env);

    // The same claim, once through attest() and once through attest_many().
    client.attest(
        &single,
        &SEVERITY_MEDIUM,
        &MECH_AUTH_REVOCABLE,
        &hash(&env),
        &PREIMAGE_V4,
    );
    client.attest_many(&vec![
        &env,
        att(&env, &batched, SEVERITY_MEDIUM, MECH_AUTH_REVOCABLE),
    ]);

    let from_single = client.get_safety(&single).expect("single write must exist");
    let from_batch = client
        .get_safety(&batched)
        .expect("batched write must exist");
    assert_eq!(
        from_single, from_batch,
        "a batched element must read back exactly as a singly-written one"
    );

    // The gates cannot tell them apart either, at any ceiling and freshness.
    for max_severity in [SEVERITY_CLEAR, SEVERITY_MEDIUM, SEVERITY_CRITICAL] {
        for max_age in [0, 600] {
            assert_eq!(
                client.is_safe(&single, &max_severity, &max_age),
                client.is_safe(&batched, &max_severity, &max_age),
            );
        }
    }
    assert_eq!(
        client.is_safe_masked(&single, &POLICY_MASK_FREEZE_INCLUSIVE, &600),
        client.is_safe_masked(&batched, &POLICY_MASK_FREEZE_INCLUSIVE, &600),
    );
}

/// A batch is written in the order it was given, and each element publishes its
/// own complete `Attested` event with the same schema a single `attest` uses.
/// An indexer subscribed by asset therefore needs no batch-specific decoding
/// path.
#[test]
fn batch_emits_one_event_per_element() {
    let (env, client, _) = setup();
    let first = Address::generate(&env);
    let second = Address::generate(&env);
    env.ledger().set_timestamp(2_000);

    client.attest_many(&vec![
        &env,
        att(&env, &first, SEVERITY_CLEAR, 0),
        att(&env, &second, SEVERITY_LOW, MECH_AUTH_REQUIRED),
    ]);

    let mut clear_data = Map::<Symbol, soroban_sdk::Val>::new(&env);
    clear_data.set(Symbol::new(&env, "attested_at"), 2_000u64.into_val(&env));
    clear_data.set(
        Symbol::new(&env, "evidence_hash"),
        hash(&env).into_val(&env),
    );
    clear_data.set(Symbol::new(&env, "flags"), 0u32.into_val(&env));
    clear_data.set(Symbol::new(&env, "preimage_version"), 4u32.into_val(&env));
    clear_data.set(Symbol::new(&env, "severity"), SEVERITY_CLEAR.into_val(&env));

    let mut low_data = Map::<Symbol, soroban_sdk::Val>::new(&env);
    low_data.set(Symbol::new(&env, "attested_at"), 2_000u64.into_val(&env));
    low_data.set(
        Symbol::new(&env, "evidence_hash"),
        hash(&env).into_val(&env),
    );
    low_data.set(
        Symbol::new(&env, "flags"),
        MECH_AUTH_REQUIRED.into_val(&env),
    );
    low_data.set(Symbol::new(&env, "preimage_version"), 4u32.into_val(&env));
    low_data.set(Symbol::new(&env, "severity"), SEVERITY_LOW.into_val(&env));

    assert_eq!(
        env.events().all().filter_by_contract(&client.address),
        vec![
            &env,
            (
                client.address.clone(),
                (symbol_short!("attest"), first).into_val(&env),
                clear_data.into_val(&env),
            ),
            (
                client.address.clone(),
                (symbol_short!("attest"), second).into_val(&env),
                low_data.into_val(&env),
            ),
        ],
    );
}

/// The batch path must not be a way around write-time validation. Both
/// rejection modes are exercised with the bad element in the middle of the
/// batch, so a loop that wrote as it went would have already written the
/// element before it: nothing may be stored and nothing may be published.
#[test]
fn batch_with_one_invalid_entry_writes_nothing() {
    let (env, client, _) = setup();
    let before = Address::generate(&env);
    let after = Address::generate(&env);
    let bad = Address::generate(&env);

    for (invalid, want) in [
        (
            att(&env, &bad, SEVERITY_CRITICAL + 1, 0),
            Error::InvalidSeverity,
        ),
        (
            att(&env, &bad, SEVERITY_MEDIUM, MECH_CLAWBACK_ENABLED),
            Error::InconsistentAttestation,
        ),
    ] {
        let err = client
            .try_attest_many(&vec![
                &env,
                att(&env, &before, SEVERITY_CLEAR, 0),
                invalid,
                att(&env, &after, SEVERITY_CLEAR, 0),
            ])
            .expect_err("a batch containing an invalid element must be rejected");

        assert_eq!(err, Ok(want));

        // Neither the valid elements before and after the bad one, nor the bad
        // one itself, were applied. Nothing is partially written.
        assert_eq!(
            client.get_safety(&before),
            None,
            "element before the bad one"
        );
        assert_eq!(client.get_safety(&after), None, "element after the bad one");
        assert_eq!(client.get_safety(&bad), None, "the invalid element itself");

        assert_eq!(
            env.events().all().filter_by_contract(&client.address),
            vec![&env],
            "a rejected batch must publish no events"
        );
    }
}

/// The batch path validates, it does not over-validate: an element that the
/// single-write path accepts is accepted here too. A batch validator that was
/// subtly stricter than `attest` would be its own bug — the pipeline would
/// discover it as an unexplained rejection on live data.
#[test]
fn batch_accepts_what_the_single_path_accepts() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    // Clawback at High is the boundary the invariant allows.
    client.attest_many(&vec![
        &env,
        att(
            &env,
            &asset,
            SEVERITY_HIGH,
            MECH_AUTH_REVOCABLE | MECH_CLAWBACK_ENABLED,
        ),
    ]);

    let got = client
        .get_safety(&asset)
        .expect("accepted element must exist");
    assert_eq!(got.severity, SEVERITY_HIGH);
    assert_eq!(got.flags, MECH_AUTH_REVOCABLE | MECH_CLAWBACK_ENABLED);
}

/// One element over the cap is rejected outright. Truncating would report
/// success for attestations that were never written.
#[test]
fn batch_over_the_cap_is_rejected() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    let mut oversized = Vec::new(&env);
    for _ in 0..=MAX_BATCH_SIZE {
        oversized.push_back(att(&env, &asset, SEVERITY_CLEAR, 0));
    }
    assert_eq!(oversized.len(), MAX_BATCH_SIZE + 1);

    let err = client
        .try_attest_many(&oversized)
        .expect_err("a batch larger than the cap must be rejected");
    assert_eq!(err, Ok(Error::BatchTooLarge));

    assert_eq!(client.get_safety(&asset), None);
    assert_eq!(
        env.events().all().filter_by_contract(&client.address),
        vec![&env]
    );
}

/// The cap is inclusive: exactly `MAX_BATCH_SIZE` elements are accepted, and
/// every one of them is written. A cap that quietly refused its own published
/// value would be worse than no cap.
#[test]
fn batch_of_exactly_the_cap_is_accepted() {
    let (env, client, _) = setup();
    env.ledger().set_timestamp(1_234);

    let mut assets = Vec::new(&env);
    let mut batch = Vec::new(&env);
    for _ in 0..MAX_BATCH_SIZE {
        let asset = Address::generate(&env);
        assets.push_back(asset.clone());
        batch.push_back(att(&env, &asset, SEVERITY_CLEAR, 0));
    }

    client.attest_many(&batch);

    for asset in assets.iter() {
        let got = client
            .get_safety(&asset)
            .expect("every element of a full batch must be written");
        assert_eq!(got.severity, SEVERITY_CLEAR);
        assert_eq!(got.attested_at, 1_234);
    }
}

/// An empty batch is a successful no-op: no write, no event, no error. Named
/// here so the behaviour is a decision the tests hold, not an accident of the
/// loop bounds.
#[test]
fn empty_batch_succeeds_and_writes_nothing() {
    let (env, client, _) = setup();

    let empty: Vec<Attestation> = Vec::new(&env);
    client.attest_many(&empty);

    assert_eq!(
        env.events().all().filter_by_contract(&client.address),
        vec![&env]
    );
}

/// Every element written by one batch shares one ledger timestamp.
#[test]
fn batch_elements_share_one_timestamp() {
    let (env, client, _) = setup();
    let first = Address::generate(&env);
    let second = Address::generate(&env);
    env.ledger().set_timestamp(5_000);

    client.attest_many(&vec![
        &env,
        att(&env, &first, SEVERITY_CLEAR, 0),
        att(&env, &second, SEVERITY_LOW, MECH_AUTH_REQUIRED),
    ]);

    let a = client.get_safety(&first).expect("first element");
    let b = client.get_safety(&second).expect("second element");
    assert_eq!(a.attested_at, 5_000);
    assert_eq!(b.attested_at, 5_000);
}

/// A batch extends the TTL of every entry it writes, plus the instance and
/// code, to the network maximum — the same retention policy as the single
/// write path. Writes are the only thing that extends a TTL; a batch is one
/// write, not an exemption from the rule.
#[test]
fn batch_extends_ttl_to_network_max() {
    let (env, client, _) = setup();
    let first = Address::generate(&env);
    let second = Address::generate(&env);

    client.attest_many(&vec![
        &env,
        att(&env, &first, SEVERITY_CLEAR, 0),
        att(&env, &second, SEVERITY_LOW, MECH_AUTH_REQUIRED),
    ]);

    let max = max_ttl(&env, &client);
    assert_eq!(safety_ttl(&env, &client, &first), max);
    assert_eq!(safety_ttl(&env, &client, &second), max);
    assert_eq!(instance_ttl(&env, &client), max);
}

#[test]
fn attest_many_before_init_returns_not_initialized() {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register(SafetyRegistry, ());
    let client = SafetyRegistryClient::new(&env, &contract_id);
    let asset = Address::generate(&env);

    let err = client
        .try_attest_many(&vec![&env, att(&env, &asset, SEVERITY_CLEAR, 0)])
        .expect_err("attest_many before init must fail");
    assert_eq!(err, Ok(Error::NotInitialized));
}

/// Batching is a different entrypoint, not a lower bar: the admin's
/// authorization is required exactly as for `attest`. The auth is mocked for
/// an unrelated address, which must be rejected and must leave nothing
/// written.
#[test]
fn attest_many_rejects_unauthorized_caller() {
    let env = Env::default();
    let contract_id = env.register(SafetyRegistry, ());
    let client = SafetyRegistryClient::new(&env, &contract_id);
    let admin = Address::generate(&env);
    client.init(&admin);

    let caller = Address::generate(&env);
    let asset = Address::generate(&env);
    let batch = vec![&env, att(&env, &asset, SEVERITY_CLEAR, 0)];

    let err = client
        .mock_auths(&[MockAuth {
            address: &caller,
            invoke: &MockAuthInvoke {
                contract: &contract_id,
                fn_name: "attest_many",
                args: (&batch,).into_val(&env),
                sub_invokes: &[],
            },
        }])
        .try_attest_many(&batch)
        .expect_err("non-admin must be rejected");

    // The error is the host's auth error rather than a contract Error; what
    // matters is that it is one, and that nothing was written.
    assert!(err.is_err());
    assert_eq!(client.get_safety(&asset), None);
}

/// The cap in `MAX_BATCH_SIZE` is derived from live network limits rather than
/// chosen for roundness, and this is the measurement it is derived from: a full
/// batch, run with the SDK's own invocation-resource enforcement switched on.
///
/// `Env::default` enforces `InvocationResourceLimits::mainnet()`, which is
/// identical to the live testnet settings read on 2026-09-27 with
/// `stellar network settings --network testnet` (protocol 28). The event now
/// includes evidence_hash and preimage_version, so this test measures its
/// actual encoded size and asserts the cap leaves at least one third of the
/// event budget unused.
///
/// Resource ceilings are read from the test host; the event-byte measurement
/// is asserted below against the live 16 384-byte event limit.
#[test]
fn batch_size_bound_is_measured_and_holds_headroom() {
    let (env, client, _) = setup();

    let mut batch = Vec::new(&env);
    for _ in 0..MAX_BATCH_SIZE {
        batch.push_back(att(
            &env,
            &Address::generate(&env),
            SEVERITY_MEDIUM,
            MECH_AUTH_REVOCABLE,
        ));
    }

    // This call is itself an assertion: the host enforces the network's limits,
    // so exceeding one panics here instead of on a real ledger.
    client.attest_many(&batch);

    // `resources()` reports what the last top-level invocation cost, in the
    // same units the network's limits are expressed in.
    let r = env.cost_estimate().resources();
    let footprint = r.disk_read_entries + r.memory_read_entries + r.write_entries;

    assert!(
        r.contract_events_size_bytes <= 16_384,
        "event bytes {} exceed the 16 384 budget",
        r.contract_events_size_bytes
    );
    assert!(
        r.write_entries <= 200,
        "write entries {} exceed 200",
        r.write_entries
    );
    assert!(footprint <= 400, "footprint entries {footprint} exceed 400");
    assert!(
        r.write_bytes <= 132_096,
        "write bytes {} exceed 132 096",
        r.write_bytes
    );
    assert!(
        r.instructions <= 400_000_000,
        "instructions {} exceed 400 000 000",
        r.instructions
    );
    assert!(
        r.mem_bytes <= 41_943_040,
        "memory {} exceeds 41 943 040",
        r.mem_bytes
    );

    // The cap must use no more than two thirds of the event budget, leaving
    // headroom if the event schema grows later.
    let event_budget: u32 = 16_384;
    let per_event = r.contract_events_size_bytes.div_ceil(MAX_BATCH_SIZE);
    let hard_ceiling = event_budget / per_event;
    assert!(
        MAX_BATCH_SIZE * per_event * 3 <= event_budget * 2,
        "MAX_BATCH_SIZE must leave at least a third of the event budget unused"
    );
    assert!(
        MAX_BATCH_SIZE < hard_ceiling,
        "the cap must stay under the {hard_ceiling}-element hard ceiling"
    );
}

/// Rotating the admin must not orphan or silently invalidate what the old
/// admin already attested. Across a completed two-step transfer from A to B:
/// the attestation A wrote stays readable and unchanged; A can no longer
/// overwrite or revoke it, and a rejected attempt publishes nothing; B can do
/// both, and B's writes publish their events as usual.
#[test]
fn attestations_survive_admin_transfer_and_follow_the_new_admin() {
    let env = Env::default();
    let contract_id = env.register(SafetyRegistry, ());
    let client = SafetyRegistryClient::new(&env, &contract_id);
    let a = Address::generate(&env);
    let b = Address::generate(&env);
    client.init(&a);

    let asset = Address::generate(&env);
    let other = Address::generate(&env);
    env.ledger().set_timestamp(1_000);

    // The auth mocked for one address and one call, so "A can no longer"
    // is a statement about the contract and not about mock_all_auths.
    macro_rules! as_admin {
        ($who:expr, $fn_name:expr, $args:expr) => {
            client.mock_auths(&[MockAuth {
                address: $who,
                invoke: &MockAuthInvoke {
                    contract: &contract_id,
                    fn_name: $fn_name,
                    args: $args.into_val(&env),
                    sub_invokes: &[],
                },
            }])
        };
    }

    as_admin!(
        &a,
        "attest",
        (
            &asset,
            SEVERITY_LOW,
            MECH_AUTH_REQUIRED,
            hash(&env),
            PREIMAGE_V4
        )
    )
    .attest(
        &asset,
        &SEVERITY_LOW,
        &MECH_AUTH_REQUIRED,
        &hash(&env),
        &PREIMAGE_V4,
    );
    let before = client.get_safety(&asset).expect("A's attestation");

    as_admin!(&a, "transfer_admin", (&b,)).transfer_admin(&b);
    as_admin!(&b, "accept_admin", ()).accept_admin();

    // Read: the old attestation is intact and still gates as before.
    assert_eq!(client.get_safety(&asset), Some(before.clone()));
    assert!(client.is_safe(&asset, &SEVERITY_LOW, &3_600));

    // Overwrite and revoke by A are rejected, change nothing and publish nothing.
    let err = as_admin!(
        &a,
        "attest",
        (&asset, SEVERITY_CLEAR, 0u32, hash(&env), PREIMAGE_V4)
    )
    .try_attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4)
    .expect_err("the old admin must not overwrite");
    assert!(err.is_err());
    assert_eq!(
        env.events().all().filter_by_contract(&client.address),
        vec![&env]
    );
    let err = as_admin!(&a, "revoke", (&asset,))
        .try_revoke(&asset)
        .expect_err("the old admin must not revoke");
    assert!(err.is_err());
    assert_eq!(client.get_safety(&asset), Some(before));

    // B overwrites: the new value is stored and exactly one attest event for
    // this asset is published.
    env.ledger().set_timestamp(2_000);
    as_admin!(
        &b,
        "attest",
        (&asset, SEVERITY_CLEAR, 0u32, hash(&env), PREIMAGE_V4)
    )
    .attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);
    // Read the events before any other call: `events().all()` reports only the
    // most recent invocation.
    let events = env.events().all().filter_by_contract(&client.address);
    assert_eq!(events.events().len(), 1);
    let after = client.get_safety(&asset).expect("B's overwrite");
    assert_eq!(after.severity, SEVERITY_CLEAR);
    assert_eq!(after.attested_at, 2_000);

    // B also writes a fresh asset and revokes the one A first attested.
    as_admin!(
        &b,
        "attest",
        (&other, SEVERITY_CLEAR, 0u32, hash(&env), PREIMAGE_V4)
    )
    .attest(&other, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);
    as_admin!(&b, "revoke", (&asset,)).revoke(&asset);
    assert_eq!(client.get_safety(&asset), None);
    assert!(client.get_safety(&other).is_some());
}

#[test]
fn admin_and_pending_admin_getters_reflect_lifecycle() {
    let env = Env::default();
    let contract_id = env.register(SafetyRegistry, ());
    let client = SafetyRegistryClient::new(&env, &contract_id);

    // Before init: both return None
    assert_eq!(client.admin(), None);
    assert_eq!(client.pending_admin(), None);

    let a = Address::generate(&env);
    let b = Address::generate(&env);
    client.init(&a);

    // After init: admin is Some(a), pending_admin is None
    assert_eq!(client.admin(), Some(a.clone()));
    assert_eq!(client.pending_admin(), None);

    // Transfer initiated: admin is still Some(a), pending_admin is Some(b)
    client
        .mock_auths(&[MockAuth {
            address: &a,
            invoke: &MockAuthInvoke {
                contract: &contract_id,
                fn_name: "transfer_admin",
                args: (&b,).into_val(&env),
                sub_invokes: &[],
            },
        }])
        .transfer_admin(&b);

    assert_eq!(client.admin(), Some(a));
    assert_eq!(client.pending_admin(), Some(b.clone()));

    // Transfer accepted: admin is Some(b), pending_admin is cleared back to None
    client
        .mock_auths(&[MockAuth {
            address: &b,
            invoke: &MockAuthInvoke {
                contract: &contract_id,
                fn_name: "accept_admin",
                args: ().into_val(&env),
                sub_invokes: &[],
            },
        }])
        .accept_admin();

    assert_eq!(client.admin(), Some(b));
    assert_eq!(client.pending_admin(), None);
}

/// Only the current admin may nominate a successor. The `MockAuth` grants the
/// intruder authorization for this very call, so the rejection below is the
/// contract's `require_auth` on the stored admin and not an artefact of the
/// harness — without it (mutation R-M6) the call succeeds.
///
/// The probe after the rejection is what makes the state observable: if the
/// nomination had landed, `accept_admin` would promote the proposed address,
/// so a refusal with `NoPendingAdmin` proves nothing was written. This test
/// also keeps `transfer_admin` honest about its caller in a way the happy-path
/// transfer in `attestations_survive_admin_transfer_and_follow_the_new_admin`
/// cannot: that test mocks auth for the admin, and an entrypoint with
/// `require_auth` deleted passes it unchanged.
#[test]
fn transfer_admin_rejects_unauthorized_caller() {
    let env = Env::default();
    let contract_id = env.register(SafetyRegistry, ());
    let client = SafetyRegistryClient::new(&env, &contract_id);
    let admin = Address::generate(&env);
    client.init(&admin);

    let intruder = Address::generate(&env);
    let proposed = Address::generate(&env);

    let err = client
        .mock_auths(&[MockAuth {
            address: &intruder,
            invoke: &MockAuthInvoke {
                contract: &contract_id,
                fn_name: "transfer_admin",
                args: (&proposed,).into_val(&env),
                sub_invokes: &[],
            },
        }])
        .try_transfer_admin(&proposed)
        .expect_err("a non-admin must not nominate a pending admin");
    // As in `revoke_rejects_unauthorized_caller`, the rejection is the host's
    // auth error rather than a contract `Error`; what matters is that it is one.
    assert!(err.is_err());

    // Nothing was written: there is no pending nomination to accept.
    env.mock_all_auths();
    let err = client
        .try_accept_admin()
        .expect_err("the rejected nomination must leave no pending admin");
    assert_eq!(err, Ok(Error::NoPendingAdmin));
}

/// A completed transfer consumes the pending nomination. After `accept_admin`,
/// a replay — by the new admin or anyone holding their key — must fail with
/// `NoPendingAdmin` instead of re-running the promotion: an accepted
/// nomination is gone, not merely superseded. Removing the cleanup
/// (mutation R-M7) leaves the pending address set, and the replay below
/// succeeds instead of failing.
#[test]
fn accept_admin_consumes_the_pending_nomination() {
    let (env, client, _admin) = setup();
    let successor = Address::generate(&env);

    client.transfer_admin(&successor);
    client.accept_admin();

    // The promotion happened and the nomination it consumed is gone.
    let err = client
        .try_accept_admin()
        .expect_err("a pending nomination must not survive its own acceptance");
    assert_eq!(err, Ok(Error::NoPendingAdmin));

    // The slot is reusable: a later nomination is written, consumed, and
    // consumed only once, so the cleanup is not "remove on first transfer".
    let later = Address::generate(&env);
    client.transfer_admin(&later);
    client.accept_admin();
    let err = client
        .try_accept_admin()
        .expect_err("the second nomination must be consumed by its acceptance");
    assert_eq!(err, Ok(Error::NoPendingAdmin));
}

/// A registry that has never seen a nomination must refuse `accept_admin` with
/// `NoPendingAdmin`, not succeed quietly and not fail on auth. This is the
/// plain form of the state the probes in
/// `transfer_admin_rejects_unauthorized_caller` and
/// `accept_admin_consumes_the_pending_nomination` meet as a residue: here the
/// slot starts empty, so a mutated `accept_admin` that invents an admin (or
/// reads an uncleared slot as present) is caught on a fresh registry too.
#[test]
fn accept_admin_without_a_pending_nomination_returns_no_pending_admin() {
    let (_env, client, _admin) = setup();

    let err = client
        .try_accept_admin()
        .expect_err("accept without a nomination must be refused");
    assert_eq!(err, Ok(Error::NoPendingAdmin));
}

/// Only the nominated address may complete the transfer. The `MockAuth` grants
/// the intruder authorization for this very call, so the rejection below is
/// the contract's `require_auth` on the stored `PendingAdmin` and not an
/// artefact of the harness — without it (mutation R-M9) the call succeeds and
/// the promotion happens on the intruder's initiative. Admin rotation decides
/// who may write attestations, so "the wrong key cannot turn the lock" is the
/// property, and the probe after the rejection shows what the failed accept
/// left behind: the nomination still belongs to the successor, who completes
/// it, and the intruder never holds the role.
#[test]
fn accept_admin_rejects_a_caller_other_than_the_pending_admin() {
    let env = Env::default();
    let contract_id = env.register(SafetyRegistry, ());
    let client = SafetyRegistryClient::new(&env, &contract_id);
    let admin = Address::generate(&env);
    client.init(&admin);

    env.mock_all_auths();
    let successor = Address::generate(&env);
    client.transfer_admin(&successor);

    let intruder = Address::generate(&env);
    let err = client
        .mock_auths(&[MockAuth {
            address: &intruder,
            invoke: &MockAuthInvoke {
                contract: &contract_id,
                fn_name: "accept_admin",
                args: ().into_val(&env),
                sub_invokes: &[],
            },
        }])
        .try_accept_admin()
        .expect_err("only the pending admin may accept the transfer");
    // As in `transfer_admin_rejects_unauthorized_caller`, the rejection is the
    // host's auth error rather than a contract `Error`; what matters is that
    // it is one and that it changed nothing.
    assert!(err.is_err());

    // The failed accept consumed nothing: the successor's own nomination is
    // still the one in the slot, and completing it installs the successor.
    env.mock_all_auths();
    client.accept_admin();

    // The intruder never held the role: a write under the intruder's own
    // explicit authorization is still refused, while the successor's lands.
    let asset = Address::generate(&env);
    let err = client
        .mock_auths(&[MockAuth {
            address: &intruder,
            invoke: &MockAuthInvoke {
                contract: &contract_id,
                fn_name: "attest",
                args: (&asset, SEVERITY_CLEAR, 0u32, hash(&env), PREIMAGE_V4).into_val(&env),
                sub_invokes: &[],
            },
        }])
        .try_attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4)
        .expect_err("the intruder must not gain the admin role");
    assert!(err.is_err());

    client
        .mock_auths(&[MockAuth {
            address: &successor,
            invoke: &MockAuthInvoke {
                contract: &contract_id,
                fn_name: "attest",
                args: (&asset, SEVERITY_CLEAR, 0u32, hash(&env), PREIMAGE_V4).into_val(&env),
                sub_invokes: &[],
            },
        }])
        .attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);
    assert!(client.get_safety(&asset).is_some());
}

/// A second nomination replaces the first; it does not queue behind it and it
/// does not merge with it. The superseded address must find the door locked —
/// its own authorization no longer matches the stored `PendingAdmin` — and the
/// superseding one must find it open, after which the nomination is consumed
/// as usual. Writing `PendingAdmin` only when the slot is empty (mutation
/// R-M10) makes the first nomination sticky: the superseded address would
/// still accept, and the assertion below that its accept fails is the catch.
/// The final probes tie the completed transfer to the role itself: the old
/// admin loses `attest`, the superseding admin gains it.
#[test]
fn second_transfer_admin_nomination_supersedes_the_first() {
    let env = Env::default();
    let contract_id = env.register(SafetyRegistry, ());
    let client = SafetyRegistryClient::new(&env, &contract_id);
    let admin = Address::generate(&env);
    client.init(&admin);
    env.mock_all_auths();

    let first = Address::generate(&env);
    let superseding = Address::generate(&env);
    client.transfer_admin(&first);
    client.transfer_admin(&superseding);

    let err = client
        .mock_auths(&[MockAuth {
            address: &first,
            invoke: &MockAuthInvoke {
                contract: &contract_id,
                fn_name: "accept_admin",
                args: ().into_val(&env),
                sub_invokes: &[],
            },
        }])
        .try_accept_admin()
        .expect_err("a superseded nomination must not be acceptable");
    assert!(err.is_err());

    // The slot holds exactly one nomination — the second one. It accepts, and
    // is consumed, exactly as an uncontested nomination would be.
    env.mock_all_auths();
    client.accept_admin();
    let err = client
        .try_accept_admin()
        .expect_err("the superseding nomination must be consumed by its acceptance");
    assert_eq!(err, Ok(Error::NoPendingAdmin));

    // The role followed the nomination that was accepted: the old admin's
    // write is refused, the superseding admin's lands.
    let asset = Address::generate(&env);
    let err = client
        .mock_auths(&[MockAuth {
            address: &admin,
            invoke: &MockAuthInvoke {
                contract: &contract_id,
                fn_name: "attest",
                args: (&asset, SEVERITY_CLEAR, 0u32, hash(&env), PREIMAGE_V4).into_val(&env),
                sub_invokes: &[],
            },
        }])
        .try_attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4)
        .expect_err("the old admin must not hold the role after any accept");
    assert!(err.is_err());

    client
        .mock_auths(&[MockAuth {
            address: &superseding,
            invoke: &MockAuthInvoke {
                contract: &contract_id,
                fn_name: "attest",
                args: (&asset, SEVERITY_CLEAR, 0u32, hash(&env), PREIMAGE_V4).into_val(&env),
                sub_invokes: &[],
            },
        }])
        .attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);
    assert!(client.get_safety(&asset).is_some());
}

/// `attest_many` is all-or-nothing (threat model class 3). The fixed-position
/// test above covers one size and one position; this sweeps batch size
/// (1…[`MAX_BATCH_SIZE`]), the position of the invalid element, and the kind of
/// invalidity, from a seeded generator so a failure is replayable: the seed
/// and iteration are in every assertion message. The crate is
/// `no_std`, so the seed is the constant below; change it to explore others.
#[test]
fn attest_many_is_all_or_nothing_over_generated_batches() {
    let seed: u64 = 0x5eed_a55a_7e57_0001;
    let mut state = seed;
    // xorshift64: small, deterministic, and enough for choosing indices.
    let mut next = move |bound: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state % bound
    };

    let (env, client, _) = setup();
    let mut seen_edges = [false; 2];

    for iteration in 0..64u64 {
        let size = 1 + next(MAX_BATCH_SIZE as u64) as u32;
        let size = match iteration {
            0 => 1,
            1 => MAX_BATCH_SIZE,
            _ => size,
        };
        let pos = next(size as u64) as u32;
        if pos == 0 {
            seen_edges[0] = true;
        }
        if pos == size - 1 {
            seen_edges[1] = true;
        }

        let (invalid_flags, invalid_severity, want) = match next(2) {
            0 => (
                0,
                SEVERITY_CRITICAL + 1 + next(3) as u32,
                Error::InvalidSeverity,
            ),
            _ => (
                MECH_CLAWBACK_ENABLED,
                next(SEVERITY_HIGH as u64) as u32,
                Error::InconsistentAttestation,
            ),
        };

        let mut assets = Vec::new(&env);
        let mut batch = Vec::new(&env);
        for i in 0..size {
            let asset = Address::generate(&env);
            batch.push_back(if i == pos {
                att(&env, &asset, invalid_severity, invalid_flags)
            } else {
                att(&env, &asset, SEVERITY_CLEAR, 0)
            });
            assets.push_back(asset);
        }

        let Err(err) = client.try_attest_many(&batch) else {
            panic!(
                "invalid batch accepted: seed={seed} iteration={iteration} size={size} pos={pos}"
            );
        };
        assert_eq!(
            err,
            Ok(want),
            "seed={seed} iteration={iteration} size={size} pos={pos}"
        );
        for (i, asset) in assets.iter().enumerate() {
            assert_eq!(
                client.get_safety(&asset),
                None,
                "element {i} written: seed={seed} iteration={iteration} size={size} pos={pos}"
            );
        }
        assert_eq!(
            env.events().all().filter_by_contract(&client.address),
            vec![&env],
            "rejected batch published events: seed={seed} iteration={iteration} size={size} pos={pos}"
        );
    }

    assert!(
        seen_edges[0] && seen_edges[1],
        "the generator must reach both ends of a batch (seed={seed})"
    );
}

/// `transfer_admin` publishes exactly one `admin_transfer_proposed` event:
/// the proposing admin is a topic, the proposed successor and the timestamp
/// are in the data map, and the admin role itself is unchanged.
#[test]
fn transfer_admin_emits_admin_transfer_proposed() {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register(SafetyRegistry, ());
    let client = SafetyRegistryClient::new(&env, &contract_id);
    let admin = Address::generate(&env);
    let new_admin = Address::generate(&env);
    client.init(&admin);

    env.ledger().set_timestamp(4_321);
    client.transfer_admin(&new_admin);

    let mut data = Map::<Symbol, soroban_sdk::Val>::new(&env);
    data.set(Symbol::new(&env, "at"), 4_321u64.into_val(&env));
    data.set(
        Symbol::new(&env, "new_admin"),
        new_admin.clone().into_val(&env),
    );
    assert_eq!(
        env.events().all().filter_by_contract(&client.address),
        vec![
            &env,
            (
                client.address.clone(),
                (Symbol::new(&env, "admin_transfer_proposed"), admin.clone()).into_val(&env),
                data.into_val(&env),
            ),
        ],
    );

    let stored_pending: Option<Address> = env.as_contract(&client.address, || {
        env.storage().instance().get(&DataKey::PendingAdmin)
    });
    assert_eq!(stored_pending, Some(new_admin));
    let stored_admin: Address = env.as_contract(&client.address, || {
        env.storage()
            .instance()
            .get(&DataKey::Admin)
            .expect("admin unchanged")
    });
    assert_eq!(stored_admin, admin);
}

/// `accept_admin` publishes exactly one `admin_transferred` event: the
/// replaced admin is a topic, the new admin and the timestamp are in the data
/// map, the pending entry is cleared, and the new admin is stored.
#[test]
fn accept_admin_emits_admin_transferred() {
    let env = Env::default();
    env.mock_all_auths();
    let contract_id = env.register(SafetyRegistry, ());
    let client = SafetyRegistryClient::new(&env, &contract_id);
    let admin = Address::generate(&env);
    let new_admin = Address::generate(&env);
    client.init(&admin);
    client.transfer_admin(&new_admin);

    env.ledger().set_timestamp(4_321);
    client.accept_admin();

    let mut data = Map::<Symbol, soroban_sdk::Val>::new(&env);
    data.set(Symbol::new(&env, "at"), 4_321u64.into_val(&env));
    data.set(
        Symbol::new(&env, "new_admin"),
        new_admin.clone().into_val(&env),
    );
    assert_eq!(
        env.events().all().filter_by_contract(&client.address),
        vec![
            &env,
            (
                client.address.clone(),
                (Symbol::new(&env, "admin_transferred"), admin.clone()).into_val(&env),
                data.into_val(&env),
            ),
        ],
    );

    let stored_admin: Address = env.as_contract(&client.address, || {
        env.storage()
            .instance()
            .get(&DataKey::Admin)
            .expect("new admin stored")
    });
    assert_eq!(stored_admin, new_admin);
    let stored_pending: Option<Address> = env.as_contract(&client.address, || {
        env.storage().instance().get(&DataKey::PendingAdmin)
    });
    assert_eq!(stored_pending, None);
}

// ---------------------------------------------------------------------------
// Interface version (#332) and batch read (#331)
// ---------------------------------------------------------------------------

#[test]
fn version_returns_interface_version() {
    let (_env, client, _admin) = setup();
    assert_eq!(client.version(), INTERFACE_VERSION);
}

/// The interface version is an ABI constant: it starts at 1 and only moves on
/// a deliberate ABI change, which must be mirrored in docs/contract-interface.md.
///
/// Version 2 is the #349 change — `Error::InvalidAsset` joined the error set.
/// Version 3 is the #284 change: the stored `Safety` gained `preimage_version`,
/// so a reader can tell which evidence encoding its `evidence_hash` used.
/// Version 4 is the #567 change: `Quorum::InvalidArguments` joined the enum.
/// Version 5 is the #565 change: `Attested` carries the complete stored value.
#[test]
fn interface_version_is_abi() {
    assert_eq!(INTERFACE_VERSION, 6);
}

/// A bump that is not recorded leaves a consumer holding `version() == N` with
/// no way to learn what N changed. The rustdoc on `INTERFACE_VERSION` points at
/// the doc's version history, so this test holds the two together: every
/// version up to and including the constant must have a row there.
#[test]
fn interface_version_history_is_documented() {
    const DOC: &str = include_str!("../../../../docs/contract-interface.md");
    let after_heading = DOC
        .split_once("### Version history")
        .expect("docs/contract-interface.md has no \"### Version history\" section")
        .1;
    let section = after_heading
        .split("\n### ")
        .next()
        .unwrap_or(after_heading);

    // Version rows are the table rows whose first cell is the version number.
    // Other tables in the section (the error-code table follows it) do not
    // start with a numeric first cell, so they are ignored.
    let mut documented: std::vec::Vec<u32> = std::vec::Vec::new();
    for line in section.lines() {
        let Some(cells) = line.strip_prefix("| ") else {
            continue;
        };
        let Some((first, _)) = cells.split_once(" |") else {
            continue;
        };
        if let Ok(version) = first.trim().parse::<u32>() {
            documented.push(version);
        }
    }

    for version in 1..=INTERFACE_VERSION {
        assert!(
            documented.contains(&version),
            "INTERFACE_VERSION is {INTERFACE_VERSION}, but version {version} has no row in the version history in docs/contract-interface.md"
        );
    }
}

/// Results come back in the order the assets were asked for, and an asset that
/// was never attested reads as `None` without failing the whole call.
#[test]
fn get_safety_many_preserves_order_and_none_for_missing() {
    let (env, client, _admin) = setup();
    env.ledger().set_timestamp(1_000);

    let first = Address::generate(&env);
    let second = Address::generate(&env);
    let missing = Address::generate(&env);

    client.attest(
        &first,
        &SEVERITY_MEDIUM,
        &MECH_AUTH_REVOCABLE,
        &hash(&env),
        &PREIMAGE_V4,
    );
    client.attest(&second, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);

    // `get_safety_many` returns the `Vec` directly (contract errors trap), so
    // no `.expect()`: a batch within the bound always yields one answer per
    // asset asked for, in order, with `None` for assets that were never
    // attested or were revoked.
    let got = client.get_safety_many(&vec![&env, first.clone(), missing.clone(), second.clone()]);
    let expected = vec![
        &env,
        client.get_safety(&first),
        None,
        client.get_safety(&second),
    ];
    assert_eq!(got, expected);
    assert_eq!(got.len(), 3u32);
}

/// A revoked asset reads as `None` in a batch too, and does not fail the call.
#[test]
fn get_safety_many_revoked_reads_as_none() {
    let (env, client, _admin) = setup();
    let asset = Address::generate(&env);

    client.attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);
    client.revoke(&asset);

    let got = client.get_safety_many(&vec![&env, asset.clone()]);
    assert_eq!(got.len(), 1u32);
    assert_eq!(got.get(0u32), Some(None));
}

/// One asset over the cap is rejected outright: a batch read is bounded the
/// same way `attest_many` is, and nothing is silently dropped.
#[test]
fn get_safety_many_over_the_bound_is_rejected() {
    let (env, client, _admin) = setup();
    let asset = Address::generate(&env);

    let mut oversized = Vec::new(&env);
    for _ in 0..=MAX_BATCH_SIZE {
        oversized.push_back(asset.clone());
    }
    assert_eq!(oversized.len(), MAX_BATCH_SIZE + 1);

    let err = client
        .try_get_safety_many(&oversized)
        .expect_err("a batch read larger than the cap must be rejected");
    assert_eq!(err, Ok(Error::BatchTooLarge));

    // The rejection reads nothing: the asset is still unattested.
    assert_eq!(client.get_safety(&asset), None);
}

/// Exactly `MAX_BATCH_SIZE` assets are accepted, and every one is read back.
#[test]
fn get_safety_many_at_the_bound_is_accepted() {
    let (env, client, _admin) = setup();
    env.ledger().set_timestamp(1_234);

    let mut assets = Vec::new(&env);
    let mut batch = Vec::new(&env);
    for _ in 0..MAX_BATCH_SIZE {
        let asset = Address::generate(&env);
        assets.push_back(asset.clone());
        batch.push_back(att(&env, &asset, SEVERITY_CLEAR, 0));
    }
    assert_eq!(assets.len(), MAX_BATCH_SIZE);

    client.attest_many(&batch);

    let got = client.get_safety_many(&assets);
    assert_eq!(got.len(), MAX_BATCH_SIZE);

    // Every batch answer matches the single-asset read for the same asset.
    let mut expected = Vec::new(&env);
    for asset in assets.iter() {
        expected.push_back(client.get_safety(&asset));
    }
    assert_eq!(got, expected);
}

/// The read cost at the bound is measured against the network's invocation
/// limits, the same way `attest_many`'s cap is measured.
#[test]
fn get_safety_many_cost_at_the_bound() {
    let (env, client, _admin) = setup();
    env.ledger().set_timestamp(1_234);

    let mut assets = Vec::new(&env);
    let mut batch = Vec::new(&env);
    for _ in 0..MAX_BATCH_SIZE {
        let asset = Address::generate(&env);
        assets.push_back(asset.clone());
        batch.push_back(att(&env, &asset, SEVERITY_CLEAR, 0));
    }
    client.attest_many(&batch);

    // This call is itself an assertion: the host enforces the network's limits,
    // so exceeding one panics here instead of on a real ledger.
    let _ = client.get_safety_many(&assets);

    let r = env.cost_estimate().resources();
    let footprint = r.disk_read_entries + r.memory_read_entries + r.write_entries;

    assert_eq!(
        r.contract_events_size_bytes, 0,
        "a read-only batch publishes no events"
    );
    assert!(footprint <= 400, "footprint entries {footprint} exceed 400");
    assert!(
        r.instructions <= 400_000_000,
        "instructions exceed 400 000 000"
    );
    assert!(r.mem_bytes <= 41_943_040, "memory exceeds 41 943 040");
}

const COST_BASELINE: &str = include_str!("../cost-baseline.json");
const COST_TOLERANCE_PERCENT: i64 = 10;

#[derive(Clone, Copy, Debug)]
struct Cost {
    instructions: i64,
    mem_bytes: i64,
    disk_read_bytes: i64,
    write_bytes: i64,
}

fn invocation_cost(env: &Env) -> Cost {
    let r = env.cost_estimate().resources();
    Cost {
        instructions: r.instructions,
        mem_bytes: r.mem_bytes,
        disk_read_bytes: i64::from(r.disk_read_bytes),
        write_bytes: i64::from(r.write_bytes),
    }
}

fn cost_scenarios() -> std::vec::Vec<(&'static str, Cost)> {
    let mut costs = std::vec::Vec::new();

    let (env, client, _) = cost_setup();
    env.ledger().set_timestamp(1_234);
    let asset = Address::generate(&env);
    client.attest(
        &asset,
        &SEVERITY_MEDIUM,
        &MECH_AUTH_REVOCABLE,
        &hash(&env),
        &PREIMAGE_V4,
    );
    costs.push(("attest", invocation_cost(&env)));

    let (env, client, _) = cost_setup();
    env.ledger().set_timestamp(1_234);
    let mut batch = Vec::new(&env);
    for _ in 0..MAX_BATCH_SIZE {
        batch.push_back(att(
            &env,
            &Address::generate(&env),
            SEVERITY_MEDIUM,
            MECH_AUTH_REVOCABLE,
        ));
    }
    client.attest_many(&batch);
    costs.push(("attest_many_30", invocation_cost(&env)));

    let (env, client, _) = cost_setup();
    env.ledger().set_timestamp(1_234);
    let asset = Address::generate(&env);
    client.attest(
        &asset,
        &SEVERITY_MEDIUM,
        &MECH_AUTH_REVOCABLE,
        &hash(&env),
        &PREIMAGE_V4,
    );
    let _ = client.get_safety(&asset);
    costs.push(("get_safety", invocation_cost(&env)));

    let (env, client, _) = cost_setup();
    env.ledger().set_timestamp(1_234);
    let asset = Address::generate(&env);
    client.attest(
        &asset,
        &SEVERITY_MEDIUM,
        &MECH_AUTH_REVOCABLE,
        &hash(&env),
        &PREIMAGE_V4,
    );
    let _ = client.is_safe(&asset, &SEVERITY_MEDIUM, &0);
    costs.push(("is_safe", invocation_cost(&env)));

    let (env, client, _) = cost_setup();
    env.ledger().set_timestamp(1_234);
    let asset = Address::generate(&env);
    client.attest(
        &asset,
        &SEVERITY_MEDIUM,
        &MECH_AUTH_REVOCABLE,
        &hash(&env),
        &PREIMAGE_V4,
    );
    let _ = client.is_safe_masked(&asset, &POLICY_MASK_FREEZE_INCLUSIVE, &0);
    costs.push(("is_safe_masked", invocation_cost(&env)));

    costs
}

#[test]
fn entrypoint_costs_are_within_the_recorded_baseline() {
    let measured = cost_scenarios();

    if std::env::var("UPDATE_COST_BASELINE").as_deref() == Ok("1") {
        let mut entrypoints = serde_json::Map::new();
        for (name, cost) in &measured {
            entrypoints.insert(
                std::string::String::from(*name),
                serde_json::json!({
                    "instructions": cost.instructions,
                    "mem_bytes": cost.mem_bytes,
                    "disk_read_bytes": cost.disk_read_bytes,
                    "write_bytes": cost.write_bytes,
                }),
            );
        }
        let document = serde_json::json!({
            "tolerance_percent": COST_TOLERANCE_PERCENT,
            "entrypoints": entrypoints,
        });
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("cost-baseline.json");
        std::fs::write(
            path,
            serde_json::to_string_pretty(&document).expect("serialize cost baseline") + "\n",
        )
        .expect("write cost baseline");
        return;
    }

    let baseline: serde_json::Value =
        serde_json::from_str(COST_BASELINE).expect("parse cost-baseline.json");
    let tolerance = baseline["tolerance_percent"]
        .as_i64()
        .unwrap_or(COST_TOLERANCE_PERCENT);

    for (name, cost) in &measured {
        let entry = &baseline["entrypoints"][name];
        for (metric, actual) in [
            ("instructions", cost.instructions),
            ("mem_bytes", cost.mem_bytes),
            ("disk_read_bytes", cost.disk_read_bytes),
            ("write_bytes", cost.write_bytes),
        ] {
            let recorded = entry[metric]
                .as_i64()
                .unwrap_or_else(|| panic!("cost-baseline.json has no {metric} for {name}"));
            let limit = if recorded == 0 {
                0
            } else {
                recorded + recorded * tolerance / 100
            };
            assert!(
                actual <= limit,
                "{name} {metric} regressed: baseline {recorded}, current {actual}, limit {limit} ({tolerance}% tolerance)"
            );
        }
    }
}

// ---------------------------------------------------------------------------
// Scheme C: Consumer-chosen quorum attestation (#329)
// ---------------------------------------------------------------------------

#[test]
fn quorum_deduplicates_attestors_and_cannot_inflate_threshold() {
    let (env, client, admin) = setup();
    let asset = Address::generate(&env);

    client.attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);

    // Passing the same attestor (admin) multiple times must be deduplicated to 1.
    // If threshold is 2, a duplicated single attestor cannot satisfy it.
    let attestors = vec![&env, admin.clone(), admin.clone(), admin.clone()];
    let res = client.quorum(&asset, &attestors, &2, &0);
    assert_eq!(res, Quorum::InvalidArguments);

    // Threshold 1 passes with the deduplicated single attestor
    let res1 = client.quorum(&asset, &attestors, &1, &0);
    assert_eq!(
        res1,
        Quorum::Met(Safety {
            severity: SEVERITY_CLEAR,
            flags: 0,
            evidence_hash: hash(&env),
            attested_at: env.ledger().timestamp(),
            preimage_version: 4,
        })
    );
}

// ---------------------------------------------------------------------------
// #567: invalid arguments are distinguishable from zero responders
// ---------------------------------------------------------------------------

#[test]
fn quorum_zero_threshold_is_invalid_arguments() {
    let (env, client, admin) = setup();
    let asset = Address::generate(&env);
    client.attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);

    let attestors = vec![&env, admin];
    assert_eq!(
        client.quorum(&asset, &attestors, &0, &0),
        Quorum::InvalidArguments
    );
    assert!(!client.is_safe_quorum(&asset, &attestors, &0, &SEVERITY_CLEAR, &0));
}

#[test]
fn quorum_threshold_above_deduplicated_set_is_invalid_arguments() {
    let (env, client, admin) = setup();
    let asset = Address::generate(&env);
    let other = Address::generate(&env);
    client.attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);

    // Threshold above the raw set.
    let attestors = vec![&env, admin.clone(), other.clone()];
    assert_eq!(
        client.quorum(&asset, &attestors, &3, &0),
        Quorum::InvalidArguments
    );

    // Valid for the raw list (3 entries) but too large once deduplicated (2).
    let with_dupes = vec![&env, admin.clone(), other.clone(), admin.clone()];
    assert_eq!(
        client.quorum(&asset, &with_dupes, &3, &0),
        Quorum::InvalidArguments
    );
    assert!(!client.is_safe_quorum(&asset, &with_dupes, &3, &SEVERITY_CLEAR, &0));

    // Empty set: any non-zero threshold exceeds it.
    let empty: Vec<Address> = Vec::new(&env);
    assert_eq!(
        client.quorum(&asset, &empty, &1, &0),
        Quorum::InvalidArguments
    );
}

#[test]
fn quorum_set_above_max_attestors_is_invalid_arguments() {
    let (env, client, _admin) = setup();
    let asset = Address::generate(&env);

    let mut attestors = Vec::new(&env);
    for _ in 0..(MAX_ATTESTORS + 1) {
        attestors.push_back(Address::generate(&env));
    }
    assert_eq!(attestors.len(), MAX_ATTESTORS + 1);

    assert_eq!(
        client.quorum(&asset, &attestors, &1, &0),
        Quorum::InvalidArguments
    );
    assert!(!client.is_safe_quorum(&asset, &attestors, &1, &SEVERITY_CLEAR, &0));
}

/// Valid arguments with no responders stay `Unavailable(0)`, so a caller can
/// tell "my call is wrong" (`InvalidArguments`) from "attestors are silent".
#[test]
fn quorum_zero_responders_is_unavailable_not_invalid_arguments() {
    let (env, client, _admin) = setup();
    let asset = Address::generate(&env);

    let attestors = vec![&env, Address::generate(&env), Address::generate(&env)];
    let res = client.quorum(&asset, &attestors, &1, &0);
    assert_eq!(res, Quorum::Unavailable(0));
    assert_ne!(res, Quorum::InvalidArguments);

    // Exactly MAX_ATTESTORS distinct attestors is still a valid call.
    let mut at_bound = Vec::new(&env);
    for _ in 0..MAX_ATTESTORS {
        at_bound.push_back(Address::generate(&env));
    }
    assert_eq!(
        client.quorum(&asset, &at_bound, &MAX_ATTESTORS, &0),
        Quorum::Unavailable(0)
    );
}

#[test]
fn quorum_contested_and_unavailable_are_distinguishable_on_chain() {
    let (env, client, admin) = setup();
    let asset = Address::generate(&env);
    let att2 = Address::generate(&env);
    let att3 = Address::generate(&env);

    // Write admin's attestation
    client.attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &PREIMAGE_V4);

    // att2 writes a different severity via multi-attestor storage
    env.as_contract(&client.address, || {
        env.storage().persistent().set(
            &DataKey::Attestation(att2.clone(), asset.clone()),
            &Safety {
                severity: SEVERITY_HIGH,
                flags: MECH_CLAWBACK_ENABLED,
                evidence_hash: hash(&env),
                attested_at: env.ledger().timestamp(),
                preimage_version: 4,
            },
        );
    });

    // 1 responding out of 3, threshold 2 -> Unavailable(1)
    let attestors_unavailable = vec![&env, admin.clone(), att3.clone()];
    let res_unavail = client.quorum(&asset, &attestors_unavailable, &2, &0);
    assert_eq!(res_unavail, Quorum::Unavailable(1));

    // 2 responding out of 2, threshold 2, but disagree -> Contested(2)
    let attestors_contested = vec![&env, admin.clone(), att2.clone()];
    let res_contested = client.quorum(&asset, &attestors_contested, &2, &0);
    assert_eq!(res_contested, Quorum::Contested(2));

    // Both are enum variants and distinguishable on chain
    assert_ne!(res_unavail, res_contested);
}

#[test]
fn quorum_conservative_aggregation_one_honest_attestor_prevents_admission() {
    let (env, client, admin) = setup();
    let asset = Address::generate(&env);
    let malicious = Address::generate(&env);

    // Honest attestor reports SEVERITY_HIGH and clawback
    client.attest(
        &asset,
        &SEVERITY_HIGH,
        &MECH_CLAWBACK_ENABLED,
        &hash(&env),
        &PREIMAGE_V4,
    );

    // Malicious attestor claims SEVERITY_CLEAR and 0 flags
    env.as_contract(&client.address, || {
        env.storage().persistent().set(
            &DataKey::Attestation(malicious.clone(), asset.clone()),
            &Safety {
                severity: SEVERITY_CLEAR,
                flags: 0,
                evidence_hash: hash(&env),
                attested_at: env.ledger().timestamp(),
                preimage_version: 4,
            },
        );
    });

    let attestors = vec![&env, admin.clone(), malicious.clone()];

    // With conservative aggregation, maximum severity (HIGH) and union of flags are evaluated.
    // A gate asking for max_severity <= MEDIUM will reject (false) because the honest attestor raised severity to HIGH.
    assert!(!client.is_safe_quorum(&asset, &attestors, &2, &SEVERITY_MEDIUM, &0));

    // Even if max_severity is HIGH, clawback is set in union of flags, so if max_severity were below HIGH it would reject.
    // At HIGH, it is admitted:
    assert!(client.is_safe_quorum(&asset, &attestors, &2, &SEVERITY_HIGH, &0));
}

/// Property test: conservative aggregation means one honest responding attestor reporting danger
/// prevents admission across arbitrary combinations of responding attestor severities and thresholds.
#[test]
fn quorum_conservative_aggregation_property() {
    let (env, client, admin) = setup();
    let asset = Address::generate(&env);

    // Honest attestor sets severity to HIGH (3)
    client.attest(&asset, &SEVERITY_HIGH, &0, &hash(&env), &PREIMAGE_V4);

    // Generate up to 5 other attestors with arbitrary severities (including 0, 1, 2)
    let other_severities = [
        SEVERITY_CLEAR,
        SEVERITY_LOW,
        SEVERITY_MEDIUM,
        SEVERITY_CLEAR,
        SEVERITY_LOW,
    ];
    let mut attestors = Vec::new(&env);
    attestors.push_back(admin);

    for (i, &sev) in other_severities.iter().enumerate() {
        let att = Address::generate(&env);
        env.as_contract(&client.address, || {
            env.storage().persistent().set(
                &DataKey::Attestation(att.clone(), asset.clone()),
                &Safety {
                    severity: sev,
                    flags: 0,
                    evidence_hash: hash(&env),
                    attested_at: env.ledger().timestamp(),
                    preimage_version: 4,
                },
            );
        });
        attestors.push_back(att);

        // For any threshold from 1 to current set length:
        // A gate requiring severity <= MEDIUM (2) MUST reject (return false)
        // because the one honest attestor is in the set and its SEVERITY_HIGH (3) raises aggregate severity.
        for thresh in 1..=attestors.len() {
            assert!(
                !client.is_safe_quorum(&asset, &attestors, &thresh, &SEVERITY_MEDIUM, &0),
                "honest attestor reporting HIGH failed to prevent admission under threshold {thresh} at step {i}"
            );
        }
    }
}

#[test]
fn quorum_cost_at_the_bound() {
    let (env, client, _admin) = setup();
    let asset = Address::generate(&env);

    let mut attestors = Vec::new(&env);
    for _ in 0..MAX_ATTESTORS {
        let att = Address::generate(&env);
        env.as_contract(&client.address, || {
            env.storage().persistent().set(
                &DataKey::Attestation(att.clone(), asset.clone()),
                &Safety {
                    severity: SEVERITY_CLEAR,
                    flags: 0,
                    evidence_hash: hash(&env),
                    attested_at: env.ledger().timestamp(),
                    preimage_version: 4,
                },
            );
        });
        attestors.push_back(att);
    }
    assert_eq!(attestors.len(), MAX_ATTESTORS);

    let res = client.quorum(&asset, &attestors, &MAX_ATTESTORS, &0);
    assert_eq!(
        res,
        Quorum::Met(Safety {
            severity: SEVERITY_CLEAR,
            flags: 0,
            evidence_hash: hash(&env),
            attested_at: env.ledger().timestamp(),
            preimage_version: 4,
        })
    );

    let r = env.cost_estimate().resources();
    let footprint = r.disk_read_entries + r.memory_read_entries + r.write_entries;

    assert_eq!(r.contract_events_size_bytes, 0);
    assert!(footprint <= 400, "footprint entries {footprint} exceed 400");
    assert!(
        r.instructions <= 400_000_000,
        "instructions exceed 400 000 000"
    );
    assert!(r.mem_bytes <= 41_943_040, "memory exceeds 41 943 040");
}

// ---------------------------------------------------------------------------
// quorum / is_safe_quorum must agree on who responds (#569)
// ---------------------------------------------------------------------------

/// Small seeded generator (splitmix64) so the property test is reproducible
/// without a new dependency. A failing assertion prints the seed and case.
struct SeededRng(u64);

impl SeededRng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Uniform-ish value in `0..n` (`n > 0`).
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

#[test]
fn quorum_and_is_safe_quorum_agree_on_responders_property() {
    const SEED: u64 = 0x5EED_0569;
    const CASES: u64 = 200;
    const NOW: u64 = 10_000;
    // Larger than MAX_ATTESTORS so the over-bound path is exercised too.
    const POOL: usize = 20;

    let (env, client, _admin) = setup();
    env.ledger().set_timestamp(NOW);

    let pool: std::vec::Vec<Address> = (0..POOL).map(|_| Address::generate(&env)).collect();
    let mut rng = SeededRng(SEED);

    for case in 0..CASES {
        let ctx = std::format!("seed={SEED:#x} case={case}");
        let asset = Address::generate(&env);
        let max_age_secs = if rng.below(3) == 0 {
            0
        } else {
            1 + rng.below(2_000)
        };

        // Store a random attestation (or none) for each pool member. Values are
        // written directly, so any severity/flags/age combination is reachable.
        // Half the ages sit within one second of `max_age_secs` so the exact
        // freshness boundary is exercised, not just far-from-it values.
        let mut stored: std::vec::Vec<Option<Safety>> = std::vec::Vec::new();
        for att in pool.iter() {
            if rng.below(4) == 0 {
                stored.push(None);
                continue;
            }
            let age = if max_age_secs > 0 && rng.below(2) == 0 {
                (max_age_secs - 1 + rng.below(3)).min(NOW)
            } else {
                rng.below(2_001)
            };
            let safety = Safety {
                severity: rng.below(5) as u32,
                flags: rng.below(64) as u32,
                evidence_hash: hash(&env),
                attested_at: NOW - age,
                preimage_version: 4,
            };
            env.as_contract(&client.address, || {
                env.storage()
                    .persistent()
                    .set(&DataKey::Attestation(att.clone(), asset.clone()), &safety);
            });
            stored.push(Some(safety));
        }

        // Random attestor list, duplicates allowed, sometimes over the bound.
        let len = rng.below(POOL as u64 + 1) as usize;
        let mut picks: std::vec::Vec<usize> = std::vec::Vec::new();
        let mut attestors = Vec::new(&env);
        for _ in 0..len {
            let idx = rng.below(POOL as u64) as usize;
            picks.push(idx);
            attestors.push_back(pool[idx].clone());
        }
        let threshold = rng.below(POOL as u64 + 2) as u32;
        let ceiling = rng.below(5) as u32;

        // Independent model of the rule.
        let mut unique: std::vec::Vec<usize> = std::vec::Vec::new();
        for i in picks.iter() {
            if !unique.contains(i) {
                unique.push(*i);
            }
        }
        let in_bounds = threshold != 0
            && threshold as usize <= unique.len()
            && unique.len() <= MAX_ATTESTORS as usize;
        let responders: std::vec::Vec<&Safety> = unique
            .iter()
            .filter_map(|i| stored[*i].as_ref())
            .filter(|s| max_age_secs == 0 || NOW.saturating_sub(s.attested_at) <= max_age_secs)
            .collect();
        let count = responders.len() as u32;
        let agg_severity = responders.iter().map(|s| s.severity).max().unwrap_or(0);
        let agg_flags = responders.iter().fold(0u32, |f, s| f | s.flags);

        // The shared routine itself counts what the model counts.
        let shared = env.as_contract(&client.address, || {
            SafetyRegistry::responding(&env, &asset, &attestors, threshold, max_age_secs)
        });
        match &shared {
            None => assert!(!in_bounds, "responding rejected an in-bounds set; {ctx}"),
            Some((n, list)) => {
                assert!(in_bounds, "responding accepted an out-of-bounds set; {ctx}");
                assert_eq!(*n, count, "responding count differs from model; {ctx}");
                assert_eq!(list.len(), count, "responding list length differs; {ctx}");
            }
        }

        let q = client.quorum(&asset, &attestors, &threshold, &max_age_secs);
        let safe = client.is_safe_quorum(&asset, &attestors, &threshold, &ceiling, &max_age_secs);

        // quorum reports the model's responder count wherever it reports one.
        match &q {
            Quorum::InvalidArguments => {
                assert!(!in_bounds, "InvalidArguments for an in-bounds set; {ctx}");
            }
            Quorum::Unavailable(n) => {
                assert!(in_bounds, "Unavailable for an out-of-bounds set; {ctx}");
                assert_eq!(*n, count, "quorum Unavailable count; {ctx}");
                assert!(count < threshold, "Unavailable with a quorum; {ctx}");
            }
            Quorum::Contested(n) => {
                assert!(
                    in_bounds && count >= threshold,
                    "Contested without quorum; {ctx}"
                );
                assert_eq!(*n, count, "quorum Contested count; {ctx}");
            }
            Quorum::Met(s) => {
                assert!(in_bounds && count >= threshold, "Met without quorum; {ctx}");
                assert_eq!(s.severity, agg_severity, "Met severity; {ctx}");
                assert_eq!(s.flags, agg_flags, "Met flags; {ctx}");
            }
        }
        let has_quorum = matches!(q, Quorum::Met(_) | Quorum::Contested(_));

        // is_safe_quorum counts the same responders: with the most permissive
        // ceiling it is true exactly when quorum has a quorum.
        let permissive = client.is_safe_quorum(
            &asset,
            &attestors,
            &threshold,
            &SEVERITY_CRITICAL,
            &max_age_secs,
        );
        assert_eq!(permissive, has_quorum, "responder counts disagree; {ctx}");

        // is_safe_quorum is true only when quorum is Met or Contested and the
        // conservative aggregate is inside the ceiling.
        let inside_ceiling = agg_severity <= ceiling
            && !(agg_flags & CONFISCATION_MASK != 0 && ceiling < SEVERITY_HIGH);
        if safe {
            assert!(has_quorum, "safe without Met/Contested; {ctx}");
            assert!(inside_ceiling, "safe outside the ceiling; {ctx}");
        }
        assert_eq!(
            safe,
            has_quorum && inside_ceiling,
            "is_safe_quorum vs model; {ctx}"
        );
    }
}

// ---------------------------------------------------------------------------
// #609: the stored preimage_version is the writer's, never a stamped constant.
// ---------------------------------------------------------------------------

/// The known range is ABI: a verifier and the Go writer
/// (`attest.MinPreimageVersion` / `attest.MaxPreimageVersion`, pinned by the
/// Go ABI drift test) must agree on which encodings the registry accepts.
#[test]
fn preimage_version_range_is_abi() {
    assert_eq!(MIN_PREIMAGE_VERSION, 1);
    assert_eq!(MAX_PREIMAGE_VERSION, 4);
}

/// `attest` stores exactly the version it is given, for every known encoding,
/// and the `Attested` event carries the same value. Before #609 every write
/// was stamped 4, so a v1–v3 hash was recorded under an encoding that could
/// not reproduce it.
#[test]
fn attest_stores_the_preimage_version_it_is_given() {
    let (env, client, _) = setup();
    env.ledger().set_timestamp(1_234);

    for version in MIN_PREIMAGE_VERSION..=MAX_PREIMAGE_VERSION {
        let asset = Address::generate(&env);
        client.attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &version);

        let mut data = Map::<Symbol, soroban_sdk::Val>::new(&env);
        data.set(Symbol::new(&env, "attested_at"), 1_234u64.into_val(&env));
        data.set(
            Symbol::new(&env, "evidence_hash"),
            hash(&env).into_val(&env),
        );
        data.set(Symbol::new(&env, "flags"), 0u32.into_val(&env));
        data.set(
            Symbol::new(&env, "preimage_version"),
            version.into_val(&env),
        );
        data.set(Symbol::new(&env, "severity"), SEVERITY_CLEAR.into_val(&env));
        assert_eq!(
            env.events().all().filter_by_contract(&client.address),
            vec![
                &env,
                (
                    client.address.clone(),
                    (symbol_short!("attest"), asset.clone()).into_val(&env),
                    data.into_val(&env),
                ),
            ],
            "the event must carry the stored version"
        );

        // Read after the event check: events().all() holds only the most
        // recent invocation's events.
        let got = client.get_safety(&asset).expect("attested");
        assert_eq!(
            got.preimage_version, version,
            "stored version must be the writer's"
        );
    }
}

/// A version outside the known range is refused with its own error, stores
/// nothing and publishes nothing: zero is "no encoding", and a version above
/// the bound is an encoding this registry cannot vouch a verifier can render.
#[test]
fn attest_rejects_unknown_preimage_versions() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    for bad in [0u32, MAX_PREIMAGE_VERSION + 1, u32::MAX] {
        let err = client
            .try_attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &bad)
            .expect_err("an unknown preimage version must be rejected");
        assert_eq!(err, Ok(Error::InvalidPreimageVersion), "version {bad}");
        assert_eq!(client.get_safety(&asset), None, "version {bad} wrote");
        assert_eq!(
            env.events().all().filter_by_contract(&client.address),
            vec![&env],
            "a rejected write must publish no events"
        );
    }
}

/// A re-attestation under a different encoding replaces the stored version
/// along with the hash: the pair is always the one written last.
#[test]
fn reattest_replaces_the_preimage_version_with_the_hash() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    client.attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env), &3);
    assert_eq!(client.get_safety(&asset).unwrap().preimage_version, 3);

    let newer = BytesN::from_array(&env, &[9u8; 32]);
    client.attest(&asset, &SEVERITY_CLEAR, &0, &newer, &4);
    let got = client.get_safety(&asset).unwrap();
    assert_eq!(got.preimage_version, 4);
    assert_eq!(got.evidence_hash, newer);
}

/// Each batch element carries its own version, stored per element: one batch
/// may mix encodings, and none is rewritten to a batch-wide constant.
#[test]
fn attest_many_stores_each_elements_preimage_version() {
    let (env, client, _) = setup();
    let assets: [Address; 4] = core::array::from_fn(|_| Address::generate(&env));

    let mut batch = Vec::new(&env);
    for (i, asset) in assets.iter().enumerate() {
        let mut a = att(&env, asset, SEVERITY_CLEAR, 0);
        a.preimage_version = i as u32 + 1;
        batch.push_back(a);
    }
    client.attest_many(&batch);

    for (i, asset) in assets.iter().enumerate() {
        assert_eq!(
            client.get_safety(asset).unwrap().preimage_version,
            i as u32 + 1
        );
    }
}

/// One element with an unknown version rejects the whole batch before any
/// write, like every other validation failure (all-or-nothing).
#[test]
fn batch_with_an_unknown_preimage_version_writes_nothing() {
    let (env, client, _) = setup();
    let before = Address::generate(&env);
    let bad = Address::generate(&env);
    let after = Address::generate(&env);

    let mut offending = att(&env, &bad, SEVERITY_CLEAR, 0);
    offending.preimage_version = MAX_PREIMAGE_VERSION + 1;

    let err = client
        .try_attest_many(&vec![
            &env,
            att(&env, &before, SEVERITY_CLEAR, 0),
            offending,
            att(&env, &after, SEVERITY_CLEAR, 0),
        ])
        .expect_err("a batch with an unknown version must be rejected");

    assert_eq!(err, Ok(Error::InvalidPreimageVersion));
    for a in [&before, &bad, &after] {
        assert_eq!(client.get_safety(a), None);
    }
    assert_eq!(
        env.events().all().filter_by_contract(&client.address),
        vec![&env],
        "a rejected batch must publish no events"
    );
}
