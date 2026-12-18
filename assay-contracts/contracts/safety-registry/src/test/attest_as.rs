//! Self-authorised multi-attestor writes: `attest_as` and `revoke_as` (#607).
//!
//! Nothing here writes storage directly. Every `Attestation(attestor, asset)`
//! entry comes from the entrypoint a deployed registry exposes.

use super::*;

/// An initialised registry with no blanket auth mocking, so each call must
/// carry the authorization it claims.
fn strict_setup() -> (Env, SafetyRegistryClient<'static>, Address) {
    let env = Env::default();
    let contract_id = env.register(SafetyRegistry, ());
    let client = SafetyRegistryClient::new(&env, &contract_id);
    let admin = Address::generate(&env);
    client.init(&admin);
    (env, client, admin)
}

/// Calls `attest_as(attestor, asset, severity, 0, hash)` signed by `signer`.
fn attest_signed_by(
    env: &Env,
    client: &SafetyRegistryClient,
    signer: &Address,
    attestor: &Address,
    asset: &Address,
    severity: u32,
) -> bool {
    client
        .mock_auths(&[MockAuth {
            address: signer,
            invoke: &MockAuthInvoke {
                contract: &client.address,
                fn_name: "attest_as",
                args: (attestor, asset, severity, 0u32, hash(env)).into_val(env),
                sub_invokes: &[],
            },
        }])
        .try_attest_as(attestor, asset, &severity, &0, &hash(env))
        .is_ok()
}

/// Calls `revoke_as(attestor, asset)` signed by `signer`.
fn revoke_signed_by(
    env: &Env,
    client: &SafetyRegistryClient,
    signer: &Address,
    attestor: &Address,
    asset: &Address,
) -> bool {
    client
        .mock_auths(&[MockAuth {
            address: signer,
            invoke: &MockAuthInvoke {
                contract: &client.address,
                fn_name: "revoke_as",
                args: (attestor, asset).into_val(env),
                sub_invokes: &[],
            },
        }])
        .try_revoke_as(attestor, asset)
        .is_ok()
}

#[test]
fn attest_as_lets_any_address_write_only_its_own_entry() {
    let (env, client, admin) = strict_setup();
    let asset = Address::generate(&env);
    let attestor = Address::generate(&env);
    let stranger = Address::generate(&env);

    for wrong in [&stranger, &admin] {
        assert!(!attest_signed_by(
            &env,
            &client,
            wrong,
            &attestor,
            &asset,
            SEVERITY_CLEAR
        ));
    }
    assert_eq!(client.get_attestation(&attestor, &asset), None);

    assert!(attest_signed_by(
        &env,
        &client,
        &attestor,
        &attestor,
        &asset,
        SEVERITY_LOW
    ));
    let got = client.get_attestation(&attestor, &asset).expect("written");
    assert_eq!(got.severity, SEVERITY_LOW);
    assert_eq!(got.preimage_version, 4);

    // A later overwrite by someone else is refused and changes nothing.
    assert!(!attest_signed_by(
        &env,
        &client,
        &stranger,
        &attestor,
        &asset,
        SEVERITY_CLEAR
    ));
    assert_eq!(client.get_attestation(&attestor, &asset), Some(got));
    assert_eq!(client.get_attestation(&stranger, &asset), None);
}

#[test]
fn revoke_as_lets_an_attestor_withdraw_only_its_own_entry() {
    let (env, client, admin) = strict_setup();
    let asset = Address::generate(&env);
    let attestor = Address::generate(&env);
    let other = Address::generate(&env);
    for a in [&attestor, &other] {
        assert!(attest_signed_by(
            &env,
            &client,
            a,
            a,
            &asset,
            SEVERITY_CLEAR
        ));
    }

    // Not another attestor, and not the registry admin.
    for wrong in [&other, &admin] {
        assert!(!revoke_signed_by(&env, &client, wrong, &attestor, &asset));
    }
    assert!(client.get_attestation(&attestor, &asset).is_some());

    assert!(revoke_signed_by(
        &env, &client, &attestor, &attestor, &asset
    ));
    assert_eq!(client.get_attestation(&attestor, &asset), None);
    assert!(client.get_attestation(&other, &asset).is_some());
}

#[test]
fn revoke_as_without_an_entry_is_not_attested() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);
    // The admin's own attestation does not make a stranger's entry exist.
    client.attest(&asset, &SEVERITY_CLEAR, &0, &hash(&env));

    let res = client.try_revoke_as(&Address::generate(&env), &asset);
    assert_eq!(res, Err(Ok(Error::NotAttested)));
    assert_eq!(
        env.events().all().filter_by_contract(&client.address),
        vec![&env]
    );
    assert!(client.get_safety(&asset).is_some());
}

#[test]
fn attest_as_and_revoke_as_require_init() {
    let env = Env::default();
    env.mock_all_auths();
    let client = SafetyRegistryClient::new(&env, &env.register(SafetyRegistry, ()));
    let (attestor, asset) = (Address::generate(&env), Address::generate(&env));

    assert_eq!(
        client.try_attest_as(&attestor, &asset, &SEVERITY_CLEAR, &0, &hash(&env)),
        Err(Ok(Error::NotInitialized))
    );
    assert_eq!(
        client.try_revoke_as(&attestor, &asset),
        Err(Ok(Error::NotInitialized))
    );
}

/// `attest_as` gives the same answer as `attest` over every severity, every
/// combination of mechanic bits and every refused address.
#[test]
fn attest_as_validates_exactly_as_attest_does() {
    // Every combination, so a ledger snapshot would be large and say nothing.
    let (env, client, admin) = cost_setup();
    let attestor = Address::generate(&env);
    let sac = Address::generate(&env);
    let account = Address::from_str(
        &env,
        "GALIEUOBDLTFJHTVH5E3MT2BMDTQ3PKMX2U6BRXVKLEB7ARFORFNNMVY",
    );

    for severity in SEVERITY_CLEAR..=SEVERITY_CRITICAL + 1 {
        for flags in 0..(MECH_BLOCKLISTED << 1) {
            assert_eq!(
                client.try_attest_as(&attestor, &sac, &severity, &flags, &hash(&env)),
                client.try_attest(&sac, &severity, &flags, &hash(&env)),
                "severity {severity}, flags {flags:#b}"
            );
        }
    }
    for asset in [&client.address, &admin, &account] {
        assert_eq!(
            client.try_attest_as(&attestor, asset, &SEVERITY_CLEAR, &0, &hash(&env)),
            Err(Ok(Error::InvalidAsset))
        );
        assert_eq!(
            client.try_attest(asset, &SEVERITY_CLEAR, &0, &hash(&env)),
            Err(Ok(Error::InvalidAsset))
        );
    }
    // The writer is never the subject, whoever the writer is.
    assert_eq!(
        client.try_attest_as(&attestor, &attestor, &SEVERITY_CLEAR, &0, &hash(&env)),
        Err(Ok(Error::InvalidAsset))
    );
}

#[test]
fn attest_as_and_revoke_as_events_carry_the_attestor() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);
    let attestor = Address::generate(&env);
    env.ledger().set_timestamp(1_000);

    client.attest_as(
        &attestor,
        &asset,
        &SEVERITY_HIGH,
        &MECH_CLAWBACK_ENABLED,
        &hash(&env),
    );
    let data: Map<Symbol, soroban_sdk::Val> = Map::from_array(
        &env,
        [
            (Symbol::new(&env, "attested_at"), 1_000u64.into_val(&env)),
            (
                Symbol::new(&env, "evidence_hash"),
                hash(&env).into_val(&env),
            ),
            (
                Symbol::new(&env, "flags"),
                MECH_CLAWBACK_ENABLED.into_val(&env),
            ),
            (Symbol::new(&env, "preimage_version"), 4u32.into_val(&env)),
            (Symbol::new(&env, "severity"), SEVERITY_HIGH.into_val(&env)),
        ],
    );
    assert_eq!(
        env.events().all().filter_by_contract(&client.address),
        vec![
            &env,
            (
                client.address.clone(),
                (Symbol::new(&env, "attest_as"), &attestor, &asset).into_val(&env),
                data.into_val(&env),
            )
        ]
    );

    client.revoke_as(&attestor, &asset);
    let data: Map<Symbol, u64> =
        Map::from_array(&env, [(Symbol::new(&env, "revoked_at"), 1_000u64)]);
    assert_eq!(
        env.events().all().filter_by_contract(&client.address),
        vec![
            &env,
            (
                client.address.clone(),
                (Symbol::new(&env, "revoke_as"), &attestor, &asset).into_val(&env),
                data.into_val(&env),
            )
        ]
    );
}

#[test]
fn attest_as_extends_ttl_to_network_max() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);
    let attestor = Address::generate(&env);
    let seq = env.ledger().sequence();
    env.ledger().set_sequence_number(seq + 10_000);

    client.attest_as(&attestor, &asset, &SEVERITY_CLEAR, &0, &hash(&env));

    let max = max_ttl(&env, &client);
    let entry = env.as_contract(&client.address, || {
        env.storage()
            .persistent()
            .get_ttl(&DataKey::Attestation(attestor, asset))
    });
    assert_eq!(entry, max);
    assert_eq!(instance_ttl(&env, &client), max);
}

/// An open write path must not open the single-attestor gates.
#[test]
fn attest_as_is_invisible_to_the_single_attestor_reads() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);

    client.attest_as(
        &Address::generate(&env),
        &asset,
        &SEVERITY_CLEAR,
        &0,
        &hash(&env),
    );

    assert_eq!(client.get_safety(&asset), None);
    assert!(!client.is_safe(&asset, &SEVERITY_CRITICAL, &0));
    assert!(!client.is_safe_masked(&asset, &0, &0));
}

/// The whole quorum lifecycle through entrypoints only: outage, agreement,
/// disagreement, withdrawal, staleness.
#[test]
fn quorum_end_to_end_through_attest_as() {
    let (env, client, _) = setup();
    let asset = Address::generate(&env);
    let (a, b, c) = (
        Address::generate(&env),
        Address::generate(&env),
        Address::generate(&env),
    );
    let set = vec![&env, a.clone(), b.clone(), c.clone()];
    env.ledger().set_timestamp(1_000);

    let quorum = || client.quorum(&asset, &set, &2, &600);
    let safe = || client.is_safe_quorum(&asset, &set, &2, &SEVERITY_MEDIUM, &600);

    client.attest_as(&a, &asset, &SEVERITY_CLEAR, &0, &hash(&env));
    assert_eq!(quorum(), Quorum::Unavailable(1));
    assert!(!safe());

    client.attest_as(&b, &asset, &SEVERITY_CLEAR, &0, &hash(&env));
    match quorum() {
        Quorum::Met(s) => assert_eq!((s.severity, s.flags), (SEVERITY_CLEAR, 0)),
        other => panic!("two agreeing attestors must meet a quorum of 2, got {other:?}"),
    }
    assert!(safe());

    // An address the consumer did not name changes nothing.
    client.attest_as(
        &Address::generate(&env),
        &asset,
        &SEVERITY_CRITICAL,
        &0,
        &hash(&env),
    );
    assert!(safe());

    client.attest_as(
        &c,
        &asset,
        &SEVERITY_HIGH,
        &MECH_CLAWBACK_ENABLED,
        &hash(&env),
    );
    assert_eq!(quorum(), Quorum::Contested(3));
    assert!(!safe());

    client.revoke_as(&c, &asset);
    assert!(safe());
    client.revoke_as(&b, &asset);
    assert_eq!(quorum(), Quorum::Unavailable(1));

    client.attest_as(&b, &asset, &SEVERITY_CLEAR, &0, &hash(&env));
    env.ledger().set_timestamp(1_601);
    assert_eq!(quorum(), Quorum::Unavailable(0));
    assert!(!safe());
}

/// The admin can hold an entry in both stores. Whichever it wrote last is its
/// claim, so an old `clear` in one cannot hide a later `high` in the other.
#[test]
fn quorum_reads_the_admins_most_recent_claim() {
    let (env, client, admin) = setup();
    let asset = Address::generate(&env);
    let set = vec![&env, admin.clone()];
    let safe = || client.is_safe_quorum(&asset, &set, &1, &SEVERITY_MEDIUM, &0);

    env.ledger().set_timestamp(1_000);
    client.attest_as(&admin, &asset, &SEVERITY_CLEAR, &0, &hash(&env));
    assert!(safe());

    env.ledger().set_timestamp(2_000);
    client.attest(&asset, &SEVERITY_HIGH, &MECH_CLAWBACK_ENABLED, &hash(&env));
    assert!(!safe());

    env.ledger().set_timestamp(3_000);
    client.attest_as(&admin, &asset, &SEVERITY_LOW, &0, &hash(&env));
    assert!(safe());

    // Same ledger: order is unknown, so the higher severity stands.
    client.attest(&asset, &SEVERITY_HIGH, &MECH_CLAWBACK_ENABLED, &hash(&env));
    assert!(!safe());
    client.attest_as(&admin, &asset, &SEVERITY_CLEAR, &0, &hash(&env));
    assert!(!safe());

    // Each revoke withdraws only its own store.
    client.revoke(&asset);
    assert!(safe());
    client.revoke_as(&admin, &asset);
    assert_eq!(client.get_attestation(&admin, &asset), None);
}
