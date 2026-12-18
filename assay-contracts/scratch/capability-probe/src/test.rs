extern crate std;

use super::*;
use assay_gate::{MECH_AUTH_REVOCABLE, MECH_FLAGS_LOCKED};
use soroban_sdk::testutils::{Address as _, IssuerFlags, StellarAssetContract};

struct Fixture {
    env: Env,
    probe: CapabilityProbeClient<'static>,
    sac: StellarAssetContract,
}

fn setup() -> Fixture {
    let env = Env::default();
    let admin = Address::generate(&env);
    let sac = env.register_stellar_asset_contract_v2(admin);
    let id = env.register(CapabilityProbe, ());
    let probe = CapabilityProbeClient::new(&env, &id);
    Fixture { env, probe, sac }
}

fn caps(verified: u32, set: u32) -> Capabilities {
    Capabilities { verified, set }
}

#[test]
fn an_issuer_with_no_flags_is_verified_clear_on_both_probeable_bits() {
    let f = setup();
    assert_eq!(f.probe.probe(&f.sac.address()), caps(PROBEABLE_MASK, 0));
}

#[test]
fn auth_required_is_read_live_and_leaves_clawback_unknown() {
    let f = setup();
    f.sac.issuer().set_flag(IssuerFlags::RequiredFlag);
    // No balance entry can be created for a fresh address while
    // authorization is required, so clawback is not verified either way.
    assert_eq!(
        f.probe.probe(&f.sac.address()),
        caps(MECH_AUTH_REQUIRED, MECH_AUTH_REQUIRED)
    );
}

#[test]
fn clawback_enabled_is_read_live() {
    let f = setup();
    f.sac.issuer().set_flag(IssuerFlags::ClawbackEnabledFlag);
    assert_eq!(
        f.probe.probe(&f.sac.address()),
        caps(PROBEABLE_MASK, MECH_CLAWBACK_ENABLED)
    );
}

#[test]
fn revocable_and_immutable_are_invisible_to_the_probe() {
    let f = setup();
    f.sac.issuer().set_flag(IssuerFlags::RevocableFlag);
    f.sac.issuer().set_flag(IssuerFlags::ImmutableFlag);
    let got = f.probe.probe(&f.sac.address());
    // The freeze capability is set and the probe cannot see it: it reports
    // the bits it verified as clear and leaves these two unverified.
    assert_eq!(got, caps(PROBEABLE_MASK, 0));
    assert_eq!(got.verified & (MECH_AUTH_REVOCABLE | MECH_FLAGS_LOCKED), 0);
}

#[test]
fn every_probe_reads_the_issuer_now_not_a_snapshot() {
    let f = setup();
    let sac = f.sac.address();
    assert_eq!(f.probe.probe(&sac), caps(PROBEABLE_MASK, 0));

    f.sac.issuer().set_flag(IssuerFlags::ClawbackEnabledFlag);
    assert_eq!(
        f.probe.probe(&sac),
        caps(PROBEABLE_MASK, MECH_CLAWBACK_ENABLED)
    );

    f.sac.issuer().clear_flag(IssuerFlags::ClawbackEnabledFlag);
    f.sac.issuer().set_flag(IssuerFlags::RequiredFlag);
    assert_eq!(
        f.probe.probe(&sac),
        caps(MECH_AUTH_REQUIRED, MECH_AUTH_REQUIRED)
    );

    f.sac.issuer().clear_flag(IssuerFlags::RequiredFlag);
    assert_eq!(f.probe.probe(&sac), caps(PROBEABLE_MASK, 0));
}

// The issuer controls the SAC admin and can create or flip a balance entry on
// any contract address with set_authorized. Done to the probe's own address,
// it would make a probe that asked about itself read "authorization not
// required" on an asset that requires it. The probe asks about a fresh
// address instead, so the issuer's preparation does not reach the answer.
#[test]
fn an_issuer_cannot_answer_for_the_probe_by_preparing_its_address() {
    let f = setup();
    f.sac.issuer().set_flag(IssuerFlags::RequiredFlag);
    f.env.mock_all_auths();
    let token = StellarAssetClient::new(&f.env, &f.sac.address());
    token.set_authorized(&f.probe.address, &true);
    assert!(
        token.authorized(&f.probe.address),
        "the issuer prepared the probe's address"
    );

    let env = f.env.clone();
    env.set_auths(&[]); // the probe call itself carries no admin authorization
    assert_eq!(
        f.probe.probe(&f.sac.address()),
        caps(MECH_AUTH_REQUIRED, MECH_AUTH_REQUIRED)
    );
}

#[test]
fn an_address_that_is_not_a_sac_verifies_nothing() {
    let f = setup();
    let not_a_token = f.env.register(CapabilityProbe, ());
    assert_eq!(f.probe.probe(&not_a_token), caps(0, 0));
}

#[test]
fn stale_bits_flags_an_attestation_the_chain_now_contradicts() {
    let f = setup();
    let sac = f.sac.address();
    // Attested clear; the issuer has since enabled clawback.
    f.sac.issuer().set_flag(IssuerFlags::ClawbackEnabledFlag);
    assert_eq!(f.probe.stale_bits(&sac, &0), MECH_CLAWBACK_ENABLED);
    // An attestation that already says so is not stale.
    assert_eq!(f.probe.stale_bits(&sac, &MECH_CLAWBACK_ENABLED), 0);
    // Bits the probe cannot see never count as stale, whichever way they
    // were attested: zero is not a clean bill of health.
    assert_eq!(
        f.probe
            .stale_bits(&sac, &(MECH_CLAWBACK_ENABLED | MECH_AUTH_REVOCABLE)),
        0
    );
}

// ---------------------------------------------------------------------------
// Cost, against cost-baseline.json, as the registry's entrypoints are measured.
// Record a deliberate change with UPDATE_COST_BASELINE=1.
// ---------------------------------------------------------------------------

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

    // The full path: authorized, the zero transfer that creates the fresh
    // balance entry (the one ledger write), and the zero clawback.
    let f = setup();
    f.probe.probe(&f.sac.address());
    costs.push(("probe_full", invocation_cost(&f.env)));

    // AUTH_REQUIRED set: one read, no write.
    let f = setup();
    f.sac.issuer().set_flag(IssuerFlags::RequiredFlag);
    f.probe.probe(&f.sac.address());
    costs.push(("probe_auth_required", invocation_cost(&f.env)));

    costs
}

#[test]
fn probe_costs_are_within_the_recorded_baseline() {
    let measured = cost_scenarios();
    if std::env::var("UPDATE_COST_BASELINE").as_deref() == Ok("1") {
        let mut entrypoints = serde_json::Map::new();
        for (name, c) in &measured {
            entrypoints.insert(
                std::string::String::from(*name),
                serde_json::json!({
                    "instructions": c.instructions,
                    "mem_bytes": c.mem_bytes,
                    "disk_read_bytes": c.disk_read_bytes,
                    "write_bytes": c.write_bytes,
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
            serde_json::to_string_pretty(&document).expect("serialize") + "\n",
        )
        .expect("write cost baseline");
        return;
    }
    let baseline: serde_json::Value =
        serde_json::from_str(COST_BASELINE).expect("parse cost-baseline.json");
    let tolerance = baseline["tolerance_percent"]
        .as_i64()
        .unwrap_or(COST_TOLERANCE_PERCENT);
    for (name, c) in &measured {
        let entry = &baseline["entrypoints"][name];
        for (metric, actual) in [
            ("instructions", c.instructions),
            ("mem_bytes", c.mem_bytes),
            ("disk_read_bytes", c.disk_read_bytes),
            ("write_bytes", c.write_bytes),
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
                "{name} {metric} regressed: baseline {recorded}, current {actual}, limit {limit}"
            );
        }
    }
}
