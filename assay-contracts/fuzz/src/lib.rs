//! Sequence fuzzer for the safety registry (#611).
//!
//! The property tests in the registry crate cover one entrypoint at a time with
//! seeded loops. The fail-closed claim is about *sequences*: an attestation is
//! revoked, the admin moves, a batch fails, and then a gate reads. This harness
//! drives random sequences of every state-changing entrypoint against one
//! registry and, after every step, checks the registry against a plain-Rust
//! reference model and against the invariants below.
//!
//! # Invariants checked after every step
//!
//! 1. **Never attested is refused.** For every asset the model holds no
//!    attestation for (never written, or revoked), `get_safety` is `None`, and
//!    `is_safe` and `is_safe_masked` return `false` at their most permissive
//!    arguments (`max_severity = u32::MAX`, `forbidden_mask = 0`, no freshness
//!    bound). If the most permissive call refuses, every call does.
//! 2. **Clawback below high never reaches storage.** Every stored `Safety` with
//!    `MECH_CLAWBACK_ENABLED` set has `severity >= SEVERITY_HIGH`, and every
//!    stored `preimage_version` is inside `MIN_PREIMAGE_VERSION..=MAX_PREIMAGE_VERSION`
//!    (#609).
//! 3. **Only the current admin's writes succeed.** A write (`attest`,
//!    `attest_many`, `revoke`, `revoke_many`, `transfer_admin`,
//!    `cancel_admin_transfer`) that returns `Ok` was authorized by the address
//!    that was admin when it was called; `accept_admin` succeeds only for the
//!    pending admin. `admin()` and `pending_admin()` always equal the model.
//! 4. **Rejected calls change nothing.** Storage equals the model after every
//!    step, and the model only changes on a predicted success, so a call that
//!    fails (with any error, including a whole batch failing on one bad element)
//!    has left every asset exactly as it was.
//!
//! Each operation's outcome is also predicted exactly (success, which contract
//! error, or an authorization abort) and compared, so a reordering of the
//! validation that changes which typed error a caller sees is caught too.
//!
//! # Input shape
//!
//! Addresses are drawn from a small fixed pool by index rather than generated
//! per operation: a sequence fuzzer is only useful if operations collide on the
//! same asset and the same principals. The pool holds four plain assets, the
//! three principals that can hold the admin role (so an attestation aimed at a
//! *former* admin's address is reachable), the registry's own address and an
//! account (`G…`) address. The last two are always invalid assets; a principal
//! is an invalid asset exactly while it is the admin.

use std::collections::BTreeMap;

use assay_safety_registry::{
    Attestation, Error, Quorum, Safety, SafetyRegistry, SafetyRegistryClient, MAX_BATCH_SIZE,
    MAX_PREIMAGE_VERSION, MECH_CLAWBACK_ENABLED, MIN_PREIMAGE_VERSION, SEVERITY_CRITICAL,
    SEVERITY_HIGH,
};
use soroban_sdk::testutils::arbitrary::arbitrary::{self, Arbitrary};
use soroban_sdk::testutils::{Address as _, EnvTestConfig, Ledger as _, MockAuth, MockAuthInvoke};
use soroban_sdk::{Address, BytesN, Env, IntoVal, InvokeError, Val, Vec};

/// Longest sequence one input runs. Longer inputs are truncated: the fuzzer
/// spends its time on orderings, not on one very long run.
pub const MAX_OPS: usize = 48;

/// Largest batch an input may build: two past the contract's cap, so
/// `BatchTooLarge` is reachable but a batch never dominates an input.
const MAX_FUZZ_BATCH: usize = MAX_BATCH_SIZE as usize + 2;

const PRINCIPALS: usize = 3;
const PLAIN_ASSETS: usize = 4;
/// Index layout of the address pool: plain assets, then the principals, then
/// the registry itself, then one account address.
const POOL: usize = PLAIN_ASSETS + PRINCIPALS + 2;
const REGISTRY_SLOT: usize = PLAIN_ASSETS + PRINCIPALS;
const ACCOUNT_SLOT: usize = REGISTRY_SLOT + 1;
/// A fixed account strkey: the fat-finger case `InvalidAsset` exists for.
const ACCOUNT: &str = "GALIEUOBDLTFJHTVH5E3MT2BMDTQ3PKMX2U6BRXVKLEB7ARFORFNNMVY";

/// One element of an `attest` / `attest_many` call, in fuzzer terms.
#[derive(Arbitrary, Debug, Clone)]
pub struct Item {
    pub asset: u8,
    pub severity: u8,
    pub flags: u8,
    pub hash: u8,
    pub version: u8,
}

/// One step of a sequence. `caller` names the principal (by index) that
/// authorizes the call; only that address's authorization is mocked.
#[derive(Arbitrary, Debug, Clone)]
pub enum Op {
    Attest {
        caller: u8,
        item: Item,
    },
    AttestMany {
        caller: u8,
        items: std::vec::Vec<Item>,
    },
    Revoke {
        caller: u8,
        asset: u8,
    },
    RevokeMany {
        caller: u8,
        assets: std::vec::Vec<u8>,
    },
    TransferAdmin {
        caller: u8,
        to: u8,
    },
    AcceptAdmin {
        caller: u8,
    },
    CancelAdminTransfer {
        caller: u8,
    },
    /// `init` on an initialized registry: must always be refused.
    Reinit {
        to: u8,
    },
    AdvanceTime {
        secs: u16,
    },
    /// A gate read with fuzzer-chosen arguments, compared with the model.
    Gate {
        asset: u8,
        max_severity: u8,
        mask: u8,
        max_age: u16,
    },
}

/// A whole fuzz input.
#[derive(Arbitrary, Debug, Clone)]
pub struct Input {
    pub ops: std::vec::Vec<Op>,
}

/// What the model predicts a call returns.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Ok,
    Contract(Error),
    /// The host aborted the call: here, always a failed `require_auth`.
    Abort,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Stored {
    severity: u32,
    flags: u32,
    hash: u8,
    attested_at: u64,
    version: u32,
}

/// The reference model: what the registry should hold.
#[derive(Debug, Clone)]
struct Model {
    admin: usize,
    pending: Option<usize>,
    now: u64,
    store: BTreeMap<usize, Stored>,
}

impl Model {
    /// Mirrors `validate_attestation`: address, then severity, then the
    /// confiscation invariant, then the preimage version.
    fn validate(&self, slot: usize, severity: u32, flags: u32, version: u32) -> Result<(), Error> {
        let is_admin = slot == PLAIN_ASSETS + self.admin;
        if slot == REGISTRY_SLOT || slot == ACCOUNT_SLOT || is_admin {
            return Err(Error::InvalidAsset);
        }
        if severity > SEVERITY_CRITICAL {
            return Err(Error::InvalidSeverity);
        }
        if flags & MECH_CLAWBACK_ENABLED != 0 && severity < SEVERITY_HIGH {
            return Err(Error::InconsistentAttestation);
        }
        if !(MIN_PREIMAGE_VERSION..=MAX_PREIMAGE_VERSION).contains(&version) {
            return Err(Error::InvalidPreimageVersion);
        }
        Ok(())
    }

    fn admit(&self, slot: usize, max_severity: u32, max_age: u64) -> bool {
        let Some(s) = self.store.get(&slot) else {
            return false;
        };
        s.severity <= max_severity
            && !(s.flags & MECH_CLAWBACK_ENABLED != 0 && max_severity < SEVERITY_HIGH)
            && (max_age == 0 || self.now.saturating_sub(s.attested_at) <= max_age)
    }

    fn admit_masked(&self, slot: usize, mask: u32, max_age: u64) -> bool {
        let Some(s) = self.store.get(&slot) else {
            return false;
        };
        s.flags & mask == 0 && (max_age == 0 || self.now.saturating_sub(s.attested_at) <= max_age)
    }
}

struct World<'a> {
    env: Env,
    client: SafetyRegistryClient<'a>,
    principals: [Address; PRINCIPALS],
    pool: [Address; POOL],
    model: Model,
}

fn slot(i: u8) -> usize {
    i as usize % POOL
}

fn principal(i: u8) -> usize {
    i as usize % PRINCIPALS
}

fn hash(env: &Env, h: u8) -> BytesN<32> {
    BytesN::from_array(env, &[h; 32])
}

/// Collapses a `try_` client result into the model's terms. A contract error
/// the SDK cannot convert back into `Error` is a finding in itself.
fn outcome<T, C: core::fmt::Debug>(
    r: Result<Result<T, C>, Result<Error, InvokeError>>,
    what: &str,
) -> Outcome {
    match r {
        Ok(Ok(_)) => Outcome::Ok,
        Ok(Err(e)) => panic!("{what}: return value failed to convert: {e:?}"),
        Err(Ok(e)) => Outcome::Contract(e),
        Err(Err(InvokeError::Abort)) => Outcome::Abort,
        Err(Err(InvokeError::Contract(code))) => {
            panic!("{what}: contract error {code} is not a registry Error variant")
        }
    }
}

impl World<'_> {
    fn new() -> Self {
        let env = Env::new_with_config(EnvTestConfig {
            capture_snapshot_at_drop: false,
        });
        env.ledger().set_timestamp(1_000);
        let id = env.register(SafetyRegistry, ());
        let client = SafetyRegistryClient::new(&env, &id);
        let principals: [Address; PRINCIPALS] = core::array::from_fn(|_| Address::generate(&env));
        let plain: [Address; PLAIN_ASSETS] = core::array::from_fn(|_| Address::generate(&env));
        let account = Address::from_str(&env, ACCOUNT);
        let pool: [Address; POOL] = core::array::from_fn(|i| match i {
            i if i < PLAIN_ASSETS => plain[i].clone(),
            i if i < REGISTRY_SLOT => principals[i - PLAIN_ASSETS].clone(),
            REGISTRY_SLOT => id.clone(),
            _ => account.clone(),
        });
        client.init(&principals[0]);
        World {
            env,
            client,
            principals,
            pool,
            model: Model {
                admin: 0,
                pending: None,
                now: 1_000,
                store: BTreeMap::new(),
            },
        }
    }

    /// Mocks exactly one authorization: `who` signing this invocation. Any
    /// `require_auth` for another address fails the call.
    fn authorize(&self, who: usize, fn_name: &str, args: Vec<Val>) {
        self.env.mock_auths(&[MockAuth {
            address: &self.principals[who],
            invoke: &MockAuthInvoke {
                contract: &self.client.address,
                fn_name,
                args,
                sub_invokes: &[],
            },
        }]);
    }

    fn step(&mut self, op: &Op) {
        let env = self.env.clone();
        let before_admin = self.model.admin;
        match op {
            Op::Attest { caller, item } => {
                let who = principal(*caller);
                let s = slot(item.asset);
                let (sev, flags, ver) =
                    (item.severity as u32, item.flags as u32, item.version as u32);
                let h = hash(&env, item.hash);
                let asset = self.pool[s].clone();
                self.authorize(
                    who,
                    "attest",
                    (asset.clone(), sev, flags, h.clone(), ver).into_val(&env),
                );
                let want = if who != self.model.admin {
                    Outcome::Abort
                } else {
                    match self.model.validate(s, sev, flags, ver) {
                        Ok(()) => Outcome::Ok,
                        Err(e) => Outcome::Contract(e),
                    }
                };
                let got = outcome(
                    self.client.try_attest(&asset, &sev, &flags, &h, &ver),
                    "attest",
                );
                assert_eq!(got, want, "attest {item:?} by principal {who}");
                if got == Outcome::Ok {
                    self.check_writer(who, before_admin, "attest");
                    self.model.store.insert(
                        s,
                        Stored {
                            severity: sev,
                            flags,
                            hash: item.hash,
                            attested_at: self.model.now,
                            version: ver,
                        },
                    );
                }
            }
            Op::AttestMany { caller, items } => {
                let who = principal(*caller);
                let items = &items[..items.len().min(MAX_FUZZ_BATCH)];
                let mut batch = Vec::new(&env);
                for it in items {
                    batch.push_back(Attestation {
                        asset: self.pool[slot(it.asset)].clone(),
                        severity: it.severity as u32,
                        flags: it.flags as u32,
                        evidence_hash: hash(&env, it.hash),
                        preimage_version: it.version as u32,
                    });
                }
                self.authorize(who, "attest_many", (batch.clone(),).into_val(&env));
                let want = if who != self.model.admin {
                    Outcome::Abort
                } else if items.len() > MAX_BATCH_SIZE as usize {
                    Outcome::Contract(Error::BatchTooLarge)
                } else {
                    items
                        .iter()
                        .find_map(|it| {
                            self.model
                                .validate(
                                    slot(it.asset),
                                    it.severity as u32,
                                    it.flags as u32,
                                    it.version as u32,
                                )
                                .err()
                        })
                        .map_or(Outcome::Ok, Outcome::Contract)
                };
                let got = outcome(self.client.try_attest_many(&batch), "attest_many");
                assert_eq!(
                    got,
                    want,
                    "attest_many of {} by principal {who}",
                    items.len()
                );
                if got == Outcome::Ok {
                    self.check_writer(who, before_admin, "attest_many");
                    for it in items {
                        self.model.store.insert(
                            slot(it.asset),
                            Stored {
                                severity: it.severity as u32,
                                flags: it.flags as u32,
                                hash: it.hash,
                                attested_at: self.model.now,
                                version: it.version as u32,
                            },
                        );
                    }
                }
            }
            Op::Revoke { caller, asset } => {
                let who = principal(*caller);
                let s = slot(*asset);
                let a = self.pool[s].clone();
                self.authorize(who, "revoke", (a.clone(),).into_val(&env));
                let want = if who != self.model.admin {
                    Outcome::Abort
                } else if !self.model.store.contains_key(&s) {
                    Outcome::Contract(Error::NotAttested)
                } else {
                    Outcome::Ok
                };
                let got = outcome(self.client.try_revoke(&a), "revoke");
                assert_eq!(got, want, "revoke slot {s} by principal {who}");
                if got == Outcome::Ok {
                    self.check_writer(who, before_admin, "revoke");
                    self.model.store.remove(&s);
                }
            }
            Op::RevokeMany { caller, assets } => {
                let who = principal(*caller);
                let slots: std::vec::Vec<usize> = assets
                    .iter()
                    .take(MAX_FUZZ_BATCH)
                    .map(|a| slot(*a))
                    .collect();
                let mut v = Vec::new(&env);
                for s in &slots {
                    v.push_back(self.pool[*s].clone());
                }
                self.authorize(who, "revoke_many", (v.clone(),).into_val(&env));
                let want = if who != self.model.admin {
                    Outcome::Abort
                } else if slots.len() > MAX_BATCH_SIZE as usize {
                    Outcome::Contract(Error::BatchTooLarge)
                } else if slots.iter().any(|s| !self.model.store.contains_key(s)) {
                    Outcome::Contract(Error::NotAttested)
                } else {
                    Outcome::Ok
                };
                let got = outcome(self.client.try_revoke_many(&v), "revoke_many");
                assert_eq!(got, want, "revoke_many {slots:?} by principal {who}");
                if got == Outcome::Ok {
                    self.check_writer(who, before_admin, "revoke_many");
                    for s in &slots {
                        self.model.store.remove(s);
                    }
                }
            }
            Op::TransferAdmin { caller, to } => {
                let who = principal(*caller);
                let to = principal(*to);
                let new_admin = self.principals[to].clone();
                self.authorize(who, "transfer_admin", (new_admin.clone(),).into_val(&env));
                let want = if who != self.model.admin {
                    Outcome::Abort
                } else {
                    Outcome::Ok
                };
                let got = outcome(self.client.try_transfer_admin(&new_admin), "transfer_admin");
                assert_eq!(got, want, "transfer_admin to {to} by principal {who}");
                if got == Outcome::Ok {
                    self.check_writer(who, before_admin, "transfer_admin");
                    self.model.pending = Some(to);
                }
            }
            Op::AcceptAdmin { caller } => {
                let who = principal(*caller);
                self.authorize(who, "accept_admin", ().into_val(&env));
                let want = match self.model.pending {
                    None => Outcome::Contract(Error::NoPendingAdmin),
                    Some(p) if p != who => Outcome::Abort,
                    Some(_) => Outcome::Ok,
                };
                let got = outcome(self.client.try_accept_admin(), "accept_admin");
                assert_eq!(got, want, "accept_admin by principal {who}");
                if got == Outcome::Ok {
                    assert_eq!(
                        Some(who),
                        self.model.pending,
                        "accept_admin succeeded for a principal that was not pending"
                    );
                    self.model.admin = who;
                    self.model.pending = None;
                }
            }
            Op::CancelAdminTransfer { caller } => {
                let who = principal(*caller);
                self.authorize(who, "cancel_admin_transfer", ().into_val(&env));
                let want = if self.model.pending.is_none() {
                    Outcome::Contract(Error::NoPendingAdmin)
                } else if who != self.model.admin {
                    Outcome::Abort
                } else {
                    Outcome::Ok
                };
                let got = outcome(
                    self.client.try_cancel_admin_transfer(),
                    "cancel_admin_transfer",
                );
                assert_eq!(got, want, "cancel_admin_transfer by principal {who}");
                if got == Outcome::Ok {
                    self.check_writer(who, before_admin, "cancel_admin_transfer");
                    self.model.pending = None;
                }
            }
            Op::Reinit { to } => {
                let a = self.principals[principal(*to)].clone();
                let got = outcome(self.client.try_init(&a), "init");
                assert_eq!(got, Outcome::Contract(Error::AlreadyInitialized), "re-init");
            }
            Op::AdvanceTime { secs } => {
                self.model.now += *secs as u64;
                self.env.ledger().set_timestamp(self.model.now);
            }
            Op::Gate {
                asset,
                max_severity,
                mask,
                max_age,
            } => {
                let s = slot(*asset);
                let a = &self.pool[s];
                let (max_sev, mask, age) = (*max_severity as u32, *mask as u32, *max_age as u64);
                assert_eq!(
                    self.client.is_safe(a, &max_sev, &age),
                    self.model.admit(s, max_sev, age),
                    "is_safe(slot {s}, {max_sev}, {age}) disagrees with the model"
                );
                assert_eq!(
                    self.client.is_safe_masked(a, &mask, &age),
                    self.model.admit_masked(s, mask, age),
                    "is_safe_masked(slot {s}, {mask:#x}, {age}) disagrees with the model"
                );
                let admin = self.principals[self.model.admin].clone();
                let q = self
                    .client
                    .quorum(a, &soroban_sdk::vec![&env, admin], &1, &age);
                let fresh = self
                    .model
                    .store
                    .get(&s)
                    .filter(|st| age == 0 || self.model.now - st.attested_at <= age);
                match (q, fresh) {
                    (Quorum::Met(got), Some(st)) => self.assert_stored(s, &got, st),
                    (Quorum::Unavailable(0), None) => {}
                    (q, st) => {
                        panic!("quorum(slot {s}, [admin], 1, {age}) = {q:?}, model holds {st:?}")
                    }
                }
            }
        }
        self.check_invariants();
    }

    /// Invariant 3: a successful admin-gated write was authorized by the
    /// address that was admin when the call was made.
    fn check_writer(&self, who: usize, admin_before: usize, what: &str) {
        assert_eq!(
            who, admin_before,
            "{what} succeeded for principal {who}, but principal {admin_before} was admin"
        );
    }

    fn assert_stored(&self, s: usize, got: &Safety, want: &Stored) {
        let want = Safety {
            severity: want.severity,
            flags: want.flags,
            evidence_hash: hash(&self.env, want.hash),
            attested_at: want.attested_at,
            preimage_version: want.version,
        };
        assert_eq!(
            got, &want,
            "slot {s}: stored attestation differs from the model"
        );
    }

    fn check_invariants(&self) {
        let env = &self.env;

        // Admin role: exactly the model's.
        assert_eq!(
            self.client.admin(),
            Some(self.principals[self.model.admin].clone()),
            "admin() differs from the model"
        );
        assert_eq!(
            self.client.pending_admin(),
            self.model.pending.map(|p| self.principals[p].clone()),
            "pending_admin() differs from the model"
        );

        // Storage: every slot, in one bounded read.
        let mut all = Vec::new(env);
        for a in &self.pool {
            all.push_back(a.clone());
        }
        let stored = self.client.get_safety_many(&all);
        for (s, got) in stored.iter().enumerate() {
            match (got, self.model.store.get(&s)) {
                (Some(got), Some(want)) => {
                    self.assert_stored(s, &got, want);
                    // Invariant 2, on what storage actually holds.
                    assert!(
                        got.flags & MECH_CLAWBACK_ENABLED == 0 || got.severity >= SEVERITY_HIGH,
                        "slot {s}: clawback stored below high: {got:?}"
                    );
                    assert!(
                        (MIN_PREIMAGE_VERSION..=MAX_PREIMAGE_VERSION)
                            .contains(&got.preimage_version),
                        "slot {s}: stored an unknown preimage version: {got:?}"
                    );
                }
                (None, None) => {
                    // Invariant 1: the most permissive arguments still refuse.
                    let a = &self.pool[s];
                    assert!(
                        !self.client.is_safe(a, &u32::MAX, &0),
                        "slot {s}: is_safe admitted a never-attested asset"
                    );
                    assert!(
                        !self.client.is_safe_masked(a, &0, &0),
                        "slot {s}: is_safe_masked admitted a never-attested asset"
                    );
                }
                (got, want) => panic!("slot {s}: storage holds {got:?}, model holds {want:?}"),
            }
        }
    }
}

/// Runs one input: every operation, with the invariants checked after each.
pub fn run(input: &Input) {
    let mut world = World::new();
    for op in input.ops.iter().take(MAX_OPS) {
        world.step(op);
    }
}

/// Decodes raw bytes the way libFuzzer's `fuzz_target!` does and runs them.
/// Used to replay committed crash inputs and seeds as ordinary tests.
pub fn run_bytes(data: &[u8]) {
    let u = arbitrary::Unstructured::new(data);
    if let Ok(input) = Input::arbitrary_take_rest(u) {
        run(&input);
    }
}
