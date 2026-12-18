//! Research prototype for #629: which of Assay's `MECH_*` capability bits can a
//! Soroban contract establish *on chain*, by asking an asset's Stellar Asset
//! Contract (SAC), instead of trusting an attestation?
//!
//! The answer, worked out from soroban-env-host 29.0.1 and pinned by the tests
//! below, is two of six, under conditions (docs/sac-capability-probe.md has
//! the per-bit table and the evidence):
//!
//! * `MECH_AUTH_REQUIRED` — **yes, live.** `authorized(addr)` on a contract
//!   address with no balance entry returns `!AUTH_REQUIRED` read from the
//!   issuer account at call time (`balance.rs` `is_authorized`, line 233). The
//!   probe asks about a fresh address no one has touched, so the issuer cannot
//!   have pre-set an entry there to answer for it.
//! * `MECH_CLAWBACK_ENABLED` — **yes, live, when `AUTH_REQUIRED` is clear, at
//!   the cost of one ledger write.** A zero transfer from the probe to a fresh
//!   address creates a balance entry whose `clawback` field is the issuer's
//!   `AUTH_CLAWBACK_ENABLED` at that moment (`receive_balance`, line 131). The
//!   SAC's `clawback` checks that field *before* it asks for the admin's
//!   authorization (`contract.rs` lines 300 and 304), so a zero clawback that
//!   fails with `BalanceError` means "not clawbackable" and one that gets as far
//!   as the authorization check means "clawbackable" — without the probe ever
//!   being able to claw anything back.
//! * `MECH_AUTH_REVOCABLE` — **no.** The only path that reads it,
//!   `set_authorized`, demands the admin's authorization first (`contract.rs`
//!   line 324) and only then checks the flag (`balance.rs` line 262).
//! * `MECH_FLAGS_LOCKED` (`AUTH_IMMUTABLE`) — **no.** The SAC never reads it.
//! * `MECH_DOMAIN_UNVERIFIED`, `MECH_BLOCKLISTED` — **no.** Off-chain facts
//!   (`stellar.toml`, a curated list); nothing on chain holds them.
//!
//! A probe result therefore never says "this asset is safe": `AUTH_REVOCABLE`,
//! the freeze capability, is exactly the bit it cannot see. What it can do is
//! catch an attestation that has gone stale on the two bits it can see.

#![no_std]

use assay_gate::{MECH_AUTH_REQUIRED, MECH_CLAWBACK_ENABLED};
use soroban_sdk::{
    contract, contractimpl, contracttype,
    token::StellarAssetClient,
    xdr::{ScErrorCode, ScErrorType},
    Address, BytesN, Env, Error,
};

/// Every bit a probe can ever establish. Any bit outside this mask is unknown
/// on chain, whatever a probe returns.
pub const PROBEABLE_MASK: u32 = MECH_AUTH_REQUIRED | MECH_CLAWBACK_ENABLED;

/// The SAC's `ContractError::BalanceError` (soroban-env-host
/// `builtin_contracts/contract_error.rs`, line 24): what `clawback` fails with
/// when the balance it was asked about is not clawbackable.
const SAC_BALANCE_ERROR: u32 = 10;

/// What one probe established.
#[contracttype]
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Capabilities {
    /// The bits this call determined. Every other bit is unknown: not clear.
    pub verified: u32,
    /// Of `verified`, the bits that are set. Always a subset of `verified`.
    pub set: u32,
}

#[contract]
pub struct CapabilityProbe;

#[contractimpl]
impl CapabilityProbe {
    /// Reads, live, the capability bits `sac`'s issuer exposes on chain.
    ///
    /// Never panics on an asset it cannot read: a call that fails (not a SAC,
    /// a missing issuer) leaves the bit unverified, so a failure can only ever
    /// make the answer *less* informative, never wrongly clear.
    pub fn probe(env: Env, sac: Address) -> Capabilities {
        let token = StellarAssetClient::new(&env, &sac);
        let fresh = fresh_address(&env);
        let mut caps = Capabilities {
            verified: 0,
            set: 0,
        };

        // AUTH_REQUIRED: a contract address with no balance entry is
        // authorized exactly when the issuer does not require authorization.
        match token.try_authorized(&fresh) {
            Ok(Ok(authorized)) => {
                caps.verified |= MECH_AUTH_REQUIRED;
                if !authorized {
                    caps.set |= MECH_AUTH_REQUIRED;
                }
            }
            _ => return caps,
        }

        // CLAWBACK_ENABLED needs a balance entry to ask about, and an entry
        // can only be created for a fresh address when authorization is not
        // required. With AUTH_REQUIRED set the bit stays unknown.
        if caps.set & MECH_AUTH_REQUIRED != 0 {
            return caps;
        }
        let me = env.current_contract_address();
        if !matches!(token.try_transfer(&me, &fresh, &0), Ok(Ok(()))) {
            return caps;
        }
        match token.try_clawback(&fresh, &0) {
            // The admin's authorization happened to be present: the balance
            // passed the clawback check, so it is clawbackable. Zero moved.
            Ok(Ok(())) => {
                caps.verified |= MECH_CLAWBACK_ENABLED;
                caps.set |= MECH_CLAWBACK_ENABLED;
            }
            Err(Ok(e)) if e == Error::from_contract_error(SAC_BALANCE_ERROR) => {
                caps.verified |= MECH_CLAWBACK_ENABLED;
            }
            // Past the clawback check, stopped at the admin's authorization. The
            // host reports a callee's failed `require_auth` to the caller as
            // `Error(Context, InvalidAction)` (it masks non-contract errors
            // crossing a contract boundary); a direct `Auth` error is accepted
            // too. Any other error leaves the bit unknown, so a host that changes
            // this reporting makes the probe less informative, never wrong.
            Err(Ok(e))
                if e.is_type(ScErrorType::Auth)
                    || (e.is_type(ScErrorType::Context)
                        && e.is_code(ScErrorCode::InvalidAction)) =>
            {
                caps.verified |= MECH_CLAWBACK_ENABLED;
                caps.set |= MECH_CLAWBACK_ENABLED;
            }
            _ => {}
        }
        caps
    }

    /// The bits a probe verified whose live value differs from `attested`
    /// (an attestation's `mechanics`). Non-zero means the attestation no
    /// longer describes the asset on a bit the chain can see. Zero proves
    /// nothing about the bits a probe cannot see, `AUTH_REVOCABLE` among them.
    pub fn stale_bits(env: Env, sac: Address, attested: u32) -> u32 {
        let caps = Self::probe(env, sac);
        (caps.set ^ attested) & caps.verified
    }
}

/// An address no one has used: the address a contract deployed by this probe
/// with a random salt would have. Nothing is deployed there; it only needs to
/// be an address with no SAC balance entry, which the issuer cannot have
/// prepared in advance without predicting the salt.
fn fresh_address(env: &Env) -> Address {
    let salt: BytesN<32> = env.prng().gen();
    env.deployer()
        .with_current_contract(salt)
        .deployed_address()
}

#[cfg(test)]
mod test;
