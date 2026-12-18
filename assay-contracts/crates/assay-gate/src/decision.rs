//! Pure policy decision for `assay_gate::check_policy`.
//!
//! This module has no Soroban dependency, so the integrator crate and the
//! Kani harnesses in `assay-contracts/verification/kani.rs` execute the same
//! code.

/// The registry's `SEVERITY_HIGH`. Kept in sync with `lib.rs` by a const
/// assertion there.
pub const SEVERITY_HIGH: u32 = 3;

/// Mechanics that let an issuer take a balance outright. Kept in sync with
/// `lib.rs` by a const assertion there.
pub const CONFISCATION_MASK: u32 = 1 << 2;

/// The fields of an attestation that `check_policy` inspects.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SafetyFacts {
    pub severity: u32,
    pub flags: u32,
    pub attested_at: u64,
}

/// Why a policy refused an attestation.
///
/// The variants are the same refusals the example gate reports as contract
/// errors, so a caller maps them one-to-one and a caller's client can still
/// tell "the issuer can take it" from "this attestation is stale".
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PolicyViolation {
    /// The newest attestation is older than the configured freshness policy.
    AttestationStale,
    /// Severity exceeds the configured policy ceiling.
    SeverityTooHigh,
    /// The stored attestation is internally inconsistent: it carries the
    /// clawback capability below `SEVERITY_HIGH`. The registry refuses to
    /// write this, but a gate must not depend on the writer having been
    /// correct.
    Inconsistent,
    /// The issuer holds a power in the configured refused-mechanics mask.
    IssuerCanTakeIt,
}

/// Pure form of `check_policy`.
pub fn check_policy(
    safety: SafetyFacts,
    now: u64,
    max_severity: u32,
    max_age_secs: u64,
    refused_mechanics: u32,
) -> Result<(), PolicyViolation> {
    if now.saturating_sub(safety.attested_at) > max_age_secs {
        return Err(PolicyViolation::AttestationStale);
    }
    if safety.severity > max_severity {
        return Err(PolicyViolation::SeverityTooHigh);
    }
    if safety.flags & CONFISCATION_MASK != 0 && safety.severity < SEVERITY_HIGH {
        return Err(PolicyViolation::Inconsistent);
    }
    if safety.flags & refused_mechanics != 0 {
        return Err(PolicyViolation::IssuerCanTakeIt);
    }
    Ok(())
}
