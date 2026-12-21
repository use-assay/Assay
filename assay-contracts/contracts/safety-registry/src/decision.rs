//! Pure fail-closed decision predicates for the safety registry gates.
//!
//! These functions contain no storage or host access, so the contract
//! entrypoints and the Kani harnesses in `assay-contracts/verification/kani.rs`
//! execute the same code. The entrypoints only read storage and the ledger
//! timestamp, then pass the values here.

/// The registry's `SEVERITY_HIGH`. Kept in sync with `lib.rs` by a const
/// assertion there.
pub const SEVERITY_HIGH: u32 = 3;

/// Mechanics that let an issuer take a balance outright. Kept in sync with
/// `lib.rs` by a const assertion there.
pub const CONFISCATION_MASK: u32 = 1 << 2;

/// The fields of a stored attestation that the gates inspect.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SafetyFacts {
    pub severity: u32,
    pub flags: u32,
    pub attested_at: u64,
}

/// Pure form of `SafetyRegistry::is_safe`.
pub fn is_safe(
    stored: Option<SafetyFacts>,
    now: u64,
    max_severity: u32,
    max_age_secs: u64,
) -> bool {
    let Some(safety) = stored else {
        return false; // never attested: fail closed
    };

    if safety.severity > max_severity {
        return false;
    }

    // Defence in depth: attest() rejects this, but a gate must not depend on
    // the writer having been correct.
    if safety.flags & CONFISCATION_MASK != 0 && max_severity < SEVERITY_HIGH {
        return false;
    }

    if max_age_secs > 0 && now.saturating_sub(safety.attested_at) > max_age_secs {
        return false;
    }

    true
}

/// Pure form of `SafetyRegistry::is_safe_masked`.
pub fn is_safe_masked(
    stored: Option<SafetyFacts>,
    now: u64,
    forbidden_mask: u32,
    max_age_secs: u64,
) -> bool {
    let Some(safety) = stored else {
        return false; // never attested: fail closed
    };

    if safety.flags & forbidden_mask != 0 {
        return false;
    }

    if max_age_secs > 0 && now.saturating_sub(safety.attested_at) > max_age_secs {
        return false;
    }

    true
}

/// Pure form of `SafetyRegistry::is_safe_quorum`.
///
/// `aggregate` is `None` when no attestor responded. `max_age_secs == 0`
/// disables freshness, matching the registry's deployed interface.
pub fn is_safe_quorum(
    responding_count: u32,
    threshold: u32,
    aggregate: Option<SafetyFacts>,
    now: u64,
    max_severity: u32,
    max_age_secs: u64,
) -> bool {
    let Some(agg) = aggregate else {
        return false; // no responders: fail closed
    };

    if threshold == 0 || responding_count < threshold {
        return false;
    }

    if max_age_secs > 0 && now.saturating_sub(agg.attested_at) > max_age_secs {
        return false;
    }

    if agg.severity > max_severity {
        return false;
    }

    if agg.flags & CONFISCATION_MASK != 0 && max_severity < SEVERITY_HIGH {
        return false;
    }

    true
}
