//! Bounded model-checking harnesses for the fail-closed gate logic (#625).
//!
//! The harnesses include the same pure decision modules the contract and
//! integrator crate call, so the proofs cover the code that runs on-chain:
//! `contracts/safety-registry/src/decision.rs` and
//! `crates/assay-gate/src/decision.rs`. They are compiled only by Kani and are
//! not part of the Soroban contract wasm.

#[path = "../contracts/safety-registry/src/decision.rs"]
mod registry_decision;

#[path = "../crates/assay-gate/src/decision.rs"]
mod gate_decision;

#[cfg(kani)]
mod proofs {
    use super::{gate_decision, registry_decision};
    use gate_decision::{PolicyViolation, SafetyFacts as GateSafety};
    use registry_decision::{SafetyFacts, CONFISCATION_MASK, SEVERITY_HIGH};

    fn any_facts() -> SafetyFacts {
        SafetyFacts {
            severity: kani::any(),
            flags: kani::any(),
            attested_at: kani::any(),
        }
    }

    fn any_gate_facts() -> GateSafety {
        GateSafety {
            severity: kani::any(),
            flags: kani::any(),
            attested_at: kani::any(),
        }
    }

    // ---------------------------------------------------------------------
    // is_safe
    // ---------------------------------------------------------------------

    #[kani::proof]
    fn none_is_never_safe() {
        let now: u64 = kani::any();
        let max_severity: u32 = kani::any();
        let max_age: u64 = kani::any();
        assert!(!registry_decision::is_safe(
            None,
            now,
            max_severity,
            max_age
        ));
    }

    #[kani::proof]
    fn stale_is_never_safe() {
        let s = any_facts();
        let now: u64 = kani::any();
        let max_severity: u32 = kani::any();
        let max_age: u64 = kani::any();
        kani::assume(max_age > 0);
        kani::assume(now >= s.attested_at);
        kani::assume(now - s.attested_at > max_age);
        assert!(!registry_decision::is_safe(
            Some(s),
            now,
            max_severity,
            max_age
        ));
    }

    #[kani::proof]
    fn clawback_below_high_is_never_safe() {
        let s = any_facts();
        let now: u64 = kani::any();
        let max_severity: u32 = kani::any();
        let max_age: u64 = kani::any();
        kani::assume(s.flags & CONFISCATION_MASK != 0);
        kani::assume(s.severity < SEVERITY_HIGH);
        kani::assume(max_severity < SEVERITY_HIGH);
        assert!(!registry_decision::is_safe(
            Some(s),
            now,
            max_severity,
            max_age
        ));
    }

    #[kani::proof]
    fn admission_implies_policy_and_freshness() {
        let s = any_facts();
        let now: u64 = kani::any();
        let max_severity: u32 = kani::any();
        let max_age: u64 = kani::any();
        kani::assume(registry_decision::is_safe(
            Some(s),
            now,
            max_severity,
            max_age
        ));
        assert!(s.severity <= max_severity);
        assert!(s.flags & CONFISCATION_MASK == 0 || max_severity >= SEVERITY_HIGH);
        assert!(max_age == 0 || now.saturating_sub(s.attested_at) <= max_age);
    }

    #[kani::proof]
    fn no_u64_wrap_can_admit_a_stale_attestation() {
        let s = any_facts();
        let now: u64 = kani::any();
        let max_severity: u32 = kani::any();
        let max_age: u64 = kani::any();
        let saturating_age = now.saturating_sub(s.attested_at);
        let wrapping_age = now.wrapping_sub(s.attested_at);
        // A wrapping subtraction is never smaller than a saturating one, so a
        // wrap can only make an attestation look older, never fresher.
        assert!(saturating_age <= wrapping_age);
        kani::assume(registry_decision::is_safe(
            Some(s),
            now,
            max_severity,
            max_age
        ));
        assert!(max_age == 0 || saturating_age <= max_age);
    }

    // ---------------------------------------------------------------------
    // is_safe_masked
    // ---------------------------------------------------------------------

    #[kani::proof]
    fn masked_none_is_never_safe() {
        let now: u64 = kani::any();
        let mask: u32 = kani::any();
        let max_age: u64 = kani::any();
        assert!(!registry_decision::is_safe_masked(
            None, now, mask, max_age
        ));
    }

    #[kani::proof]
    fn masked_forbidden_bit_is_never_safe() {
        let s = any_facts();
        let now: u64 = kani::any();
        let mask: u32 = kani::any();
        let max_age: u64 = kani::any();
        kani::assume(s.flags & mask != 0);
        assert!(!registry_decision::is_safe_masked(
            Some(s),
            now,
            mask,
            max_age
        ));
    }

    #[kani::proof]
    fn masked_stale_is_never_safe() {
        let s = any_facts();
        let now: u64 = kani::any();
        let mask: u32 = kani::any();
        let max_age: u64 = kani::any();
        kani::assume(max_age > 0);
        kani::assume(now >= s.attested_at);
        kani::assume(now - s.attested_at > max_age);
        assert!(!registry_decision::is_safe_masked(
            Some(s),
            now,
            mask,
            max_age
        ));
    }

    #[kani::proof]
    fn masked_admission_implies_no_forbidden_bits_and_freshness() {
        let s = any_facts();
        let now: u64 = kani::any();
        let mask: u32 = kani::any();
        let max_age: u64 = kani::any();
        kani::assume(registry_decision::is_safe_masked(
            Some(s),
            now,
            mask,
            max_age
        ));
        assert!(s.flags & mask == 0);
        assert!(max_age == 0 || now.saturating_sub(s.attested_at) <= max_age);
    }

    #[kani::proof]
    fn masked_no_u64_wrap_can_admit_a_stale_attestation() {
        let s = any_facts();
        let now: u64 = kani::any();
        let mask: u32 = kani::any();
        let max_age: u64 = kani::any();
        let saturating_age = now.saturating_sub(s.attested_at);
        let wrapping_age = now.wrapping_sub(s.attested_at);
        assert!(saturating_age <= wrapping_age);
        kani::assume(registry_decision::is_safe_masked(
            Some(s),
            now,
            mask,
            max_age
        ));
        assert!(max_age == 0 || saturating_age <= max_age);
    }

    // ---------------------------------------------------------------------
    // is_safe_quorum
    // ---------------------------------------------------------------------

    #[kani::proof]
    fn quorum_none_aggregate_is_never_safe() {
        let responding_count: u32 = kani::any();
        let threshold: u32 = kani::any();
        let now: u64 = kani::any();
        let max_severity: u32 = kani::any();
        let max_age: u64 = kani::any();
        assert!(!registry_decision::is_safe_quorum(
            responding_count,
            threshold,
            None,
            now,
            max_severity,
            max_age
        ));
    }

    #[kani::proof]
    fn quorum_zero_threshold_is_never_safe() {
        let agg = any_facts();
        let responding_count: u32 = kani::any();
        let now: u64 = kani::any();
        let max_severity: u32 = kani::any();
        let max_age: u64 = kani::any();
        assert!(!registry_decision::is_safe_quorum(
            responding_count,
            0,
            Some(agg),
            now,
            max_severity,
            max_age
        ));
    }

    #[kani::proof]
    fn quorum_below_threshold_is_never_safe() {
        let agg = any_facts();
        let responding_count: u32 = kani::any();
        let threshold: u32 = kani::any();
        let now: u64 = kani::any();
        let max_severity: u32 = kani::any();
        let max_age: u64 = kani::any();
        kani::assume(responding_count < threshold);
        assert!(!registry_decision::is_safe_quorum(
            responding_count,
            threshold,
            Some(agg),
            now,
            max_severity,
            max_age
        ));
    }

    #[kani::proof]
    fn quorum_stale_is_never_safe() {
        let agg = any_facts();
        let responding_count: u32 = kani::any();
        let threshold: u32 = kani::any();
        let now: u64 = kani::any();
        let max_severity: u32 = kani::any();
        let max_age: u64 = kani::any();
        kani::assume(max_age > 0);
        kani::assume(now >= agg.attested_at);
        kani::assume(now - agg.attested_at > max_age);
        assert!(!registry_decision::is_safe_quorum(
            responding_count,
            threshold,
            Some(agg),
            now,
            max_severity,
            max_age
        ));
    }

    #[kani::proof]
    fn quorum_clawback_below_high_is_never_safe() {
        let agg = any_facts();
        let responding_count: u32 = kani::any();
        let threshold: u32 = kani::any();
        let now: u64 = kani::any();
        let max_severity: u32 = kani::any();
        let max_age: u64 = kani::any();
        kani::assume(agg.flags & CONFISCATION_MASK != 0);
        kani::assume(agg.severity < SEVERITY_HIGH);
        kani::assume(max_severity < SEVERITY_HIGH);
        assert!(!registry_decision::is_safe_quorum(
            responding_count,
            threshold,
            Some(agg),
            now,
            max_severity,
            max_age
        ));
    }

    #[kani::proof]
    fn quorum_admission_implies_policy_and_freshness() {
        let agg = any_facts();
        let responding_count: u32 = kani::any();
        let threshold: u32 = kani::any();
        let now: u64 = kani::any();
        let max_severity: u32 = kani::any();
        let max_age: u64 = kani::any();
        kani::assume(registry_decision::is_safe_quorum(
            responding_count,
            threshold,
            Some(agg),
            now,
            max_severity,
            max_age
        ));
        assert!(threshold > 0);
        assert!(responding_count >= threshold);
        assert!(agg.severity <= max_severity);
        assert!(agg.flags & CONFISCATION_MASK == 0 || max_severity >= SEVERITY_HIGH);
        assert!(max_age == 0 || now.saturating_sub(agg.attested_at) <= max_age);
    }

    #[kani::proof]
    fn quorum_no_u64_wrap_can_admit_a_stale_attestation() {
        let agg = any_facts();
        let responding_count: u32 = kani::any();
        let threshold: u32 = kani::any();
        let now: u64 = kani::any();
        let max_severity: u32 = kani::any();
        let max_age: u64 = kani::any();
        let saturating_age = now.saturating_sub(agg.attested_at);
        let wrapping_age = now.wrapping_sub(agg.attested_at);
        assert!(saturating_age <= wrapping_age);
        kani::assume(registry_decision::is_safe_quorum(
            responding_count,
            threshold,
            Some(agg),
            now,
            max_severity,
            max_age
        ));
        assert!(max_age == 0 || saturating_age <= max_age);
    }

    // ---------------------------------------------------------------------
    // assay_gate::check_policy
    // ---------------------------------------------------------------------

    #[kani::proof]
    fn gate_stale_is_refused() {
        let s = any_gate_facts();
        let now: u64 = kani::any();
        let max_severity: u32 = kani::any();
        let max_age: u64 = kani::any();
        let refused: u32 = kani::any();
        kani::assume(now >= s.attested_at);
        kani::assume(now - s.attested_at > max_age);
        assert!(
            gate_decision::check_policy(s, now, max_severity, max_age, refused)
                == Err(PolicyViolation::AttestationStale)
        );
    }

    #[kani::proof]
    fn gate_severity_too_high_is_refused() {
        let s = any_gate_facts();
        let now: u64 = kani::any();
        let max_severity: u32 = kani::any();
        let max_age: u64 = kani::any();
        let refused: u32 = kani::any();
        kani::assume(now.saturating_sub(s.attested_at) <= max_age);
        kani::assume(s.severity > max_severity);
        assert!(
            gate_decision::check_policy(s, now, max_severity, max_age, refused)
                == Err(PolicyViolation::SeverityTooHigh)
        );
    }

    #[kani::proof]
    fn gate_inconsistent_is_refused() {
        let s = any_gate_facts();
        let now: u64 = kani::any();
        let max_severity: u32 = kani::any();
        let max_age: u64 = kani::any();
        let refused: u32 = kani::any();
        kani::assume(now.saturating_sub(s.attested_at) <= max_age);
        kani::assume(s.severity <= max_severity);
        kani::assume(s.flags & CONFISCATION_MASK != 0);
        kani::assume(s.severity < SEVERITY_HIGH);
        assert!(
            gate_decision::check_policy(s, now, max_severity, max_age, refused)
                == Err(PolicyViolation::Inconsistent)
        );
    }

    #[kani::proof]
    fn gate_refused_mechanics_is_refused() {
        let s = any_gate_facts();
        let now: u64 = kani::any();
        let max_severity: u32 = kani::any();
        let max_age: u64 = kani::any();
        let refused: u32 = kani::any();
        kani::assume(now.saturating_sub(s.attested_at) <= max_age);
        kani::assume(s.severity <= max_severity);
        kani::assume(s.flags & CONFISCATION_MASK == 0 || s.severity >= SEVERITY_HIGH);
        kani::assume(s.flags & refused != 0);
        assert!(
            gate_decision::check_policy(s, now, max_severity, max_age, refused)
                == Err(PolicyViolation::IssuerCanTakeIt)
        );
    }

    #[kani::proof]
    fn gate_ok_implies_all_policy_conditions() {
        let s = any_gate_facts();
        let now: u64 = kani::any();
        let max_severity: u32 = kani::any();
        let max_age: u64 = kani::any();
        let refused: u32 = kani::any();
        kani::assume(
            gate_decision::check_policy(s, now, max_severity, max_age, refused).is_ok(),
        );
        assert!(now.saturating_sub(s.attested_at) <= max_age);
        assert!(s.severity <= max_severity);
        assert!(s.flags & CONFISCATION_MASK == 0 || s.severity >= SEVERITY_HIGH);
        assert!(s.flags & refused == 0);
    }

    #[kani::proof]
    fn gate_no_u64_wrap_can_admit_a_stale_attestation() {
        let s = any_gate_facts();
        let now: u64 = kani::any();
        let max_severity: u32 = kani::any();
        let max_age: u64 = kani::any();
        let refused: u32 = kani::any();
        let saturating_age = now.saturating_sub(s.attested_at);
        let wrapping_age = now.wrapping_sub(s.attested_at);
        assert!(saturating_age <= wrapping_age);
        kani::assume(
            gate_decision::check_policy(s, now, max_severity, max_age, refused).is_ok(),
        );
        assert!(saturating_age <= max_age);
    }
}
