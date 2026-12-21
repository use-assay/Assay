package mechanics

import (
	"context"
	"fmt"
)

// TrustlineCheck reports the actual flags on a specific holder's trustline.
//
// CapabilityCheck answers the prospective question: what can the issuer do to a
// new holder? TrustlineCheck answers the retrospective question: what can the
// issuer do to this holder right now?
//
// Under CAP-0035, is_clawback_enabled is set on a trustline when it is created.
// A holder who opened their trustline before the issuer enabled clawback is not
// exposed — the flag was not set at creation time and SetTrustLineFlagsOp cannot
// add it retroactively. Current issuer flags cannot express this distinction.
//
// Severity decision: trustline findings are informational and do not affect
// report severity. Severity answers what the issuer can do in general (to a
// new holder); it is holder-independent by design so that on-chain gates reading
// severity receive a stable, deterministic number regardless of who is asking.
// Whether a specific holder is currently exposed is a different question and is
// answered here, separately.
type TrustlineCheck struct{}

// ID implements Check.
func (TrustlineCheck) ID() string { return "trustline" }

// Describe implements Check.
func (TrustlineCheck) Describe() string {
	return "Reports the actual clawback and authorization flags on a specific " +
		"holder's trustline. Under CAP-0035, is_clawback_enabled is fixed at " +
		"trustline creation time and does not track later changes to the issuer's " +
		"auth_clawback_enabled flag. Does not affect severity."
}

// Inputs implements Check.
//
// The holder fields are the whole subject of this check; it reads no reputational
// or capability source. HolderMuxed/HolderMuxedID are read only to state that a
// muxed address was resolved to Holder, and Asset names the trustline it
// describes.
func (TrustlineCheck) Inputs() []string {
	return []string{
		"Asset",
		"Holder",
		"HolderAttemptedAt",
		"HolderContract",
		"HolderFetchedAt",
		"HolderLedger",
		"HolderMuxed",
		"HolderMuxedID",
		"HolderSAC",
		"HolderSourceURL",
		"HolderTrustline",
		"HolderTrustlineErr",
		"HorizonURL",
		"Network",
	}
}

// Run implements Check.
func (c TrustlineCheck) Run(_ context.Context, s *Subject) (Finding, error) {
	f := Finding{
		Check:    c.ID(),
		Title:    "Holder trustline flags",
		Severity: Clear,
		Evidence: []Evidence{},
	}

	if s.Holder == "" {
		return f, nil
	}
	if s.HolderContract {
		return c.runContractHolder(s, f), nil
	}

	holderURL := s.horizonAccountURL(s.Holder)

	// A muxed (M…) holder has no ledger entry of its own: the lookup is made
	// against the base G… account it resolves to. Saying so in the evidence —
	// rather than quietly reporting the base account's trustline — is what keeps
	// the report honest about which account was actually read (issue #410).
	holderNote := ""
	if s.HolderMuxed != "" {
		holderNote = fmt.Sprintf(
			"holder address %s is muxed (multiplexing id %d); resolved to its base account %s. ",
			s.HolderMuxed, s.HolderMuxedID, s.Holder)
	}

	if s.HolderTrustlineErr != "" {
		f.Undetermined = true
		f.UndeterminedSource = "horizon"
		f.Reasoning = holderNote + fmt.Sprintf(
			"Could not fetch trustline flags for holder %s: %s. "+
				"This does not mean the holder is safe — it means the "+
				"holder-specific answer is unknown.",
			s.Holder, s.HolderTrustlineErr,
		)
		hLedger := s.holderLedger()
		f.Evidence = append(f.Evidence, Evidence{
			Source: "horizon",
			URL:    holderURL,
			Claim:  holderNote + "not retrievable: " + s.HolderTrustlineErr,
			// Fetch failed: attempt time, marked as an attempt.
			RetrievedAt:    NewCanonicalTime(s.HolderAttemptedAt),
			Attempted:      true,
			LatestLedger:   hLedger,
			LedgerSequence: hLedger,
		})
		return f, nil
	}

	if s.HolderTrustline == nil {
		f.Reasoning = holderNote + fmt.Sprintf(
			"Holder %s does not hold this asset: no trustline exists for %s-%s.",
			s.Holder, s.Asset.Code, s.Asset.Issuer,
		)
		hLedger := s.holderLedger()
		f.Evidence = append(f.Evidence, Evidence{
			Source:         "horizon",
			URL:            holderURL,
			Claim:          holderNote + fmt.Sprintf("no trustline for asset %s-%s", s.Asset.Code, s.Asset.Issuer),
			RetrievedAt:    NewCanonicalTime(s.HolderFetchedAt),
			LatestLedger:   hLedger,
			LedgerSequence: hLedger,
		})
		return f, nil
	}

	tl := s.HolderTrustline
	var mech Mechanic
	if tl.IsClawbackEnabled {
		mech |= MechTrustlineClawbackEnabled
	}
	if !tl.IsAuthorized && tl.IsAuthorizedToMaintainLiabilities {
		mech |= MechTrustlineMaintainLiabilities
	} else if !tl.IsAuthorized {
		mech |= MechTrustlineDeauthorized
	}
	f.Mechanics = mech

	hLedger := s.holderLedger()
	f.Evidence = append(f.Evidence, Evidence{
		Source: "horizon",
		URL:    holderURL,
		Claim: holderNote + fmt.Sprintf(
			"trustline %s-%s: is_clawback_enabled=%t is_authorized=%t is_authorized_to_maintain_liabilities=%t",
			tl.AssetCode, tl.AssetIssuer, tl.IsClawbackEnabled, tl.IsAuthorized, tl.IsAuthorizedToMaintainLiabilities,
		),
		RetrievedAt:    NewCanonicalTime(s.HolderFetchedAt),
		LatestLedger:   hLedger,
		LedgerSequence: hLedger,
	})

	switch {
	case tl.IsClawbackEnabled && !tl.IsAuthorized && !tl.IsAuthorizedToMaintainLiabilities:
		f.Reasoning = fmt.Sprintf(
			"Holder %s opened this trustline while auth_clawback_enabled was active on "+
				"the issuer. Under CAP-0035, is_clawback_enabled was set on the trustline "+
				"at creation time and cannot be cleared retroactively. The issuer can "+
				"confiscate this holder's balance. The trustline is also deauthorized: the "+
				"holder cannot currently transact. Severity is not affected by this finding "+
				"because severity is issuer-level, not holder-specific.",
			s.Holder,
		)
	case tl.IsClawbackEnabled && !tl.IsAuthorized && tl.IsAuthorizedToMaintainLiabilities:
		f.Reasoning = fmt.Sprintf(
			"Holder %s opened this trustline while auth_clawback_enabled was active on "+
				"the issuer. Under CAP-0035, is_clawback_enabled was set on the trustline "+
				"at creation time and cannot be cleared retroactively. The issuer can "+
				"confiscate this holder's balance. The trustline is in the "+
				"authorized_to_maintain_liabilities state (CAP-0018): the holder cannot "+
				"send or receive this asset but existing open offers remain active. "+
				"Severity is not affected by this finding because severity is "+
				"issuer-level, not holder-specific.",
			s.Holder,
		)
	case tl.IsClawbackEnabled:
		f.Reasoning = fmt.Sprintf(
			"Holder %s opened this trustline while auth_clawback_enabled was active on "+
				"the issuer. Under CAP-0035, is_clawback_enabled was set on the trustline "+
				"at creation time and cannot be cleared retroactively. The issuer can "+
				"confiscate this holder's balance. Severity is not affected by this finding "+
				"because severity is issuer-level, not holder-specific.",
			s.Holder,
		)
	case !tl.IsAuthorized && tl.IsAuthorizedToMaintainLiabilities:
		f.Reasoning = fmt.Sprintf(
			"Holder %s has a trustline in the authorized_to_maintain_liabilities state "+
				"(CAP-0018): a SetTrustLineFlagsOp issued by the issuer has partially frozen "+
				"this trustline. The holder cannot currently send or receive this asset, but "+
				"existing open offers remain active and are not automatically cancelled. "+
				"This is distinct from a full deauthorization: the issuer has applied a "+
				"partial freeze rather than a complete revocation. The trustline does not "+
				"have is_clawback_enabled set. Severity is not affected by this finding.",
			s.Holder,
		)
	case !tl.IsAuthorized && !tl.IsAuthorizedToMaintainLiabilities:
		f.Reasoning = fmt.Sprintf(
			"Holder %s has a deauthorized trustline: they cannot currently send or receive "+
				"this asset. The trustline does not have is_clawback_enabled set, so even if "+
				"the issuer currently holds auth_clawback_enabled, clawback does not apply to "+
				"this holder — they opened the trustline before it was enabled, or the issuer "+
				"cleared the account flag after this trustline was created (CAP-0035 "+
				"grandfathering). Severity is not affected by this finding.",
			s.Holder,
		)
	default:
		f.Reasoning = fmt.Sprintf(
			"Holder %s has an authorized trustline with is_clawback_enabled=false. Under "+
				"CAP-0035, this means the trustline was created when auth_clawback_enabled "+
				"was not active on the issuer account. Even if the issuer's current account "+
				"flag is set, clawback does not apply to this specific trustline — it applies "+
				"only to trustlines opened after the flag was enabled. This holder is "+
				"grandfathered out of the issuer's clawback power. Severity is not affected "+
				"by this finding because severity is issuer-level, not holder-specific.",
			s.Holder,
		)
	}

	return f, nil
}

// contractBalanceSource is the evidence source for a contract holder's SAC
// balance entry, read over Stellar RPC.
const contractBalanceSource = "soroban-rpc/sac-balance"

// runContractHolder reports a C… holder's balance entry in the asset's SAC
// (issue #619). The reasoning branches are the trustline's: the SAC fixes the
// entry's clawback field from the issuer's auth_clawback_enabled when the
// balance is created, as CAP-0035 does for a trustline, and its authorized
// field is the freeze state. A SAC balance has no partial-freeze state, so the
// authorized_to_maintain_liabilities branches do not arise. Like the
// trustline finding, it never affects severity.
func (c TrustlineCheck) runContractHolder(s *Subject, f Finding) Finding {
	f.Title = "Holder SAC balance flags"
	ledger := s.holderLedger()

	if s.HolderTrustlineErr != "" {
		f.Undetermined = true
		f.UndeterminedSource = contractBalanceSource
		f.Reasoning = fmt.Sprintf(
			"Could not read the balance entry of contract holder %s in the asset's "+
				"Stellar Asset Contract %s: %s. This does not mean the holder is safe — "+
				"it means the holder-specific answer is unknown.",
			s.Holder, s.HolderSAC, s.HolderTrustlineErr,
		)
		f.Evidence = append(f.Evidence, Evidence{
			Source:         contractBalanceSource,
			URL:            s.HolderSourceURL,
			Claim:          "not retrievable: " + s.HolderTrustlineErr,
			RetrievedAt:    NewCanonicalTime(s.HolderAttemptedAt),
			Attempted:      true,
			LatestLedger:   ledger,
			LedgerSequence: ledger,
		})
		return f
	}

	if s.HolderTrustline == nil {
		f.Reasoning = fmt.Sprintf(
			"Contract holder %s does not hold this asset: the Stellar Asset Contract %s "+
				"has no balance entry for it.",
			s.Holder, s.HolderSAC,
		)
		f.Evidence = append(f.Evidence, Evidence{
			Source:         contractBalanceSource,
			URL:            s.HolderSourceURL,
			Claim:          fmt.Sprintf("no balance entry for contract %s in SAC %s", s.Holder, s.HolderSAC),
			RetrievedAt:    NewCanonicalTime(s.HolderFetchedAt),
			LatestLedger:   ledger,
			LedgerSequence: ledger,
		})
		return f
	}

	tl := s.HolderTrustline
	var mech Mechanic
	if tl.IsClawbackEnabled {
		mech |= MechTrustlineClawbackEnabled
	}
	if !tl.IsAuthorized {
		mech |= MechTrustlineDeauthorized
	}
	f.Mechanics = mech
	f.Evidence = append(f.Evidence, Evidence{
		Source: contractBalanceSource,
		URL:    s.HolderSourceURL,
		Claim: fmt.Sprintf("SAC %s balance entry for contract %s (%s-%s): clawback=%t authorized=%t",
			s.HolderSAC, s.Holder, s.Asset.Code, s.Asset.Issuer, tl.IsClawbackEnabled, tl.IsAuthorized),
		RetrievedAt:    NewCanonicalTime(s.HolderFetchedAt),
		LatestLedger:   ledger,
		LedgerSequence: ledger,
	})

	const created = "The Stellar Asset Contract set this balance entry's clawback field " +
		"from the issuer's auth_clawback_enabled flag when the entry was created, " +
		"the same rule CAP-0035 applies to a trustline, and it does not follow later " +
		"changes to the issuer's flag. "
	const noSeverity = "Severity is not affected by this finding because severity is " +
		"issuer-level, not holder-specific."
	switch {
	case tl.IsClawbackEnabled && !tl.IsAuthorized:
		f.Reasoning = fmt.Sprintf("Contract holder %s has a balance entry with clawback=true. "+
			created+"The issuer (or the SAC admin) can claw back this contract's balance. "+
			"The entry is also deauthorized: the contract cannot currently transfer this asset. "+
			noSeverity, s.Holder)
	case tl.IsClawbackEnabled:
		f.Reasoning = fmt.Sprintf("Contract holder %s has a balance entry with clawback=true. "+
			created+"The issuer (or the SAC admin) can claw back this contract's balance. "+
			noSeverity, s.Holder)
	case !tl.IsAuthorized:
		f.Reasoning = fmt.Sprintf("Contract holder %s has a deauthorized balance entry: it "+
			"cannot currently transfer this asset. The entry has clawback=false, so even if "+
			"the issuer currently holds auth_clawback_enabled, clawback does not apply to this "+
			"balance: it was created before the flag was set, or after it was cleared. "+
			noSeverity, s.Holder)
	default:
		f.Reasoning = fmt.Sprintf("Contract holder %s has an authorized balance entry with "+
			"clawback=false. "+created+"So even if the issuer's current flag is set, "+
			"clawback does not apply to this balance: it is grandfathered out of the issuer's "+
			"clawback power. "+noSeverity, s.Holder)
	}
	return f
}
