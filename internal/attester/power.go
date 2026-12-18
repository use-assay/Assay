package attester

import (
	"slices"

	"github.com/use-assay/assay/internal/horizon"
)

// The protocol's TrustLineFlags bits, as set_trust_line_flags carries them.
const (
	trustlineAuthorized                      = 1
	trustlineAuthorizedToMaintainLiabilities = 2
)

// Powers an issuer can be seen exercising.
const (
	// PowerClawback is an issuer taking an amount back from a holder's
	// trustline (clawback) or a claimable balance
	// (clawback_claimable_balance).
	PowerClawback = "clawback"
	// PowerFreeze is an issuer revoking a holder's authorization on a
	// trustline (set_trust_line_flags or allow_trust), fully or down to
	// maintaining liabilities only.
	PowerFreeze = "freeze"
)

// PowerExercised is one observed use of a power by an attested issuer
// (issue #617): a clawback, or a revocation of a holder's authorization.
//
// Assay's severity reports what an issuer CAN do, from its flags. This event
// reports what an issuer HAS done, from its operation stream. It is reported
// only: it carries no severity, it does not change the flags the watcher
// tracks, and nothing reads it back into a scan or an attestation. An issuer
// that freezes a trustline already held the power to; the flags (and so the
// severity) said so before the event.
type PowerExercised struct {
	Issuer string `json:"issuer"`
	// Assets are the attested assets behind this issuer, as in
	// FlagTransition. The asset the operation acted on is Asset.
	Assets []string `json:"assets"`
	// Power is PowerClawback or PowerFreeze.
	Power string `json:"power"`
	// Operation is the Horizon operation type that exercised it.
	Operation string `json:"operation"`
	// Asset is the CODE-ISSUER asset the operation acted on. It is empty for
	// clawback_claimable_balance, whose Horizon record names only the
	// balance.
	Asset string `json:"asset,omitempty"`
	// Account is the holder affected: the account a clawback took from, or
	// the trustor whose authorization was revoked.
	Account string `json:"account,omitempty"`
	// BalanceID is the claimable balance a clawback_claimable_balance
	// clawed back.
	BalanceID string `json:"balance_id,omitempty"`
	// Amount is what a clawback took, as Horizon's decimal string. Horizon
	// records no amount for the other three operation types.
	Amount string `json:"amount,omitempty"`
	// Authorization is the trustline's authorization after a freeze:
	// "unauthorized", or "authorized_to_maintain_liabilities" for a partial
	// freeze that leaves existing offers in place.
	Authorization string `json:"authorization,omitempty"`
	OperationID   string `json:"operation_id"`
	TxHash        string `json:"transaction_hash"`
	At            string `json:"at"`
}

// DetectPowerExercised reports whether op is issuer exercising clawback or
// freeze, and describes it.
//
// Four operation types count, and only when the transaction succeeded and
// the issuer is the operation's source (an issuer's operation stream also
// lists operations in which it is only a participant, such as a clawback by
// another issuer of an asset it holds):
//
//   - clawback: always a use of clawback.
//   - clawback_claimable_balance: always a use of clawback.
//   - set_trust_line_flags: a freeze when it clears authorized (and does not
//     also set it). Setting authorized_to_maintain_liabilities in the same
//     operation is a partial freeze, reported as such. Clearing only
//     authorized_to_maintain_liabilities is not reported: whether it revokes
//     anything depends on the trustline's prior state, which the record does
//     not carry, and a report of a freeze that did not happen would overstate
//     the issuer. Setting or clearing only the trustline's clawback flag is
//     not a freeze.
//   - allow_trust: a freeze when authorize is false. Horizon's record carries
//     the new state, so a record without the field is not read as one.
func DetectPowerExercised(issuer string, op horizon.Operation) (PowerExercised, bool) {
	if !op.TransactionSuccessful || op.SourceAccount != issuer {
		return PowerExercised{}, false
	}
	ev := PowerExercised{
		Issuer:      issuer,
		Operation:   op.Type,
		OperationID: op.ID,
		TxHash:      op.TransactionHash,
		At:          op.CreatedAt,
	}
	if op.AssetCode != "" && op.AssetIssuer != "" {
		ev.Asset = op.AssetCode + "-" + op.AssetIssuer
	}
	switch op.Type {
	case "clawback":
		ev.Power = PowerClawback
		ev.Account = op.From
		ev.Amount = op.Amount
	case "clawback_claimable_balance":
		ev.Power = PowerClawback
		ev.BalanceID = op.BalanceID
	case "set_trust_line_flags":
		if !slices.Contains(op.ClearFlags, trustlineAuthorized) || slices.Contains(op.SetFlags, trustlineAuthorized) {
			return PowerExercised{}, false
		}
		ev.Power = PowerFreeze
		ev.Account = op.Trustor
		ev.Authorization = "unauthorized"
		if slices.Contains(op.SetFlags, trustlineAuthorizedToMaintainLiabilities) {
			ev.Authorization = "authorized_to_maintain_liabilities"
		}
	case "allow_trust":
		if op.Authorize == nil || *op.Authorize {
			return PowerExercised{}, false
		}
		ev.Power = PowerFreeze
		ev.Account = op.Trustor
		ev.Authorization = "unauthorized"
		if op.AuthorizeToMaintainLiabilities != nil && *op.AuthorizeToMaintainLiabilities {
			ev.Authorization = "authorized_to_maintain_liabilities"
		}
	default:
		return PowerExercised{}, false
	}
	return ev, true
}
