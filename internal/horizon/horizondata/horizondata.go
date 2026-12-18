// Package horizondata holds the Horizon record types Assay reasons about,
// without the client that fetches them.
//
// The types live apart from package horizon so code that only reads a record
// — the mechanics engine, the offline bundle verifier, and the WebAssembly
// build of that verifier (cmd/assay-wasm) — does not pull net/http into its
// import graph. Package horizon re-exports every name here as an alias, so
// horizon.Account and horizondata.Account are the same type and no existing
// caller changes. Field names are Horizon's wire names; see each type.
package horizondata

import (
	"encoding/json"
	"errors"
	"fmt"
)

// DefaultURL is the public Horizon instance for pubnet.
const DefaultURL = "https://horizon.stellar.org"

// DefaultTestnetURL is the public Horizon instance for testnet.
const DefaultTestnetURL = "https://horizon-testnet.stellar.org"

// Network is the Stellar network a report's facts were read from, named by
// the full network passphrase.
//
// The passphrase rather than a short name ("pubnet", "testnet") for the same
// reason the mechanic bitset uses the ledger's own flag names: the preimage
// commits to the ledger's vocabulary, and the passphrase is the one string
// the ecosystem already treats as network identity. The values are fixed by
// the protocol; they are not configuration and must not be edited.
type Network string

const (
	// PublicNet is the pubnet mainnet, served by the SDF at
	// https://horizon.stellar.org.
	PublicNet Network = "Public Global Stellar Network ; September 2015"
	// TestNet is the SDF testnet, served at https://horizon-testnet.stellar.org.
	TestNet Network = "Test SDF Network ; September 2015"
)

// Flags mirrors the issuer authorization flags exactly as Horizon names them.
//
// The field names are the wire names, verified against live Horizon responses
// for both /assets and /accounts. Do not rename them to something tidier: the
// whole point of this scanner is that it reports the ledger's own vocabulary.
type Flags struct {
	AuthRequired        bool `json:"auth_required"`
	AuthRevocable       bool `json:"auth_revocable"`
	AuthImmutable       bool `json:"auth_immutable"`
	AuthClawbackEnabled bool `json:"auth_clawback_enabled"`
}

// UnmarshalJSON decodes a Horizon flags object, refusing a partial one.
//
// Horizon always publishes all four authorization flags. Decoded into plain
// bools, a flag the response omitted would be indistinguishable from a false
// one — and a silently-false auth_clawback_enabled or auth_revocable turns a
// malformed response into a wrong capability reading, which is precisely the
// failure the severity model cannot survive. So a flags object missing any of
// the four keys, or carrying anything but a boolean, is a decode error: a
// complete flag set or an error, never a half-populated one.
func (f *Flags) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return fmt.Errorf("horizon: flags: %w", err)
	}
	var out Flags
	for _, field := range []struct {
		key string
		dst *bool
	}{
		{"auth_required", &out.AuthRequired},
		{"auth_revocable", &out.AuthRevocable},
		{"auth_immutable", &out.AuthImmutable},
		{"auth_clawback_enabled", &out.AuthClawbackEnabled},
	} {
		v, ok := raw[field.key]
		if !ok {
			return fmt.Errorf("horizon: flags object carries no %s", field.key)
		}
		if err := json.Unmarshal(v, field.dst); err != nil {
			return fmt.Errorf("horizon: flags %s: %w", field.key, err)
		}
	}
	*f = out
	return nil
}

// requireFlagsObject refuses a record whose flags key is absent.
//
// encoding/json skips a field whose key is missing, so a record with no
// `flags` at all would decode to an all-false flag set without ever invoking
// Flags.UnmarshalJSON — the same silent false a partial flags object would
// produce, from the other direction. Presence is checked here; completeness
// inside the object is Flags.UnmarshalJSON's job.
func requireFlagsObject(b []byte) error {
	var probe struct {
		Flags json.RawMessage `json:"flags"`
	}
	if err := json.Unmarshal(b, &probe); err != nil {
		return fmt.Errorf("horizon: decode record: %w", err)
	}
	if probe.Flags == nil {
		return errors.New("horizon: record carries no flags object")
	}
	return nil
}

// AssetStat is the subset of Horizon's /assets record that Assay reasons about.
type AssetStat struct {
	AssetType   string `json:"asset_type"`
	AssetCode   string `json:"asset_code"`
	AssetIssuer string `json:"asset_issuer"`
	ContractID  string `json:"contract_id"`
	Flags       Flags  `json:"flags"`
	Accounts    struct {
		Authorized   int `json:"authorized"`
		Unauthorized int `json:"unauthorized"`
	} `json:"accounts"`
	Links struct {
		Toml struct {
			Href string `json:"href"`
		} `json:"toml"`
	} `json:"_links"`
	LatestLedger int64 `json:"latest_ledger,omitempty"`
}

// UnmarshalJSON decodes an asset record, requiring its flags object; see
// requireFlagsObject for why an absent key must be an error rather than an
// all-false flag set.
func (s *AssetStat) UnmarshalJSON(b []byte) error {
	type wire AssetStat
	var w wire
	if err := json.Unmarshal(b, &w); err != nil {
		return fmt.Errorf("horizon: decode asset: %w", err)
	}
	if err := requireFlagsObject(b); err != nil {
		return err
	}
	*s = AssetStat(w)
	return nil
}

// AccountThresholds is the account's signing-threshold set, as Horizon names
// it on the /accounts record.
type AccountThresholds struct {
	Low  int `json:"low_threshold"`
	Med  int `json:"med_threshold"`
	High int `json:"high_threshold"`
}

// Signer is one entry of Horizon's account signers array. `Key` is the signer
// identifier (a G… account, a T… pre-auth tx hash, or an ed25519 key), `Type`
// is Horizon's signer-type name, and `Weight` is the signing weight.
//
// The master key appears as an ed25519_public_key signer whose Key is the
// account ID. A weight-0 master key entry is how a signer-locked issuer reads:
// the account itself can no longer sign.
type Signer struct {
	Key    string `json:"key"`
	Weight int    `json:"weight"`
	Type   string `json:"type"`
}

// Account is the subset of Horizon's /accounts record that Assay reasons about.
type Account struct {
	AccountID    string `json:"account_id"`
	HomeDomain   string `json:"home_domain"`
	Flags        Flags  `json:"flags"`
	LatestLedger int64  `json:"latest_ledger,omitempty"`
	// Thresholds and Signers answer whether the account can still sign at all.
	// They are read by the mutability finding (#359).
	Thresholds AccountThresholds `json:"thresholds"`
	Signers    []Signer          `json:"signers"`
	// SigningKnown reports whether the record carried BOTH a thresholds object
	// and a signers array. It is false for fixtures captured before the
	// mutability finding read signing state, and for any response that omits
	// them; a check must never read an absent signers array as "no signers",
	// because that would turn "we did not look" into the reassurance that the
	// issuer is locked.
	SigningKnown bool `json:"-"`
}

// UnmarshalJSON decodes an account record, requiring its flags object; see
// requireFlagsObject for why an absent key must be an error rather than an
// all-false flag set. Thresholds and signers are optional at decode time so
// older fixtures keep loading, but their presence is recorded in
// SigningKnown rather than inferred from a nil/zero value.
func (a *Account) UnmarshalJSON(b []byte) error {
	type wire Account
	var w wire
	if err := json.Unmarshal(b, &w); err != nil {
		return fmt.Errorf("horizon: decode account: %w", err)
	}
	if err := requireFlagsObject(b); err != nil {
		return err
	}
	var presence struct {
		Thresholds json.RawMessage `json:"thresholds"`
		Signers    json.RawMessage `json:"signers"`
	}
	if err := json.Unmarshal(b, &presence); err != nil {
		return fmt.Errorf("horizon: decode account: %w", err)
	}
	w.SigningKnown = presence.Thresholds != nil && presence.Signers != nil
	*a = Account(w)
	return nil
}

// MasterKeyWeight returns the account's master key weight and the thresholds
// that decide whether a transaction still needs a signature.
//
// The second return is false when the record did not publish signers and
// thresholds; callers must treat that as "signing state unknown", never as a
// weight of zero. When Horizon omits the master-key entry from signers, the
// master weight is Stellar's default of 1.
func (a *Account) MasterKeyWeight() (weight int, thresholds AccountThresholds, known bool) {
	if a == nil || !a.SigningKnown {
		return 0, AccountThresholds{}, false
	}
	for _, s := range a.Signers {
		if s.Key == a.AccountID && s.Type == "ed25519_public_key" {
			return s.Weight, a.Thresholds, true
		}
	}
	return 1, a.Thresholds, true
}

// OtherSignerWeight returns the total weight of every signer that is not the
// account's master key, and whether the record published signing state.
func (a *Account) OtherSignerWeight() (weight int, known bool) {
	if a == nil || !a.SigningKnown {
		return 0, false
	}
	for _, s := range a.Signers {
		if s.Key == a.AccountID && s.Type == "ed25519_public_key" {
			continue
		}
		if s.Weight > 0 {
			weight += s.Weight
		}
	}
	return weight, true
}

// TrustlineBalance is a single credit-trustline entry from the balances array
// of Horizon's /accounts/{id} response.
//
// Field names are the Horizon wire names verified against
// https://developers.stellar.org/api/horizon/resources/accounts (2026-09-24)
// and the CAP-0035 specification. Do not rename them.
type TrustlineBalance struct {
	AssetType   string `json:"asset_type"`
	AssetCode   string `json:"asset_code"`
	AssetIssuer string `json:"asset_issuer"`
	// IsAuthorized reports whether the issuer has authorized this trustline
	// to transact (send and receive). An unauthorized trustline is frozen.
	IsAuthorized bool `json:"is_authorized"`
	// IsAuthorizedToMaintainLiabilities reports a partial freeze state
	// (CAP-0018): the trustline cannot send or receive but existing open offers
	// remain active. This is a SetTrustLineFlagsOp issued by the issuer.
	IsAuthorizedToMaintainLiabilities bool `json:"is_authorized_to_maintain_liabilities"`
	// IsClawbackEnabled reports whether the issuer's clawback power applies
	// to this specific trustline. Under CAP-0035 this flag is fixed when the
	// trustline is created: a holder who opened before the issuer set
	// auth_clawback_enabled is not exposed even if the issuer's account flag
	// is currently set. SetTrustLineFlagsOp cannot add it retroactively.
	IsClawbackEnabled bool  `json:"is_clawback_enabled"`
	LatestLedger      int64 `json:"latest_ledger,omitempty"`
}
