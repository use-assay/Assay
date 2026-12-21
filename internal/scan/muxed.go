package scan

import (
	"errors"
	"fmt"
	"strings"

	"github.com/use-assay/assay/internal/strkey"
)

// ErrBadHolder reports an invalid holder account ID.
var ErrBadHolder = errors.New("scan: invalid holder account ID")

// ErrBadMuxedHolder reports an M… address that is not a well-formed SEP-23
// muxed ed25519 account. It is wrapped by ErrBadHolder, so a caller that only
// needs "the input was refused" keeps working.
var ErrBadMuxedHolder = errors.New("scan: invalid muxed holder account ID")

// ParseHolder validates a holder identifier and resolves it to the account that
// can actually be read from the ledger.
//
// A muxed account (M…) does not exist as a ledger entry: it is an off-chain
// naming convention for payments to a virtual sub-account of a real G… account
// (SEP-23). So an M… holder is resolved to its base account for the trustline
// lookup, and the multiplexing id is returned alongside it so the report can say
// which virtual account the caller asked about. A G… holder is returned
// unchanged with muxed=false.
//
// Anything else — a 56-character string that fails its checksum or carries the
// wrong version byte, a C… contract, a 69-character M… that does not decode to
// exactly 40 payload bytes, a truncated paste — is refused rather than guessed
// at. In particular the version byte and checksum are checked, because a
// corrupted address that merely looks right must not be resolved onto a
// different account: that would inspect one holder's trustline and report it
// under another's address.
func ParseHolder(id string) (base string, muxedID uint64, muxed bool, err error) {
	switch len(id) {
	case strkey.AccountStrkeyLen:
		if _, err := strkey.DecodeAccount(id); err != nil {
			return "", 0, false, fmt.Errorf("%w: %q: %w", ErrBadHolder, id, err)
		}
		return id, 0, false, nil
	case strkey.MuxedStrkeyLen:
		key, mid, err := strkey.DecodeMuxed(id)
		if err != nil {
			return "", 0, false, fmt.Errorf("%w: %q: %w", ErrBadHolder, id, err)
		}
		encoded, err := strkey.EncodeAccount(key)
		if err != nil {
			return "", 0, false, fmt.Errorf("%w: %q: %w", ErrBadMuxedHolder, id, err)
		}
		return encoded, mid, true, nil
	default:
		return "", 0, false, fmt.Errorf(
			"%w: %q is %d characters, want %d (G…) or %d (M…)",
			ErrBadHolder, id, len(id), strkey.AccountStrkeyLen, strkey.MuxedStrkeyLen)
	}
}

// ValidateHolder checks that id is suitable for use as a holder identifier: a
// G… ed25519 account, an M… muxed ed25519 account that ParseHolder can resolve
// to one, or a C… contract whose balance is a SAC storage entry (issue #619).
//
// ParseHolder still refuses a C… address, because its callers read Horizon
// trustlines, which a contract does not have; the exposure listing is one.
// A contract holder is accepted only where the scan reads its SAC balance.
func ValidateHolder(id string) error {
	if IsContractHolder(id) {
		return nil
	}
	_, _, _, err := ParseHolder(id)
	if err != nil && len(id) == strkey.AccountStrkeyLen && strings.HasPrefix(id, "C") {
		return fmt.Errorf("%w: %q is not a valid contract (C…) address", ErrBadHolder, id)
	}
	return err
}
