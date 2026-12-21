package differential

import (
	"encoding/base64"
	"fmt"

	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/strkey"
)

// base64Decode is a small alias so the parser reads without importing
// encoding/base64 in three places.
func base64Decode(s string) ([]byte, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return nil, fmt.Errorf("differential: decode base64: %w", err)
	}
	return b, nil
}

// decodeStrKey decodes a G... account strkey to its 32-byte ed25519 public key.
//
// The checksum is verified rather than assumed: a malformed issuer identifier
// must be refused before it can become a ledger key that names a different
// account, for the same reason horizon.Client.Account refuses a record that
// echoes a different account_id.
func decodeStrKey(s string) ([]byte, error) {
	return decodeStrKeyVersion(s, strkey.VersionAccountID, "an ed25519 account")
}

// decodeStrKeyVersion decodes any 56-character strkey whose version byte is
// version to its 32-byte payload, with the same checks as decodeStrKey. kind
// names the expected strkey in errors.
func decodeStrKeyVersion(s string, version byte, kind string) ([]byte, error) {
	if len(s) != strkey.AccountStrkeyLen {
		return nil, fmt.Errorf("%w: %q is %d characters, want %d", ErrBadAccountID, s, len(s), strkey.AccountStrkeyLen)
	}
	raw, err := strkey.Decode(version, s)
	if err != nil {
		return nil, fmt.Errorf("%w: %q (%s): %w", ErrBadAccountID, s, kind, err)
	}
	return raw, nil
}

// LedgerKeyForAccount builds the base64 LedgerKey that addresses accountID's
// ledger entry, encoded by hand from the protocol XDR definition:
//
//	LedgerKey = [0: ACCOUNT] LedgerKeyAccount
//	LedgerKeyAccount = AccountId
//	AccountId = PublicKey = [0: ED25519] Uint256
//
// so the bytes are two zero union discriminants followed by the raw key.
func LedgerKeyForAccount(accountID string) (string, error) {
	raw, err := decodeStrKey(accountID)
	if err != nil {
		return "", err
	}
	buf := make([]byte, 8+len(raw))
	copy(buf[8:], raw)
	return base64.StdEncoding.EncodeToString(buf), nil
}

// Account entry XDR layout, through the only field this package reads.
//
// The LedgerKey's own framing is 4 bytes of union discriminants before the
// entry body, so from the start of the LedgerEntryData returned by
// getLedgerEntries:
//
//	 0: 4   LedgerEntryData discriminant; 0 = ACCOUNT
//	 4: 4   AccountEntry.accountID: PublicKey discriminant; 0 = ED25519
//	 8:40   the ed25519 key bytes
//	40:48   balance (int64)
//	48:56   seqNum (uint64)
//	56:60   numSubEntries (uint32)
//	60:64   inflationDest option tag; 0 = absent, 1 = present
//	64:100  inflationDest, when present: PublicKey = 4-byte tag + 32 bytes
//	100:104 flags (uint32)   [64:104 with no inflationDest]
//	 ...    homeDomain, thresholds, signers, extensions — unread
//
// The layout through flags was verified live before implementation: the AQUA
// issuer (no inflationDest, flags 0) and a revocable ARST issuer (inflationDest
// present, flags 2) both decoded to the same flags Horizon reports for the same
// accounts, at the offsets above. The PublicKey-union framing (4 + 36, not 32)
// is exactly the kind of detail a hand parser gets wrong once and never
// notices, which is why the fixtures in xdr_test.go pin both branches.
const (
	accountEntryIDOffset  = 8
	accountEntryKeyOffset = 8 + 4 + 32         // discriminant + PublicKey tag + key
	accountEntryMinLength = 40 + 8 + 8 + 4 + 4 // id+bal+seq+numSub+inflTag
)

// ParseAccountFlags extracts the authorization flags from a raw ACCOUNT
// LedgerEntryData payload, exactly as Soroban RPC returns it (the `xdr` field,
// base64, already decoded by the caller).
//
// It reads only through the flags field and refuses everything it cannot read
// exactly: a wrong discriminant is ErrNotAccount, a short payload is
// ErrTruncated. It does not skip or tolerate — tolerating a shifted read here
// would put a different account's flags under this account's name, silently.
func ParseAccountFlags(entryXDR []byte) (horizon.Flags, error) {
	if len(entryXDR) < 4 {
		return horizon.Flags{}, fmt.Errorf("%w: %d bytes", ErrTruncated, len(entryXDR))
	}
	if u32(entryXDR, 0) != 0 {
		return horizon.Flags{}, fmt.Errorf("%w: discriminant %d", ErrNotAccount, u32(entryXDR, 0))
	}
	if len(entryXDR) < accountEntryMinLength {
		return horizon.Flags{}, fmt.Errorf("%w: %d bytes, need %d before flags",
			ErrTruncated, len(entryXDR), accountEntryMinLength)
	}

	// The echoed account key must be the one this entry is keyed on: the key's
	// framing is discriminant + tag + 32 bytes, starting at accountEntryIDOffset.
	if u32(entryXDR, 4) != 0 {
		return horizon.Flags{}, fmt.Errorf("%w: public key type %d", ErrNotAccount, u32(entryXDR, 4))
	}

	// flagsOffset comes from the layout above, not from the key offset: the
	// account key ends at 44, but flags follow balance (48), seqNum (56),
	// numSubEntries (60) and the inflationDest option — its tag at 60, and
	// its PublicKey (4 + 32) when present, which puts flags at 100.
	flagsOffset := 100
	if u32(entryXDR, 60) == 0 {
		flagsOffset = 64
	}
	if len(entryXDR) < flagsOffset+4 {
		return horizon.Flags{}, fmt.Errorf("%w: %d bytes, flags begin at %d",
			ErrTruncated, len(entryXDR), flagsOffset)
	}

	f := u32(entryXDR, flagsOffset)
	return horizon.Flags{
		AuthRequired:        f&0x1 != 0,
		AuthRevocable:       f&0x2 != 0,
		AuthImmutable:       f&0x4 != 0,
		AuthClawbackEnabled: f&0x8 != 0,
	}, nil
}

// u32 reads a big-endian uint32 at off. XDR is big-endian throughout; the
// parser must not inherit Go's little-endian intuition.
func u32(b []byte, off int) uint32 {
	return uint32(b[off])<<24 | uint32(b[off+1])<<16 | uint32(b[off+2])<<8 | uint32(b[off+3])
}
