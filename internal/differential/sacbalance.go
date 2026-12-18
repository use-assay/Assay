package differential

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
)

// This file reads a contract holder's balance of a classic asset (issue #619).
//
// A Soroban contract cannot hold a trustline. Its balance of a classic asset
// lives in the asset's Stellar Asset Contract (SAC) storage as a persistent
// CONTRACT_DATA entry, keyed DataKey::Balance(holder), whose value carries the
// balance's own authorized and clawback fields. Those are set from the
// issuer's flags when the balance is created, the same way a trustline's are
// (CAP-0035 for clawback), so the per-holder reasoning is the same and only
// the storage path differs.
//
// internal/scan uses this reader for C… holders. That does not weaken the
// package's independence from the primary scan: the balance entry is a fact
// the scan has no other path to, and it is not the issuer flag reading this
// package cross-checks.
//
// The encoding is written by hand from the protocol XDR definitions, like the
// account key above:
//
//	LedgerKey            = [6: CONTRACT_DATA] SCAddress contract, SCVal key, ContractDataDurability
//	SCAddress (contract) = [1: SC_ADDRESS_TYPE_CONTRACT] Hash(32)
//	key                  = SCV_VEC [ SCV_SYMBOL "Balance", SCV_ADDRESS holder ]
//	durability           = 1 (PERSISTENT)
//
//	LedgerEntryData      = [6: CONTRACT_DATA] ExtensionPoint(0), contract, key, durability, SCVal val
//	val                  = SCV_MAP { "amount": SCV_I128, "authorized": SCV_BOOL, "clawback": SCV_BOOL }

// strKeyVersionContract is the version byte of a contract strkey ('C').
const strKeyVersionContract = 2 << 3 // 0x10

// XDR discriminants used below.
const (
	ledgerEntryTypeContractData = 6
	scAddressTypeContract       = 1
	durabilityPersistent        = 1

	scvBool    = 0
	scvI128    = 10
	scvSymbol  = 15
	scvVec     = 16
	scvMap     = 17
	scvAddress = 18
)

// ErrNotSACBalance reports a ledger entry that is not the SAC balance entry
// that was asked for: a different entry type, an echoed key that differs from
// the requested one, or a value that is not the balance map. It is a fault in
// the read, never a reading.
var ErrNotSACBalance = errors.New("differential: ledger entry is not the requested SAC balance")

// ErrBadContractID reports a contract identifier that is not a valid C…
// strkey, so no ledger key can be built for it.
var ErrBadContractID = errors.New("differential: invalid contract ID")

// SACBalance is a contract holder's balance entry in a SAC.
type SACBalance struct {
	// Amount is the balance, in stroops, as a decimal string with seven
	// fractional digits (the classic asset convention Horizon uses).
	Amount string
	// Authorized reports whether the holder may transact in the asset. The
	// SAC sets it from the issuer's auth_required flag when the entry is
	// created, and the admin moves it with set_authorized.
	Authorized bool
	// Clawback reports whether the issuer's clawback power applies to this
	// balance. The SAC fixes it from the issuer's auth_clawback_enabled flag
	// when the entry is created, as CAP-0035 does for a trustline.
	Clawback bool
	// LatestLedger is the ledger RPC reported answering at.
	LatestLedger int64
	// LiveUntilLedger is the entry's TTL. A persistent entry past it is
	// archived: it still exists, and restoring it restores these fields.
	LiveUntilLedger int64
}

// contractIDBytes decodes a C… strkey to its 32-byte contract ID.
func contractIDBytes(contract string) ([]byte, error) {
	id, err := decodeStrKeyVersion(contract, strKeyVersionContract, "a contract")
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBadContractID, err)
	}
	return id, nil
}

// sacBalanceKeyBody is the part of the ledger key after its type
// discriminant: contract, key and durability. The entry echoes exactly these
// bytes after its extension point, which is how ParseSACBalance checks that
// an entry is the one asked for.
func sacBalanceKeyBody(sacID, holderID []byte) []byte {
	var b []byte
	b = binary.BigEndian.AppendUint32(b, scAddressTypeContract)
	b = append(b, sacID...)
	b = binary.BigEndian.AppendUint32(b, scvVec)
	b = binary.BigEndian.AppendUint32(b, 1) // SCVec* present
	b = binary.BigEndian.AppendUint32(b, 2) // two elements
	b = binary.BigEndian.AppendUint32(b, scvSymbol)
	b = binary.BigEndian.AppendUint32(b, uint32(len("Balance")))
	b = append(b, "Balance"...)
	b = append(b, 0) // pad 7 bytes to 8
	b = binary.BigEndian.AppendUint32(b, scvAddress)
	b = binary.BigEndian.AppendUint32(b, scAddressTypeContract)
	b = append(b, holderID...)
	b = binary.BigEndian.AppendUint32(b, durabilityPersistent)
	return b
}

// LedgerKeyForSACBalance builds the base64 LedgerKey of holder's balance entry
// in the SAC at sacContract. Both are C… strkeys.
func LedgerKeyForSACBalance(sacContract, holder string) (string, error) {
	sacID, err := contractIDBytes(sacContract)
	if err != nil {
		return "", err
	}
	holderID, err := contractIDBytes(holder)
	if err != nil {
		return "", err
	}
	key := binary.BigEndian.AppendUint32(nil, ledgerEntryTypeContractData)
	key = append(key, sacBalanceKeyBody(sacID, holderID)...)
	return base64.StdEncoding.EncodeToString(key), nil
}

// ParseSACBalance decodes the LedgerEntryData of holder's balance entry in the
// SAC at sacContract, as getLedgerEntries returns it (base64 already decoded).
//
// The entry must echo the exact key that was asked for, and the value must be
// the balance map with exactly the three fields the SAC writes. Anything else
// is refused rather than read around: a tolerant parse here could report one
// contract's flags under another contract's name.
func ParseSACBalance(entryXDR []byte, sacContract, holder string) (SACBalance, error) {
	sacID, err := contractIDBytes(sacContract)
	if err != nil {
		return SACBalance{}, err
	}
	holderID, err := contractIDBytes(holder)
	if err != nil {
		return SACBalance{}, err
	}
	r := &xdrReader{b: entryXDR}
	if t := r.u32(); r.err == nil && t != ledgerEntryTypeContractData {
		return SACBalance{}, fmt.Errorf("%w: entry type %d", ErrNotSACBalance, t)
	}
	if ext := r.u32(); r.err == nil && ext != 0 {
		return SACBalance{}, fmt.Errorf("%w: extension %d", ErrNotSACBalance, ext)
	}
	want := sacBalanceKeyBody(sacID, holderID)
	got := r.bytes(len(want))
	if r.err != nil {
		return SACBalance{}, r.err
	}
	if string(got) != string(want) {
		return SACBalance{}, fmt.Errorf("%w: entry is keyed on a different contract or holder", ErrNotSACBalance)
	}

	if t := r.u32(); r.err == nil && t != scvMap {
		return SACBalance{}, fmt.Errorf("%w: value is ScVal type %d, want a map", ErrNotSACBalance, t)
	}
	if present := r.u32(); r.err == nil && present != 1 {
		return SACBalance{}, fmt.Errorf("%w: value map is absent", ErrNotSACBalance)
	}
	n := r.u32()
	if r.err != nil {
		return SACBalance{}, r.err
	}
	if n != 3 {
		return SACBalance{}, fmt.Errorf("%w: value map has %d fields, want 3", ErrNotSACBalance, n)
	}
	var bal SACBalance
	seen := map[string]bool{}
	for i := uint32(0); i < n; i++ {
		if t := r.u32(); r.err == nil && t != scvSymbol {
			return SACBalance{}, fmt.Errorf("%w: map key is ScVal type %d, want a symbol", ErrNotSACBalance, t)
		}
		name := r.str()
		valType := r.u32()
		if r.err != nil {
			return SACBalance{}, r.err
		}
		if seen[name] {
			return SACBalance{}, fmt.Errorf("%w: field %q repeated", ErrNotSACBalance, name)
		}
		seen[name] = true
		switch {
		case name == "amount" && valType == scvI128:
			hi, lo := int64(r.u64()), r.u64()
			bal.Amount = formatStroops(hi, lo)
		case name == "authorized" && valType == scvBool:
			bal.Authorized = r.boolean()
		case name == "clawback" && valType == scvBool:
			bal.Clawback = r.boolean()
		default:
			return SACBalance{}, fmt.Errorf("%w: unexpected field %q of ScVal type %d", ErrNotSACBalance, name, valType)
		}
		if r.err != nil {
			return SACBalance{}, r.err
		}
	}
	if r.off != len(r.b) {
		return SACBalance{}, fmt.Errorf("%w: %d trailing bytes", ErrNotSACBalance, len(r.b)-r.off)
	}
	return bal, nil
}

// formatStroops renders an i128 stroop amount with seven fractional digits.
func formatStroops(hi int64, lo uint64) string {
	v := new(big.Int).Lsh(big.NewInt(hi), 64)
	v.Add(v, new(big.Int).SetUint64(lo))
	neg := v.Sign() < 0
	v.Abs(v)
	s := v.String()
	if len(s) < 8 {
		s = strings.Repeat("0", 8-len(s)) + s
	}
	out := s[:len(s)-7] + "." + s[len(s)-7:]
	if neg {
		out = "-" + out
	}
	return out
}

// xdrReader reads big-endian XDR, recording the first error and returning
// zero values after it.
type xdrReader struct {
	b   []byte
	off int
	err error
}

func (r *xdrReader) bytes(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || r.off+n > len(r.b) {
		r.err = fmt.Errorf("%w: SAC balance entry is %d bytes, need %d", ErrTruncated, len(r.b), r.off+n)
		return nil
	}
	out := r.b[r.off : r.off+n]
	r.off += n
	return out
}

func (r *xdrReader) u32() uint32 {
	b := r.bytes(4)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}

func (r *xdrReader) u64() uint64 {
	b := r.bytes(8)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint64(b)
}

func (r *xdrReader) boolean() bool {
	v := r.u32()
	if r.err == nil && v > 1 {
		r.err = fmt.Errorf("%w: bool value %d", ErrNotSACBalance, v)
	}
	return v == 1
}

// str reads an XDR string (symbol): a length, the bytes, and padding to four.
func (r *xdrReader) str() string {
	n := r.u32()
	if r.err != nil {
		return ""
	}
	if n > 32 { // SCSymbol is at most 32 bytes
		r.err = fmt.Errorf("%w: symbol of %d bytes", ErrNotSACBalance, n)
		return ""
	}
	s := r.bytes(int(n))
	r.bytes((4 - int(n)%4) % 4)
	return string(s)
}

// SACBalance reads holder's balance entry in the SAC at sacContract via
// getLedgerEntries. It returns ErrEntryAbsent when the RPC has no such entry:
// the holder has never held the asset, or the entry was removed. Every other
// failure wraps ErrRPC, ErrBadContractID, ErrNotSACBalance or ErrTruncated,
// and must be read as "unknown", never as "no balance".
func (c *Client) SACBalance(ctx context.Context, sacContract, holder string) (SACBalance, error) {
	key, err := LedgerKeyForSACBalance(sacContract, holder)
	if err != nil {
		return SACBalance{}, err
	}
	payload, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  "getLedgerEntries",
		"params":  map[string]any{"keys": []string{key}},
	})
	if err != nil {
		return SACBalance{}, fmt.Errorf("%w: encode request: %w", ErrRPC, err)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL, strings.NewReader(string(payload)))
	if err != nil {
		return SACBalance{}, fmt.Errorf("%w: build request: %w", ErrRPC, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", c.UserAgent)
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return SACBalance{}, fmt.Errorf("%w: post %s: %w", ErrRPC, c.BaseURL, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return SACBalance{}, fmt.Errorf("%w: status %d", ErrRPC, resp.StatusCode)
	}

	var body struct {
		Result *struct {
			Entries []struct {
				Key             string `json:"key"`
				XDR             string `json:"xdr"`
				LiveUntilLedger int64  `json:"liveUntilLedgerSeq"`
			} `json:"entries"`
			LatestLedger int64 `json:"latestLedger"`
		} `json:"result"`
		Error *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, MaxBody)).Decode(&body); err != nil {
		return SACBalance{}, fmt.Errorf("%w: decode response: %w", ErrRPC, err)
	}
	if body.Error != nil {
		return SACBalance{}, fmt.Errorf("%w: rpc error %d: %s", ErrRPC, body.Error.Code, body.Error.Message)
	}
	if body.Result == nil {
		return SACBalance{}, fmt.Errorf("%w: response has no result", ErrRPC)
	}
	if len(body.Result.Entries) == 0 {
		return SACBalance{}, fmt.Errorf("%w: no balance entry for %s in %s", ErrEntryAbsent, holder, sacContract)
	}
	for _, e := range body.Result.Entries {
		if e.Key != key {
			continue
		}
		raw, err := base64Decode(e.XDR)
		if err != nil {
			return SACBalance{}, fmt.Errorf("%w: decode entry xdr: %w", ErrRPC, err)
		}
		bal, err := ParseSACBalance(raw, sacContract, holder)
		if err != nil {
			return SACBalance{}, err
		}
		bal.LatestLedger = body.Result.LatestLedger
		bal.LiveUntilLedger = e.LiveUntilLedger
		return bal, nil
	}
	return SACBalance{}, fmt.Errorf("%w: response did not echo the requested key", ErrRPC)
}
