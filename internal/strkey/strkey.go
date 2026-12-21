// Package strkey encodes and decodes Stellar SEP-23 strkey addresses (G…
// ed25519 accounts, C… Soroban contracts, and M… muxed ed25519 accounts) and
// computes their CRC16-XModem checksum.
//
// It has no I/O and no external dependencies: every package in Assay that
// parses or renders Stellar addresses delegates here instead of carrying its
// own checksum and base32 loop.
package strkey

import (
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
)

// SEP-23 version bytes sit in the high five bits of the first decoded byte.
const (
	// VersionAccountID is the version byte for a G… ed25519 public key (6<<3 = 0x30).
	VersionAccountID byte = 6 << 3
	// VersionMuxedAccount is the version byte for an M… muxed ed25519 account (12<<3 = 0x60).
	VersionMuxedAccount byte = 12 << 3
	// VersionContract is the version byte for a C… Soroban contract ID (2<<3 = 0x10).
	VersionContract byte = 2 << 3
)

// Payload and encoded lengths fixed by SEP-23.
const (
	// AccountPayloadLen is the 32-byte ed25519 public key carried by a G… address.
	AccountPayloadLen = 32
	// ContractPayloadLen is the 32-byte hash carried by a C… contract address.
	ContractPayloadLen = 32
	// MuxedPayloadLen is the 32-byte ed25519 public key plus 8-byte big-endian ID
	// carried by an M… muxed account address.
	MuxedPayloadLen = AccountPayloadLen + 8

	// AccountStrkeyLen is the encoded length of a G… address (35 bytes -> 56 chars).
	AccountStrkeyLen = 56
	// ContractStrkeyLen is the encoded length of a C… address (35 bytes -> 56 chars).
	ContractStrkeyLen = 56
	// MuxedStrkeyLen is the encoded length of an M… address (43 bytes -> 69 chars).
	MuxedStrkeyLen = 69

	alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
)

// Sentinel errors returned by the strkey encoder and decoder.
var (
	// ErrInvalidLength reports an input whose length does not match the expected
	// strkey or payload length.
	ErrInvalidLength = errors.New("strkey: invalid length")
	// ErrInvalidChar reports a character outside the uppercase RFC 4648 base32 alphabet.
	ErrInvalidChar = errors.New("strkey: invalid base32 character")
	// ErrInvalidPadding reports non-zero unused trailing bits in the final base32 character.
	ErrInvalidPadding = errors.New("strkey: non-zero padding bits")
	// ErrInvalidVersion reports a strkey whose version byte does not match the requested type.
	ErrInvalidVersion = errors.New("strkey: wrong version byte")
	// ErrInvalidChecksum reports a strkey whose trailing CRC16-XModem checksum does not match.
	ErrInvalidChecksum = errors.New("strkey: checksum mismatch")
)

var b32 = base32.StdEncoding.WithPadding(base32.NoPadding)

// CRC16 computes the CRC16-XModem checksum Stellar appends to every strkey:
// the non-reflected CCITT polynomial 0x1021 with initial value 0 and no final
// XOR, serialized little-endian at the end of the raw strkey bytes (SEP-23).
func CRC16(data []byte) uint16 {
	var crc uint16
	for _, b := range data {
		crc ^= uint16(b) << 8
		for i := 0; i < 8; i++ {
			if crc&0x8000 != 0 {
				crc = (crc << 1) ^ 0x1021
			} else {
				crc <<= 1
			}
		}
	}
	return crc
}

// Encode renders version and payload with a little-endian CRC16-XModem
// checksum and encodes the result in unpadded uppercase base32.
func Encode(version byte, payload []byte) string {
	raw := make([]byte, 0, 1+len(payload)+2)
	raw = append(raw, version)
	raw = append(raw, payload...)
	raw = binary.LittleEndian.AppendUint16(raw, CRC16(raw))
	return b32.EncodeToString(raw)
}

// Decode verifies the base32 alphabet, trailing padding bits, version byte and
// CRC16-XModem checksum of s, returning the payload bytes between the version
// byte and the two-byte checksum.
func Decode(wantVersion byte, s string) ([]byte, error) {
	if s == "" {
		return nil, fmt.Errorf("%w: empty strkey", ErrInvalidLength)
	}
	// Bit-buffer decode: 56 chars (280 bits = 35 bytes) and 69 chars (345 bits =
	// 43 bytes + 1 padding bit) are decoded without relying on fixed-width integer
	// packing, and any non-zero trailing padding bits are rejected per SEP-23.
	raw := make([]byte, 0, 1+len(s)*5/8)
	var acc uint32
	var bits uint8
	for i := 0; i < len(s); i++ {
		v := strings.IndexByte(alphabet, s[i])
		if v < 0 {
			return nil, fmt.Errorf("%w: %q", ErrInvalidChar, s[i])
		}
		acc = acc<<5 | uint32(v)
		bits += 5
		if bits >= 8 {
			bits -= 8
			raw = append(raw, byte(acc>>bits))
		}
	}
	if bits > 0 && acc&(1<<bits-1) != 0 {
		return nil, ErrInvalidPadding
	}
	if len(raw) < 3 {
		return nil, fmt.Errorf("%w: decoded to %d bytes", ErrInvalidLength, len(raw))
	}
	if raw[0] != wantVersion {
		return nil, fmt.Errorf("%w: 0x%02x is not 0x%02x", ErrInvalidVersion, raw[0], wantVersion)
	}
	body, sum := raw[:len(raw)-2], binary.LittleEndian.Uint16(raw[len(raw)-2:])
	if CRC16(body) != sum {
		return nil, ErrInvalidChecksum
	}
	return body[1:], nil
}

// EncodeAccount encodes a 32-byte ed25519 public key as a G… account strkey.
func EncodeAccount(pubKey []byte) (string, error) {
	if len(pubKey) != AccountPayloadLen {
		return "", fmt.Errorf("%w: account key is %d bytes, want %d", ErrInvalidLength, len(pubKey), AccountPayloadLen)
	}
	return Encode(VersionAccountID, pubKey), nil
}

// DecodeAccount decodes a 56-character G… account strkey to its 32-byte
// ed25519 public key.
func DecodeAccount(s string) ([]byte, error) {
	if len(s) != AccountStrkeyLen {
		return nil, fmt.Errorf("%w: %d characters, want %d", ErrInvalidLength, len(s), AccountStrkeyLen)
	}
	payload, err := Decode(VersionAccountID, s)
	if err != nil {
		return nil, err
	}
	if len(payload) != AccountPayloadLen {
		return nil, fmt.Errorf("%w: decoded payload is %d bytes, want %d", ErrInvalidLength, len(payload), AccountPayloadLen)
	}
	return payload, nil
}

// EncodeContract encodes a 32-byte contract hash as a C… contract strkey.
func EncodeContract(contractID []byte) (string, error) {
	if len(contractID) != ContractPayloadLen {
		return "", fmt.Errorf("%w: contract ID is %d bytes, want %d", ErrInvalidLength, len(contractID), ContractPayloadLen)
	}
	return Encode(VersionContract, contractID), nil
}

// DecodeContract decodes a 56-character C… contract strkey to its 32-byte
// contract ID.
func DecodeContract(s string) ([]byte, error) {
	if len(s) != ContractStrkeyLen {
		return nil, fmt.Errorf("%w: %d characters, want %d", ErrInvalidLength, len(s), ContractStrkeyLen)
	}
	payload, err := Decode(VersionContract, s)
	if err != nil {
		return nil, err
	}
	if len(payload) != ContractPayloadLen {
		return nil, fmt.Errorf("%w: decoded payload is %d bytes, want %d", ErrInvalidLength, len(payload), ContractPayloadLen)
	}
	return payload, nil
}

// EncodeMuxed encodes a 32-byte ed25519 public key and 64-bit multiplexing ID
// as an M… muxed account strkey (SEP-23).
func EncodeMuxed(pubKey []byte, id uint64) (string, error) {
	if len(pubKey) != AccountPayloadLen {
		return "", fmt.Errorf("%w: muxed account key is %d bytes, want %d", ErrInvalidLength, len(pubKey), AccountPayloadLen)
	}
	payload := make([]byte, 0, MuxedPayloadLen)
	payload = append(payload, pubKey...)
	payload = binary.BigEndian.AppendUint64(payload, id)
	return Encode(VersionMuxedAccount, payload), nil
}

// DecodeMuxed decodes a 69-character M… muxed account strkey to its 32-byte
// ed25519 public key and 64-bit multiplexing ID.
func DecodeMuxed(s string) (pubKey []byte, id uint64, err error) {
	if len(s) != MuxedStrkeyLen {
		return nil, 0, fmt.Errorf("%w: %d characters, want %d", ErrInvalidLength, len(s), MuxedStrkeyLen)
	}
	payload, err := Decode(VersionMuxedAccount, s)
	if err != nil {
		return nil, 0, err
	}
	if len(payload) != MuxedPayloadLen {
		return nil, 0, fmt.Errorf("%w: decoded payload is %d bytes, want %d", ErrInvalidLength, len(payload), MuxedPayloadLen)
	}
	return payload[:AccountPayloadLen], binary.BigEndian.Uint64(payload[AccountPayloadLen:]), nil
}
