package strkey_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/use-assay/assay/internal/strkey"
)

// SEP-23 test vectors from the Stellar protocol specification:
// https://github.com/stellar/stellar-protocol/blob/master/ecosystem/sep-0023.md
const (
	// Common 32-byte ed25519 public key used across the SEP-23 G, C and M vectors.
	sep23KeyHex = "3f0c34bf93ad0d9971d04ccc90f705511c838aad9734a4a2fb0d7a03fc7fe89a"

	sep23Account   = "GA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJVSGZ"
	sep23Contract  = "CA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUWDA"
	sep23MuxedZero = "MA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUAAAAAAAAAAAACJUQ"
	sep23Muxed420  = "MA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUAAAAAAAAAABUTGI4"

	// Live AQUA issuer (G) and its testnet SAC contract (C) from docs/deployment.md.
	aquaIssuer      = "GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA"
	aquaTestnetSAC  = "CDJF2JQINO7WRFXB2AAHLONFDPPI4M3W2UM5THGQQ7JMJDIEJYC4CMPG"
	aquaKeyHex      = "5b942e53ac33c8fd0a80cc7c1b1a85d7d838a9c41977aad18b3af057f8e33df0"
	sep23BadPadding = "MA7QYNF7SOWQ3GLR2BGMZEHXAVIRZA4KVWLTJJFC7MGXUA74P7UJUAAAAAAAAAAAACJUR"
)

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex.DecodeString(%q): %v", s, err)
	}
	return b
}

func TestCRC16(t *testing.T) {
	// Standard CRC16-XModem check value: "123456789" -> 0x31C3.
	if got := strkey.CRC16([]byte("123456789")); got != 0x31c3 {
		t.Fatalf("CRC16(123456789) = 0x%04x, want 0x31c3", got)
	}
	if got := strkey.CRC16(nil); got != 0 {
		t.Fatalf("CRC16(nil) = 0x%04x, want 0x0000", got)
	}
}

func TestAccountVectors(t *testing.T) {
	cases := []struct {
		name   string
		addr   string
		keyHex string
	}{
		{"SEP-23 G vector", sep23Account, sep23KeyHex},
		{"AQUA issuer", aquaIssuer, aquaKeyHex},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wantKey := mustHex(t, tc.keyHex)

			gotKey, err := strkey.DecodeAccount(tc.addr)
			if err != nil {
				t.Fatalf("DecodeAccount(%q): %v", tc.addr, err)
			}
			if !bytes.Equal(gotKey, wantKey) {
				t.Fatalf("DecodeAccount(%q) = %x, want %x", tc.addr, gotKey, wantKey)
			}

			gotAddr, err := strkey.EncodeAccount(wantKey)
			if err != nil {
				t.Fatalf("EncodeAccount: %v", err)
			}
			if gotAddr != tc.addr {
				t.Fatalf("EncodeAccount = %q, want %q", gotAddr, tc.addr)
			}
		})
	}
}

func TestContractVectors(t *testing.T) {
	t.Run("SEP-23 C vector", func(t *testing.T) {
		wantID := mustHex(t, sep23KeyHex)
		gotID, err := strkey.DecodeContract(sep23Contract)
		if err != nil {
			t.Fatalf("DecodeContract(%q): %v", sep23Contract, err)
		}
		if !bytes.Equal(gotID, wantID) {
			t.Fatalf("DecodeContract = %x, want %x", gotID, wantID)
		}
		gotAddr, err := strkey.EncodeContract(wantID)
		if err != nil {
			t.Fatalf("EncodeContract: %v", err)
		}
		if gotAddr != sep23Contract {
			t.Fatalf("EncodeContract = %q, want %q", gotAddr, sep23Contract)
		}
	})

	t.Run("AQUA testnet SAC round-trip", func(t *testing.T) {
		gotID, err := strkey.DecodeContract(aquaTestnetSAC)
		if err != nil {
			t.Fatalf("DecodeContract(%q): %v", aquaTestnetSAC, err)
		}
		gotAddr, err := strkey.EncodeContract(gotID)
		if err != nil {
			t.Fatalf("EncodeContract: %v", err)
		}
		if gotAddr != aquaTestnetSAC {
			t.Fatalf("EncodeContract = %q, want %q", gotAddr, aquaTestnetSAC)
		}
	})
}

func TestMuxedVectors(t *testing.T) {
	wantKey := mustHex(t, sep23KeyHex)
	cases := []struct {
		name string
		addr string
		id   uint64
	}{
		{"id 0", sep23MuxedZero, 0},
		{"id 420", sep23Muxed420, 420},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotKey, gotID, err := strkey.DecodeMuxed(tc.addr)
			if err != nil {
				t.Fatalf("DecodeMuxed(%q): %v", tc.addr, err)
			}
			if !bytes.Equal(gotKey, wantKey) {
				t.Fatalf("key = %x, want %x", gotKey, wantKey)
			}
			if gotID != tc.id {
				t.Fatalf("id = %d, want %d", gotID, tc.id)
			}

			gotAddr, err := strkey.EncodeMuxed(wantKey, tc.id)
			if err != nil {
				t.Fatalf("EncodeMuxed: %v", err)
			}
			if gotAddr != tc.addr {
				t.Fatalf("EncodeMuxed = %q, want %q", gotAddr, tc.addr)
			}
		})
	}

	t.Run("max uint64 round-trip", func(t *testing.T) {
		encoded, err := strkey.EncodeMuxed(wantKey, ^uint64(0))
		if err != nil {
			t.Fatalf("EncodeMuxed: %v", err)
		}
		gotKey, gotID, err := strkey.DecodeMuxed(encoded)
		if err != nil {
			t.Fatalf("DecodeMuxed(%q): %v", encoded, err)
		}
		if !bytes.Equal(gotKey, wantKey) || gotID != ^uint64(0) {
			t.Fatalf("round-trip mismatch: key=%x id=%d", gotKey, gotID)
		}
	})
}

func TestInvalidStrkeys(t *testing.T) {
	t.Run("account errors", func(t *testing.T) {
		cases := []struct {
			name string
			in   string
			want error
		}{
			{"empty", "", strkey.ErrInvalidLength},
			{"too short", sep23Account[:55], strkey.ErrInvalidLength},
			{"lowercase", strings.ToLower(sep23Account), strkey.ErrInvalidChar},
			{"invalid char", sep23Account[:55] + "1", strkey.ErrInvalidChar},
			{"contract as account", sep23Contract, strkey.ErrInvalidVersion},
			{"bad checksum", sep23Account[:55] + "A", strkey.ErrInvalidChecksum},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := strkey.DecodeAccount(tc.in); !errors.Is(err, tc.want) {
					t.Fatalf("DecodeAccount(%q) err = %v, want %v", tc.in, err, tc.want)
				}
			})
		}
	})

	t.Run("contract errors", func(t *testing.T) {
		cases := []struct {
			name string
			in   string
			want error
		}{
			{"too short", "CBAD", strkey.ErrInvalidLength},
			{"account as contract", sep23Account, strkey.ErrInvalidVersion},
			{"bad checksum", sep23Contract[:55] + "B", strkey.ErrInvalidChecksum},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if _, err := strkey.DecodeContract(tc.in); !errors.Is(err, tc.want) {
					t.Fatalf("DecodeContract(%q) err = %v, want %v", tc.in, err, tc.want)
				}
			})
		}
	})

	t.Run("muxed errors", func(t *testing.T) {
		cases := []struct {
			name string
			in   string
			want error
		}{
			{"too short", sep23Account, strkey.ErrInvalidLength},
			{"non-zero padding bit", sep23BadPadding, strkey.ErrInvalidPadding},
			{"bad checksum", sep23Muxed420[:len(sep23Muxed420)-1] + "6", strkey.ErrInvalidChecksum},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				if _, _, err := strkey.DecodeMuxed(tc.in); !errors.Is(err, tc.want) {
					t.Fatalf("DecodeMuxed(%q) err = %v, want %v", tc.in, err, tc.want)
				}
			})
		}
	})

	t.Run("encode wrong length", func(t *testing.T) {
		if _, err := strkey.EncodeAccount([]byte{1, 2, 3}); !errors.Is(err, strkey.ErrInvalidLength) {
			t.Fatalf("EncodeAccount err = %v, want ErrInvalidLength", err)
		}
		if _, err := strkey.EncodeContract([]byte{1, 2, 3}); !errors.Is(err, strkey.ErrInvalidLength) {
			t.Fatalf("EncodeContract err = %v, want ErrInvalidLength", err)
		}
		if _, err := strkey.EncodeMuxed([]byte{1, 2, 3}, 1); !errors.Is(err, strkey.ErrInvalidLength) {
			t.Fatalf("EncodeMuxed err = %v, want ErrInvalidLength", err)
		}
	})
}
