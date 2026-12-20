package registry

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
)

// These fuzz targets drive the registry result decoders from arbitrary bytes.
// The bytes come from a remote RPC node, so each target asserts that:
//
//   - the decoder never panics or reads out of range;
//   - every failure is a registry sentinel error with no value returned;
//   - a successful decode re-encodes to a value the decoder accepts and maps
//     back to the same result.
//
// The seed corpus is built from the same shapes the unit tests use and runs as
// ordinary tests under go test ./...

func seedSafetyXDR() [][]byte {
	return [][]byte{
		{},
		appendU32(nil, scvVoid),
		encodeSafetyMap(),
		encodeSafetyMap(fieldAttested(1700000000), fieldEvidence(testEvidence), fieldFlags(6), fieldSeverity(2)),
		encodeSafetyMap(fieldAttested(1700000000), fieldEvidence(testEvidence), fieldFlags(6), fieldPreimage(3), fieldSeverity(2)),
		encodeSafetyMap(fieldSeverity(1), safetyField{"zz_future", scU64(9)}, fieldFlags(2)),
		encodeSafetyMap(safetyField{"zz_future", scSymbol("abc")}, fieldSeverity(1)),
		encodeSafetyMap(safetyField{"zz_future", fieldEvidence([]byte{1, 2, 3}).val}),
	}
}

// reencodeSafety renders s in the canonical field order the contract uses.
func reencodeSafety(t *testing.T, s *Safety) []byte {
	t.Helper()
	ev, err := hex.DecodeString(s.EvidenceHash)
	if err != nil {
		t.Fatalf("decoded evidence hash is not hex: %v", err)
	}
	return encodeSafetyMap(
		fieldAttested(s.AttestedAt),
		fieldEvidence(ev),
		fieldFlags(s.Flags),
		fieldPreimage(s.PreimageVersion),
		fieldSeverity(s.Severity),
	)
}

func isRegistryErr(err error) bool {
	return errors.Is(err, ErrDecode) || errors.Is(err, ErrNotAttested)
}

// FuzzParseSafety fuzzes the Option<Safety> decoder behind GetSafety.
func FuzzParseSafety(f *testing.F) {
	for _, s := range seedSafetyXDR() {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, xdr []byte) {
		got, err := parseSafetyOption(rawResult(xdr))
		if err != nil {
			if got != nil {
				t.Fatalf("error %v returned a value %+v", err, got)
			}
			if !isRegistryErr(err) {
				t.Fatalf("error is not a registry sentinel: %v", err)
			}
			return
		}
		if got == nil {
			t.Fatal("nil safety without an error")
		}
		again, err := parseSafetyOption(rawResult(reencodeSafety(t, got)))
		if err != nil {
			t.Fatalf("re-encoded safety rejected: %v", err)
		}
		if *again != *got {
			t.Fatalf("round trip changed value: %+v -> %+v", *got, *again)
		}
	})
}

// FuzzDecodeResult fuzzes the JSON/base64 envelope shared by every decoder,
// feeding both the Safety and the bool decoder.
func FuzzDecodeResult(f *testing.F) {
	for _, s := range seedSafetyXDR() {
		f.Add([]byte(`"` + base64.StdEncoding.EncodeToString(s) + `"`))
	}
	f.Add([]byte(`"AAAAAAAAAAE="`))
	f.Add([]byte(`"AAAAAAAAAAA="`))
	f.Add([]byte(`"AAAAAQ=="`))
	f.Add([]byte(`""`))
	f.Add([]byte(`null`))
	f.Add([]byte(`17`))
	f.Add([]byte(`"not base64!"`))
	f.Fuzz(func(t *testing.T, raw []byte) {
		if !json.Valid(raw) {
			raw = json.RawMessage(`"` + base64.StdEncoding.EncodeToString(raw) + `"`)
		}
		if s, err := parseSafetyOption(raw); err != nil {
			if s != nil || !isRegistryErr(err) {
				t.Fatalf("bad safety failure: %v %+v", err, s)
			}
		} else if s == nil {
			t.Fatal("nil safety without an error")
		}

		b, err := parseBool(raw)
		if err != nil {
			if b || !errors.Is(err, ErrDecode) {
				t.Fatalf("bad bool failure: %v %v", err, b)
			}
			return
		}
		var s string
		if err := json.Unmarshal(raw, &s); err != nil {
			t.Fatalf("bool accepted a non-string result: %v", err)
		}
		enc := appendU32(nil, scvBool)
		if b {
			enc = appendU32(enc, 1)
		} else {
			enc = appendU32(enc, 0)
		}
		again, err := parseBool(rawResult(enc))
		if err != nil || again != b {
			t.Fatalf("bool round trip: %v %v -> %v", b, err, again)
		}
	})
}
