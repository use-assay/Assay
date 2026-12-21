package registry

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"testing"
)

// safetyField is one entry of a Safety map as the registry contract encodes it.
type safetyField struct {
	name string
	val  scVal
}

func fieldSeverity(v uint32) safetyField { return safetyField{"severity", scU32(v)} }
func fieldFlags(v uint32) safetyField    { return safetyField{"flags", scU32(v)} }
func fieldAttested(v uint64) safetyField { return safetyField{"attested_at", scU64(v)} }
func fieldPreimage(v uint32) safetyField { return safetyField{"preimage_version", scU32(v)} }

func fieldEvidence(raw []byte) safetyField {
	var d []byte
	d = appendU32(d, uint32(len(raw)))
	d = append(d, raw...)
	for len(d)%4 != 0 {
		d = append(d, 0)
	}
	return safetyField{"evidence_hash", scVal{typ: scvBytes, data: d}}
}

// encodeSafetyMap builds the ScVal for Some(Safety) the way parseSafetyOption
// reads it: map discriminant, presence marker, length, then the entries.
func encodeSafetyMap(fields ...safetyField) []byte {
	buf := appendU32(nil, scvMap)
	buf = appendU32(buf, 1)
	buf = appendU32(buf, uint32(len(fields)))
	for _, f := range fields {
		buf = append(buf, scSymbol(f.name).encode()...)
		buf = append(buf, f.val.encode()...)
	}
	return buf
}

func rawResult(xdr []byte) json.RawMessage {
	return json.RawMessage(`"` + base64.StdEncoding.EncodeToString(xdr) + `"`)
}

var testEvidence = []byte{
	1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16,
	17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31, 32,
}

func TestParseSafety_Fields(t *testing.T) {
	base := func() []safetyField {
		return []safetyField{
			fieldAttested(1700000000),
			fieldEvidence(testEvidence),
			fieldFlags(6),
			fieldSeverity(2),
		}
	}
	// Unknown keys cover every skippable value type and sit alongside the
	// known ones in each position.
	unknowns := []struct {
		name string
		f    safetyField
	}{
		{"u32", safetyField{"zz_future", scU32(9)}},
		{"u64", safetyField{"zz_future", scU64(9)}},
		{"symbol", safetyField{"zz_future", scSymbol("hello")}},
		{"bytes", fieldEvidence([]byte{1, 2, 3}).retitled("zz_future")},
		{"bool", safetyField{"zz_future", scVal{typ: scvBool, data: appendU32(nil, 1)}}},
		{"void", safetyField{"zz_future", scVal{typ: scvVoid}}},
	}

	want4 := Safety{
		Severity:     2,
		Flags:        6,
		EvidenceHash: hex.EncodeToString(testEvidence),
		AttestedAt:   1700000000,
	}
	want5 := want4
	want5.PreimageVersion = 3

	type tc struct {
		name   string
		fields []safetyField
		want   Safety
	}
	cases := []tc{
		{"four fields", base(), want4},
		{"five fields", append(base(), fieldPreimage(3)), want5},
	}
	for _, u := range unknowns {
		for pos := 0; pos <= len(base()); pos++ {
			fs := append([]safetyField{}, base()[:pos]...)
			fs = append(fs, u.f)
			fs = append(fs, base()[pos:]...)
			cases = append(cases, tc{"unknown " + u.name + " in four-field at " + string(rune('0'+pos)), fs, want4})

			five := append(base(), fieldPreimage(3))
			fs5 := append([]safetyField{}, five[:pos]...)
			fs5 = append(fs5, u.f)
			fs5 = append(fs5, five[pos:]...)
			cases = append(cases, tc{"unknown " + u.name + " in five-field at " + string(rune('0'+pos)), fs5, want5})
		}
		// Unknown key in the last position of a five-field map.
		five := append(append(base(), fieldPreimage(3)), u.f)
		cases = append(cases, tc{"unknown " + u.name + " last of five", five, want5})
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, err := parseSafetyOption(rawResult(encodeSafetyMap(c.fields...)))
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			if *got != c.want {
				t.Fatalf("got %+v, want %+v", *got, c.want)
			}
		})
	}
}

func (f safetyField) retitled(name string) safetyField { return safetyField{name, f.val} }

func TestParseSafety_UnknownKeyDoesNotShadowOffset(t *testing.T) {
	// Regression: the unknown-key branch used to declare a new offset, so the
	// next key was read from the middle of the skipped value and failed with
	// "expected symbol key, got type 4".
	xdr := encodeSafetyMap(
		fieldAttested(5),
		safetyField{"extra", scU64(77)},
		fieldSeverity(1),
	)
	got, err := parseSafetyOption(rawResult(xdr))
	if err != nil {
		t.Fatalf("decode: %v", err)
	}
	if got.AttestedAt != 5 || got.Severity != 1 {
		t.Fatalf("got %+v", *got)
	}
}

func TestParseSafety_Malformed(t *testing.T) {
	cases := map[string][]byte{
		"preimage_version wrong type": encodeSafetyMap(safetyField{"preimage_version", scU64(1)}),
		"preimage_version truncated":  encodeSafetyMap(fieldPreimage(1))[:len(encodeSafetyMap(fieldPreimage(1)))-2],
		"unknown value truncated":     encodeSafetyMap(safetyField{"zz", scU64(1)})[:len(encodeSafetyMap(safetyField{"zz", scU64(1)}))-4],
		"unknown unsupported type":    encodeSafetyMap(safetyField{"zz", scVal{typ: scvMap}}),
		"unknown bytes length lies": encodeSafetyMap(safetyField{"zz", scVal{
			typ: scvBytes, data: appendU32(nil, 1<<30),
		}}),
	}
	for name, xdr := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := parseSafetyOption(rawResult(xdr))
			if !errors.Is(err, ErrDecode) {
				t.Fatalf("expected ErrDecode, got %v (safety %v)", err, got)
			}
			if got != nil {
				t.Fatal("expected nil safety on error")
			}
		})
	}
}
