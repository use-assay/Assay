package differential

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

// sacFixture is testdata/sac-balance-testnet.json: a live testnet
// getLedgerEntries answer for one contract's balance of testnet USDC.
type sacFixture struct {
	SAC      string          `json:"sac"`
	Holder   string          `json:"holder"`
	Response json.RawMessage `json:"response"`
	parsed   struct {
		Result struct {
			Entries []struct {
				Key string `json:"key"`
				XDR string `json:"xdr"`
			} `json:"entries"`
		} `json:"result"`
	}
}

func loadSACFixture(t *testing.T) *sacFixture {
	t.Helper()
	raw, err := os.ReadFile("testdata/sac-balance-testnet.json")
	if err != nil {
		t.Fatal(err)
	}
	var f sacFixture
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(f.Response, &f.parsed); err != nil {
		t.Fatal(err)
	}
	return &f
}

func (f *sacFixture) entryXDR(t *testing.T) []byte {
	t.Helper()
	b, err := base64.StdEncoding.DecodeString(f.parsed.Result.Entries[0].XDR)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// The key built here is the key the live RPC echoed: the encoding was checked
// against the network, not only against itself.
func TestLedgerKeyForSACBalanceMatchesTestnet(t *testing.T) {
	f := loadSACFixture(t)
	key, err := LedgerKeyForSACBalance(f.SAC, f.Holder)
	if err != nil {
		t.Fatal(err)
	}
	if want := f.parsed.Result.Entries[0].Key; key != want {
		t.Fatalf("key = %s\nwant %s (as echoed by testnet RPC)", key, want)
	}
}

func TestParseSACBalanceTestnetFixture(t *testing.T) {
	f := loadSACFixture(t)
	bal, err := ParseSACBalance(f.entryXDR(t), f.SAC, f.Holder)
	if err != nil {
		t.Fatal(err)
	}
	want := SACBalance{Amount: "1766342.9174802", Authorized: true, Clawback: false}
	if bal != want {
		t.Fatalf("balance = %+v, want %+v", bal, want)
	}
}

// boolOffset finds the byte offset of the value of the named bool field in a
// balance entry: the symbol, its padding, then the SCV_BOOL discriminant.
func boolOffset(t *testing.T, entry []byte, name string) int {
	t.Helper()
	sym := binary.BigEndian.AppendUint32(nil, uint32(len(name)))
	sym = append(sym, name...)
	i := bytes.Index(entry, sym)
	if i < 0 {
		t.Fatalf("field %q not in entry", name)
	}
	i += len(sym) + (4-len(name)%4)%4 + 4
	return i + 3 // the low byte of the u32
}

// The live fixture is authorized with clawback off. The other three
// combinations are derived from it by flipping the two bool bytes, so every
// branch is read from the real layout.
func TestParseSACBalanceFlagCombinations(t *testing.T) {
	f := loadSACFixture(t)
	for _, tc := range []struct{ authorized, clawback bool }{
		{true, false}, {true, true}, {false, false}, {false, true},
	} {
		entry := append([]byte(nil), f.entryXDR(t)...)
		entry[boolOffset(t, entry, "authorized")] = b2u(tc.authorized)
		entry[boolOffset(t, entry, "clawback")] = b2u(tc.clawback)
		bal, err := ParseSACBalance(entry, f.SAC, f.Holder)
		if err != nil {
			t.Fatalf("%+v: %v", tc, err)
		}
		if bal.Authorized != tc.authorized || bal.Clawback != tc.clawback {
			t.Errorf("%+v: parsed authorized=%v clawback=%v", tc, bal.Authorized, bal.Clawback)
		}
	}
}

func b2u(b bool) byte {
	if b {
		return 1
	}
	return 0
}

func TestParseSACBalanceRefuses(t *testing.T) {
	f := loadSACFixture(t)
	entry := f.entryXDR(t)
	const otherContract = "CCTMX3VNNGZVIOVJKZZVP3NJXCVW4CYUHTQWUOAF5Z25ISSJL7DCNVAT"

	t.Run("entry keyed on another holder", func(t *testing.T) {
		if _, err := ParseSACBalance(entry, f.SAC, otherContract); !errors.Is(err, ErrNotSACBalance) {
			t.Fatalf("err = %v, want ErrNotSACBalance", err)
		}
	})
	t.Run("entry keyed on another SAC", func(t *testing.T) {
		if _, err := ParseSACBalance(entry, otherContract, f.Holder); !errors.Is(err, ErrNotSACBalance) {
			t.Fatalf("err = %v, want ErrNotSACBalance", err)
		}
	})
	t.Run("not a contract data entry", func(t *testing.T) {
		bad := append([]byte(nil), entry...)
		bad[3] = 0 // ACCOUNT
		if _, err := ParseSACBalance(bad, f.SAC, f.Holder); !errors.Is(err, ErrNotSACBalance) {
			t.Fatalf("err = %v, want ErrNotSACBalance", err)
		}
	})
	t.Run("bool out of range", func(t *testing.T) {
		bad := append([]byte(nil), entry...)
		bad[boolOffset(t, bad, "clawback")] = 2
		if _, err := ParseSACBalance(bad, f.SAC, f.Holder); !errors.Is(err, ErrNotSACBalance) {
			t.Fatalf("err = %v, want ErrNotSACBalance", err)
		}
	})
	t.Run("trailing bytes", func(t *testing.T) {
		bad := append(append([]byte(nil), entry...), 0, 0, 0, 0)
		if _, err := ParseSACBalance(bad, f.SAC, f.Holder); !errors.Is(err, ErrNotSACBalance) {
			t.Fatalf("err = %v, want ErrNotSACBalance", err)
		}
	})
	t.Run("truncated at every length", func(t *testing.T) {
		for n := 0; n < len(entry); n++ {
			_, err := ParseSACBalance(entry[:n], f.SAC, f.Holder)
			if err == nil {
				t.Fatalf("parsed a %d-byte prefix of a %d-byte entry", n, len(entry))
			}
		}
	})
	t.Run("holder is an account, not a contract", func(t *testing.T) {
		if _, err := LedgerKeyForSACBalance(f.SAC, clearIssuerStrKey); !errors.Is(err, ErrBadContractID) {
			t.Fatalf("err = %v, want ErrBadContractID", err)
		}
	})
}

func TestFormatStroops(t *testing.T) {
	for _, tc := range []struct {
		hi   int64
		lo   uint64
		want string
	}{
		{0, 0, "0.0000000"},
		{0, 1, "0.0000001"},
		{0, 10_000_000, "1.0000000"},
		{0, 17663429174802, "1766342.9174802"},
		{-1, ^uint64(0), "-0.0000001"},
		{1, 0, "1844674407370.9551616"},
	} {
		if got := formatStroops(tc.hi, tc.lo); got != tc.want {
			t.Errorf("formatStroops(%d, %d) = %s, want %s", tc.hi, tc.lo, got, tc.want)
		}
	}
}

func TestClientSACBalance(t *testing.T) {
	f := loadSACFixture(t)
	serve := func(body string) *Client {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(body))
		}))
		t.Cleanup(srv.Close)
		return New(srv.URL)
	}
	ctx := context.Background()

	t.Run("entry present", func(t *testing.T) {
		bal, err := serve(string(f.Response)).SACBalance(ctx, f.SAC, f.Holder)
		if err != nil {
			t.Fatal(err)
		}
		want := SACBalance{Amount: "1766342.9174802", Authorized: true, LatestLedger: 6305229, LiveUntilLedger: 6816931}
		if bal != want {
			t.Fatalf("balance = %+v, want %+v", bal, want)
		}
	})
	t.Run("no entry", func(t *testing.T) {
		_, err := serve(`{"jsonrpc":"2.0","id":1,"result":{"entries":[],"latestLedger":6305229}}`).SACBalance(ctx, f.SAC, f.Holder)
		if !errors.Is(err, ErrEntryAbsent) {
			t.Fatalf("err = %v, want ErrEntryAbsent", err)
		}
	})
	t.Run("rpc error", func(t *testing.T) {
		_, err := serve(`{"jsonrpc":"2.0","id":1,"error":{"code":-32602,"message":"bad key"}}`).SACBalance(ctx, f.SAC, f.Holder)
		if !errors.Is(err, ErrRPC) {
			t.Fatalf("err = %v, want ErrRPC", err)
		}
	})
	t.Run("answer for a different key", func(t *testing.T) {
		_, err := serve(string(f.Response)).SACBalance(ctx, f.SAC, "CCTMX3VNNGZVIOVJKZZVP3NJXCVW4CYUHTQWUOAF5Z25ISSJL7DCNVAT")
		if !errors.Is(err, ErrRPC) {
			t.Fatalf("err = %v, want ErrRPC (key not echoed)", err)
		}
	})
}
