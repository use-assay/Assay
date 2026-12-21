package scan_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"

	"github.com/use-assay/assay/internal/differential"
	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/mechanics"
	"github.com/use-assay/assay/internal/sac"
	"github.com/use-assay/assay/internal/scan"
)

// These tests cover issue #619: a Soroban contract (C…) holder is answered
// from its balance entry in the asset's SAC, read over Stellar RPC.

// contractHolder is a testnet contract that holds testnet USDC; its live
// balance entry is the fixture in internal/differential/testdata.
const contractHolder = "CAYBMZYJCOMMOHOGOGBK7ANIKF3JPZAL4D7SWAPVPHC4WBMOUT5DJN5B"

// liveSACBalanceValue returns the value part (the balance map) of the live
// testnet entry, so a test can rebuild the entry under another SAC address
// while keeping the real encoding of its fields.
func liveSACBalanceValue(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile("../differential/testdata/sac-balance-testnet.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		SAC      string `json:"sac"`
		Holder   string `json:"holder"`
		Response struct {
			Result struct {
				Entries []struct {
					XDR string `json:"xdr"`
				} `json:"entries"`
			} `json:"result"`
		} `json:"response"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	entry, err := base64.StdEncoding.DecodeString(f.Response.Result.Entries[0].XDR)
	if err != nil {
		t.Fatal(err)
	}
	key := ledgerKey(t, f.SAC, f.Holder)
	// entry = type(4) ext(4) keyBody value; key = type(4) keyBody.
	return entry[8+len(key)-4:]
}

func ledgerKey(t *testing.T, sacAddr, holder string) []byte {
	t.Helper()
	k, err := differential.LedgerKeyForSACBalance(sacAddr, holder)
	if err != nil {
		t.Fatal(err)
	}
	b, err := base64.StdEncoding.DecodeString(k)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// sacBalanceEntry builds holder's entry in sacAddr with the live value, and
// the bool fields set as asked.
func sacBalanceEntry(t *testing.T, sacAddr, holder string, authorized, clawback bool) []byte {
	t.Helper()
	key := ledgerKey(t, sacAddr, holder)
	value := append([]byte(nil), liveSACBalanceValue(t)...)
	// The value is map(4) present(4) n(4), then amount (symbol 4+4+8, i128
	// 4+16), authorized (symbol 4+4+12, bool 4+4), clawback (symbol 4+4+8,
	// bool 4+4) — the layout of the live entry.
	authOff := 12 + (8 + 8 + 4 + 16) + (8 + 12 + 4) + 3
	clawOff := authOff + 1 + (8 + 8 + 4) + 3
	value[authOff] = b2u(authorized)
	value[clawOff] = b2u(clawback)
	entry := append([]byte(nil), key[:4]...)
	entry = append(entry, 0, 0, 0, 0) // ExtensionPoint
	entry = append(entry, key[4:]...)
	return append(entry, value...)
}

func b2u(b bool) byte {
	if b {
		return 1
	}
	return 0
}

// sacRPC answers getNetwork with network and getLedgerEntries with entry for
// key (and no entry for any other key). A nil entry answers every key with no
// entry.
func sacRPC(t *testing.T, network string, key, entry []byte) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string `json:"method"`
			Params struct {
				Keys []string `json:"keys"`
			} `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch req.Method {
		case "getNetwork":
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]string{"passphrase": network}})
		case "getLedgerEntries":
			entries := []map[string]any{}
			want := base64.StdEncoding.EncodeToString(key)
			for _, k := range req.Params.Keys {
				if entry != nil && k == want {
					entries = append(entries, map[string]any{
						"key": k, "xdr": base64.StdEncoding.EncodeToString(entry),
						"lastModifiedLedgerSeq": 6304071, "liveUntilLedgerSeq": 6816931,
					})
				}
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"jsonrpc": "2.0", "id": 1, "result": map[string]any{"entries": entries, "latestLedger": 6305229}})
		default:
			t.Errorf("unexpected RPC method %q", req.Method)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// contractHolderScanner is the stub scanner (pubnet USDC) with RPC wired to
// a stub serving holder's balance entry in USDC's pubnet SAC.
func contractHolderScanner(t *testing.T, rpcNetwork string, present, authorized, clawback bool) (*scan.Scanner, string, *httptest.Server) {
	t.Helper()
	sc := newStubScanner(t, stubConfig{homeDomain: scanHomeDom})
	sacAddr, err := sac.Address("USDC", scanIssuer, string(horizon.PublicNet))
	if err != nil {
		t.Fatal(err)
	}
	var entry []byte
	if present {
		entry = sacBalanceEntry(t, sacAddr, contractHolder, authorized, clawback)
	}
	srv := sacRPC(t, rpcNetwork, ledgerKey(t, sacAddr, contractHolder), entry)
	sc.RPCURL = srv.URL
	sc.RPC = srv.Client()
	return sc, sacAddr, srv
}

func TestValidateHolderAcceptsContract(t *testing.T) {
	if err := scan.ValidateHolder(contractHolder); err != nil {
		t.Fatalf("ValidateHolder(C…) = %v, want nil", err)
	}
	if !scan.IsContractHolder(contractHolder) {
		t.Fatal("IsContractHolder(C…) = false")
	}
	if scan.IsContractHolder(holderIssuer) {
		t.Fatal("IsContractHolder(G…) = true")
	}
	// A C… address whose checksum no longer matches is refused, not read.
	corrupt := contractHolder[:len(contractHolder)-1] + "A"
	if err := scan.ValidateHolder(corrupt); !errors.Is(err, scan.ErrBadHolder) {
		t.Fatalf("ValidateHolder(corrupt C…) = %v, want ErrBadHolder", err)
	}
	// ParseHolder still refuses a contract: its callers read Horizon
	// trustlines (the exposure listing), which a contract does not have.
	if _, _, _, err := scan.ParseHolder(contractHolder); !errors.Is(err, scan.ErrBadHolder) {
		t.Fatalf("ParseHolder(C…) = %v, want ErrBadHolder", err)
	}
}

func TestSubjectWithContractHolder(t *testing.T) {
	ctx := context.Background()
	asset := mustParse(t, "USDC-"+scanIssuer)

	t.Run("balance entry read", func(t *testing.T) {
		sc, sacAddr, srv := contractHolderScanner(t, string(horizon.PublicNet), true, false, true)
		sub, err := sc.SubjectWithHolder(ctx, asset, contractHolder)
		if err != nil {
			t.Fatal(err)
		}
		if !sub.HolderContract || sub.Holder != contractHolder || sub.HolderSAC != sacAddr || sub.HolderSourceURL != srv.URL {
			t.Fatalf("holder state = contract %v holder %q sac %q url %q", sub.HolderContract, sub.Holder, sub.HolderSAC, sub.HolderSourceURL)
		}
		if sub.HolderTrustlineErr != "" {
			t.Fatalf("HolderTrustlineErr = %q", sub.HolderTrustlineErr)
		}
		tl := sub.HolderTrustline
		if tl == nil || tl.IsAuthorized || !tl.IsClawbackEnabled || tl.IsAuthorizedToMaintainLiabilities {
			t.Fatalf("balance entry = %+v, want authorized=false clawback=true", tl)
		}
		if sub.HolderFetchedAt.IsZero() || sub.HolderLedger != 6305229 {
			t.Fatalf("fetched at %v, ledger %d", sub.HolderFetchedAt, sub.HolderLedger)
		}
	})

	t.Run("no balance entry is an answer", func(t *testing.T) {
		sc, _, _ := contractHolderScanner(t, string(horizon.PublicNet), false, false, false)
		sub, err := sc.SubjectWithHolder(ctx, asset, contractHolder)
		if err != nil {
			t.Fatal(err)
		}
		if sub.HolderTrustline != nil || sub.HolderTrustlineErr != "" || sub.HolderFetchedAt.IsZero() {
			t.Fatalf("absent entry: trustline %+v err %q fetched %v", sub.HolderTrustline, sub.HolderTrustlineErr, sub.HolderFetchedAt)
		}
	})

	t.Run("rpc on another network is refused, not read as no balance", func(t *testing.T) {
		sc, _, _ := contractHolderScanner(t, string(horizon.TestNet), true, true, false)
		sub, err := sc.SubjectWithHolder(ctx, asset, contractHolder)
		if err != nil {
			t.Fatal(err)
		}
		if sub.HolderTrustlineErr == "" || sub.HolderAttemptedAt.IsZero() || sub.HolderTrustline != nil {
			t.Fatalf("network mismatch: err %q attempted %v trustline %+v", sub.HolderTrustlineErr, sub.HolderAttemptedAt, sub.HolderTrustline)
		}
	})
}

// The contract holder's finding is reported with RPC attribution, and the
// report's severity is the one the same scan has with no holder at all.
func TestScanWithContractHolderLeavesSeverityUnchanged(t *testing.T) {
	ctx := context.Background()
	asset := mustParse(t, "USDC-"+scanIssuer)
	sc, sacAddr, srv := contractHolderScanner(t, string(horizon.PublicNet), true, true, true)

	plain, err := sc.Scan(ctx, asset)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := sc.ScanWithHolder(ctx, asset, contractHolder)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Severity != plain.Severity || rep.Base != plain.Base {
		t.Fatalf("severity with contract holder = %v/%v, without = %v/%v", rep.Severity, rep.Base, plain.Severity, plain.Base)
	}

	var f *mechanics.Finding
	for i := range rep.Findings {
		if rep.Findings[i].Check == "trustline" {
			f = &rep.Findings[i]
		}
	}
	if f == nil {
		t.Fatal("no trustline finding for a contract holder")
	}
	if f.Undetermined || len(f.Evidence) != 1 {
		t.Fatalf("finding undetermined=%v evidence=%d", f.Undetermined, len(f.Evidence))
	}
	ev := f.Evidence[0]
	if ev.Source != "soroban-rpc/sac-balance" || ev.URL != srv.URL {
		t.Errorf("evidence source %q url %q", ev.Source, ev.URL)
	}
	want := "SAC " + sacAddr + " balance entry for contract " + contractHolder + " (USDC-" + scanIssuer + "): clawback=true authorized=true"
	if ev.Claim != want {
		t.Errorf("claim = %q\nwant %q", ev.Claim, want)
	}
}
