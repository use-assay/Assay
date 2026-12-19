package mechanics_test

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/mechanics"
)

func TestReportPresentsDistributionFromRecordedFixture(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "xrp-clear-unlocked", "asset.json"))
	if err != nil {
		t.Fatalf("read recorded fixture: %v", err)
	}
	var stat horizon.AssetStat
	if err := json.Unmarshal(raw, &stat); err != nil {
		t.Fatalf("decode AssetStat: %v", err)
	}

	acctRaw, err := os.ReadFile(filepath.Join("testdata", "xrp-clear-unlocked", "account.json"))
	if err != nil {
		t.Fatalf("read recorded account fixture: %v", err)
	}
	var issuer horizon.Account
	if err := json.Unmarshal(acctRaw, &issuer); err != nil {
		t.Fatalf("decode Account: %v", err)
	}

	sub := &mechanics.Subject{
		Asset:   mechanics.Asset{Code: stat.AssetCode, Issuer: stat.AssetIssuer},
		Stat:    &stat,
		Issuer:  &issuer,
		Network: horizon.PublicNet,
	}

	rep, err := mechanics.NewEngine().Run(context.Background(), sub)
	if err != nil {
		t.Fatalf("Engine.Run: %v", err)
	}
	if rep.Distribution == nil {
		t.Fatal("Report.Distribution is nil, want populated distribution")
	}
	if rep.Distribution.Accounts.Authorized != 57114 ||
		rep.Distribution.Accounts.AuthorizedToMaintainLiabilities != 0 ||
		rep.Distribution.Accounts.Unauthorized != 4 ||
		rep.Distribution.Accounts.Restricted != 4 {
		t.Errorf("Distribution.Accounts = %+v, want {Authorized:57114 AuthorizedToMaintainLiabilities:0 Unauthorized:4 Restricted:4}",
			rep.Distribution.Accounts)
	}
	if rep.Distribution.Balances.Authorized != "102169958.4186145" ||
		rep.Distribution.Balances.AuthorizedToMaintainLiabilities != "0.0000000" ||
		rep.Distribution.Balances.Unauthorized != "185203.6909624" {
		t.Errorf("Distribution.Balances = %+v, want recorded balances", rep.Distribution.Balances)
	}
}
