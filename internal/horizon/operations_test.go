package horizon

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestOperationsDecodesPowerFields covers the fields the issuer watcher reads
// to report clawback and freeze (issue #617), on Horizon's record shapes for
// each of the four operation types.
func TestOperationsDecodesPowerFields(t *testing.T) {
	const (
		issuer  = "GA22QHSHQEHDJS2ZOINSC77XPPQ24G5EFRJGVEIZLKC5FAW3PQ5XNSDQ"
		trustor = "GB7TAYRUZGE6TVT7NHP5SMIZRNQA6PLM423EYISAOAP3MKYIQMVYP2JO"
	)
	body := `{"_embedded":{"records":[
		{"id":"1","paging_token":"1","type":"clawback","transaction_successful":true,"source_account":"` + issuer + `",
		 "asset_type":"credit_alphanum4","asset_code":"BRK","asset_issuer":"` + issuer + `","from":"` + trustor + `","amount":"12.5000000"},
		{"id":"2","paging_token":"2","type":"clawback_claimable_balance","transaction_successful":true,"source_account":"` + issuer + `",
		 "balance_id":"00000000abcdef"},
		{"id":"3","paging_token":"3","type":"set_trust_line_flags","transaction_successful":true,"source_account":"` + issuer + `",
		 "asset_type":"credit_alphanum4","asset_code":"BRK","asset_issuer":"` + issuer + `","trustor":"` + trustor + `",
		 "clear_flags":[1],"clear_flags_s":["authorized"],"set_flags":[2],"set_flags_s":["authorized_to_maintain_liabilites"]},
		{"id":"4","paging_token":"4","type":"allow_trust","transaction_successful":true,"source_account":"` + issuer + `",
		 "asset_type":"credit_alphanum4","asset_code":"BRK","asset_issuer":"` + issuer + `","trustee":"` + issuer + `","trustor":"` + trustor + `",
		 "authorize":false,"authorize_to_maintain_liabilities":true},
		{"id":"5","paging_token":"5","type":"payment","transaction_successful":true,"source_account":"` + issuer + `"}
	]}}`
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)

	ops, err := New(srv.URL).Operations(context.Background(), issuer, "", Ascending, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(ops) != 5 {
		t.Fatalf("decoded %d operations, want 5", len(ops))
	}

	cb := ops[0]
	if cb.AssetCode != "BRK" || cb.AssetIssuer != issuer || cb.AssetType != "credit_alphanum4" || cb.From != trustor || cb.Amount != "12.5000000" {
		t.Errorf("clawback decoded as %+v", cb)
	}
	if ops[1].BalanceID != "00000000abcdef" {
		t.Errorf("clawback_claimable_balance balance_id = %q", ops[1].BalanceID)
	}
	stf := ops[2]
	if stf.Trustor != trustor || len(stf.ClearFlags) != 1 || stf.ClearFlags[0] != 1 || len(stf.SetFlags) != 1 || stf.SetFlags[0] != 2 {
		t.Errorf("set_trust_line_flags decoded as %+v", stf)
	}
	at := ops[3]
	if at.Trustor != trustor || at.Authorize == nil || *at.Authorize || at.AuthorizeToMaintainLiabilities == nil || !*at.AuthorizeToMaintainLiabilities {
		t.Errorf("allow_trust decoded as %+v", at)
	}
	// Fields a record does not carry stay absent: an allow_trust-less record
	// must never read as authorize=false.
	if p := ops[4]; p.Authorize != nil || p.AuthorizeToMaintainLiabilities != nil || p.Trustor != "" || p.Amount != "" {
		t.Errorf("payment decoded power fields: %+v", p)
	}
}
