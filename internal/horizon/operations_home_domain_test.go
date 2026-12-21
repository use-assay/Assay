// Recorded from https://horizon-testnet.stellar.org on 2026-12-18 (_links
// trimmed): a throwaway account GAAXVGQJ… submitted set_options setting
// home_domain to example.org (operation 27083067336175617), then clearing it
// (27083071631147009). The second record carries no home_domain field at
// all; only its account_home_domain_updated effect shows the empty value.
package horizon_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/use-assay/assay/internal/horizon"
)

const (
	probeAccount = "GAAXVGQJJQK536WPRDTWVVHIN767ONUEFFIGVCSYH4D6QKBGURAF2UPJ"

	recordedSetOptionsPage = `{"_embedded":{"records":[
{"id":"27083067336175617","paging_token":"27083067336175617","transaction_successful":true,"source_account":"` + probeAccount + `","type":"set_options","type_i":5,"created_at":"2026-12-18T00:08:15Z","transaction_hash":"d54740b2b48a0a81e250f73df9807f845cc570f367920e13f71d1ae76a1cc2b4","home_domain":"example.org"},
{"id":"27083071631147009","paging_token":"27083071631147009","transaction_successful":true,"source_account":"` + probeAccount + `","type":"set_options","type_i":5,"created_at":"2026-12-18T00:08:20Z","transaction_hash":"c12bb9a983f29970808a428a0ea40a7d46daf594b70f625337a32aa50df6421a"}
]}}`

	recordedClearEffects = `{"_embedded":{"records":[
{"id":"0027083071631147009-0000000001","paging_token":"27083071631147009-1","account":"` + probeAccount + `","type":"account_home_domain_updated","type_i":5,"created_at":"2026-12-18T00:08:20Z","home_domain":""}
]}}`
)

func TestOperationsDecodesHomeDomainPresence(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/accounts/"+probeAccount+"/operations" {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write([]byte(recordedSetOptionsPage))
	}))
	t.Cleanup(srv.Close)

	ops, err := horizon.New(srv.URL).Operations(context.Background(), probeAccount, "", horizon.Ascending, 200)
	if err != nil {
		t.Fatal(err)
	}
	if len(ops) != 2 {
		t.Fatalf("got %d operations, want 2", len(ops))
	}
	if ops[0].HomeDomain == nil || *ops[0].HomeDomain != "example.org" {
		t.Errorf("set: HomeDomain = %v, want example.org", ops[0].HomeDomain)
	}
	if ops[1].HomeDomain != nil {
		t.Errorf("clear: HomeDomain = %q, want nil (Horizon omits the field)", *ops[1].HomeDomain)
	}
}

func TestOperationEffectsDecodesClearedHomeDomain(t *testing.T) {
	var gotPath, gotLimit string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" {
			_, _ = w.Write([]byte(`{}`))
			return
		}
		gotPath, gotLimit = r.URL.Path, r.URL.Query().Get("limit")
		_, _ = w.Write([]byte(recordedClearEffects))
	}))
	t.Cleanup(srv.Close)

	effects, err := horizon.New(srv.URL).OperationEffects(context.Background(), "27083071631147009")
	if err != nil {
		t.Fatal(err)
	}
	if gotPath != "/operations/27083071631147009/effects" || gotLimit != "200" {
		t.Errorf("requested %s?limit=%s, want /operations/27083071631147009/effects?limit=200", gotPath, gotLimit)
	}
	if len(effects) != 1 {
		t.Fatalf("got %d effects, want 1", len(effects))
	}
	e := effects[0]
	if e.Type != "account_home_domain_updated" || e.Account != probeAccount || e.HomeDomain == nil || *e.HomeDomain != "" {
		t.Errorf("effect = %+v, want account_home_domain_updated on %s with an empty home_domain", e, probeAccount)
	}
}
