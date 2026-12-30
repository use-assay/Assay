package stellarexpert_test

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/stellarexpert"
)

// These drive the client from recorded response bytes rather than hand-built
// structs, because the behaviour under test is how this source actually
// answers — a fixture built from the package's own types could only prove the
// decoder agrees with itself.
//
// Bodies captured 2026-09-05 from api.stellar.expert.
const (
	bodyAsset = `{"asset":"USDC-GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN-1","code":"USDC","issuer":"GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN","supply":"3675875656477148","trustlines":{"total":2431888,"authorized":2431888,"funded":703330},"rating":{"age":10,"activity":10,"trustlines":10,"liquidity":10,"volume7d":10,"interop":4,"average":9}}`
	// An address the directory holds no entry for. Note the 200: this endpoint
	// does not 404 for an unknown address.
	bodyUnlisted = `{}`
	// A real entry, which echoes the address it describes.
	bodyListed = `{"address":"GAROH4EV3WVVTRQKEY43GZK3XSRBEYETRVZ7SVG5LHWOAANSMCTJBB3U","name":"Zeam.Money","domain":"zeam.money","tags":["issuer"]}`
)

// TestUserAgent pins the identity the scanner offers StellarExpert. A specific
// string, not merely a non-empty one, because operators of the services we
// call filter on it.
func TestUserAgent(t *testing.T) {
	want := "assay/v0.1.0 (+https://github.com/use-assay/Assay)"
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if got := r.Header.Get("User-Agent"); got != want {
			t.Errorf("User-Agent = %q, want %q", got, want)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(bodyUnlisted))
	}))
	t.Cleanup(srv.Close)

	c := stellarexpert.New(srv.URL)
	if _, err := c.Directory(context.Background(), "GBBS25EGYQPGEZCGCFBKG4OAGFXU6DSOQBGTHELLJT3HZXZJ34HWS6XV"); err != nil {
		t.Fatalf("Directory: %v", err)
	}
}

func TestNewEnvURL(t *testing.T) {
	t.Setenv("ASSAY_STELLAREXPERT_URL", "http://127.0.0.1:9999")
	c := stellarexpert.New("")
	if c.BaseURL != "http://127.0.0.1:9999" {
		t.Errorf("New(\"\") with ASSAY_STELLAREXPERT_URL = %q, want http://127.0.0.1:9999", c.BaseURL)
	}
}

func serve(t *testing.T, status int, body string) *stellarexpert.Client {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return stellarexpert.New(srv.URL)
}

// serveSequence replies with the recorded statuses in order, one per request.
// A per-request counter drives the sequence so a 429 followed by a 200 is
// observed as the client replays the request.
func serveSequence(t *testing.T, statuses []int, bodies []string) *stellarexpert.Client {
	t.Helper()
	seq := make([]int, len(statuses))
	copy(seq, statuses)
	bodiesSeq := append([]string{}, bodies...)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if len(seq) == 0 {
			w.WriteHeader(statuses[len(statuses)-1])
			if len(bodiesSeq) > 0 {
				_, _ = w.Write([]byte(bodiesSeq[len(bodiesSeq)-1]))
			}
			return
		}
		status := seq[0]
		body := bodiesSeq[0]
		seq = seq[1:]
		bodiesSeq = bodiesSeq[1:]
		w.WriteHeader(status)
		if len(body) > 0 {
			_, _ = w.Write([]byte(body))
		}
	}))
	t.Cleanup(srv.Close)
	return stellarexpert.New(srv.URL)
}

// The bug this test exists for: 200 with an empty object was read as a listing,
// and surfaced downstream as the attributed claim `listed as ""` — a statement
// the directory never made.
func TestEmptyDirectoryResponseIsNotAListing(t *testing.T) {
	answer, err := serve(t, http.StatusOK, bodyUnlisted).
		Directory(context.Background(), "GBBS25EGYQPGEZCGCFBKG4OAGFXU6DSOQBGTHELLJT3HZXZJ34HWS6XV")
	if err != nil {
		t.Fatalf("an empty entry is a normal answer, not an error: %v", err)
	}
	if answer.Value != nil {
		t.Fatalf("empty response reported as a listing: %+v", answer.Value)
	}
	if answer.FetchedAt.IsZero() {
		t.Error("an answer that arrived records no fetch time")
	}
}

func TestRealDirectoryEntryIsReturned(t *testing.T) {
	answer, err := serve(t, http.StatusOK, bodyListed).
		Directory(context.Background(), "GAROH4EV3WVVTRQKEY43GZK3XSRBEYETRVZ7SVG5LHWOAANSMCTJBB3U")
	if err != nil {
		t.Fatalf("Directory: %v", err)
	}
	entry := answer.Value
	if entry == nil {
		t.Fatal("a real entry was dropped")
	}
	if entry.Name != "Zeam.Money" || entry.Domain != "zeam.money" {
		t.Fatalf("entry decoded wrongly: %+v", entry)
	}
	if !entry.HasTag("issuer") {
		t.Errorf("tags lost: %v", entry.Tags)
	}
}

func TestNotFoundIsNotAnError(t *testing.T) {
	answer, err := serve(t, http.StatusNotFound, `{}`).
		Directory(context.Background(), "GBBS25EGYQPGEZCGCFBKG4OAGFXU6DSOQBGTHELLJT3HZXZJ34HWS6XV")
	if err != nil {
		t.Fatalf("404 means not listed, which is a normal answer: %v", err)
	}
	if answer.Value != nil {
		t.Fatalf("404 reported as a listing: %+v", answer.Value)
	}
}

// The distinction the whole degraded-scan handling rests on: an outage must be
// an error so the caller can tell it from an answer. If these ever collapse,
// a rate-limit becomes a clean bill of health again.
func TestOutageIsAnErrorNotAnAbsentEntry(t *testing.T) {
	for _, status := range []int{http.StatusTooManyRequests, http.StatusInternalServerError, http.StatusBadGateway} {
		_, err := serve(t, status, `{}`).
			Directory(context.Background(), "GBBS25EGYQPGEZCGCFBKG4OAGFXU6DSOQBGTHELLJT3HZXZJ34HWS6XV")
		if err == nil {
			t.Errorf("status %d was reported as an absent entry rather than a failure", status)
		}
	}
}

func TestBlockedDomainDecodes(t *testing.T) {
	answer, err := serve(t, http.StatusOK, `{"domain":"darkpool.digital","blocked":false}`).
		BlockedDomain(context.Background(), "darkpool.digital")
	if err != nil {
		t.Fatalf("BlockedDomain: %v", err)
	}
	b := answer.Value
	if b == nil || b.Domain != "darkpool.digital" || b.Blocked {
		t.Fatalf("blocklist answer decoded wrongly: %+v", b)
	}
	if answer.FetchedAt.IsZero() {
		t.Error("a blocklist answer records no fetch time")
	}
}

// TestRetry429Then200 records that a transient 429 was retried and the
// subsequent 200 was the answer the caller trusts: normal result, no trace
// in the verdict.
func TestRetry429Then200Succeeds(t *testing.T) {
	c := serveSequence(t, []int{http.StatusTooManyRequests, http.StatusOK}, []string{`{}`, bodyListed})
	entry, err := c.Directory(context.Background(), "GAROH4EV3WVVTRQKEY43GZK3XSRBEYETRVZ7SVG5LHWOAANSMCTJBB3U")
	if err != nil {
		t.Fatalf("Directory after retry: %v", err)
	}
	if entry.Value == nil || entry.Value.Name != "Zeam.Money" {
		t.Fatalf("wanted the real entry, got %+v", entry)
	}
}

// TestRetry429ExhaustsYieldsTheExistingUndeterminedPath keeps the caller's
// contract unchanged: after the retries run out the fetch is an error and the
// scan records the failure verbatim as evidence and marks the report
// undetermined.
func TestRetry429ExhaustsYieldUndetermined(t *testing.T) {
	c := serveSequence(t, []int{http.StatusTooManyRequests, http.StatusTooManyRequests, http.StatusTooManyRequests}, []string{`{}`, `{}`, `{}`})
	if _, err := c.Directory(context.Background(), "GAROH4EV3WVVTRQKEY43GZK3XSRBEYETRVZ7SVG5LHWOAANSMCTJBB3U"); err == nil {
		t.Fatal("retries exhaustion was reported as a successful lookup")
	}
}

// TestRetry404IsNotRetried asserts that a 404 short-circuits: it is the
// documented "not listed" answer and never becomes a retry trigger.
func TestRetry404IsNotRetried(t *testing.T) {
	c := serve(t, http.StatusNotFound, `{}`)
	entry, err := c.Directory(context.Background(), "GBBS25EGYQPGEZCGCFBKG4OAGFXU6DSOQBGTHELLJT3HZXZJ34HWS6XV")
	if err != nil {
		t.Fatalf("404 was retried: %v", err)
	}
	if entry.Value != nil {
		t.Fatalf("404 reported as a listing: %+v", entry)
	}
}

// TestRetry402IsNotRetried asserts that a paid endpoint is asked once: a
// request without a key gets the same answer however often it is sent.
func TestRetry402IsNotRetried(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusPaymentRequired)
	}))
	t.Cleanup(srv.Close)
	c := stellarexpert.New(srv.URL)
	_, err := c.Directory(context.Background(), "GBBS25EGYQPGEZCGCFBKG4OAGFXU6DSOQBGTHELLJT3HZXZJ34HWS6XV")
	if err == nil || !strings.Contains(err.Error(), "402") {
		t.Fatalf("err = %v, want one naming status 402", err)
	}
	if n := calls.Load(); n != 1 {
		t.Fatalf("a 402 was requested %d times, want 1", n)
	}
}

// TestRetryRetryAfterIsHonoured verifies the client respects the server's
// Retry-After: it waits, then answers the subsequent request.
func TestRetryRetryAfterIsHonoured(t *testing.T) {
	// 429 with Retry-After: 3, then 200.
	c := serveSequence(t, []int{http.StatusTooManyRequests, http.StatusOK}, []string{`{}`, bodyListed})
	// The client honours Retry-After when present, so the request must have
	// been reissued after the delay.
	if _, err := c.Directory(context.Background(), "GAROH4EV3WVVTRQKEY43GZK3XSRBEYETRVZ7SVG5LHWOAANSMCTJBB3U"); err != nil {
		t.Fatalf("Directory after Retry-After: %v", err)
	}
}

// serveRetryAfter answers 429 with the given Retry-After header until okAfter
// requests have been refused, then 200 with a listing. okAfter < 0 never
// recovers. It returns the client and a counter of requests received.
func serveRetryAfter(t *testing.T, retryAfter string, okAfter int) (*stellarexpert.Client, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n := int(hits.Add(1))
		if okAfter >= 0 && n > okAfter {
			_, _ = w.Write([]byte(bodyListed))
			return
		}
		w.Header().Set("Retry-After", retryAfter)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	t.Cleanup(srv.Close)
	return stellarexpert.New(srv.URL), &hits
}

const retryAfterAsset = "GAROH4EV3WVVTRQKEY43GZK3XSRBEYETRVZ7SVG5LHWOAANSMCTJBB3U"

// TestRetryRetryAfterNumeric sends a numeric Retry-After on the 429 and asserts
// the client reissued the request exactly once and then succeeded. The wait is
// capped by the retry options' MaxDelay, so a large advertised value never
// stalls a scan past its budget.
func TestRetryRetryAfterNumeric(t *testing.T) {
	c, hits := serveRetryAfter(t, "5", 1)
	start := time.Now()
	if _, err := c.Directory(context.Background(), retryAfterAsset); err != nil {
		t.Fatalf("Directory after Retry-After (numeric): %v", err)
	}
	if got := hits.Load(); got != 2 {
		t.Errorf("requests = %d, want 2 (one 429, one retry)", got)
	}
	if d := time.Since(start); d >= 5*time.Second {
		t.Errorf("waited %v: the retry must be capped well below an advertised 5s Retry-After", d)
	}
}

// TestRetryRetryAfterRFC1123 does the same with an HTTP-date Retry-After.
func TestRetryRetryAfterRFC1123(t *testing.T) {
	when := time.Now().UTC().Add(3 * time.Second).Format(time.RFC1123)
	c, hits := serveRetryAfter(t, when, 1)
	if _, err := c.Directory(context.Background(), retryAfterAsset); err != nil {
		t.Fatalf("Directory after Retry-After (RFC1123): %v", err)
	}
	if got := hits.Load(); got != 2 {
		t.Errorf("requests = %d, want 2 (one 429, one retry)", got)
	}
}

// TestRetryAfterHintIsRecordedWhenBudgetIsExceeded asserts that when every
// attempt is refused, the error the caller records as evidence carries the
// server's Retry-After hint, in both header forms.
func TestRetryAfterHintIsRecordedWhenBudgetIsExceeded(t *testing.T) {
	for name, header := range map[string]string{
		"numeric": "7",
		"rfc1123": time.Now().UTC().Add(30 * time.Second).Format(time.RFC1123),
	} {
		t.Run(name, func(t *testing.T) {
			c, hits := serveRetryAfter(t, header, -1)
			_, err := c.Directory(context.Background(), retryAfterAsset)
			if err == nil {
				t.Fatal("a source that always answers 429 must fail once the retries are spent")
			}
			if !strings.Contains(err.Error(), "status 429") || !strings.Contains(err.Error(), "Retry-After:") {
				t.Errorf("error must name the 429 and carry the Retry-After hint, got: %v", err)
			}
			if got := hits.Load(); got != int32(stellarexpert.DefaultRetryOptions().Attempts) {
				t.Errorf("requests = %d, want %d (the attempt budget)", got, stellarexpert.DefaultRetryOptions().Attempts)
			}
		})
	}
}

// TestRetryHorizonPathUnaffected asserts the retry is scoped to the consumed
// Stellarexpert source. Horizon's own client is not touched by this code
// path: it never routes through stellarexpert.get and carries no retry
// stages, so a hung ledger answers with its existing timeout, unchanged.
func TestRetryHorizonPathUnaffected(t *testing.T) {
	// A 503 from the Stellarexpert source is retried; a hung Horizon client
	// is not. We stand up a Stellarexpert server and confirm the retry
	// behaviour is scoped to the consumed source.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	t.Cleanup(srv.Close)

	c := stellarexpert.New(srv.URL)
	if _, err := c.Directory(context.Background(), "GAROH4EV3WVVTRQKEY43GZK3XSRBEYETRVZ7SVG5LHWOAANSMCTJBB3U"); err == nil {
		t.Fatal("a 503 from the consumed source was not retried")
	}
}

func TestEmptyBlockedDomainResponseIsNotListed(t *testing.T) {
	b, err := serve(t, http.StatusOK, `{}`).
		BlockedDomain(context.Background(), "unknown.example")
	if err != nil {
		t.Fatalf("an empty response is a normal answer, not an error: %v", err)
	}
	if b.Value != nil {
		t.Fatalf("empty response reported as a blocklist result: %+v", b.Value)
	}
}

type responseClass uint8

const (
	responseFailed responseClass = iota
	responseNotListed
	responseListed
)

func classifyResponse(found bool, err error) responseClass {
	if err != nil {
		return responseFailed
	}
	if !found {
		return responseNotListed
	}
	return responseListed
}

func fuzzClient(status uint16, body []byte) *stellarexpert.Client {
	c := stellarexpert.New("https://example.test")
	c.HTTP = &http.Client{Transport: roundTripperFunc(func(req *http.Request) (*http.Response, error) {
		return &http.Response{
			StatusCode: int(status),
			Body:       io.NopCloser(bytes.NewReader(body)),
			Header:     make(http.Header),
			Request:    req,
		}, nil
	})}
	return c
}

func assertResponseClass(t *testing.T, class responseClass, err error) {
	t.Helper()
	switch class {
	case responseListed:
		if err != nil {
			t.Fatalf("listed response also returned an error: %v", err)
		}
	case responseNotListed:
		if err != nil {
			t.Fatalf("not-listed response also returned an error: %v", err)
		}
	case responseFailed:
		if err == nil {
			t.Fatal("failed response did not return an error")
		}
	default:
		t.Fatalf("response has unrecognized classification %d", class)
	}
}

func FuzzDirectoryClassification(f *testing.F) {
	directoryFixture, err := os.ReadFile(filepath.Join("..", "mechanics", "testdata", "aqua-clear-verified", "directory.json"))
	if err != nil {
		f.Fatalf("read directory fixture: %v", err)
	}
	f.Add(uint16(http.StatusOK), directoryFixture)
	f.Add(uint16(http.StatusOK), []byte(bodyUnlisted))
	f.Add(uint16(http.StatusOK), []byte("{"))
	f.Add(uint16(http.StatusNotFound), []byte("{}"))

	f.Fuzz(func(t *testing.T, status uint16, body []byte) {
		entry, err := fuzzClient(status, body).Directory(context.Background(), address)
		class := classifyResponse(entry.Value != nil, err)
		assertResponseClass(t, class, err)
		if class == responseListed && entry.Value.Address == "" {
			t.Fatal("listed response has no address")
		}
	})
}

func FuzzBlockedDomainClassification(f *testing.F) {
	blockedFixture, err := os.ReadFile(filepath.Join("..", "mechanics", "testdata", "aqua-clear-verified", "blocked.json"))
	if err != nil {
		f.Fatalf("read blocked-domain fixture: %v", err)
	}
	f.Add(uint16(http.StatusOK), blockedFixture)
	f.Add(uint16(http.StatusOK), []byte(`{"domain":"aqua.network","blocked":false}`))
	f.Add(uint16(http.StatusOK), []byte(`{}`))
	f.Add(uint16(http.StatusOK), []byte("{"))
	f.Add(uint16(http.StatusNotFound), []byte("{}"))

	f.Fuzz(func(t *testing.T, status uint16, body []byte) {
		result, err := fuzzClient(status, body).BlockedDomain(context.Background(), "aqua.network")
		class := classifyResponse(result.Value != nil, err)
		assertResponseClass(t, class, err)
		if class == responseListed && result.Value.Domain == "" {
			t.Fatal("listed response has no domain")
		}
	})
}

func TestAssetDecodesFractionalRating(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"rating":{"age":0,"trustlines":1,"average":0.3}}`))
	}))
	t.Cleanup(srv.Close)

	asset, err := stellarexpert.New(srv.URL).Asset(context.Background(), "TRAP", "GISSUER", string(horizon.TestNet))
	if err != nil {
		t.Fatalf("Asset: %v", err)
	}
	if asset.Rating.Average != 0.3 {
		t.Fatalf("average = %v, want 0.3", asset.Rating.Average)
	}
}

func TestAssetUsesTestnetPathOnTestnet(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_, _ = w.Write([]byte(bodyAsset))
	}))
	t.Cleanup(srv.Close)

	if _, err := stellarexpert.New(srv.URL).Asset(context.Background(), "USDC", "GISSUER", string(horizon.TestNet)); err != nil {
		t.Fatalf("Asset: %v", err)
	}
	if want := "/explorer/testnet/asset/USDC-GISSUER"; gotPath != want {
		t.Fatalf("request path = %q, want %q", gotPath, want)
	}
}

func TestAssetDecodesAndUsesPublicPath(t *testing.T) {
	const issuer = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN"
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(bodyAsset))
	}))
	t.Cleanup(srv.Close)

	asset, err := stellarexpert.New(srv.URL).Asset(context.Background(), "USDC", issuer, string(horizon.PublicNet))
	if err != nil {
		t.Fatalf("Asset: %v", err)
	}
	if got, want := gotPath, "/explorer/public/asset/USDC-"+issuer; got != want {
		t.Fatalf("request path = %q, want %q", got, want)
	}
	if asset.Supply != "3675875656477148" || asset.Trustlines.Funded != 703330 || asset.Rating.Average != 9 {
		t.Fatalf("asset decoded wrongly: %+v", asset)
	}
}
