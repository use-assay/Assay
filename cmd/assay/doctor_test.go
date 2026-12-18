package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/use-assay/assay/internal/horizon"
)

func doctorEndpoint(t *testing.T, horizonPass, rpcPass string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()
	mux.HandleFunc("/horizon", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{"network_passphrase": horizonPass})
	})
	mux.HandleFunc("/rpc", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		if req.Method != "getNetwork" {
			http.Error(w, "unexpected method "+req.Method, http.StatusBadRequest)
			return
		}
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":1,"result":{"passphrase":%q}}`, rpcPass)
	})
	mux.HandleFunc("/expert/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"domain":"example.com","blocked":false}`))
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv
}

func doctorArgs(srv *httptest.Server, extra ...string) []string {
	args := []string{
		"doctor",
		"-network", "testnet",
		"-horizon", srv.URL + "/horizon",
		"-rpc", srv.URL + "/rpc",
		"-stellar-expert", srv.URL + "/expert",
		"-timeout", "500ms",
	}
	return append(args, extra...)
}

func TestDoctorHealthyConfiguration(t *testing.T) {
	t.Setenv("ASSAY_NETWORK", "")
	t.Setenv("ASSAY_HORIZON_URL", "")
	t.Setenv("ASSAY_RPC_URL", "")
	t.Setenv("ASSAY_STELLAREXPERT_URL", "")
	srv := doctorEndpoint(t, string(horizon.TestNet), string(horizon.TestNet))

	d, out, _, _ := deps(nil, nil)
	if err := runWith(doctorArgs(srv), d); err != nil {
		t.Fatalf("doctor healthy: %v\n%s", err, out.String())
	}
	got := out.String()
	for _, want := range []string{
		"effective configuration:",
		"network        testnet",
		"flag -network",
		srv.URL + "/horizon",
		"flag -horizon",
		srv.URL + "/rpc",
		"flag -rpc",
		srv.URL + "/expert",
		"flag -stellar-expert",
		"PASS  horizon",
		"PASS  soroban-rpc",
		"PASS  stellar-expert",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("doctor output missing %q:\n%s", want, got)
		}
	}
}

func TestDoctorWrongNetworkRPCReportsBothPassphrases(t *testing.T) {
	srv := doctorEndpoint(t, string(horizon.TestNet), string(horizon.PublicNet))

	d, out, _, _ := deps(nil, nil)
	err := runWith(doctorArgs(srv), d)
	if err == nil {
		t.Fatalf("doctor with wrong-network RPC returned nil; output:\n%s", out.String())
	}
	if exitCodeForError(err) == exitSuccess {
		t.Fatalf("doctor failure exit code = success: %v", err)
	}
	got := out.String()
	for _, want := range []string{
		"FAIL  soroban-rpc",
		string(horizon.TestNet),
		string(horizon.PublicNet),
		"fix:",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("wrong-network RPC output missing %q:\n%s", want, got)
		}
	}
}

func TestDoctorWrongNetworkHorizonReportsBothPassphrases(t *testing.T) {
	srv := doctorEndpoint(t, string(horizon.PublicNet), string(horizon.TestNet))

	d, out, _, _ := deps(nil, nil)
	if err := runWith(doctorArgs(srv), d); err == nil {
		t.Fatalf("doctor with wrong-network Horizon returned nil; output:\n%s", out.String())
	}
	got := out.String()
	if !strings.Contains(got, "FAIL  horizon") {
		t.Errorf("output missing horizon failure:\n%s", got)
	}
	for _, want := range []string{string(horizon.TestNet), string(horizon.PublicNet)} {
		if !strings.Contains(got, want) {
			t.Errorf("horizon mismatch output missing %q:\n%s", want, got)
		}
	}
}

func TestDoctorUnreachableSourceDoesNotHang(t *testing.T) {
	srv := doctorEndpoint(t, string(horizon.TestNet), string(horizon.TestNet))
	slow := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	t.Cleanup(slow.Close)

	d, out, _, _ := deps(nil, nil)
	start := time.Now()
	err := runWith([]string{
		"doctor", "-network", "testnet",
		"-horizon", slow.URL,
		"-rpc", srv.URL + "/rpc",
		"-stellar-expert", srv.URL + "/expert",
		"-timeout", "150ms",
	}, d)
	elapsed := time.Since(start)
	if err == nil {
		t.Fatalf("doctor with unreachable Horizon returned nil; output:\n%s", out.String())
	}
	if elapsed >= time.Second {
		t.Fatalf("doctor hung on unreachable source: took %v", elapsed)
	}
	got := out.String()
	if !strings.Contains(got, "FAIL  horizon") || !strings.Contains(got, "unreachable") || !strings.Contains(got, "fix:") {
		t.Errorf("unreachable output missing failure details:\n%s", got)
	}
}

func TestDoctorSourcesFromEnvironment(t *testing.T) {
	srv := doctorEndpoint(t, string(horizon.TestNet), string(horizon.TestNet))
	t.Setenv("ASSAY_NETWORK", "testnet")
	t.Setenv("ASSAY_HORIZON_URL", srv.URL+"/horizon")
	t.Setenv("ASSAY_RPC_URL", srv.URL+"/rpc")
	t.Setenv("ASSAY_STELLAREXPERT_URL", srv.URL+"/expert")

	d, out, _, _ := deps(nil, nil)
	if err := runWith([]string{"doctor", "-timeout", "500ms"}, d); err != nil {
		t.Fatalf("doctor with env config: %v\n%s", err, out.String())
	}
	got := out.String()
	for _, want := range []string{
		"env ASSAY_NETWORK",
		"env ASSAY_HORIZON_URL",
		"env ASSAY_RPC_URL",
		"env ASSAY_STELLAREXPERT_URL",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("doctor output missing source %q:\n%s", want, got)
		}
	}
}

func TestDoctorInvalidNetworkIsUsageError(t *testing.T) {
	d, out, _, _ := deps(nil, nil)
	err := runWith([]string{"doctor", "-network", "devnet"}, d)
	if err == nil {
		t.Fatal("doctor with unknown network returned nil")
	}
	if exitCodeForError(err) != exitUsage {
		t.Errorf("exit code = %d, want %d (err: %v)", exitCodeForError(err), exitUsage, err)
	}
	if out.Len() != 0 {
		t.Errorf("invalid network wrote output: %q", out.String())
	}
}

func TestDoctorMissingEndpointFails(t *testing.T) {
	srv := doctorEndpoint(t, string(horizon.TestNet), string(horizon.TestNet))
	d, out, _, _ := deps(nil, nil)
	err := runWith([]string{
		"doctor", "-network", "testnet",
		"-horizon", "",
		"-rpc", srv.URL + "/rpc",
		"-stellar-expert", srv.URL + "/expert",
		"-timeout", "500ms",
	}, d)
	if err == nil {
		t.Fatal("doctor with empty horizon flag returned nil")
	}
	if !strings.Contains(out.String(), "unset") || !strings.Contains(out.String(), "FAIL  horizon") {
		t.Errorf("missing endpoint output did not name the unset value and failure:\n%s", out.String())
	}
}
