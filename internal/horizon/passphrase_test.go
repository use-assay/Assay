package horizon_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/use-assay/assay/internal/horizon"
)

func rootServer(t *testing.T, handler http.HandlerFunc) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	return srv
}

func TestVerifyPassphraseMatches(t *testing.T) {
	for _, tc := range []struct {
		name string
		net  horizon.Network
	}{
		{"pubnet", horizon.PublicNet},
		{"testnet", horizon.TestNet},
		{"private", horizon.Network("Standalone Network ; February 2017")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var gotUA string
			srv := rootServer(t, func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path != "/" {
					http.NotFound(w, r)
					return
				}
				gotUA = r.Header.Get("User-Agent")
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprintf(w, `{"network_passphrase":%q}`, tc.net)
			})
			c := horizon.New(srv.URL)
			if err := c.VerifyPassphrase(context.Background(), tc.net); err != nil {
				t.Fatalf("VerifyPassphrase(%q): %v", tc.net, err)
			}
			wantUA := "assay/" + horizon.Version + " (+https://github.com/use-assay/Assay)"
			if gotUA != wantUA {
				t.Errorf("User-Agent = %q, want %q", gotUA, wantUA)
			}
		})
	}
}

func TestVerifyPassphraseMismatchNamesBothValues(t *testing.T) {
	for _, tc := range []struct {
		name     string
		declared horizon.Network
		served   horizon.Network
		wantName string
	}{
		{
			name:     "pubnet declared against testnet server",
			declared: horizon.PublicNet,
			served:   horizon.TestNet,
			wantName: "pubnet",
		},
		{
			name:     "testnet declared against pubnet server",
			declared: horizon.TestNet,
			served:   horizon.PublicNet,
			wantName: "testnet",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var hits atomic.Int32
			srv := rootServer(t, func(w http.ResponseWriter, _ *http.Request) {
				hits.Add(1)
				w.Header().Set("Content-Type", "application/json")
				_, _ = fmt.Fprintf(w, `{"network_passphrase":%q}`, tc.served)
			})
			c := horizon.New(srv.URL)
			err := c.VerifyPassphrase(context.Background(), tc.declared)
			if err == nil {
				t.Fatal("expected mismatch error, got nil")
			}
			if !errors.Is(err, horizon.ErrUnknownNetwork) {
				t.Errorf("error = %v, want ErrUnknownNetwork", err)
			}
			if !errors.Is(err, horizon.ErrNetworkPassphraseMismatch) {
				t.Errorf("error = %v, want ErrNetworkPassphraseMismatch", err)
			}
			msg := err.Error()
			for _, want := range []string{
				srv.URL,
				tc.wantName,
				string(tc.declared),
				string(tc.served),
				"-horizon",
				"-network",
			} {
				if !strings.Contains(msg, want) {
					t.Errorf("mismatch error %q does not contain %q", msg, want)
				}
			}
			if n := hits.Load(); n != 1 {
				t.Errorf("mismatch was retried: root hits = %d, want 1", n)
			}
		})
	}
}

func TestVerifyPassphraseFailureModes(t *testing.T) {
	t.Run("non-200 statuses fail without retry", func(t *testing.T) {
		for _, status := range []int{
			http.StatusNotFound,
			http.StatusTooManyRequests,
			http.StatusInternalServerError,
			http.StatusServiceUnavailable,
		} {
			t.Run(http.StatusText(status), func(t *testing.T) {
				var hits atomic.Int32
				srv := rootServer(t, func(w http.ResponseWriter, _ *http.Request) {
					hits.Add(1)
					w.Header().Set("Retry-After", "0")
					w.WriteHeader(status)
					_, _ = w.Write([]byte(`{"network_passphrase":"Test SDF Network ; September 2015"}`))
				})
				c := horizon.New(srv.URL)
				err := c.VerifyPassphrase(context.Background(), horizon.TestNet)
				if err == nil {
					t.Fatalf("status %d accepted", status)
				}
				if !strings.Contains(err.Error(), fmt.Sprintf("status %d", status)) {
					t.Errorf("error %q does not mention status %d", err.Error(), status)
				}
				if n := hits.Load(); n != 1 {
					t.Errorf("root hits = %d, want 1 (no retry on startup check)", n)
				}
			})
		}
	})

	t.Run("timeout", func(t *testing.T) {
		srv := rootServer(t, func(w http.ResponseWriter, r *http.Request) {
			select {
			case <-time.After(500 * time.Millisecond):
				_, _ = fmt.Fprintf(w, `{"network_passphrase":%q}`, horizon.PublicNet)
			case <-r.Context().Done():
			}
		})
		c := horizon.New(srv.URL)
		c.HTTP.Timeout = 50 * time.Millisecond
		if err := c.VerifyPassphrase(context.Background(), horizon.PublicNet); err == nil {
			t.Fatal("expected timeout error, got nil")
		}
	})

	t.Run("unreachable host", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
		url := srv.URL
		srv.Close()

		c := horizon.New(url)
		if err := c.VerifyPassphrase(context.Background(), horizon.PublicNet); err == nil {
			t.Fatal("expected unreachable host error, got nil")
		}
	})

	t.Run("invalid JSON", func(t *testing.T) {
		srv := rootServer(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{not json`))
		})
		c := horizon.New(srv.URL)
		if err := c.VerifyPassphrase(context.Background(), horizon.PublicNet); err == nil {
			t.Fatal("expected invalid JSON error, got nil")
		}
	})

	t.Run("trailing JSON data", func(t *testing.T) {
		srv := rootServer(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprintf(w, `{"network_passphrase":%q}{"extra":true}`, horizon.PublicNet)
		})
		c := horizon.New(srv.URL)
		if err := c.VerifyPassphrase(context.Background(), horizon.PublicNet); err == nil {
			t.Fatal("expected trailing data error, got nil")
		}
	})

	t.Run("missing or empty passphrase", func(t *testing.T) {
		for _, body := range []string{`{}`, `{"network_passphrase":""}`, `{"network_passphrase":"   "}`} {
			srv := rootServer(t, func(w http.ResponseWriter, _ *http.Request) {
				_, _ = w.Write([]byte(body))
			})
			c := horizon.New(srv.URL)
			err := c.VerifyPassphrase(context.Background(), horizon.PublicNet)
			if err == nil {
				t.Fatalf("body %s accepted", body)
			}
			if !errors.Is(err, horizon.ErrUnknownNetwork) {
				t.Errorf("body %s error = %v, want ErrUnknownNetwork", body, err)
			}
			if !strings.Contains(err.Error(), "empty or missing network_passphrase") {
				t.Errorf("body %s error %q does not explain missing passphrase", body, err.Error())
			}
		}
	})

	t.Run("oversized response rejected", func(t *testing.T) {
		srv := rootServer(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprintf(w, `{"network_passphrase":%q,"pad":"`, horizon.PublicNet)
			chunk := strings.Repeat("a", 64*1024)
			for i := 0; i < (horizon.MaxRootBody/(64*1024))+2; i++ {
				_, _ = w.Write([]byte(chunk))
			}
			_, _ = w.Write([]byte(`"}`))
		})
		c := horizon.New(srv.URL)
		err := c.VerifyPassphrase(context.Background(), horizon.PublicNet)
		if err == nil {
			t.Fatal("expected oversized response error, got nil")
		}
		if !strings.Contains(err.Error(), "exceeded") {
			t.Errorf("error %q does not report size limit", err.Error())
		}
	})

	t.Run("redirect follows client policy and checks final server", func(t *testing.T) {
		targetMismatch := rootServer(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprintf(w, `{"network_passphrase":%q}`, horizon.TestNet)
		})
		redirMismatch := rootServer(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, targetMismatch.URL+"/", http.StatusFound)
		})
		c := horizon.New(redirMismatch.URL)
		err := c.VerifyPassphrase(context.Background(), horizon.PublicNet)
		if err == nil {
			t.Fatal("expected mismatch after redirect, got nil")
		}
		if !errors.Is(err, horizon.ErrNetworkPassphraseMismatch) {
			t.Errorf("error = %v, want ErrNetworkPassphraseMismatch", err)
		}
		if !strings.Contains(err.Error(), targetMismatch.URL) {
			t.Errorf("error %q does not name final redirected URL %s", err.Error(), targetMismatch.URL)
		}

		targetMatch := rootServer(t, func(w http.ResponseWriter, _ *http.Request) {
			_, _ = fmt.Fprintf(w, `{"network_passphrase":%q}`, horizon.PublicNet)
		})
		redirMatch := rootServer(t, func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, targetMatch.URL+"/", http.StatusFound)
		})
		c2 := horizon.New(redirMatch.URL)
		if err := c2.VerifyPassphrase(context.Background(), horizon.PublicNet); err != nil {
			t.Fatalf("redirect to matching root failed: %v", err)
		}
	})
}

func TestEnsureVerifiedCachesAndRevalidatesOnURLChange(t *testing.T) {
	var hits1, hits2 atomic.Int32
	srv1 := rootServer(t, func(w http.ResponseWriter, _ *http.Request) {
		hits1.Add(1)
		_, _ = fmt.Fprintf(w, `{"network_passphrase":%q}`, horizon.PublicNet)
	})
	srv2 := rootServer(t, func(w http.ResponseWriter, _ *http.Request) {
		hits2.Add(1)
		_, _ = fmt.Fprintf(w, `{"network_passphrase":%q}`, horizon.TestNet)
	})

	c := horizon.New(srv1.URL)
	if err := c.EnsureVerified(context.Background(), horizon.PublicNet); err != nil {
		t.Fatalf("first EnsureVerified: %v", err)
	}
	if err := c.EnsureVerified(context.Background(), horizon.PublicNet); err != nil {
		t.Fatalf("second EnsureVerified: %v", err)
	}
	if n := hits1.Load(); n != 1 {
		t.Errorf("srv1 hits = %d, want 1 (cached after first verification)", n)
	}

	// Changing BaseURL triggers a fresh check against the new endpoint.
	c.BaseURL = srv2.URL
	err := c.EnsureVerified(context.Background(), horizon.PublicNet)
	if !errors.Is(err, horizon.ErrNetworkPassphraseMismatch) {
		t.Fatalf("after BaseURL swap, err = %v, want ErrNetworkPassphraseMismatch", err)
	}
	if n := hits2.Load(); n != 1 {
		t.Errorf("srv2 hits = %d, want 1", n)
	}
}

func TestVerifyPassphraseChecksAllBaseURLs(t *testing.T) {
	good := rootServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"network_passphrase":%q}`, horizon.PublicNet)
	})
	bad := rootServer(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, `{"network_passphrase":%q}`, horizon.TestNet)
	})

	c := horizon.NewWithBaseURLs([]string{good.URL, bad.URL})
	err := c.VerifyPassphrase(context.Background(), horizon.PublicNet)
	if !errors.Is(err, horizon.ErrNetworkPassphraseMismatch) {
		t.Fatalf("err = %v, want ErrNetworkPassphraseMismatch for second failover URL", err)
	}
	if !strings.Contains(err.Error(), bad.URL) {
		t.Errorf("error %q does not name offending failover URL %s", err.Error(), bad.URL)
	}
}
