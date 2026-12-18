package api_test

import (
	"bufio"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/use-assay/assay/internal/api"
	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/mechanics"
	"github.com/use-assay/assay/internal/temporal"
)

func quietServer() *api.Server {
	return api.NewServer(slog.New(slog.NewTextHandler(io.Discard, nil)))
}

func testAssetValue() mechanics.Asset {
	return mechanics.Asset{Code: testCode, Issuer: testIssuer}
}

// TestRecordObservationPublishesTransitionOnce verifies that recording a
// transition through the shared write path publishes exactly one SSE event,
// and that recording an unchanged observation publishes nothing (#728).
func TestRecordObservationPublishesTransitionOnce(t *testing.T) {
	srv := quietServer()
	ts := httptest.NewServer(srv.Handler())
	t.Cleanup(ts.Close)

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ts.URL+"/api/v1/events?asset="+testAsset, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatalf("connect SSE: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	reader := bufio.NewReader(resp.Body)
	line, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(line, "connected") {
		t.Fatalf("initial comment = %q, err=%v", line, err)
	}

	asset := testAssetValue()
	first := temporal.Observation{
		Network: horizon.PublicNet, Asset: asset, At: time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC),
		Base: mechanics.Clear, Severity: mechanics.Clear,
	}
	second := temporal.Observation{
		Network: horizon.PublicNet, Asset: asset, At: time.Date(2026, 1, 2, 12, 0, 0, 0, time.UTC),
		Mechanics: mechanics.MechClawbackEnabled, Base: mechanics.High, Severity: mechanics.High,
		Accountability: mechanics.AccountabilityVerified,
	}
	if err := srv.RecordObservation(testAsset, first); err != nil {
		t.Fatalf("record first: %v", err)
	}
	if err := srv.RecordObservation(testAsset, second); err != nil {
		t.Fatalf("record second: %v", err)
	}
	// Recording the same observation again is not a transition and must not
	// publish a second event.
	if err := srv.RecordObservation(testAsset, second); err != nil {
		t.Fatalf("record repeat: %v", err)
	}

	// Read until the event arrives, then confirm no second event follows.
	eventCh := make(chan string, 4)
	go func() {
		for {
			l, err := reader.ReadString('\n')
			if err != nil {
				close(eventCh)
				return
			}
			if strings.HasPrefix(l, "data: ") {
				eventCh <- l
			}
		}
	}()

	select {
	case ev, ok := <-eventCh:
		if !ok {
			t.Fatal("SSE stream closed before the transition arrived")
		}
		if !strings.Contains(ev, testAsset) {
			t.Fatalf("event does not name the asset: %s", ev)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for the transition event")
	}

	select {
	case ev, ok := <-eventCh:
		if ok {
			t.Fatalf("transition was published more than once: %s", ev)
		}
	case <-time.After(150 * time.Millisecond):
	}
}

// TestShutdownEndsSSEStream verifies that Shutdown ends a connected SSE
// stream cleanly and lets http.Server.Shutdown return well under a second
// (#735).
func TestShutdownEndsSSEStream(t *testing.T) {
	srv := quietServer()
	httpSrv := httptest.NewServer(srv.Handler())
	t.Cleanup(httpSrv.Close)

	resp, err := http.Get(httpSrv.URL + "/api/v1/events?asset=" + testAsset)
	if err != nil {
		t.Fatalf("connect SSE: %v", err)
	}
	defer func() { _ = resp.Body.Close() }()

	reader := bufio.NewReader(resp.Body)
	line, err := reader.ReadString('\n')
	if err != nil || !strings.Contains(line, "connected") {
		t.Fatalf("initial comment = %q, err=%v", line, err)
	}

	// Read the rest of the stream in the background so the handler is not
	// blocked on a full socket buffer.
	restCh := make(chan string, 1)
	go func() {
		b, _ := io.ReadAll(reader)
		restCh <- string(b)
	}()

	start := time.Now()
	srv.Shutdown()
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := httpSrv.Config.Shutdown(shutdownCtx); err != nil {
		t.Fatalf("http.Server.Shutdown: %v", err)
	}
	elapsed := time.Since(start)
	if elapsed >= time.Second {
		t.Fatalf("shutdown with one SSE client took %v, want under 1s", elapsed)
	}

	select {
	case rest := <-restCh:
		if !strings.Contains(rest, ": shutdown") {
			t.Fatalf("stream did not end with a shutdown comment: %q", rest)
		}
	case <-time.After(time.Second):
		t.Fatal("SSE client did not see the stream end")
	}
}
