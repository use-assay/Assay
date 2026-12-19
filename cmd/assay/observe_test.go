package main

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/use-assay/assay/internal/api"
	historystore "github.com/use-assay/assay/internal/history"
	"github.com/use-assay/assay/internal/mechanics"
)

func writeTempAssetList(t *testing.T, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "assets.list")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("write asset list: %v", err)
	}
	return path
}

func TestParseAssetListFilePlainText(t *testing.T) {
	path := writeTempAssetList(t,
		"# comment\n\nAQUA-GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA\n"+
			"USDC-GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN\n")
	assets, err := parseAssetListFile(path)
	if err != nil {
		t.Fatalf("parseAssetListFile: %v", err)
	}
	if len(assets) != 2 {
		t.Fatalf("got %d assets, want 2: %+v", len(assets), assets)
	}
	if assets[0].Code != "AQUA" || assets[1].Code != "USDC" {
		t.Errorf("unexpected assets: %+v", assets)
	}
}

func TestParseAssetListFileAttestedJSON(t *testing.T) {
	path := writeTempAssetList(t, `{
  "network": "testnet",
  "assets": [
    {"asset": "AQUA-GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA"},
    {"asset": "USDC-GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN"}
  ]
}`)
	assets, err := parseAssetListFile(path)
	if err != nil {
		t.Fatalf("parseAssetListFile: %v", err)
	}
	if len(assets) != 2 {
		t.Fatalf("got %d assets, want 2: %+v", len(assets), assets)
	}
	if assets[0].Code != "AQUA" || assets[1].Code != "USDC" {
		t.Errorf("unexpected assets: %+v", assets)
	}
}

func TestParseAssetListFileErrorsNameLineOrKey(t *testing.T) {
	const valid = "AQUA-GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA"
	for _, tc := range []struct {
		name    string
		content string
		want    string
	}{
		{
			name:    "malformed text line",
			content: valid + "\nnot-an-asset\n",
			want:    "line 2",
		},
		{
			name:    "json missing assets key",
			content: `{"network":"testnet"}`,
			want:    `missing "assets" key`,
		},
		{
			name:    "json assets not array",
			content: `{"assets":"nope"}`,
			want:    `"assets" must be an array`,
		},
		{
			name:    "json entry missing asset key",
			content: `{"assets":[{"asset":"` + valid + `"},{}]}`,
			want:    `assets[1]: missing "asset" key`,
		},
		{
			name:    "json malformed",
			content: `{"assets":[`,
			want:    "parse attested JSON",
		},
		{
			name:    "json array unknown shape",
			content: `["` + valid + `"]`,
			want:    `"assets"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path := writeTempAssetList(t, tc.content)
			_, err := parseAssetListFile(path)
			if err == nil {
				t.Fatal("expected an error")
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Errorf("error = %q, want it to contain %q", err, tc.want)
			}
		})
	}
}

type fakeScheduledScanner struct {
	mu    sync.Mutex
	scans int
	err   error
}

func (f *fakeScheduledScanner) Scan(_ context.Context, a mechanics.Asset) (*mechanics.Report, error) {
	f.mu.Lock()
	f.scans++
	err := f.err
	f.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return &mechanics.Report{
		Asset:     a,
		ScannedAt: mechanics.NewCanonicalTime(time.Now().UTC()),
	}, nil
}

type observeClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *observeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *observeClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func waitFor(t *testing.T, ch <-chan struct{}) {
	t.Helper()
	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for condition")
	}
}

func TestScheduledObservationRecordsStateAndStops(t *testing.T) {
	clk := &observeClock{now: time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)}
	state := api.NewSchedulerState(6 * time.Hour)
	state.Now = clk.Now

	scanner := &fakeScheduledScanner{}
	assets := []mechanics.Asset{{
		Code:   "AQUA",
		Issuer: "GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA",
	}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runScheduledObservation(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)),
			scanner, &api.Server{Scheduler: state}, assets, 6*time.Hour)
	}()

	// The initial round runs immediately; wait until a success is recorded.
	deadline := time.Now().Add(2 * time.Second)
	for {
		snap := state.Snapshot()
		if snap.LastSuccess != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("scheduler did not record a success: %+v", snap)
		}
		time.Sleep(time.Millisecond)
	}

	// Stop the scheduler and confirm no new round runs: the age keeps growing.
	cancel()
	waitFor(t, done)
	clk.Advance(90 * time.Second)
	snap := state.Snapshot()
	if snap.LastSuccessAgeSecs != 90 {
		t.Errorf("last_success_age_secs = %d, want 90 after the scheduler stopped", snap.LastSuccessAgeSecs)
	}
	if snap.Failures != 0 {
		t.Errorf("failures = %d, want 0", snap.Failures)
	}
}

func TestScheduledObservationRecordsFailure(t *testing.T) {
	clk := &observeClock{now: time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)}
	state := api.NewSchedulerState(6 * time.Hour)
	state.Now = clk.Now

	scanner := &fakeScheduledScanner{err: fmt.Errorf("upstream down")}
	assets := []mechanics.Asset{{
		Code:   "AQUA",
		Issuer: "GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA",
	}}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runScheduledObservation(ctx, slog.New(slog.NewTextHandler(io.Discard, nil)),
			scanner, &api.Server{Scheduler: state}, assets, 6*time.Hour)
	}()

	deadline := time.Now().Add(2 * time.Second)
	for {
		snap := state.Snapshot()
		if snap.Failures == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("scheduler did not record a failure: %+v", snap)
		}
		time.Sleep(time.Millisecond)
	}
	cancel()
	waitFor(t, done)

	snap := state.Snapshot()
	if snap.LastSuccess != nil {
		t.Errorf("last_success = %v, want nil after only failures", snap.LastSuccess)
	}
	if snap.Status != "never_succeeded" {
		t.Errorf("status = %q, want never_succeeded", snap.Status)
	}
	if !strings.Contains(snap.LastError, "1 of 1 scheduled scans failed") {
		t.Errorf("last_error = %q, want it to describe the failed round", snap.LastError)
	}
}

func TestScanAllRecordsOneHistoryEntryPerAssetInTempFile(t *testing.T) {
	historyPath := filepath.Join(t.TempDir(), "observations.jsonl")
	store, err := historystore.Open(historyPath)
	if err != nil {
		t.Fatalf("history.Open: %v", err)
	}
	defer func() { _ = store.Close() }()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := &api.Server{History: store, Log: log}
	scanner := &fakeScheduledScanner{}

	assets := []mechanics.Asset{
		{Code: "AQUA", Issuer: "GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA"},
		{Code: "USDC", Issuer: "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN"},
		{Code: "XRP", Issuer: "GBXRPL45NPHCVMFFAYZVUVFFVKSIZ362ZXFP7I2ETNQ3QKZMFLPRDTD5"},
	}

	failures := scanAll(context.Background(), log, scanner, srv, assets)
	if failures != 0 {
		t.Fatalf("scanAll failures = %d, want 0", failures)
	}

	for _, asset := range assets {
		entries := store.List(asset)
		if len(entries) != 1 {
			t.Errorf("store.List(%s) len = %d, want 1", asset, len(entries))
		}
	}

	// Reopen the temp history file to verify persistence on disk.
	if err := store.Close(); err != nil {
		t.Fatalf("store.Close: %v", err)
	}
	reopened, err := historystore.Open(historyPath)
	if err != nil {
		t.Fatalf("reopen history file: %v", err)
	}
	defer func() { _ = reopened.Close() }()

	for _, asset := range assets {
		if got := reopened.Len(asset); got != 1 {
			t.Errorf("reopened.Len(%s) = %d, want 1", asset, got)
		}
	}
}

func TestRunScheduledObservationShortIntervalPersistsHistoryAndCancelsPromptly(t *testing.T) {
	historyPath := filepath.Join(t.TempDir(), "scheduled.jsonl")
	store, err := historystore.Open(historyPath)
	if err != nil {
		t.Fatalf("history.Open: %v", err)
	}
	defer func() { _ = store.Close() }()

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	state := api.NewSchedulerState(15 * time.Millisecond)
	srv := &api.Server{History: store, Scheduler: state, Log: log}
	scanner := &fakeScheduledScanner{}

	assets := []mechanics.Asset{
		{Code: "AQUA", Issuer: "GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA"},
		{Code: "USDC", Issuer: "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN"},
	}

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		runScheduledObservation(ctx, log, scanner, srv, assets, 15*time.Millisecond)
	}()

	// Wait for at least two rounds (initial + one tick) across both assets (>= 4 scans).
	deadline := time.Now().Add(2 * time.Second)
	for {
		scanner.mu.Lock()
		count := scanner.scans
		scanner.mu.Unlock()
		if count >= 4 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected at least 4 scans across two rounds, got %d", count)
		}
		time.Sleep(2 * time.Millisecond)
	}

	cancelStart := time.Now()
	cancel()
	select {
	case <-done:
		if elapsed := time.Since(cancelStart); elapsed > 250*time.Millisecond {
			t.Errorf("runScheduledObservation took %s to stop after cancel, want prompt return", elapsed)
		}
	case <-time.After(500 * time.Millisecond):
		t.Fatal("runScheduledObservation did not stop promptly on context cancel")
	}

	for _, asset := range assets {
		if got := store.Len(asset); got < 2 {
			t.Errorf("store.Len(%s) = %d, want >= 2 observations after initial round + tick", asset, got)
		}
	}
}
