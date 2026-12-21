package api_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/use-assay/assay/internal/api"
	"github.com/use-assay/assay/internal/mechanics"
	"github.com/use-assay/assay/internal/scan"
)

type batchFakeScanner struct{}

func (batchFakeScanner) ResolveAsset(_ context.Context, raw string) (mechanics.Asset, error) {
	if raw == "BAD" {
		return mechanics.Asset{}, fmt.Errorf("bad asset: %w", scan.ErrBadAsset)
	}
	asset, err := scan.ParseAsset(raw)
	if err != nil {
		return mechanics.Asset{}, fmt.Errorf("parse asset: %w", err)
	}
	return asset, nil
}

func (batchFakeScanner) ScanWithHolder(_ context.Context, asset mechanics.Asset, _ string) (*mechanics.Report, error) {
	if asset.Code == "FAIL" {
		return nil, errors.New("upstream failed")
	}
	return &mechanics.Report{Asset: asset, Severity: mechanics.Clear}, nil
}

type batchConcurrencyScanner struct {
	mu     sync.Mutex
	active int
	max    int
}

func (b *batchConcurrencyScanner) ResolveAsset(_ context.Context, raw string) (mechanics.Asset, error) {
	asset, err := scan.ParseAsset(raw)
	if err != nil {
		return mechanics.Asset{}, fmt.Errorf("parse asset: %w", err)
	}
	return asset, nil
}

func (b *batchConcurrencyScanner) ScanWithHolder(_ context.Context, asset mechanics.Asset, _ string) (*mechanics.Report, error) {
	b.mu.Lock()
	b.active++
	if b.active > b.max {
		b.max = b.active
	}
	b.mu.Unlock()
	time.Sleep(20 * time.Millisecond)
	b.mu.Lock()
	b.active--
	b.mu.Unlock()
	return &mechanics.Report{Asset: asset, Severity: mechanics.Clear}, nil
}

type batchResponseBody struct {
	Results []struct {
		Asset  string            `json:"asset"`
		Report *mechanics.Report `json:"report"`
		Error  *struct {
			Code string `json:"code"`
		} `json:"error"`
	} `json:"results"`
}

func batchRequest(t *testing.T, h http.Handler, body any) *httptest.ResponseRecorder {
	t.Helper()
	data, err := json.Marshal(body)
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/v1/scan/batch",
		bytes.NewReader(data)))
	return rec
}

func batchServer() *api.Server {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	srv := api.NewServer(log)
	srv.BatchScanner = batchFakeScanner{}
	srv.BatchConcurrency = 1
	return srv
}

func TestBatchScanReturnsPerAssetResultsInRequestOrder(t *testing.T) {
	srv := batchServer()
	rec := batchRequest(t, srv.Handler(), map[string]any{
		"assets": []string{"BAD", logTestAsset, "FAIL-" + logTestAsset[5:]},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var body batchResponseBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if len(body.Results) != 3 {
		t.Fatalf("results = %d, want 3", len(body.Results))
	}
	if body.Results[0].Asset != "BAD" || body.Results[0].Error == nil ||
		body.Results[0].Error.Code != "invalid_asset" {
		t.Errorf("first result = %+v, want invalid_asset", body.Results[0])
	}
	if body.Results[1].Asset != logTestAsset || body.Results[1].Report == nil {
		t.Errorf("second result = %+v, want report", body.Results[1])
	}
	if body.Results[2].Asset != "FAIL-"+logTestAsset[5:] ||
		body.Results[2].Error == nil ||
		body.Results[2].Error.Code != "upstream_unavailable" {
		t.Errorf("third result = %+v, want upstream_unavailable", body.Results[2])
	}
}

func TestBatchScanCountsEveryItemAgainstRateLimiter(t *testing.T) {
	srv := batchServer()
	srv.ScanLimiter = api.NewRateLimiter(2, 0.000001)
	rec := batchRequest(t, srv.Handler(), map[string]any{
		"assets": []string{logTestAsset, logTestAsset, logTestAsset},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	var body batchResponseBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Results[0].Report == nil || body.Results[1].Report == nil {
		t.Fatal("the first two items should consume the two available tokens")
	}
	if body.Results[2].Error == nil || body.Results[2].Error.Code != "rate_limited" {
		t.Errorf("third result = %+v, want rate_limited", body.Results[2])
	}
}

func TestBatchScanRejectsMoreThanLimit(t *testing.T) {
	srv := batchServer()
	assets := make([]string, api.MaxBatchAssets+1)
	for i := range assets {
		assets[i] = "BAD"
	}
	rec := batchRequest(t, srv.Handler(), map[string]any{"assets": assets})
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status = %d, want 400: %s", rec.Code, rec.Body.String())
	}
	var body struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body.Code != "invalid_param" {
		t.Errorf("code = %q, want invalid_param", body.Code)
	}
}

func TestBatchScanEnforcesConcurrency(t *testing.T) {
	srv := batchServer()
	scanner := &batchConcurrencyScanner{}
	srv.BatchScanner = scanner
	srv.BatchConcurrency = 2
	rec := batchRequest(t, srv.Handler(), map[string]any{
		"assets": []string{logTestAsset, logTestAsset, logTestAsset, logTestAsset},
	})
	if rec.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200: %s", rec.Code, rec.Body.String())
	}
	scanner.mu.Lock()
	max := scanner.max
	scanner.mu.Unlock()
	if max != 2 {
		t.Errorf("maximum concurrent scans = %d, want 2", max)
	}
}
