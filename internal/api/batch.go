package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/use-assay/assay/internal/horizon"
	"github.com/use-assay/assay/internal/mechanics"
	"github.com/use-assay/assay/internal/scan"
	"github.com/use-assay/assay/internal/temporal"
)

const (
	// MaxBatchAssets is the largest request accepted by POST
	// /api/v1/scan/batch.
	MaxBatchAssets = 50
	// DefaultBatchConcurrency is the maximum number of item scans one batch
	// request runs at once.
	DefaultBatchConcurrency = 4
	// DefaultBatchTimeout bounds a whole batch request.
	DefaultBatchTimeout = 30 * time.Second
)

type batchRequest struct {
	Assets []string `json:"assets"`
}

type batchResponse struct {
	Results []batchResult `json:"results"`
}

type batchResult struct {
	Asset  string            `json:"asset"`
	Report *mechanics.Report `json:"report,omitempty"`
	Error  *errorBody        `json:"error,omitempty"`
}

func (s *Server) handleBatchScan(w http.ResponseWriter, r *http.Request) {
	var req batchRequest
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeJSON(w, http.StatusBadRequest, apiErr(codeInvalidParam, "invalid batch request: "+err.Error()))
		return
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		writeJSON(w, http.StatusBadRequest, apiErr(codeInvalidParam, "invalid batch request: must contain one JSON object"))
		return
	}
	if len(req.Assets) == 0 {
		writeJSON(w, http.StatusBadRequest, apiErr(codeMissingParam, "missing assets: expected a non-empty array"))
		return
	}
	if len(req.Assets) > MaxBatchAssets {
		writeJSON(w, http.StatusBadRequest, apiErr(codeInvalidParam,
			fmt.Sprintf("assets exceeds limit: maximum %d", MaxBatchAssets)))
		return
	}

	timeout := s.BatchTimeout
	if timeout <= 0 {
		timeout = DefaultBatchTimeout
	}
	ctx, cancel := context.WithTimeout(r.Context(), timeout)
	defer cancel()

	results := make([]batchResult, len(req.Assets))
	jobs := make(chan int)
	var wg sync.WaitGroup
	workers := s.BatchConcurrency
	if workers <= 0 {
		workers = DefaultBatchConcurrency
	}
	if workers > len(req.Assets) {
		workers = len(req.Assets)
	}
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for index := range jobs {
				results[index] = s.scanBatchItem(ctx, r, req.Assets[index])
			}
		}()
	}
	for i := range req.Assets {
		jobs <- i
	}
	close(jobs)
	wg.Wait()

	writeJSON(w, http.StatusOK, batchResponse{Results: results})
}

func (s *Server) scanBatchItem(ctx context.Context, r *http.Request, raw string) batchResult {
	result := batchResult{Asset: raw}
	if s.ScanLimiter != nil {
		ok, _ := s.ScanLimiter.Allow(s.ClientKey(r))
		if !ok {
			result.Error = batchError(codeRateLimited, "rate limit exceeded: retry later")
			return result
		}
	}

	scanner := s.BatchScanner
	if scanner == nil {
		scanner = s.Scanner
	}
	asset, err := scanner.ResolveAsset(ctx, raw)
	if err != nil {
		if errors.Is(err, scan.ErrBadAsset) || errors.Is(err, scan.ErrNativeAsset) || errors.Is(err, scan.ErrNotSAC) {
			result.Error = batchError(codeInvalidAsset, err.Error())
			return result
		}
		result.Error = batchError(codeUpstreamUnavail, "resolve asset: "+err.Error())
		return result
	}

	report, err := scanner.ScanWithHolder(ctx, asset, "")
	s.logScanOutcome(r.Context(), report, err, s.scanStatusFor(report, err), asset.String())
	if err != nil {
		if errors.Is(err, horizon.ErrNotFound) {
			result.Error = batchError(codeAssetNotFound, "asset not found on the ledger")
			return result
		}
		result.Error = batchError(codeUpstreamUnavail, "scan failed: "+err.Error())
		return result
	}

	if s.History != nil {
		if err := s.RecordObservation(asset.String(), temporal.ObservationFromReport(report)); err != nil {
			s.Log.Error("history append failed", "asset", asset.String(), "err", err)
		}
	}
	result.Report = report
	return result
}

func batchError(code, message string) *errorBody {
	e := apiErr(code, message)
	return &e
}
