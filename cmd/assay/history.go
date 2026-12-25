package main

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	historystore "github.com/use-assay/assay/internal/history"
	"github.com/use-assay/assay/internal/mechanics"
	"github.com/use-assay/assay/internal/scan"
	"github.com/use-assay/assay/internal/temporal"
)

func runHistory(args []string, d commandDeps) error {
	fs := newFlagSet("history")
	assetLists := assetListFlags(fs)
	network := networkFlag(fs, "")
	skipNetworkCheck := skipNetworkCheckFlag(fs)
	cache := cacheFlags(fs)
	guarantee := fs.Bool("guarantee", false, "exit non-zero when there is no history")
	raw := fs.Bool("raw", false, "print only the history, tab-separated, for scripting")
	serverURL := fs.String("server", "", "fetch history from a running assay server (e.g. http://localhost:8080)")
	timeout := timeoutFlag(fs)
	if err := parseFlags(fs, args); err != nil {
		return err
	}
	if err := checkTimeout("history", "timeout", *timeout); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return usagef("history takes exactly one asset (CODE-ISSUER)")
	}

	asset, err := scan.ParseAsset(fs.Arg(0))
	if err != nil {
		return fmt.Errorf("history: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	var hist []historyEntry

	if *serverURL != "" {
		// Fetch history from server.
		var summary temporal.Summary
		hist, summary, err = fetchHistoryFromServer(ctx, *serverURL, asset.String())
		if err != nil {
			return err
		}
		if len(hist) > 0 {
			printHistorySummary(d.stderr, summary)
		}
	} else {
		// Compute history from local scan (existing behavior).
		hz, declare, err := selectNetwork(*network, os.Getenv("ASSAY_HORIZON_URL"))
		if err != nil {
			return err
		}
		d = declareNetwork(d, declare)
		d = applySkipNetworkCheck(d, *skipNetworkCheck)
		os.Setenv("ASSAY_HORIZON_URL", hz) // nolint:errcheck
		report, err := scanFuncFor(assetLists(), cache(), d)(ctx, asset)
		if err != nil {
			return err
		}
		hist = history(report)
	}

	if len(hist) == 0 {
		msg := "assay history: no observations for " + asset.String()
		_, _ = fmt.Fprintln(d.stdout, msg)
		if *guarantee {
			return fmt.Errorf("no history")
		}
		return nil
	}

	if *raw {
		for _, h := range hist {
			_, _ = fmt.Fprintf(d.stdout, "%s\t%s\t%s\t%s\n", h.Asset, h.Severity, h.Transition, h.Reason)
		}
		return nil
	}

	enc := json.NewEncoder(d.stdout)
	enc.SetIndent("", "  ")
	if err := enc.Encode(hist); err != nil {
		return fmt.Errorf("history: write: %w", err)
	}
	return nil
}

func fetchHistoryFromServer(ctx context.Context, serverURL, asset string) ([]historyEntry, temporal.Summary, error) {
	// Ensure serverURL has a scheme.
	if !strings.HasPrefix(serverURL, "http://") && !strings.HasPrefix(serverURL, "https://") {
		serverURL = "http://" + serverURL
	}
	// Trim trailing slash.
	serverURL = strings.TrimSuffix(serverURL, "/")

	reqURL := serverURL + "/api/v1/history?asset=" + url.QueryEscape(asset)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return nil, temporal.Summary{}, fmt.Errorf("history: build request: %w", err)
	}

	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, temporal.Summary{}, fmt.Errorf("history: request failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(resp.Body)
		return nil, temporal.Summary{}, fmt.Errorf("history: server returned %d: %s", resp.StatusCode, string(body))
	}

	// The server returns observations in the temporal.Observation shape, so
	// they decode into that type directly and feed the same detectors the API
	// uses. Only the fields the CLI reads are declared.
	var serverResp struct {
		Observations []temporal.Observation `json:"observations"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&serverResp); err != nil {
		return nil, temporal.Summary{}, fmt.Errorf("history: decode response: %w", err)
	}

	obs := append([]temporal.Observation(nil), serverResp.Observations...)
	sort.SliceStable(obs, func(i, j int) bool { return obs[i].At.Before(obs[j].At) })
	transitions := temporal.All(obs)

	hist := make([]historyEntry, 0, len(obs))
	for i, o := range obs {
		entry := historyEntry{
			Asset:    o.Asset.String(),
			Severity: o.Severity.String(),
			Time:     o.At,
		}
		if i == 0 {
			entry.Transition = "first"
			entry.Reason = "earliest observation returned; there is nothing earlier to compare it with"
		} else {
			entry.Transition, entry.Reason = describeTransition(transitions[i-1])
		}
		if o.Undetermined {
			entry.Reason = "undetermined (" + strings.Join(o.UndeterminedChecks, ", ") + "): " + entry.Reason
		}
		hist = append(hist, entry)
	}
	return hist, temporal.Summarize(obs), nil
}

func describeTransition(t temporal.Transition) (string, string) {
	if t.State != temporal.Valid {
		return string(t.State), t.Reason
	}
	var parts []string
	if len(t.AddedNames) > 0 {
		parts = append(parts, "added "+strings.Join(t.AddedNames, ", "))
	}
	if len(t.RemovedNames) > 0 {
		parts = append(parts, "removed "+strings.Join(t.RemovedNames, ", "))
	}
	if len(parts) == 0 {
		reason := "no capability bit moved; severity " +
			t.SeverityBefore.String() + " -> " + t.SeverityAfter.String()
		if t.Attribution != temporal.AttributionNone {
			reason += " (" + string(t.Attribution) + ")"
		}
		return "no change", reason
	}
	return strings.Join(parts, "; "), "severity " +
		t.SeverityBefore.String() + " -> " + t.SeverityAfter.String() +
		" (" + string(t.Attribution) + ")"
}

func printHistorySummary(w io.Writer, s temporal.Summary) {
	none := func(n []string) string {
		if len(n) == 0 {
			return "none"
		}
		return strings.Join(n, ", ")
	}
	_, _ = fmt.Fprintf(w, "assay history: %d observations, state %s\n", s.Count, s.State)
	_, _ = fmt.Fprintf(w, "  capabilities held at any point: %s\n", none(s.HeldNames))
	_, _ = fmt.Fprintf(w, "  held now:                       %s\n", none(s.LatestNames))
	if len(s.WithdrawnNames) > 0 {
		_, _ = fmt.Fprintf(w, "  held earlier, not now:          %s "+
			"(trustlines opened while held may still carry them; see CAP-0035)\n",
			none(s.WithdrawnNames))
	}
	if s.Reason != "" {
		_, _ = fmt.Fprintf(w, "  %s\n", s.Reason)
	}
}

func history(rep *mechanics.Report) []historyEntry {
	if rep == nil {
		return nil
	}
	hist := make([]historyEntry, 0, len(rep.Evidence))
	for _, finding := range rep.Findings {
		for _, e := range finding.Evidence {
			hist = append(hist, historyEntry{
				Asset:      rep.Asset.String(),
				Severity:   rep.Severity.String(),
				Transition: transition(finding, e),
				Reason:     e.Claim,
				Time:       e.RetrievedAt.Time(),
			})
		}
	}
	return hist
}

func transition(finding mechanics.Finding, evidence mechanics.Evidence) string {
	if evidence.Attempted {
		return "not retrievable"
	}
	if finding.Check == "reputation" {
		switch evidence.Source {
		case "stellar.expert/directory":
			switch evidence.Outcome {
			case mechanics.EvidenceOutcomeMalicious:
				return "malicious"
			case mechanics.EvidenceOutcomeListed:
				return "listed as"
			}
		case "stellar.expert/blocked-domains":
			if evidence.Outcome == mechanics.EvidenceOutcomeBlocked {
				return "blocked"
			}
		}
	}
	return "unknown"
}

type historyEntry struct {
	Asset      string    `json:"asset"`
	Severity   string    `json:"severity"`
	Transition string    `json:"transition"`
	Reason     string    `json:"reason"`
	Time       time.Time `json:"time"`
}

// openHistory returns the store serve records into: in memory when no path is
// configured, file-backed when one is, and in both cases bounded by retention
// observations per asset.
func openHistory(path string, retention int) (*historystore.Store, error) {
	return openHistoryForNetwork(path, retention, "")
}

// openHistoryForNetwork is openHistory scoped to the network passphrase the
// server scans, so a history log written on another network is refused on
// startup rather than mixed into this server's observations.
func openHistoryForNetwork(path string, retention int, network string) (*historystore.Store, error) {
	if path == "" {
		return historystore.NewWithRetention(retention), nil
	}
	store, err := historystore.OpenForNetwork(path, retention, historystore.DefaultMaxAssets, network)
	if err != nil {
		return nil, fmt.Errorf("serve: history: %w", err)
	}
	return store, nil
}
