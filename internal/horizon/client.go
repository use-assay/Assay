// Package horizon fetches asset and issuer-account state from Horizon.
//
// This package is deliberately small and dependency-free: it is one of the
// fetchers earmarked for extraction into a shared ledger-access library once
// a second project needs it. Keep the signatures clean and the types local.
package horizon

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/use-assay/assay/internal/clockskew"
	"github.com/use-assay/assay/internal/horizon/horizondata"
)

// The record types are defined in horizondata, which has no network code, so
// a verifier can decode a Horizon record without linking an HTTP client. They
// are re-exported here unchanged; see that package for their documentation.
type (
	// Network is horizondata.Network.
	Network = horizondata.Network
	// Flags is horizondata.Flags.
	Flags = horizondata.Flags
	// AssetStat is horizondata.AssetStat.
	AssetStat = horizondata.AssetStat
	// AccountThresholds is horizondata.AccountThresholds.
	AccountThresholds = horizondata.AccountThresholds
	// Signer is horizondata.Signer.
	Signer = horizondata.Signer
	// Account is horizondata.Account.
	Account = horizondata.Account
	// TrustlineBalance is horizondata.TrustlineBalance.
	TrustlineBalance = horizondata.TrustlineBalance
)

const (
	// DefaultURL is the public Horizon instance for pubnet.
	DefaultURL = horizondata.DefaultURL
	// DefaultTestnetURL is the public Horizon instance for testnet.
	DefaultTestnetURL = horizondata.DefaultTestnetURL
	// PublicNet is the pubnet mainnet passphrase.
	PublicNet = horizondata.PublicNet
	// TestNet is the SDF testnet passphrase.
	TestNet = horizondata.TestNet
)

// ErrNotFound reports that Horizon has no record of the asset or account.
var ErrNotFound = errors.New("horizon: not found")

// ErrMultipleRecords reports that Horizon returned more than one record for an
// exact code+issuer query. In Stellar, an asset is uniquely identified by
// (code, issuer); returning multiple records violates that uniqueness rule.
// Choosing one would be an arbitrary guess, so Assay refuses rather than guesses.
var ErrMultipleRecords = errors.New("horizon: multiple records returned for asset")

// ErrUnknownNetwork reports a base URL whose network cannot be determined.
//
// It is an error rather than a fallback for the same reason an unread flag is
// the Unevaluated sentinel rather than Clear: guessing the network would put
// an unverified name into the evidence preimage, and two scans of the same
// code+issuer on different networks would then hash identically (#41). A
// caller pointing at a private or unknown Horizon must name its network
// explicitly instead.
var ErrUnknownNetwork = errors.New("horizon: network cannot be determined from the base URL")

// ParseNetwork reads an operator's choice of network: "pubnet" (also
// "public" or "mainnet"), "testnet", or either network's full passphrase.
func ParseNetwork(name string) (Network, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "pubnet", "public", "mainnet", strings.ToLower(string(PublicNet)):
		return PublicNet, nil
	case "testnet", strings.ToLower(string(TestNet)):
		return TestNet, nil
	default:
		return "", fmt.Errorf("%w: %q is not pubnet or testnet", ErrUnknownNetwork, name)
	}
}

// DefaultURLFor is the SDF Horizon instance serving n: testnet's for TestNet,
// pubnet's otherwise.
func DefaultURLFor(n Network) string {
	if n == TestNet {
		return DefaultTestnetURL
	}
	return DefaultURL
}

// NetworkFor names the network a Horizon base URL serves.
//
// Only the SDF-operated hosts are recognized. Any other host — a mirror, a
// local stub, a future third-party instance — returns ErrUnknownNetwork:
// deriving a network name from an unrecognized URL would be a guess, and a
// network name enters the evidence hash. Callers on such a host declare their
// network explicitly (see scan.Scanner.Network) instead of letting the
// derivation invent one.
func NetworkFor(baseURL string) (Network, error) {
	if baseURL == "" {
		return "", fmt.Errorf("%w: no base URL", ErrUnknownNetwork)
	}
	u, err := url.Parse(baseURL)
	if err != nil {
		return "", fmt.Errorf("%w: %q: %w", ErrUnknownNetwork, baseURL, err)
	}
	switch u.Hostname() {
	case "horizon.stellar.org":
		return PublicNet, nil
	case "horizon-testnet.stellar.org":
		return TestNet, nil
	default:
		return "", fmt.Errorf("%w: %q is not a known Horizon host; declare the network explicitly", ErrUnknownNetwork, u.Hostname())
	}
}

// Network names the ledger this client reads. The client knows its own base
// URL, so it is the one component positioned to answer; see NetworkFor for
// why an unknown host is an error rather than a default.
func (c *Client) Network() (Network, error) {
	var baseURL string
	if len(c.BaseURLs) > 0 {
		baseURL = c.BaseURLs[0]
	} else {
		baseURL = c.BaseURL
	}
	return NetworkFor(baseURL)
}

// Version is the tool version that every outbound client reports in its
// User-Agent. Bump it alongside any scanner-version release; the API
// documents the value in release notes.
const Version = "v0.1.0"

// defaultUserAgent is how Assay identifies itself to the public Horizon
// instance. It is a courtesy to the operators of sources Assay depends on
// and makes automated traffic distinguishable from botnets and scanners.
const defaultUserAgent = "assay/" + Version + " (+https://github.com/use-assay/Assay)"

// Client reads from a Horizon instance.
type Client struct {
	// BaseURL is the primary Horizon base URL. For backward compatibility,
	// if BaseURLs is empty, BaseURL is used as the single endpoint.
	BaseURL string
	// BaseURLs is an ordered list of Horizon base URLs to try in order.
	// If BaseURLs is non-empty, BaseURL is ignored and the list is used;
	// the first URL in the list is also the default for evidence URL
	// purposes when no other URL is available.
	BaseURLs []string
	// LastURL is the last URL that successfully answered a request, for
	// evidence attribution. It is updated after each successful fetch.
	// Concurrent scans share a Client, so writes are guarded by lastURLMu.
	LastURL   string
	lastURLMu sync.Mutex
	HTTP      *http.Client
	UserAgent string
}

// New returns a Client for the given Horizon base URL, defaulting to pubnet.
func New(baseURL string) *Client {
	if baseURL == "" {
		baseURL = DefaultURL
	}
	return &Client{
		BaseURL:   baseURL,
		HTTP:      &http.Client{Timeout: 15 * time.Second},
		UserAgent: defaultUserAgent,
	}
}

// NewWithBaseURLs returns a Client configured with an ordered list of Horizon
// base URLs for failover. BaseURLs are tried in order; the first one is also
// used as the default for evidence URL purposes.
func NewWithBaseURLs(baseURLs []string) *Client {
	urls := make([]string, 0, len(baseURLs))
	for _, u := range baseURLs {
		if u = strings.TrimSpace(u); u != "" {
			urls = append(urls, u)
		}
	}
	if len(urls) == 0 {
		return New("")
	}
	return &Client{
		BaseURLs:  urls,
		HTTP:      &http.Client{Timeout: 15 * time.Second},
		UserAgent: defaultUserAgent,
	}
}

// Asset returns the asset statistics record for code/issuer.
//
// If the ledger echoes a different code or issuer than the caller asked for,
// the mismatch is fatal: every severity Assay reports comes from this record's
// flags, and a record describing another asset put under this name fakes both.
func (c *Client) Asset(ctx context.Context, code, issuer string) (*AssetStat, error) {
	q := url.Values{}
	q.Set("asset_code", code)
	q.Set("asset_issuer", issuer)

	var page struct {
		Embedded struct {
			Records []AssetStat `json:"records"`
		} `json:"_embedded"`
	}
	ledgerSeq, err := c.getWithLedger(ctx, "/assets?"+q.Encode(), &page)
	if err != nil {
		return nil, err
	}
	if len(page.Embedded.Records) == 0 {
		return nil, fmt.Errorf("%w: asset %s-%s", ErrNotFound, code, issuer)
	}
	if len(page.Embedded.Records) > 1 {
		return nil, fmt.Errorf(
			"%w: asset %s-%s returned %d records; expected exactly one",
			ErrMultipleRecords, code, issuer, len(page.Embedded.Records),
		)
	}
	rec := page.Embedded.Records[0]
	if rec.AssetCode != code || rec.AssetIssuer != issuer {
		return nil, fmt.Errorf(
			"horizon: asset %s-%s echoed %s-%s",
			code, issuer, rec.AssetCode, rec.AssetIssuer,
		)
	}
	rec.LatestLedger = ledgerSeq
	return &rec, nil
}

// Account returns the account record for the given account ID.
//
// The record Horizon echoes carries the very ID it serves, so asking for one
// account cannot be answered by another. A mismatch is fatal, because every
// flag Assay reads on that account is built into the scan.
func (c *Client) Account(ctx context.Context, id string) (*Account, error) {
	var a Account
	ledgerSeq, err := c.getWithLedger(ctx, "/accounts/"+url.PathEscape(id), &a)
	if err != nil {
		return nil, err
	}
	if a.AccountID != id {
		return nil, fmt.Errorf(
			"horizon: account %s echoed %s", id, a.AccountID,
		)
	}
	a.LatestLedger = ledgerSeq
	return &a, nil
}

// Trustline returns the balance entry for code/issuer in the holder's account.
// It returns ErrNotFound if the holder does not hold the asset.
func (c *Client) Trustline(ctx context.Context, holder, code, issuer string) (*TrustlineBalance, error) {
	var a struct {
		Balances []TrustlineBalance `json:"balances"`
	}
	ledgerSeq, err := c.getWithLedger(ctx, "/accounts/"+url.PathEscape(holder), &a)
	if err != nil {
		return nil, err
	}
	for i, b := range a.Balances {
		if b.AssetCode == code && b.AssetIssuer == issuer {
			a.Balances[i].LatestLedger = ledgerSeq
			return &a.Balances[i], nil
		}
	}
	return nil, fmt.Errorf("%w: %s does not hold %s-%s", ErrNotFound, holder, code, issuer)
}

// Trustlines returns every credit trustline the account holds, in the order
// Horizon lists them in the balances array.
//
// Native (XLM) balances carry no asset code or issuer: they have no issuer
// that could exercise a clawback or authorization power, which is the
// question an exposure listing answers, so they are not trustlines here.
// The whole list is one /accounts/{id} call — the same request Trustline
// makes for a single asset — so a page of exposure shares its fetch with
// any single-asset scan of the same account.
func (c *Client) Trustlines(ctx context.Context, holder string) ([]TrustlineBalance, error) {
	var a struct {
		Balances []TrustlineBalance `json:"balances"`
	}
	ledgerSeq, err := c.getWithLedger(ctx, "/accounts/"+url.PathEscape(holder), &a)
	if err != nil {
		return nil, err
	}
	tls := make([]TrustlineBalance, 0, len(a.Balances))
	for _, b := range a.Balances {
		if b.AssetCode == "" || b.AssetIssuer == "" {
			continue
		}
		b.LatestLedger = ledgerSeq
		tls = append(tls, b)
	}
	return tls, nil
}

// parseLatestLedger extracts the latest ledger sequence from HTTP response headers.
func parseLatestLedger(h http.Header) int64 {
	for _, key := range []string{"Latest-Ledger", "X-Current-Ledger", "X-Ledger-Sequence"} {
		if val := h.Get(key); val != "" {
			if seq, err := strconv.ParseInt(strings.TrimSpace(val), 10, 64); err == nil && seq > 0 {
				return seq
			}
		}
	}
	return 0
}

// LatestLedger returns the latest ledger sequence from Horizon's root endpoint (GET /).
func (c *Client) LatestLedger(ctx context.Context) (int64, error) {
	var root struct {
		HistoryLatestLedger int64 `json:"history_latest_ledger"`
		CoreLatestLedger    int64 `json:"core_latest_ledger"`
	}
	// Try each URL in BaseURLs, falling back to BaseURL.
	var urls []string
	if len(c.BaseURLs) > 0 {
		urls = c.BaseURLs
	} else {
		urls = []string{c.BaseURL}
	}
	for i, url := range urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url+"/", nil)
		if err != nil {
			if i+1 < len(urls) {
				continue
			}
			return 0, fmt.Errorf("horizon: build root request: %w", err)
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", c.UserAgent)

		resp, err := c.HTTP.Do(req)
		if err != nil {
			if i+1 < len(urls) {
				continue
			}
			return 0, fmt.Errorf("horizon: get /: %w", err)
		}
		defer resp.Body.Close() // nolint:errcheck
		if resp.StatusCode != http.StatusOK {
			if i+1 < len(urls) {
				continue
			}
			return 0, fmt.Errorf("horizon: get /: status %d", resp.StatusCode)
		}
		if err := json.NewDecoder(resp.Body).Decode(&root); err != nil {
			if i+1 < len(urls) {
				continue
			}
			return 0, fmt.Errorf("horizon: decode /: %w", err)
		}
		if root.HistoryLatestLedger > 0 {
			return root.HistoryLatestLedger, nil
		}
		return root.CoreLatestLedger, nil
	}
	// Should not reach here, but just in case.
	return 0, fmt.Errorf("horizon: get /: no URL answered")
}

// getWithLedger fetches from Horizon, trying each URL in BaseURLs in order.
// On 404 it returns ErrNotFound immediately (404 is a valid answer, not an outage).
// On transport errors or 5xx it fails over to the next URL.
// On 200 it decodes the response and returns the ledger sequence.
func (c *Client) getWithLedger(ctx context.Context, path string, out any) (int64, error) {
	// Collect URLs to try: use BaseURLs if set, otherwise fall back to BaseURL.
	var urls []string
	if len(c.BaseURLs) > 0 {
		urls = c.BaseURLs
	} else {
		urls = []string{c.BaseURL}
	}

	for i, url := range urls {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url+path, nil)
		if err != nil {
			if i+1 < len(urls) {
				continue
			}
			return 0, fmt.Errorf("horizon: build request %s on %s: %w", path, url, err)
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", c.UserAgent)

		resp, err := c.HTTP.Do(req)
		if err != nil {
			// Transport error: fail over to next URL if available, otherwise return.
			if i+1 < len(urls) {
				continue
			}
			return 0, fmt.Errorf("horizon: get %s on %s: %w", path, url, err)
		}
		defer resp.Body.Close() // nolint:errcheck

		clockskew.Record(req.Context(), "horizon", resp.Request.URL.String(),
			resp.Header.Get("Date"), time.Now().UTC())

		if resp.StatusCode == http.StatusNotFound {
			// 404 is a valid answer — the asset/account is not on this endpoint.
			// Do not fail over; return ErrNotFound immediately.
			return 0, fmt.Errorf("%w: %s", ErrNotFound, path)
		}
		if resp.StatusCode != http.StatusOK {
			// 5xx or other error: fail over to next URL if available.
			if i+1 < len(urls) {
				continue
			}
			return 0, fmt.Errorf("horizon: get %s on %s: status %d", path, url, resp.StatusCode)
		}

		ledgerSeq := parseLatestLedger(resp.Header)
		if ledgerSeq == 0 && path != "/" && path != "" {
			if rootSeq, err := c.LatestLedger(ctx); err == nil && rootSeq > 0 {
				ledgerSeq = rootSeq
			}
		}

		dec := json.NewDecoder(resp.Body)
		if err := dec.Decode(out); err != nil {
			return 0, fmt.Errorf("horizon: decode %s on %s: %w", path, url, err)
		}
		// Decode accepts a valid first value and silently ignores anything after
		// it. A response is either one JSON document or a decode error, never a
		// record extracted from a larger or malformed payload.
		var extra json.RawMessage
		if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
			if err == nil {
				err = errors.New("unexpected data after top-level value")
			}
			return 0, fmt.Errorf("horizon: decode %s on %s: trailing data: %w", path, url, err)
		}
		// Record the URL that answered for evidence attribution.
		c.lastURLMu.Lock()
		c.LastURL = url
		c.lastURLMu.Unlock()
		return ledgerSeq, nil
	}

	// All URLs exhausted without a successful response.
	return 0, fmt.Errorf("horizon: get %s: all URLs exhausted", path)
}

func (c *Client) get(ctx context.Context, path string, out any) error {
	_, err := c.getWithLedger(ctx, path, out)
	return err
}
