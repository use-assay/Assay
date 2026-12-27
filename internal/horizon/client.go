// Package horizon fetches asset and issuer-account state from Horizon.
//
// This package is deliberately small and dependency-free: it is one of the
// fetchers earmarked for extraction into a shared ledger-access library once
// a second project needs it. Keep the signatures clean and the types local.
package horizon

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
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

// ErrRateLimited reports that Horizon answered HTTP 429 Too Many Requests and
// either the requested Retry-After wait exceeded the client's budget or the
// retry was still rate limited.
var ErrRateLimited = errors.New("horizon: rate limited (HTTP 429)")

// DefaultMaxRetryAfter is the longest Retry-After delay a Client will wait on
// HTTP 429 before failing fast or moving to the next endpoint. It is bounded
// to fit inside the default 15s HTTP timeout.
const DefaultMaxRetryAfter = 5 * time.Second

// defaultMissingRetryAfter is the short backoff used when Horizon returns
// HTTP 429 without a parseable Retry-After header.
const defaultMissingRetryAfter = 250 * time.Millisecond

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

// ErrNetworkPassphraseMismatch reports that a Horizon server's root document
// advertises a different network_passphrase than the declared network.
var ErrNetworkPassphraseMismatch = errors.New("horizon: network passphrase mismatch")

// MaxRootBody bounds the size of a Horizon root document read during startup
// passphrase verification. Real Horizon root documents are a few kilobytes.
const MaxRootBody = 1 << 20

// networkLabel returns a human-readable label naming both the short network
// name (when known) and its full passphrase.
func networkLabel(n Network) string {
	switch n {
	case PublicNet:
		return fmt.Sprintf("pubnet (%q)", n)
	case TestNet:
		return fmt.Sprintf("testnet (%q)", n)
	default:
		return fmt.Sprintf("%q", n)
	}
}

// ParseNetwork reads an operator's choice of network: "pubnet" (also
// "public" or "mainnet"), "testnet", or a literal Stellar passphrase.
func ParseNetwork(name string) (Network, error) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "pubnet", "public", "mainnet", strings.ToLower(string(PublicNet)):
		return PublicNet, nil
	case "testnet", strings.ToLower(string(TestNet)):
		return TestNet, nil
	default:
		if strings.TrimSpace(name) == "" || strings.ContainsAny(name, "\r\n\t") {
			return "", fmt.Errorf("%w: invalid network passphrase", ErrUnknownNetwork)
		}
		return Network(name), nil
	}
}

// DefaultURLFor is the SDF Horizon instance serving n: testnet's for TestNet,
// pubnet's for PublicNet. Private networks have no implicit endpoint.
func DefaultURLFor(n Network) string {
	if n == TestNet {
		return DefaultTestnetURL
	}
	if n == PublicNet {
		return DefaultURL
	}
	return ""
}

// candidateURLs returns the configured Horizon endpoint list.
func (c *Client) candidateURLs() []string {
	if len(c.BaseURLs) > 0 {
		return c.BaseURLs
	}
	return []string{c.BaseURL}
}

// EnsureVerified checks the Horizon root network_passphrase once for the
// current (want, candidateURLs) pair. On subsequent calls with the same
// declared network and endpoint list it returns nil without issuing another
// HTTP request. Changing BaseURL/BaseURLs or want triggers a fresh check.
// Failures are never cached.
func (c *Client) EnsureVerified(ctx context.Context, want Network) error {
	urlsKey := strings.Join(c.candidateURLs(), "\n")
	c.verifiedMu.Lock()
	already := c.verifiedNetwork == want && c.verifiedURLs == urlsKey
	c.verifiedMu.Unlock()
	if already {
		return nil
	}
	return c.VerifyPassphrase(ctx, want)
}

// VerifyPassphrase fetches GET <url>/ for every candidate endpoint and verifies
// that its network_passphrase matches want. It fails fast without retrying so a
// mismatch or untrusted endpoint is never masked, enforces MaxRootBody on the
// response read, and reuses c.HTTP (including its timeout and redirect policy)
// and c.UserAgent.
func (c *Client) VerifyPassphrase(ctx context.Context, want Network) error {
	urls := c.candidateURLs()
	httpClient := c.HTTP
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 15 * time.Second}
	}
	ua := c.UserAgent
	if ua == "" {
		ua = defaultUserAgent
	}
	for _, rawBase := range urls {
		base := strings.TrimRight(rawBase, "/")
		if base == "" {
			return fmt.Errorf("%w: no Horizon base URL configured (declared %s)", ErrUnknownNetwork, networkLabel(want))
		}
		target := base + "/"
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return fmt.Errorf("horizon: build root request for %s: %w", base, err)
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", ua)

		resp, err := httpClient.Do(req)
		if err != nil {
			return fmt.Errorf("horizon: fetch root %s: %w", base, err)
		}
		finalLabel := base
		if resp.Request != nil && resp.Request.URL != nil {
			if finalURL := resp.Request.URL.String(); finalURL != target {
				finalLabel = fmt.Sprintf("%s (redirected to %s)", base, finalURL)
			}
		}
		if resp.StatusCode != http.StatusOK {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, MaxRootBody))
			_ = resp.Body.Close()
			return fmt.Errorf("horizon: root %s returned status %d (expected 200 to verify %s)",
				finalLabel, resp.StatusCode, networkLabel(want))
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, MaxRootBody+1))
		_ = resp.Body.Close()
		if readErr != nil {
			return fmt.Errorf("horizon: read root %s: %w", finalLabel, readErr)
		}
		if len(body) > MaxRootBody {
			return fmt.Errorf("horizon: root %s exceeded %d byte limit", finalLabel, MaxRootBody)
		}
		var root struct {
			Passphrase Network `json:"network_passphrase"`
		}
		dec := json.NewDecoder(bytes.NewReader(body))
		if err := dec.Decode(&root); err != nil {
			return fmt.Errorf("horizon: decode root %s: %w", finalLabel, err)
		}
		var extra json.RawMessage
		if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
			if err == nil {
				err = errors.New("unexpected data after top-level value")
			}
			return fmt.Errorf("horizon: decode root %s: trailing data: %w", finalLabel, err)
		}
		if strings.TrimSpace(string(root.Passphrase)) == "" {
			return fmt.Errorf("%w: Horizon root at %s returned an empty or missing network_passphrase (declared %s; verify -horizon / ASSAY_HORIZON_URL points at a Horizon server)",
				ErrUnknownNetwork, finalLabel, networkLabel(want))
		}
		if root.Passphrase != want {
			return fmt.Errorf("%w: %w: Horizon at %s reports %q, but declared network is %s; point -horizon / ASSAY_HORIZON_URL at the matching Horizon or change -network",
				ErrUnknownNetwork, ErrNetworkPassphraseMismatch, finalLabel, root.Passphrase, networkLabel(want))
		}
	}
	c.verifiedMu.Lock()
	c.verifiedNetwork = want
	c.verifiedURLs = strings.Join(urls, "\n")
	c.verifiedMu.Unlock()
	return nil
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
	// MaxRetryAfter caps how long the client waits on HTTP 429 before failing
	// fast or moving to the next endpoint. Zero uses DefaultMaxRetryAfter.
	MaxRetryAfter time.Duration

	verifiedMu      sync.Mutex
	verifiedNetwork Network
	verifiedURLs    string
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

// parseRetryAfter parses an RFC 9110 Retry-After header value, which may be
// either a non-negative integer number of seconds or an HTTP-date.
func parseRetryAfter(header string, now time.Time) (time.Duration, bool) {
	v := strings.TrimSpace(header)
	if v == "" {
		return 0, false
	}
	if secs, err := strconv.ParseInt(v, 10, 64); err == nil && secs >= 0 {
		const maxSecs = int64(math.MaxInt64 / time.Second)
		if secs > maxSecs {
			return math.MaxInt64, true
		}
		return time.Duration(secs) * time.Second, true
	}
	if t, err := http.ParseTime(v); err == nil {
		d := t.Sub(now)
		if d < 0 {
			d = 0
		}
		return d, true
	}
	return 0, false
}

// retryBudget returns the maximum duration the client may sleep for a 429
// Retry-After response, bounded by MaxRetryAfter (or DefaultMaxRetryAfter),
// the HTTP client timeout, and any remaining context deadline.
func (c *Client) retryBudget(ctx context.Context) time.Duration {
	budget := c.MaxRetryAfter
	if budget <= 0 {
		budget = DefaultMaxRetryAfter
	}
	if c.HTTP != nil && c.HTTP.Timeout > 0 && budget > c.HTTP.Timeout {
		budget = c.HTTP.Timeout
	}
	if deadline, ok := ctx.Deadline(); ok {
		rem := time.Until(deadline)
		if rem < 0 {
			rem = 0
		}
		if rem < budget {
			budget = rem
		}
	}
	return budget
}

// waitForRetry sleeps for d or returns early if ctx is cancelled.
func waitForRetry(ctx context.Context, d time.Duration) error {
	if d <= 0 {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("context cancelled: %w", err)
		}
		return nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return fmt.Errorf("context cancelled: %w", ctx.Err())
	case <-timer.C:
		return nil
	}
}

// doGETWithRetry performs a GET request to baseURL+path, honouring HTTP 429
// with a single bounded Retry-After wait. The caller must close the returned
// response body when err is nil.
func (c *Client) doGETWithRetry(ctx context.Context, baseURL, path string, recordSkew bool) (*http.Response, error) {
	for attempt := 0; attempt < 2; attempt++ {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+path, nil)
		if err != nil {
			return nil, fmt.Errorf("horizon: build request %s on %s: %w", path, baseURL, err)
		}
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", c.UserAgent)

		resp, err := c.HTTP.Do(req)
		if err != nil {
			return nil, fmt.Errorf("horizon: get %s on %s: %w", path, baseURL, err)
		}
		if recordSkew {
			clockskew.Record(req.Context(), "horizon", resp.Request.URL.String(),
				resp.Header.Get("Date"), time.Now().UTC())
		}
		if resp.StatusCode != http.StatusTooManyRequests {
			return resp, nil
		}

		retryHeader := resp.Header.Get("Retry-After")
		_ = resp.Body.Close()

		if attempt == 1 {
			return nil, fmt.Errorf("%w: %s on %s: still rate limited after retry", ErrRateLimited, path, baseURL)
		}

		wait, ok := parseRetryAfter(retryHeader, time.Now().UTC())
		if !ok {
			wait = defaultMissingRetryAfter
		}
		budget := c.retryBudget(ctx)
		if wait > budget {
			return nil, fmt.Errorf("%w: %s on %s: retry-after %s exceeds budget %s", ErrRateLimited, path, baseURL, wait, budget)
		}
		if err := waitForRetry(ctx, wait); err != nil {
			return nil, fmt.Errorf("horizon: get %s on %s: rate limit wait: %w", path, baseURL, err)
		}
	}
	return nil, fmt.Errorf("%w: %s on %s", ErrRateLimited, path, baseURL)
}

// LatestLedger returns the latest ledger sequence from Horizon's root endpoint (GET /).
func (c *Client) LatestLedger(ctx context.Context) (int64, error) {
	// Try each URL in BaseURLs, falling back to BaseURL.
	var urls []string
	if len(c.BaseURLs) > 0 {
		urls = c.BaseURLs
	} else {
		urls = []string{c.BaseURL}
	}
	return c.latestLedger(ctx, urls)
}

// latestLedger asks each URL in order for its latest ledger sequence.
func (c *Client) latestLedger(ctx context.Context, urls []string) (int64, error) {
	var root struct {
		HistoryLatestLedger int64 `json:"history_latest_ledger"`
		CoreLatestLedger    int64 `json:"core_latest_ledger"`
	}
	for i, baseURL := range urls {
		resp, err := c.doGETWithRetry(ctx, baseURL, "/", false)
		if err != nil {
			if ctx.Err() == nil && i+1 < len(urls) {
				continue
			}
			return 0, err
		}
		if resp.StatusCode != http.StatusOK {
			_ = resp.Body.Close()
			if i+1 < len(urls) {
				continue
			}
			return 0, fmt.Errorf("horizon: get /: status %d", resp.StatusCode)
		}
		err = json.NewDecoder(resp.Body).Decode(&root)
		_ = resp.Body.Close()
		if err != nil {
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
// On 429 it honours Retry-After within the configured budget, retrying once
// before failing over to the next URL or returning ErrRateLimited.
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

	for i, baseURL := range urls {
		resp, err := c.doGETWithRetry(ctx, baseURL, path, true)
		if err != nil {
			if ctx.Err() == nil && i+1 < len(urls) {
				continue
			}
			return 0, err
		}

		if resp.StatusCode == http.StatusNotFound {
			_ = resp.Body.Close()
			// 404 is a valid answer — the asset/account is not on this endpoint.
			// Do not fail over; return ErrNotFound immediately.
			return 0, fmt.Errorf("%w: %s", ErrNotFound, path)
		}
		if resp.StatusCode != http.StatusOK {
			status := resp.StatusCode
			_ = resp.Body.Close()
			// 5xx or other error: fail over to next URL if available.
			if i+1 < len(urls) {
				continue
			}
			return 0, fmt.Errorf("horizon: get %s on %s: status %d", path, baseURL, status)
		}

		ledgerSeq := parseLatestLedger(resp.Header)
		if ledgerSeq == 0 && path != "/" && path != "" {
			// Ask the endpoint that served this record first, so the
			// freshness figure describes the data actually used. The
			// remaining endpoints are only a fallback.
			ordered := make([]string, 0, len(urls))
			ordered = append(ordered, baseURL)
			for _, u := range urls {
				if u != baseURL {
					ordered = append(ordered, u)
				}
			}
			if rootSeq, err := c.latestLedger(ctx, ordered); err == nil && rootSeq > 0 {
				ledgerSeq = rootSeq
			}
		}

		dec := json.NewDecoder(resp.Body)
		if err := dec.Decode(out); err != nil {
			_ = resp.Body.Close()
			return 0, fmt.Errorf("horizon: decode %s on %s: %w", path, baseURL, err)
		}
		// Decode accepts a valid first value and silently ignores anything after
		// it. A response is either one JSON document or a decode error, never a
		// record extracted from a larger or malformed payload.
		var extra json.RawMessage
		if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
			_ = resp.Body.Close()
			if err == nil {
				err = errors.New("unexpected data after top-level value")
			}
			return 0, fmt.Errorf("horizon: decode %s on %s: trailing data: %w", path, baseURL, err)
		}
		_ = resp.Body.Close()
		// Record the URL that answered for evidence attribution.
		c.lastURLMu.Lock()
		c.LastURL = baseURL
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
