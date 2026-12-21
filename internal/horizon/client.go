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
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/use-assay/assay/internal/clockskew"
)

// DefaultURL is the public Horizon instance for pubnet.
const DefaultURL = "https://horizon.stellar.org"

// DefaultTestnetURL is the public Horizon instance for testnet.
const DefaultTestnetURL = "https://horizon-testnet.stellar.org"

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

// Network is the Stellar network a report's facts were read from, named by
// the full network passphrase.
//
// The passphrase rather than a short name ("pubnet", "testnet") for the same
// reason the mechanic bitset uses the ledger's own flag names: the preimage
// commits to the ledger's vocabulary, and the passphrase is the one string
// the ecosystem already treats as network identity. The values are fixed by
// the protocol; they are not configuration and must not be edited.
type Network string

const (
	// PublicNet is the pubnet mainnet, served by the SDF at
	// https://horizon.stellar.org.
	PublicNet Network = "Public Global Stellar Network ; September 2015"
	// TestNet is the SDF testnet, served at https://horizon-testnet.stellar.org.
	TestNet Network = "Test SDF Network ; September 2015"
)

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

// VerifyPassphrase checks every candidate before a private scan can fail over
// to it. The passphrase is read from Horizon, never sent in a request.
func (c *Client) VerifyPassphrase(ctx context.Context, want Network) error {
	urls := c.BaseURLs
	if len(urls) == 0 {
		urls = []string{c.BaseURL}
	}
	for _, base := range urls {
		client := &Client{BaseURL: strings.TrimRight(base, "/"), HTTP: c.HTTP, UserAgent: c.UserAgent}
		var root struct {
			Passphrase Network `json:"network_passphrase"`
		}
		if err := client.get(ctx, "/", &root); err != nil {
			return fmt.Errorf("read Horizon root: %w", err)
		}
		if root.Passphrase != want {
			return fmt.Errorf("%w: network_passphrase at %s does not match the declared network", ErrUnknownNetwork, base)
		}
	}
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

// Flags mirrors the issuer authorization flags exactly as Horizon names them.
//
// The field names are the wire names, verified against live Horizon responses
// for both /assets and /accounts. Do not rename them to something tidier: the
// whole point of this scanner is that it reports the ledger's own vocabulary.
type Flags struct {
	AuthRequired        bool `json:"auth_required"`
	AuthRevocable       bool `json:"auth_revocable"`
	AuthImmutable       bool `json:"auth_immutable"`
	AuthClawbackEnabled bool `json:"auth_clawback_enabled"`
}

// UnmarshalJSON decodes a Horizon flags object, refusing a partial one.
//
// Horizon always publishes all four authorization flags. Decoded into plain
// bools, a flag the response omitted would be indistinguishable from a false
// one — and a silently-false auth_clawback_enabled or auth_revocable turns a
// malformed response into a wrong capability reading, which is precisely the
// failure the severity model cannot survive. So a flags object missing any of
// the four keys, or carrying anything but a boolean, is a decode error: a
// complete flag set or an error, never a half-populated one.
func (f *Flags) UnmarshalJSON(b []byte) error {
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		return fmt.Errorf("horizon: flags: %w", err)
	}
	var out Flags
	for _, field := range []struct {
		key string
		dst *bool
	}{
		{"auth_required", &out.AuthRequired},
		{"auth_revocable", &out.AuthRevocable},
		{"auth_immutable", &out.AuthImmutable},
		{"auth_clawback_enabled", &out.AuthClawbackEnabled},
	} {
		v, ok := raw[field.key]
		if !ok {
			return fmt.Errorf("horizon: flags object carries no %s", field.key)
		}
		if err := json.Unmarshal(v, field.dst); err != nil {
			return fmt.Errorf("horizon: flags %s: %w", field.key, err)
		}
	}
	*f = out
	return nil
}

// requireFlagsObject refuses a record whose flags key is absent.
//
// encoding/json skips a field whose key is missing, so a record with no
// `flags` at all would decode to an all-false flag set without ever invoking
// Flags.UnmarshalJSON — the same silent false a partial flags object would
// produce, from the other direction. Presence is checked here; completeness
// inside the object is Flags.UnmarshalJSON's job.
func requireFlagsObject(b []byte) error {
	var probe struct {
		Flags json.RawMessage `json:"flags"`
	}
	if err := json.Unmarshal(b, &probe); err != nil {
		return fmt.Errorf("horizon: decode record: %w", err)
	}
	if probe.Flags == nil {
		return errors.New("horizon: record carries no flags object")
	}
	return nil
}

// AssetStat is the subset of Horizon's /assets record that Assay reasons about.
type AssetStat struct {
	AssetType   string `json:"asset_type"`
	AssetCode   string `json:"asset_code"`
	AssetIssuer string `json:"asset_issuer"`
	ContractID  string `json:"contract_id"`
	Flags       Flags  `json:"flags"`
	Accounts    struct {
		Authorized                      int `json:"authorized"`
		AuthorizedToMaintainLiabilities int `json:"authorized_to_maintain_liabilities"`
		Unauthorized                    int `json:"unauthorized"`
	} `json:"accounts"`
	Balances struct {
		Authorized                      string `json:"authorized"`
		AuthorizedToMaintainLiabilities string `json:"authorized_to_maintain_liabilities"`
		Unauthorized                    string `json:"unauthorized"`
	} `json:"balances"`
	Links struct {
		Toml struct {
			Href string `json:"href"`
		} `json:"toml"`
	} `json:"_links"`
	LatestLedger int64 `json:"latest_ledger,omitempty"`
}

// UnmarshalJSON decodes an asset record, requiring its flags object; see
// requireFlagsObject for why an absent key must be an error rather than an
// all-false flag set.
func (s *AssetStat) UnmarshalJSON(b []byte) error {
	type wire AssetStat
	var w wire
	if err := json.Unmarshal(b, &w); err != nil {
		return fmt.Errorf("horizon: decode asset: %w", err)
	}
	if err := requireFlagsObject(b); err != nil {
		return err
	}
	*s = AssetStat(w)
	return nil
}

// AccountThresholds is the account's signing-threshold set, as Horizon names
// it on the /accounts record.
type AccountThresholds struct {
	Low  int `json:"low_threshold"`
	Med  int `json:"med_threshold"`
	High int `json:"high_threshold"`
}

// Signer is one entry of Horizon's account signers array. `Key` is the signer
// identifier (a G… account, a T… pre-auth tx hash, or an ed25519 key), `Type`
// is Horizon's signer-type name, and `Weight` is the signing weight.
//
// The master key appears as an ed25519_public_key signer whose Key is the
// account ID. A weight-0 master key entry is how a signer-locked issuer reads:
// the account itself can no longer sign.
type Signer struct {
	Key    string `json:"key"`
	Weight int    `json:"weight"`
	Type   string `json:"type"`
}

// Account is the subset of Horizon's /accounts record that Assay reasons about.
type Account struct {
	AccountID    string `json:"account_id"`
	HomeDomain   string `json:"home_domain"`
	Flags        Flags  `json:"flags"`
	LatestLedger int64  `json:"latest_ledger,omitempty"`
	// Thresholds and Signers answer whether the account can still sign at all.
	// They are read by the mutability finding (#359).
	Thresholds AccountThresholds `json:"thresholds"`
	Signers    []Signer          `json:"signers"`
	// SigningKnown reports whether the record carried BOTH a thresholds object
	// and a signers array. It is false for fixtures captured before the
	// mutability finding read signing state, and for any response that omits
	// them; a check must never read an absent signers array as "no signers",
	// because that would turn "we did not look" into the reassurance that the
	// issuer is locked.
	SigningKnown bool `json:"-"`
}

// UnmarshalJSON decodes an account record, requiring its flags object; see
// requireFlagsObject for why an absent key must be an error rather than an
// all-false flag set. Thresholds and signers are optional at decode time so
// older fixtures keep loading, but their presence is recorded in
// SigningKnown rather than inferred from a nil/zero value.
func (a *Account) UnmarshalJSON(b []byte) error {
	type wire Account
	var w wire
	if err := json.Unmarshal(b, &w); err != nil {
		return fmt.Errorf("horizon: decode account: %w", err)
	}
	if err := requireFlagsObject(b); err != nil {
		return err
	}
	var presence struct {
		Thresholds json.RawMessage `json:"thresholds"`
		Signers    json.RawMessage `json:"signers"`
	}
	if err := json.Unmarshal(b, &presence); err != nil {
		return fmt.Errorf("horizon: decode account: %w", err)
	}
	w.SigningKnown = presence.Thresholds != nil && presence.Signers != nil
	*a = Account(w)
	return nil
}

// MasterKeyWeight returns the account's master key weight and the thresholds
// that decide whether a transaction still needs a signature.
//
// The second return is false when the record did not publish signers and
// thresholds; callers must treat that as "signing state unknown", never as a
// weight of zero. When Horizon omits the master-key entry from signers, the
// master weight is Stellar's default of 1.
func (a *Account) MasterKeyWeight() (weight int, thresholds AccountThresholds, known bool) {
	if a == nil || !a.SigningKnown {
		return 0, AccountThresholds{}, false
	}
	for _, s := range a.Signers {
		if s.Key == a.AccountID && s.Type == "ed25519_public_key" {
			return s.Weight, a.Thresholds, true
		}
	}
	return 1, a.Thresholds, true
}

// OtherSignerWeight returns the total weight of every signer that is not the
// account's master key, and whether the record published signing state.
func (a *Account) OtherSignerWeight() (weight int, known bool) {
	if a == nil || !a.SigningKnown {
		return 0, false
	}
	for _, s := range a.Signers {
		if s.Key == a.AccountID && s.Type == "ed25519_public_key" {
			continue
		}
		if s.Weight > 0 {
			weight += s.Weight
		}
	}
	return weight, true
}

// TrustlineBalance is a single credit-trustline entry from the balances array
// of Horizon's /accounts/{id} response.
//
// Field names are the Horizon wire names verified against
// https://developers.stellar.org/api/horizon/resources/accounts (2026-09-24)
// and the CAP-0035 specification. Do not rename them.
type TrustlineBalance struct {
	AssetType   string `json:"asset_type"`
	AssetCode   string `json:"asset_code"`
	AssetIssuer string `json:"asset_issuer"`
	// IsAuthorized reports whether the issuer has authorized this trustline
	// to transact (send and receive). An unauthorized trustline is frozen.
	IsAuthorized bool `json:"is_authorized"`
	// IsAuthorizedToMaintainLiabilities reports a partial freeze state
	// (CAP-0018): the trustline cannot send or receive but existing open offers
	// remain active. This is a SetTrustLineFlagsOp issued by the issuer.
	IsAuthorizedToMaintainLiabilities bool `json:"is_authorized_to_maintain_liabilities"`
	// IsClawbackEnabled reports whether the issuer's clawback power applies
	// to this specific trustline. Under CAP-0035 this flag is fixed when the
	// trustline is created: a holder who opened before the issuer set
	// auth_clawback_enabled is not exposed even if the issuer's account flag
	// is currently set. SetTrustLineFlagsOp cannot add it retroactively.
	IsClawbackEnabled bool  `json:"is_clawback_enabled"`
	LatestLedger      int64 `json:"latest_ledger,omitempty"`
}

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
			if rootSeq, err := c.LatestLedger(ctx); err == nil && rootSeq > 0 {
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
