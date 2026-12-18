package main

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"time"

	"github.com/use-assay/assay/internal/stellarexpert"
)

// listingPageSize is the directory listing's largest page.
const listingPageSize = 200

// lister pages StellarExpert's directory listing. The scanner never reads the
// listing, so the stellarexpert client has no method for it; this is the
// tool's own small reader.
type lister struct {
	base string
	http *http.Client
}

func newHTTP(base string) *lister {
	if base == "" {
		base = os.Getenv("ASSAY_STELLAREXPERT_URL")
	}
	if base == "" {
		base = stellarexpert.DefaultURL
	}
	return &lister{base: base, http: &http.Client{Timeout: 30 * time.Second}}
}

type listingRecord struct {
	Address     string   `json:"address"`
	PagingToken string   `json:"paging_token"`
	Tags        []string `json:"tags"`
}

// listTag returns every address carrying tag and not carrying without (if
// set), reading at most maxPages pages (0: all of them) with delay between
// pages.
func listTag(ctx context.Context, l *lister, tag, without string, maxPages int, delay time.Duration) ([]string, error) {
	var out []string
	cursor := ""
	for page := 0; maxPages == 0 || page < maxPages; page++ {
		if page > 0 && delay > 0 {
			select {
			case <-ctx.Done():
				return nil, fmt.Errorf("listing: %w", ctx.Err())
			case <-time.After(delay):
			}
		}
		q := url.Values{}
		q.Add("tag[]", tag)
		q.Set("order", "asc")
		q.Set("limit", fmt.Sprint(listingPageSize))
		if cursor != "" {
			q.Set("cursor", cursor)
		}
		recs, err := l.page(ctx, l.base+"/explorer/directory?"+q.Encode())
		if err != nil {
			return nil, err
		}
		for _, r := range recs {
			if without == "" || !hasTag(r.Tags, without) {
				out = append(out, r.Address)
			}
		}
		if len(recs) < listingPageSize {
			break
		}
		cursor = recs[len(recs)-1].PagingToken
	}
	return out, nil
}

func hasTag(tags []string, tag string) bool {
	for _, t := range tags {
		if t == tag {
			return true
		}
	}
	return false
}

func (l *lister) page(ctx context.Context, target string) ([]listingRecord, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, fmt.Errorf("listing request: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	resp, err := l.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("listing %s: %w", target, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("get %s: status %d", target, resp.StatusCode)
	}
	var body struct {
		Embedded struct {
			Records []listingRecord `json:"records"`
		} `json:"_embedded"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, stellarexpert.MaxBody)).Decode(&body); err != nil {
		return nil, fmt.Errorf("get %s: %w", target, err)
	}
	return body.Embedded.Records, nil
}

// pickSample returns up to n distinct G accounts from listed, the ones with
// the lowest sha256(address). The order a listing is paged in (by address)
// would bias a prefix; hashing does not, and anyone holding the same listing
// picks the same sample. Contracts (C...) are left out: the question is about
// issuers, which are accounts.
func pickSample(listed []string, n int) []string {
	seen := map[string]bool{}
	var accounts []string
	for _, a := range listed {
		if len(a) == 56 && a[0] == 'G' && !seen[a] {
			seen[a] = true
			accounts = append(accounts, a)
		}
	}
	key := func(a string) string {
		s := sha256.Sum256([]byte(a))
		return string(s[:])
	}
	sort.Slice(accounts, func(i, j int) bool { return key(accounts[i]) < key(accounts[j]) })
	if len(accounts) > n {
		accounts = accounts[:n]
	}
	sort.Strings(accounts)
	return accounts
}

func countAccounts(listed []string) int {
	seen := map[string]bool{}
	for _, a := range listed {
		if len(a) == 56 && a[0] == 'G' {
			seen[a] = true
		}
	}
	return len(seen)
}
