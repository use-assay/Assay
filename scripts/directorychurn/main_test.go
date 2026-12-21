package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/use-assay/assay/internal/stellarexpert"
)

const (
	addrA = "GA22QHSHQEHDJS2ZOINSC77XPPQ24G5EFRJGVEIZLKC5FAW3PQ5XNSDQ"
	addrB = "GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN"
	addrC = "GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA"
)

func TestParseAddressList(t *testing.T) {
	in := "# header\n" + addrB + " eval\n\n" + addrA + "   # no group\n" + addrB + " dup\n"
	got, err := parseAddressList(strings.NewReader(in))
	if err != nil {
		t.Fatal(err)
	}
	want := []Target{{addrB, "eval"}, {addrA, "unspecified"}}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
	for _, bad := range []string{"NOTANADDRESS eval\n", addrA + " a b\n", "# only comments\n"} {
		if _, err := parseAddressList(strings.NewReader(bad)); err == nil {
			t.Errorf("%q: parsed, want an error", bad)
		}
	}
}

func TestPickSampleIsDeterministicAndAccountsOnly(t *testing.T) {
	contract := "CBYOPAMDL4VJ2GB4DGY7KXMZHVFXERL3NCMNLVK7DS72TJWDWMWUMK4D"
	listed := []string{addrC, contract, addrA, addrB, addrA}
	got := pickSample(listed, 2)
	again := pickSample([]string{addrB, addrA, addrC, contract}, 2)
	if !reflect.DeepEqual(got, again) {
		t.Fatalf("sample depends on listing order: %v vs %v", got, again)
	}
	if len(got) != 2 {
		t.Fatalf("got %d, want 2", len(got))
	}
	for _, a := range got {
		if a[0] != 'G' {
			t.Errorf("sample holds non-account %s", a)
		}
	}
	if n := countAccounts(listed); n != 3 {
		t.Errorf("countAccounts = %d, want 3", n)
	}
}

// fakeDirectory answers from a map; an address absent from both maps is
// unlisted.
type fakeDirectory struct {
	entries map[string]stellarexpert.DirectoryEntry
	fail    map[string]bool
	at      time.Time
}

func (f *fakeDirectory) Directory(_ context.Context, addr string, _ ...stellarexpert.LookupOption) (stellarexpert.Answer[stellarexpert.DirectoryEntry], error) {
	if f.fail[addr] {
		return stellarexpert.Answer[stellarexpert.DirectoryEntry]{}, errors.New("status 429")
	}
	if e, ok := f.entries[addr]; ok {
		return stellarexpert.Answer[stellarexpert.DirectoryEntry]{Value: &e, FetchedAt: f.at}, nil
	}
	return stellarexpert.Answer[stellarexpert.DirectoryEntry]{FetchedAt: f.at}, nil
}

func (f *fakeDirectory) DirectoryURL(addr string) string {
	return "https://api.stellar.expert/explorer/directory/" + addr
}

func TestTakeSnapshotRecordsFailuresAsErrorsNotUnlisted(t *testing.T) {
	at := time.Date(2026, 12, 18, 9, 0, 0, 0, time.UTC)
	d := &fakeDirectory{
		entries: map[string]stellarexpert.DirectoryEntry{
			addrA: {Address: addrA, Name: "Scam", Tags: []string{"unsafe", "malicious"}},
		},
		fail: map[string]bool{addrC: true},
		at:   at,
	}
	s := takeSnapshot(context.Background(), d, []Target{{addrC, "eval"}, {addrB, "eval"}, {addrA, "sample-malicious"}}, 0, func() time.Time { return at })
	if s.Date != "2026-12-18" || s.Source != "https://api.stellar.expert/explorer/directory/{address}" {
		t.Errorf("date %q source %q", s.Date, s.Source)
	}
	want := []Entry{
		{Address: addrA, Group: "sample-malicious", Status: statusListed, Name: "Scam", Tags: []string{"malicious", "unsafe"}, FetchedAt: "2026-12-18T09:00:00Z"},
		{Address: addrB, Group: "eval", Status: statusNotListed, FetchedAt: "2026-12-18T09:00:00Z"},
		{Address: addrC, Group: "eval", Status: statusError, Error: "status 429", FetchedAt: "2026-12-18T09:00:00Z"},
	}
	if !reflect.DeepEqual(s.Entries, want) {
		t.Fatalf("entries:\n got %+v\nwant %+v", s.Entries, want)
	}
}

func TestWriteSnapshotRefusesSecondRunAndWritesChecksums(t *testing.T) {
	dir := t.TempDir()
	s := &Snapshot{Schema: snapshotSchema, Date: "2026-12-18", Entries: []Entry{{Address: addrA, Status: statusNotListed}}}
	path, err := writeSnapshot(dir, s)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := writeSnapshot(dir, s); err == nil {
		t.Fatal("second snapshot for the same day was written")
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	sums, err := os.ReadFile(filepath.Join(dir, "SHA256SUMS"))
	if err != nil {
		t.Fatal(err)
	}
	if want := hex.EncodeToString(sum[:]) + "  2026-12-18.json\n"; string(sums) != want {
		t.Fatalf("SHA256SUMS = %q, want %q", sums, want)
	}
	got, err := loadSnapshots(dir)
	if err != nil || len(got) != 1 || got[0].Date != "2026-12-18" {
		t.Fatalf("loadSnapshots = %+v, %v", got, err)
	}
}

func snap(date string, entries ...Entry) *Snapshot {
	return &Snapshot{Schema: snapshotSchema, Date: date, Entries: entries}
}

func TestAnalyzeCountsAdverseChangesAndLifetimes(t *testing.T) {
	listed := func(addr string, tags ...string) Entry {
		return Entry{Address: addr, Group: "g", Status: statusListed, Tags: tags}
	}
	unlisted := func(addr string) Entry { return Entry{Address: addr, Group: "g", Status: statusNotListed} }
	failed := func(addr string) Entry { return Entry{Address: addr, Group: "g", Status: statusError} }

	a := analyze([]*Snapshot{
		snap("2026-12-01", listed(addrA, "malicious"), unlisted(addrB), listed(addrC, "issuer")),
		snap("2026-12-02", listed(addrA, "malicious", "unsafe"), listed(addrB, "unsafe"), failed(addrC)),
		snap("2026-12-03", listed(addrA, "malicious", "unsafe"), unlisted(addrB), listed(addrC, "issuer")),
	})
	if a.Observations != 9 || a.Errors != 1 {
		t.Errorf("observations %d errors %d, want 9 and 1", a.Observations, a.Errors)
	}
	// A: 2 intervals; B: 2; C: one 2-day interval across the failed lookup.
	if a.AddressDays != 6 {
		t.Errorf("address-days %d, want 6", a.AddressDays)
	}
	// unsafe added on A and on B (by listing); removed on B (by delisting).
	if a.AdverseAdded != 2 || a.AdverseRemoved != 1 {
		t.Errorf("adverse added %d removed %d, want 2 and 1", a.AdverseAdded, a.AdverseRemoved)
	}
	var kinds []string
	for _, e := range a.Events {
		kinds = append(kinds, e.Address[:4]+":"+e.Kind)
	}
	if want := []string{"GA22:tags", "GA5Z:listed", "GA5Z:delisted"}; !reflect.DeepEqual(kinds, want) {
		t.Errorf("events %v, want %v", kinds, want)
	}
	// A and C are listed throughout (censored both ends); B's one-day run is
	// complete.
	var complete []Run
	for _, r := range a.Runs {
		if !r.CensoredStart && !r.CensoredEnd {
			complete = append(complete, r)
		}
	}
	if len(a.Runs) != 3 || len(complete) != 1 || complete[0].Address != addrB || complete[0].Days != 1 {
		t.Errorf("runs %+v, want three with only B's 1-day run complete", a.Runs)
	}

	out := renderReport(a)
	for _, want := range []string{"Snapshots: 3 (2026-12-01 to 2026-12-03)", "| Added | 2 |", "3 adverse-tag changes in 6 address-days"} {
		if !strings.Contains(out, want) {
			t.Errorf("report lacks %q:\n%s", want, out)
		}
	}
}

func TestReportWithNoChangesGivesAnUpperBound(t *testing.T) {
	e := Entry{Address: addrA, Group: "g", Status: statusListed, Tags: []string{"malicious"}}
	var snaps []*Snapshot
	for d := 1; d <= 15; d++ {
		snaps = append(snaps, snap(fmt.Sprintf("2026-12-%02d", d), e))
	}
	out := renderReport(analyze(snaps))
	if !strings.Contains(out, "No adverse-tag change in 14 address-days") {
		t.Errorf("report:\n%s", out)
	}
	if out := renderReport(analyze(snaps[:1])); !strings.Contains(out, "no interval observed yet") {
		t.Errorf("single-snapshot report:\n%s", out)
	}
}

func TestListTagPagesThroughTheListing(t *testing.T) {
	var queries []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries = append(queries, r.URL.RawQuery)
		q := r.URL.Query()
		if q.Get("tag[]") != "malicious" || q.Get("limit") != "200" {
			http.Error(w, "bad query", http.StatusBadRequest)
			return
		}
		var recs []string
		n := listingPageSize
		if q.Get("cursor") != "" {
			n = 1
		}
		for i := 0; i < n; i++ {
			a := addrA
			if q.Get("cursor") != "" {
				a = addrB
			}
			tags := `["malicious"]`
			if i == 0 {
				tags = `["malicious","unsafe"]`
			}
			recs = append(recs, fmt.Sprintf(`{"address":%q,"paging_token":"p%d","tags":%s}`, a, i, tags))
		}
		_, _ = fmt.Fprintf(w, `{"_embedded":{"records":[%s]}}`, strings.Join(recs, ","))
	}))
	t.Cleanup(srv.Close)

	got, err := listTag(context.Background(), newHTTP(srv.URL), "malicious", "", 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != listingPageSize+1 || got[len(got)-1] != addrB {
		t.Fatalf("got %d addresses ending %s, want %d ending in the second page", len(got), got[len(got)-1], listingPageSize+1)
	}
	if len(queries) != 2 || !strings.Contains(queries[1], "cursor=p199") {
		t.Errorf("queries %v, want a second page from cursor p199", queries)
	}
	capped, err := listTag(context.Background(), newHTTP(srv.URL), "malicious", "", 1, 0)
	if err != nil || len(capped) != listingPageSize {
		t.Errorf("max-pages 1 read %d, %v; want one page", len(capped), err)
	}
	// Each page's first record also carries unsafe and is left out.
	only, err := listTag(context.Background(), newHTTP(srv.URL), "malicious", "unsafe", 0, 0)
	if err != nil || len(only) != listingPageSize-1 {
		t.Errorf("without unsafe read %d, %v; want %d", len(only), err, listingPageSize-1)
	}
}

func TestRunUsage(t *testing.T) {
	var out, errb strings.Builder
	if code := run(context.Background(), nil, &out, &errb); code != 2 {
		t.Errorf("no args: exit %d, want 2", code)
	}
	if code := run(context.Background(), []string{"snapshot"}, &out, &errb); code != 2 {
		t.Errorf("snapshot without flags: exit %d, want 2", code)
	}
	if code := run(context.Background(), []string{"report", t.TempDir()}, &out, &errb); code != 1 {
		t.Errorf("report of an empty dir: exit %d, want 1", code)
	}
}
