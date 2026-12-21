package main

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/use-assay/assay/internal/stellarexpert"
)

// snapshotSchema is the snapshot file's format version. A file with any other
// version is refused by the report rather than guessed at.
const snapshotSchema = 1

// The three things a lookup can record. An error is not an observation: it
// says the source could not be read, never that the address is unlisted.
const (
	statusListed    = "listed"
	statusNotListed = "not_listed"
	statusError     = "error"
)

// adverseTags are the directory tags that escalate a reputation (#388).
var adverseTags = []string{"malicious", "unsafe"}

// Target is one address to look up and the group it was chosen for (eval,
// sample-malicious, ...), which the report breaks numbers down by.
type Target struct {
	Address string
	Group   string
}

// Entry is one address's directory answer on one day.
type Entry struct {
	Address string   `json:"address"`
	Group   string   `json:"group"`
	Status  string   `json:"status"`
	Name    string   `json:"name,omitempty"`
	Domain  string   `json:"domain,omitempty"`
	Tags    []string `json:"tags,omitempty"`
	Error   string   `json:"error,omitempty"`
	// FetchedAt is when this lookup's answer was produced.
	FetchedAt string `json:"fetched_at"`
}

// Snapshot is one day's answers for the whole address set, sorted by address.
type Snapshot struct {
	Schema     int     `json:"schema"`
	Date       string  `json:"date"`
	Source     string  `json:"source"`
	StartedAt  string  `json:"started_at"`
	FinishedAt string  `json:"finished_at"`
	Entries    []Entry `json:"entries"`
}

var addressRe = regexp.MustCompile(`^[GC][A-Z2-7]{55}$`)

// parseAddressList reads "ADDRESS [GROUP]" lines; blank lines and # comments
// are skipped. A duplicate address keeps its first group.
func parseAddressList(r io.Reader) ([]Target, error) {
	var out []Target
	seen := map[string]bool{}
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line := sc.Text()
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if len(fields) > 2 || !addressRe.MatchString(fields[0]) {
			return nil, fmt.Errorf("line %d: want ADDRESS [GROUP], got %q", n, sc.Text())
		}
		t := Target{Address: fields[0], Group: "unspecified"}
		if len(fields) == 2 {
			t.Group = fields[1]
		}
		if seen[t.Address] {
			continue
		}
		seen[t.Address] = true
		out = append(out, t)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read issuers: %w", err)
	}
	if len(out) == 0 {
		return nil, errors.New("no addresses")
	}
	return out, nil
}

// Directory is the part of stellarexpert.Client a snapshot uses.
type Directory interface {
	Directory(ctx context.Context, address string, opts ...stellarexpert.LookupOption) (stellarexpert.Answer[stellarexpert.DirectoryEntry], error)
	DirectoryURL(address string) string
}

// newDirectory returns a StellarExpert client with caching off: every lookup
// in a snapshot must be a fresh read.
func newDirectory(base string) *stellarexpert.Client {
	return stellarexpert.NewWithOptions(base, stellarexpert.Options{})
}

// takeSnapshot looks up every target once, pausing delay between lookups.
func takeSnapshot(ctx context.Context, d Directory, targets []Target, delay time.Duration, now func() time.Time) *Snapshot {
	start := now().UTC()
	s := &Snapshot{
		Schema:    snapshotSchema,
		Date:      start.Format(time.DateOnly),
		Source:    d.DirectoryURL("") + "{address}",
		StartedAt: start.Format(time.RFC3339),
	}
	for i, t := range targets {
		if i > 0 && delay > 0 {
			select {
			case <-ctx.Done():
			case <-time.After(delay):
			}
		}
		e := Entry{Address: t.Address, Group: t.Group}
		a, err := d.Directory(ctx, t.Address)
		switch {
		case err != nil:
			e.Status, e.Error = statusError, err.Error()
			e.FetchedAt = now().UTC().Format(time.RFC3339)
		case a.Value == nil:
			e.Status = statusNotListed
			e.FetchedAt = a.FetchedAt.UTC().Format(time.RFC3339)
		default:
			e.Status = statusListed
			e.Name, e.Domain = a.Value.Name, a.Value.Domain
			e.Tags = append([]string(nil), a.Value.Tags...)
			sort.Strings(e.Tags)
			e.FetchedAt = a.FetchedAt.UTC().Format(time.RFC3339)
		}
		s.Entries = append(s.Entries, e)
	}
	sort.Slice(s.Entries, func(i, j int) bool { return s.Entries[i].Address < s.Entries[j].Address })
	s.FinishedAt = now().UTC().Format(time.RFC3339)
	return s
}

// writeSnapshot writes s to DIR/DATE.json and rewrites DIR/SHA256SUMS over
// every snapshot in DIR. It refuses to replace a day already written: a
// second run the same day would silently overwrite an observation.
func writeSnapshot(dir string, s *Snapshot) (string, error) {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return "", fmt.Errorf("snapshot dir: %w", err)
	}
	path := filepath.Join(dir, s.Date+".json")
	b, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return "", fmt.Errorf("encode snapshot: %w", err)
	}
	b = append(b, '\n')
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o644)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return "", fmt.Errorf("%s already exists: one snapshot per day", path)
		}
		return "", fmt.Errorf("create %s: %w", path, err)
	}
	if _, err := f.Write(b); err != nil {
		_ = f.Close()
		return "", fmt.Errorf("write %s: %w", path, err)
	}
	if err := f.Close(); err != nil {
		return "", fmt.Errorf("close %s: %w", path, err)
	}
	return path, writeChecksums(dir)
}

func snapshotFiles(dir string) ([]string, error) {
	names, err := filepath.Glob(filepath.Join(dir, "????-??-??.json"))
	if err != nil {
		return nil, fmt.Errorf("list snapshots: %w", err)
	}
	sort.Strings(names)
	return names, nil
}

// writeChecksums writes sha256sum-compatible lines for every snapshot in dir,
// so `sha256sum -c SHA256SUMS` verifies the committed data.
func writeChecksums(dir string) error {
	names, err := snapshotFiles(dir)
	if err != nil {
		return err
	}
	var sb strings.Builder
	for _, name := range names {
		b, err := os.ReadFile(name)
		if err != nil {
			return fmt.Errorf("checksum %s: %w", name, err)
		}
		sum := sha256.Sum256(b)
		fmt.Fprintf(&sb, "%s  %s\n", hex.EncodeToString(sum[:]), filepath.Base(name))
	}
	if err := os.WriteFile(filepath.Join(dir, "SHA256SUMS"), []byte(sb.String()), 0o644); err != nil {
		return fmt.Errorf("write SHA256SUMS: %w", err)
	}
	return nil
}

// loadSnapshots reads every snapshot in dir, oldest first.
func loadSnapshots(dir string) ([]*Snapshot, error) {
	names, err := snapshotFiles(dir)
	if err != nil {
		return nil, err
	}
	var out []*Snapshot
	for _, name := range names {
		b, err := os.ReadFile(name)
		if err != nil {
			return nil, fmt.Errorf("read snapshot: %w", err)
		}
		var s Snapshot
		if err := json.Unmarshal(b, &s); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if s.Schema != snapshotSchema {
			return nil, fmt.Errorf("%s: schema %d, want %d", name, s.Schema, snapshotSchema)
		}
		out = append(out, &s)
	}
	return out, nil
}
