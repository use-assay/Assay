// Command directorychurn measures how stable StellarExpert's curated address
// directory is for a fixed set of addresses (#605): how often the adverse
// tags (malicious, unsafe) are added or removed, and how long listings last.
//
// It is a research tool, not part of the scanner. It reads the same endpoint
// the scanner reads (/explorer/directory/{address}) through the same client,
// so "not listed" means exactly what it means in a scan.
//
//	directorychurn sample   -tag malicious -n 50          > addresses
//	directorychurn snapshot -issuers FILE -out DIR         (once a day)
//	directorychurn report   DIR                           > findings
//
// A snapshot records what the source answered and nothing else: an address
// whose lookup failed is recorded as an error, never as "not listed", and the
// report treats it as a gap rather than an observation.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"time"
)

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

const usage = `usage:
  directorychurn sample   -tag TAG [-without-tag TAG] [-n N] [-group NAME] [-max-pages P] [-base URL]
  directorychurn snapshot -issuers FILE -out DIR [-delay D] [-base URL]
  directorychurn report   DIR`

var errUsage = errors.New(usage)

func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(stderr, usage)
		return 2
	}
	var err error
	switch args[0] {
	case "sample":
		err = runSample(ctx, args[1:], stdout, stderr)
	case "snapshot":
		err = runSnapshot(ctx, args[1:], stderr)
	case "report":
		err = runReport(args[1:], stdout, stderr)
	default:
		err = errUsage
	}
	if errors.Is(err, errUsage) || errors.Is(err, flag.ErrHelp) {
		_, _ = fmt.Fprintln(stderr, usage)
		return 2
	}
	if err != nil {
		_, _ = fmt.Fprintln(stderr, "directorychurn:", err)
		return 1
	}
	return 0
}

func runSample(ctx context.Context, args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("sample", flag.ContinueOnError)
	fs.SetOutput(stderr)
	tag := fs.String("tag", "", "directory tag to sample, e.g. malicious, unsafe or issuer")
	without := fs.String("without-tag", "", "leave out addresses that also carry this tag")
	n := fs.Int("n", 50, "how many accounts to pick")
	group := fs.String("group", "", "group label written beside each address (default: sample-TAG)")
	maxPages := fs.Int("max-pages", 0, "stop paging the listing after this many pages (0: read it all)")
	base := fs.String("base", "", "StellarExpert API root (default: the public one)")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("sample: %w", err)
	}
	if *tag == "" || *n <= 0 || fs.NArg() != 0 {
		return errUsage
	}
	if *group == "" {
		*group = "sample-" + *tag
	}
	listed, err := listTag(ctx, newHTTP(*base), *tag, *without, *maxPages, time.Second)
	if err != nil {
		return err
	}
	picked := pickSample(listed, *n)
	what := fmt.Sprintf("tagged %q", *tag)
	if *without != "" {
		what += fmt.Sprintf(" and not %q", *without)
	}
	_, _ = fmt.Fprintf(stdout, "# %s: %d of %d accounts %s, picked by lowest sha256(address); listing read %s\n",
		*group, len(picked), countAccounts(listed), what, time.Now().UTC().Format(time.RFC3339))
	for _, a := range picked {
		_, _ = fmt.Fprintf(stdout, "%s %s\n", a, *group)
	}
	return nil
}

func runSnapshot(ctx context.Context, args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("snapshot", flag.ContinueOnError)
	fs.SetOutput(stderr)
	issuers := fs.String("issuers", "", "address list: one ADDRESS [GROUP] per line, # comments")
	out := fs.String("out", "", "directory that holds the daily snapshots and SHA256SUMS")
	delay := fs.Duration("delay", time.Second, "pause between lookups, to stay well under the source's rate limit")
	base := fs.String("base", "", "StellarExpert API root (default: the public one)")
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("snapshot: %w", err)
	}
	if *issuers == "" || *out == "" || fs.NArg() != 0 {
		return errUsage
	}
	f, err := os.Open(*issuers)
	if err != nil {
		return fmt.Errorf("issuers: %w", err)
	}
	targets, err := parseAddressList(f)
	_ = f.Close()
	if err != nil {
		return fmt.Errorf("%s: %w", *issuers, err)
	}
	snap := takeSnapshot(ctx, newDirectory(*base), targets, *delay, time.Now)
	path, err := writeSnapshot(*out, snap)
	if err != nil {
		return err
	}
	var failed int
	for _, e := range snap.Entries {
		if e.Status == statusError {
			failed++
		}
	}
	_, _ = fmt.Fprintf(stderr, "wrote %s: %d addresses, %d lookups failed\n", path, len(snap.Entries), failed)
	return nil
}

func runReport(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("report", flag.ContinueOnError)
	fs.SetOutput(stderr)
	if err := fs.Parse(args); err != nil {
		return fmt.Errorf("report: %w", err)
	}
	if fs.NArg() != 1 {
		return errUsage
	}
	snaps, err := loadSnapshots(fs.Arg(0))
	if err != nil {
		return err
	}
	if len(snaps) == 0 {
		return fmt.Errorf("%s: no snapshots", fs.Arg(0))
	}
	_, err = io.WriteString(stdout, renderReport(analyze(snaps)))
	if err != nil {
		return fmt.Errorf("write report: %w", err)
	}
	return nil
}
