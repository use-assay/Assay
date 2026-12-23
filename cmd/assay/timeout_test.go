package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/use-assay/assay/internal/api"
	"github.com/use-assay/assay/internal/mechanics"
)

// deadlineDeps returns deps whose scan records how far away its context's
// deadline was when the scan started (#757).
func deadlineDeps(t *testing.T) (commandDeps, *time.Duration, *int) {
	t.Helper()
	d, _, _, _ := deps(testReport(), nil)
	var (
		mu        sync.Mutex
		remaining time.Duration
		calls     int
	)
	// Batch scans run on -parallel workers, so the record is locked; the
	// caller reads it only after runWith has returned.
	record := func(ctx context.Context) {
		mu.Lock()
		defer mu.Unlock()
		calls++
		deadline, ok := ctx.Deadline()
		if !ok {
			t.Error("scan context has no deadline")
			return
		}
		remaining = time.Until(deadline)
	}
	d.scan = func(ctx context.Context, _ mechanics.Asset) (*mechanics.Report, error) {
		record(ctx)
		return testReport(), nil
	}
	d.scanWithHolder = func(ctx context.Context, _ mechanics.Asset, _ string) (*mechanics.Report, error) {
		record(ctx)
		return testReport(), nil
	}
	return d, &remaining, &calls
}

func assertDeadline(t *testing.T, got, want time.Duration) {
	t.Helper()
	// The scan starts a moment after the context is made, so the remaining
	// time is at most the configured value and only slightly below it.
	if got > want || got < want-5*time.Second {
		t.Fatalf("scan deadline was %s away, want about %s", got, want)
	}
}

func TestTimeoutFlagSetsTheScanDeadline(t *testing.T) {
	asset := "USDC-" + cliIssuer
	for _, cmd := range []string{"scan", "attestation", "history"} {
		t.Run(cmd+" default", func(t *testing.T) {
			d, remaining, calls := deadlineDeps(t)
			if err := runWith([]string{cmd, asset}, d); err != nil {
				t.Fatalf("%s: %v", cmd, err)
			}
			if *calls != 1 {
				t.Fatalf("scan calls = %d, want 1", *calls)
			}
			assertDeadline(t, *remaining, defaultCommandTimeout)
		})
		t.Run(cmd+" custom", func(t *testing.T) {
			d, remaining, calls := deadlineDeps(t)
			if err := runWith([]string{cmd, "-timeout", "2m", asset}, d); err != nil {
				t.Fatalf("%s -timeout 2m: %v", cmd, err)
			}
			if *calls != 1 {
				t.Fatalf("scan calls = %d, want 1", *calls)
			}
			assertDeadline(t, *remaining, 2*time.Minute)
		})
	}
}

func TestTimeoutFlagAppliesToEveryBatchLine(t *testing.T) {
	d, remaining, calls := deadlineDeps(t)
	asset := "USDC-" + cliIssuer
	if err := runWith([]string{"scan", "-timeout", "90s", asset, "EURC-" + cliIssuer}, d); err != nil {
		t.Fatalf("scan: %v", err)
	}
	if *calls != 2 {
		t.Fatalf("scan calls = %d, want 2", *calls)
	}
	assertDeadline(t, *remaining, 90*time.Second)
}

func TestTimeoutFlagRejectsZeroAndNegative(t *testing.T) {
	asset := "USDC-" + cliIssuer
	for _, cmd := range []string{"scan", "attestation", "history"} {
		for _, value := range []string{"0", "0s", "-5s"} {
			t.Run(cmd+" "+value, func(t *testing.T) {
				d, _, calls := deadlineDeps(t)
				err := runWith([]string{cmd, "-timeout", value, asset}, d)
				if err == nil {
					t.Fatalf("%s -timeout %s: want an error", cmd, value)
				}
				if got := exitCodeForError(err); got != exitUsage {
					t.Fatalf("exit code = %d, want %d (usage): %v", got, exitUsage, err)
				}
				if *calls != 0 {
					t.Fatalf("scan ran %d times before the flag was rejected", *calls)
				}
			})
		}
	}
}

func TestServeRejectsNonPositiveScanTimeout(t *testing.T) {
	for _, value := range []string{"0", "-1s"} {
		t.Run(value, func(t *testing.T) {
			err := runServeContext(context.Background(), []string{"-scan-timeout", value, "-addr", "127.0.0.1:0"},
				slog.New(slog.NewTextHandler(io.Discard, nil)))
			if err == nil {
				t.Fatal("want an error")
			}
			var uerr *usageError
			if !errors.As(err, &uerr) {
				t.Fatalf("error = %v, want a usage error", err)
			}
		})
	}
}

func TestHTTPServerWriteTimeoutCoversALongScanTimeout(t *testing.T) {
	long := api.DefaultExposureTimeout + 5*time.Minute
	srv := newHTTPServer(":0", nil, long)
	if srv.WriteTimeout <= long {
		t.Fatalf("WriteTimeout = %s, must exceed the scan deadline %s", srv.WriteTimeout, long)
	}
	short := newHTTPServer(":0", nil, time.Second)
	if short.WriteTimeout < api.DefaultExposureTimeout+serverWriteTimeoutMargin {
		t.Fatalf("WriteTimeout = %s, must still cover the exposure deadline", short.WriteTimeout)
	}
}

func TestTimeoutFlagIsDocumented(t *testing.T) {
	doc, err := os.ReadFile(filepath.Join("..", "..", "docs", "cli.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"-timeout D", "-scan-timeout D", "default 30s"} {
		if !bytes.Contains(doc, []byte(want)) {
			t.Errorf("docs/cli.md does not mention %q", want)
		}
	}
	fs := flag.NewFlagSet("x", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	got := timeoutFlag(fs)
	if *got != 30*time.Second {
		t.Fatalf("default -timeout = %s, want 30s", *got)
	}
}
