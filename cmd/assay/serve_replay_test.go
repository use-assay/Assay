package main

import (
	"context"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/use-assay/assay/internal/mechanics"
	"github.com/use-assay/assay/internal/replay"
	"github.com/use-assay/assay/internal/scan"
)

// e2eReplayDir is the recording the browser end-to-end tests serve with
// `assay serve -replay` (#612).
const e2eReplayDir = "../../internal/api/testdata/e2e/replay"

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestServeRecordingFlags(t *testing.T) {
	t.Run("neither flag leaves the transport alone", func(t *testing.T) {
		s := scan.NewWithOptions(scan.DefaultOptions())
		before := s.Horizon.HTTP.Transport
		finish, err := serveRecording(s, "", "", quietLog())
		if err != nil {
			t.Fatal(err)
		}
		finish()
		if s.Horizon.HTTP.Transport != before {
			t.Fatal("transport replaced without -record or -replay")
		}
	})
	t.Run("replay replaces every fetcher's transport", func(t *testing.T) {
		s := scan.NewWithOptions(scan.DefaultOptions())
		if _, err := serveRecording(s, "", e2eReplayDir, quietLog()); err != nil {
			t.Fatal(err)
		}
		for name, c := range map[string]any{
			"horizon": s.Horizon.HTTP.Transport, "toml": s.Toml.HTTP.Transport,
			"expert": s.Expert.HTTP.Transport, "lists": s.Lists.HTTP.Transport,
		} {
			if _, ok := c.(*replay.Replayer); !ok {
				t.Errorf("%s transport is %T, want *replay.Replayer", name, c)
			}
		}
	})
	t.Run("a missing recording is refused at startup", func(t *testing.T) {
		s := scan.NewWithOptions(scan.DefaultOptions())
		if _, err := serveRecording(s, "", t.TempDir(), quietLog()); err == nil {
			t.Fatal("serve accepted a replay directory with no manifest")
		}
	})
	t.Run("record writes the manifest when the server stops", func(t *testing.T) {
		dir := filepath.Join(t.TempDir(), "rec")
		s := scan.NewWithOptions(scan.DefaultOptions())
		finish, err := serveRecording(s, dir, "", quietLog())
		if err != nil {
			t.Fatal(err)
		}
		finish()
		if _, err := os.Stat(filepath.Join(dir, replay.ManifestName)); err != nil {
			t.Fatalf("no manifest after shutdown: %v", err)
		}
	})
	t.Run("record and replay together are a usage error", func(t *testing.T) {
		err := runServe([]string{"-record", t.TempDir(), "-replay", t.TempDir()}, quietLog())
		if err == nil || !strings.Contains(err.Error(), "mutually exclusive") {
			t.Fatalf("err = %v, want mutually exclusive", err)
		}
	})
}

// TestE2EReplayReproducesUIStates keeps the committed recording honest without
// a browser: every state the UI tests assert must come out of a replayed scan
// exactly as named, so a re-recording that silently lost a source fails here,
// in the ordinary Go job, rather than only in the browser job.
func TestE2EReplayReproducesUIStates(t *testing.T) {
	t.Setenv("ASSAY_HORIZON_URL", "")
	s := scan.NewWithOptions(scan.DefaultOptions())
	if _, err := serveRecording(s, "", e2eReplayDir, quietLog()); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		asset        string
		severity     mechanics.Severity
		base         mechanics.Severity
		undetermined []string
	}{
		{"AQUA-GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA", mechanics.Clear, mechanics.Clear, nil},
		{"USDZ-GAKTLPC4ZV37SSCITQ5IS5AQ4WPF4CF4VZJQPPAROSGXMYOATF5U6XPR", mechanics.High, mechanics.High, nil},
		{"DOGE-GA22IDJNHUMC3XKUCCBFNTQIJOUBWINC5GCXHLJ2V6KZ3OWAXCULNQ7P", mechanics.Critical, mechanics.Clear, nil},
		{"USDC-GA5ZSEJYB37JRC5AVCIA5MOP4RHTM335X2KGX3IHOJAPP5RE34K4KZVN", mechanics.Medium, mechanics.Medium, []string{"reputation"}},
	} {
		t.Run(tc.asset[:strings.Index(tc.asset, "-")], func(t *testing.T) {
			a, err := scan.ParseAsset(tc.asset)
			if err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			rep, err := s.Scan(ctx, a)
			if err != nil {
				t.Fatalf("replayed scan: %v", err)
			}
			if rep.Severity != tc.severity || rep.Base != tc.base {
				t.Errorf("severity %s (base %s), want %s (base %s)", rep.Severity, rep.Base, tc.severity, tc.base)
			}
			if got := strings.Join(rep.UndeterminedChecks, ","); got != strings.Join(tc.undetermined, ",") {
				t.Errorf("undetermined checks %q, want %q", got, strings.Join(tc.undetermined, ","))
			}
		})
	}

	t.Run("not found", func(t *testing.T) {
		a, _ := scan.ParseAsset("NOPE-GBNZILSTVQZ4R7IKQDGHYGY2QXL5QOFJYQMXPKWRRM5PAV7Y4M67AQUA")
		if _, err := s.Scan(context.Background(), a); err == nil {
			t.Fatal("the not-found subject scanned successfully")
		}
	})
}
