package attester

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/use-assay/assay/internal/horizon"
)

func TestWatcherRunLogsOneFlagTransitionAndStops(t *testing.T) {
	srv, _ := newFixtureHorizon(t)
	_ = srv

	h := horizon.New(srv.URL)
	w := NewWatcher(watchConfig(t), h)
	if err := w.Init(context.Background()); err != nil {
		t.Fatalf("Init: %v", err)
	}

	ctx, cancel := context.WithCancel(context.Background())
	transitions := make(chan FlagTransition, 4)
	done := make(chan error, 1)
	go func() {
		done <- w.Run(ctx, 5*time.Millisecond, func(tr FlagTransition) {
			transitions <- tr
		}, func(err error) {
			t.Errorf("watch error: %v", err)
		})
	}()

	select {
	case tr := <-transitions:
		if tr.From == tr.To {
			t.Fatalf("logged unchanged flags: %+v", tr)
		}
	case <-time.After(time.Second):
		t.Fatal("watcher did not log the fixture transition")
	}

	select {
	case extra := <-transitions:
		t.Fatalf("unchanged poll logged an extra transition: %+v", extra)
	case <-time.After(15 * time.Millisecond):
	}

	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("Run error = %v, want context cancellation", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Run did not stop after context cancellation")
	}
}
