package clockskew

import (
	"context"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestRecordAtSkewBoundaries(t *testing.T) {
	server := time.Date(2026, 11, 19, 8, 0, 0, 0, time.UTC)
	header := server.Format(http.TimeFormat)
	r := NewRecorder()
	ctx := WithRecorder(context.Background(), r)
	for _, offset := range []time.Duration{-Threshold, 0, Threshold} {
		Record(ctx, "source", "url", header, server.Add(offset))
	}
	Record(ctx, "source", "url", "", server.Add(time.Hour))
	if got := r.Observations(); len(got) != 0 {
		t.Fatalf("in-range or missing Date recorded: %+v", got)
	}

	// A scan can also run without a recorder, even with a valid, skewed Date.
	Record(context.Background(), "source", "url", header, server.Add(time.Hour))
	Record(WithRecorder(context.Background(), nil), "source", "url", header, server.Add(time.Hour))

	local := server.In(time.FixedZone("UTC+8", 8*60*60))
	Record(ctx, "source", "url", header, local.Add(Threshold+1500*time.Millisecond))
	Record(ctx, "source", "url", header, local.Add(-Threshold-time.Second))
	want := []Observation{
		{Source: "source", URL: "url", ServerTime: "2026-11-19T08:00:00Z", ObservedAt: "2026-11-19T07:54:59Z", SkewSeconds: -301, ThresholdSeconds: 300},
		{Source: "source", URL: "url", ServerTime: "2026-11-19T08:00:00Z", ObservedAt: "2026-11-19T08:05:01Z", SkewSeconds: 301, ThresholdSeconds: 300},
	}
	if got := r.Observations(); !slices.Equal(got, want) {
		t.Fatalf("got %+v, want %+v", got, want)
	}
}

func TestObservationsOrderAndIsolation(t *testing.T) {
	r := NewRecorder()
	ctx := WithRecorder(context.Background(), r)
	base := time.Date(2026, 11, 19, 8, 0, 0, 0, time.UTC)
	add := func(source, url string, server, observed int) {
		Record(ctx, source, url, base.Add(time.Duration(server)*time.Minute).Format(http.TimeFormat), base.Add(time.Duration(observed)*time.Minute))
	}
	// Reverse report order, with a tie at every level of the sort key.
	add("b", "/1", 0, 6)
	add("a", "/2", 0, 7)
	add("a", "/1", 1, 9)
	add("a", "/1", 0, 11)
	add("a", "/1", 0, 10)
	snapshot := r.Observations()
	var skews []int64
	for _, obs := range snapshot {
		skews = append(skews, obs.SkewSeconds)
	}
	if want := []int64{600, 660, 480, 420, 360}; !slices.Equal(skews, want) {
		t.Fatalf("skews in report order = %v, want %v", skews, want)
	}
	snapshot[0].Source = "changed by caller"
	if got := r.Observations(); got[0].Source != "a" || got[0].SkewSeconds != 600 {
		t.Fatalf("caller changed the recorder: %+v", got)
	}
}

func TestConcurrentRecordAndSnapshot(t *testing.T) {
	r := NewRecorder()
	ctx := WithRecorder(context.Background(), r)
	base := time.Date(2026, 11, 19, 8, 0, 0, 0, time.UTC)
	const writers = 16
	var wg sync.WaitGroup
	for i := range writers {
		wg.Go(func() {
			Record(ctx, "source", "url", base.Format(http.TimeFormat), base.Add(time.Hour+time.Duration(i)*time.Second))
			if got := r.Observations(); !slices.IsSortedFunc(got, func(a, b Observation) int { return strings.Compare(a.ObservedAt, b.ObservedAt) }) {
				t.Errorf("unordered intermediate snapshot: %+v", got)
			}
		})
	}
	wg.Wait()
	got := r.Observations()
	if len(got) != writers {
		t.Fatalf("got %d observations, want %d", len(got), writers)
	}
	for i, obs := range got {
		if want := int64(3600 + i); obs.SkewSeconds != want {
			t.Errorf("observation %d: skew %d, want %d", i, obs.SkewSeconds, want)
		}
	}
}
