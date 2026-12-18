package cache

import (
	"errors"
	"strconv"
	"testing"
	"time"
)

// A server is asked about ever-new assets, so most keys are looked up once and
// never again. Neither their entries nor their flights may outlive the TTL by
// more than one sweep (#618).
func TestKeysNeverReadAgainAreDropped(t *testing.T) {
	const perTTL, ttls = 100, 20
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	ttl := time.Minute
	c := New[int](ttl, WithClock(func() time.Time { return now }))

	for i := range perTTL * ttls {
		_, _, err := c.GetOrFetch(strconv.Itoa(i), func() (Entry[int], error) {
			if i%10 == 0 {
				return Entry[int]{}, errors.New("source down")
			}
			return Entry[int]{Value: i}, nil
		})
		if failed := i%10 == 0; failed != (err != nil) {
			t.Fatalf("key %d: err = %v", i, err)
		}
		if got := c.Len(); got > 2*perTTL {
			t.Fatalf("after %d one-off keys the cache holds %d entries, want at most two TTLs' worth (%d)",
				i+1, got, 2*perTTL)
		}
		now = now.Add(ttl / perTTL)
	}
	if n := len(c.flights); n != 0 {
		t.Errorf("%d finished flights are still retained", n)
	}
}
