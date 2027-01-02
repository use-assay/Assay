package api

import (
	"strconv"
	"testing"
	"time"
)

func TestRateLimiterEvictsOnlyIdleClients(t *testing.T) {
	for _, size := range []int{3, limiterMaxClients} {
		t.Run(strconv.Itoa(size), func(t *testing.T) {
			now := time.Unix(0, 0)
			l := NewRateLimiter(1, 1)
			l.now = func() time.Time { return now }
			l.Allow("expired")
			now = now.Add(time.Second)
			l.Allow("boundary")
			// Seed the rest directly to avoid thousands of scans of the map.
			for i := 2; i < size; i++ {
				l.clients[strconv.Itoa(i)] = &limiterBucket{last: now}
			}
			now = now.Add(limiterIdleEvict)
			l.Allow("2")
			l.Allow("new")
			if _, ok := l.clients["expired"]; ok {
				t.Error("client idle longer than the cutoff survived")
			}
			if len(l.clients) != size || l.clients["boundary"] == nil || l.clients["new"] == nil {
				t.Errorf("expected only the expired bucket to be replaced; got %d buckets", len(l.clients))
			}
			if ok, _ := l.Allow("2"); ok {
				t.Error("active client got a fresh burst after eviction")
			}
		})
	}
}

func TestRateLimiterTrimsOverflow(t *testing.T) {
	now := time.Unix(0, 0)
	l := NewRateLimiter(1, 1)
	for i := 0; i <= limiterMaxClients; i++ {
		l.clients[strconv.Itoa(i)] = &limiterBucket{last: now}
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.evictIdleLocked(now)
	// Map order is unspecified, so only assert the number retained.
	if len(l.clients) != limiterMaxClients {
		t.Errorf("got %d buckets, want %d", len(l.clients), limiterMaxClients)
	}
}
