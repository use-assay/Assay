package api

import (
	"sync"
	"time"
)

// SchedulerState records the health of the scheduled observation loop started
// by `assay serve -observe`. The scheduler runs in a goroutine and otherwise
// reports only to the log, so an operator cannot tell from /readyz or /metrics
// that it stopped and history is going stale. This type is the shared record
// the scheduler writes and the HTTP handlers read.
//
// The zero value is not configured. Use NewSchedulerState to create one.
type SchedulerState struct {
	// Now overrides the clock used for timestamps and ages. Tests set it;
	// production leaves it nil.
	Now func() time.Time

	mu          sync.Mutex
	interval    time.Duration
	configured  bool
	lastStart   time.Time
	lastSuccess time.Time
	failures    uint64
	lastError   string
}

// NewSchedulerState returns a configured scheduler state for the given
// interval between rounds.
func NewSchedulerState(interval time.Duration) *SchedulerState {
	return &SchedulerState{interval: interval, configured: true}
}

func (s *SchedulerState) now() time.Time {
	if s != nil && s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

// RecordStart records that a scheduled round began.
func (s *SchedulerState) RecordStart() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastStart = s.now()
}

// RecordSuccess records that a scheduled round completed without failures.
func (s *SchedulerState) RecordSuccess() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lastSuccess = s.now()
	s.lastError = ""
}

// RecordFailure records a failed scheduled scan or round. The failure count is
// cumulative; the last success time is left unchanged so its age keeps growing
// until a round succeeds.
func (s *SchedulerState) RecordFailure(err error) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failures++
	if err != nil {
		s.lastError = err.Error()
	}
}

// SchedulerStatus is the scheduler state exposed in /readyz and /metrics.
type SchedulerStatus struct {
	// Status is not_configured, never_succeeded, ok, failing, or stale.
	Status string `json:"status"`
	// IntervalSecs is the configured interval between rounds.
	IntervalSecs int64 `json:"interval_secs"`
	// LastStart is when the most recent round began; absent if none has run.
	LastStart *time.Time `json:"last_start,omitempty"`
	// LastSuccess is when the most recent successful round completed; absent
	// if none has succeeded.
	LastSuccess *time.Time `json:"last_success,omitempty"`
	// LastStartAgeSecs is seconds since LastStart, or -1 when none has run.
	LastStartAgeSecs int64 `json:"last_start_age_secs"`
	// LastSuccessAgeSecs is seconds since LastSuccess, or -1 when none has
	// succeeded.
	LastSuccessAgeSecs int64 `json:"last_success_age_secs"`
	// Failures is the cumulative count of failed scheduled scans.
	Failures uint64 `json:"failures"`
	// LastError is the most recent failure message, if any.
	LastError string `json:"last_error,omitempty"`
}

// Snapshot returns the scheduler state measured against its own clock.
func (s *SchedulerState) Snapshot() SchedulerStatus {
	if s == nil {
		return SchedulerStatus{Status: "not_configured", LastStartAgeSecs: -1, LastSuccessAgeSecs: -1}
	}
	return s.SnapshotAt(s.now())
}

// SnapshotAt returns the scheduler state measured against now.
func (s *SchedulerState) SnapshotAt(now time.Time) SchedulerStatus {
	if s == nil {
		return SchedulerStatus{Status: "not_configured", LastStartAgeSecs: -1, LastSuccessAgeSecs: -1}
	}
	s.mu.Lock()
	defer s.mu.Unlock()

	st := SchedulerStatus{
		IntervalSecs:       int64(s.interval.Seconds()),
		LastStartAgeSecs:   -1,
		LastSuccessAgeSecs: -1,
		Failures:           s.failures,
		LastError:          s.lastError,
	}
	if !s.configured {
		st.Status = "not_configured"
		return st
	}
	if !s.lastStart.IsZero() {
		t := s.lastStart
		st.LastStart = &t
		age := int64(now.Sub(t).Seconds())
		if age < 0 {
			age = 0
		}
		st.LastStartAgeSecs = age
	}
	if !s.lastSuccess.IsZero() {
		t := s.lastSuccess
		st.LastSuccess = &t
		age := int64(now.Sub(t).Seconds())
		if age < 0 {
			age = 0
		}
		st.LastSuccessAgeSecs = age
	}

	switch {
	case s.lastSuccess.IsZero():
		st.Status = "never_succeeded"
	case s.lastError != "" && s.lastStart.After(s.lastSuccess):
		st.Status = "failing"
	case s.interval > 0 && now.Sub(s.lastSuccess) > 2*s.interval:
		st.Status = "stale"
	default:
		st.Status = "ok"
	}
	return st
}
