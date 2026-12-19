package attester

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net/http"
	"time"
)

// WebhookSink POSTs each watch event to a URL with an HMAC-SHA256 signature.
// See docs/NOTES_762_786.md for the issue's acceptance criteria (#786).
type WebhookSink struct {
	URL        string
	Secret     []byte
	Client     *http.Client
	MaxRetries int
	DLQ        DLQ
}

// DLQ is how the watch loop surfaces an event the sink could not deliver
// after exhausting its retry budget. Nil DLQ drops the event.
type DLQ interface {
	Record(ctx context.Context, event any, lastErr error) error
}

// Default retry budget. Chosen so a 30s transient outage does not spill
// into the DLQ, but a sustained outage does not block the watch loop.
const defaultWebhookMaxRetries = 5

// SignatureHeader is the header the receiver checks to authenticate the body.
const SignatureHeader = "X-Assay-Signature"

// Send POSTs the event as JSON, retrying with exponential backoff on
// non-2xx responses or transport errors. On final failure the event is
// recorded in the DLQ (if configured) and the caller is told it dropped.
func (s *WebhookSink) Send(ctx context.Context, event any) error {
	if s.URL == "" {
		return errors.New("attester: webhook sink has no URL")
	}
	body, err := json.Marshal(event)
	if err != nil {
		return fmt.Errorf("attester: marshal webhook event: %w", err)
	}
	client := s.Client
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	max := s.MaxRetries
	if max <= 0 {
		max = defaultWebhookMaxRetries
	}

	var lastErr error
	for attempt := 0; attempt <= max; attempt++ {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("attester: webhook context cancelled: %w", err)
		}
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return fmt.Errorf("attester: webhook context cancelled: %w", ctx.Err())
			case <-time.After(backoff(attempt)):
			}
		}
		lastErr = s.postOnce(ctx, client, body)
		if lastErr == nil {
			return nil
		}
	}
	if s.DLQ != nil {
		_ = s.DLQ.Record(ctx, event, lastErr)
	}
	return fmt.Errorf("attester: webhook sink giving up after %d attempts: %w", max+1, lastErr)
}

func (s *WebhookSink) postOnce(ctx context.Context, client *http.Client, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.URL, bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("attester: build webhook request: %w", err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(SignatureHeader, sign(s.Secret, body))
	resp, err := client.Do(req)
	if err != nil {
		return fmt.Errorf("attester: webhook POST: %w", err)
	}
	defer func() {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("attester: webhook responded %d", resp.StatusCode)
	}
	return nil
}

func sign(secret, body []byte) string {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

// backoff returns the delay before the n-th retry. Exponential with a
// 500ms base, capped at 30s, plus a small jitter to avoid lockstep.
func backoff(attempt int) time.Duration {
	base := 500 * time.Millisecond
	cap := 30 * time.Second
	d := base << (attempt - 1)
	if d > cap || d <= 0 {
		d = cap
	}
	jitter := time.Duration(rand.Int63n(int64(d / 4)))
	return d + jitter
}
