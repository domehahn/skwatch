// Package alert emits one-shot CLI notifications to sinks: stdout, an append-only JSONL file and an HTTP webhook.
//
// Two payloads exist:
//
//   - DispatchRaw sends an already encoded body: the one-shot `skwatch drift` sends a skillchain.security-event/v1 body (pkg/event), or its
//     DSSE envelope when a signing key is given.
//   - Dispatch sends the legacy `skwatch.event/v1` Event. That format is WITHDRAWN (skillspec docs/payload-types.md: its event_id, kind
//     drift and timestamp are refused by ADP's ingest with 422). It is kept only for `skwatch scan` threat findings, because ADP declares no
//     threat kind yet and skillspec forbids mapping threats onto drift_detected. It is unsigned, a local notification, never evidence, and
//     must not be pointed at ADP's Security Center. It is removed once ADP and skillspec add a threat kind.
//
// Events carry digests, rule ids and file paths only; never file contents.
package alert

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/domehahn/skwatch/pkg/vuln"
)

type Kind string

const (
	KindThreat Kind = "threat"
	KindDrift  Kind = "drift"
)

// Event is the legacy alert payload. Schema "skwatch.event/v1" (unsigned, withdrawn; see the package comment).
type Event struct {
	Schema         string         `json:"schema"`
	EventID        string         `json:"event_id"`
	Kind           Kind           `json:"kind"`
	Timestamp      time.Time      `json:"timestamp"`
	Target         string         `json:"target"`
	Severity       string         `json:"severity"`
	ExpectedDigest string         `json:"expected_digest,omitempty"`
	ObservedDigest string         `json:"observed_digest,omitempty"`
	Findings       []vuln.Finding `json:"findings,omitempty"`
	Summary        string         `json:"summary"`
}

const EventSchema = "skwatch.event/v1"

var severityRank = map[string]int{"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}

// NewThreatEvent builds an event for scan findings (nil if there are none).
func NewThreatEvent(target string, findings []vuln.Finding) *Event {
	if len(findings) == 0 {
		return nil
	}
	sev := "LOW"
	for _, f := range findings {
		if severityRank[f.Severity] > severityRank[sev] {
			sev = f.Severity
		}
	}
	return &Event{Schema: EventSchema, Kind: KindThreat, Target: target, Severity: sev, Findings: findings,
		Summary: fmt.Sprintf("%d finding(s), highest severity %s", len(findings), sev)}
}

// NewDriftEvent builds an event for a tree whose digest differs from the expected one.
func NewDriftEvent(target, expected, observed string) *Event {
	return &Event{Schema: EventSchema, Kind: KindDrift, Target: target, Severity: "CRITICAL",
		ExpectedDigest: expected, ObservedDigest: observed, Summary: "deployed tree digest differs from the expected digest"}
}

// Sink receives events. Emit must not retain ev; Send delivers an already encoded body.
type Sink interface {
	Name() string
	Emit(ctx context.Context, ev *Event) error
	Send(ctx context.Context, body []byte) error
}

// DispatchRaw sends body to every sink; one failing sink never suppresses the others. The returned error joins every sink failure.
func (d *Dispatcher) DispatchRaw(ctx context.Context, body []byte) error {
	var failures []error
	for _, s := range d.Sinks {
		if err := s.Send(ctx, body); err != nil {
			failures = append(failures, fmt.Errorf("sink %s: %w", s.Name(), err))
		}
	}
	return errors.Join(failures...)
}

// Dispatcher fans an event out to every sink; one failing sink never suppresses the others.
type Dispatcher struct {
	Sinks []Sink
	Now   func() time.Time
}

// Dispatch fills event id and timestamp and emits to all sinks. The returned error joins every sink failure.
func (d *Dispatcher) Dispatch(ctx context.Context, ev *Event) error {
	if ev == nil {
		return nil
	}
	now := time.Now
	if d.Now != nil {
		now = d.Now
	}
	if ev.EventID == "" {
		var b [16]byte
		if _, err := rand.Read(b[:]); err != nil {
			return err
		}
		ev.EventID = hex.EncodeToString(b[:])
	}
	if ev.Timestamp.IsZero() {
		ev.Timestamp = now().UTC()
	}
	var errs []error
	for _, s := range d.Sinks {
		if err := s.Emit(ctx, ev); err != nil {
			errs = append(errs, fmt.Errorf("sink %s: %w", s.Name(), err))
		}
	}
	return errors.Join(errs...)
}

// StdoutSink writes one JSON line per event.
type StdoutSink struct {
	W  io.Writer
	mu sync.Mutex
}

func (s *StdoutSink) Name() string { return "stdout" }
func (s *StdoutSink) Emit(ctx context.Context, ev *Event) error {
	line, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	return s.Send(ctx, line)
}

func (s *StdoutSink) Send(_ context.Context, line []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, err := s.W.Write(append(append([]byte{}, line...), '\n'))
	return err
}

// FileSink appends one JSON line per event to Path (created 0600).
type FileSink struct {
	Path string
	mu   sync.Mutex
}

func (s *FileSink) Name() string { return "file" }
func (s *FileSink) Emit(ctx context.Context, ev *Event) error {
	line, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	return s.Send(ctx, line)
}

func (s *FileSink) Send(_ context.Context, line []byte) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	f, err := os.OpenFile(s.Path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(append(append([]byte{}, line...), '\n')); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// WebhookSink POSTs the event as JSON. Redirects are never followed (a redirect could move the bearer token or the
// event to an unreviewed host). A bearer token is only sent over https or to a loopback host.
type WebhookSink struct {
	URL    string
	Token  string
	Client *http.Client
}

func (s *WebhookSink) Name() string { return "webhook" }

// Validate checks the destination before any event is built.
func (s *WebhookSink) Validate() error {
	u, err := url.Parse(s.URL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("invalid webhook url")
	}
	if u.User != nil {
		return fmt.Errorf("credentials in the webhook url are refused; use a bearer token")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if s.Token != "" && !isLoopback(u.Hostname()) {
			return fmt.Errorf("a bearer token is never sent over plain http to a non-loopback host")
		}
	default:
		return fmt.Errorf("webhook scheme must be http or https")
	}
	return nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func (s *WebhookSink) Emit(ctx context.Context, ev *Event) error {
	payload, err := json.Marshal(ev)
	if err != nil {
		return err
	}
	return s.Send(ctx, payload)
}

func (s *WebhookSink) Send(ctx context.Context, payload []byte) error {
	if err := s.Validate(); err != nil {
		return err
	}
	c := s.Client
	if c == nil {
		c = &http.Client{Timeout: 5 * time.Second}
	}
	cc := *c
	cc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, s.URL, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if s.Token != "" {
		req.Header.Set("Authorization", "Bearer "+s.Token)
	}
	resp, err := cc.Do(req)
	if err != nil {
		// never echo the URL query or token
		var ue *url.Error
		if errors.As(err, &ue) {
			return fmt.Errorf("webhook request failed: %w", ue.Err)
		}
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("webhook responded with HTTP %d", resp.StatusCode)
	}
	return nil
}

// DispatchWebhook is kept for callers of the previous API.
func DispatchWebhook(webhookURL string, ev *Event) error {
	d := Dispatcher{Sinks: []Sink{&WebhookSink{URL: webhookURL}}}
	return d.Dispatch(context.Background(), ev)
}
