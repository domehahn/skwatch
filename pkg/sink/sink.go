// Package sink delivers signed security events. Every event is first written durably to a file spool (the signed record), then delivered
// to the configured sinks from the spool, so an unreachable ADP or SIEM delays delivery but never loses an event.
//
// Spool layout (directory mode 0700, files 0600, every write atomic: temporary file, fsync, rename):
//
//	events/<id>.dsse.json    the DSSE envelope; kept (the audit record an ADP row's body_sha256 can be matched against)
//	queue/<sink>/<id>        one empty marker per sink still to deliver
//	failed/<sink>/<id>       a delivery the sink refused permanently (for example ADP 422); never retried
//
// Sinks:
//
//   - ADP: POST {base}/v1/security/events/skwatch with the DSSE envelope as the body ({"payloadType","payload","signatures"}, nothing
//     else) and the source's ingest key as a bearer token. ADP's ingest (adp/security_center.py ingest, verify_signed) checks the exact
//     payloadType, canonical base64 and an Ed25519 signature over PAE by an event-signer key configured for the source skwatch, selected by
//     keyid (SECURITY_EVENT_SIGNER_KEYS_FILE), then normalizes the payload bytes, so ADP's body_sha256 is sha256(payload) of the envelope in
//     the spool. In a production release ADP refuses unsigned skwatch events (503 without signer keys, 422 with them).
//     ADP.BarePayload (non-production only, --adp-bare-payload) posts the payload bytes instead: ADP accepts that only outside production
//     and only while no skwatch signer key is configured; body_sha256 is the same sha256(payload).
//   - Webhook (SIEM): POST the DSSE envelope as JSON with an optional bearer token.
//
// Both sinks never follow redirects, send a token only over https or to a loopback host, bound the answer they read and never echo it.
package sink

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/domehahn/skwatch/pkg/event"
)

// ErrPermanent marks a delivery the sink refused for good (the event is moved to failed/, not retried).
var ErrPermanent = errors.New("refused permanently")

// Sink delivers one signed event.
type Sink interface {
	Name() string
	Deliver(ctx context.Context, env *event.Envelope, payload []byte) error
}

var safeID = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
var safeSink = regexp.MustCompile(`^[a-z0-9-]{1,32}$`)

// Spool is the durable event store and delivery queue.
type Spool struct {
	Dir   string
	Sinks []Sink
}

func (s *Spool) path(parts ...string) string {
	return filepath.Join(append([]string{s.Dir}, parts...)...)
}

// Init creates the spool directories.
func (s *Spool) Init() error {
	dirs := []string{s.path("events")}
	for _, k := range s.Sinks {
		if !safeSink.MatchString(k.Name()) {
			return fmt.Errorf("spool: invalid sink name %q", k.Name())
		}
		dirs = append(dirs, s.path("queue", k.Name()), s.path("failed", k.Name()))
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0o700); err != nil {
			return err
		}
	}
	return os.Chmod(s.Dir, 0o700)
}

func writeAtomic(path string, b []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return err
	}
	if d, err := os.Open(filepath.Dir(path)); err == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// Put stores the signed event and queues it for every sink. It returns only after the envelope is on disk.
func (s *Spool) Put(id string, env *event.Envelope) error {
	if !safeID.MatchString(id) {
		return fmt.Errorf("spool: invalid event id %q", id)
	}
	b, err := json.Marshal(env)
	if err != nil {
		return err
	}
	p := s.path("events", id+".dsse.json")
	if _, err := os.Lstat(p); err == nil {
		return fmt.Errorf("spool: event %s exists", id)
	}
	if err := writeAtomic(p, append(b, '\n')); err != nil {
		return fmt.Errorf("spool: %w", err)
	}
	for _, k := range s.Sinks {
		if err := writeAtomic(s.path("queue", k.Name(), id), nil); err != nil {
			return fmt.Errorf("spool: %w", err)
		}
	}
	return nil
}

// Load reads a spooled envelope and its payload.
func (s *Spool) Load(id string) (*event.Envelope, []byte, error) {
	if !safeID.MatchString(id) {
		return nil, nil, fmt.Errorf("spool: invalid event id %q", id)
	}
	b, err := os.ReadFile(s.path("events", id+".dsse.json"))
	if err != nil {
		return nil, nil, err
	}
	var env event.Envelope
	if err := json.Unmarshal(b, &env); err != nil {
		return nil, nil, err
	}
	payload, err := base64.StdEncoding.Strict().DecodeString(env.Payload)
	if err != nil {
		return nil, nil, err
	}
	return &env, payload, nil
}

// Pending lists the event ids still queued for sink name.
func (s *Spool) Pending(name string) ([]string, error) {
	ents, err := os.ReadDir(s.path("queue", name))
	if err != nil {
		return nil, err
	}
	var ids []string
	for _, e := range ents {
		if e.Type().IsRegular() && safeID.MatchString(e.Name()) && !strings.HasPrefix(e.Name(), ".") {
			ids = append(ids, e.Name())
		}
	}
	sort.Strings(ids)
	return ids, nil
}

// Result counts one Flush.
type Result struct {
	Delivered, Failed, Retry int
	Errors                   []error
}

// Flush tries to deliver every queued event to its sink, at most max per sink (0 = all). A transient failure keeps the event queued; a
// permanent one moves it to failed/. The returned Result.Errors lists every failure.
func (s *Spool) Flush(ctx context.Context, max int) Result {
	var r Result
	for _, k := range s.Sinks {
		ids, err := s.Pending(k.Name())
		if err != nil {
			r.Errors = append(r.Errors, fmt.Errorf("sink %s: %w", k.Name(), err))
			continue
		}
		for i, id := range ids {
			if max > 0 && i >= max {
				r.Retry += len(ids) - i
				break
			}
			env, payload, err := s.Load(id)
			if err == nil {
				err = k.Deliver(ctx, env, payload)
			}
			q := s.path("queue", k.Name(), id)
			switch {
			case err == nil:
				_ = os.Remove(q)
				r.Delivered++
			case errors.Is(err, ErrPermanent):
				_ = os.Rename(q, s.path("failed", k.Name(), id))
				r.Failed++
				r.Errors = append(r.Errors, fmt.Errorf("sink %s, event %s: %w", k.Name(), id, err))
			default:
				r.Retry++
				r.Errors = append(r.Errors, fmt.Errorf("sink %s, event %s: %w", k.Name(), id, err))
			}
		}
	}
	return r
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// checkURL enforces https (plain http only to loopback when a token is sent) and refuses credentials, queries and fragments in the URL.
func checkURL(raw string, token bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, errors.New("invalid url")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("the url must not carry credentials, a query or a fragment")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if token && !isLoopback(u.Hostname()) {
			return nil, errors.New("a bearer token is never sent over plain http to a non-loopback host")
		}
	default:
		return nil, errors.New("scheme must be https (http only to loopback)")
	}
	return u, nil
}

func post(ctx context.Context, c *http.Client, target, token string, body []byte) error {
	if c == nil {
		c = &http.Client{Timeout: 10 * time.Second}
	}
	cc := *c
	cc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := cc.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			return fmt.Errorf("request failed: %w", ue.Err)
		}
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode <= 299:
		return nil
	case resp.StatusCode == 400 || resp.StatusCode == 404 || resp.StatusCode == 413 || resp.StatusCode == 422:
		// the receiver refuses this event as such; sending it again cannot succeed
		return fmt.Errorf("%w: HTTP %d", ErrPermanent, resp.StatusCode)
	default:
		// 401/403 (key not configured yet), 408, 429, 5xx, redirects: keep it queued and report
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
}

// ADP posts the signed event to ADP's Security Center ingest.
type ADP struct {
	BaseURL string // e.g. https://adp.example (the path /v1/security/events/skwatch is appended)
	Token   string // the skwatch source ingest key (ADP keeps only its SHA-256 in SECURITY_SOURCE_KEYS_FILE)
	Client  *http.Client
	// BarePayload posts the unsigned payload bytes instead of the DSSE envelope. Non-production only: ADP accepts a bare skwatch body only
	// outside a production release and only while no skwatch event-signer key is configured. The CLI refuses it with --production.
	BarePayload bool
}

func (a *ADP) Name() string { return "adp" }

// Endpoint is the ingest URL.
func (a *ADP) Endpoint() (string, error) {
	u, err := checkURL(strings.TrimRight(a.BaseURL, "/"), true)
	if err != nil {
		return "", fmt.Errorf("adp sink: %w", err)
	}
	if a.Token == "" {
		return "", errors.New("adp sink: the ingest key is required (ADP refuses an unauthenticated source)")
	}
	return u.String() + "/v1/security/events/" + event.Source, nil
}

// MaxEnvelope is ADP's limit for a posted body that carries an envelope (security_center.ingest: 2 * MAX_BODY).
const MaxEnvelope = 2 * event.MaxBody

// Body is the HTTP body Deliver posts: the DSSE envelope (or, with BarePayload, the payload bytes). The envelope must carry exactly payload.
func (a *ADP) Body(env *event.Envelope, payload []byte) ([]byte, error) {
	if env == nil || env.PayloadType != event.PayloadType || len(payload) > event.MaxBody {
		return nil, fmt.Errorf("%w: not a security event", ErrPermanent)
	}
	if env.Payload != base64.StdEncoding.EncodeToString(payload) || len(env.Signatures) == 0 {
		return nil, fmt.Errorf("%w: the envelope does not carry this payload or is unsigned", ErrPermanent)
	}
	if a.BarePayload {
		return payload, nil
	}
	b, err := json.Marshal(env)
	if err != nil {
		return nil, err
	}
	if len(b) > MaxEnvelope {
		return nil, fmt.Errorf("%w: envelope larger than ADP accepts", ErrPermanent)
	}
	return b, nil
}

func (a *ADP) Deliver(ctx context.Context, env *event.Envelope, payload []byte) error {
	target, err := a.Endpoint()
	if err != nil {
		return err
	}
	body, err := a.Body(env, payload)
	if err != nil {
		return err
	}
	return post(ctx, a.Client, target, a.Token, body)
}

// Webhook posts the DSSE envelope (for a SIEM collector that verifies it).
type Webhook struct {
	URL    string
	Token  string
	Client *http.Client
}

func (w *Webhook) Name() string { return "webhook" }

// Validate checks the destination.
func (w *Webhook) Validate() error {
	_, err := checkURL(w.URL, w.Token != "")
	if err != nil {
		return fmt.Errorf("webhook sink: %w", err)
	}
	return nil
}

func (w *Webhook) Deliver(ctx context.Context, env *event.Envelope, _ []byte) error {
	if err := w.Validate(); err != nil {
		return err
	}
	b, err := json.Marshal(env)
	if err != nil {
		return err
	}
	return post(ctx, w.Client, w.URL, w.Token, b)
}
