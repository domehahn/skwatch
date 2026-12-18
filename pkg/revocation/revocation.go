// Package revocation follows skgate's signed revocation feed (GET /api/v1/revocations/feed, verified by github.com/domehahn/skgate/pkg/revfeed:
// decision-key signature, gate id, production mode, nonce, freshness, rollback, gap and fork) and answers "is this package revoked or
// quarantined" with a freshness guarantee.
//
// Fail closed: the answer is Unknown unless the last successful sync is at most MaxAge old. A failed sync keeps the previous verified state
// (revfeed never applies a refused page), but once it is older than MaxAge nothing is reported as "not revoked". The time of the last
// successful sync is persisted next to the feed state, so a restart does not make a stale state look fresh.
package revocation

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/domehahn/skgate/pkg/revfeed"
)

// Answer of a lookup.
type Answer int

const (
	// Unknown: the revocation state is stale or was never synced (fail closed: not clean).
	Unknown Answer = iota
	Clear
	Revoked
	Quarantined
)

func (a Answer) String() string {
	return [...]string{"unknown", "clear", "revoked", "quarantined"}[a]
}

// Feed is the part of revfeed.Client the tracker uses (tests replace it).
type Feed interface {
	Sync(ctx context.Context, st revfeed.State) (revfeed.State, error)
}

// Tracker holds the verified feed state.
type Tracker struct {
	Feed      Feed
	StatePath string        // revfeed state (revfeed.SaveState, 0600); "<StatePath>.synced" holds the last successful sync time
	MaxAge    time.Duration // how old the last successful sync may be before answers are Unknown
	Now       func() time.Time

	mu      sync.Mutex
	st      revfeed.State
	lastOK  time.Time
	lastErr error
	loaded  bool
}

func (t *Tracker) now() time.Time {
	if t.Now != nil {
		return t.Now()
	}
	return time.Now()
}

func (t *Tracker) load() error {
	if t.loaded {
		return nil
	}
	st, err := revfeed.LoadState(t.StatePath)
	if err != nil {
		return err
	}
	t.st = st
	if b, err := os.ReadFile(t.StatePath + ".synced"); err == nil {
		if ts, err := time.Parse(time.RFC3339Nano, strings.TrimSpace(string(b))); err == nil && st.GateID != "" {
			t.lastOK = ts
		}
	}
	t.loaded = true
	return nil
}

// Sync fetches and verifies the feed up to the gate's head. On error the previous verified state is kept and the error is returned.
func (t *Tracker) Sync(ctx context.Context) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if err := t.load(); err != nil {
		t.lastErr = err
		return err
	}
	next, err := t.Feed.Sync(ctx, t.st)
	if err != nil {
		t.lastErr = err
		return err
	}
	if err := revfeed.SaveState(t.StatePath, next); err != nil {
		t.lastErr = err
		return err
	}
	now := t.now().UTC()
	tmp := t.StatePath + ".synced.tmp"
	if err := os.WriteFile(tmp, []byte(now.Format(time.RFC3339Nano)+"\n"), 0o600); err == nil {
		_ = os.Rename(tmp, t.StatePath+".synced")
	}
	t.st, t.lastOK, t.lastErr = next, now, nil
	return nil
}

// Status describes the freshness of the state.
type Status struct {
	Fresh    bool      `json:"fresh"`
	Head     uint64    `json:"head"`
	LastSync time.Time `json:"last_sync,omitempty"`
	Error    string    `json:"error,omitempty"`
}

// Status reports whether answers are currently trustworthy.
func (t *Tracker) Status() Status {
	t.mu.Lock()
	defer t.mu.Unlock()
	_ = t.load()
	s := Status{Head: t.st.Head, LastSync: t.lastOK}
	s.Fresh = !t.lastOK.IsZero() && t.now().Sub(t.lastOK) <= t.MaxAge && t.MaxAge > 0
	if t.lastErr != nil {
		s.Error = t.lastErr.Error()
	}
	return s
}

// Lookup answers for every identifier (package digest, tree digest) of one installed skill in an environment and tenant. A revocation or
// quarantine already verified is reported even when the state is stale (a stale state can only miss newer records, never invent one);
// otherwise a stale state answers Unknown.
func (t *Tracker) Lookup(env, tenant string, identifiers ...string) Answer {
	st := t.Status()
	t.mu.Lock()
	defer t.mu.Unlock()
	for _, id := range identifiers {
		if id == "" {
			continue
		}
		if t.st.Revoked(id, env, tenant) {
			return Revoked
		}
	}
	for _, id := range identifiers {
		if id != "" && t.st.Quarantined(id, env, tenant) {
			return Quarantined
		}
	}
	if !st.Fresh {
		return Unknown
	}
	return Clear
}

// ErrNotConfigured is returned by NewClient for an incomplete configuration.
var ErrNotConfigured = errors.New("revocation feed: url, gate id and decision public key are required")

// NewClient builds a revfeed client that never follows redirects (the token must not travel to another origin) and reaches skgate over https
// (plain http only to a loopback address). The token is a principal without tenant: skgate refuses the feed to a tenant-bound one (403).
func NewClient(baseURL, token, gateID string, decisionKey ed25519.PublicKey, requireProduction bool) (revfeed.Client, error) {
	if baseURL == "" || gateID == "" || len(decisionKey) != ed25519.PublicKeySize {
		return revfeed.Client{}, ErrNotConfigured
	}
	u, err := url.Parse(strings.TrimRight(baseURL, "/"))
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return revfeed.Client{}, errors.New("revocation feed: invalid url")
	}
	if u.Scheme != "https" && !(u.Scheme == "http" && isLoopback(u.Hostname())) {
		return revfeed.Client{}, fmt.Errorf("revocation feed: %s must be https (plain http only to loopback)", u.Redacted())
	}
	hc := &http.Client{Timeout: 15 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	return revfeed.Client{BaseURL: u.String(), Token: token, HTTPClient: hc,
		Options: revfeed.Options{PublicKey: decisionKey, GateID: gateID, RequireProduction: requireProduction}}, nil
}

func isLoopback(host string) bool {
	if host == "localhost" {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}
