package event_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/domehahn/skwatch/pkg/event"
)

// transitStub is a loopback OpenBao Transit with one ed25519 key, speaking the two calls of skgate's TransitKeySigner contract.
type transitStub struct {
	mu       sync.Mutex
	priv     ed25519.PrivateKey
	version  int
	signWith int    // key version the stub claims in its answer (0 = the pinned one)
	keyType  string // reported key type
	garble   bool   // answer with a signature over other bytes
	tokens   []string
	signs    int
}

func newTransitStub() *transitStub {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	return &transitStub{priv: priv, version: 3, keyType: "ed25519"}
}

func (s *transitStub) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokens = append(s.tokens, r.Header.Get("X-Vault-Token"))
	if r.Header.Get("X-Vault-Token") != "s.test-token" {
		w.WriteHeader(403)
		return
	}
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/v1/transit/keys/skwatch-event":
		pub := s.priv.Public().(ed25519.PublicKey)
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"type": s.keyType, "latest_version": s.version,
			"keys": map[string]any{fmt.Sprint(s.version): map[string]string{"public_key": base64.StdEncoding.EncodeToString(pub)}}}})
	case r.Method == http.MethodPost && r.URL.Path == "/v1/transit/sign/skwatch-event":
		var in struct {
			Input      string `json:"input"`
			KeyVersion int    `json:"key_version"`
		}
		if err := json.NewDecoder(r.Body).Decode(&in); err != nil || in.KeyVersion != s.version {
			w.WriteHeader(400)
			return
		}
		msg, _ := base64.StdEncoding.DecodeString(in.Input)
		if s.garble {
			msg = append(msg, 'x')
		}
		v := s.version
		if s.signWith != 0 {
			v = s.signWith
		}
		s.signs++
		sig := ed25519.Sign(s.priv, msg)
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]string{"signature": fmt.Sprintf("vault:v%d:%s", v, base64.StdEncoding.EncodeToString(sig))}})
	default:
		w.WriteHeader(404)
	}
}

func TestTransitSignerSignsVerifiableEvents(t *testing.T) {
	stub := newTransitStub()
	srv := httptest.NewServer(stub)
	defer srv.Close()
	ts, err := event.NewTransitSigner(event.TransitConfig{Addr: srv.URL, Key: "skwatch-event", Token: "s.test-token\n"})
	if err != nil {
		t.Fatal(err)
	}
	if ts.Version() != 3 || ts.Custody() != event.CustodyTransit {
		t.Fatalf("version %d custody %s", ts.Version(), ts.Custody())
	}
	signer, _ := event.NewSigner(ts)
	ev, _ := event.NewDrift(ctx, expected, observed, now)
	env, _, err := signer.Sign(ev, now)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(env)
	if _, _, err := event.Verify(raw, event.Trust(stub.priv.Public().(ed25519.PublicKey)), now); err != nil {
		t.Fatalf("transit-signed event does not verify: %v", err)
	}
	for _, tok := range stub.tokens {
		if tok != "s.test-token" {
			t.Fatalf("token sent as %q", tok)
		}
	}
}

func TestTransitSignerRefusals(t *testing.T) {
	for name, tc := range map[string]struct {
		cfg   func(url string) event.TransitConfig
		stub  func(s *transitStub)
		atNew bool
	}{
		"plain http to a non-loopback host": {cfg: func(string) event.TransitConfig {
			return event.TransitConfig{Addr: "http://openbao.example:8200", Key: "skwatch-event", Token: "s.test-token"}
		}, atNew: true},
		"credentials in the address": {cfg: func(u string) event.TransitConfig {
			return event.TransitConfig{Addr: strings.Replace(u, "http://", "http://u:p@", 1), Key: "skwatch-event", Token: "s.test-token"}
		}, atNew: true},
		"no token": {cfg: func(u string) event.TransitConfig { return event.TransitConfig{Addr: u, Key: "skwatch-event"} }, atNew: true},
		"key path escape": {cfg: func(u string) event.TransitConfig {
			return event.TransitConfig{Addr: u, Key: "../x", Token: "s.test-token"}
		}, atNew: true},
		"wrong token": {cfg: func(u string) event.TransitConfig {
			return event.TransitConfig{Addr: u, Key: "skwatch-event", Token: "nope"}
		}, atNew: true},
		"rsa key":        {stub: func(s *transitStub) { s.keyType = "rsa-2048" }, atNew: true},
		"rotated answer": {stub: func(s *transitStub) { s.signWith = 4 }},
		"bad signature":  {stub: func(s *transitStub) { s.garble = true }},
	} {
		t.Run(name, func(t *testing.T) {
			stub := newTransitStub()
			srv := httptest.NewServer(stub)
			defer srv.Close()
			cfg := event.TransitConfig{Addr: srv.URL, Key: "skwatch-event", Token: "s.test-token"}
			if tc.cfg != nil {
				cfg = tc.cfg(srv.URL)
			}
			if tc.stub != nil {
				tc.stub(stub)
			}
			ts, err := event.NewTransitSigner(cfg)
			if tc.atNew {
				if err == nil {
					t.Fatal("accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			signer, _ := event.NewSigner(ts)
			ev, _ := event.NewDrift(ctx, expected, observed, now)
			if _, _, err := signer.Sign(ev, now); err == nil {
				t.Fatal("a wrong Transit answer was used")
			}
		})
	}
}

func TestTransitNeverFollowsRedirects(t *testing.T) {
	var leaked bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Vault-Token") != "" {
			leaked = true
		}
	}))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	if _, err := event.NewTransitSigner(event.TransitConfig{Addr: redir.URL, Key: "skwatch-event", Token: "s.test-token"}); err == nil {
		t.Fatal("redirect accepted")
	}
	if leaked {
		t.Fatal("token followed the redirect")
	}
}
