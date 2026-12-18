package sink_test

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skwatch/pkg/event"
	"github.com/domehahn/skwatch/pkg/sink"
)

func signed(t *testing.T) (*event.Event, *event.Envelope, []byte) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, _ := event.NewSigner(event.NewMemoryKey(priv))
	now := time.Now()
	ev, err := event.NewDrift(event.Context{PackageDigest: "sha256:" + strings.Repeat("cd", 32)}, "sha256:"+strings.Repeat("ab", 32), "sha256:"+strings.Repeat("ef", 32), now)
	if err != nil {
		t.Fatal(err)
	}
	env, payload, err := s.Sign(ev, now)
	if err != nil {
		t.Fatal(err)
	}
	return ev, env, payload
}

func TestSpoolIsPrivateAndDurable(t *testing.T) {
	ev, env, payload := signed(t)
	dir := filepath.Join(t.TempDir(), "spool")
	sp := &sink.Spool{Dir: dir, Sinks: []sink.Sink{&sink.Webhook{URL: "https://siem.example/x"}}}
	if err := sp.Init(); err != nil {
		t.Fatal(err)
	}
	if err := sp.Put(ev.ID, env); err != nil {
		t.Fatal(err)
	}
	if err := sp.Put(ev.ID, env); err == nil {
		t.Fatal("an event id was overwritten")
	}
	if err := sp.Put("../escape", env); err == nil {
		t.Fatal("path in event id accepted")
	}
	fi, _ := os.Stat(filepath.Join(dir, "events", ev.ID+".dsse.json"))
	di, _ := os.Stat(dir)
	if fi.Mode().Perm() != 0o600 || di.Mode().Perm() != 0o700 {
		t.Fatalf("modes %v %v", fi.Mode().Perm(), di.Mode().Perm())
	}
	_, p, err := sp.Load(ev.ID)
	if err != nil || string(p) != string(payload) {
		t.Fatalf("%v", err)
	}
	ids, _ := sp.Pending("webhook")
	if len(ids) != 1 || ids[0] != ev.ID {
		t.Fatalf("%v", ids)
	}
}

func TestWebhookAndADPPostTheEnvelope(t *testing.T) {
	ev, env, _ := signed(t)
	var siem, adp []byte
	var adpPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		if strings.HasPrefix(r.URL.Path, "/v1/security/events/") {
			adp, adpPath = b, r.URL.Path
		} else {
			siem = b
		}
	}))
	defer srv.Close()
	sp := &sink.Spool{Dir: t.TempDir(), Sinks: []sink.Sink{&sink.Webhook{URL: srv.URL + "/siem", Token: "s"}, &sink.ADP{BaseURL: srv.URL, Token: "k"}}}
	_ = sp.Init()
	_ = sp.Put(ev.ID, env)
	if r := sp.Flush(context.Background(), 0); r.Delivered != 2 {
		t.Fatalf("%+v", r)
	}
	var back event.Envelope
	if err := json.Unmarshal(siem, &back); err != nil || back.PayloadType != event.PayloadType {
		t.Fatalf("siem got %q", siem)
	}
	var got event.Envelope
	if err := json.Unmarshal(adp, &got); err != nil || got.Payload != env.Payload || adpPath != "/v1/security/events/skwatch" {
		t.Fatalf("adp got %q at %s", adp, adpPath)
	}
	if string(adp) != string(siem) {
		t.Fatalf("adp and siem got different envelopes")
	}
}

func TestSinkTransportRules(t *testing.T) {
	_, env, payload := signed(t)
	for name, s := range map[string]sink.Sink{
		"adp without key":      &sink.ADP{BaseURL: "https://adp.example"},
		"adp token over http":  &sink.ADP{BaseURL: "http://adp.example", Token: "k"},
		"webhook token http":   &sink.Webhook{URL: "http://siem.example/x", Token: "k"},
		"webhook userinfo":     &sink.Webhook{URL: "https://u:p@siem.example/x"},
		"webhook query secret": &sink.Webhook{URL: "https://siem.example/x?key=secret"},
	} {
		if err := s.Deliver(context.Background(), env, payload); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	var leaked bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked = r.Header.Get("Authorization") != "" }))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	if err := (&sink.ADP{BaseURL: redir.URL, Token: "secret"}).Deliver(context.Background(), env, payload); err == nil || leaked {
		t.Fatalf("redirect followed: %v %v", err, leaked)
	}
}
