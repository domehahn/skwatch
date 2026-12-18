package enforce_test

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/domehahn/skwatch/pkg/enforce"
)

var digest = "sha256:" + strings.Repeat("ab", 32)

func TestQuarantineRequestContract(t *testing.T) {
	var got map[string]any
	var auth, ct, path string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth, ct, path = r.Header.Get("Authorization"), r.Header.Get("Content-Type"), r.Method+" "+r.URL.Path
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		_ = dec.Decode(&got)
		w.WriteHeader(201)
	}))
	defer srv.Close()
	q := &enforce.Quarantiner{BaseURL: srv.URL + "/", Token: "rev"}
	st, err := q.Quarantine(context.Background(), enforce.Request{Digest: digest, Environment: "prod", Tenant: "acme", Reason: "r", IncidentID: "skw-1"})
	if err != nil || st != 201 {
		t.Fatalf("%d %v", st, err)
	}
	if path != "POST /api/v1/quarantines" || auth != "Bearer rev" || ct != "application/json" {
		t.Fatalf("%s %s %s", path, auth, ct)
	}
	if got["digest"] != digest || got["tenant"] != "acme" || got["environment"] != "prod" || got["incident_id"] != "skw-1" {
		t.Fatalf("%v", got)
	}
	if _, set := got["quarantined_by"]; set {
		t.Fatal("quarantined_by is skgate's to set (a request that sends it is a 400)")
	}
}

func TestQuarantineRefusals(t *testing.T) {
	forbidden := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(403) }))
	defer forbidden.Close()
	if _, err := (&enforce.Quarantiner{BaseURL: forbidden.URL, Token: "t"}).Quarantine(context.Background(), enforce.Request{Digest: digest}); !errors.Is(err, enforce.ErrForbidden) {
		t.Fatalf("403: %v", err)
	}
	var leaked bool
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { leaked = r.Header.Get("Authorization") != "" }))
	defer target.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	if _, err := (&enforce.Quarantiner{BaseURL: redir.URL, Token: "secret"}).Quarantine(context.Background(), enforce.Request{Digest: digest}); err == nil || leaked || strings.Contains(err.Error(), "secret") {
		t.Fatalf("redirect: %v leaked=%v", err, leaked)
	}
	for name, q := range map[string]enforce.Quarantiner{
		"plain http": {BaseURL: "http://skgate.example", Token: "t"},
		"no token":   {BaseURL: "https://skgate.example"},
		"userinfo":   {BaseURL: "https://u:p@skgate.example", Token: "t"},
	} {
		if err := q.Validate(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	ok := &enforce.Quarantiner{BaseURL: "https://skgate.example", Token: "t"}
	for _, d := range []string{"", strings.Repeat("ab", 32), "sha256:" + strings.Repeat("AB", 32)} {
		if _, err := ok.Quarantine(context.Background(), enforce.Request{Digest: d}); err == nil {
			t.Errorf("digest %q accepted", d)
		}
	}
}
