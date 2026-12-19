package reassess

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skgate/pkg/revfeed"
)

const pkgDigest = "sha256:1111111111111111111111111111111111111111111111111111111111111111"

var t0 = time.Date(2026, 12, 19, 10, 0, 0, 0, time.UTC)

func sign(t *testing.T, priv ed25519.PrivateKey, p any) revfeed.Envelope {
	t.Helper()
	raw, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	sig := ed25519.Sign(priv, revfeed.PAE(PayloadType, raw))
	return revfeed.Envelope{Payload: base64.StdEncoding.EncodeToString(raw), PayloadType: PayloadType,
		Signatures: []revfeed.Signature{{KeyID: "k", Sig: base64.StdEncoding.EncodeToString(sig)}}}
}

func good(id, nonce, status string) map[string]any {
	return map[string]any{"schema_version": SchemaVersion, "decision_id": id, "status": status, "valid": status == StatusValid,
		"artifact_digest": pkgDigest, "environment": "production", "nonce": nonce, "issued_at": t0.Format(time.RFC3339),
		"expires_at": t0.Add(Freshness).Format(time.RFC3339), "issued_by": "skgate", "key_id": "k"}
}

// gate is a stand-in for skgate's status route that signs what mutate returns; it records the request so the test can check token and nonce.
func gate(t *testing.T, priv ed25519.PrivateKey, code int, mutate func(p map[string]any)) (*httptest.Server, *string) {
	var auth string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth = r.Header.Get("Authorization")
		if !strings.HasPrefix(r.URL.Path, "/api/v1/decisions/") || !strings.HasSuffix(r.URL.Path, "/status") {
			http.NotFound(w, r)
			return
		}
		id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/decisions/"), "/status")
		p := good(id, r.URL.Query().Get("nonce"), StatusValid)
		if mutate != nil {
			mutate(p)
		}
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(map[string]any{"status": "valid", "valid": true, "signed_status": sign(t, priv, p)})
	}))
	t.Cleanup(srv.Close)
	return srv, &auth
}

func checker(srv *httptest.Server, pub ed25519.PublicKey) *Checker {
	return &Checker{BaseURL: srv.URL, Token: "reviewer-token", PublicKey: pub, Now: func() time.Time { return t0.Add(2 * time.Second) }}
}

func keys(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

func TestAValidSignedStatusIsAccepted(t *testing.T) {
	pub, priv := keys(t)
	srv, auth := gate(t, priv, 200, nil)
	a, err := checker(srv, pub).Check(context.Background(), "dec-1", pkgDigest, "production")
	if err != nil || a.Status != StatusValid || !a.Valid {
		t.Fatalf("%+v %v", a, err)
	}
	if *auth != "Bearer reviewer-token" {
		t.Fatalf("token not sent: %q", *auth)
	}
}

func TestEveryNonValidStatusIsReportedAsSuch(t *testing.T) {
	pub, priv := keys(t)
	for _, st := range []string{StatusPolicySuperseded, StatusRevoked, StatusQuarantined, StatusNotAllow, StatusExpired} {
		srv, _ := gate(t, priv, 200, func(p map[string]any) { p["status"], p["valid"] = st, false })
		a, err := checker(srv, pub).Check(context.Background(), "dec-1", pkgDigest, "production")
		if err != nil || a.Status != st || a.Valid {
			t.Fatalf("%s: %+v %v", st, a, err)
		}
	}
	// 404 is a signed unknown (no artifact binding)
	srv, _ := gate(t, priv, 404, func(p map[string]any) {
		p["status"], p["valid"] = StatusUnknown, false
		delete(p, "artifact_digest")
		delete(p, "environment")
	})
	if a, err := checker(srv, pub).Check(context.Background(), "dec-x", pkgDigest, "production"); err != nil || a.Status != StatusUnknown {
		t.Fatalf("unknown: %+v %v", a, err)
	}
}

func TestForgedOrUnboundStatusIsRefused(t *testing.T) {
	pub, priv := keys(t)
	_, other := keys(t)
	cases := []struct {
		name   string
		priv   ed25519.PrivateKey
		code   int
		mutate func(p map[string]any)
		want   error
	}{
		{"signed by another key", other, 200, nil, ErrSignature},
		{"replayed answer to another nonce", priv, 200, func(p map[string]any) { p["nonce"] = "0123456789abcdef-old" }, ErrBinding},
		{"answer about another decision", priv, 200, func(p map[string]any) { p["decision_id"] = "dec-2" }, ErrBinding},
		{"answer about another package", priv, 200, func(p map[string]any) { p["artifact_digest"] = "sha256:" + strings.Repeat("2", 64) }, ErrBinding},
		{"answer for another environment", priv, 200, func(p map[string]any) { p["environment"] = "staging" }, ErrBinding},
		{"stale answer", priv, 200, func(p map[string]any) {
			p["issued_at"], p["expires_at"] = t0.Add(-time.Minute).Format(time.RFC3339), t0.Add(-30*time.Second).Format(time.RFC3339)
		}, ErrStale},
		{"answer from the future", priv, 200, func(p map[string]any) {
			p["issued_at"], p["expires_at"] = t0.Add(time.Minute).Format(time.RFC3339), t0.Add(90*time.Second).Format(time.RFC3339)
		}, ErrStale},
		{"over-long validity", priv, 200, func(p map[string]any) { p["expires_at"] = t0.Add(time.Hour).Format(time.RFC3339) }, ErrStale},
		{"valid flag contradicts the status", priv, 200, func(p map[string]any) { p["status"] = StatusRevoked }, ErrMalformed},
		{"status outside the vocabulary", priv, 200, func(p map[string]any) { p["status"], p["valid"] = "fine", false }, ErrMalformed},
		{"unknown member", priv, 200, func(p map[string]any) { p["note"] = "x" }, ErrMalformed},
		{"other schema", priv, 200, func(p map[string]any) { p["schema_version"] = "skgate.status/v0" }, ErrMalformed},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			srv, _ := gate(t, c.priv, c.code, c.mutate)
			if a, err := checker(srv, pub).Check(context.Background(), "dec-1", pkgDigest, "production"); !errors.Is(err, c.want) {
				t.Fatalf("want %v, got %+v %v", c.want, a, err)
			}
		})
	}
}

func TestTheUnsignedFieldsAreNeverTrusted(t *testing.T) {
	pub, _ := keys(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"decision_id": "dec-1", "status": "valid", "valid": true})
	}))
	defer srv.Close()
	if _, err := checker(srv, pub).Check(context.Background(), "dec-1", pkgDigest, ""); !errors.Is(err, ErrMalformed) {
		t.Fatalf("an unsigned valid was accepted: %v", err)
	}
}

func TestRefusedTokenAndServerErrorsAreNoAnswer(t *testing.T) {
	pub, _ := keys(t)
	for code, want := range map[int]error{403: ErrForbidden, 401: ErrForbidden, 503: nil} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(code) }))
		_, err := checker(srv, pub).Check(context.Background(), "dec-1", pkgDigest, "")
		srv.Close()
		if err == nil || (want != nil && !errors.Is(err, want)) {
			t.Fatalf("HTTP %d: %v", code, err)
		}
	}
}

func TestConfigurationIsValidated(t *testing.T) {
	pub, _ := keys(t)
	for name, c := range map[string]Checker{
		"plain http to a remote host": {BaseURL: "http://skgate.example", Token: "t", PublicKey: pub},
		"no token":                    {BaseURL: "https://skgate.example", PublicKey: pub},
		"no decision key":             {BaseURL: "https://skgate.example", Token: "t"},
		"credentials in the url":      {BaseURL: "https://u:p@skgate.example", Token: "t", PublicKey: pub},
	} {
		if err := c.Validate(); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	ok := Checker{BaseURL: "https://skgate.example", Token: "t", PublicKey: pub}
	if err := ok.Validate(); err != nil {
		t.Fatal(err)
	}
	if _, err := ok.Check(context.Background(), "../admin", "", ""); !errors.Is(err, ErrMalformed) {
		t.Fatalf("bad decision id: %v", err)
	}
}
