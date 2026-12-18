package event_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/domehahn/skwatch/pkg/event"
)

// The schema is vendored from skillspec (schemas/security-event-v1.schema.json) at commit 6713047; the checksum pins it.
const (
	schemaFile   = "testdata/skillspec/security-event-v1.schema.json"
	schemaSHA256 = "65fde8963cc4f598ad7cd84b16f31abc897174c7928287ab095f8b4d3bc3238f"
)

var (
	now      = time.Date(2026, 12, 18, 10, 0, 0, 0, time.UTC)
	expected = "sha256:0dc5d8a2fb332ca98a49a9d5ec09d1bf0c87a6e85a9c9ebac74e35ffdb6f45c8"
	observed = "sha256:" + strings.Repeat("ab", 32)
	pkg      = "sha256:" + strings.Repeat("cd", 32)
	ctx      = event.Context{Project: "payments", Environment: "prod", Tenant: "acme", Skill: "platform/pdf-tools@1.2.3", PackageDigest: pkg, DecisionID: "dec-01"}
)

func compileSchema(t *testing.T) *jsonschema.Schema {
	t.Helper()
	b, err := os.ReadFile(schemaFile)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != schemaSHA256 {
		t.Fatalf("vendored schema differs from skillspec 6713047: re-vendor it, do not edit it")
	}
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	if err := c.AddResource("security-event-v1.schema.json", doc); err != nil {
		t.Fatal(err)
	}
	s, err := c.Compile("security-event-v1.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func validateAgainstSchema(t *testing.T, s *jsonschema.Schema, body []byte) error {
	t.Helper()
	v, err := jsonschema.UnmarshalJSON(bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	return s.Validate(v)
}

func newSigner(t *testing.T) (*event.Signer, ed25519.PublicKey) {
	t.Helper()
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	s, err := event.NewSigner(event.NewMemoryKey(priv))
	if err != nil {
		t.Fatal(err)
	}
	return s, pub
}

func TestEventsConformToTheSkillspecSchema(t *testing.T) {
	s := compileSchema(t)
	d, err := event.NewDrift(ctx, expected, observed, now)
	if err != nil {
		t.Fatal(err)
	}
	r, err := event.NewRevoked(ctx, expected, false, now)
	if err != nil {
		t.Fatal(err)
	}
	q, err := event.NewRevoked(event.Context{PackageDigest: pkg}, "", true, now)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range []*event.Event{d, r, q} {
		b, _ := e.Marshal()
		if err := validateAgainstSchema(t, s, b); err != nil {
			t.Fatalf("%s: %v\n%s", e.Kind, err, b)
		}
	}
	// the golden ADP ingest body (testdata/adp-drift-event.json) is schema-valid and decodes strictly
	golden, err := os.ReadFile("testdata/adp-drift-event.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := validateAgainstSchema(t, s, golden); err != nil {
		t.Fatalf("golden: %v", err)
	}
	if _, err := event.DecodeStrict(bytes.TrimSpace(golden)); err != nil {
		t.Fatalf("golden: %v", err)
	}
}

// Every refusal of Validate is also a schema refusal (or an ADP-only rule), so skwatch never emits what the schema or ADP refuses.
func TestValidateRefusesWhatSchemaOrADPRefuses(t *testing.T) {
	s := compileSchema(t)
	good, _ := event.NewDrift(ctx, expected, observed, now)
	mut := map[string]func(e *event.Event){
		"withdrawn kind drift":     func(e *event.Event) { e.Kind = "drift" },
		"threat kind":              func(e *event.Event) { e.Kind = "threat_detected" },
		"skgate-only kind":         func(e *event.Event) { e.Kind = "admission_denied" },
		"other source":             func(e *event.Event) { e.Source = "skgate" },
		"old schema":               func(e *event.Event) { e.Schema = "skwatch.event/v1" },
		"lowercase severity":       func(e *event.Event) { e.Severity = "critical" },
		"old severity HIGH":        func(e *event.Event) { e.Severity = "HIGH" },
		"naive time":               func(e *event.Event) { e.Occurred = "2026-12-18T10:00:00" },
		"id with space":            func(e *event.Event) { e.ID = "a b" },
		"subject with @":           func(e *event.Event) { e.Subject = "user@example.com" },
		"project uppercase":        func(e *event.Event) { e.Project = "Payments" },
		"drift without subject":    func(e *event.Event) { e.Subject = "" },
		"drift without expected":   func(e *event.Event) { e.ExpectedTreeDigest = "" },
		"drift without observed":   func(e *event.Event) { e.TreeDigest = "" },
		"uppercase digest":         func(e *event.Event) { e.TreeDigest = strings.ToUpper(e.TreeDigest) },
		"bare hex package digest":  func(e *event.Event) { e.PackageDigest = strings.Repeat("cd", 32) },
		"skill with uppercase":     func(e *event.Event) { e.Skill = "Platform/X" },
		"bad trace parent":         func(e *event.Event) { e.TraceParent = "01-xyz" },
		"tenant with uppercase":    func(e *event.Event) { e.Tenant = "ACME" },
		"environment leading dash": func(e *event.Event) { e.Environment = "-prod" },
	}
	for name, m := range mut {
		e := *good
		m(&e)
		if err := e.Validate(now); !errors.Is(err, event.ErrInvalid) {
			t.Errorf("%s: Validate accepted", name)
		}
		b, _ := json.Marshal(&e)
		if err := validateAgainstSchema(t, s, b); err == nil {
			t.Errorf("%s: schema accepted, Validate refused (keep them aligned)", name)
		}
	}
	future := *good
	future.Occurred = now.Add(10 * time.Minute).Format(time.RFC3339)
	if err := future.Validate(now); err == nil {
		t.Error("ADP refuses an occurred more than 5 minutes in the future")
	}
}

func TestEventCarriesNoFreeTextOrPaths(t *testing.T) {
	e, _ := event.NewDrift(ctx, expected, observed, now)
	b, _ := e.Marshal()
	for _, bad := range []string{"/", "summary", "findings", "target", "event_id", "timestamp"} {
		if bad == "/" {
			// the only slashes allowed are in skill (namespace/name) and rule_id
			var m map[string]string
			_ = json.Unmarshal(b, &m)
			for k, v := range m {
				if strings.Contains(v, "/") && k != "skill" && k != "rule_id" && k != "schema" {
					t.Errorf("%s carries a path-like value %q", k, v)
				}
			}
			continue
		}
		if bytes.Contains(b, []byte(`"`+bad+`"`)) {
			t.Errorf("event carries %q: %s", bad, b)
		}
	}
}

func TestSignedEventVerifiesAndTamperingIsRefused(t *testing.T) {
	signer, pub := newSigner(t)
	ev, _ := event.NewDrift(ctx, expected, observed, now)
	env, payload, err := signer.Sign(ev, now)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(env)
	got, gotPayload, err := event.Verify(raw, event.Trust(pub), now)
	if err != nil || got.ID != ev.ID || !bytes.Equal(gotPayload, payload) {
		t.Fatalf("verify: %v", err)
	}
	if env.Signatures[0].KeyID != event.KeyID(pub) || env.PayloadType != "application/vnd.skillchain.security-event.v1+json" {
		t.Fatalf("%+v", env)
	}

	tamper := func(f func(e *event.Envelope)) []byte {
		c := *env
		c.Signatures = append([]event.Signature(nil), env.Signatures...)
		f(&c)
		b, _ := json.Marshal(&c)
		return b
	}
	forged := *ev
	forged.TreeDigest = expected
	forged.ExpectedTreeDigest = observed
	forgedPayload, _ := json.Marshal(&forged)
	_, otherPub := newSigner(t)
	otherSigner, _ := newSigner(t)
	otherEnv, _, _ := otherSigner.Sign(ev, now)
	otherRaw, _ := json.Marshal(otherEnv)

	cases := map[string][]byte{
		"payload changed": tamper(func(e *event.Envelope) { e.Payload = base64.StdEncoding.EncodeToString(forgedPayload) }),
		"payload type":    tamper(func(e *event.Envelope) { e.PayloadType = "application/vnd.skwatch.event.v1+json" }),
		"signature bit": tamper(func(e *event.Envelope) {
			s, _ := base64.StdEncoding.DecodeString(e.Signatures[0].Sig)
			s[0] ^= 1
			e.Signatures[0].Sig = base64.StdEncoding.EncodeToString(s)
		}),
		"no signature":        tamper(func(e *event.Envelope) { e.Signatures = nil }),
		"untrusted key":       otherRaw,
		"unknown field":       bytes.Replace(raw, []byte(`{"payloadType"`), []byte(`{"x":1,"payloadType"`), 1),
		"keyid of other key":  tamper(func(e *event.Envelope) { e.Signatures[0].KeyID = event.KeyID(otherPub) }),
		"trailing data":       append(append([]byte{}, raw...), []byte(` {}`)...),
		"non-strict base64":   tamper(func(e *event.Envelope) { e.Payload = strings.TrimRight(e.Payload, "=") }),
		"not an envelope":     payload,
		"empty":               nil,
		"withdrawn v1 format": []byte(`{"schema":"skwatch.event/v1","event_id":"x","kind":"drift"}`),
	}
	for name, b := range cases {
		if _, _, err := event.Verify(b, event.Trust(pub), now); err == nil {
			t.Errorf("%s: tampered event accepted", name)
		}
	}
}

// A valid signature by the trusted key over the same payload under ANOTHER payload type (type confusion) is refused: the verifier compares
// payloadType before anything else, and the type is inside PAE.
func TestPayloadTypeConfusionIsRefused(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	ev, _ := event.NewDrift(ctx, expected, observed, now)
	payload, _ := ev.Marshal()
	for _, pt := range []string{"application/vnd.skwatch.event.v1+json", "application/vnd.skgate.decision.v1+json", ""} {
		sig := ed25519.Sign(priv, event.PAE(pt, payload))
		raw, _ := json.Marshal(event.Envelope{PayloadType: pt, Payload: base64.StdEncoding.EncodeToString(payload),
			Signatures: []event.Signature{{KeyID: event.KeyID(pub), Sig: base64.StdEncoding.EncodeToString(sig)}}})
		if _, _, err := event.Verify(raw, event.Trust(pub), now); !errors.Is(err, event.ErrPayloadType) {
			t.Errorf("payloadType %q: %v", pt, err)
		}
	}
}

func TestStrictDecodeRefusesDuplicatesAndUnknownMembers(t *testing.T) {
	ev, _ := event.NewDrift(ctx, expected, observed, now)
	b, _ := ev.Marshal()
	dup := bytes.Replace(b, []byte(`"kind":"drift_detected"`), []byte(`"kind":"drift_detected","kind":"skill_revoked"`), 1)
	unk := bytes.Replace(b, []byte(`"kind"`), []byte(`"summary":"x","kind"`), 1)
	for name, in := range map[string][]byte{"duplicate": dup, "unknown": unk, "array": []byte(`[]`)} {
		if _, err := event.DecodeStrict(in); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// a payload with a duplicate member, validly signed, is still refused by the verifier (the two members could be read differently)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sig := ed25519.Sign(priv, event.PAE(event.PayloadType, dup))
	env := event.Envelope{PayloadType: event.PayloadType, Payload: base64.StdEncoding.EncodeToString(dup),
		Signatures: []event.Signature{{KeyID: event.KeyID(pub), Sig: base64.StdEncoding.EncodeToString(sig)}}}
	raw, _ := json.Marshal(env)
	if _, _, err := event.Verify(raw, event.Trust(pub), now); err == nil {
		t.Fatal("signed duplicate-member payload accepted")
	}
}

func TestKeyFile(t *testing.T) {
	dir := t.TempDir()
	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	p := filepath.Join(dir, "event.key")
	_ = os.WriteFile(p, []byte(hex.EncodeToString(seed)+"\n"), 0o600)
	k, err := event.LoadKeyFile(p)
	if err != nil || !k.Public().Equal(ed25519.NewKeyFromSeed(seed).Public()) || k.Custody() != event.CustodyFile {
		t.Fatalf("%v", err)
	}
	_ = os.Chmod(p, 0o640)
	if _, err := event.LoadKeyFile(p); err == nil {
		t.Fatal("group-readable key accepted")
	}
	bad := filepath.Join(dir, "bad.key")
	_ = os.WriteFile(bad, []byte("zz"), 0o600)
	if _, err := event.LoadKeyFile(bad); err == nil {
		t.Fatal("non-hex key accepted")
	}
	link := filepath.Join(dir, "link.key")
	_ = os.Chmod(p, 0o600)
	if os.Symlink(p, link) == nil {
		if _, err := event.LoadKeyFile(link); err == nil {
			t.Fatal("symlinked key accepted")
		}
	}
	pubFile := filepath.Join(dir, "pub")
	_ = os.WriteFile(pubFile, []byte(hex.EncodeToString(ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey))), 0o644)
	if pk, err := event.LoadPublicKeyFile(pubFile); err != nil || !pk.Equal(k.Public()) {
		t.Fatalf("public key file: %v", err)
	}
}
