package sink_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skwatch/pkg/event"
	"github.com/domehahn/skwatch/pkg/sink"
)

var updateGolden = flag.Bool("update-golden", false, "rewrite testdata/adp-envelope.golden.json")

const goldenPath = "testdata/adp-envelope.golden.json"

// goldenEvent is a fixed drift event signed with a fixed key: Ed25519 is deterministic, so the posted body is a stable vector.
func goldenEvent(t *testing.T) (*event.Signer, *event.Envelope, []byte) {
	t.Helper()
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	s, err := event.NewSigner(event.NewMemoryKey(ed25519.NewKeyFromSeed(seed)))
	if err != nil {
		t.Fatal(err)
	}
	ev := &event.Event{Schema: event.Schema, ID: "skwatch-golden-0001", Source: event.Source, Kind: event.KindDriftDetected,
		Severity: event.SeverityCritical, Occurred: "2026-01-02T03:04:05Z", Project: "demo-project",
		Subject: "sha256:" + strings.Repeat("cd", 32), PackageDigest: "sha256:" + strings.Repeat("cd", 32),
		TreeDigest: "sha256:" + strings.Repeat("ef", 32), ExpectedTreeDigest: "sha256:" + strings.Repeat("ab", 32)}
	env, payload, err := s.Sign(ev, time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC))
	if err != nil {
		t.Fatal(err)
	}
	return s, env, payload
}

type captured struct {
	path, auth, ctype string
	body              []byte
}

// postThroughSink delivers env through the ADP sink to a loopback server and returns the request as ADP's route receives it.
func postThroughSink(t *testing.T, a *sink.ADP, env *event.Envelope, payload []byte) captured {
	t.Helper()
	var c captured
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c.path, c.auth, c.ctype = r.URL.Path, r.Header.Get("Authorization"), r.Header.Get("Content-Type")
		c.body, _ = io.ReadAll(r.Body)
		_, _ = w.Write([]byte(`{"id":1}`))
	}))
	defer srv.Close()
	a.BaseURL = srv.URL
	if err := a.Deliver(context.Background(), env, payload); err != nil {
		t.Fatal(err)
	}
	return c
}

// adpRefused mirrors security_center.Refused.
type adpRefused struct {
	status int
	reason string
}

func (r adpRefused) Error() string { return fmt.Sprintf("%d %s", r.status, r.reason) }

func noDuplicateMembers(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	var walk func() error
	walk = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		switch tok {
		case json.Delim('{'):
			seen := map[string]bool{}
			for dec.More() {
				k, err := dec.Token()
				if err != nil {
					return err
				}
				if seen[k.(string)] {
					return errors.New("duplicate member")
				}
				seen[k.(string)] = true
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			return err
		case json.Delim('['):
			for dec.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			_, err = dec.Token()
			return err
		}
		return nil
	}
	if err := walk(); err != nil {
		return err
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("data after the value")
	}
	return nil
}

// ADP's security-event members and patterns (security_center.EVENT_MEMBERS).
var adpMembers = map[string]string{
	"schema": "", "id": `^[A-Za-z0-9._:-]{1,128}$`, "source": "", "kind": "", "severity": "", "occurred": "",
	"project": `^[a-z][a-z0-9-]{0,40}[a-z0-9]$`, "subject": `^[A-Za-z0-9._:/-]{1,128}$`, "environment": `^[a-z0-9][a-z0-9._-]{0,62}$`,
	"tenant": `^[a-z0-9][a-z0-9._-]{0,62}$`, "skill": `^([a-z0-9]+(?:[._-][a-z0-9]+)*/)?[a-z0-9]+(?:-[a-z0-9]+)*(@[0-9A-Za-z.+-]{1,64})?$`,
	"package_digest": `^sha256:[0-9a-f]{64}$`, "tree_digest": `^sha256:[0-9a-f]{64}$`, "expected_tree_digest": `^sha256:[0-9a-f]{64}$`,
	"decision_id": `^[A-Za-z0-9._:-]{1,128}$`, "rule_id": `^[A-Za-z0-9._:/-]{1,128}$`, "trace_parent": `^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$`,
}

// adpVerifySigned is a faithful Go port of adp/security_center.py verify_signed (ADP branch claude/project-thread-pkcvpa): exact member
// set and payloadType, canonical base64, an Ed25519 signature over PAE by a key of this source chosen by keyid, then a strict payload decode.
func adpVerifySigned(source string, raw []byte, keys map[string]ed25519.PublicKey) ([]byte, error) {
	var env map[string]json.RawMessage
	if noDuplicateMembers(raw) != nil || json.Unmarshal(raw, &env) != nil {
		return nil, adpRefused{422, "event must be JSON"}
	}
	var pt string
	if len(env) != 3 || env["payload"] == nil || env["signatures"] == nil || json.Unmarshal(env["payloadType"], &pt) != nil || pt != event.PayloadType {
		return nil, adpRefused{422, "not a signed security event"}
	}
	var p64 string
	var sigs []map[string]any
	if json.Unmarshal(env["payload"], &p64) != nil || json.Unmarshal(env["signatures"], &sigs) != nil {
		return nil, adpRefused{422, "signed event malformed"}
	}
	payload, err := base64.StdEncoding.Strict().DecodeString(p64)
	if err != nil || base64.StdEncoding.EncodeToString(payload) != p64 {
		return nil, adpRefused{422, "signed event malformed"}
	}
	msg := []byte(fmt.Sprintf("DSSEv1 %d %s %d ", len(event.PayloadType), event.PayloadType, len(payload)))
	msg = append(msg, payload...)
	signed := false
	for _, s := range sigs {
		kid, _ := s["keyid"].(string)
		key, ok := keys[kid]
		if !ok {
			continue
		}
		sb, _ := s["sig"].(string)
		sig, err := base64.StdEncoding.Strict().DecodeString(sb)
		if err == nil && len(sig) == ed25519.SignatureSize && ed25519.Verify(key, msg, sig) {
			signed = true
			break
		}
	}
	if !signed {
		return nil, adpRefused{422, "event signature rejected"}
	}
	var body map[string]any
	if noDuplicateMembers(payload) != nil || json.Unmarshal(payload, &body) != nil {
		return nil, adpRefused{422, "signed event payload malformed"}
	}
	for k := range body {
		if _, ok := adpMembers[k]; !ok {
			return nil, adpRefused{422, "unknown member " + k}
		}
	}
	if body["schema"] != event.Schema || body["source"] != source {
		return nil, adpRefused{422, "signed event does not follow skillchain.security-event/v1 for this source"}
	}
	for name, pat := range adpMembers {
		v, present := body[name]
		if pat == "" || !present {
			continue
		}
		if s, ok := v.(string); !ok || !regexp.MustCompile(pat).MatchString(s) {
			return nil, adpRefused{422, name}
		}
	}
	if body["kind"] == event.KindDriftDetected {
		for _, k := range []string{"subject", "tree_digest", "expected_tree_digest"} {
			if s, _ := body[k].(string); s == "" {
				return nil, adpRefused{422, "drift_detected names what was expected and what was found"}
			}
		}
	}
	return payload, nil
}

// adpIngest ports security_center.ingest's routing (production, signer keys present, envelope or bare) and returns body_sha256.
func adpIngest(source string, raw []byte, production bool, keys map[string]ed25519.PublicKey) (string, error) {
	if len(raw) > 2*event.MaxBody {
		return "", adpRefused{413, "event too large"}
	}
	var probe map[string]json.RawMessage
	looksSigned := json.Unmarshal(raw, &probe) == nil && probe["payloadType"] != nil
	if production && source == event.Source && len(keys) == 0 {
		return "", adpRefused{503, "event signer keys required for this source"}
	}
	body := raw
	if looksSigned {
		if len(keys) == 0 {
			return "", adpRefused{422, "no event signer keys configured for this source"}
		}
		p, err := adpVerifySigned(source, raw, keys)
		if err != nil {
			return "", err
		}
		body = p
	} else if len(keys) > 0 {
		return "", adpRefused{422, "signed event required for this source"}
	}
	if len(body) > event.MaxBody {
		return "", adpRefused{413, "event too large"}
	}
	sum := sha256.Sum256(body)
	return hex.EncodeToString(sum[:]), nil
}

func status(err error) int {
	var r adpRefused
	if errors.As(err, &r) {
		return r.status
	}
	if err == nil {
		return 200
	}
	return -1
}

func TestADPSinkPostsTheGoldenEnvelope(t *testing.T) {
	s, env, payload := goldenEvent(t)
	c := postThroughSink(t, &sink.ADP{Token: "ingest-key"}, env, payload)
	if c.path != "/v1/security/events/skwatch" || c.auth != "Bearer ingest-key" || c.ctype != "application/json" {
		t.Fatalf("request: %s %q %q", c.path, c.auth, c.ctype)
	}
	if *updateGolden {
		_ = os.MkdirAll(filepath.Dir(goldenPath), 0o755)
		if err := os.WriteFile(goldenPath, append(append([]byte{}, c.body...), '\n'), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	golden, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("%v (run go test ./pkg/sink -run Golden -update-golden)", err)
	}
	if !bytes.Equal(c.body, bytes.TrimSuffix(golden, []byte("\n"))) {
		t.Fatalf("the posted body differs from the golden vector:\n got %s\nwant %s", c.body, golden)
	}
	// the body is the envelope with exactly ADP's members, and the spool's envelope verifies the same way
	var m map[string]any
	_ = json.Unmarshal(c.body, &m)
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if strings.Join(keys, ",") != "payload,payloadType,signatures" {
		t.Fatalf("envelope members %v", keys)
	}
	trusted := map[string]ed25519.PublicKey{s.KeyID(): s.Public()}
	sum, err := adpIngest("skwatch", c.body, true, trusted)
	want := sha256.Sum256(payload)
	if err != nil || sum != hex.EncodeToString(want[:]) {
		t.Fatalf("ADP verification: %v, body_sha256 %s want sha256(payload) %x", err, sum, want)
	}
	if _, _, err := event.Verify(c.body, event.Trust(s.Public()), time.Now()); err != nil {
		t.Fatal(err)
	}
}

func TestADPVerificationRefusals(t *testing.T) {
	s, env, payload := goldenEvent(t)
	body := postThroughSink(t, &sink.ADP{Token: "k"}, env, payload).body
	bare := postThroughSink(t, &sink.ADP{Token: "k", BarePayload: true}, env, payload).body
	if !bytes.Equal(bare, payload) {
		t.Fatalf("bare body is not the payload: %q", bare)
	}
	trusted := map[string]ed25519.PublicKey{s.KeyID(): s.Public()}
	other, _ := goldenOtherKey()
	tamper := func(f func(m map[string]any)) []byte {
		var m map[string]any
		_ = json.Unmarshal(body, &m)
		f(m)
		b, _ := json.Marshal(m)
		return b
	}
	for name, tc := range map[string]struct {
		raw        []byte
		production bool
		keys       map[string]ed25519.PublicKey
		want       int
	}{
		"envelope, production":            {body, true, trusted, 200},
		"envelope, non-production":        {body, false, trusted, 200},
		"bare, production, keys":          {bare, true, trusted, 422},
		"bare, production, no keys":       {bare, true, nil, 503},
		"bare, non-production, keys":      {bare, false, trusted, 422},
		"bare, non-production, no keys":   {bare, false, nil, 200},
		"envelope, no keys":               {body, false, nil, 422},
		"envelope, key of another signer": {body, true, map[string]ed25519.PublicKey{event.KeyID(other): other}, 422},
		"wrong payloadType":               {tamper(func(m map[string]any) { m["payloadType"] = "application/json" }), true, trusted, 422},
		"extra member":                    {tamper(func(m map[string]any) { m["x"] = 1 }), true, trusted, 422},
		"payload swapped":                 {tamper(func(m map[string]any) { m["payload"] = base64.StdEncoding.EncodeToString([]byte(`{}`)) }), true, trusted, 422},
	} {
		if got := status(func() error { _, err := adpIngest("skwatch", tc.raw, tc.production, tc.keys); return err }()); got != tc.want {
			t.Errorf("%s: %d, want %d", name, got, tc.want)
		}
	}
	// bare and envelope delivery record the same body_sha256
	a, _ := adpIngest("skwatch", body, true, trusted)
	b, _ := adpIngest("skwatch", bare, false, nil)
	if a != b {
		t.Fatalf("body_sha256 differs: %s %s", a, b)
	}
}

func goldenOtherKey() (ed25519.PublicKey, error) {
	seed := bytes.Repeat([]byte{0x42}, ed25519.SeedSize)
	return ed25519.NewKeyFromSeed(seed).Public().(ed25519.PublicKey), nil
}

func TestADPSinkRefusesAnEnvelopeThatDoesNotCarryThePayload(t *testing.T) {
	_, env, payload := goldenEvent(t)
	for name, e := range map[string]*event.Envelope{
		"other payload": {PayloadType: env.PayloadType, Payload: base64.StdEncoding.EncodeToString([]byte(`{}`)), Signatures: env.Signatures},
		"unsigned":      {PayloadType: env.PayloadType, Payload: env.Payload},
		"wrong type":    {PayloadType: "application/json", Payload: env.Payload, Signatures: env.Signatures},
	} {
		err := (&sink.ADP{BaseURL: "https://adp.example", Token: "k"}).Deliver(context.Background(), e, payload)
		if !errors.Is(err, sink.ErrPermanent) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// adpPythonCheck runs ADP's own security_center (authenticate, load_event_signers, ingest/verify_signed) on the posted bodies.
const adpPythonCheck = `
import base64, hashlib, json, sys
sys.path.insert(0, sys.argv[1])
from adp import security_center as SC
spec = json.load(open(sys.argv[2]))
SC.authenticate("skwatch", spec["authorization"], path=spec["source_keys"])
signers = SC.load_event_signers(spec["signer_keys"])
out = {}
for name, case in spec["cases"].items():
    raw = base64.b64decode(case["raw"])
    try:
        e = SC.ingest("skwatch", raw, production=case["production"], signers=signers if case["keys"] else {})
        out[name] = {"status": 200, "body_sha256": e["body_sha256"], "kind": e["kind"], "source_id": e["source_id"]}
    except SC.Refused as exc:
        out[name] = {"status": exc.status, "reason": str(exc)}
print(json.dumps(out))
`

// adpPython finds an ADP checkout and a Python that can import its security_center; it skips the test with the reason otherwise.
func adpPython(t *testing.T) (python, src string) {
	t.Helper()
	src = os.Getenv("SKWATCH_ADP_SRC")
	if src == "" {
		src, _ = filepath.Abs("../../../agentic-delivery-platform")
	}
	if _, err := os.Stat(filepath.Join(src, "adp", "security_center.py")); err != nil {
		t.Skipf("no ADP checkout at %s (set SKWATCH_ADP_SRC): ADP's own verification not run", src)
	}
	cands := []string{os.Getenv("SKWATCH_ADP_PYTHON"), filepath.Join(src, ".venv", "bin", "python"), "python3"}
	for _, c := range cands {
		if c == "" {
			continue
		}
		if out, err := exec.Command(c, "-I", "-c", "import sys; sys.path.insert(0, sys.argv[1]); import adp.security_center", src).CombinedOutput(); err == nil {
			return c, src
		} else {
			t.Logf("%s cannot import adp.security_center: %s", c, strings.TrimSpace(string(out)))
		}
	}
	t.Skip("no Python that can import ADP's security_center (set SKWATCH_ADP_PYTHON to one with ADP's requirements): ADP's own verification not run")
	return "", ""
}

func TestADPSinkBodyPassesADPsOwnVerification(t *testing.T) {
	python, src := adpPython(t)
	s, env, payload := goldenEvent(t)
	// a real (current-time) event too, so ADP's "not in the future" check runs on what watch produces now
	_, liveEnv, livePayload := signedWith(t, s)
	c := postThroughSink(t, &sink.ADP{Token: "ingest-key"}, env, payload)
	live := postThroughSink(t, &sink.ADP{Token: "ingest-key"}, liveEnv, livePayload)
	bare := postThroughSink(t, &sink.ADP{Token: "ingest-key", BarePayload: true}, env, payload)

	dir := t.TempDir()
	tokSum := sha256.Sum256([]byte("ingest-key"))
	write := func(name string, v any) string {
		b, _ := json.Marshal(v)
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	sourceKeys := write("source-keys.json", map[string]string{"skwatch": hex.EncodeToString(tokSum[:])})
	signerKeys := write("signer-keys.json", map[string]any{"skwatch": []map[string]any{{"key_id": s.KeyID(), "public_key_hex": hex.EncodeToString(s.Public())}}})
	b64 := base64.StdEncoding.EncodeToString
	spec := write("spec.json", map[string]any{
		"authorization": c.auth, "source_keys": sourceKeys, "signer_keys": signerKeys,
		"cases": map[string]any{
			"golden envelope, production":   map[string]any{"raw": b64(c.body), "production": true, "keys": true},
			"live envelope, production":     map[string]any{"raw": b64(live.body), "production": true, "keys": true},
			"bare, production, keys":        map[string]any{"raw": b64(bare.body), "production": true, "keys": true},
			"bare, production, no keys":     map[string]any{"raw": b64(bare.body), "production": true, "keys": false},
			"bare, non-production, no keys": map[string]any{"raw": b64(bare.body), "production": false, "keys": false},
		},
	})
	out, err := exec.Command(python, "-I", "-c", adpPythonCheck, src, spec).CombinedOutput()
	if err != nil {
		t.Fatalf("ADP check: %v\n%s", err, out)
	}
	var res map[string]struct {
		Status     int    `json:"status"`
		BodySHA256 string `json:"body_sha256"`
		Kind       string `json:"kind"`
		SourceID   string `json:"source_id"`
		Reason     string `json:"reason"`
	}
	if err := json.Unmarshal(out, &res); err != nil {
		t.Fatalf("%v: %s", err, out)
	}
	sum := sha256.Sum256(payload)
	liveSum := sha256.Sum256(livePayload)
	g := res["golden envelope, production"]
	if g.Status != 200 || g.BodySHA256 != hex.EncodeToString(sum[:]) || g.Kind != event.KindDriftDetected || g.SourceID != "skwatch-golden-0001" {
		t.Fatalf("golden envelope: %+v", g)
	}
	if l := res["live envelope, production"]; l.Status != 200 || l.BodySHA256 != hex.EncodeToString(liveSum[:]) {
		t.Fatalf("live envelope: %+v", l)
	}
	if r := res["bare, production, keys"]; r.Status != 422 {
		t.Fatalf("bare with keys: %+v", r)
	}
	if r := res["bare, production, no keys"]; r.Status != 503 {
		t.Fatalf("bare in production: %+v", r)
	}
	if r := res["bare, non-production, no keys"]; r.Status != 200 || r.BodySHA256 != g.BodySHA256 {
		t.Fatalf("bare outside production: %+v", r)
	}
	// ADP's own result agrees with the Go port for every case
	trusted := map[string]ed25519.PublicKey{s.KeyID(): s.Public()}
	for name, raw := range map[string][]byte{"golden envelope, production": c.body, "bare, production, keys": bare.body} {
		_, err := adpIngest("skwatch", raw, true, trusted)
		if status(err) != res[name].Status {
			t.Errorf("%s: port %d, ADP %d", name, status(err), res[name].Status)
		}
	}
}

func signedWith(t *testing.T, s *event.Signer) (*event.Event, *event.Envelope, []byte) {
	t.Helper()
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
