package watch_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/domehahn/skgate/pkg/revfeed"

	"github.com/domehahn/skwatch/pkg/drift"
	"github.com/domehahn/skwatch/pkg/enforce"
	"github.com/domehahn/skwatch/pkg/event"
	"github.com/domehahn/skwatch/pkg/revocation"
	"github.com/domehahn/skwatch/pkg/sink"
	"github.com/domehahn/skwatch/pkg/watch"
)

const gateID = "skgate-test"

var skillFiles = map[string]string{"SKILL.md": "# pdf tools\n", "scripts/run.sh": "#!/bin/sh\necho hi\n"}

// fakeSkgate serves the signed revocation feed and the quarantine API like skgate (c6fcb7d3).
type fakeSkgate struct {
	mu          sync.Mutex
	priv        ed25519.PrivateKey
	events      []revfeed.Event
	feedDown    bool
	quarantines []map[string]any
	auth        []string
	qStatus     int
	// signed decision status (continuous_trust_test.go): decision id -> status; statusDigest/statusEnv are what the answers are about
	statuses     map[string]string
	statusDigest string
	statusEnv    string
	statusForged bool
}

func newFakeSkgate() *fakeSkgate {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	return &fakeSkgate{priv: priv, qStatus: 201}
}

func (g *fakeSkgate) pub() ed25519.PublicKey { return g.priv.Public().(ed25519.PublicKey) }

func (g *fakeSkgate) addRecord(action, identifier, env, tenant string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	var seq uint64
	var prev string
	if n := len(g.events); n > 0 {
		seq, prev = g.events[n-1].Sequence, g.events[n-1].Hash
	}
	ev := revfeed.Event{Action: action, Identifier: identifier, Environment: env, Tenant: tenant, RecordID: "rec-" + strconv.Itoa(len(g.events)+1),
		At: time.Now().UTC().Format(time.RFC3339)}
	g.events = append(g.events, revfeed.Chain(seq, prev, []revfeed.Event{ev})...)
}

func (g *fakeSkgate) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.auth = append(g.auth, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
	switch {
	case r.Method == http.MethodGet && r.URL.Path == "/api/v1/revocations/feed":
		if g.feedDown {
			w.WriteHeader(503)
			return
		}
		since, _ := strconv.ParseUint(r.URL.Query().Get("since"), 10, 64)
		head := uint64(len(g.events))
		var sinceHash, headHash string
		if since > 0 {
			sinceHash = g.events[since-1].Hash
		}
		if head > 0 {
			headHash = g.events[head-1].Hash
		}
		evs := append([]revfeed.Event{}, g.events[since:]...)
		now := time.Now().UTC()
		f := revfeed.Feed{SchemaVersion: revfeed.SchemaVersion, GateID: gateID, Production: true, Since: since, SinceHash: sinceHash,
			Through: head, Head: head, HeadHash: headHash, Events: evs, Nonce: r.URL.Query().Get("nonce"),
			IssuedAt: now.Format(time.RFC3339), ExpiresAt: now.Add(4 * time.Minute).Format(time.RFC3339)}
		if f.Events == nil {
			f.Events = []revfeed.Event{}
		}
		payload, _ := json.Marshal(f)
		sig := ed25519.Sign(g.priv, revfeed.PAE(revfeed.PayloadType, payload))
		_ = json.NewEncoder(w).Encode(map[string]any{"head": head, "through": head, "signed_feed": revfeed.Envelope{
			Payload: base64.StdEncoding.EncodeToString(payload), PayloadType: revfeed.PayloadType,
			Signatures: []revfeed.Signature{{KeyID: "k", Sig: base64.StdEncoding.EncodeToString(sig)}}}})
	case r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/api/v1/decisions/") && strings.HasSuffix(r.URL.Path, "/status"):
		g.serveStatus(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/api/v1/quarantines":
		if r.Header.Get("Authorization") != "Bearer reviewer-token" {
			w.WriteHeader(403)
			return
		}
		var in map[string]any
		dec := json.NewDecoder(r.Body)
		dec.DisallowUnknownFields()
		if err := dec.Decode(&in); err != nil {
			w.WriteHeader(400)
			return
		}
		g.quarantines = append(g.quarantines, in)
		w.WriteHeader(g.qStatus)
		_, _ = w.Write([]byte(`{"id":"q1"}`))
	default:
		w.WriteHeader(404)
	}
}

// fakeADP records what the Security Center ingest receives.
type fakeADP struct {
	mu     sync.Mutex
	bodies [][]byte
	auth   []string
	status int
}

func (a *fakeADP) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if r.URL.Path != "/v1/security/events/skwatch" {
		w.WriteHeader(404)
		return
	}
	b, _ := io.ReadAll(r.Body)
	a.bodies = append(a.bodies, b)
	a.auth = append(a.auth, r.Header.Get("Authorization"))
	if a.status != 0 {
		w.WriteHeader(a.status)
		return
	}
	_, _ = w.Write([]byte(`{"id":1,"digest":"x","actions":[]}`))
}

type fixture struct {
	t        *testing.T
	project  string
	skillDir string
	tree     string
	pkg      string
	gate     *fakeSkgate
	gateSrv  *httptest.Server
	adp      *fakeADP
	adpSrv   *httptest.Server
	signer   *event.Signer
	eventPub ed25519.PublicKey
	spool    *sink.Spool
	tracker  *revocation.Tracker
	now      time.Time
	log      bytes.Buffer
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{t: t, project: t.TempDir(), gate: newFakeSkgate(), adp: &fakeADP{}, now: time.Now().UTC()}
	f.skillDir = filepath.Join(f.project, ".agents", "skills", "pdf-tools")
	for rel, data := range skillFiles {
		p := filepath.Join(f.skillDir, filepath.FromSlash(rel))
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	tree, err := drift.ComputeDirectoryDigest(f.skillDir)
	if err != nil {
		t.Fatal(err)
	}
	f.tree = tree
	sum := sha256.Sum256([]byte("the package archive"))
	f.pkg = hex.EncodeToString(sum[:])
	lock := "version: 2\ngenerated_by: skpm\nskills:\n  - name: pdf-tools\n    namespace: platform\n    version: 1.2.3\n    source: forge\n" +
		"    sha256: " + f.pkg + "\n    tree_digest: " + tree + "\n    installed_to:\n      - .agents/skills/pdf-tools\n"
	_ = os.WriteFile(filepath.Join(f.project, "agent-skills.lock"), []byte(lock), 0o644)
	marker := map[string]any{"schema_version": "2.0", "name": "pdf-tools", "version": "1.2.3", "package_digest": "sha256:" + f.pkg,
		"tree_digest": tree, "artifact_digest": tree, "compiled_digest": tree, "admission_decision_id": "dec-0001", "environment": "prod",
		"decision": map[string]any{"payloadType": "application/vnd.skgate.decision.v1+json", "payload": "e30=", "signatures": []any{}}, "verified": true}
	mb, _ := json.Marshal(marker)
	_ = os.MkdirAll(filepath.Join(f.project, ".skpm", "installed"), 0o755)
	_ = os.WriteFile(filepath.Join(f.project, ".skpm", "installed", "pdf-tools.json"), mb, 0o644)

	f.gateSrv = httptest.NewServer(f.gate)
	t.Cleanup(f.gateSrv.Close)
	f.adpSrv = httptest.NewServer(f.adp)
	t.Cleanup(f.adpSrv.Close)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	f.eventPub = pub
	f.signer, _ = event.NewSigner(event.NewMemoryKey(priv))
	f.spool = &sink.Spool{Dir: filepath.Join(t.TempDir(), "spool"), Sinks: []sink.Sink{&sink.ADP{BaseURL: f.adpSrv.URL, Token: "adp-ingest-key"}}}
	client, err := revocation.NewClient(f.gateSrv.URL, "auditor-token", gateID, f.gate.pub(), true)
	if err != nil {
		t.Fatal(err)
	}
	f.tracker = &revocation.Tracker{Feed: client, StatePath: filepath.Join(t.TempDir(), "revfeed.json"), MaxAge: 10 * time.Minute,
		Now: func() time.Time { return f.now }}
	return f
}

func (f *fixture) watcher(enforceOn bool) *watch.Watcher {
	f.t.Helper()
	cfg := watch.Config{ProjectDir: f.project, Project: "payments", Tenant: "acme", Signer: f.signer, Spool: f.spool, Revocations: f.tracker,
		StatePath: filepath.Join(filepath.Dir(f.spool.Dir), "state.json"), StatusPath: filepath.Join(filepath.Dir(f.spool.Dir), "status.json"),
		Renotify: time.Hour, Log: &f.log, Now: func() time.Time { return f.now }}
	if enforceOn {
		cfg.Quarantiner = &enforce.Quarantiner{BaseURL: f.gateSrv.URL, Token: "reviewer-token"}
	}
	w, err := watch.New(cfg)
	if err != nil {
		f.t.Fatal(err)
	}
	return w
}

func (f *fixture) cycle(w *watch.Watcher) *watch.Report {
	f.t.Helper()
	r, err := w.Cycle(context.Background())
	if err != nil {
		f.t.Fatalf("cycle: %v\n%s", err, f.log.String())
	}
	return r
}

func (f *fixture) tamperOneByte() {
	p := filepath.Join(f.skillDir, "scripts", "run.sh")
	b, _ := os.ReadFile(p)
	b[len(b)-2] ^= 0x01
	_ = os.WriteFile(p, b, 0o644)
}

func (f *fixture) restore() {
	_ = os.WriteFile(filepath.Join(f.skillDir, "scripts", "run.sh"), []byte(skillFiles["scripts/run.sh"]), 0o644)
}

func TestCleanInstallIsCleanAndEmitsNothing(t *testing.T) {
	f := newFixture(t)
	r := f.cycle(f.watcher(true))
	if len(r.Items) != 1 || r.Items[0].Verdict != watch.VerdictClean || r.Findings() || !r.Healthy || r.Emitted != 0 {
		t.Fatalf("%+v\n%s", r, f.log.String())
	}
	if len(f.adp.bodies) != 0 || len(f.gate.quarantines) != 0 {
		t.Fatal("a clean install produced events or quarantines")
	}
	if fi, err := os.Stat(filepath.Join(filepath.Dir(f.spool.Dir), "status.json")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("status file: %v", err)
	}
}

// End to end: one tampered byte -> signed drift event (spooled, verifiable, delivered to ADP as its ingest body) -> one quarantine request at
// skgate for the package digest, with the tenant and environment, authenticated with the security-reviewer token.
func TestOneByteTamperGivesSignedDriftEventAndOneQuarantineRequest(t *testing.T) {
	f := newFixture(t)
	w := f.watcher(true)
	f.cycle(w)
	f.tamperOneByte()
	r := f.cycle(w)
	it := r.Items[0]
	if it.Verdict != watch.VerdictDrift || it.Observed == f.tree || len(it.Events) != 1 || !strings.HasPrefix(it.Quarantine, "requested") {
		t.Fatalf("%+v\n%s", it, f.log.String())
	}

	// the spooled envelope verifies with the event key and only with it
	raw, err := os.ReadFile(filepath.Join(f.spool.Dir, "events", it.Events[0]+".dsse.json"))
	if err != nil {
		t.Fatal(err)
	}
	ev, payload, err := event.Verify(bytes.TrimSpace(raw), event.Trust(f.eventPub), f.now)
	if err != nil {
		t.Fatalf("spooled event does not verify: %v", err)
	}
	if ev.Kind != "drift_detected" || ev.Subject != "sha256:"+f.pkg || ev.ExpectedTreeDigest != f.tree || ev.TreeDigest != it.Observed ||
		ev.Source != "skwatch" || ev.Project != "payments" || ev.Environment != "prod" || ev.Tenant != "acme" || ev.DecisionID != "dec-0001" ||
		ev.Skill != "platform/pdf-tools@1.2.3" || ev.Severity != "CRITICAL" {
		t.Fatalf("%+v", ev)
	}
	if _, _, err := event.Verify(bytes.TrimSpace(raw), event.Trust(f.gate.pub()), f.now); err == nil {
		t.Fatal("the event verified under another key (the skgate decision key)")
	}

	// ADP got exactly the spooled DSSE envelope (whose payload ADP hashes as body_sha256), with the source ingest key
	if len(f.adp.bodies) != 1 || !bytes.Equal(f.adp.bodies[0], bytes.TrimSpace(raw)) || f.adp.auth[0] != "Bearer adp-ingest-key" {
		t.Fatalf("adp: %q %v", f.adp.bodies, f.adp.auth)
	}
	if bytes.Contains(payload, []byte("echo")) {
		t.Fatal("the event carries file content")
	}

	// skgate got one quarantine request, for the PACKAGE digest
	if len(f.gate.quarantines) != 1 {
		t.Fatalf("quarantine requests: %v", f.gate.quarantines)
	}
	q := f.gate.quarantines[0]
	if q["digest"] != "sha256:"+f.pkg || q["environment"] != "prod" || q["tenant"] != "acme" || q["incident_id"] != ev.ID {
		t.Fatalf("quarantine request: %v", q)
	}
	for _, a := range f.gate.auth {
		if strings.HasPrefix(a, "POST /api/v1/quarantines") && !strings.HasSuffix(a, "Bearer reviewer-token") {
			t.Fatalf("quarantine sent with %q", a)
		}
	}

	// later cycles: still drift, but no repeated event (edge trigger) and no repeated quarantine
	for i := 0; i < 3; i++ {
		f.now = f.now.Add(time.Minute)
		r = f.cycle(w)
	}
	if r.Items[0].Verdict != watch.VerdictDrift || len(f.gate.quarantines) != 1 || len(f.adp.bodies) != 1 {
		t.Fatalf("repeat: verdict %s, %d quarantines, %d events", r.Items[0].Verdict, len(f.gate.quarantines), len(f.adp.bodies))
	}
	// after the renotify period the drift is reported again, the quarantine is still not repeated
	f.now = f.now.Add(2 * time.Hour)
	f.cycle(w)
	if len(f.adp.bodies) != 2 || len(f.gate.quarantines) != 1 {
		t.Fatalf("renotify: %d events, %d quarantines", len(f.adp.bodies), len(f.gate.quarantines))
	}
}

func TestFlappingFileDoesNotSpam(t *testing.T) {
	f := newFixture(t)
	w := f.watcher(true)
	for i := 0; i < 6; i++ {
		f.tamperOneByte()
		f.cycle(w)
		f.restore()
		f.cycle(w)
		f.now = f.now.Add(time.Minute)
	}
	if len(f.adp.bodies) != 1 || len(f.gate.quarantines) != 1 {
		t.Fatalf("flapping: %d events, %d quarantines", len(f.adp.bodies), len(f.gate.quarantines))
	}
}

func TestEnforcementIsOffByDefaultAndOnlyForAdmittedSkills(t *testing.T) {
	f := newFixture(t)
	w := f.watcher(false)
	f.tamperOneByte()
	if r := f.cycle(w); r.Items[0].Verdict != watch.VerdictDrift || r.Items[0].Quarantine != "" || len(f.gate.quarantines) != 0 {
		t.Fatalf("enforcement off: %+v", r.Items[0])
	}
	// a skill without a verified admission (no marker) gets the event but no quarantine
	g := newFixture(t)
	_ = os.Remove(filepath.Join(g.project, ".skpm", "installed", "pdf-tools.json"))
	g.tamperOneByte()
	if r := g.cycle(g.watcher(true)); r.Items[0].Verdict != watch.VerdictDrift || len(r.Items[0].Events) != 1 || len(g.gate.quarantines) != 0 {
		t.Fatalf("unadmitted: %+v", r.Items[0])
	}
}

func TestForbiddenQuarantineSuspendsEnforcement(t *testing.T) {
	f := newFixture(t)
	w, _ := watch.New(watch.Config{ProjectDir: f.project, Signer: f.signer, Spool: f.spool, Revocations: f.tracker,
		StatePath: filepath.Join(t.TempDir(), "s.json"), Log: &f.log, Now: func() time.Time { return f.now },
		Quarantiner: &enforce.Quarantiner{BaseURL: f.gateSrv.URL, Token: "admin-token-wrong-role"}})
	f.tamperOneByte()
	r := f.cycle(w)
	if r.EnforcementSuspended == "" || r.Healthy || !strings.Contains(f.log.String(), "ENFORCEMENT SUSPENDED") {
		t.Fatalf("%+v", r)
	}
}

func TestRevokedAndQuarantinedSkillsAreReported(t *testing.T) {
	f := newFixture(t)
	f.gate.addRecord(revfeed.ActionQuarantine, "sha256:"+f.pkg, "", "acme")
	w := f.watcher(true)
	r := f.cycle(w)
	it := r.Items[0]
	if it.Verdict != watch.VerdictQuarantined || it.Revocation != "quarantined" || len(it.Events) != 1 {
		t.Fatalf("%+v\n%s", it, f.log.String())
	}
	ev, _, err := event.Verify(f.adp.bodies[0], event.Trust(f.eventPub), f.now)
	if err != nil || ev.Kind != "skill_revoked" || ev.RuleID != "skwatch/quarantined" || ev.Subject != "sha256:"+f.pkg {
		t.Fatalf("%+v %v", ev, err)
	}
	// another tenant's quarantine does not apply to this installation (skgate's tenant rule)
	g := newFixture(t)
	g.gate.addRecord(revfeed.ActionRevoke, "sha256:"+g.pkg, "", "other-tenant")
	if r := g.cycle(g.watcher(false)); r.Items[0].Verdict != watch.VerdictClean {
		t.Fatalf("other tenant's revocation applied: %+v", r.Items[0])
	}
	// a revocation of the tree digest is found too
	h := newFixture(t)
	h.gate.addRecord(revfeed.ActionRevoke, h.tree, "prod", "")
	if r := h.cycle(h.watcher(false)); r.Items[0].Verdict != watch.VerdictRevoked {
		t.Fatalf("tree digest revocation: %+v", r.Items[0])
	}
}

func TestStaleFeedFailsClosed(t *testing.T) {
	f := newFixture(t)
	w := f.watcher(false)
	if r := f.cycle(w); r.Items[0].Verdict != watch.VerdictClean || !r.Healthy {
		t.Fatalf("fresh: %+v", r)
	}
	// the feed goes down: within MaxAge the last verified state still answers
	f.gate.mu.Lock()
	f.gate.feedDown = true
	f.gate.mu.Unlock()
	f.now = f.now.Add(5 * time.Minute)
	if r := f.cycle(w); r.Items[0].Verdict != watch.VerdictClean {
		t.Fatalf("within max age: %+v", r.Items[0])
	}
	// beyond MaxAge nothing is clean any more, and the watcher is unhealthy
	f.now = f.now.Add(10 * time.Minute)
	r := f.cycle(w)
	if r.Items[0].Verdict != watch.VerdictRevocationUnknown || r.Healthy || !r.RevocationUnknown() || r.Revocation.Fresh {
		t.Fatalf("stale: %+v", r)
	}
	// a restart does not make the stale state fresh (the last sync time is persisted)
	w2 := f.watcher(false)
	if r := f.cycle(w2); r.Items[0].Verdict != watch.VerdictRevocationUnknown {
		t.Fatalf("restart: %+v", r.Items[0])
	}
	// a never-synced tracker is unknown from the start
	g := newFixture(t)
	g.gate.feedDown = true
	if r := g.cycle(g.watcher(false)); r.Items[0].Verdict != watch.VerdictRevocationUnknown || r.Healthy {
		t.Fatalf("never synced: %+v", r.Items[0])
	}
	// a forged feed (signed by another key) is refused and the state stays unknown
	h := newFixture(t)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	h.gate.priv = other
	if r := h.cycle(h.watcher(false)); r.Items[0].Verdict != watch.VerdictRevocationUnknown || r.Revocation.Error == "" {
		t.Fatalf("forged feed: %+v", r)
	}
}

func TestInvalidTreeOfAdmittedSkillIsQuarantinedWithoutAnEvent(t *testing.T) {
	f := newFixture(t)
	if err := os.Symlink("/etc/passwd", filepath.Join(f.skillDir, "link")); err != nil {
		t.Skip("symlinks unavailable")
	}
	r := f.cycle(f.watcher(true))
	it := r.Items[0]
	if it.Verdict != watch.VerdictInvalidTree || it.Refusal != "non_regular" || len(it.Events) != 0 || len(f.gate.quarantines) != 1 {
		t.Fatalf("%+v", it)
	}
}

func TestUnknownSkillsAndInventoryProblemsAreFindings(t *testing.T) {
	f := newFixture(t)
	_ = os.MkdirAll(filepath.Join(f.project, ".agents", "skills", "smuggled"), 0o755)
	_ = os.WriteFile(filepath.Join(f.project, ".agents", "skills", "smuggled", "SKILL.md"), []byte("x"), 0o644)
	r := f.cycle(f.watcher(false))
	if !r.Findings() || len(r.Extras) != 1 || !strings.HasSuffix(r.Extras[0], "smuggled") || r.Emitted != 0 {
		t.Fatalf("%+v", r)
	}
	// a marker that disagrees with the lockfile makes the item unverifiable, never clean
	g := newFixture(t)
	mp := filepath.Join(g.project, ".skpm", "installed", "pdf-tools.json")
	b, _ := os.ReadFile(mp)
	_ = os.WriteFile(mp, bytes.Replace(b, []byte(g.tree), []byte("sha256:"+strings.Repeat("0", 64)), -1), 0o644)
	if r := g.cycle(g.watcher(false)); r.Items[0].Verdict != watch.VerdictUnverifiable {
		t.Fatalf("%+v", r.Items[0])
	}
	// an unreadable lockfile is an error, not a verdict
	h := newFixture(t)
	_ = os.WriteFile(filepath.Join(h.project, "agent-skills.lock"), []byte("version: 3\nskills: []\n"), 0o644)
	if _, err := h.watcher(false).Cycle(context.Background()); err == nil {
		t.Fatal("lock version 3 accepted")
	}
}

func TestDeliveryFailureIsRetriedNotLost(t *testing.T) {
	f := newFixture(t)
	f.adp.status = 503
	w := f.watcher(false)
	f.tamperOneByte()
	r := f.cycle(w)
	if r.Delivery.Pending != 1 || r.Healthy {
		t.Fatalf("%+v", r.Delivery)
	}
	f.adp.mu.Lock()
	f.adp.status = 0
	f.adp.mu.Unlock()
	f.now = f.now.Add(time.Minute)
	r = f.cycle(w)
	if r.Delivery.Delivered != 1 || r.Delivery.Pending != 0 || len(f.adp.bodies) != 2 || !bytes.Equal(f.adp.bodies[0], f.adp.bodies[1]) {
		t.Fatalf("%+v %d", r.Delivery, len(f.adp.bodies))
	}
	// a permanent refusal (422) is not retried
	g := newFixture(t)
	g.adp.status = 422
	wg := g.watcher(false)
	g.tamperOneByte()
	if r := g.cycle(wg); r.Delivery.Failed != 1 {
		t.Fatalf("%+v", r.Delivery)
	}
	g.cycle(wg)
	if len(g.adp.bodies) != 1 {
		t.Fatalf("422 retried: %d", len(g.adp.bodies))
	}
}

func TestConfigurationRefusals(t *testing.T) {
	f := newFixture(t)
	base := watch.Config{ProjectDir: f.project, Signer: f.signer, Spool: f.spool, Revocations: f.tracker, StatePath: filepath.Join(t.TempDir(), "s")}
	for name, mut := range map[string]func(c *watch.Config){
		"no signer":  func(c *watch.Config) { c.Signer = nil },
		"no spool":   func(c *watch.Config) { c.Spool = nil },
		"no feed":    func(c *watch.Config) { c.Revocations = nil },
		"no state":   func(c *watch.Config) { c.StatePath = "" },
		"no project": func(c *watch.Config) { c.ProjectDir = "" },
		"http skgate": func(c *watch.Config) {
			c.Quarantiner = &enforce.Quarantiner{BaseURL: "http://skgate.example", Token: "t"}
		},
		"no token": func(c *watch.Config) { c.Quarantiner = &enforce.Quarantiner{BaseURL: "https://skgate.example"} },
	} {
		c := base
		mut(&c)
		if _, err := watch.New(c); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	c := base
	c.Revocations, c.AllowNoFeed = nil, true
	if _, err := watch.New(c); err != nil {
		t.Fatalf("explicit no-feed refused: %v", err)
	}
	if watch.ClampInterval(time.Second) != watch.MinInterval || watch.ClampInterval(48*time.Hour) != watch.MaxInterval {
		t.Fatal("interval not bounded")
	}
}
