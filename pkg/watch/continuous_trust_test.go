package watch_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/domehahn/skgate/pkg/revfeed"

	"github.com/domehahn/skwatch/pkg/advisory"
	"github.com/domehahn/skwatch/pkg/enforce"
	"github.com/domehahn/skwatch/pkg/event"
	"github.com/domehahn/skwatch/pkg/reassess"
	"github.com/domehahn/skwatch/pkg/watch"
)

// serveStatus answers GET /api/v1/decisions/{id}/status like skgate's decisionStatus: a DSSE envelope signed with the decision key, bound to the
// decision id, the caller's nonce and its issue time (30 s).
func (g *fakeSkgate) serveStatus(w http.ResponseWriter, r *http.Request) {
	if a := r.Header.Get("Authorization"); a != "Bearer reviewer-token" {
		w.WriteHeader(403)
		return
	}
	id := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/decisions/"), "/status")
	st, ok := g.statuses[id]
	code := 200
	p := map[string]any{"schema_version": reassess.SchemaVersion, "decision_id": id, "nonce": r.URL.Query().Get("nonce"), "issued_by": "skgate", "key_id": "k"}
	switch {
	case !ok:
		code, p["status"], p["valid"] = 404, "unknown", false
	default:
		p["status"], p["valid"], p["artifact_digest"], p["environment"] = st, st == "valid", g.statusDigest, g.statusEnv
	}
	now := time.Now().UTC().Truncate(time.Second)
	p["issued_at"], p["expires_at"] = now.Format(time.RFC3339), now.Add(reassess.Freshness).Format(time.RFC3339)
	raw, _ := json.Marshal(p)
	key := g.priv
	if g.statusForged {
		_, key, _ = ed25519.GenerateKey(rand.Reader)
	}
	sig := ed25519.Sign(key, revfeed.PAE(reassess.PayloadType, raw))
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"status": "valid", "valid": true, "signed_status": revfeed.Envelope{
		Payload: base64.StdEncoding.EncodeToString(raw), PayloadType: reassess.PayloadType,
		Signatures: []revfeed.Signature{{KeyID: "k", Sig: base64.StdEncoding.EncodeToString(sig)}}}})
}

type trustOpts struct {
	status, enforce, quarantineOnAdvisory bool
	advisoryDir, evidenceDir              string
	evidenceKeys                          []ed25519.PublicKey
}

func (f *fixture) trustWatcher(o trustOpts) (*watch.Watcher, error) {
	cfg := watch.Config{ProjectDir: f.project, Project: "payments", Tenant: "acme", Signer: f.signer, Spool: f.spool, Revocations: f.tracker,
		StatePath: filepath.Join(filepath.Dir(f.spool.Dir), "state.json"), Renotify: time.Hour, Log: &f.log, Now: func() time.Time { return f.now },
		AdvisoryDir: o.advisoryDir, EvidenceDir: o.evidenceDir, EvidenceKeys: o.evidenceKeys, QuarantineOnAdvisory: o.quarantineOnAdvisory}
	if o.status {
		cfg.Status = &reassess.Checker{BaseURL: f.gateSrv.URL, Token: "reviewer-token", PublicKey: f.gate.pub()}
	}
	if o.enforce {
		cfg.Quarantiner = &enforce.Quarantiner{BaseURL: f.gateSrv.URL, Token: "reviewer-token"}
	}
	return watch.New(cfg)
}

func (f *fixture) mustTrustWatcher(o trustOpts) *watch.Watcher {
	f.t.Helper()
	w, err := f.trustWatcher(o)
	if err != nil {
		f.t.Fatal(err)
	}
	return w
}

func statusFixture(t *testing.T, st string) *fixture {
	f := newFixture(t)
	f.gate.statuses = map[string]string{}
	if st != "" {
		f.gate.statuses["dec-0001"] = st
	}
	f.gate.statusDigest, f.gate.statusEnv = "sha256:"+f.pkg, "prod"
	return f
}

func TestAValidSignedDecisionStatusKeepsTheSkillClean(t *testing.T) {
	f := statusFixture(t, "valid")
	r := f.cycle(f.mustTrustWatcher(trustOpts{status: true}))
	it := r.Items[0]
	if it.Verdict != watch.VerdictClean || it.Decision != "valid" || r.Findings() || !r.Healthy {
		t.Fatalf("%+v\n%s", it, f.log.String())
	}
	// an expired decision is a lifecycle fact (no new execution authorization), not a finding
	g := statusFixture(t, "expired")
	if it := g.cycle(g.mustTrustWatcher(trustOpts{status: true})).Items[0]; it.Verdict != watch.VerdictClean || it.Decision != "expired" {
		t.Fatalf("expired: %+v", it)
	}
}

// Continuous trust: skgate's policy changed after admission. The signed status says policy-superseded; skwatch reports the skill as needing
// re-admission (a finding), never clean, without inventing an ADP event kind and without quarantining (skgate already refuses the decision).
func TestAPolicyChangeMakesTheAdmittedSkillReassessmentRequired(t *testing.T) {
	for _, st := range []string{"policy-superseded", "not-allow", ""} { // "" : the gate does not know the decision (404, signed unknown)
		f := statusFixture(t, st)
		r := f.cycle(f.mustTrustWatcher(trustOpts{status: true, enforce: true}))
		it := r.Items[0]
		want := st
		if st == "" {
			want = "unknown"
		}
		if it.Verdict != watch.VerdictReassessmentRequired || it.Decision != want || !r.Findings() {
			t.Fatalf("%q: %+v\n%s", st, it, f.log.String())
		}
		if len(it.Events) != 0 || len(f.gate.quarantines) != 0 {
			t.Fatalf("%q: events %v quarantines %v", st, it.Events, f.gate.quarantines)
		}
	}
}

// The signed status is fresher than the feed: a revocation the feed has not delivered yet is found and reported once (skill_revoked).
func TestARevocationInTheSignedStatusIsFoundBeforeTheFeedHasIt(t *testing.T) {
	f := statusFixture(t, "revoked")
	w := f.mustTrustWatcher(trustOpts{status: true})
	r := f.cycle(w)
	it := r.Items[0]
	if it.Verdict != watch.VerdictRevoked || it.Revocation != "clear" || len(it.Events) != 1 {
		t.Fatalf("%+v\n%s", it, f.log.String())
	}
	ev, _, err := event.Verify(f.adp.bodies[0], event.Trust(f.eventPub), f.now)
	if err != nil || ev.Kind != "skill_revoked" || ev.Subject != "sha256:"+f.pkg {
		t.Fatalf("%+v %v", ev, err)
	}
	if r := f.cycle(w); r.Items[0].Verdict != watch.VerdictRevoked || len(r.Items[0].Events) != 0 {
		t.Fatalf("second cycle re-emitted: %+v", r.Items[0])
	}
	// the feed delivers the same revocation later: still one event
	f.gate.addRecord(revfeed.ActionRevoke, "sha256:"+f.pkg, "", "acme")
	if r := f.cycle(w); r.Items[0].Revocation != "revoked" || len(r.Items[0].Events) != 0 {
		t.Fatalf("feed + status duplicated the event: %+v", r.Items[0])
	}
}

func TestAnUntrustedDecisionStatusFailsClosed(t *testing.T) {
	cases := map[string]func(f *fixture){
		"forged signature":               func(f *fixture) { f.gate.statusForged = true },
		"answer about another package":   func(f *fixture) { f.gate.statusDigest = "sha256:" + strings.Repeat("9", 64) },
		"answer for another environment": func(f *fixture) { f.gate.statusEnv = "staging" },
	}
	for name, mutate := range cases {
		f := statusFixture(t, "valid")
		mutate(f)
		r := f.cycle(f.mustTrustWatcher(trustOpts{status: true}))
		it := r.Items[0]
		if it.Verdict != watch.VerdictReassessmentUnknown || it.DecisionError == "" || r.Healthy || !r.Unknown() || r.Findings() {
			t.Fatalf("%s: %+v healthy=%v", name, it, r.Healthy)
		}
	}
	// a drift beats the unknown status (a confirmed finding is never hidden behind an unknown)
	f := statusFixture(t, "valid")
	f.gate.statusForged = true
	f.tamperOneByte()
	if it := f.cycle(f.mustTrustWatcher(trustOpts{status: true})).Items[0]; it.Verdict != watch.VerdictDrift {
		t.Fatalf("drift hidden: %+v", it)
	}
}

// --- advisories ---

func skillBOM(pkg, tree string, deps []map[string]any) map[string]any {
	b := map[string]any{"format": advisory.SkillBOMFormat, "package_digest": pkg, "tree_digest": tree,
		"files":        []any{map[string]any{"path": "SKILL.md", "sha256": strings.Repeat("c", 64)}},
		"dependencies": deps, "bom_digest": ""}
	raw, _ := json.Marshal(b)
	var generic map[string]any
	_ = json.Unmarshal(raw, &generic)
	canon, _ := json.Marshal(generic)
	sum := sha256.Sum256(canon)
	b["bom_digest"] = "sha256:" + hex.EncodeToString(sum[:])
	return b
}

func (f *fixture) storeEvidence(dir string, priv ed25519.PrivateKey, deps []map[string]any) {
	f.t.Helper()
	pkg := "sha256:" + f.pkg
	payload, _ := json.Marshal(map[string]any{"schema_version": "1.0", "provider": "skil",
		"subject": map[string]any{"digest": pkg, "tree_digest": f.tree}, "sbom": skillBOM(pkg, f.tree, deps)})
	pae := []byte("DSSEv1 " + itoa(len(advisory.EvidencePayloadType)) + " " + advisory.EvidencePayloadType + " " + itoa(len(payload)) + " ")
	sig := ed25519.Sign(priv, append(pae, payload...))
	env, _ := json.Marshal(map[string]any{"payloadType": advisory.EvidencePayloadType, "payload": base64.StdEncoding.EncodeToString(payload),
		"signatures": []any{map[string]any{"keyid": "ev", "sig": base64.StdEncoding.EncodeToString(sig)}}})
	p, _ := advisory.EvidencePath(dir, pkg)
	if err := os.WriteFile(p, env, 0o600); err != nil {
		f.t.Fatal(err)
	}
}

func itoa(n int) string { b, _ := json.Marshal(n); return string(b) }

const reqAdvisory = `{"id":"GHSA-j8r2-6x86-q33q","aliases":["CVE-2023-32681"],"affected":[{"package":{"ecosystem":"PyPI","name":"requests"},
 "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.31.0"}]}]}],"database_specific":{"severity":"HIGH"}}`

// An advisory published after admission turns the installed skill into a finding at the next cycle; with the opt-in, skwatch asks skgate to
// quarantine the package (skrun then aborts at its next status recheck).
func TestAnAdvisoryPublishedAfterAdmissionIsFound(t *testing.T) {
	for _, quarantineOn := range []bool{false, true} {
		f := newFixture(t)
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		evDir, advDir := t.TempDir(), t.TempDir()
		f.storeEvidence(evDir, priv, []map[string]any{{"ecosystem": "PyPI", "package": "requests", "version": "2.30.0"}})
		w := f.mustTrustWatcher(trustOpts{enforce: true, quarantineOnAdvisory: quarantineOn, advisoryDir: advDir, evidenceDir: evDir,
			evidenceKeys: []ed25519.PublicKey{pub}})
		r := f.cycle(w)
		if it := r.Items[0]; it.Verdict != watch.VerdictClean || it.BOMDigest == "" || r.AdvisorySet == "" {
			t.Fatalf("before the advisory: %+v\n%s", it, f.log.String())
		}
		set := r.AdvisorySet
		_ = os.WriteFile(filepath.Join(advDir, "GHSA-j8r2-6x86-q33q.json"), []byte(reqAdvisory), 0o600)
		r = f.cycle(w)
		it := r.Items[0]
		if it.Verdict != watch.VerdictVulnerable || len(it.Advisories) != 1 || it.Advisories[0].ID != "GHSA-j8r2-6x86-q33q" || !r.Findings() || r.AdvisorySet == set {
			t.Fatalf("after the advisory: %+v\n%s", it, f.log.String())
		}
		if !quarantineOn {
			if len(f.gate.quarantines) != 0 {
				t.Fatalf("quarantine without the opt-in: %v", f.gate.quarantines)
			}
			continue
		}
		if len(f.gate.quarantines) != 1 {
			t.Fatalf("quarantines: %v\n%s", f.gate.quarantines, f.log.String())
		}
		q := f.gate.quarantines[0]
		if q["digest"] != "sha256:"+f.pkg || q["tenant"] != "acme" || !strings.Contains(q["reason"].(string), "GHSA-j8r2-6x86-q33q") {
			t.Fatalf("quarantine request: %v", q)
		}
		f.cycle(w)
		if len(f.gate.quarantines) != 1 {
			t.Fatal("quarantine requested twice")
		}
	}
}

func TestTheAdvisoryScanFailsClosedWithoutAVerifiedSBOM(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	deps := []map[string]any{{"ecosystem": "PyPI", "package": "requests", "version": "2.30.0"}}
	cases := map[string]func(f *fixture, evDir, advDir string){
		"no stored evidence":           func(f *fixture, evDir, advDir string) {},
		"evidence of an untrusted key": func(f *fixture, evDir, advDir string) { f.storeEvidence(evDir, other, deps) },
		"unreadable advisory set": func(f *fixture, evDir, advDir string) {
			f.storeEvidence(evDir, priv, deps)
			_ = os.WriteFile(filepath.Join(advDir, "broken.json"), []byte(`{"id":`), 0o600)
		},
	}
	for name, setup := range cases {
		f := newFixture(t)
		evDir, advDir := t.TempDir(), t.TempDir()
		setup(f, evDir, advDir)
		r := f.cycle(f.mustTrustWatcher(trustOpts{advisoryDir: advDir, evidenceDir: evDir, evidenceKeys: []ed25519.PublicKey{pub}}))
		it := r.Items[0]
		if it.Verdict != watch.VerdictVulnerabilityUnknown || it.AdvisoryError == "" || r.Healthy || !r.Unknown() {
			t.Fatalf("%s: %+v", name, it)
		}
	}
}

func TestContinuousTrustConfigurationRefusals(t *testing.T) {
	f := newFixture(t)
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	for name, o := range map[string]trustOpts{
		"advisories without evidence keys":       {advisoryDir: t.TempDir(), evidenceDir: t.TempDir()},
		"advisories without evidence dir":        {advisoryDir: t.TempDir(), evidenceKeys: []ed25519.PublicKey{pub}},
		"quarantine on advisory without enforce": {quarantineOnAdvisory: true, advisoryDir: t.TempDir(), evidenceDir: t.TempDir(), evidenceKeys: []ed25519.PublicKey{pub}},
	} {
		if _, err := f.trustWatcher(o); err == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	cfg := watch.Config{ProjectDir: f.project, Signer: f.signer, Spool: f.spool, StatePath: filepath.Join(t.TempDir(), "s"), AllowNoFeed: true,
		Status: &reassess.Checker{BaseURL: "http://skgate.example", Token: "t", PublicKey: pub}}
	if _, err := watch.New(cfg); err == nil {
		t.Fatal("a status checker over plain http to a remote host was accepted")
	}
}

// A confirmed finding found later in the cycle replaces an earlier unknown: an untrusted status answer must not hide an advisory hit.
func TestAConfirmedFindingReplacesAnEarlierUnknown(t *testing.T) {
	f := statusFixture(t, "valid")
	f.gate.statusForged = true
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	evDir, advDir := t.TempDir(), t.TempDir()
	f.storeEvidence(evDir, priv, []map[string]any{{"ecosystem": "PyPI", "package": "requests", "version": "2.30.0"}})
	_ = os.WriteFile(filepath.Join(advDir, "a.json"), []byte(reqAdvisory), 0o600)
	r := f.cycle(f.mustTrustWatcher(trustOpts{status: true, advisoryDir: advDir, evidenceDir: evDir, evidenceKeys: []ed25519.PublicKey{pub}}))
	if it := r.Items[0]; it.Verdict != watch.VerdictVulnerable || it.DecisionError == "" || !r.Findings() {
		t.Fatalf("%+v", it)
	}
}
