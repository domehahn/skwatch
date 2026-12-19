package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/domehahn/skwatch/pkg/drift"
	"github.com/domehahn/skwatch/pkg/event"
)

type cliProject struct {
	dir, skill, keyFile, pubFile, spool, state string
	pub                                        ed25519.PublicKey
}

func newCLIProject(t *testing.T) cliProject {
	t.Helper()
	p := cliProject{dir: t.TempDir()}
	p.skill = filepath.Join(p.dir, "skills", "pdf-tools")
	_ = os.MkdirAll(p.skill, 0o755)
	_ = os.WriteFile(filepath.Join(p.skill, "SKILL.md"), []byte("# pdf tools\n"), 0o644)
	tree, err := drift.ComputeDirectoryDigest(p.skill)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256([]byte("pkg"))
	lock := "version: 2\nskills:\n  - name: pdf-tools\n    version: 1.0.0\n    source: forge\n    sha256: " + hex.EncodeToString(sum[:]) +
		"\n    tree_digest: " + tree + "\n    installed_to: [skills/pdf-tools]\n"
	_ = os.WriteFile(filepath.Join(p.dir, "agent-skills.lock"), []byte(lock), 0o644)
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	p.pub = pub
	keys := t.TempDir()
	p.keyFile = filepath.Join(keys, "event.key")
	_ = os.WriteFile(p.keyFile, []byte(hex.EncodeToString(priv.Seed())), 0o600)
	p.pubFile = filepath.Join(keys, "event.pub")
	_ = os.WriteFile(p.pubFile, []byte(hex.EncodeToString(pub)), 0o644)
	state := t.TempDir()
	p.spool, p.state = filepath.Join(state, "spool"), filepath.Join(state, "state.json")
	return p
}

func (p cliProject) args(extra ...string) []string {
	return append([]string{"watch", "--once", "--project-dir", p.dir, "--spool", p.spool, "--state", p.state, "--sign-key-file", p.keyFile, "--no-revocation-feed"}, extra...)
}

func TestWatchOnceCleanThenDriftWithSignedEventToADP(t *testing.T) {
	p := newCLIProject(t)
	var mu sync.Mutex
	var bodies []string
	adp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		mu.Lock()
		bodies = append(bodies, r.URL.Path+" "+r.Header.Get("Authorization")+" "+string(b))
		mu.Unlock()
		_, _ = w.Write([]byte(`{"id":1}`))
	}))
	defer adp.Close()
	t.Setenv("SKWATCH_ADP_INGEST_KEY", "ingest-key")
	if rc, out, e := do(p.args("--adp-url", adp.URL)...); rc != exitOK || !strings.Contains(out, `"verdict": "clean"`) {
		t.Fatalf("clean: rc=%d %s %s", rc, out, e)
	}
	_ = os.WriteFile(filepath.Join(p.skill, "SKILL.md"), []byte("# pdf toolz\n"), 0o644)
	rc, out, e := do(p.args("--adp-url", adp.URL)...)
	if rc != exitFinding || !strings.Contains(out, `"verdict": "drift"`) {
		t.Fatalf("drift: rc=%d %s %s", rc, out, e)
	}
	if len(bodies) != 1 || !strings.HasPrefix(bodies[0], "/v1/security/events/skwatch Bearer ingest-key {") {
		t.Fatalf("adp got %q", bodies)
	}
	// ADP gets the DSSE envelope, which verifies under the event key and carries the drift event
	posted := strings.SplitN(bodies[0], " ", 4)[3]
	pubHex, _ := os.ReadFile(p.pubFile)
	pubRaw, _ := hex.DecodeString(strings.TrimSpace(string(pubHex)))
	if ev, _, err := event.Verify([]byte(posted), event.Trust(ed25519.PublicKey(pubRaw)), time.Now()); err != nil || ev.Kind != event.KindDriftDetected {
		t.Fatalf("adp body is not the signed drift event: %v %q", err, posted)
	}
	// the spooled envelope verifies with verify-event and the event public key, and not with another key
	ents, _ := os.ReadDir(filepath.Join(p.spool, "events"))
	if len(ents) != 1 {
		t.Fatalf("spool: %v", ents)
	}
	env := filepath.Join(p.spool, "events", ents[0].Name())
	if rc, out, e := do("verify-event", "--key", p.pubFile, env); rc != exitOK || !strings.Contains(out, "drift_detected") {
		t.Fatalf("verify: rc=%d %s %s", rc, out, e)
	}
	other, _, _ := ed25519.GenerateKey(rand.Reader)
	otherFile := filepath.Join(t.TempDir(), "other.pub")
	_ = os.WriteFile(otherFile, []byte(hex.EncodeToString(other)), 0o644)
	if rc, _, e := do("verify-event", "--key", otherFile, env); rc != exitFinding || !strings.Contains(e, "REFUSED") {
		t.Fatalf("other key: rc=%d %s", rc, e)
	}
	// a tampered envelope (payload swapped for another valid event body) is refused
	raw, _ := os.ReadFile(env)
	var m map[string]any
	_ = json.Unmarshal(raw, &m)
	m["payload"] = "eyJzY2hlbWEiOiJza2lsbGNoYWluLnNlY3VyaXR5LWV2ZW50L3YxIn0="
	tampered, _ := json.Marshal(m)
	tf := filepath.Join(t.TempDir(), "t.json")
	_ = os.WriteFile(tf, tampered, 0o644)
	if rc, _, _ := do("verify-event", "--key", p.pubFile, tf); rc != exitFinding {
		t.Fatalf("tampered envelope accepted: rc=%d", rc)
	}
}

func TestWatchConfigurationRefusals(t *testing.T) {
	p := newCLIProject(t)
	for name, args := range map[string][]string{
		"no key":                              {"watch", "--once", "--project-dir", p.dir, "--spool", p.spool, "--state", p.state, "--no-revocation-feed"},
		"no feed, no opt-out":                 {"watch", "--once", "--project-dir", p.dir, "--spool", p.spool, "--state", p.state, "--sign-key-file", p.keyFile},
		"production file key":                 append(p.args(), "--production"),
		"enforce revoke":                      append(p.args(), "--enforce", "revoke"),
		"enforce no token":                    append(p.args(), "--enforce", "quarantine", "--skgate-url", "https://skgate.example"),
		"adp no key":                          append(p.args(), "--adp-url", "https://adp.example"),
		"bare without adp":                    append(p.args(), "--adp-bare-payload"),
		"bare in production":                  append(p.args(), "--production", "--adp-bare-payload", "--adp-url", "https://adp.example"),
		"feed max age":                        {"watch", "--once", "--project-dir", p.dir, "--spool", p.spool, "--state", p.state, "--sign-key-file", p.keyFile, "--revocation-feed", "https://g.example", "--feed-gate-id", "g", "--feed-key-file", p.pubFile, "--feed-max-age", "48h"},
		"status without key":                  append(p.args(), "--decision-status", "--skgate-url", "https://skgate.example"),
		"status no token":                     {"watch", "--once", "--project-dir", p.dir, "--spool", p.spool, "--state", p.state, "--sign-key-file", p.keyFile, "--revocation-feed", "https://g.example", "--feed-gate-id", "g", "--feed-key-file", p.pubFile, "--decision-status"},
		"advisories, no keys":                 append(p.args(), "--advisories", t.TempDir(), "--evidence-dir", t.TempDir()),
		"advisory quarantine without enforce": append(p.args(), "--advisories", t.TempDir(), "--evidence-dir", t.TempDir(), "--evidence-key", p.pubFile, "--quarantine-on-advisory"),
		"feed plain http":                     {"watch", "--once", "--project-dir", p.dir, "--spool", p.spool, "--state", p.state, "--sign-key-file", p.keyFile, "--revocation-feed", "http://g.example", "--feed-gate-id", "g", "--feed-key-file", p.pubFile},
	} {
		t.Setenv("SKWATCH_ADP_INGEST_KEY", "")
		t.Setenv("SKWATCH_SKGATE_TOKEN", "")
		if rc, _, _ := do(args...); rc != exitError {
			t.Errorf("%s: rc=%d", name, rc)
		}
	}
	// production without the signed decision-status re-check is refused for its own reason, before any key is loaded
	if rc, _, e := do(append(p.args(), "--production")...); rc != exitError || !strings.Contains(e, "--production requires --decision-status") {
		t.Errorf("production without status: rc=%d %s", rc, e)
	}
	// the bare ADP payload is refused in production for its own reason, before any key is loaded
	if rc, _, e := do(append(p.args(), "--production", "--adp-bare-payload", "--adp-url", "https://adp.example")...); rc != exitError || !strings.Contains(e, "--production refuses --adp-bare-payload") {
		t.Errorf("bare in production: rc=%d %s", rc, e)
	}
	_ = os.Chmod(p.keyFile, 0o644)
	if rc, _, _ := do(p.args()...); rc != exitError {
		t.Fatal("group-readable event key accepted")
	}
}

func TestWatchOnceStaleFeedExitsFailClosed(t *testing.T) {
	p := newCLIProject(t)
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(503) }))
	defer down.Close()
	rc, out, _ := do("watch", "--once", "--project-dir", p.dir, "--spool", p.spool, "--state", p.state, "--sign-key-file", p.keyFile,
		"--revocation-feed", down.URL, "--feed-gate-id", "g", "--feed-key-file", p.pubFile)
	if rc != exitUnknown || !strings.Contains(out, `"verdict": "revocation_unknown"`) || !strings.Contains(out, `"healthy": false`) {
		t.Fatalf("rc=%d %s", rc, out)
	}
}
