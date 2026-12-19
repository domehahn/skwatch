package advisory

import (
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
)

const (
	pkgD  = "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	treeD = "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
)

// bom builds a skil.skill-bom/v1 member with a correct bom_digest (the same canonical form skil's ComputeDigest and skgate's VerifySBOM use).
func bom(t *testing.T, pkg, tree string, deps []map[string]any) map[string]any {
	t.Helper()
	b := map[string]any{"format": SkillBOMFormat, "package_digest": pkg, "tree_digest": tree,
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

func evidence(t *testing.T, priv ed25519.PrivateKey, pkg, tree string, sbom any) []byte {
	t.Helper()
	p := map[string]any{"schema_version": "1.0", "provider": "skil", "subject": map[string]any{"digest": pkg, "tree_digest": tree}}
	if sbom != nil {
		p["sbom"] = sbom
	}
	payload, _ := json.Marshal(p)
	sig := ed25519.Sign(priv, pae(EvidencePayloadType, payload))
	env, _ := json.Marshal(map[string]any{"payloadType": EvidencePayloadType, "payload": base64.StdEncoding.EncodeToString(payload),
		"signatures": []any{map[string]any{"keyid": "ev", "sig": base64.StdEncoding.EncodeToString(sig)}}})
	return env
}

func key(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

var deps = []map[string]any{{"ecosystem": "PyPI", "package": "Requests", "version": "2.30.0"}, {"ecosystem": "npm", "package": "left-pad", "version": "1.3.0"}}

func TestRealSkilEvidenceVerifies(t *testing.T) {
	raw, _ := os.ReadFile("testdata/skil-sbom-evidence.json")
	pub, err := LoadPublicKey("testdata/skil-sbom-evidence-key.pem")
	if err != nil {
		t.Fatal(err)
	}
	const pkg = "sha256:958ce2388b2a7cce99aadfd83ca8e1b8db78177e14f044e5a7982013a1cf90b3"
	const tree = "sha256:6d1d2bc98c5e02db332cfaa64f47f42d0da96bb01dda874f821a52ce91dc3335"
	s, err := VerifyEvidence(raw, []ed25519.PublicKey{pub}, pkg, tree)
	if err != nil || s.BOMDigest != "sha256:59e9744ae3e82a43b5184bb40337afe917fe8b7740fdfeca78f0a46770b4f4c1" {
		t.Fatalf("%+v %v", s, err)
	}
	if _, err := VerifyEvidence(raw, []ed25519.PublicKey{pub}, pkg, treeD); !errors.Is(err, ErrEvidence) {
		t.Fatalf("real evidence accepted for another tree: %v", err)
	}
	other, _ := key(t)
	if _, err := VerifyEvidence(raw, []ed25519.PublicKey{other}, pkg, tree); !errors.Is(err, ErrEvidence) {
		t.Fatalf("real evidence accepted under another key: %v", err)
	}
}

func TestEvidenceIsTrustedOnlyWhenSignedAndBound(t *testing.T) {
	pub, priv := key(t)
	_, other := key(t)
	ok := evidence(t, priv, pkgD, treeD, bom(t, pkgD, treeD, deps))
	if s, err := VerifyEvidence(ok, []ed25519.PublicKey{pub}, pkgD, treeD); err != nil || len(s.Dependencies) != 2 {
		t.Fatalf("%+v %v", s, err)
	}
	tampered := bom(t, pkgD, treeD, deps)
	tampered["dependencies"] = []map[string]any{} // drop the dependencies after the digest was computed
	otherPkg := "sha256:" + strings.Repeat("d", 64)
	cases := map[string]struct {
		raw  []byte
		want error
	}{
		"signed by an untrusted key":        {evidence(t, other, pkgD, treeD, bom(t, pkgD, treeD, deps)), ErrEvidence},
		"evidence about another package":    {evidence(t, priv, otherPkg, treeD, bom(t, otherPkg, treeD, deps)), ErrEvidence},
		"evidence about another tree":       {evidence(t, priv, pkgD, strings.Replace(treeD, "b", "e", 1), bom(t, pkgD, treeD, deps)), ErrEvidence},
		"sbom bound to another tree":        {evidence(t, priv, pkgD, treeD, bom(t, pkgD, strings.Replace(treeD, "b", "e", 1), deps)), ErrSBOM},
		"sbom content changed after digest": {evidence(t, priv, pkgD, treeD, tampered), ErrSBOM},
		"no sbom":                           {evidence(t, priv, pkgD, treeD, nil), ErrSBOM},
	}
	for name, c := range cases {
		if _, err := VerifyEvidence(c.raw, []ed25519.PublicKey{pub}, pkgD, treeD); !errors.Is(err, c.want) {
			t.Errorf("%s: want %v, got %v", name, c.want, err)
		}
	}
	if _, err := VerifyEvidence(ok, nil, pkgD, treeD); !errors.Is(err, ErrEvidence) {
		t.Fatalf("no key configured: %v", err)
	}
	// a duplicate member in the payload is refused (two parsers could read different subjects)
	payload := `{"subject":{"digest":"` + otherPkg + `","digest":"` + pkgD + `","tree_digest":"` + treeD + `"}}`
	sig := ed25519.Sign(priv, pae(EvidencePayloadType, []byte(payload)))
	dup, _ := json.Marshal(map[string]any{"payloadType": EvidencePayloadType, "payload": base64.StdEncoding.EncodeToString([]byte(payload)),
		"signatures": []any{map[string]any{"sig": base64.StdEncoding.EncodeToString(sig)}}})
	if _, err := VerifyEvidence(dup, []ed25519.PublicKey{pub}, pkgD, treeD); !errors.Is(err, ErrEvidence) {
		t.Fatalf("duplicate member: %v", err)
	}
}

func TestLoadSBOMFromTheEvidenceDirectory(t *testing.T) {
	pub, priv := key(t)
	dir := t.TempDir()
	if _, err := LoadSBOM(dir, []ed25519.PublicKey{pub}, pkgD, treeD); !errors.Is(err, ErrNoEvidence) {
		t.Fatalf("missing evidence: %v", err)
	}
	p, _ := EvidencePath(dir, pkgD)
	if err := os.WriteFile(p, evidence(t, priv, pkgD, treeD, bom(t, pkgD, treeD, deps)), 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err := LoadSBOM(dir, []ed25519.PublicKey{pub}, pkgD, treeD); err != nil || len(s.Dependencies) != 2 {
		t.Fatalf("%+v %v", s, err)
	}
	if _, err := EvidencePath(dir, "../../etc/passwd"); err == nil {
		t.Fatal("path traversal accepted")
	}
}

func writeOSV(t *testing.T, dir, id, body string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, id+".json"), []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestAdvisoriesMatchVersionsAndRanges(t *testing.T) {
	dir := t.TempDir()
	// requests < 2.31.0 (fixed), PyPI name normalisation
	writeOSV(t, dir, "GHSA-req", `{"id":"GHSA-req","aliases":["CVE-2023-32681"],"affected":[{"package":{"ecosystem":"PyPI","name":"requests"},
	  "ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.31.0"}]}]}],"database_specific":{"severity":"MODERATE"}}`)
	// left-pad exact version list
	writeOSV(t, dir, "OSV-pad", `{"id":"OSV-pad","affected":[{"package":{"ecosystem":"npm","name":"left-pad"},"versions":["1.3.0"]}]}`)
	// withdrawn record never matches
	writeOSV(t, dir, "OSV-old", `{"id":"OSV-old","withdrawn":"2026-01-01T00:00:00Z","affected":[{"package":{"ecosystem":"npm","name":"left-pad"},"versions":["1.3.0"]}]}`)
	// a fixed version is not affected; another package never matches
	writeOSV(t, dir, "OSV-fixed", `{"id":"OSV-fixed","affected":[{"package":{"ecosystem":"PyPI","name":"requests"},
	  "ranges":[{"type":"SEMVER","events":[{"introduced":"1.0.0"},{"fixed":"2.0.0"}]}]}]}`)
	writeOSV(t, dir, "OSV-other", `{"id":"OSV-other","affected":[{"package":{"ecosystem":"npm","name":"right-pad"},"versions":["1.3.0"]}]}`)
	db, err := Load(dir)
	if err != nil {
		t.Fatal(err)
	}
	var ds []Dependency
	for _, d := range deps {
		ds = append(ds, Dependency{Ecosystem: d["ecosystem"].(string), Package: d["package"].(string), Version: d["version"].(string)})
	}
	hits := db.Match(ds)
	var ids []string
	for _, h := range hits {
		ids = append(ids, h.ID+"/"+h.Severity)
	}
	if strings.Join(ids, ",") != "GHSA-req/MODERATE,OSV-pad/UNKNOWN" {
		t.Fatalf("hits: %v", ids)
	}
	// a new advisory changes the advisory-set digest
	d1 := db.Digest
	writeOSV(t, dir, "OSV-new", `{"id":"OSV-new","affected":[]}`)
	db2, _ := Load(dir)
	if db2.Digest == d1 {
		t.Fatal("advisory-set digest did not change")
	}
	// an unreadable record fails the whole load (never a partial advisory set)
	writeOSV(t, dir, "broken", `{"id":`)
	if _, err := Load(dir); err == nil {
		t.Fatal("a broken record was skipped")
	}
}

func TestRangeEvaluation(t *testing.T) {
	ev := func(kv ...string) []map[string]string {
		var out []map[string]string
		for i := 0; i < len(kv); i += 2 {
			out = append(out, map[string]string{kv[i]: kv[i+1]})
		}
		return out
	}
	two := ev("introduced", "1.0.0", "fixed", "1.2.0", "introduced", "2.0.0", "fixed", "2.1.0")
	for v, want := range map[string]bool{"0.9": false, "1.0.0": true, "1.1.9": true, "1.2.0": false, "1.5": false, "2.0.5": true, "2.1.0": false, "3": false} {
		if in, ok := inRange(two, v); !ok || in != want {
			t.Errorf("%s: in=%v ok=%v want %v", v, in, ok, want)
		}
	}
	last := ev("introduced", "0", "last_affected", "3.4.0")
	for v, want := range map[string]bool{"3.4.0": true, "3.4.1": false, "v1.0.0": true, "3.4.0-rc.1": true} {
		if in, ok := inRange(last, v); !ok || in != want {
			t.Errorf("last_affected %s: in=%v ok=%v want %v", v, in, ok, want)
		}
	}
	if _, ok := inRange(two, "1.0rc1"); ok {
		t.Fatal("an uncomparable version was compared")
	}
	// uncomparable is counted as affected by the matcher (fail closed)
	if _, hit := affects(nil, []struct {
		Type   string              `json:"type"`
		Events []map[string]string `json:"events"`
	}{{Type: "ECOSYSTEM", Events: two}}, "1.0rc1"); !hit {
		t.Fatal("an uncomparable version was counted as not affected")
	}
}
