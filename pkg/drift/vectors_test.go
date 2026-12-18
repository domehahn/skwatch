package drift_test

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/domehahn/skwatch/pkg/drift"
)

// The vectors are vendored from skillspec (github.com/domehahn/skillspec, vectors/tree-digest.json) at commit 6713047
// ("feat(contracts): normative tree digest, shared vectors, ..."). The checksum pins the exact file: a changed copy fails here, and an update
// must come from skillspec, never from running this code (tree-digest.md §8).
const (
	vectorsFile       = "testdata/skillspec/tree-digest.json"
	vectorsSkillspec  = "6713047"
	vectorsSHA256     = "b6a0ff827805c4dcb8f6cfec53a2b9c9c2ceed95d1ae77a1a3802b4e893e21b3"
	vectorsTotal      = 86
	vectorsTreeForm   = 16
	vectorsGoldenHash = "sha256:0dc5d8a2fb332ca98a49a9d5ec09d1bf0c87a6e85a9c9ebac74e35ffdb6f45c8"
)

type vectorEntry struct {
	Path   string `json:"path"`
	Type   string `json:"type"`
	Data   string `json:"data_b64"`
	Target string `json:"target"`
}

type vector struct {
	ID       string        `json:"id"`
	Form     string        `json:"form"`
	Tree     []vectorEntry `json:"tree"`
	Archive  string        `json:"archive_b64"`
	Requires []string      `json:"requires"`
	Expect   struct {
		Digest  string `json:"digest"`
		Refusal string `json:"refusal"`
	} `json:"expect"`
}

type vectorFile struct {
	SpecVersion  int      `json:"spec_version"`
	GoldenDigest string   `json:"golden_digest"`
	Vectors      []vector `json:"vectors"`
}

func loadVectors(t *testing.T) vectorFile {
	t.Helper()
	b, err := os.ReadFile(vectorsFile)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(b)
	if hex.EncodeToString(sum[:]) != vectorsSHA256 {
		t.Fatalf("vendored vectors differ from skillspec %s (sha256 %s): re-vendor from skillspec, do not edit", vectorsSkillspec, hex.EncodeToString(sum[:]))
	}
	var vf vectorFile
	if err := json.Unmarshal(b, &vf); err != nil {
		t.Fatal(err)
	}
	if vf.SpecVersion != 1 || vf.GoldenDigest != vectorsGoldenHash || len(vf.Vectors) != vectorsTotal {
		t.Fatalf("unexpected vector file: spec %d golden %s count %d", vf.SpecVersion, vf.GoldenDigest, len(vf.Vectors))
	}
	return vf
}

// fsProperty probes whether the temp file system has a property a tree vector requires.
func fsProperty(t *testing.T, prop string) bool {
	d := t.TempDir()
	pair := map[string][2]string{
		"case_sensitive_fs":           {"README.md", "readme.md"},
		"normalization_preserving_fs": {"caf\u00e9", "cafe\u0301"},
		"posix_fs":                    {"a\\b", ""},
	}[prop]
	if pair[0] == "" {
		return false
	}
	if err := os.WriteFile(filepath.Join(d, pair[0]), []byte("1"), 0o644); err != nil {
		return false
	}
	if pair[1] == "" {
		ents, _ := os.ReadDir(d)
		return len(ents) == 1 && ents[0].Name() == pair[0]
	}
	if err := os.WriteFile(filepath.Join(d, pair[1]), []byte("2"), 0o644); err != nil {
		return false
	}
	ents, _ := os.ReadDir(d)
	return len(ents) == 2
}

func buildTree(t *testing.T, root string, entries []vectorEntry) {
	t.Helper()
	for _, e := range entries {
		p := filepath.Join(root, filepath.FromSlash(e.Path))
		if e.Type != "dir" {
			if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
				t.Fatal(err)
			}
		}
		switch e.Type {
		case "file":
			data, err := base64.StdEncoding.DecodeString(e.Data)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(p, data, 0o644); err != nil {
				t.Fatal(err)
			}
		case "dir":
			if err := os.MkdirAll(p, 0o755); err != nil {
				t.Fatal(err)
			}
		case "symlink":
			if err := os.Symlink(e.Target, p); err != nil {
				t.Skipf("symlinks unavailable: %v", err)
			}
		default:
			t.Fatalf("unknown entry type %q", e.Type)
		}
	}
}

// TestSkillspecTreeDigestVectors runs all 86 skillspec vectors. Tree vectors are built on disk and digested in the directory form; skwatch
// does not implement the archive forms, so (tree-digest.md §5, §8) every archive vector must give unsupported_format.
func TestSkillspecTreeDigestVectors(t *testing.T) {
	vf := loadVectors(t)
	ran, tree, archives, skipped := 0, 0, 0, 0
	for _, v := range vf.Vectors {
		v := v
		t.Run(v.ID, func(t *testing.T) {
			ran++
			switch v.Form {
			case "tree":
				tree++
				for _, req := range v.Requires {
					if !fsProperty(t, req) {
						skipped++
						t.Skipf("file system lacks %s", req)
					}
				}
				root := t.TempDir()
				buildTree(t, root, v.Tree)
				got, err := drift.ComputeDirectoryDigest(root)
				check(t, v, got, err)
			case "tgz", "zip":
				archives++
				p := filepath.Join(t.TempDir(), "package."+v.Form)
				raw, err := base64.StdEncoding.DecodeString(v.Archive)
				if err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, raw, 0o644); err != nil {
					t.Fatal(err)
				}
				got, err := drift.ComputeArchiveDigest(p)
				if got != "" || drift.RefusalCode(err) != drift.CodeUnsupportedFormat {
					t.Fatalf("archive form must be refused as unsupported_format, got %q %v", got, err)
				}
			default:
				t.Fatalf("unknown form %q", v.Form)
			}
		})
	}
	if ran != vectorsTotal || tree != vectorsTreeForm || archives != vectorsTotal-vectorsTreeForm {
		t.Fatalf("ran %d vectors (%d tree, %d archive)", ran, tree, archives)
	}
	t.Logf("skillspec %s vectors: %d tree-form run (%d skipped for file-system properties), %d archive-form refused as unsupported_format", vectorsSkillspec, tree, skipped, archives)
}

func check(t *testing.T, v vector, got string, err error) {
	t.Helper()
	switch {
	case v.Expect.Digest != "":
		if err != nil || got != v.Expect.Digest {
			t.Fatalf("want digest %s, got %q err %v", v.Expect.Digest, got, err)
		}
	case v.Expect.Refusal != "":
		if err == nil {
			t.Fatalf("want refusal %s, got digest %s", v.Expect.Refusal, got)
		}
		if code := drift.RefusalCode(err); code != v.Expect.Refusal {
			t.Fatalf("want refusal %s, got %q (%v)", v.Expect.Refusal, code, err)
		}
	default:
		t.Fatal("vector without expectation")
	}
}
