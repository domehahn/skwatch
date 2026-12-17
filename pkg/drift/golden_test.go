package drift_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/domehahn/skwatch/pkg/drift"
)

// goldenTree and goldenTreeDigest are the cross-repo test vector for the tree digest: the SAME file set and digest
// are pinned in skrun (internal/artifact/treedigest_golden_test.go) and skil (internal/artifact/treedigest_test.go).
var goldenTree = map[string]string{
	"SKILL.md":       "# skill\n",
	"scripts/run.sh": "#!/bin/sh\necho hi\n",
	"a/b/c.txt":      "deep\n",
	"empty.txt":      "",
	"B.md":           "upper",
	"Ünï.txt":        "unicode name",
	"bin.dat":        "\x00\x01\x02\xff\r\n",
}

const goldenTreeDigest = "sha256:0dc5d8a2fb332ca98a49a9d5ec09d1bf0c87a6e85a9c9ebac74e35ffdb6f45c8"

func writeTree(t *testing.T, root string, files map[string]string) {
	t.Helper()
	for rel, data := range files {
		p := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGoldenTreeDigestVector(t *testing.T) {
	d := t.TempDir()
	writeTree(t, d, goldenTree)
	got, err := drift.ComputeDirectoryDigest(d)
	if err != nil || got != goldenTreeDigest {
		t.Fatalf("framing differs from skil/skrun: %s %v", got, err)
	}
	// a real skill reports no drift against the digest the other tools attest
	r, err := drift.CheckDrift(d, goldenTreeDigest)
	if err != nil || r.HasDrift {
		t.Fatalf("expected no drift: %+v %v", r, err)
	}
}

func TestDotDirectoriesAreIncludedInTheDigest(t *testing.T) {
	a, b := t.TempDir(), t.TempDir()
	writeTree(t, a, goldenTree)
	writeTree(t, b, goldenTree)
	writeTree(t, b, map[string]string{".hidden/payload.sh": "x"})
	da, _ := drift.ComputeDirectoryDigest(a)
	db, _ := drift.ComputeDirectoryDigest(b)
	if da == db {
		t.Fatal("a file in a dot-directory must change the digest")
	}
}

func TestEveryByteAndNameChangeIsDrift(t *testing.T) {
	for name, mutate := range map[string]func(string){
		"content": func(d string) { _ = os.WriteFile(filepath.Join(d, "SKILL.md"), []byte("# skilL\n"), 0o644) },
		"rename":  func(d string) { _ = os.Rename(filepath.Join(d, "B.md"), filepath.Join(d, "b.md")) },
		"delete":  func(d string) { _ = os.Remove(filepath.Join(d, "empty.txt")) },
		"add":     func(d string) { _ = os.WriteFile(filepath.Join(d, "new"), nil, 0o644) },
	} {
		d := t.TempDir()
		writeTree(t, d, goldenTree)
		mutate(d)
		r, err := drift.CheckDrift(d, goldenTreeDigest)
		if err != nil || !r.HasDrift {
			t.Errorf("%s: expected drift, got %+v %v", name, r, err)
		}
	}
}

func TestSymlinksAreRefused(t *testing.T) {
	d := t.TempDir()
	writeTree(t, d, goldenTree)
	if err := os.Symlink("/etc/hostname", filepath.Join(d, "link")); err != nil {
		t.Skip("symlinks unavailable")
	}
	if _, err := drift.ComputeDirectoryDigest(d); !errors.Is(err, drift.ErrSymlink) {
		t.Fatalf("want ErrSymlink, got %v", err)
	}
	d2 := t.TempDir()
	if err := os.Symlink(t.TempDir(), filepath.Join(d2, "dir")); err != nil {
		t.Skip()
	}
	if _, err := drift.ComputeDirectoryDigest(d2); !errors.Is(err, drift.ErrSymlink) {
		t.Fatalf("want ErrSymlink for dir link, got %v", err)
	}
}

func TestEmptyOrMalformedExpectedDigestIsAnErrorNotNoDrift(t *testing.T) {
	d := t.TempDir()
	writeTree(t, d, goldenTree)
	for _, bad := range []string{"", "sha256:abc", "sha256:abcd", "md5:" + strings.Repeat("a", 64), "sha256:" + strings.Repeat("G", 64), "sha256:" + strings.Repeat("A", 64)} {
		if r, err := drift.CheckDrift(d, bad); err == nil {
			t.Errorf("%q accepted: %+v", bad, r)
		}
	}
}

func TestMissingDirectoryIsAnError(t *testing.T) {
	if _, err := drift.ComputeDirectoryDigest(filepath.Join(t.TempDir(), "nope")); err == nil {
		t.Fatal("expected error")
	}
}
