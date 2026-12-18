package drift_test

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/domehahn/skwatch/pkg/drift"
)

// Directory-form refusals of skillspec tree-digest.md §4/§5.3 beyond the shared vectors (skillspec §9, row skwatch).

func TestSymlinkRootIsRefused(t *testing.T) {
	real := t.TempDir()
	writeTree(t, real, goldenTree)
	link := filepath.Join(t.TempDir(), "skill")
	if err := os.Symlink(real, link); err != nil {
		t.Skip("symlinks unavailable")
	}
	_, err := drift.ComputeDirectoryDigest(link)
	if !errors.Is(err, drift.ErrSymlink) || drift.RefusalCode(err) != drift.CodeNonRegular {
		t.Fatalf("symlink root: %v", err)
	}
	// a dangling root link too: it would otherwise walk nothing and give the zero-file framing sha256:e3b0...
	dangling := filepath.Join(t.TempDir(), "gone")
	_ = os.Symlink(filepath.Join(t.TempDir(), "nowhere"), dangling)
	if _, err := drift.ComputeDirectoryDigest(dangling); err == nil {
		t.Fatal("dangling root accepted")
	}
}

func TestFileRootIsRefused(t *testing.T) {
	f := filepath.Join(t.TempDir(), "SKILL.md")
	_ = os.WriteFile(f, []byte("x"), 0o644)
	if _, err := drift.ComputeDirectoryDigest(f); drift.RefusalCode(err) != drift.CodeNonRegular {
		t.Fatalf("file root: %v", err)
	}
}

func TestEmptyTreeIsRefusedNeverTheZeroFileDigest(t *testing.T) {
	d := t.TempDir()
	_ = os.MkdirAll(filepath.Join(d, "a", "b"), 0o755)
	got, err := drift.ComputeDirectoryDigest(d)
	if !errors.Is(err, drift.ErrEmptyTree) || got != "" {
		t.Fatalf("empty tree: %q %v", got, err)
	}
}

func TestCaseInsensitiveFileDirConflict(t *testing.T) {
	d := t.TempDir()
	writeTree(t, d, map[string]string{"SKILL.md": "x", "A": "file", "a/b": "nested"})
	ents, _ := os.ReadDir(d)
	if len(ents) != 3 {
		t.Skip("case-insensitive file system")
	}
	if _, err := drift.ComputeDirectoryDigest(d); drift.RefusalCode(err) != drift.CodeFileDirConflict {
		t.Fatalf("file/dir conflict: %v", err)
	}
	d2 := t.TempDir()
	writeTree(t, d2, map[string]string{"SKILL.md": "x", "D": "file"})
	_ = os.MkdirAll(filepath.Join(d2, "d"), 0o755)
	if _, err := drift.ComputeDirectoryDigest(d2); drift.RefusalCode(err) != drift.CodeFileDirConflict {
		t.Fatalf("file vs empty directory: %v", err)
	}
}

func TestUnsafeNamesAreRefused(t *testing.T) {
	for name, code := range map[string]string{
		"tab\there.md": drift.CodeUnsafePath,
		"del\x7f.md":   drift.CodeUnsafePath,
		"c\u0085.md":   drift.CodeUnsafePath,
		"C:evil.md":    drift.CodeUnsafePath,
		"bad\xff.md":   drift.CodeInvalidName,
	} {
		d := t.TempDir()
		writeTree(t, d, map[string]string{"SKILL.md": "x"})
		if err := os.WriteFile(filepath.Join(d, name), []byte("1"), 0o644); err != nil {
			t.Logf("%q not creatable here: %v", name, err)
			continue
		}
		if _, err := drift.ComputeDirectoryDigest(d); drift.RefusalCode(err) != code {
			t.Errorf("%q: want %s, got %v", name, code, err)
		}
	}
	// a colon later in a name or path is not a drive letter
	d := t.TempDir()
	writeTree(t, d, map[string]string{"SKILL.md": "x", "sub/C:ok.md": "1", "ab:c.md": "2"})
	if _, err := drift.ComputeDirectoryDigest(d); err != nil {
		t.Fatalf("legal names refused: %v", err)
	}
}

func TestLimitsRefuseNeverTruncate(t *testing.T) {
	d := t.TempDir()
	writeTree(t, d, map[string]string{"SKILL.md": "12345", "b": "1"})
	for name, lim := range map[string]drift.Limits{
		"file":    {MaxFileBytes: 4},
		"total":   {MaxTotalBytes: 5},
		"entries": {MaxEntries: 1},
	} {
		if _, err := drift.ComputeDirectoryDigestLimits(d, lim); !errors.Is(err, drift.ErrLimitExceeded) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := drift.ComputeDirectoryDigestLimits(d, drift.Limits{MaxFileBytes: 5, MaxTotalBytes: 6, MaxEntries: 2}); err != nil {
		t.Fatalf("at the bound: %v", err)
	}
}

func TestArchiveInputIsUnsupported(t *testing.T) {
	for _, n := range []string{"p.tgz", "p.tar.gz", "p.zip", "p.bin"} {
		_, err := drift.ComputeArchiveDigest(n)
		if !errors.Is(err, drift.ErrUnsupportedFormat) || !strings.Contains(err.Error(), "unsupported_format") {
			t.Fatalf("%s: %v", n, err)
		}
	}
}
