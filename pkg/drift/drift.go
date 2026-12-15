// Package drift computes the skill tree digest and compares it with an expected digest.
//
// The framing is byte-for-byte the one used by skil (internal/artifact/treedigest.go), skrun
// (internal/artifact DigestDirectory), skeval (pkg/treedigest) and SkillForge:
//
//	for each regular file, sorted by slash-separated relative path (byte order):
//	    "path\x00" + rel + "\x00" + <file bytes> + "\x00end\x00"
//	digest = "sha256:" + hex(sha256(concatenation))
//
// Symlinks and non-regular files are rejected, dot-directories are part of the tree. The golden vector in
// golden_test.go is the same file set and digest pinned in skrun/skil; if any implementation changes its framing
// one of the vectors fails.
package drift

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// ErrSymlink is returned when the tree contains a symlink (it could hide traversal; skil/skrun refuse it too).
var ErrSymlink = errors.New("symlink rejected")

// ErrNonRegular is returned for devices, sockets, pipes.
var ErrNonRegular = errors.New("non-regular file rejected")

// ErrBadDigest is returned when an expected digest is not sha256:<64 hex>.
var ErrBadDigest = errors.New("digest must be sha256:<64 lowercase hex characters>")

type DriftReport struct {
	Path           string `json:"path"`
	ExpectedDigest string `json:"expected_digest"`
	ActualDigest   string `json:"actual_digest"`
	HasDrift       bool   `json:"has_drift"`
}

// ValidateDigest checks the sha256:<64 lowercase hex> shape.
func ValidateDigest(v string) error {
	raw, ok := strings.CutPrefix(v, "sha256:")
	if !ok || len(raw) != 64 {
		return ErrBadDigest
	}
	b, err := hex.DecodeString(raw)
	if err != nil || hex.EncodeToString(b) != raw {
		return ErrBadDigest
	}
	return nil
}

// ComputeDirectoryDigest returns the shared tree digest of root.
func ComputeDirectoryDigest(root string) (string, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	var files []string
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == root {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("%w: %s", ErrSymlink, path)
		}
		if d.IsDir() {
			return nil
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%w: %s", ErrNonRegular, path)
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if strings.HasPrefix(rel, "../") || rel == ".." {
			return fmt.Errorf("path escaped root: %s", rel)
		}
		files = append(files, rel)
		return nil
	})
	if err != nil {
		return "", err
	}
	sort.Strings(files)
	h := sha256.New()
	for _, rel := range files {
		_, _ = io.WriteString(h, "path\x00"+rel+"\x00")
		if err := copyFile(h, filepath.Join(root, filepath.FromSlash(rel))); err != nil {
			return "", err
		}
		_, _ = io.WriteString(h, "\x00end\x00")
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func copyFile(w io.Writer, path string) error {
	// the file could have been swapped for a symlink or a FIFO between walk and open; check before opening (opening a
	// FIFO would block) and again on the open descriptor
	if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: %s", ErrNonRegular, path)
	}
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return fmt.Errorf("%w: %s", ErrNonRegular, path)
	}
	_, err = io.Copy(w, f)
	return err
}

// CheckDrift compares the tree digest of dirPath with expectedDigest. An empty or malformed expected digest is an
// error: "no expectation" must never read as "no drift".
func CheckDrift(dirPath, expectedDigest string) (*DriftReport, error) {
	if err := ValidateDigest(expectedDigest); err != nil {
		return nil, fmt.Errorf("expected digest: %w", err)
	}
	actual, err := ComputeDirectoryDigest(dirPath)
	if err != nil {
		return nil, err
	}
	return &DriftReport{
		Path:           dirPath,
		ExpectedDigest: expectedDigest,
		ActualDigest:   actual,
		HasDrift:       expectedDigest != actual,
	}, nil
}
