// Package drift computes the skill tree digest of a directory and compares it with an expected digest.
//
// The algorithm is the normative skillspec tree digest (skillspec docs/tree-digest.md, spec_version 1), directory form (§5.3):
//
//	for each regular file, sorted by the UTF-8 bytes of its slash-separated relative path:
//	    "path\x00" + rel + "\x00" + <file bytes> + "\x00end\x00"
//	digest = "sha256:" + hex(sha256(concatenation))
//
// skil, skrun, skeval, skpm and ADP compute the same framing (each in its own code; skillspec decision D1). SkillForge does NOT compute a tree
// digest: it only carries the value skil signed (skillspec tree-digest.md §9). Conformance is pinned by the shared skillspec vectors, vendored
// in testdata/skillspec (see vectors_test.go for the pinned commit and checksum).
//
// Directory-form refusals (each an error, never a digest): a root that is a symlink or not a directory, a symlink or any other non-regular
// entry (non_regular), an empty tree (empty_tree), a name that is not valid UTF-8 (invalid_name_encoding), a name with a control character,
// a backslash or a leading drive letter (unsafe_path), two files whose collision key simple_lowercase(NFC(path)) is equal (collision), a file
// whose key equals that of a directory (file_dir_conflict), and a limit exceeded (limit_exceeded). Dot-files and dot-directories are part of
// the tree; nothing is excluded by name.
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
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// Refusal codes of skillspec tree-digest.md §7 that the directory form can produce, plus unsupported_format for archive input.
const (
	CodeNonRegular        = "non_regular"
	CodeUnsafePath        = "unsafe_path"
	CodeInvalidName       = "invalid_name_encoding"
	CodeCollision         = "collision"
	CodeFileDirConflict   = "file_dir_conflict"
	CodeEmptyTree         = "empty_tree"
	CodeLimitExceeded     = "limit_exceeded"
	CodeUnsupportedFormat = "unsupported_format"
)

// ErrSymlink is returned when the tree (or its root) is a symlink (it could hide traversal; skil/skrun refuse it too).
var ErrSymlink = errors.New("symlink rejected")

// ErrNonRegular is returned for devices, sockets, pipes.
var ErrNonRegular = errors.New("non-regular file rejected")

// ErrBadDigest is returned when an expected digest is not sha256:<64 hex>.
var ErrBadDigest = errors.New("digest must be sha256:<64 lowercase hex characters>")

// Further refusal sentinels (errors.Is works on every *Refusal).
var (
	ErrEmptyTree         = errors.New("empty tree rejected")
	ErrUnsafePath        = errors.New("unsafe path rejected")
	ErrInvalidName       = errors.New("name is not valid UTF-8")
	ErrCollision         = errors.New("colliding names rejected")
	ErrFileDirConflict   = errors.New("a path is both a file and a directory")
	ErrLimitExceeded     = errors.New("limit exceeded")
	ErrUnsupportedFormat = errors.New("unsupported input form")
)

// Refusal is a refused input with its skillspec refusal code. Unwrap returns the sentinel, so errors.Is(err, ErrSymlink) etc. keep working.
type Refusal struct {
	Code string
	Path string
	err  error
}

func (r *Refusal) Error() string {
	if r.Path == "" {
		return fmt.Sprintf("%s (%s)", r.err, r.Code)
	}
	return fmt.Sprintf("%s (%s): %s", r.err, r.Code, r.Path)
}
func (r *Refusal) Unwrap() error { return r.err }

func refuse(code string, sentinel error, path string) error {
	return &Refusal{Code: code, Path: path, err: sentinel}
}

// RefusalCode returns the skillspec refusal code of err, or "" when err is not a refusal (an I/O error, for example).
func RefusalCode(err error) string {
	var r *Refusal
	if errors.As(err, &r) {
		return r.Code
	}
	return ""
}

// Limits bound the work of one digest (skillspec tree-digest.md §6). Exceeding one refuses the tree; nothing is ever truncated or skipped.
// MaxEntries counts every file and directory below the root.
type Limits struct {
	MaxFileBytes  int64
	MaxTotalBytes int64
	MaxEntries    int
}

// DefaultLimits are the skillspec defaults (skil, skrun).
var DefaultLimits = Limits{MaxFileBytes: 4 << 20, MaxTotalBytes: 100 << 20, MaxEntries: 10000}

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

// CollisionKey is simple_lowercase(NFC(path)) (tree-digest.md §4.4): Go's strings.ToLower is the simple (UnicodeData) mapping.
func CollisionKey(p string) string { return strings.ToLower(norm.NFC.String(p)) }

// checkName applies the name rules of §4.2/§4.3 to one directory entry name; top says it is the first segment (drive-letter rule).
func checkName(name string, top bool, rel string) error {
	if !utf8.ValidString(name) {
		return refuse(CodeInvalidName, ErrInvalidName, rel)
	}
	for _, r := range name {
		if r < 0x20 || (r >= 0x7f && r <= 0x9f) {
			return refuse(CodeUnsafePath, ErrUnsafePath, rel)
		}
		if r == '\\' {
			return refuse(CodeUnsafePath, ErrUnsafePath, rel)
		}
	}
	if top && len(name) >= 2 && name[1] == ':' && ((name[0] >= 'a' && name[0] <= 'z') || (name[0] >= 'A' && name[0] <= 'Z')) {
		return refuse(CodeUnsafePath, ErrUnsafePath, rel)
	}
	if name == "" || name == "." || name == ".." || strings.Contains(name, "/") {
		return refuse(CodeUnsafePath, ErrUnsafePath, rel)
	}
	return nil
}

// ComputeDirectoryDigest returns the skillspec tree digest of the directory root with DefaultLimits.
func ComputeDirectoryDigest(root string) (string, error) {
	return ComputeDirectoryDigestLimits(root, DefaultLimits)
}

// ComputeDirectoryDigestLimits returns the skillspec tree digest of the directory root (directory form, §5.3).
func ComputeDirectoryDigestLimits(root string, lim Limits) (string, error) {
	root, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	// the root itself must be a real directory, never a symlink to one: a symlinked root would digest whatever it points to (or nothing)
	rfi, err := os.Lstat(root)
	if err != nil {
		return "", err
	}
	if rfi.Mode()&os.ModeSymlink != 0 {
		return "", refuse(CodeNonRegular, ErrSymlink, root)
	}
	if !rfi.IsDir() {
		return "", refuse(CodeNonRegular, ErrNonRegular, root)
	}
	var files []string
	fileKeys := map[string]string{} // collision key -> path
	dirKeys := map[string]string{}  // collision key of every directory -> path
	entries := 0
	var total int64
	err = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if path == root {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if strings.HasPrefix(rel, "../") || rel == ".." {
			return fmt.Errorf("path escaped root: %s", rel)
		}
		if err := checkName(d.Name(), !strings.Contains(rel, "/"), rel); err != nil {
			return err
		}
		entries++
		if lim.MaxEntries > 0 && entries > lim.MaxEntries {
			return refuse(CodeLimitExceeded, ErrLimitExceeded, rel)
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return refuse(CodeNonRegular, ErrSymlink, rel)
		}
		key := CollisionKey(rel)
		if d.IsDir() {
			if p, ok := fileKeys[key]; ok {
				return refuse(CodeFileDirConflict, ErrFileDirConflict, p+" / "+rel)
			}
			dirKeys[key] = rel
			return nil
		}
		if !info.Mode().IsRegular() {
			return refuse(CodeNonRegular, ErrNonRegular, rel)
		}
		if p, ok := fileKeys[key]; ok {
			return refuse(CodeCollision, ErrCollision, p+" / "+rel)
		}
		if p, ok := dirKeys[key]; ok {
			return refuse(CodeFileDirConflict, ErrFileDirConflict, rel+" / "+p)
		}
		if lim.MaxFileBytes > 0 && info.Size() > lim.MaxFileBytes {
			return refuse(CodeLimitExceeded, ErrLimitExceeded, rel)
		}
		total += info.Size()
		if lim.MaxTotalBytes > 0 && total > lim.MaxTotalBytes {
			return refuse(CodeLimitExceeded, ErrLimitExceeded, rel)
		}
		fileKeys[key] = rel
		files = append(files, rel)
		return nil
	})
	if err != nil {
		return "", err
	}
	// a file whose key equals the key of an ancestor directory of another file (A and a/b): the directory may have been walked after the file
	for _, rel := range files {
		segs := strings.Split(rel, "/")
		for i := 1; i < len(segs); i++ {
			if p, ok := fileKeys[CollisionKey(strings.Join(segs[:i], "/"))]; ok {
				return "", refuse(CodeFileDirConflict, ErrFileDirConflict, p+" / "+rel)
			}
		}
	}
	if len(files) == 0 {
		return "", refuse(CodeEmptyTree, ErrEmptyTree, root)
	}
	sort.Strings(files) // Go string order is bytewise UTF-8 order, as §2 requires
	h := sha256.New()
	var read int64
	for _, rel := range files {
		_, _ = io.WriteString(h, "path\x00"+rel+"\x00")
		n, err := copyFile(h, filepath.Join(root, filepath.FromSlash(rel)), lim)
		if err != nil {
			return "", err
		}
		read += n
		if lim.MaxTotalBytes > 0 && read > lim.MaxTotalBytes {
			return "", refuse(CodeLimitExceeded, ErrLimitExceeded, rel)
		}
		_, _ = io.WriteString(h, "\x00end\x00")
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}

func copyFile(w io.Writer, path string, lim Limits) (int64, error) {
	// the file could have been swapped for a symlink or a FIFO between walk and open; check before opening (opening a
	// FIFO would block) and again on the open descriptor
	if fi, err := os.Lstat(path); err != nil || !fi.Mode().IsRegular() {
		return 0, refuse(CodeNonRegular, ErrNonRegular, path)
	}
	f, err := openNoFollow(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		return 0, refuse(CodeNonRegular, ErrNonRegular, path)
	}
	var r io.Reader = f
	if lim.MaxFileBytes > 0 {
		// bounded read: a file that grew after the walk is refused, never truncated
		r = io.LimitReader(f, lim.MaxFileBytes+1)
	}
	n, err := io.Copy(w, r)
	if err != nil {
		return n, err
	}
	if lim.MaxFileBytes > 0 && n > lim.MaxFileBytes {
		return n, refuse(CodeLimitExceeded, ErrLimitExceeded, path)
	}
	return n, nil
}

// ComputeArchiveDigest is the archive form of the tree digest (skillspec §5.1/§5.2). skwatch watches installed directories only and does not
// implement the archive forms; as §5 and §8 require, every archive input is refused with unsupported_format instead of being read as something
// else.
func ComputeArchiveDigest(path string) (string, error) {
	return "", refuse(CodeUnsupportedFormat, ErrUnsupportedFormat, filepath.Base(path))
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
