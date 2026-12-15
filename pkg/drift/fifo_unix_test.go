//go:build unix

package drift_test

import (
	"errors"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/domehahn/skwatch/pkg/drift"
)

func TestNonRegularFilesAreRefused(t *testing.T) {
	d := t.TempDir()
	writeTree(t, d, goldenTree)
	if err := syscall.Mkfifo(filepath.Join(d, "pipe"), 0o644); err != nil {
		t.Skip("mkfifo unavailable")
	}
	if _, err := drift.ComputeDirectoryDigest(d); !errors.Is(err, drift.ErrNonRegular) {
		t.Fatalf("want ErrNonRegular, got %v", err)
	}
}
