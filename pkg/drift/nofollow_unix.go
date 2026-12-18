//go:build unix

package drift

import (
	"os"
	"syscall"
)

// openNoFollow opens path read-only without following a final symlink and without blocking on a FIFO swapped in after the Lstat check.
func openNoFollow(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
}
