//go:build !unix

package drift

import "os"

func openNoFollow(path string) (*os.File, error) { return os.Open(path) }
