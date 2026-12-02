//go:build linux || darwin

package auth

import "os"

// Sync directory metadata after replacing or deleting a session.
func syncSessionDirectory(root *os.Root) error {
	dir, err := root.Open(".")
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	return dir.Sync()
}
