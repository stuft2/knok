//go:build !linux && !darwin

package auth

import "os"

// Directory fsync is not portable to Windows. The encrypted file is
// synchronized before replacement, but directory durability is not guaranteed.
func syncSessionDirectory(_ *os.Root) error {
	return nil
}
