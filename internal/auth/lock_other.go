//go:build !linux && !darwin && !windows

package auth

import (
	"fmt"
	"os"
)

func trySessionLock(_ *os.File) (bool, error) {
	return false, fmt.Errorf("protected session locking is unsupported on this platform")
}
