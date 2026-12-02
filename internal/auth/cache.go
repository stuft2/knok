package auth

import (
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
)

type Cache struct {
	Dir string
}

func DefaultCache() (Cache, error) {
	base, err := os.UserCacheDir()
	if err != nil {
		return Cache{}, err
	}
	return Cache{Dir: filepath.Join(base, "knok", "tokens")}, nil
}
func private(path string, dir bool) error {
	st, err := os.Lstat(path) //nolint:gosec // Inspect caller-selected local paths without following the final symlink.
	if err != nil {
		return err
	}
	if st.Mode()&os.ModeSymlink != 0 || st.IsDir() != dir || (!dir && !st.Mode().IsRegular()) {
		return fmt.Errorf("unsafe cache file type")
	}
	if runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0 {
		return fmt.Errorf("unsafe cache permissions")
	}
	return nil
}
func (c Cache) prepare(create bool) error {
	// Unix modes do not establish private ACLs on Windows. Do not persist
	// bearer credentials there until an ACL-aware cache is implemented.
	if runtime.GOOS == "windows" {
		return fmt.Errorf("persistent token caching requires Unix file permissions")
	}
	if c.Dir == "" || !filepath.IsAbs(c.Dir) {
		return fmt.Errorf("cache path must be absolute")
	}
	if create {
		if err := os.MkdirAll(filepath.Dir(filepath.Dir(c.Dir)), 0700); err != nil {
			return err
		}
	}
	// Verify each application-owned directory before creating or traversing children.
	for _, d := range []string{filepath.Dir(c.Dir), c.Dir} {
		if err := private(d, true); err != nil {
			if !errors.Is(err, os.ErrNotExist) || !create {
				return err
			}
			if err := os.Mkdir(d, 0700); err != nil && !errors.Is(err, os.ErrExist) {
				return err
			}
			if err := private(d, true); err != nil {
				return err
			}
		}
	}
	return nil
}
func (c Cache) Clear() error {
	if err := c.prepare(false); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("cannot safely open token cache")
	}
	files, err := os.ReadDir(c.Dir)
	if err != nil {
		return fmt.Errorf("read token cache: %w", err)
	}
	for _, f := range files {
		name := f.Name()
		if len(name) != 69 || filepath.Ext(name) != ".json" {
			continue
		}
		if _, err := hex.DecodeString(name[:64]); err != nil {
			continue
		}
		// Remove the entry itself, never follow symlinks or descend into directories.
		if f.IsDir() {
			continue
		}
		if err := os.Remove(filepath.Join(c.Dir, name)); err != nil {
			return fmt.Errorf("remove token cache entry: %w", err)
		}
	}
	return nil
}
