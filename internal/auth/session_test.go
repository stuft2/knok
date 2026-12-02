package auth

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type memoryKeys struct {
	mu          sync.Mutex
	values      map[string]string
	unavailable bool
}

func (k *memoryKeys) Get(service, account string) (string, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.unavailable {
		return "", errors.New("locked")
	}
	v, ok := k.values[service+account]
	if !ok {
		return "", ErrKeyMissing
	}
	return v, nil
}
func (k *memoryKeys) Set(service, account, value string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.unavailable {
		return errors.New("locked")
	}
	k.values[service+account] = value
	return nil
}
func (k *memoryKeys) Delete(service, account string) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	delete(k.values, service+account)
	return nil
}
func testStore(t *testing.T) *Store {
	t.Helper()
	return &Store{Dir: filepath.Join(t.TempDir(), "sessions"), Keys: &memoryKeys{values: map[string]string{}}}
}
func TestProtectedSessionStorage(t *testing.T) {
	s := testStore(t)
	ctx := context.Background()
	id := strings.Repeat("a", 64)
	err := s.WithLock(ctx, id, func() error {
		return s.Save(id, Credentials{Secret: "test-password", AccessToken: "test-token", RefreshToken: "test-refresh"})
	})
	if err != nil {
		t.Fatal(err)
	}
	root, err := os.OpenRoot(s.Dir)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = root.Close() }()
	b, err := root.ReadFile(id + ".enc")
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"test-password", "test-token", "test-refresh"} {
		if strings.Contains(string(b), secret) {
			t.Fatal("plaintext on disk")
		}
	}
	got, err := s.Load(id)
	if err != nil || got.RefreshToken != "test-refresh" {
		t.Fatal("round trip", err)
	}
	b[len(b)-1] ^= 1
	if err := root.WriteFile(id+".enc", b, 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(id); err == nil {
		t.Fatal("accepted tampered vault")
	}
}
func TestStorageUnavailableNeverFallsBack(t *testing.T) {
	s := testStore(t)
	s.Keys.(*memoryKeys).unavailable = true
	id := strings.Repeat("b", 64)
	if err := s.WithLock(context.Background(), id, func() error { return s.Save(id, Credentials{Secret: "sensitive"}) }); err == nil {
		t.Fatal("accepted locked keyring")
	}
	if _, err := os.Stat(filepath.Join(s.Dir, id+".enc")); !os.IsNotExist(err) {
		t.Fatal("wrote credentials without keyring")
	}
}

func TestMissingKeyAndUnsafeFiles(t *testing.T) {
	for _, kind := range []string{"missing-key", "symlink", "permissions"} {
		t.Run(kind, func(t *testing.T) {
			s := testStore(t)
			id := strings.Repeat("c", 64)
			if err := s.WithLock(context.Background(), id, func() error { return s.Save(id, Credentials{Secret: "sensitive"}) }); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(s.Dir, id+".enc")
			switch kind {
			case "missing-key":
				if err := s.Keys.Delete("knok.sessions.v2", s.account(id)); err != nil {
					t.Fatal(err)
				}
			case "symlink":
				if err := os.Remove(path); err != nil {
					t.Fatal(err)
				}
				if err := os.Symlink(filepath.Join(t.TempDir(), "elsewhere"), path); err != nil {
					t.Skip("symlinks unavailable", err)
				}
			case "permissions":
				if runtime.GOOS == "windows" {
					t.Skip("Unix permissions")
				}
				if err := os.Chmod(path, 0644); err != nil { //nolint:gosec // Deliberately insecure permissions exercise rejection of unsafe files.
					t.Fatal(err)
				}
			}
			if _, err := s.Load(id); err == nil || strings.Contains(err.Error(), "sensitive") {
				t.Fatal("unsafe load accepted", err)
			}
			if err := s.Save(id, Credentials{Secret: "replacement"}); err == nil {
				t.Fatal("unsafe overwrite accepted")
			}
		})
	}
}
func TestLockCancellation(t *testing.T) {
	s := testStore(t)
	id := strings.Repeat("d", 64)
	entered, release := make(chan struct{}), make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- s.WithLock(context.Background(), id, func() error { close(entered); <-release; return nil })
	}()
	<-entered
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if err := s.WithLock(ctx, id, func() error { t.Error("entered canceled lock"); return nil }); err == nil {
		t.Error("ignored cancellation")
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}
func TestLegacyCacheClearNeverReadsTokens(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("legacy cache never supported Windows")
	}
	c := Cache{Dir: filepath.Join(t.TempDir(), "knok", "tokens")}
	if err := c.prepare(true); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(c.Dir, strings.Repeat("a", 64)+".json")
	if err := os.WriteFile(target, []byte(`{"access_token":"legacy"}`), 0600); err != nil {
		t.Fatal(err)
	}
	unrelated := filepath.Join(c.Dir, "keep.txt")
	if err := os.WriteFile(unrelated, []byte("keep"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := c.Clear(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(target); !os.IsNotExist(err) {
		t.Fatal("legacy token retained")
	}
	if _, err := os.Stat(unrelated); err != nil {
		t.Fatal("unrelated file removed")
	}
}

func TestRelativeConfigurationStorePath(t *testing.T) {
	s := DefaultStore("config.yaml")
	if !filepath.IsAbs(s.Dir) {
		t.Fatal("relative --config must resolve to an absolute store path")
	}
}

func TestSessionLockReleasedAfterProcessExit(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" && runtime.GOOS != "windows" {
		t.Skip("native locking unavailable")
	}
	id := strings.Repeat("e", 64)
	if dir := os.Getenv("KNOK_TEST_LOCK_DIR"); dir != "" {
		s := &Store{Dir: dir, Keys: &memoryKeys{values: map[string]string{}}}
		err := s.WithLock(context.Background(), id, func() error {
			os.Exit(0)
			return nil
		})
		t.Fatal("child did not exit while holding lock", err)
	}
	s := testStore(t)
	cmd := exec.CommandContext(t.Context(), os.Args[0], "-test.run=^TestSessionLockReleasedAfterProcessExit$") //nolint:gosec // Re-execute the current test binary with a fixed test selector.
	cmd.Env = append(os.Environ(), "KNOK_TEST_LOCK_DIR="+s.Dir)
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("child failed: %v: %s", err, output)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := s.WithLock(ctx, id, func() error { return nil }); err != nil {
		t.Fatal("lock survived process exit", err)
	}
}

func TestNativeKeyringSessionLifecycle(t *testing.T) {
	if os.Getenv("KNOK_TEST_NATIVE_KEYRING") != "1" {
		t.Skip("native keyring integration is opt-in")
	}
	s := &Store{Dir: filepath.Join(t.TempDir(), "sessions"), Keys: NativeKeys{}}
	id := strings.Repeat("f", 64)
	ctx := context.Background()
	t.Cleanup(func() {
		if err := s.WithLock(ctx, id, func() error { return s.Delete(id) }); err != nil {
			t.Error("keyring cleanup failed", err)
		}
	})
	err := s.WithLock(ctx, id, func() error {
		for _, token := range []string{"test-initial", "test-renewed"} {
			if err := s.Save(id, Credentials{AccessToken: token}); err != nil {
				return err
			}
			reopened := &Store{Dir: s.Dir, Keys: NativeKeys{}}
			got, err := reopened.Load(id)
			if err != nil {
				return err
			}
			if got.AccessToken != token {
				return errors.New("native keyring round trip mismatch")
			}
		}
		return s.Delete(id)
	})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Load(id); !errors.Is(err, ErrSessionMissing) {
		t.Fatal("session survived logout", err)
	}
	if _, err := s.Keys.Get("knok.sessions.v2", s.account(id)); !errors.Is(err, ErrKeyMissing) {
		t.Fatal("native key survived logout", err)
	}
}
