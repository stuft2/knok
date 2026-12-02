// Package auth manages protected sessions and OAuth authentication.
package auth

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/stuft2/knok/internal/config"
	"github.com/zalando/go-keyring"
)

var ErrKeyMissing = errors.New("credential key not found")
var ErrSessionMissing = errors.New("saved session is missing; run knok auth login")

// Keys is injectable so tests never require a native keyring.
type Keys interface {
	Get(service, account string) (string, error)
	Set(service, account, value string) error
	Delete(service, account string) error
}
type NativeKeys struct{}

func (NativeKeys) Get(s, a string) (string, error) {
	v, e := keyring.Get(s, a)
	if errors.Is(e, keyring.ErrNotFound) {
		return "", ErrKeyMissing
	}
	return v, e
}
func (NativeKeys) Set(s, a, v string) error { return keyring.Set(s, a, v) }
func (NativeKeys) Delete(s, a string) error {
	e := keyring.Delete(s, a)
	if errors.Is(e, keyring.ErrNotFound) {
		return nil
	}
	return e
}

type Credentials struct {
	Secret       string    `json:"secret,omitempty"`
	AccessToken  string    `json:"access_token,omitempty"`
	RefreshToken string    `json:"refresh_token,omitempty"`
	ExpiresAt    time.Time `json:"expires_at,omitempty"`
}

// Store encrypts sessions at rest; callers serialize operations with WithLock.
type Store struct {
	Dir  string
	Keys Keys
}

func DefaultStore(configPath string) *Store {
	absolute, err := filepath.Abs(configPath)
	if err != nil {
		return &Store{Keys: NativeKeys{}}
	}
	return &Store{Dir: filepath.Join(filepath.Dir(absolute), "sessions"), Keys: NativeKeys{}}
}
func Identity(host string, a config.Auth) string {
	b, _ := json.Marshal(struct {
		Host string
		Auth config.Auth
	}{config.Hostname(host), a})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}
func (s *Store) account(id string) string {
	p, _ := filepath.Abs(s.Dir)
	h := sha256.Sum256([]byte(p))
	return hex.EncodeToString(h[:]) + ":" + id
}
func validID(id string) bool { b, e := hex.DecodeString(id); return e == nil && len(b) == 32 }
func (s *Store) prepare() error {
	if s == nil || s.Keys == nil || !filepath.IsAbs(s.Dir) {
		return fmt.Errorf("invalid session store")
	}
	if err := os.MkdirAll(filepath.Dir(s.Dir), 0700); err != nil {
		return fmt.Errorf("prepare session parent directory")
	}
	if err := os.Mkdir(s.Dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return fmt.Errorf("create session directory")
	}
	if err := private(s.Dir, true); err != nil {
		return fmt.Errorf("unsafe session directory")
	}
	return nil
}

// openRoot validates the directory before and after opening it. Operations
// below use the opened root rather than reconstructing absolute file paths.
func (s *Store) openRoot() (*os.Root, error) {
	if s == nil || s.Keys == nil || !filepath.IsAbs(s.Dir) {
		return nil, fmt.Errorf("invalid session store")
	}
	if err := private(s.Dir, true); err != nil {
		return nil, fmt.Errorf("unsafe session directory: %w", err)
	}
	root, err := os.OpenRoot(s.Dir)
	if err != nil {
		return nil, fmt.Errorf("open protected session directory")
	}
	st, err := root.Stat(".")
	if err != nil || !st.IsDir() || (runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0) {
		_ = root.Close()
		return nil, fmt.Errorf("unsafe session directory")
	}
	return root, nil
}

func privateEntry(root *os.Root, name string) error {
	st, err := root.Lstat(name)
	if err != nil {
		return err
	}
	if !st.Mode().IsRegular() || (runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0) {
		return fmt.Errorf("unsafe session file")
	}
	return nil
}

func (s *Store) WithLock(ctx context.Context, id string, fn func() error) error {
	if !validID(id) {
		return fmt.Errorf("invalid session identity")
	}
	if err := s.prepare(); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	root, err := s.openRoot()
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if err := privateEntry(root, id+".lck"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("unsafe session lock file")
	}
	file, err := root.OpenFile(id+".lck", os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return fmt.Errorf("open session lock")
	}
	defer func() { _ = file.Close() }()
	st, err := file.Stat()
	if err != nil || !st.Mode().IsRegular() || (runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0) {
		return fmt.Errorf("unsafe session lock file")
	}
	for {
		if err := ctx.Err(); err != nil {
			return fmt.Errorf("session lock timed out or canceled: %w", err)
		}
		acquired, err := trySessionLock(file)
		if err != nil {
			return fmt.Errorf("acquire session lock: %w", err)
		}
		if acquired {
			// Closing the descriptor releases the lock, including after a crash.
			// Never unlink the lock file while another process may have it open.
			return fn()
		}
		timer := time.NewTimer(25 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
		case <-timer.C:
		}
	}
}
func (s *Store) aead(id string, create bool) (cipher.AEAD, error) {
	if !validID(id) {
		return nil, fmt.Errorf("invalid session identity")
	}
	value, err := s.Keys.Get("knok.sessions.v2", s.account(id))
	if errors.Is(err, ErrKeyMissing) && create {
		root, e := s.openRoot()
		if e != nil {
			return nil, e
		}
		defer func() { _ = root.Close() }()
		if _, e := root.Lstat(id + ".enc"); !errors.Is(e, os.ErrNotExist) {
			return nil, fmt.Errorf("session encryption key missing; log out before logging in again")
		}
		raw := make([]byte, 32)
		if _, err = rand.Read(raw); err != nil {
			return nil, fmt.Errorf("generate session encryption key")
		}
		value = base64.StdEncoding.EncodeToString(raw)
		err = s.Keys.Set("knok.sessions.v2", s.account(id), value)
	}
	if err != nil {
		return nil, fmt.Errorf("OS keyring unavailable or session key missing; unlock it or use explicit ephemeral credentials")
	}
	raw, err := base64.StdEncoding.DecodeString(value)
	if err != nil || len(raw) != 32 {
		return nil, fmt.Errorf("invalid session encryption key")
	}
	block, err := aes.NewCipher(raw)
	if err != nil {
		return nil, fmt.Errorf("initialize session cipher")
	}
	return cipher.NewGCM(block)
}
func (s *Store) Load(id string) (Credentials, error) {
	var c Credentials
	if !validID(id) {
		return c, fmt.Errorf("invalid session identity")
	}
	root, err := s.openRoot()
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return c, ErrSessionMissing
		}
		return c, err
	}
	defer func() { _ = root.Close() }()
	if err := privateEntry(root, id+".enc"); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return c, ErrSessionMissing
		}
		return c, fmt.Errorf("unsafe session file")
	}
	// Bound allocation even for corrupt files.
	file, err := root.Open(id + ".enc")
	if err != nil {
		return c, fmt.Errorf("read protected session")
	}
	defer func() { _ = file.Close() }()
	st, err := file.Stat()
	if err != nil || !st.Mode().IsRegular() || (runtime.GOOS != "windows" && st.Mode().Perm()&0077 != 0) || st.Size() > 2<<20 {
		return c, fmt.Errorf("invalid session file")
	}
	b, err := io.ReadAll(io.LimitReader(file, (2<<20)+1))
	if err != nil || len(b) > 2<<20 {
		return c, fmt.Errorf("read protected session")
	}
	g, err := s.aead(id, false)
	if err != nil {
		return c, err
	}
	if len(b) < 4+g.NonceSize()+g.Overhead() || string(b[:4]) != "KNK2" {
		return c, fmt.Errorf("invalid protected session")
	}
	plain, err := g.Open(nil, b[4:4+g.NonceSize()], b[4+g.NonceSize():], []byte(id))
	if err != nil {
		return c, fmt.Errorf("protected session authentication failed")
	}
	if json.Unmarshal(plain, &c) != nil {
		return Credentials{}, fmt.Errorf("invalid protected session contents")
	}
	return c, nil
}
func (s *Store) Save(id string, c Credentials) error {
	if !validID(id) {
		return fmt.Errorf("invalid session identity")
	}
	root, err := s.openRoot()
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if err := privateEntry(root, id+".enc"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("unsafe session file")
	}
	g, err := s.aead(id, true)
	if err != nil {
		return err
	}
	plain, err := json.Marshal(c) //nolint:gosec // Credentials are serialized only in memory immediately before authenticated encryption.
	if err != nil || len(plain) > 1<<20 {
		return fmt.Errorf("invalid session contents")
	}
	nonce := make([]byte, g.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return fmt.Errorf("generate session nonce")
	}
	b := append([]byte("KNK2"), nonce...)
	b = g.Seal(b, nonce, plain, []byte(id))
	// Use a random, exclusive temporary name within the same directory root.
	tempNonce := make([]byte, 16)
	if _, err := rand.Read(tempNonce); err != nil {
		return fmt.Errorf("generate temporary session name")
	}
	tempName := ".session-" + hex.EncodeToString(tempNonce)
	f, err := root.OpenFile(tempName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return fmt.Errorf("create protected session")
	}
	defer func() { _ = root.Remove(tempName) }()
	_, err = f.Write(b)
	if err == nil {
		err = f.Sync()
	}
	ce := f.Close()
	if err == nil {
		err = ce
	}
	if err == nil {
		err = root.Rename(tempName, id+".enc")
	}
	if err != nil {
		return fmt.Errorf("save protected session")
	}
	if err := syncSessionDirectory(root); err != nil {
		return fmt.Errorf("synchronize protected session directory: %w", err)
	}
	return nil
}
func (s *Store) Delete(id string) error {
	if !validID(id) {
		return fmt.Errorf("invalid session identity")
	}
	root, err := s.openRoot()
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	// Remove vault before key; never follow the final symlink.
	if err := root.Remove(id + ".enc"); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("remove protected session")
	}
	if err := syncSessionDirectory(root); err != nil {
		return fmt.Errorf("synchronize protected session directory: %w", err)
	}
	if err := s.Keys.Delete("knok.sessions.v2", s.account(id)); err != nil {
		return fmt.Errorf("remove session key from OS keyring")
	}
	return nil
}
