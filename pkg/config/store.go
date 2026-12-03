package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"
)

// Store is a process' one copy of the config, shared by everything that
// connects. Changes go through Update, which re-reads the file under a
// lock and applies the change to the fresh copy, so that concurrent logins
// (in this process or in another rdcli or rdmcp) do not undo each other's
// remembered hashes.
type Store struct {
	path string // "": in memory only

	mu  sync.Mutex
	cfg *Config
	mod time.Time
	sz  int64
}

// Open loads the config file at path ("" is Path()); a missing file is an
// empty config.
func Open(path string) (*Store, error) {
	if path == "" {
		p, err := Path()
		if err != nil {
			return nil, err
		}
		path = p
	}
	s := &Store{path: path}
	if err := s.reload(true); err != nil {
		return nil, err
	}
	return s, nil
}

// OpenMemory is a Store without a file (tests; programs that keep no
// rdcli config).
func OpenMemory(c *Config) *Store {
	if c == nil {
		c = &Config{}
	}
	return &Store{cfg: c.Clone().init()}
}

// File is the config file ("" for a memory store).
func (s *Store) File() string { return s.path }

// Get returns a copy of the config, re-read first if the file changed.
// Changing the copy changes nothing: use Update.
func (s *Store) Get() *Config {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.path != "" {
		s.reload(false) // on error keep what we have
	}
	return s.cfg.Clone()
}

// Update applies fn to the current config and saves the result; nothing
// is saved if fn fails.
func (s *Store) Update(fn func(*Config) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.path == "" {
		c := s.cfg.Clone()
		if err := fn(c); err != nil {
			return err
		}
		s.cfg = c
		return nil
	}
	unlock, err := lockFile(s.path + ".lock")
	if err != nil {
		return err
	}
	defer unlock()
	if err := s.reload(true); err != nil {
		return err
	}
	c := s.cfg.Clone()
	if err := fn(c); err != nil {
		return err
	}
	if err := c.Save(); err != nil {
		return err
	}
	s.cfg = c
	s.stat()
	return nil
}

// Remember stores a device's salted password hash.
func (s *Store) Remember(id, server string, hash []byte) error {
	return s.Update(func(c *Config) error {
		c.Remember(id, server, hash)
		return nil
	})
}

// Forget drops a device's stored hash. With a non-nil hash it does so only
// while that hash is the stored one: a newer hash, saved meanwhile by
// another login, stays.
func (s *Store) Forget(id string, hash []byte) (bool, error) {
	var forgot bool
	err := s.Update(func(c *Config) error {
		if hash != nil && !bytes.Equal(c.RememberedHash(id), hash) {
			return nil
		}
		forgot = c.Forget(id)
		return nil
	})
	return forgot, err
}

// reload re-reads the file if forced or if it changed since; s.mu is held.
func (s *Store) reload(force bool) error {
	fi, err := os.Stat(s.path)
	switch {
	case errors.Is(err, os.ErrNotExist):
		if s.cfg == nil || force || !s.mod.IsZero() {
			s.cfg, s.mod, s.sz = (&Config{path: s.path}).init(), time.Time{}, 0
		}
		return nil
	case err != nil:
		return err
	}
	if !force && s.cfg != nil && fi.ModTime().Equal(s.mod) && fi.Size() == s.sz {
		return nil
	}
	b, err := os.ReadFile(s.path)
	if err != nil {
		return err
	}
	c := &Config{path: s.path}
	if err := json.Unmarshal(b, c); err != nil {
		return fmt.Errorf("%s: %w", s.path, err)
	}
	s.cfg, s.mod, s.sz = c.init(), fi.ModTime(), fi.Size()
	return nil
}

func (s *Store) stat() {
	if fi, err := os.Stat(s.path); err == nil {
		s.mod, s.sz = fi.ModTime(), fi.Size()
	}
}

// Clone is a deep copy.
func (c *Config) Clone() *Config {
	n := &Config{DefaultServer: c.DefaultServer, path: c.path,
		Servers: make(map[string]*Server, len(c.Servers)), Peers: make(map[string]*Peer, len(c.Peers))}
	for k, v := range c.Servers {
		cp := *v
		n.Servers[k] = &cp
	}
	for k, v := range c.Peers {
		cp := *v
		n.Peers[k] = &cp
	}
	return n
}

// lockFile takes an exclusive lock file next to the config, waiting up to
// 10 s; a lock older than 30 s is a leftover of a crashed process.
func lockFile(path string) (func(), error) {
	deadline := time.Now().Add(10 * time.Second)
	for {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			fmt.Fprintf(f, "%d\n", os.Getpid())
			f.Close()
			return func() { os.Remove(path) }, nil
		}
		// Windows: a lock file being deleted cannot be created again for a
		// moment ("Access is denied"); that is the lock still held.
		pending := runtime.GOOS == "windows" && errors.Is(err, os.ErrPermission)
		if !errors.Is(err, os.ErrExist) && !pending {
			// The folder may not exist yet.
			if mkErr := os.MkdirAll(filepath.Dir(path), 0o700); mkErr != nil || !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
			continue
		}
		if fi, serr := os.Stat(path); serr == nil && time.Since(fi.ModTime()) > 30*time.Second {
			os.Remove(path)
			continue
		}
		if time.Now().After(deadline) {
			if pending {
				return nil, err
			}
			return nil, fmt.Errorf("the config is locked by another process (%s)", path)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
