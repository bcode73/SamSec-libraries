package storage

import (
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
)

const currentVersion = 1

// JSONStore keeps progress in a single JSON file under a data directory.
// It is safe for concurrent use by the HTTP server's handlers.
type JSONStore struct {
	path string
	mu   sync.Mutex
}

// NewJSONStore returns a store writing to <dir>/progress.json. If dir is empty
// it defaults to ~/.samsec-lab (falling back to ./.samsec-lab if the home
// directory cannot be determined). The directory is created on first save.
func NewJSONStore(dir string) (*JSONStore, error) {
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			dir = ".samsec-lab"
		} else {
			dir = filepath.Join(home, ".samsec-lab")
		}
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	return &JSONStore{path: filepath.Join(dir, "progress.json")}, nil
}

// Location returns the backing file path.
func (s *JSONStore) Location() string { return s.path }

// Load reads progress, returning a fresh empty Progress if no file exists yet.
func (s *JSONStore) Load() (*Progress, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.loadLocked()
}

func (s *JSONStore) loadLocked() (*Progress, error) {
	raw, err := os.ReadFile(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return &Progress{Version: currentVersion, Levels: map[string]*LevelProgress{}}, nil
	}
	if err != nil {
		return nil, err
	}
	var p Progress
	if err := json.Unmarshal(raw, &p); err != nil {
		return nil, err
	}
	if p.Levels == nil {
		p.Levels = map[string]*LevelProgress{}
	}
	return &p, nil
}

// Save writes progress atomically (temp file + rename).
func (s *JSONStore) Save(p *Progress) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p.Version == 0 {
		p.Version = currentVersion
	}
	p.Touch()
	raw, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}

// Reset deletes the progress file.
func (s *JSONStore) Reset() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	err := os.Remove(s.path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return err
}
