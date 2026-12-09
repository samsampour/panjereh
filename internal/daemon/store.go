package daemon

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"

	"github.com/samsampour/panjereh/internal/profile"
)

// State is everything the daemon keeps on disk.
type State struct {
	Profiles []*profile.Profile      `json:"profiles"`
	Subs     []*profile.Subscription `json:"subscriptions"`
	Settings profile.Settings        `json:"settings"`
}

// Store is the state file, written atomically with mode 0600 (it holds
// passwords and keys).
type Store struct {
	path string
	mu   sync.Mutex
	st   State
}

// OpenStore loads path, or starts empty with default settings.
func OpenStore(path string) (*Store, error) {
	s := &Store{path: path, st: State{Settings: profile.DefaultSettings()}}
	b, err := os.ReadFile(path)
	switch {
	case errors.Is(err, os.ErrNotExist):
	case err != nil:
		return nil, err
	default:
		if err := json.Unmarshal(b, &s.st); err != nil {
			return nil, err
		}
	}
	s.st.Settings.Normalize()
	return s, nil
}

// View runs fn on a copy of the state.
func (s *Store) View(fn func(st *State)) {
	s.mu.Lock()
	c := clone(&s.st)
	s.mu.Unlock()
	fn(c)
}

// Update changes the state and saves it if fn returns nil.
func (s *Store) Update(fn func(st *State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	c := clone(&s.st)
	if err := fn(c); err != nil {
		return err
	}
	c.Settings.Normalize()
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		return err
	}
	s.st = *c
	return nil
}

func clone(st *State) *State {
	b, _ := json.Marshal(st)
	var c State
	_ = json.Unmarshal(b, &c)
	return &c
}

func (st *State) profile(id string) *profile.Profile {
	for _, p := range st.Profiles {
		if p.ID == id {
			return p
		}
	}
	return nil
}

func (st *State) sub(id string) *profile.Subscription {
	for _, s := range st.Subs {
		if s.ID == id {
			return s
		}
	}
	return nil
}
