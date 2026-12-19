// Package storage persists learner progress across restarts. The default
// implementation is a single JSON file with zero external dependencies, which
// keeps samsec-lab a lightweight single binary. The Store interface lets an
// embedded SQLite backend (e.g. modernc.org/sqlite) be swapped in later
// without changing any caller.
package storage

import "time"

// LevelProgress tracks one learner's state for one level.
type LevelProgress struct {
	Solved        bool           `json:"solved"`
	HintsUnlocked int            `json:"hints_unlocked"`
	Explanation   bool           `json:"explanation_unlocked"`
	SolvedAt      string         `json:"solved_at,omitempty"`
	State         map[string]any `json:"state,omitempty"`
}

// Progress is the full saved state for the single local user.
type Progress struct {
	Version int                       `json:"version"`
	Levels  map[string]*LevelProgress `json:"levels"`
	Updated string                    `json:"updated"`
}

// Level returns the (lazily created) progress record for a level id.
func (p *Progress) Level(id string) *LevelProgress {
	if p.Levels == nil {
		p.Levels = map[string]*LevelProgress{}
	}
	lp, ok := p.Levels[id]
	if !ok {
		lp = &LevelProgress{State: map[string]any{}}
		p.Levels[id] = lp
	}
	if lp.State == nil {
		lp.State = map[string]any{}
	}
	return lp
}

// Touch stamps the last-updated time.
func (p *Progress) Touch() { p.Updated = time.Now().UTC().Format(time.RFC3339) }

// Store loads, saves, and clears learner progress.
type Store interface {
	Load() (*Progress, error)
	Save(*Progress) error
	Reset() error
	Location() string
}
