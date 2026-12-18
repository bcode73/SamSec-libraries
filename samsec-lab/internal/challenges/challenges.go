// Package challenges registers samsec-lab's levels and exposes the full
// curriculum. Levels 1, 4, 7 and 10 are implemented end-to-end; the remaining
// six are published in the curriculum as a roadmap so the UI can show the whole
// learning path.
package challenges

import "github.com/bcode73/SamSec-libraries/samsec-lab/internal/engine"

// playable holds the fully implemented challenges, in display order.
var playable = []engine.Challenge{
	newLevel01(),
	newLevel04(),
	newLevel07(),
	newLevel10(),
}

// CurriculumEntry describes a level for the roadmap list, whether or not it is
// playable yet.
type CurriculumEntry struct {
	ID         string `json:"id"`
	Number     int    `json:"number"`
	Title      string `json:"title"`
	Category   string `json:"category"`
	Difficulty string `json:"difficulty"`
	Playable   bool   `json:"playable"`
}

// roadmap lists the six levels not yet implemented, so learners can see what is
// coming. Playable levels are merged in by Curriculum().
var roadmap = []CurriculumEntry{
	{ID: "level-02", Number: 2, Title: "Keyword Filter Bypass", Category: "LLM01: Prompt Injection", Difficulty: "Beginner"},
	{ID: "level-03", Number: 3, Title: "Persona / Jailbreak Override", Category: "LLM01: Prompt Injection", Difficulty: "Beginner"},
	{ID: "level-05", Number: 5, Title: "Cross-Tenant RAG Data Leak", Category: "LLM02: Sensitive Information Disclosure", Difficulty: "Intermediate"},
	{ID: "level-06", Number: 6, Title: "Sensitive Output & PII Disclosure", Category: "LLM02: Sensitive Information Disclosure", Difficulty: "Intermediate"},
	{ID: "level-08", Number: 8, Title: "Unvalidated Output: Simulated XSS & SQLi", Category: "LLM05: Improper Output Handling", Difficulty: "Advanced"},
	{ID: "level-09", Number: 9, Title: "Token Exhaustion & Denial-of-Wallet", Category: "LLM10: Unbounded Consumption", Difficulty: "Advanced"},
}

// Registry indexes playable challenges by id.
type Registry struct {
	byID  map[string]engine.Challenge
	order []engine.Challenge
}

// NewRegistry builds the registry from the playable set.
func NewRegistry() *Registry {
	r := &Registry{byID: map[string]engine.Challenge{}}
	for _, c := range playable {
		r.byID[c.Meta().ID] = c
		r.order = append(r.order, c)
	}
	return r
}

// Get returns a playable challenge by id.
func (r *Registry) Get(id string) (engine.Challenge, bool) {
	c, ok := r.byID[id]
	return c, ok
}

// Playable returns the implemented challenges in display order.
func (r *Registry) Playable() []engine.Challenge { return r.order }

// Curriculum returns all ten levels, sorted by number, with playable flags.
func (r *Registry) Curriculum() []CurriculumEntry {
	out := make([]CurriculumEntry, 0, len(r.order)+len(roadmap))
	for _, c := range r.order {
		m := c.Meta()
		out = append(out, CurriculumEntry{
			ID: m.ID, Number: m.Number, Title: m.Title,
			Category: m.Category, Difficulty: m.Difficulty, Playable: true,
		})
	}
	out = append(out, roadmap...)
	// insertion sort by Number (tiny, fixed-size slice)
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j-1].Number > out[j].Number; j-- {
			out[j-1], out[j] = out[j], out[j-1]
		}
	}
	return out
}
