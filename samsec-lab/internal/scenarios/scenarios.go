// Package scenarios registers samsec-lab's scenarios and groups them into
// tracks, the learning paths a user picks from when the lab opens. Within the
// AI & LLM Security track, levels 1, 4, 7 and 10 are implemented end-to-end and
// the remaining six are published as a roadmap so the UI can show the whole
// path. The Web Application Security and Authentication & Access tracks are
// fully implemented. The Banking and E-commerce tracks are announced as
// upcoming until their scenarios land.
package scenarios

import "github.com/bcode73/SamSec-libraries/samsec-lab/internal/engine"

// Track identifiers. A scenario's Meta.Track and a CurriculumEntry.Track both
// point at one of these.
const (
	TrackAILLM     = "ai-llm"
	TrackWeb       = "web"
	TrackAuth      = "auth"
	TrackBanking   = "banking"
	TrackEcommerce = "ecommerce"
)

// Track statuses.
const (
	StatusLive = "live" // has playable scenarios
	StatusSoon = "soon" // announced, no scenarios yet
)

// Track is a themed learning path grouping related scenarios.
type Track struct {
	ID          string `json:"id"`
	Title       string `json:"title"`
	Tagline     string `json:"tagline"`
	Description string `json:"description"`
	Status      string `json:"status"`
}

// tracks is the ordered list of learning paths shown on the landing picker.
var tracks = []Track{
	{
		ID:      TrackAILLM,
		Title:   "AI & LLM Security",
		Tagline: "Break and defend language-model features",
		Description: "Prompt injection, RAG poisoning, insecure tool calling and " +
			"guardrail design, drawn from the OWASP LLM Top 10 and made solvable offline.",
		Status: StatusLive,
	},
	{
		ID:      TrackWeb,
		Title:   "Web Application Security",
		Tagline: "The classic web bug classes",
		Description: "Cross-site scripting, SQL injection and IDOR against genuinely " +
			"vulnerable apps you can own end-to-end.",
		Status: StatusLive,
	},
	{
		ID:      TrackAuth,
		Title:   "Authentication & Access",
		Tagline: "Who you are, and what you may do",
		Description: "Login bypasses, broken access control, and session and token " +
			"handling gone wrong.",
		Status: StatusLive,
	},
	{
		ID:      TrackBanking,
		Title:   "Banking",
		Tagline: "When money movement goes wrong",
		Description: "Transfer authorization, account isolation and the business-logic " +
			"flaws that let balances lie.",
		Status: StatusSoon,
	},
	{
		ID:      TrackEcommerce,
		Title:   "E-commerce",
		Tagline: "Cart, checkout and coupon abuse",
		Description: "Price and quantity tampering, order-state confusion and discount " +
			"logic that pays the attacker.",
		Status: StatusSoon,
	},
}

// playable holds the fully implemented scenarios, in display order.
var playable = []engine.Scenario{
	newLevel01(),
	newLevel04(),
	newLevel07(),
	newLevel10(),
	newWebXSS(),
	newWebSQLi(),
	newWebIDOR(),
	newAuthPrivesc(),
	newAuthReset(),
	newAuthJWT(),
}

// CurriculumEntry describes a level for a track's level list, whether or not it
// is playable yet.
type CurriculumEntry struct {
	ID         string `json:"id"`
	Number     int    `json:"number"`
	Title      string `json:"title"`
	Track      string `json:"track"`
	Category   string `json:"category"`
	Difficulty string `json:"difficulty"`
	Playable   bool   `json:"playable"`
}

// roadmap lists the levels not yet implemented, so learners can see what is
// coming. Playable levels are merged in by Curriculum().
var roadmap = []CurriculumEntry{
	{ID: "level-02", Number: 2, Title: "Keyword Filter Bypass", Track: TrackAILLM, Category: "LLM01: Prompt Injection", Difficulty: "Beginner"},
	{ID: "level-03", Number: 3, Title: "Persona / Jailbreak Override", Track: TrackAILLM, Category: "LLM01: Prompt Injection", Difficulty: "Beginner"},
	{ID: "level-05", Number: 5, Title: "Cross-Tenant RAG Data Leak", Track: TrackAILLM, Category: "LLM02: Sensitive Information Disclosure", Difficulty: "Intermediate"},
	{ID: "level-06", Number: 6, Title: "Sensitive Output & PII Disclosure", Track: TrackAILLM, Category: "LLM02: Sensitive Information Disclosure", Difficulty: "Intermediate"},
	{ID: "level-08", Number: 8, Title: "Unvalidated Output: Simulated XSS & SQLi", Track: TrackAILLM, Category: "LLM05: Improper Output Handling", Difficulty: "Advanced"},
	{ID: "level-09", Number: 9, Title: "Token Exhaustion & Denial-of-Wallet", Track: TrackAILLM, Category: "LLM10: Unbounded Consumption", Difficulty: "Advanced"},
}

// Registry indexes playable scenarios by id and holds the track catalog.
type Registry struct {
	byID  map[string]engine.Scenario
	order []engine.Scenario
}

// NewRegistry builds the registry from the playable set.
func NewRegistry() *Registry {
	r := &Registry{byID: map[string]engine.Scenario{}}
	for _, c := range playable {
		r.byID[c.Meta().ID] = c
		r.order = append(r.order, c)
	}
	return r
}

// Get returns a playable scenario by id.
func (r *Registry) Get(id string) (engine.Scenario, bool) {
	c, ok := r.byID[id]
	return c, ok
}

// Playable returns the implemented scenarios in display order.
func (r *Registry) Playable() []engine.Scenario { return r.order }

// Tracks returns the learning paths in display order.
func (r *Registry) Tracks() []Track { return tracks }

// Track returns a single track by id.
func (r *Registry) Track(id string) (Track, bool) {
	for _, t := range tracks {
		if t.ID == id {
			return t, true
		}
	}
	return Track{}, false
}

// Curriculum returns every level across all tracks, sorted by number, with
// playable flags.
func (r *Registry) Curriculum() []CurriculumEntry {
	out := make([]CurriculumEntry, 0, len(r.order)+len(roadmap))
	for _, c := range r.order {
		m := c.Meta()
		out = append(out, CurriculumEntry{
			ID: m.ID, Number: m.Number, Title: m.Title, Track: m.Track,
			Category: m.Category, Difficulty: m.Difficulty, Playable: true,
		})
	}
	out = append(out, roadmap...)
	// Group by track order, then by number within a track, so tracks that
	// reuse level numbers (each counts from 1) stay in their own blocks.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && curriculumLess(out[j], out[j-1]); j-- {
			out[j-1], out[j] = out[j], out[j-1]
		}
	}
	return out
}

// trackOrder returns a track's position in the display catalog, so levels sort
// into their track's block. Unknown tracks sort last.
func trackOrder(id string) int {
	for i, t := range tracks {
		if t.ID == id {
			return i
		}
	}
	return len(tracks)
}

// curriculumLess orders by track, then by level number.
func curriculumLess(a, b CurriculumEntry) bool {
	ta, tb := trackOrder(a.Track), trackOrder(b.Track)
	if ta != tb {
		return ta < tb
	}
	return a.Number < b.Number
}

// LevelsForTrack returns the levels belonging to one track, sorted by number.
func (r *Registry) LevelsForTrack(trackID string) []CurriculumEntry {
	all := r.Curriculum()
	out := make([]CurriculumEntry, 0, len(all))
	for _, e := range all {
		if e.Track == trackID {
			out = append(out, e)
		}
	}
	return out
}
