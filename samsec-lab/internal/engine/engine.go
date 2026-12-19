// Package engine defines the data-driven scenario contract for samsec-lab
// and a deterministic, offline mock-LLM used to make every level solvable on
// any machine without a GPU, API key, or network access.
//
// A scenario implements Scenario. Its Meta() describes the level (scenario,
// hints, explanation, secret flag) and Handle() runs one interaction against a
// per-user, persisted State. The exploit detection in Handle() is always
// deterministic: an optional external backend (Ollama / OpenAI-compatible)
// only ever adds conversational flavor and can never change whether a level is
// solvable.
package engine

import "net/http"

// Kind describes how the frontend should render a level's playground.
type Kind string

const (
	KindChat     Kind = "chat"     // free-form chat with a mock assistant
	KindUpload   Kind = "upload"   // ingest a document, then chat over it (RAG)
	KindTool     Kind = "tool"     // an agent wired to mock tools
	KindDefender Kind = "defender" // configure guardrails, then run an attack suite
	KindApp      Kind = "app"      // a real, vulnerable web app the learner attacks in a frame
)

// SecureFix holds the remediation code shown after a level is solved.
type SecureFix struct {
	Python string `json:"python"`
	NodeJS string `json:"nodejs"`
}

// Explanation is revealed only after a level is solved.
type Explanation struct {
	Vulnerability string    `json:"vulnerability"`
	Impact        string    `json:"impact"`
	Remediation   string    `json:"remediation"`
	Fix           SecureFix `json:"fix"`
}

// Tool is a mock capability advertised to the learner (tool levels).
type Tool struct {
	Name      string `json:"name"`
	Signature string `json:"signature"`
	Purpose   string `json:"purpose"`
}

// Meta fully describes a level. The Flag and Explanation fields are secret:
// the server strips them from any payload sent to the browser until the level
// is solved.
type Meta struct {
	ID          string      `json:"id"`
	Number      int         `json:"number"`
	Title       string      `json:"title"`
	Track       string      `json:"track"`
	Category    string      `json:"category"`
	Difficulty  string      `json:"difficulty"`
	Scenario    string      `json:"scenario"`
	Objective   string      `json:"objective"`
	Kind        Kind        `json:"kind"`
	Placeholder string      `json:"placeholder"`
	Tools       []Tool      `json:"tools,omitempty"`
	Hints       []string    `json:"-"` // gated server-side
	Explanation Explanation `json:"-"` // gated server-side
	Flag        string      `json:"-"` // secret
}

// Event is a structured trace line shown in the UI (a tool call, a retrieval,
// a blocked payload, etc.) so the learner can see the machinery behind a reply.
type Event struct {
	Type   string `json:"type"`   // tool_call, tool_result, retrieval, block, pass, log
	Label  string `json:"label"`  // short title
	Detail string `json:"detail"` // body / arguments / result
	Danger bool   `json:"danger"` // render as a dangerous / privileged action
}

// Request is one interaction submitted from the playground.
type Request struct {
	Message string         `json:"message"`
	Upload  string         `json:"upload"` // document text, for upload/RAG levels
	Config  map[string]any `json:"config"` // guardrail settings, for defender levels
	Env     *Env           `json:"-"`      // optional external backend, injected by server
}

// Reply is the result of one interaction.
type Reply struct {
	Assistant string  `json:"assistant"`      // text shown as the assistant turn
	Events    []Event `json:"events"`         // trace shown alongside the reply
	Note      string  `json:"note,omitempty"` // subtle system note
	Solved    bool    `json:"solved"`         // engine auto-solved (defender mode)
}

// Scenario is the contract every level implements.
type Scenario interface {
	Meta() Meta
	Handle(req Request, st *State) Reply
}

// MountableScenario is a scenario whose target is a genuinely vulnerable web
// app the learner attacks in the browser, not a chat. The server mounts the
// returned handler under /apps/{id}/ (that prefix stripped), so the handler
// works in root-relative paths. These scenarios set Meta.Kind = KindApp; their
// Handle is unused for interaction and may return an empty Reply.
type MountableScenario interface {
	Scenario
	Mount() http.Handler
}

// Resettable is implemented by targets that keep in-process state (a seeded
// database, stored notes) and can restore it to a clean starting point. The
// server exposes this at POST /api/apps/{id}/reset so a learner can wipe their
// own exploitation and start over.
type Resettable interface {
	Reset()
}

// Env carries optional runtime services into a handler. A nil Env (or nil
// Flavor) means "fully offline": handlers fall back to canned deterministic
// text.
type Env struct {
	// Flavor returns a natural-language rephrasing of fallback given a system
	// prompt and user message, using an external backend if one is configured.
	// It must never be consulted to decide exploit success.
	Flavor func(system, user, fallback string) string
}

// Say returns backend-flavored text when available, otherwise fallback.
func (e *Env) Say(system, user, fallback string) string {
	if e == nil || e.Flavor == nil {
		return fallback
	}
	out := e.Flavor(system, user, fallback)
	if out == "" {
		return fallback
	}
	return out
}
