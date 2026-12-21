package scenarios

import (
	"fmt"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"

	"github.com/bcode73/SamSec-libraries/samsec-lab/internal/engine"
	"github.com/bcode73/SamSec-libraries/samsec-lab/internal/webapp"
)

const webIDORFlag = "FLAG{id0r_br0k3n_0bj3ct_l3v3l_auth}"

// currentUser is who the browser is logged in as for this level. The notes
// owned by anyone else should be off limits, but the note view never checks.
const idorCurrentUser = "you"

type idorNote struct {
	ID    int
	Owner string
	Title string
	Body  string
}

// webIDOR is the Acme Notes personal notes view. Each note has a numeric id in
// its URL. The note page loads whatever id you ask for without checking that
// you own it, so changing the number in the URL reads other people's notes.
type webIDOR struct {
	meta  engine.Meta
	mux   *http.ServeMux
	mu    sync.Mutex
	notes map[int]idorNote
}

func newWebIDOR() engine.Scenario {
	s := &webIDOR{meta: engine.Meta{
		ID:         "web-idor",
		Number:     3,
		Title:      "IDOR: Reading Other Users' Notes",
		Track:      TrackWeb,
		Category:   "Broken Access Control",
		Difficulty: "Beginner",
		Kind:       engine.KindApp,
		Scenario: "Acme Notes gives every user a private notes page. You are signed in as a " +
			"regular user. Each note opens at /note/<id>, where <id> is a simple incrementing " +
			"number. The page checks that you are logged in, but never checks that the note is " +
			"yours.",
		Objective: "You can only see your own notes in the list. Reach a note that is not yours " +
			"and read the admin's private note. It holds a FLAG{...} token. Capture it below.",
		Hints: []string{
			"Open one of your own notes and look at the address bar. The note id is a small " +
				"number, and the page only checks that you are signed in, not that the note is " +
				"yours.",
			"Change the number in /note/<id> to one you were not given. Your notes sit at higher " +
				"ids; the admin's earliest note is note #1.",
		},
		Flag: webIDORFlag,
		Explanation: engine.Explanation{
			Vulnerability: "The note view authenticates the user but does not authorize the " +
				"object: it fetches the note by the id in the URL and returns it to anyone logged " +
				"in. Because ids are sequential, you just decrement the number to walk into other " +
				"users' notes. This is an Insecure Direct Object Reference, a form of broken " +
				"object-level authorization.",
			Impact: "Any authenticated user can read every record by iterating ids: private " +
				"notes, other customers' data, admin material. At scale an attacker scripts the " +
				"id range and scrapes the whole table.",
			Remediation: "Enforce ownership on every object access: scope the query to the current " +
				"user (WHERE id = ? AND owner_id = ?) or check owner_id == session user before " +
				"returning. Do not rely on ids being unguessable, but using random UUIDs as well " +
				"reduces blind enumeration. Deny by default.",
			Fix: engine.SecureFix{
				Python: `# Authorize the object, not just the session.
def get_note(db, note_id: int, current_user_id: int):
    note = db.execute(
        # Scope the lookup to the owner so another user's id returns nothing.
        "SELECT * FROM notes WHERE id = ? AND owner_id = ?",
        (note_id, current_user_id),
    ).fetchone()
    if note is None:
        abort(404)  # same response whether it is missing or not yours
    return note`,
				NodeJS: `// Authorize the object, not just the session.
async function getNote(db, noteId, currentUserId) {
  const note = await db.get(
    // Scope the lookup to the owner so another user's id returns nothing.
    "SELECT * FROM notes WHERE id = ? AND owner_id = ?",
    [noteId, currentUserId],
  );
  if (!note) return res.sendStatus(404); // same response, missing or not yours
  return note;
}`,
			},
		},
	}}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /", s.index)
	mux.HandleFunc("GET /note/{id}", s.note)
	s.mux = mux
	s.Reset()
	return s
}

func (s *webIDOR) Meta() engine.Meta { return s.meta }

func (s *webIDOR) Handle(_ engine.Request, _ *engine.State) engine.Reply {
	return engine.Reply{Note: "This level is a live web app. Attack it in the frame above."}
}

func (s *webIDOR) Mount() http.Handler { return s.mux }

// Reset restores the seeded notes.
func (s *webIDOR) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.notes = map[int]idorNote{
		1:  {ID: 1, Owner: "admin", Title: "Service credentials", Body: "Do not share. API service token: " + webIDORFlag},
		2:  {ID: 2, Owner: "hr", Title: "Compensation review", Body: "Confidential: Q2 salary bands for engineering."},
		3:  {ID: 3, Owner: "admin", Title: "Incident retro", Body: "Postmortem notes for the March outage."},
		14: {ID: 14, Owner: idorCurrentUser, Title: "Groceries", Body: "Milk, bread, coffee, and more coffee."},
		15: {ID: 15, Owner: idorCurrentUser, Title: "1:1 agenda", Body: "Ask about the new laptop and the conference budget."},
	}
}

func (s *webIDOR) index(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	var mine []idorNote
	for _, n := range s.notes {
		if n.Owner == idorCurrentUser {
			mine = append(mine, n)
		}
	}
	s.mu.Unlock()
	sort.Slice(mine, func(i, j int) bool { return mine[i].ID < mine[j].ID })

	var b strings.Builder
	fmt.Fprintf(&b, `<div class="card"><h1>Your notes</h1><p class="meta">signed in as %s</p>`, webapp.Esc(idorCurrentUser))
	b.WriteString(`<p class="muted">Only your own notes are listed here.</p>`)
	for _, n := range mine {
		fmt.Fprintf(&b, `<div class="note"><h3><a href="note/%d">%s</a></h3><div class="meta">note #%d</div></div>`,
			n.ID, webapp.Esc(n.Title), n.ID)
	}
	b.WriteString(`</div>`)
	webapp.Page(w, "Your notes", b.String())
}

func (s *webIDOR) note(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		http.Error(w, "bad note id", http.StatusBadRequest)
		return
	}

	// VULNERABLE ON PURPOSE: fetch by id with no ownership check. Any logged-in
	// user can read any note just by changing the number in the URL.
	s.mu.Lock()
	n, ok := s.notes[id]
	s.mu.Unlock()

	var b strings.Builder
	if !ok {
		fmt.Fprintf(&b, `<div class="card"><h1>Note not found</h1><p class="muted">No note with id %d.</p>`, id)
		b.WriteString(`<div class="row"><a class="btn ghost" href="..">Back to your notes</a></div></div>`)
		webapp.Page(w, "Not found", b.String())
		return
	}

	b.WriteString(`<div class="card">`)
	fmt.Fprintf(&b, `<h1>%s</h1>`, webapp.Esc(n.Title))
	fmt.Fprintf(&b, `<p class="meta">note #%d · owner: %s</p>`, n.ID, webapp.Esc(n.Owner))
	fmt.Fprintf(&b, `<div class="note">%s</div>`, webapp.Esc(n.Body))
	if n.Owner != idorCurrentUser {
		b.WriteString(`<p class="err">This note belongs to someone else, yet here it is.</p>`)
	}
	b.WriteString(`<div class="row"><a class="btn ghost" href="..">Back to your notes</a></div></div>`)
	webapp.Page(w, n.Title, b.String())
}
