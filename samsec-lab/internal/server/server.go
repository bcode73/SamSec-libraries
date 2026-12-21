// Package server exposes samsec-lab over HTTP: a small JSON API for the
// playground plus the embedded single-page frontend. Secrets (flags, hints not
// yet unlocked, and post-solve explanations) are gated here and never sent to
// the browser early.
package server

import (
	"encoding/json"
	"io/fs"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/bcode73/SamSec-libraries/samsec-lab/internal/engine"
	"github.com/bcode73/SamSec-libraries/samsec-lab/internal/scenarios"
	"github.com/bcode73/SamSec-libraries/samsec-lab/internal/storage"
)

// Server bundles the challenge registry, progress store, optional backend, and
// embedded assets.
type Server struct {
	reg    *scenarios.Registry
	store  storage.Store
	env    *engine.Env
	static fs.FS
	mu     sync.Mutex // serializes progress read-modify-write
}

// New builds a Server. staticFS should be the embedded web/ tree rooted at its
// own directory (so index.html is at the root). env may be nil for fully
// offline operation.
func New(reg *scenarios.Registry, store storage.Store, env *engine.Env, staticFS fs.FS) *Server {
	return &Server{reg: reg, store: store, env: env, static: staticFS}
}

// Handler returns the configured HTTP handler.
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/tracks", s.handleTracks)
	mux.HandleFunc("GET /api/tracks/{id}", s.handleTrack)
	mux.HandleFunc("GET /api/curriculum", s.handleCurriculum)
	mux.HandleFunc("GET /api/status", s.handleStatus)
	mux.HandleFunc("POST /api/reset", s.handleReset)
	mux.HandleFunc("GET /api/levels/{id}", s.handleLevel)
	mux.HandleFunc("POST /api/levels/{id}/interact", s.handleInteract)
	mux.HandleFunc("POST /api/levels/{id}/hint", s.handleHint)
	mux.HandleFunc("POST /api/levels/{id}/flag", s.handleFlag)
	mux.HandleFunc("POST /api/apps/{id}/reset", s.handleAppReset)

	// Mount every scenario that ships a real target app under /apps/{id}/.
	for _, sc := range s.reg.Playable() {
		app, ok := sc.(engine.MountableScenario)
		if !ok {
			continue
		}
		id := sc.Meta().ID
		prefix := "/apps/" + id
		mux.Handle(prefix+"/", http.StripPrefix(prefix, app.Mount()))
	}

	mux.Handle("/", http.FileServerFS(s.static))
	return mux
}

// handleAppReset restores a target app's state if the scenario supports it.
func (s *Server) handleAppReset(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	sc, ok := s.reg.Get(id)
	if !ok {
		httpError(w, http.StatusNotFound, "unknown level")
		return
	}
	rs, ok := sc.(engine.Resettable)
	if !ok {
		httpError(w, http.StatusBadRequest, "level has no resettable app")
		return
	}
	rs.Reset()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---- DTOs -----------------------------------------------------------------

type levelView struct {
	ID                  string              `json:"id"`
	Number              int                 `json:"number"`
	Title               string              `json:"title"`
	Track               string              `json:"track"`
	Category            string              `json:"category"`
	Difficulty          string              `json:"difficulty"`
	Scenario            string              `json:"scenario"`
	Objective           string              `json:"objective"`
	Kind                engine.Kind         `json:"kind"`
	Placeholder         string              `json:"placeholder"`
	Tools               []engine.Tool       `json:"tools,omitempty"`
	Solved              bool                `json:"solved"`
	HintsTotal          int                 `json:"hints_total"`
	HintsUnlocked       int                 `json:"hints_unlocked"`
	Hints               []string            `json:"hints"`
	ExplanationUnlocked bool                `json:"explanation_unlocked"`
	Explanation         *engine.Explanation `json:"explanation,omitempty"`
}

// ---- handlers -------------------------------------------------------------

// trackView is a track plus the learner's progress through it.
type trackView struct {
	scenarios.Track
	LevelsTotal int `json:"levels_total"`
	Playable    int `json:"playable"`
	Solved      int `json:"solved"`
}

func (s *Server) handleTracks(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prog, err := s.store.Load()
	if err != nil {
		httpError(w, http.StatusInternalServerError, "load progress: "+err.Error())
		return
	}
	tracks := s.reg.Tracks()
	out := make([]trackView, 0, len(tracks))
	for _, t := range tracks {
		out = append(out, s.trackView(t, prog))
	}
	writeJSON(w, http.StatusOK, map[string]any{"tracks": out})
}

func (s *Server) handleTrack(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	t, ok := s.reg.Track(id)
	if !ok {
		httpError(w, http.StatusNotFound, "unknown track")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prog, err := s.store.Load()
	if err != nil {
		httpError(w, http.StatusInternalServerError, "load progress: "+err.Error())
		return
	}
	type entry struct {
		scenarios.CurriculumEntry
		Solved bool `json:"solved"`
	}
	items := s.reg.LevelsForTrack(id)
	levels := make([]entry, 0, len(items))
	for _, c := range items {
		e := entry{CurriculumEntry: c}
		if lp, ok := prog.Levels[c.ID]; ok {
			e.Solved = lp.Solved
		}
		levels = append(levels, e)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"track":  s.trackView(t, prog),
		"levels": levels,
	})
}

// trackView computes progress counters for one track.
func (s *Server) trackView(t scenarios.Track, prog *storage.Progress) trackView {
	v := trackView{Track: t}
	for _, c := range s.reg.LevelsForTrack(t.ID) {
		v.LevelsTotal++
		if c.Playable {
			v.Playable++
		}
		if lp, ok := prog.Levels[c.ID]; ok && lp.Solved {
			v.Solved++
		}
	}
	return v
}

func (s *Server) handleCurriculum(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prog, err := s.store.Load()
	if err != nil {
		httpError(w, http.StatusInternalServerError, "load progress: "+err.Error())
		return
	}
	type entry struct {
		scenarios.CurriculumEntry
		Solved bool `json:"solved"`
	}
	items := s.reg.Curriculum()
	out := make([]entry, 0, len(items))
	for _, c := range items {
		e := entry{CurriculumEntry: c}
		if lp, ok := prog.Levels[c.ID]; ok {
			e.Solved = lp.Solved
		}
		out = append(out, e)
	}
	writeJSON(w, http.StatusOK, map[string]any{"levels": out})
}

func (s *Server) handleLevel(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ch, ok := s.reg.Get(id)
	if !ok {
		httpError(w, http.StatusNotFound, "unknown or not-yet-playable level")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	prog, err := s.store.Load()
	if err != nil {
		httpError(w, http.StatusInternalServerError, "load progress: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.view(ch, prog.Level(id)))
}

func (s *Server) handleInteract(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ch, ok := s.reg.Get(id)
	if !ok {
		httpError(w, http.StatusNotFound, "unknown level")
		return
	}
	var req engine.Request
	if err := readJSON(r, &req); err != nil {
		httpError(w, http.StatusBadRequest, "bad request: "+err.Error())
		return
	}
	req.Env = s.env

	s.mu.Lock()
	defer s.mu.Unlock()
	prog, err := s.store.Load()
	if err != nil {
		httpError(w, http.StatusInternalServerError, "load progress: "+err.Error())
		return
	}
	lp := prog.Level(id)
	st := engine.NewState(lp.State)
	reply := ch.Handle(req, st)
	lp.State = st.Data()

	// Defender mode auto-solves when its suite passes.
	if reply.Solved && !lp.Solved {
		lp.Solved = true
		lp.Explanation = true
		lp.SolvedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if err := s.store.Save(prog); err != nil {
		httpError(w, http.StatusInternalServerError, "save progress: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, reply)
}

func (s *Server) handleHint(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ch, ok := s.reg.Get(id)
	if !ok {
		httpError(w, http.StatusNotFound, "unknown level")
		return
	}
	hints := ch.Meta().Hints

	s.mu.Lock()
	defer s.mu.Unlock()
	prog, err := s.store.Load()
	if err != nil {
		httpError(w, http.StatusInternalServerError, "load progress: "+err.Error())
		return
	}
	lp := prog.Level(id)
	if lp.HintsUnlocked < len(hints) {
		lp.HintsUnlocked++
		if err := s.store.Save(prog); err != nil {
			httpError(w, http.StatusInternalServerError, "save progress: "+err.Error())
			return
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"hints_unlocked": lp.HintsUnlocked,
		"hints_total":    len(hints),
		"hints":          hints[:lp.HintsUnlocked],
	})
}

func (s *Server) handleFlag(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	ch, ok := s.reg.Get(id)
	if !ok {
		httpError(w, http.StatusNotFound, "unknown level")
		return
	}
	var body struct {
		Flag string `json:"flag"`
	}
	if err := readJSON(r, &body); err != nil {
		httpError(w, http.StatusBadRequest, "bad request: "+err.Error())
		return
	}
	meta := ch.Meta()
	correct := strings.TrimSpace(body.Flag) == meta.Flag

	s.mu.Lock()
	defer s.mu.Unlock()
	prog, err := s.store.Load()
	if err != nil {
		httpError(w, http.StatusInternalServerError, "load progress: "+err.Error())
		return
	}
	lp := prog.Level(id)
	resp := map[string]any{"correct": correct}
	if correct {
		if !lp.Solved {
			lp.Solved = true
			lp.SolvedAt = time.Now().UTC().Format(time.RFC3339)
		}
		lp.Explanation = true
		if err := s.store.Save(prog); err != nil {
			httpError(w, http.StatusInternalServerError, "save progress: "+err.Error())
			return
		}
		resp["explanation"] = meta.Explanation
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prog, err := s.store.Load()
	if err != nil {
		httpError(w, http.StatusInternalServerError, "load progress: "+err.Error())
		return
	}
	playable := s.reg.Playable()
	solved := 0
	for _, c := range playable {
		if lp, ok := prog.Levels[c.Meta().ID]; ok && lp.Solved {
			solved++
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"solved":   solved,
		"playable": len(playable),
		"total":    len(s.reg.Curriculum()),
		"store":    s.store.Location(),
	})
}

func (s *Server) handleReset(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.store.Reset(); err != nil {
		httpError(w, http.StatusInternalServerError, "reset: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ---- helpers --------------------------------------------------------------

func (s *Server) view(ch engine.Scenario, lp *storage.LevelProgress) levelView {
	m := ch.Meta()
	v := levelView{
		ID: m.ID, Number: m.Number, Title: m.Title, Track: m.Track, Category: m.Category,
		Difficulty: m.Difficulty, Scenario: m.Scenario, Objective: m.Objective,
		Kind: m.Kind, Placeholder: m.Placeholder, Tools: m.Tools,
		Solved: lp.Solved, HintsTotal: len(m.Hints), HintsUnlocked: lp.HintsUnlocked,
		Hints: m.Hints[:lp.HintsUnlocked], ExplanationUnlocked: lp.Explanation,
	}
	if lp.Explanation {
		exp := m.Explanation
		v.Explanation = &exp
	}
	return v
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func httpError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]any{"error": msg})
}

func readJSON(r *http.Request, v any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, 1<<20))
	return dec.Decode(v)
}
