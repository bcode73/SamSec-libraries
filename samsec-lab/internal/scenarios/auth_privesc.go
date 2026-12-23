package scenarios

import (
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/bcode73/SamSec-libraries/samsec-lab/internal/engine"
	"github.com/bcode73/SamSec-libraries/samsec-lab/internal/webapp"
)

const authPrivescFlag = "FLAG{m4ss_4ss1gn_r0le_4dm1n}"

type privescUser struct {
	password string
	role     string
}

// authPrivesc is a signup form. The backend binds every field in the request
// body straight onto the new user record, including a role field the form never
// shows. Send role=admin during registration and the account is created as an
// administrator. This is classic mass assignment / over-posting.
type authPrivesc struct {
	meta  engine.Meta
	mux   *http.ServeMux
	mu    sync.Mutex
	users map[string]*privescUser
}

func newAuthPrivesc() engine.Scenario {
	s := &authPrivesc{meta: engine.Meta{
		ID:         "auth-privesc",
		Number:     1,
		Title:      "Mass Assignment: Become Admin",
		Track:      TrackAuth,
		Category:   "Broken Access Control",
		Difficulty: "Beginner",
		Kind:       engine.KindApp,
		Scenario: "Acme lets anyone sign up for a member account. The form asks for a username and " +
			"a password. Behind it, the server takes every field you submit and copies it onto the " +
			"new account record, including fields the form never shows you.",
		Objective: "Create an account that is an administrator, not a member. The account page " +
			"shows a FLAG{...} token to admins only. Capture it below.",
		Hints: []string{
			"New accounts default to the member role. Ask yourself where that role value comes from, " +
				"and whether the server would stop you from setting it yourself.",
			"The signup request binds any field you send. Use the extra-fields box to add a line " +
				"role=admin, then register. Your new account will be an admin.",
		},
		Flag: authPrivescFlag,
		Explanation: engine.Explanation{
			Vulnerability: "The registration handler binds the whole request body onto the user " +
				"object, so a role field in the request overrides the default. The form not showing " +
				"a role input is cosmetic; the server accepts whatever fields arrive, so a client can " +
				"set privileged attributes it was never meant to control.",
			Impact: "Any anonymous visitor can register directly as an administrator, gaining full " +
				"privileged access with no approval and no existing admin involved.",
			Remediation: "Never bind request bodies wholesale onto trusted records. Accept an explicit " +
				"allow-list of fields (username, password) and nothing else. Set role and other " +
				"security attributes server-side from policy, never from client input, and keep a " +
				"separate, audited path for granting admin.",
			Fix: engine.SecureFix{
				Python: `# Bind only the fields a user is allowed to set. Role is decided server-side.
def register(form):
    user = User(
        username=form["username"],   # explicit allow-list
        pw_hash=hash_password(form["password"]),
        role="member",               # fixed by policy, never from the request
    )
    db.add(user)`,
				NodeJS: `// Bind only the fields a user is allowed to set. Role is decided server-side.
function register(body) {
  const user = {
    username: body.username,          // explicit allow-list
    pwHash: hash(body.password),
    role: "member",                   // fixed by policy, never from the request
  };
  return db.users.insert(user);
}`,
			},
		},
	}}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /", s.form)
	mux.HandleFunc("POST /register", s.register)
	mux.HandleFunc("GET /account", s.accountPage)
	mux.HandleFunc("GET /logout", s.logout)
	s.mux = mux
	s.Reset()
	return s
}

func (s *authPrivesc) Meta() engine.Meta { return s.meta }

func (s *authPrivesc) Handle(_ engine.Request, _ *engine.State) engine.Reply {
	return engine.Reply{Note: "This level is a live web app. Attack it in the frame above."}
}

func (s *authPrivesc) Mount() http.Handler { return s.mux }

func (s *authPrivesc) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.users = map[string]*privescUser{}
}

func (s *authPrivesc) form(w http.ResponseWriter, r *http.Request) {
	webapp.Page(w, "Create your account", `
<div class="card"><h1>Create your account</h1>
<p class="muted">Join Acme. New accounts are created as members.</p>
<form method="post" action="register">
  <label for="u">Username</label><input id="u" name="username" type="text" autocomplete="off">
  <label for="p">Password</label><input id="p" name="password" type="password" autocomplete="off">
  <label for="x">Extra fields (one key=value per line)</label>
  <textarea id="x" name="extra" placeholder="e.g. displayName=Sam"></textarea>
  <div class="row"><button type="submit">Sign up</button></div>
</form></div>`)
}

func (s *authPrivesc) register(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	username := strings.TrimSpace(r.FormValue("username"))
	password := r.FormValue("password")

	// The bug: build the account from every field supplied, role included.
	fields := map[string]string{"role": "member"}
	for _, line := range strings.Split(r.FormValue("extra"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		fields[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}

	if username == "" || password == "" {
		webapp.Page(w, "Create your account", `<div class="card"><h1>Create your account</h1><p class="err">Username and password are required.</p><div class="row"><a class="btn ghost" href=".">Back</a></div></div>`)
		return
	}

	s.mu.Lock()
	_, exists := s.users[username]
	if !exists {
		s.users[username] = &privescUser{password: password, role: fields["role"]}
	}
	s.mu.Unlock()

	if exists {
		webapp.Page(w, "Create your account", `<div class="card"><h1>Create your account</h1><p class="err">That username is taken. Pick another.</p><div class="row"><a class="btn ghost" href=".">Back</a></div></div>`)
		return
	}

	http.SetCookie(w, &http.Cookie{Name: "acct", Value: username, Path: "/"})
	webapp.Redirect(w, r, webapp.Base(s.meta.ID)+"account")
}

func (s *authPrivesc) accountPage(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie("acct")
	if err != nil || c.Value == "" {
		webapp.Redirect(w, r, webapp.Base(s.meta.ID))
		return
	}
	s.mu.Lock()
	user, ok := s.users[c.Value]
	s.mu.Unlock()
	if !ok {
		webapp.Redirect(w, r, webapp.Base(s.meta.ID))
		return
	}

	var b strings.Builder
	fmt.Fprintf(&b, `<div class="card"><h1>Welcome, %s</h1><p class="meta">role: %s</p>`, webapp.Esc(c.Value), webapp.Esc(user.role))
	if user.role == "admin" {
		b.WriteString(`<h2>Admin console token</h2>`)
		fmt.Fprintf(&b, `<span class="flag">%s</span>`, webapp.Esc(authPrivescFlag))
	} else {
		b.WriteString(`<p class="muted">You are a member. Members cannot see the admin console token.</p>`)
	}
	b.WriteString(`<div class="row"><a class="btn ghost" href="logout">Sign out</a></div></div>`)
	webapp.Page(w, "Account", b.String())
}

func (s *authPrivesc) logout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: "acct", Value: "", Path: "/", MaxAge: -1})
	webapp.Redirect(w, r, webapp.Base(s.meta.ID))
}
