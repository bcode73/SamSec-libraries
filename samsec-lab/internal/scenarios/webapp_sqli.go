package scenarios

import (
	"database/sql"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/bcode73/SamSec-libraries/samsec-lab/internal/engine"
	"github.com/bcode73/SamSec-libraries/samsec-lab/internal/webapp"

	_ "modernc.org/sqlite"
)

const webSQLiFlag = "FLAG{sql1_l0gin_byp4ss_un10n}"

// webSQLi is the Acme Notes "staff portal" login, backed by a real SQLite
// database. The login query is built by string concatenation, so the username
// and password fields are injectable for real: there is no simulation in the
// query path, the driver runs whatever SQL the input produces.
type webSQLi struct {
	meta engine.Meta
	mux  *http.ServeMux
	mu   sync.Mutex
	db   *sql.DB
}

func newWebSQLi() engine.Scenario {
	s := &webSQLi{meta: engine.Meta{
		ID:         "web-sqli",
		Number:     2,
		Title:      "SQL Injection: Login Bypass",
		Track:      TrackWeb,
		Category:   "Injection",
		Difficulty: "Intermediate",
		Kind:       engine.KindApp,
		Scenario: "Acme Notes has a staff portal. The login runs a single SQL query that " +
			"glues your username and password straight into the statement as text. No " +
			"prepared statement, no escaping. The database is a real SQLite file, so whatever " +
			"you type becomes part of the query the engine executes.",
		Objective: "Log in to the staff portal as the admin without knowing the password, then " +
			"read the admin dashboard. The admin's secret is a FLAG{...} token. Capture it below.",
		Hints: []string{
			"Your input is dropped straight into a SQL string wrapped in single quotes. Try a " +
				"single quote in the username and read the echoed query on the error page to see " +
				"the statement you are shaping.",
			"Close the string and comment out the rest of the line. A username of admin'-- logs " +
				"you in as admin and ignores the password. ' OR 1=1 -- works the same way.",
		},
		Flag: webSQLiFlag,
		Explanation: engine.Explanation{
			Vulnerability: "The login builds its SQL by concatenating raw input: \"...WHERE " +
				"username = '\" + user + \"' AND password = '\" + pass + \"'\". A username of " +
				"admin'-- closes the string, matches the admin row, and comments out the " +
				"password check. ' OR 1=1 -- returns the first row for the same reason. The " +
				"input is treated as code, not data.",
			Impact: "An attacker logs in as any user, including admin, with no credentials. The " +
				"same hole extends to UNION queries that read arbitrary tables, so it is a full " +
				"database read, not just a login bypass.",
			Remediation: "Use parameterized queries (bound placeholders) for every value, so the " +
				"driver sends SQL and data separately and input can never change the query's " +
				"structure. Store password hashes, not plaintext, and verify them in application " +
				"code. Return a generic \"invalid credentials\" message without leaking SQL errors.",
			Fix: engine.SecureFix{
				Python: `# Parameterized query: input is data, never SQL.
import sqlite3, hmac

def login(db: sqlite3.Connection, username: str, password: str):
    row = db.execute(
        "SELECT id, role, pw_hash FROM users WHERE username = ?",
        (username,),  # bound parameter, cannot alter the query
    ).fetchone()
    if row is None:
        return None
    user_id, role, pw_hash = row
    if not hmac.compare_digest(pw_hash, hash_password(password)):
        return None
    return {"id": user_id, "role": role}`,
				NodeJS: `// Parameterized query: input is data, never SQL.
async function login(db, username, password) {
  const row = await db.get(
    "SELECT id, role, pw_hash FROM users WHERE username = ?",
    [username], // bound parameter, cannot alter the query
  );
  if (!row) return null;
  const ok = await verifyHash(password, row.pw_hash);
  return ok ? { id: row.id, role: row.role } : null;
}`,
			},
		},
	}}

	db, err := sql.Open("sqlite", ":memory:")
	if err != nil {
		panic("web-sqli: open sqlite: " + err.Error())
	}
	// Keep one connection so the in-memory schema and rows persist.
	db.SetMaxOpenConns(1)
	db.SetMaxIdleConns(1)
	db.SetConnMaxLifetime(0)
	db.SetConnMaxIdleTime(0)
	s.db = db
	s.seed()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /", s.index)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("GET /dashboard", s.dashboard)
	mux.HandleFunc("GET /logout", s.logout)
	s.mux = mux
	return s
}

func (s *webSQLi) Meta() engine.Meta { return s.meta }

func (s *webSQLi) Handle(_ engine.Request, _ *engine.State) engine.Reply {
	return engine.Reply{Note: "This level is a live web app. Attack it in the frame above."}
}

func (s *webSQLi) Mount() http.Handler { return s.mux }

// Reset restores the seeded users, wiping any state the learner changed.
func (s *webSQLi) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seed()
}

// seed (re)creates the users table. admin is inserted first so that both
// admin'-- and ' OR 1=1 -- land on the admin row.
func (s *webSQLi) seed() {
	stmts := []string{
		`DROP TABLE IF EXISTS users;`,
		`CREATE TABLE users (id INTEGER PRIMARY KEY, username TEXT, password TEXT, role TEXT, secret TEXT);`,
		`INSERT INTO users (username,password,role,secret) VALUES ('admin','` + adminPortalPassword + `','admin','` + webSQLiFlag + `');`,
		`INSERT INTO users (username,password,role,secret) VALUES ('alice','autumn2019','staff','Reminder: renew the TLS cert in March.');`,
		`INSERT INTO users (username,password,role,secret) VALUES ('ben','letmein','staff','Lunch order spreadsheet is in the shared drive.');`,
	}
	for _, q := range stmts {
		if _, err := s.db.Exec(q); err != nil {
			panic("web-sqli seed: " + err.Error())
		}
	}
}

// adminPortalPassword is a strong password the learner is not expected to find;
// the point is to get in without it.
const adminPortalPassword = "pZ9!q2Lx@7mWv#Ks"

func (s *webSQLi) index(w http.ResponseWriter, r *http.Request) {
	webapp.Page(w, "Staff portal", `
<div class="card">
  <h1>Staff portal</h1>
  <p class="muted">Sign in with your Acme Notes staff account.</p>
  <form method="post" action="login">
    <label for="u">Username</label>
    <input id="u" name="username" type="text" autocomplete="off" autofocus>
    <label for="p">Password</label>
    <input id="p" name="password" type="password" autocomplete="off">
    <div class="row"><button type="submit">Sign in</button></div>
  </form>
</div>
<div class="card">
  <h2>Having trouble?</h2>
  <p class="muted">Staff accounts are provisioned by IT. Admins can see the service token on their dashboard.</p>
</div>`)
}

func (s *webSQLi) login(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	user := r.FormValue("username")
	pass := r.FormValue("password")

	// VULNERABLE ON PURPOSE: user and pass are concatenated into the SQL text.
	query := "SELECT username, role FROM users WHERE username = '" + user + "' AND password = '" + pass + "'"

	s.mu.Lock()
	row := s.db.QueryRow(query)
	var uname, role string
	err := row.Scan(&uname, &role)
	s.mu.Unlock()

	if err == sql.ErrNoRows {
		s.loginError(w, "Invalid username or password.", query, "")
		return
	}
	if err != nil {
		// Verbose SQL errors are part of the vulnerability: they help an
		// attacker shape UNION-based injection.
		s.loginError(w, "Login failed.", query, err.Error())
		return
	}

	http.SetCookie(w, &http.Cookie{Name: "acme_portal", Value: uname, Path: "/"})
	webapp.Redirect(w, r, webapp.Base(s.meta.ID)+"dashboard")
}

func (s *webSQLi) loginError(w http.ResponseWriter, msg, query, dberr string) {
	var b strings.Builder
	fmt.Fprintf(&b, `<div class="card"><h1>Staff portal</h1><p class="err">%s</p>`, webapp.Esc(msg))
	fmt.Fprintf(&b, `<p class="muted">Query executed:</p><div class="log">%s</div>`, webapp.Esc(query))
	if dberr != "" {
		fmt.Fprintf(&b, `<p class="muted">Database error:</p><div class="log">%s</div>`, webapp.Esc(dberr))
	}
	b.WriteString(`<div class="row"><a class="btn ghost" href=".">Back to sign in</a></div></div>`)
	webapp.Page(w, "Staff portal", b.String())
}

func (s *webSQLi) dashboard(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie("acme_portal")
	if err != nil || c.Value == "" {
		webapp.Redirect(w, r, webapp.Base(s.meta.ID))
		return
	}

	// Safe, parameterized lookup for the logged-in user's record. The injection
	// already happened at login; this just renders who you became.
	s.mu.Lock()
	row := s.db.QueryRow("SELECT role, secret FROM users WHERE username = ?", c.Value)
	var role, secret string
	err = row.Scan(&role, &secret)
	s.mu.Unlock()

	var b strings.Builder
	fmt.Fprintf(&b, `<div class="card"><h1>Welcome, %s</h1>`, webapp.Esc(c.Value))
	if err != nil {
		b.WriteString(`<p class="muted">Signed in, but we could not load your profile.</p>`)
	} else {
		fmt.Fprintf(&b, `<p class="meta">role: %s</p>`, webapp.Esc(role))
		if role == "admin" {
			b.WriteString(`<h2>Service token</h2>`)
			fmt.Fprintf(&b, `<span class="flag">%s</span>`, webapp.Esc(secret))
			b.WriteString(`<p class="muted">Keep this secret. It authenticates the portal to the Acme Notes API.</p>`)
		} else {
			b.WriteString(`<h2>Your private note</h2>`)
			fmt.Fprintf(&b, `<div class="note">%s</div>`, webapp.Esc(secret))
			b.WriteString(`<p class="muted">Only admins can see the service token.</p>`)
		}
	}
	b.WriteString(`<div class="row"><a class="btn ghost" href="logout">Sign out</a></div></div>`)
	webapp.Page(w, "Dashboard", b.String())
}

func (s *webSQLi) logout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: "acme_portal", Value: "", Path: "/", MaxAge: -1})
	webapp.Redirect(w, r, webapp.Base(s.meta.ID))
}
