package scenarios

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"github.com/bcode73/SamSec-libraries/samsec-lab/internal/engine"
	"github.com/bcode73/SamSec-libraries/samsec-lab/internal/webapp"
)

const authResetFlag = "FLAG{r3s3t_t0k3n_n0t_b0und}"

type resetUser struct {
	password string
	role     string
}

// authReset is an account portal with a "forgot password" flow. The reset link
// carries the username and a token. The token is random and unguessable, which
// looks safe, but the server never checks that the token was issued for the
// account being reset. Request a reset for your own account, then reuse that
// token to set the admin's password.
type authReset struct {
	meta   engine.Meta
	mux    *http.ServeMux
	mu     sync.Mutex
	users  map[string]*resetUser
	tokens map[string]bool // issued, still-valid reset tokens (not bound to a user)
}

func newAuthReset() engine.Scenario {
	s := &authReset{meta: engine.Meta{
		ID:         "auth-reset",
		Number:     2,
		Title:      "Account Takeover via Password Reset",
		Track:      TrackAuth,
		Category:   "Broken Reset Flow",
		Difficulty: "Intermediate",
		Kind:       engine.KindApp,
		Scenario: "Acme lets you reset a forgotten password. You enter a username, the system " +
			"issues a reset token, and the reset link carries that token along with the username. " +
			"The token is random, so you cannot guess the admin's. The flaw is that the server " +
			"only checks that the token is valid, not that it belongs to the account you are " +
			"resetting.",
		Objective: "Take over the admin account and sign in as admin. The admin account page " +
			"shows a FLAG{...} token. Capture it below.",
		Hints: []string{
			"Request a password reset for your own account (you). The reset page carries a valid " +
				"token in its form. Look at which fields that form actually trusts.",
			"The reset form sends a username and a token, and the server pairs whatever token is " +
				"valid with whatever username you send. Keep your valid token, change the username " +
				"to admin, set a new password, then log in as admin with it.",
		},
		Flag: authResetFlag,
		Explanation: engine.Explanation{
			Vulnerability: "The reset token is strong and random, but it is not bound to a user. " +
				"On submit the server checks only that the token is one it issued, then applies the " +
				"new password to whatever username the request names. So a token issued for your " +
				"account resets anyone's password, including the admin's.",
			Impact: "Any user can take over any account, including administrators, with no " +
				"password and no guessing. It is a full account-takeover primitive.",
			Remediation: "Bind the reset token to the exact account it was issued for, and look the " +
				"account up from the token server-side, never from a user-supplied username field. " +
				"Store a hash of a single-use token with the user id and an expiry, verify both " +
				"match on submit, and invalidate the token after one use.",
			Fix: engine.SecureFix{
				Python: `# The token maps to one user id, stored server-side. No username comes from the client.
def submit_reset(token: str, new_password: str):
    row = db.execute(
        "SELECT user_id, expires_at FROM reset_tokens WHERE token_hash = ?",
        (sha256(token),),
    ).fetchone()
    if row is None or row.expires_at < now():
        abort(400, "invalid or expired token")
    db.execute("UPDATE users SET pw_hash = ? WHERE id = ?",
               (hash_password(new_password), row.user_id))  # id from the token, not the request
    db.execute("DELETE FROM reset_tokens WHERE token_hash = ?", (sha256(token),))`,
				NodeJS: `// The token maps to one user id, stored server-side. No username comes from the client.
async function submitReset(token, newPassword) {
  const row = await db.get(
    "SELECT user_id, expires_at FROM reset_tokens WHERE token_hash = ?",
    [sha256(token)],
  );
  if (!row || row.expires_at < Date.now()) throw new Error("invalid or expired token");
  await db.run("UPDATE users SET pw_hash = ? WHERE id = ?",
               [await hash(newPassword), row.user_id]); // id from the token, not the request
  await db.run("DELETE FROM reset_tokens WHERE token_hash = ?", [sha256(token)]);
}`,
			},
		},
	}}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /", s.index)
	mux.HandleFunc("POST /login", s.login)
	mux.HandleFunc("GET /account", s.accountPage)
	mux.HandleFunc("GET /forgot", s.forgotForm)
	mux.HandleFunc("POST /forgot", s.forgot)
	mux.HandleFunc("GET /reset", s.resetForm)
	mux.HandleFunc("POST /reset", s.reset)
	mux.HandleFunc("GET /logout", s.logout)
	s.mux = mux
	s.Reset()
	return s
}

func (s *authReset) Meta() engine.Meta { return s.meta }

func (s *authReset) Handle(_ engine.Request, _ *engine.State) engine.Reply {
	return engine.Reply{Note: "This level is a live web app. Attack it in the frame above."}
}

func (s *authReset) Mount() http.Handler { return s.mux }

func (s *authReset) Reset() {
	s.mu.Lock()
	defer s.mu.Unlock()
	adminPw := make([]byte, 16)
	_, _ = rand.Read(adminPw)
	s.users = map[string]*resetUser{
		"you":   {password: "password123", role: "member"},
		"admin": {password: hex.EncodeToString(adminPw), role: "admin"},
	}
	s.tokens = map[string]bool{}
}

func (s *authReset) index(w http.ResponseWriter, r *http.Request) {
	s.loginPage(w, "")
}

func (s *authReset) loginPage(w http.ResponseWriter, errMsg string) {
	var b strings.Builder
	b.WriteString(`<div class="card"><h1>Sign in</h1>`)
	if errMsg != "" {
		fmt.Fprintf(&b, `<p class="err">%s</p>`, webapp.Esc(errMsg))
	}
	b.WriteString(`<form method="post" action="login">
  <label for="u">Username</label><input id="u" name="username" type="text" autocomplete="off" value="you">
  <label for="p">Password</label><input id="p" name="password" type="password" autocomplete="off">
  <div class="row"><button type="submit">Sign in</button>
  <a class="btn ghost" href="forgot">Forgot password?</a></div>
</form></div>
<div class="card"><h2>Demo account</h2><p class="muted">You already have an account: <code>you</code> / <code>password123</code>. The admin password is not something you know.</p></div>`)
	webapp.Page(w, "Sign in", b.String())
}

func (s *authReset) login(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	u := strings.TrimSpace(r.FormValue("username"))
	p := r.FormValue("password")
	s.mu.Lock()
	user, ok := s.users[u]
	valid := ok && user.password == p
	s.mu.Unlock()
	if !valid {
		s.loginPage(w, "Invalid username or password.")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "acct", Value: u, Path: "/"})
	webapp.Redirect(w, r, webapp.Base(s.meta.ID)+"account")
}

func (s *authReset) accountPage(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie("acct")
	if err != nil || c.Value == "" {
		webapp.Redirect(w, r, webapp.Base(s.meta.ID))
		return
	}
	s.mu.Lock()
	user, ok := s.users[c.Value]
	s.mu.Unlock()

	var b strings.Builder
	fmt.Fprintf(&b, `<div class="card"><h1>Welcome, %s</h1>`, webapp.Esc(c.Value))
	if ok {
		fmt.Fprintf(&b, `<p class="meta">role: %s</p>`, webapp.Esc(user.role))
		if user.role == "admin" {
			b.WriteString(`<h2>Admin service token</h2>`)
			fmt.Fprintf(&b, `<span class="flag">%s</span>`, webapp.Esc(authResetFlag))
		} else {
			b.WriteString(`<p class="muted">Members do not have a service token. Only admins do.</p>`)
		}
	}
	b.WriteString(`<div class="row"><a class="btn ghost" href="logout">Sign out</a></div></div>`)
	webapp.Page(w, "Account", b.String())
}

func (s *authReset) forgotForm(w http.ResponseWriter, r *http.Request) {
	webapp.Page(w, "Forgot password", `
<div class="card"><h1>Forgot password</h1>
<p class="muted">Enter your username and we will issue a reset link.</p>
<form method="post" action="forgot">
  <label for="u">Username</label><input id="u" name="username" type="text" autocomplete="off" value="you">
  <div class="row"><button type="submit">Send reset link</button>
  <a class="btn ghost" href=".">Back to sign in</a></div>
</form></div>`)
}

func (s *authReset) forgot(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	u := strings.TrimSpace(r.FormValue("username"))
	tokBytes := make([]byte, 16)
	_, _ = rand.Read(tokBytes)
	token := hex.EncodeToString(tokBytes)

	s.mu.Lock()
	s.tokens[token] = true // issued, but never tied to u
	s.mu.Unlock()

	link := webapp.Base(s.meta.ID) + "reset?user=" + u + "&token=" + token
	var b strings.Builder
	b.WriteString(`<div class="card"><h1>Reset link issued</h1>`)
	b.WriteString(`<p class="muted">We cannot send email in the lab, so here is the link we would have emailed to the address on file:</p>`)
	fmt.Fprintf(&b, `<div class="log">%s</div>`, webapp.Esc(link))
	fmt.Fprintf(&b, `<div class="row"><a class="btn" href="%s">Open the reset page</a></div></div>`, webapp.Esc(link))
	webapp.Page(w, "Reset link", b.String())
}

func (s *authReset) resetForm(w http.ResponseWriter, r *http.Request) {
	user := r.URL.Query().Get("user")
	token := r.URL.Query().Get("token")
	var b strings.Builder
	b.WriteString(`<div class="card"><h1>Set a new password</h1>`)
	b.WriteString(`<form method="post" action="reset">`)
	b.WriteString(`<label for="u">Account</label>`)
	fmt.Fprintf(&b, `<input id="u" name="user" type="text" value="%s">`, webapp.Esc(user))
	b.WriteString(`<label for="tk">Reset token</label>`)
	fmt.Fprintf(&b, `<input id="tk" name="token" type="text" value="%s">`, webapp.Esc(token))
	b.WriteString(`<label for="np">New password</label><input id="np" name="password" type="text" autocomplete="off">`)
	b.WriteString(`<div class="row"><button type="submit">Set password</button></div></form></div>`)
	webapp.Page(w, "Reset password", b.String())
}

func (s *authReset) reset(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	user := strings.TrimSpace(r.FormValue("user"))
	token := strings.TrimSpace(r.FormValue("token"))
	newPw := r.FormValue("password")

	s.mu.Lock()
	tokenOK := s.tokens[token] // VULN: only checks the token is valid, not whose it is
	u, userOK := s.users[user]
	if tokenOK && userOK && newPw != "" {
		u.password = newPw
		delete(s.tokens, token)
	}
	s.mu.Unlock()

	var b strings.Builder
	b.WriteString(`<div class="card"><h1>Password reset</h1>`)
	switch {
	case !tokenOK:
		b.WriteString(`<p class="err">That reset token is not valid or has already been used.</p>`)
	case !userOK:
		b.WriteString(`<p class="err">No such account.</p>`)
	case newPw == "":
		b.WriteString(`<p class="err">Choose a new password.</p>`)
	default:
		fmt.Fprintf(&b, `<p class="ok">Password updated for %s. You can sign in with it now.</p>`, webapp.Esc(user))
	}
	b.WriteString(`<div class="row"><a class="btn ghost" href=".">Back to sign in</a></div></div>`)
	webapp.Page(w, "Password reset", b.String())
}

func (s *authReset) logout(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: "acct", Value: "", Path: "/", MaxAge: -1})
	webapp.Redirect(w, r, webapp.Base(s.meta.ID))
}
