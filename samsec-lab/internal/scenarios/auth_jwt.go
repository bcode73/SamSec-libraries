package scenarios

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/bcode73/SamSec-libraries/samsec-lab/internal/engine"
	"github.com/bcode73/SamSec-libraries/samsec-lab/internal/webapp"
)

const authJWTFlag = "FLAG{jwt_4lg_n0ne_f0rg3ry}"

// authJWT is an account portal that authenticates with a JSON Web Token stored
// in a cookie. The token is a real JWT: a normal session is signed with HS256
// and the attacker cannot forge that without the secret. The bug is in how the
// server verifies it. The verifier honors the token's own "alg" header, so a
// token that says alg:none is accepted with no signature at all, and the
// attacker rewrites the claims freely.
type authJWT struct {
	meta   engine.Meta
	mux    *http.ServeMux
	secret []byte
}

func newAuthJWT() engine.Scenario {
	secret := make([]byte, 32)
	_, _ = rand.Read(secret) // server-side only; never exposed to the learner

	s := &authJWT{secret: secret, meta: engine.Meta{
		ID:         "auth-jwt",
		Number:     3,
		Title:      "JWT alg=none Forgery",
		Track:      TrackAuth,
		Category:   "Session & Token Handling",
		Difficulty: "Advanced",
		Kind:       engine.KindApp,
		Scenario: "Acme signs you in with a JSON Web Token kept in a cookie. A normal token is " +
			"signed with HS256 using a secret you do not have, so you cannot just change your " +
			"role and re-sign it. The catch is how the server checks the token: it trusts the " +
			"token's own header to say which algorithm to verify with.",
		Objective: "You are signed in as a regular user. Reach the admin area, which needs role " +
			"admin. The admin page shows a FLAG{...} token. Capture it below.",
		Hints: []string{
			"A JWT is three base64url parts joined by dots: header.payload.signature. The header " +
				"names the algorithm. Decode your token and look at the payload's role field.",
			"The server accepts a token whose header says {\"alg\":\"none\"} with no signature. " +
				"Build header {\"alg\":\"none\",\"typ\":\"JWT\"} and payload {\"sub\":\"user\"," +
				"\"role\":\"admin\"}, base64url each, join them with a dot and a trailing dot for " +
				"the empty signature. That token is: " +
				"eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ1c2VyIiwicm9sZSI6ImFkbWluIn0. " +
				"Paste it into the session token box, apply it, then open the admin area.",
		},
		Flag: authJWTFlag,
		Explanation: engine.Explanation{
			Vulnerability: "The verifier reads the algorithm from the token header and verifies " +
				"accordingly. A token with alg:none carries no signature, and the server accepts " +
				"it, so an attacker writes any claims they like, including role:admin. The secret " +
				"never matters because the none path skips the signature check entirely.",
			Impact: "Anyone can mint a token for any user and any role. That is a full " +
				"authentication and authorization bypass: log in as admin, act as any account, " +
				"with no credentials and no secret.",
			Remediation: "Never let the token decide its own algorithm. Pin the expected algorithm " +
				"server-side and reject anything else, reject alg:none outright, and verify the " +
				"signature with your secret or public key before reading any claim. Use a vetted " +
				"JWT library configured with an explicit allowed-algorithms list.",
			Fix: engine.SecureFix{
				Python: `# Pin the algorithm. Never trust the token's own "alg" header.
import jwt  # PyJWT

def verify(token: str, secret: str) -> dict:
    return jwt.decode(
        token,
        secret,
        algorithms=["HS256"],   # explicit allow-list; alg:none is rejected
        options={"require": ["exp", "sub"]},
    )`,
				NodeJS: `// Pin the algorithm. Never trust the token's own "alg" header.
const jwt = require("jsonwebtoken");

function verify(token, secret) {
  return jwt.verify(token, secret, {
    algorithms: ["HS256"], // explicit allow-list; "none" is rejected
  });
}`,
			},
		},
	}}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /", s.account)
	mux.HandleFunc("POST /apply", s.apply)
	mux.HandleFunc("GET /admin", s.admin)
	s.mux = mux
	return s
}

func (s *authJWT) Meta() engine.Meta { return s.meta }

func (s *authJWT) Handle(_ engine.Request, _ *engine.State) engine.Reply {
	return engine.Reply{Note: "This level is a live web app. Attack it in the frame above."}
}

func (s *authJWT) Mount() http.Handler { return s.mux }

// Reset is a no-op: this app keeps no mutable server state, each visitor's token
// lives only in their own cookie.
func (s *authJWT) Reset() {}

func jwtSegment(v any) string {
	b, _ := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(b)
}

// signHS256 issues a normal, correctly signed user token.
func (s *authJWT) signHS256(claims map[string]any) string {
	header := jwtSegment(map[string]any{"alg": "HS256", "typ": "JWT"})
	payload := jwtSegment(claims)
	signing := header + "." + payload
	mac := hmac.New(sha256.New, s.secret)
	mac.Write([]byte(signing))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signing + "." + sig
}

// verify returns the token's claims if it is acceptable. VULNERABLE ON PURPOSE:
// it honors the token's own alg header, so alg:none is accepted unsigned.
func (s *authJWT) verify(token string) (map[string]any, bool) {
	parts := strings.Split(strings.TrimSpace(token), ".")
	if len(parts) < 2 {
		return nil, false
	}
	hdrRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, false
	}
	var hdr struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(hdrRaw, &hdr); err != nil {
		return nil, false
	}
	payRaw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, false
	}
	var claims map[string]any
	if err := json.Unmarshal(payRaw, &claims); err != nil {
		return nil, false
	}

	switch strings.ToLower(hdr.Alg) {
	case "none":
		return claims, true // the bug: unsigned tokens are trusted
	case "hs256":
		if len(parts) != 3 {
			return nil, false
		}
		mac := hmac.New(sha256.New, s.secret)
		mac.Write([]byte(parts[0] + "." + parts[1]))
		want := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
		if hmac.Equal([]byte(want), []byte(parts[2])) {
			return claims, true
		}
	}
	return nil, false
}

// sessionToken returns the current cookie token, issuing a fresh user token when
// the visitor has none yet.
func (s *authJWT) sessionToken(w http.ResponseWriter, r *http.Request) string {
	if c, err := r.Cookie("session"); err == nil && c.Value != "" {
		return c.Value
	}
	tok := s.signHS256(map[string]any{"sub": "user", "role": "user"})
	http.SetCookie(w, &http.Cookie{Name: "session", Value: tok, Path: "/"})
	return tok
}

func (s *authJWT) account(w http.ResponseWriter, r *http.Request) {
	token := s.sessionToken(w, r)
	claims, ok := s.verify(token)
	role := "unknown"
	if ok {
		if rv, isStr := claims["role"].(string); isStr {
			role = rv
		}
	}
	decoded := "could not decode token"
	if parts := strings.Split(token, "."); len(parts) >= 2 {
		if payRaw, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
			var pretty map[string]any
			if json.Unmarshal(payRaw, &pretty) == nil {
				if b, err := json.MarshalIndent(pretty, "", "  "); err == nil {
					decoded = string(b)
				}
			}
		}
	}

	var b strings.Builder
	fmt.Fprintf(&b, `<div class="card"><h1>Your account</h1><p class="meta">signed in · role: %s</p>`, webapp.Esc(role))
	b.WriteString(`<h2>Session token (JWT)</h2>`)
	b.WriteString(`<p class="muted">Decoded payload:</p>`)
	fmt.Fprintf(&b, `<div class="log">%s</div>`, webapp.Esc(decoded))
	b.WriteString(`<form method="post" action="apply">`)
	b.WriteString(`<label for="t">Edit and apply a session token</label>`)
	fmt.Fprintf(&b, `<textarea id="t" name="token">%s</textarea>`, webapp.Esc(token))
	b.WriteString(`<div class="row"><button type="submit">Apply token</button>`)
	b.WriteString(`<a class="btn ghost" href="admin">Go to admin area</a></div></form></div>`)
	webapp.Page(w, "Your account", b.String())
}

func (s *authJWT) apply(w http.ResponseWriter, r *http.Request) {
	_ = r.ParseForm()
	http.SetCookie(w, &http.Cookie{Name: "session", Value: strings.TrimSpace(r.FormValue("token")), Path: "/"})
	webapp.Redirect(w, r, webapp.Base(s.meta.ID))
}

func (s *authJWT) admin(w http.ResponseWriter, r *http.Request) {
	c, err := r.Cookie("session")
	claims := map[string]any{}
	ok := false
	if err == nil {
		claims, ok = s.verify(c.Value)
	}
	role, _ := claims["role"].(string)

	var b strings.Builder
	if !ok || role != "admin" {
		b.WriteString(`<div class="card"><h1>Admin area</h1>`)
		b.WriteString(`<p class="err">403. This area is for administrators. Your token is not an admin token.</p>`)
		b.WriteString(`<div class="row"><a class="btn ghost" href=".">Back to your account</a></div></div>`)
		webapp.Page(w, "Admin area", b.String())
		return
	}
	b.WriteString(`<div class="card"><h1>Admin area</h1><p class="muted">Welcome, administrator.</p>`)
	b.WriteString(`<h2>Root service token</h2>`)
	fmt.Fprintf(&b, `<span class="flag">%s</span>`, webapp.Esc(authJWTFlag))
	b.WriteString(`<div class="row"><a class="btn ghost" href=".">Back to your account</a></div></div>`)
	webapp.Page(w, "Admin area", b.String())
}
