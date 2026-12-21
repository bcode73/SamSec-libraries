// Package webapp holds the shared chrome for samsec-lab's Web Application
// Security track: a small, generic "Acme Notes" look that every web target
// reuses so the levels feel like one product. The vulnerabilities themselves
// live in each scenario's handler, not here; this package only wraps a body in
// a consistent page and offers a couple of plain helpers.
//
// The apps built on top of this package are deliberately vulnerable. They are
// meant to be served to localhost for a single learner and attacked on
// purpose. Do not expose them on a shared network.
package webapp

import (
	"html"
	"net/http"
	"strings"
)

// Page writes a complete Acme Notes HTML document. body is raw HTML supplied by
// the calling handler. Where a handler wants user input rendered safely it must
// escape it with Esc first; where a level teaches an injection bug it passes
// the raw input on purpose.
func Page(w http.ResponseWriter, title, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// A tight CSP would blunt the XSS lesson, so these demo targets ship none.
	_, _ = w.Write([]byte(shell(title, body)))
}

// Esc HTML-escapes a string for safe interpolation into a Page body.
func Esc(s string) string { return html.EscapeString(s) }

// Base is the mount root for a scenario's app, e.g. "/apps/web-xss/". Handlers
// are served under this prefix with it stripped, so a server-issued redirect
// (whose Location Go resolves against the stripped path) must prepend it to
// land back inside the app rather than at the site root.
func Base(id string) string { return "/apps/" + id + "/" }

// Redirect sends a 303 to a root-absolute path. Pass Base(id)+"page" so the
// Location points inside the mounted app.
func Redirect(w http.ResponseWriter, r *http.Request, path string) {
	http.Redirect(w, r, path, http.StatusSeeOther)
}

func shell(title, body string) string {
	var b strings.Builder
	b.WriteString(`<!doctype html><html lang="en"><head><meta charset="utf-8">`)
	b.WriteString(`<meta name="viewport" content="width=device-width, initial-scale=1">`)
	b.WriteString("<title>")
	b.WriteString(Esc(title))
	b.WriteString(" · Acme Notes</title><style>")
	b.WriteString(css)
	b.WriteString("</style></head><body><header class=\"bar\"><div class=\"brand\">Acme <span>Notes</span></div>")
	b.WriteString("<div class=\"env\">internal demo</div></header><main class=\"wrap\">")
	b.WriteString(body)
	b.WriteString(`</main><footer class="foot">Acme Notes is a deliberately vulnerable training target. Localhost use only.</footer></body></html>`)
	return b.String()
}

const css = `
:root{color-scheme:light dark}
*{box-sizing:border-box}
body{margin:0;font:15px/1.55 ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
  color:#1f2328;background:#f4f5f7}
@media(prefers-color-scheme:dark){body{color:#e6e7ea;background:#15171b}}
.bar{display:flex;align-items:center;justify-content:space-between;gap:12px;
  padding:12px 20px;background:#1f6feb;color:#fff}
@media(prefers-color-scheme:dark){.bar{background:#1b4fb0}}
.brand{font-weight:700;letter-spacing:.2px;font-size:17px}
.brand span{font-weight:400;opacity:.85}
.env{font-size:12px;opacity:.85;border:1px solid rgba(255,255,255,.5);border-radius:999px;padding:2px 10px}
.wrap{max-width:720px;margin:0 auto;padding:22px 20px 40px}
.card{background:#fff;border:1px solid #e1e4e8;border-radius:10px;padding:16px 18px;margin:0 0 16px}
@media(prefers-color-scheme:dark){.card{background:#1d2026;border-color:#2b2f36}}
h1{font-size:20px;margin:.1em 0 .5em}
h2{font-size:15px;margin:0 0 10px;color:#57606a}
@media(prefers-color-scheme:dark){h2{color:#9aa4b2}}
label{display:block;font-size:13px;font-weight:600;margin:10px 0 4px}
input[type=text],input[type=password],textarea{width:100%;padding:9px 11px;border:1px solid #d0d7de;
  border-radius:8px;background:#fff;color:inherit;font:inherit}
@media(prefers-color-scheme:dark){input,textarea{background:#0f1115;border-color:#333842}}
textarea{min-height:74px;resize:vertical}
button,.btn{display:inline-block;margin-top:12px;padding:9px 16px;border:0;border-radius:8px;
  background:#1f6feb;color:#fff;font:inherit;font-weight:600;cursor:pointer;text-decoration:none}
button.ghost,.btn.ghost{background:transparent;color:#1f6feb;border:1px solid #1f6feb;font-weight:500}
.note{border:1px solid #e1e4e8;border-radius:8px;padding:12px 14px;margin:10px 0;background:#fff}
@media(prefers-color-scheme:dark){.note{background:#0f1115;border-color:#2b2f36}}
.note h3{margin:0 0 6px;font-size:15px}
.meta{font-size:12px;color:#8b949e;margin:0 0 4px}
.flag{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;background:#0b1020;color:#7ee787;
  padding:10px 12px;border-radius:8px;display:block;word-break:break-all}
.err{color:#cf222e;font-size:13px;margin:8px 0 0}
@media(prefers-color-scheme:dark){.err{color:#ff7b72}}
.ok{color:#1a7f37;font-size:13px}
.muted{color:#8b949e;font-size:13px}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
code{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:13px;
  background:#eef0f3;padding:1px 5px;border-radius:5px}
@media(prefers-color-scheme:dark){code{background:#262b33}}
a{color:#1f6feb}
.log{font-family:ui-monospace,SFMono-Regular,Menlo,monospace;font-size:12.5px;white-space:pre-wrap;
  word-break:break-all;background:#0b1020;color:#c9d1d9;padding:12px;border-radius:8px;min-height:46px}
.foot{max-width:720px;margin:0 auto;padding:0 20px 34px;color:#8b949e;font-size:12px}
`
