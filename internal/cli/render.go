package cli

import (
	"html/template"
	"strings"
)

var reportTmpl = template.Must(template.New("report").Funcs(template.FuncMap{
	"sevClass": func(s severity) string { return strings.ToLower(s.String()) },
	"sevLabel": func(s severity) string { return s.String() },
}).Parse(reportHTML))

type reportView struct {
	*report
	Mark      template.HTML
	Navy      string
	Teal      string
	Site      string
	Counts    map[string]int
	DateStr   string
	GradeDesc string
}

func renderReport(r *report) string {
	counts := map[string]int{}
	for _, f := range r.Findings {
		counts[f.Severity.String()]++
	}
	v := reportView{
		report:    r,
		Mark:      template.HTML(markSVG),
		Navy:      brandNavy,
		Teal:      brandTeal,
		Site:      brandSite,
		Counts:    counts,
		DateStr:   r.Generated.Format("02 Jan 2006, 15:04 MST"),
		GradeDesc: gradeDesc(r.Grade),
	}
	var sb strings.Builder
	_ = reportTmpl.Execute(&sb, v)
	return sb.String()
}

func gradeDesc(g string) string {
	switch g {
	case "A":
		return "Strong external posture"
	case "B":
		return "Good, with a few gaps to close"
	case "C":
		return "Moderate exposure, worth addressing soon"
	case "D":
		return "Significant exposure"
	default:
		return "Critical exposure, act now"
	}
}

const reportHTML = `<!DOCTYPE html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>SamSec Report: {{.Domain}}</title>
<style>
:root{--navy:{{.Navy}};--teal:{{.Teal}};--bg:#f4f6f8;--card:#fff;--line:#e2e8ee;--muted:#5b6b78}
*{box-sizing:border-box}
body{margin:0;font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:var(--navy);background:var(--bg)}
.wrap{max-width:900px;margin:0 auto;padding:32px}
header{display:flex;align-items:center;gap:14px;padding-bottom:20px;border-bottom:2px solid var(--navy)}
header svg{width:44px;height:auto}
.brand{font-weight:800;letter-spacing:.14em;font-size:20px}
.brand span{color:var(--teal)}
.tag{margin-left:auto;color:var(--muted);font-size:13px;text-align:right}
.hero{display:flex;gap:24px;align-items:center;background:var(--card);border:1px solid var(--line);border-radius:14px;padding:28px;margin:24px 0}
.grade{width:120px;height:120px;border-radius:16px;display:flex;align-items:center;justify-content:center;font-size:62px;font-weight:800;color:#fff;flex:none}
.g-A{background:#1f9d6b}.g-B{background:#4a9d4a}.g-C{background:#c99a28}.g-D{background:#d9772e}.g-F{background:#c7443b}
.hero h1{margin:0 0 4px;font-size:22px}
.hero .sub{color:var(--muted);margin:0 0 10px}
.score{font-size:14px;color:var(--muted)}
.score b{color:var(--navy);font-size:17px}
.stats{display:flex;gap:10px;flex-wrap:wrap;margin:18px 0 6px}
.stat{flex:1;min-width:120px;background:var(--card);border:1px solid var(--line);border-radius:10px;padding:14px;text-align:center}
.stat .n{font-size:26px;font-weight:800}
.stat .l{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.06em}
.critical .n{color:#c7443b}.high .n{color:#d9772e}.medium .n{color:#c99a28}.low .n{color:#4a7a9d}
h2{font-size:15px;text-transform:uppercase;letter-spacing:.08em;color:var(--muted);margin:30px 0 12px}
.find{background:var(--card);border:1px solid var(--line);border-left-width:5px;border-radius:10px;padding:16px 18px;margin-bottom:12px}
.find.critical{border-left-color:#c7443b}.find.high{border-left-color:#d9772e}
.find.medium{border-left-color:#c99a28}.find.low{border-left-color:#4a7a9d}.find.info{border-left-color:#9aa7b2}
.find .row{display:flex;align-items:center;gap:10px}
.pill{font-size:11px;font-weight:700;text-transform:uppercase;letter-spacing:.05em;padding:3px 9px;border-radius:999px;color:#fff}
.pill.critical{background:#c7443b}.pill.high{background:#d9772e}.pill.medium{background:#c99a28}.pill.low{background:#4a7a9d}.pill.info{background:#9aa7b2}
.find h3{margin:0;font-size:16px;flex:1}
.find .target{font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px;color:var(--teal)}
.find p{margin:8px 0 0;color:#2c3a45}
.find .fix{margin-top:8px;font-size:14px}
.find .fix b{color:var(--teal)}
.clean{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:22px;text-align:center;color:var(--muted)}
.subs{columns:2;font-family:ui-monospace,Menlo,Consolas,monospace;font-size:13px;color:#2c3a45;background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px 20px}
table.assets{width:100%;border-collapse:collapse;background:var(--card);border:1px solid var(--line);border-radius:10px;overflow:hidden;font-size:13px}
table.assets th{text-align:left;background:#eef2f5;color:var(--muted);text-transform:uppercase;letter-spacing:.05em;font-size:11px;padding:10px 14px}
table.assets td{padding:10px 14px;border-top:1px solid var(--line);vertical-align:top}
table.assets td.mono{font-family:ui-monospace,Menlo,Consolas,monospace;color:var(--teal)}
footer{margin-top:40px;padding:22px;background:var(--navy);border-radius:14px;color:#cdd9e1;text-align:center}
footer .cta{color:#fff;font-weight:700;font-size:17px}
footer .cta span{color:var(--teal)}
footer a{color:var(--teal);text-decoration:none;font-weight:700}
footer small{display:block;margin-top:10px;color:#7d8b96}
@media print{body{background:#fff}.wrap{max-width:none}}
</style></head>
<body><div class="wrap">
<header>
  {{.Mark}}
  <div class="brand">SAM<span>SEC</span></div>
  <div class="tag">External Posture Report<br>{{.DateStr}}</div>
</header>

<div class="hero">
  <div class="grade g-{{.Grade}}">{{.Grade}}</div>
  <div>
    <h1>{{.Domain}}</h1>
    <p class="sub">{{.GradeDesc}}</p>
    <p class="score">Security score <b>{{.Score}}/100</b> &nbsp;&middot;&nbsp; {{len .Findings}} findings &nbsp;&middot;&nbsp; {{len .Subs}} subdomains discovered</p>
  </div>
</div>

<div class="stats">
  <div class="stat critical"><div class="n">{{index .Counts "Critical"}}</div><div class="l">Critical</div></div>
  <div class="stat high"><div class="n">{{index .Counts "High"}}</div><div class="l">High</div></div>
  <div class="stat medium"><div class="n">{{index .Counts "Medium"}}</div><div class="l">Medium</div></div>
  <div class="stat low"><div class="n">{{index .Counts "Low"}}</div><div class="l">Low</div></div>
</div>

<h2>Findings</h2>
{{if .Findings}}
{{range .Findings}}
<div class="find {{sevClass .Severity}}">
  <div class="row">
    <span class="pill {{sevClass .Severity}}">{{sevLabel .Severity}}</span>
    <h3>{{.Title}}</h3>
    <span class="target">{{.Target}}</span>
  </div>
  <p>{{.Detail}}</p>
  <div class="fix"><b>Fix:</b> {{.Fix}}</div>
</div>
{{end}}
{{else}}
<div class="clean">No issues were found in this external assessment.</div>
{{end}}

{{if .Assets}}
<h2>Live hosts and technology ({{len .Assets}})</h2>
<table class="assets">
  <thead><tr><th>Host</th><th>Status</th><th>Server</th><th>Technology</th></tr></thead>
  <tbody>
  {{range .Assets}}
    <tr>
      <td class="mono">{{.URL}}</td>
      <td>{{.Status}}</td>
      <td>{{.Server}}</td>
      <td>{{range $i, $t := .Tech}}{{if $i}}, {{end}}{{$t.Name}}{{if $t.Version}} {{$t.Version}}{{end}}{{end}}</td>
    </tr>
  {{end}}
  </tbody>
</table>
{{end}}

{{if .Subs}}
<h2>Discovered subdomains ({{len .Subs}})</h2>
<div class="subs">{{range .Subs}}{{.}}<br>{{end}}</div>
{{end}}

<footer>
  <div class="cta">This report is a single snapshot. SAM<span>SEC</span> Cloud watches continuously.</div>
  <div>New exposures show up every day. Get an alert the moment your attack surface changes at <a href="https://{{.Site}}">{{.Site}}</a></div>
  <small>Generated by SamSec. For authorized assessments only.</small>
</footer>
</div></body></html>`
