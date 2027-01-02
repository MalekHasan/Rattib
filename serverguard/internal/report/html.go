package report

import (
	"fmt"
	"html/template"
	"io"
	"strings"

	"serverguard/internal/core"
)

type catStat struct {
	Name                              string
	Pass, Fail, Warn, Skip, Info, All int
	Pct                               float64
}

type htmlData struct {
	R         core.Report
	Plan      []core.Finding
	Cats      []catStat
	SevFails  []sevCount
	Generated string
	ScoreDeg  float64
	ScoreCol  template.CSS
}

type sevCount struct {
	Name  string
	N     int
	Class string
}

// HTML writes a self-contained, offline HTML report (no external assets).
func HTML(w io.Writer, rep core.Report) error {
	d := htmlData{R: rep, Plan: core.ActionPlan(rep.Findings), Generated: rep.StartedAt.Format("2006-01-02 15:04 MST")}
	d.ScoreDeg = rep.Summary.Score * 3.6
	switch {
	case rep.Summary.Score >= 80:
		d.ScoreCol = "var(--ok)"
	case rep.Summary.Score >= 60:
		d.ScoreCol = "var(--warn)"
	default:
		d.ScoreCol = "var(--bad)"
	}
	idx := map[string]int{}
	for _, f := range rep.Findings {
		i, ok := idx[f.Category]
		if !ok {
			i = len(d.Cats)
			idx[f.Category] = i
			d.Cats = append(d.Cats, catStat{Name: f.CategoryName})
		}
		c := &d.Cats[i]
		c.All++
		switch f.Status {
		case core.StatusPass:
			c.Pass++
		case core.StatusFail:
			c.Fail++
		case core.StatusWarn:
			c.Warn++
		case core.StatusInfo:
			c.Info++
		default:
			c.Skip++
		}
	}
	for i := range d.Cats {
		c := &d.Cats[i]
		if n := c.Pass + c.Fail + c.Warn; n > 0 {
			c.Pct = (float64(c.Pass) + float64(c.Warn)/2) / float64(n) * 100
		} else {
			c.Pct = -1
		}
	}
	for _, s := range []string{"CRITICAL", "HIGH", "MEDIUM", "LOW"} {
		d.SevFails = append(d.SevFails, sevCount{s, rep.Summary.FailedBySeverity[s], strings.ToLower(s)})
	}
	t := template.Must(template.New("r").Funcs(template.FuncMap{
		"lower": strings.ToLower,
		"sev":   func(s core.Severity) string { return strings.ToLower(s.String()) },
		"st":    func(s core.Status) string { return strings.ToLower(s.String()) },
		"pct":   func(f float64) string { return fmt.Sprintf("%.0f", f) },
		"f1":    func(f float64) string { return fmt.Sprintf("%.1f", f) },
		"inc":   func(i int) int { return i + 1 },
		"secs":  func(ms int64) string { return fmt.Sprintf("%.1fs", float64(ms)/1000) },
	}).Parse(htmlTpl))
	return t.Execute(w, d)
}

const htmlTpl = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ServerGuard {{if eq .R.Host.Platform "windows"}}Windows{{else}}Linux{{end}} report — {{.R.Host.Hostname}}</title>
<style>
:root{--bg:#f6f7f9;--card:#fff;--fg:#1c2330;--mut:#667085;--line:#e4e7ec;--ok:#12805c;--warn:#b54708;--bad:#c01048;--info:#175cd3;--crit:#9b0b2c;--code:#f2f4f7}
@media (prefers-color-scheme:dark){:root{--bg:#0f141b;--card:#161d27;--fg:#e6e9ef;--mut:#98a2b3;--line:#263142;--ok:#32d583;--warn:#fdb022;--bad:#f97066;--info:#53b1fd;--crit:#ff4d6d;--code:#0b1017}}
*{box-sizing:border-box}body{margin:0;font:14px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,Ubuntu,sans-serif;background:var(--bg);color:var(--fg)}
.wrap{max-width:1180px;margin:0 auto;padding:28px 20px 60px}
h1{font-size:22px;margin:0}h2{font-size:17px;margin:34px 0 12px}.mut{color:var(--mut)}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:18px}
.top{display:grid;grid-template-columns:auto 1fr;gap:22px;align-items:center}
.ring{width:150px;height:150px;border-radius:50%;background:conic-gradient({{.ScoreCol}} {{.ScoreDeg}}deg,var(--line) 0);display:grid;place-items:center}
.ring>div{width:118px;height:118px;border-radius:50%;background:var(--card);display:grid;place-items:center;text-align:center}
.score{font-size:30px;font-weight:700;line-height:1}.grade{font-size:13px;color:var(--mut)}
.meta{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:4px 18px;margin-top:10px}
.meta b{display:inline-block;min-width:64px;color:var(--mut);font-weight:500}
.verdict{display:inline-block;margin-top:12px;padding:6px 12px;border-radius:999px;font-weight:600}
.verdict.yes{background:color-mix(in srgb,var(--ok) 15%,transparent);color:var(--ok)}
.verdict.no{background:color-mix(in srgb,var(--bad) 15%,transparent);color:var(--bad)}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(130px,1fr));gap:12px;margin-top:16px}
.stat{padding:14px}.stat .n{font-size:24px;font-weight:700}.stat .l{color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:.04em}
.c-pass{color:var(--ok)}.c-fail{color:var(--bad)}.c-warn{color:var(--warn)}.c-info{color:var(--info)}.c-skip,.c-error{color:var(--mut)}
table{width:100%;border-collapse:collapse}th,td{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}th{font-size:12px;color:var(--mut);font-weight:600;text-transform:uppercase}
.bar{height:8px;background:var(--line);border-radius:8px;overflow:hidden;min-width:120px}.bar>i{display:block;height:100%;background:var(--ok)}
.chip{display:inline-block;padding:1px 8px;border-radius:6px;font-size:11px;font-weight:700;letter-spacing:.03em;white-space:nowrap}
.sev-critical{background:var(--crit);color:#fff}.sev-high{background:color-mix(in srgb,var(--bad) 18%,transparent);color:var(--bad)}
.sev-medium{background:color-mix(in srgb,var(--warn) 18%,transparent);color:var(--warn)}.sev-low{background:color-mix(in srgb,var(--info) 15%,transparent);color:var(--info)}.sev-info{background:var(--line);color:var(--mut)}
.st{font-weight:700;font-size:12px;min-width:44px;display:inline-block}
.plan{counter-reset:p}.item{border:1px solid var(--line);border-left:4px solid var(--line);border-radius:10px;padding:12px 14px;margin:10px 0;background:var(--card)}
.item.critical{border-left-color:var(--crit)}.item.high{border-left-color:var(--bad)}.item.medium{border-left-color:var(--warn)}.item.low{border-left-color:var(--info)}
.item h3{font-size:15px;margin:0 0 6px;display:flex;gap:8px;align-items:center;flex-wrap:wrap}.id{font-family:ui-monospace,Menlo,Consolas,monospace;color:var(--mut);font-size:12px}
pre{background:var(--code);border:1px solid var(--line);border-radius:8px;padding:10px 12px;overflow:auto;font:12.5px/1.45 ui-monospace,Menlo,Consolas,monospace;margin:8px 0 0;white-space:pre-wrap}
ul.det{margin:6px 0 0;padding-left:18px;color:var(--mut);font-size:13px}ul.det li{word-break:break-word}
.tools{display:flex;gap:8px;flex-wrap:wrap;align-items:center;margin:8px 0 12px}
.tools button{border:1px solid var(--line);background:var(--card);color:var(--fg);padding:6px 12px;border-radius:8px;cursor:pointer;font:inherit}
.tools button.on{background:var(--fg);color:var(--bg)}.tools input{flex:1;min-width:200px;padding:7px 10px;border-radius:8px;border:1px solid var(--line);background:var(--card);color:var(--fg);font:inherit}
details.f{border-bottom:1px solid var(--line);padding:8px 4px}details.f summary{cursor:pointer;list-style:none;display:grid;grid-template-columns:52px 82px 1fr auto;gap:10px;align-items:center}
details.f summary::-webkit-details-marker{display:none}details.f .body{padding:6px 0 4px 144px}details.f .why{font-size:13px}
.cat{font-size:12px;color:var(--mut);text-transform:uppercase;letter-spacing:.05em;margin:18px 0 4px;font-weight:600}
.foot{margin-top:40px;color:var(--mut);font-size:12px}
@media (max-width:720px){.top{grid-template-columns:1fr}details.f summary{grid-template-columns:48px 1fr}details.f summary .id,details.f summary .chip{display:none}details.f .body{padding-left:0}}
@media print{.tools{display:none}details.f{break-inside:avoid}details.f[open] summary{font-weight:600}body{background:#fff}}
</style>
</head>
<body><div class="wrap">
<div class="card top">
  <div class="ring"><div><div><div class="score">{{f1 .R.Summary.Score}}</div><div class="grade">score · grade <b>{{.R.Summary.Grade}}</b></div></div></div></div>
  <div>
    <h1>{{if eq .R.Host.Platform "windows"}}Windows Server{{else}}Linux{{end}} security audit — {{.R.Host.Hostname}}</h1>
    <div class="mut">ServerGuard {{.R.Version}} · CIS Benchmark / DISA STIG aligned · read-only audit</div>
    <div class="meta">
      <div><b>OS</b> {{.R.Host.OS.PrettyName}}</div><div><b>{{if eq .R.Host.Platform "windows"}}Build{{else}}Kernel{{end}}</b> {{.R.Host.Kernel}}</div>
      <div><b>Date</b> {{.Generated}}</div><div><b>{{if eq .R.Host.Platform "windows"}}Admin{{else}}As root{{end}}</b> {{if .R.Host.RunAsRoot}}yes{{else}}<span class="c-warn">no — partial audit</span>{{end}}</div>
      <div><b>Duration</b> {{secs .R.DurationMS}}</div>{{if .R.Host.InContainer}}<div><b>Note</b> container</div>{{end}}
    </div>
    {{if .R.Summary.BaselineMet}}<span class="verdict yes">✔ Meets enterprise baseline</span>{{else}}<span class="verdict no">✘ Does not meet enterprise baseline — {{.R.Summary.BaselineReason}}</span>{{end}}
  </div>
</div>

<div class="stats">
  <div class="card stat"><div class="n c-pass">{{.R.Summary.Passed}}</div><div class="l">Passed</div></div>
  <div class="card stat"><div class="n c-fail">{{.R.Summary.Failed}}</div><div class="l">Failed</div></div>
  <div class="card stat"><div class="n c-warn">{{.R.Summary.Warnings}}</div><div class="l">Warnings</div></div>
  <div class="card stat"><div class="n c-skip">{{.R.Summary.Skipped}}</div><div class="l">Skipped</div></div>
  {{range .SevFails}}<div class="card stat"><div class="n">{{.N}}</div><div class="l"><span class="chip sev-{{.Class}}">{{.Name}}</span> failures</div></div>{{end}}
</div>

<h2>By category</h2>
<div class="card" style="padding:4px 8px">
<table><tr><th>Category</th><th>Compliance</th><th>Pass</th><th>Fail</th><th>Warn</th><th>Skip/Info</th></tr>
{{range .Cats}}<tr><td>{{.Name}}</td><td>{{if ge .Pct 0.0}}<div class="bar"><i style="width:{{pct .Pct}}%"></i></div>{{else}}<span class="mut">n/a</span>{{end}}</td>
<td class="c-pass">{{.Pass}}</td><td class="c-fail">{{.Fail}}</td><td class="c-warn">{{.Warn}}</td><td class="mut">{{.Skip}}/{{.Info}}</td></tr>{{end}}
</table></div>

<h2>Action plan — {{len .Plan}} item(s), highest priority first</h2>
{{if not .Plan}}<div class="card c-pass">All evaluated controls are in place.</div>{{end}}
<div class="plan">
{{range $i, $f := .Plan}}<div class="item {{sev $f.Severity}}">
  <h3><span class="mut">{{inc $i}}.</span><span class="chip sev-{{sev $f.Severity}}">{{$f.Severity}}</span><span class="st c-{{st $f.Status}}">{{$f.Status}}</span><span class="id">{{$f.ID}}</span>{{$f.Title}}</h3>
  <div class="why">{{$f.Rationale}}</div>
  {{if $f.Details}}<ul class="det">{{range $f.Details}}<li>{{.}}</li>{{end}}</ul>{{end}}
  {{if $f.Remediation}}<pre>{{$f.Remediation}}</pre>{{end}}
</div>{{end}}
</div>

<h2>All checks</h2>
<div class="tools" id="tools">
  <button data-f="all" class="on">All</button><button data-f="fail">Failed</button><button data-f="warn">Warnings</button>
  <button data-f="pass">Passed</button><button data-f="skip">Skipped</button><button data-f="info">Info</button>
  <input id="q" type="search" placeholder="Search ID, title or detail…">
</div>
<div class="card" id="list">
{{$cat := ""}}{{range .R.Findings}}{{if ne .CategoryName $cat}}{{$cat = .CategoryName}}<div class="cat">{{.CategoryName}}</div>{{end}}
<details class="f" data-s="{{st .Status}}">
  <summary><span class="st c-{{st .Status}}">{{.Status}}</span><span class="id">{{.ID}}</span><span>{{.Title}}</span><span class="chip sev-{{sev .Severity}}">{{.Severity}}</span></summary>
  <div class="body"><div class="why">{{.Rationale}}</div>
  {{if .Details}}<ul class="det">{{range .Details}}<li>{{.}}</li>{{end}}</ul>{{end}}
  {{if and .Remediation (or (eq (st .Status) "fail") (eq (st .Status) "warn"))}}<pre>{{.Remediation}}</pre>{{end}}
  {{if .References}}<div class="mut" style="font-size:12px;margin-top:6px">{{range $i, $r := .References}}{{if $i}} · {{end}}{{$r}}{{end}}</div>{{end}}</div>
</details>{{end}}
</div>
<div class="foot">Generated by ServerGuard {{.R.Version}}. Score = weighted pass rate (critical 10, high 5, medium 3, low 1; warnings count half). The audit is read-only; review every remediation before applying it.</div>
</div>
<script>
(function(){var f="all",q=document.getElementById("q");
function apply(){var t=q.value.toLowerCase();document.querySelectorAll("details.f").forEach(function(d){
var ok=(f==="all"||d.dataset.s===f)&&(!t||d.textContent.toLowerCase().indexOf(t)>=0);d.style.display=ok?"":"none";});}
document.querySelectorAll("#tools button").forEach(function(b){b.onclick=function(){document.querySelectorAll("#tools button").forEach(function(x){x.classList.remove("on")});b.classList.add("on");f=b.dataset.f;apply();};});
q.oninput=apply;})();
</script>
</body></html>
`
