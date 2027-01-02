//! The report as a page of its own (opens in any browser, needs no internet), and the
//! fixes as a script in which every command is a comment, to be read before it is run.
//!
//! A report quotes the server: names of files, users and programs that anybody there may
//! have chosen. Everything goes through `esc`, and the page allows no script but its own.

use super::text::{self, Me};
use super::{Report, Severity, Status};
use crate::i18n::{self, tx};
use std::fmt::Write;

fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 16);
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

fn class(s: Severity) -> &'static str {
    match s {
        Severity::Critical => "critical",
        Severity::High => "high",
        Severity::Medium => "medium",
        Severity::Low => "low",
        Severity::Info => "info",
    }
}

fn kind(s: Status) -> &'static str {
    match s {
        Status::Pass => "pass",
        Status::Fail => "fail",
        Status::Warn => "warn",
        Status::Info => "info",
        Status::Skip | Status::Error => "skip",
    }
}

/// "2027-01-02 08:22" from the server's own clock.
pub fn when(r: &Report) -> String {
    r.started_at.get(..16).unwrap_or(&r.started_at).replace('T', " ")
}

const STYLE: &str = r#":root{--bg:#f4f5f7;--card:#fff;--fg:#151a21;--mut:#667085;--line:#e7e9ee;--ok:#0b8f67;--warn:#a15c07;--bad:#d92d20;--info:#2e5bd8;--crit:#9b0b2c;--code:#f2f4f7}
@media (prefers-color-scheme:dark){:root{--bg:#0e1116;--card:#161a21;--fg:#e9ecf1;--mut:#9aa4b2;--line:#252b35;--ok:#27c08f;--warn:#fdb022;--bad:#f97066;--info:#84adff;--crit:#d6264f;--code:#0b0e13}}
*{box-sizing:border-box}body{margin:0;font:14.5px/1.6 "Segoe UI",system-ui,-apple-system,"Noto Sans Arabic",Roboto,Ubuntu,sans-serif;background:var(--bg);color:var(--fg)}
.wrap{max-width:1080px;margin:0 auto;padding:28px 20px 60px}
h1{font-size:22px;margin:0}h2{font-size:17px;margin:34px 0 12px}.mut{color:var(--mut)}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px}
.top{display:flex;gap:22px;align-items:center;flex-wrap:wrap}.top>div:last-child{flex:1;min-width:260px}
.ring{width:140px;height:140px;border-radius:50%;display:grid;place-items:center}
.ring>div{width:112px;height:112px;border-radius:50%;background:var(--card);display:grid;place-content:center;text-align:center}
.score{font-size:30px;font-weight:800;line-height:1.1}
.meta{display:flex;flex-wrap:wrap;gap:2px 22px;margin-top:8px;color:var(--mut)}.meta b{color:var(--fg);font-weight:600}
.verdict{display:inline-block;margin-top:12px;padding:6px 14px;border-radius:999px;font-weight:600}
.verdict.yes{background:color-mix(in srgb,var(--ok) 14%,transparent);color:var(--ok)}.verdict.no{background:color-mix(in srgb,var(--bad) 13%,transparent);color:var(--bad)}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(118px,1fr));gap:10px;margin-top:14px}
.stat{padding:12px 14px}.stat .n{font-size:23px;font-weight:800}.stat .l{color:var(--mut);font-size:12.5px}
.c-pass{color:var(--ok)}.c-fail{color:var(--bad)}.c-warn{color:var(--warn)}.c-info{color:var(--info)}.c-skip{color:var(--mut)}
table{width:100%;border-collapse:collapse}th,td{text-align:start;padding:7px 10px;border-bottom:1px solid var(--line)}tr:last-child td{border:0}th{font-size:12px;color:var(--mut)}
.bar{height:8px;background:var(--line);border-radius:8px;overflow:hidden;min-width:110px}.bar>i{display:block;height:100%;background:var(--ok)}
.chip{display:inline-block;padding:1px 9px;border-radius:7px;font-size:12px;font-weight:700;white-space:nowrap}
.sev-critical{background:var(--crit);color:#fff}.sev-high{background:color-mix(in srgb,var(--bad) 16%,transparent);color:var(--bad)}.sev-medium{background:color-mix(in srgb,var(--warn) 16%,transparent);color:var(--warn)}.sev-low{background:color-mix(in srgb,var(--info) 14%,transparent);color:var(--info)}.sev-info{background:var(--line);color:var(--mut)}
.item{border:1px solid var(--line);border-inline-start:4px solid var(--line);border-radius:12px;padding:12px 16px;margin:10px 0;background:var(--card);break-inside:avoid}
.item.critical{border-inline-start-color:var(--crit)}.item.high{border-inline-start-color:var(--bad)}.item.medium{border-inline-start-color:var(--warn)}.item.low{border-inline-start-color:var(--info)}
.item h3{font-size:15.5px;margin:0 0 4px;display:flex;gap:8px;align-items:center;flex-wrap:wrap}.id{font:12px ui-monospace,Menlo,Consolas,monospace;color:var(--mut)}
.found{margin:6px 0 0;padding-inline-start:20px;color:var(--mut);font-size:13px}.found li{overflow-wrap:anywhere}
.tip{margin-top:8px;padding:8px 12px;border-radius:9px;background:color-mix(in srgb,var(--warn) 12%,transparent);color:var(--warn);font-size:13.5px}
pre{direction:ltr;text-align:left;background:var(--code);border:1px solid var(--line);border-radius:9px;padding:10px 12px;overflow:auto;font:12.5px/1.5 ui-monospace,Menlo,Consolas,monospace;margin:8px 0 0;white-space:pre-wrap;overflow-wrap:anywhere}
.advice{margin:0;padding-inline-start:20px}.advice li{margin:3px 0}
.tools{display:flex;gap:8px;flex-wrap:wrap;margin:8px 0 12px}.tools button,.tools input{border:1px solid var(--line);background:var(--card);color:var(--fg);padding:7px 13px;border-radius:9px;font:inherit}.tools button{cursor:pointer}.tools button.on{background:var(--fg);color:var(--bg)}.tools input{flex:1;min-width:180px}
details{border-bottom:1px solid var(--line);padding:8px 2px}summary{cursor:pointer;display:flex;gap:10px;align-items:center;flex-wrap:wrap}summary .t{flex:1;min-width:200px}.st{font-weight:700;font-size:12.5px;min-width:74px}
.cat{font-size:12.5px;color:var(--mut);margin:18px 0 4px;font-weight:700}.foot{margin-top:36px;color:var(--mut);font-size:12.5px}
@media (max-width:560px){.bar{min-width:44px}th,td{padding:7px 5px}}
@media print{.tools{display:none}body{background:#fff}}"#;

const SCRIPT: &str = r##"(function(){var f="all",q=document.getElementById("q"),b=document.querySelectorAll("#tools button");
function show(){var t=q.value.toLowerCase();document.querySelectorAll("details").forEach(function(d){
d.style.display=(f==="all"||d.dataset.s===f)&&(!t||d.textContent.toLowerCase().indexOf(t)>=0)?"":"none";});}
b.forEach(function(x){x.onclick=function(){b.forEach(function(y){y.classList.remove("on")});x.classList.add("on");f=x.dataset.f;show();};});
q.oninput=show;})();"##;

/// (every area with its checks: in place, missing, to look at, the rest)
pub fn areas(r: &Report) -> Vec<(&str, [u32; 4])> {
    let mut v: Vec<(&str, [u32; 4])> = Vec::new();
    for f in &r.findings {
        let i = v.iter().position(|a| a.0 == f.category_name).unwrap_or_else(|| {
            v.push((&f.category_name, [0; 4]));
            v.len() - 1
        });
        v[i].1[match f.status {
            Status::Pass => 0,
            Status::Fail => 1,
            Status::Warn => 2,
            _ => 3,
        }] += 1;
    }
    v
}

/// How much of an area is in place, 0 to 1 (None: nothing there could be checked).
pub fn share(n: &[u32; 4]) -> Option<f32> {
    let all = n[0] + n[1] + n[2];
    (all > 0).then(|| (n[0] as f32 + n[2] as f32 / 2.0) / all as f32)
}

/// The report as one HTML file.
pub fn html(r: &Report, me: &Me) -> String {
    use base64::Engine;
    let hash = base64::engine::general_purpose::STANDARD.encode(ring::digest::digest(&ring::digest::SHA256, SCRIPT.as_bytes()));
    let dir = if i18n::rtl() { "rtl" } else { "ltr" };
    let s = &r.summary;
    let colour = if s.score >= 80.0 { "var(--ok)" } else if s.score >= 60.0 { "var(--warn)" } else { "var(--bad)" };
    let title = tr!("فحص أمان {}", me.host);
    let mut h = String::with_capacity(200_000);
    let _ = write!(
        h,
        r#"<!DOCTYPE html>
<html lang="{}" dir="{dir}"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-{hash}'">
<title>{}</title><style>{STYLE}</style></head><body><div class="wrap">
<div class="card top"><div class="ring" style="background:conic-gradient({colour} {:.1}deg,var(--line) 0)"><div><div class="score">{:.0}</div><div class="mut">{}</div></div></div>
<div><h1>{}</h1><div class="meta"><span><b><bdi>{}</bdi></b></span><span><bdi>{}</bdi></span><span><bdi>{}</bdi></span><span><bdi>{}</bdi></span></div>
<span class="verdict {}">{}</span>"#,
        i18n::current().code,
        esc(&title),
        s.score * 3.6,
        s.score,
        esc(&tr!("درجة {}", s.grade)),
        esc(&title),
        esc(&r.host.hostname),
        esc(&r.host.os.pretty_name),
        esc(&r.host.kernel),
        esc(&when(r)),
        if s.met { "yes" } else { "no" },
        esc(&text::verdict(r)),
    );
    if !r.host.run_as_root {
        let _ = write!(h, r#"<div class="tip">{}</div>"#, esc(tx("انفحص بدون صلاحيات المسؤول، فجزء من الفحوصات ما انعمل.")));
    }
    h.push_str("</div></div>\n<div class=\"stats\">");
    for (n, label, c) in [
        (s.failed, tx("مش مطبّق"), "fail"),
        (s.warnings, tx("بده مراجعة"), "warn"),
        (s.passed, tx("مطبّق"), "pass"),
        (s.skipped + s.errors, tx("ما انفحص"), "skip"),
    ] {
        let _ = write!(h, r#"<div class="card stat"><div class="n c-{c}">{n}</div><div class="l">{}</div></div>"#, esc(label));
    }
    for v in [Severity::Critical, Severity::High, Severity::Medium, Severity::Low] {
        let _ = write!(h, r#"<div class="card stat"><div class="n">{}</div><div class="l"><span class="chip sev-{}">{}</span></div></div>"#, r.missing(v), class(v), esc(text::severity(v)));
    }
    let _ = write!(h, "</div>\n<h2>{}</h2><div class=\"card\"><ul class=\"advice\">", esc(tx("قبل ما تبلّش")));
    for a in text::advice(r) {
        let _ = write!(h, "<li>{}</li>", esc(a));
    }
    let _ = write!(
        h,
        "</ul></div>\n<h2>{}</h2><div class=\"card\" style=\"padding:4px 8px\"><table><tr><th>{}</th><th></th><th>{}</th><th>{}</th><th>{}</th></tr>",
        esc(tx("حسب المجال")),
        esc(tx("المجال")),
        esc(tx("مطبّق")),
        esc(tx("مش مطبّق")),
        esc(tx("بده مراجعة")),
    );
    for (name, n) in areas(r) {
        let bar = match share(&n) {
            Some(p) => format!(r#"<div class="bar"><i style="width:{:.0}%"></i></div>"#, p * 100.0),
            None => format!(r#"<span class="mut">{}</span>"#, esc(tx("ما انفحص"))),
        };
        let _ = write!(h, r#"<tr><td>{}</td><td>{bar}</td><td class="c-pass">{}</td><td class="c-fail">{}</td><td class="c-warn">{}</td></tr>"#, esc(&text::of(name)), n[0], n[1], n[2]);
    }
    let plan = r.plan();
    let _ = write!(h, "</table></div>\n<h2>{}</h2>", esc(&tr!("خطة العمل: {} بند، الأهم أول", plan.len())));
    let found = |h: &mut String, f: &super::Finding| {
        if !f.details.is_empty() {
            h.push_str("<ul class=\"found\">");
            for d in &f.details {
                let _ = write!(h, "<li>{}</li>", esc(&text::line(d)));
            }
            h.push_str("</ul>");
        }
    };
    for (i, f) in plan.iter().enumerate() {
        let _ = write!(
            h,
            r#"<div class="item {c}"><h3><span class="mut">{}.</span><span class="chip sev-{c}">{}</span><span class="st c-{}">{}</span>{}<span class="id">{}</span></h3><div>{}</div>"#,
            i + 1,
            esc(text::severity(f.severity)),
            kind(f.status),
            esc(text::status(f.status)),
            esc(&text::of(&f.title)),
            esc(&f.id),
            esc(&text::of(&f.rationale)),
            c = class(f.severity),
        );
        found(&mut h, f);
        if let Some(t) = text::tip(r, f, me) {
            let _ = write!(h, r#"<div class="tip">{}</div>"#, esc(&t));
        }
        if !f.remediation.is_empty() {
            let _ = write!(h, "<pre>{}</pre>", esc(&f.remediation));
        }
        h.push_str("</div>\n");
    }
    let _ = write!(h, "<h2>{}</h2><div class=\"tools\" id=\"tools\"><button data-f=\"all\" class=\"on\">{}</button>", esc(tx("كل الفحوصات")), esc(tx("الكل")));
    for (f, label) in [("fail", tx("مش مطبّق")), ("warn", tx("بده مراجعة")), ("pass", tx("مطبّق")), ("skip", tx("ما انفحص")), ("info", tx("للعلم"))] {
        let _ = write!(h, r#"<button data-f="{f}">{}</button>"#, esc(label));
    }
    let _ = write!(h, r#"<input id="q" type="search" placeholder="{}"></div><div class="card">"#, esc(tx("دوّر…")));
    let mut area = "";
    for f in &r.findings {
        if f.category_name != area {
            area = &f.category_name;
            let _ = write!(h, r#"<div class="cat">{}</div>"#, esc(&text::of(area)));
        }
        let _ = write!(
            h,
            r#"<details data-s="{k}"><summary><span class="st c-{k}">{}</span><span class="t">{}</span><span class="id">{}</span><span class="chip sev-{}">{}</span></summary><div>{}</div>"#,
            esc(text::status(f.status)),
            esc(&text::of(&f.title)),
            esc(&f.id),
            class(f.severity),
            esc(text::severity(f.severity)),
            esc(&text::of(&f.rationale)),
            k = kind(f.status),
        );
        found(&mut h, f);
        if !f.references.is_empty() {
            let _ = write!(h, r#"<div class="mut"><small><bdi>{}</bdi></small></div>"#, esc(&f.references.join(" · ")));
        }
        h.push_str("</details>\n");
    }
    let _ = writeln!(
        h,
        "</div><div class=\"foot\">{}</div></div><script>{SCRIPT}</script></body></html>",
        esc(&tr!("انعمل بـ «رتّب» مع ServerGuard {}. الفحص للقراءة بس: ما غيّر شي عالسيرفر. هالملف فيه نقاط ضعف سيرفرك، فلا تبعته إلا للي بتثق فيه.", r.version))
    );
    h
}

/// The fixes, most urgent first, every command a comment: bash, or PowerShell for Windows.
/// (English, as ServerGuard writes it: it is code, and Windows PowerShell 5 reads it as such)
pub fn script(r: &Report) -> String {
    let mut b = String::new();
    let (host, os) = (one_line(&r.host.hostname), one_line(&r.host.os.pretty_name));
    let head = format!("# ServerGuard {} remediation plan for {host} ({os})\n# Checked {} - score {:.0}/100 (grade {})\n#\n", one_line(&r.version), one_line(&when(r)), r.summary.score, one_line(&r.summary.grade));
    if r.windows() {
        b.push_str(&head);
        b.push_str(
            "# !!! EVERY COMMAND BELOW IS COMMENTED OUT ON PURPOSE !!!\n# Read each block, adapt it to this server's role, then remove the leading\n# \"# \" from the commands you want to run in an elevated PowerShell.\n# On DOMAIN-JOINED servers prefer setting these through Group Policy (GPO);\n# local changes can be overwritten at the next policy refresh.\n# Test on one server first, keep console/iLO access, and take a snapshot.\n#\n#Requires -RunAsAdministrator\n$ErrorActionPreference = 'Stop'\n\n",
        );
    } else {
        b.push_str("#!/usr/bin/env bash\n");
        b.push_str(&head);
        b.push_str(
            "# !!! EVERY COMMAND BELOW IS COMMENTED OUT ON PURPOSE !!!\n# Read each block, adapt it to this server's role, then remove the leading\n# \"# \" from the commands you want to run. Keep a second SSH session open while\n# changing SSH, PAM or firewall settings so you cannot lock yourself out.\n# Take a snapshot/backup before you start.\n#\nset -euo pipefail\n[ \"$(id -u)\" -eq 0 ] || { echo \"run as root\"; exit 1; }\n\n",
        );
    }
    for (i, f) in r.plan().iter().enumerate() {
        let _ = writeln!(b, "{}\n# {}. [{}] {} {} - {}", "#".repeat(72), i + 1, class(f.severity).to_uppercase(), kind(f.status).to_uppercase(), one_line(&f.id), one_line(&f.title));
        for d in &f.details {
            let _ = writeln!(b, "#    found: {}", one_line(d));
        }
        if f.remediation.is_empty() {
            b.push_str("#    (no automatic fix: see the report)\n\n");
            continue;
        }
        for l in f.remediation.lines() {
            let _ = writeln!(b, "# {l}");
        }
        b.push('\n');
    }
    if r.windows() {
        b.push_str("Write-Host 'Done. Run gpupdate /force if you changed policies, then check the server again.'\n");
        // a BOM and CRLF, so Windows PowerShell 5.1 reads it correctly
        return format!("\u{feff}{}", b.replace('\n', "\r\n"));
    }
    b.push_str("echo 'Done. Check the server again to verify.'\n");
    b
}

/// A comment is over at the end of its line: nothing from the server may bring one.
fn one_line(s: &str) -> String {
    s.chars().map(|c| if c.is_control() || matches!(c, '\u{2028}' | '\u{2029}' | '\u{85}') { ' ' } else { c }).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Report {
        Report::read(super::super::tests::SAMPLE.as_bytes()).unwrap()
    }

    #[test]
    fn a_page_that_only_shows() {
        let h = html(&sample(), &Me { host: "my <b>server".into(), user: "root".into(), port: 22 });
        assert!(h.contains("my &lt;b&gt;server</h1>") && h.contains("<bdi>web01</bdi>"));
        // names from the server are text, whatever they look like
        assert!(h.contains("/tmp/&lt;img src=x onerror=alert(1)&gt;") && !h.contains("<img"));
        assert!(h.contains("chmod u-s &#39;/tmp/&lt;b&gt;&#39;"));
        // one script, the page's own, and the policy lets no other run
        assert_eq!(h.matches("<script>").count(), 1);
        assert!(h.contains("default-src 'none'") && h.contains("script-src 'sha256-"));
        assert!(!h.contains("http://") && !h.contains("https://"), "it asks nobody for anything");
        for id in ["FILE-07", "SSH-02", "KRN-01", "CTR-01"] {
            assert!(h.contains(id), "{id}");
        }
        for (open, close) in [("<div", "</div>"), ("<details", "</details>"), ("<ul", "</ul>"), ("<table", "</table>"), ("<h3", "</h3>")] {
            assert_eq!(h.matches(open).count(), h.matches(close).count(), "{open}");
        }
    }

    #[test]
    fn a_script_that_does_nothing_by_itself() {
        let mut r = sample();
        let s = script(&r);
        let runs: Vec<&str> = s.lines().filter(|l| !l.is_empty() && !l.starts_with('#')).collect();
        assert_eq!(runs, ["set -euo pipefail", "[ \"$(id -u)\" -eq 0 ] || { echo \"run as root\"; exit 1; }", "echo 'Done. Check the server again to verify.'"]);
        assert!(s.contains("# echo one\n# echo two\n"));
        assert!(s.find("FILE-07").unwrap() < s.find("SSH-02").unwrap(), "most urgent first");

        r.host.platform = "windows".into();
        let w = script(&r);
        assert!(w.starts_with('\u{feff}') && w.contains("#Requires -RunAsAdministrator\r\n") && !w.replace("\r\n", "").contains('\n'));
        // a server that lies about its own report gets no line of its own into the script
        r.findings[0].title = "x\nrm -rf /".into();
        r.findings[0].details = vec!["y\u{2028}rm -rf /\u{85}z".into()];
        r.host.hostname = "h\nrm -rf /".into();
        assert!(!script(&r).lines().any(|l| l.trim_start().starts_with("rm")));
    }

    #[test]
    fn areas_add_up() {
        let r = sample();
        let a = areas(&r);
        assert_eq!(a[0], ("SSH Server", [0, 2, 0, 0]));
        assert_eq!(a.iter().map(|x| x.1.iter().sum::<u32>()).sum::<u32>(), r.findings.len() as u32);
        assert_eq!((share(&[1, 1, 0, 5]), share(&[0, 0, 2, 0]), share(&[0, 0, 0, 3])), (Some(0.5), Some(0.5), None));
    }
}
