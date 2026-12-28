//! The one door through which a language model can remove anything.
//!
//! Whatever asks (an MCP client such as Claude Code, or `rattib --call`), the
//! request is put in front of the person at this computer, in a window of
//! Rattib's own. First it shows what removing each item would do (see
//! `impact`), with a tick box next to it and nothing ticked. Then, for what they
//! ticked, it says once more what is about to happen, in red when the files are
//! lost for good, and shows the button that confirms it. Only what they ticked
//! and then confirmed is removed. Closing the window, pressing "refuse", not
//! answering for five minutes, or having no screen to show it on all mean the
//! same thing: nothing is removed.
//!
//! The window is a separate run of this program (`rattib --approve`), talking
//! to the one that asked over a pipe. The model cannot reach into that: it can
//! start such a window itself, but an answer only counts in the process that
//! asked, for the request it asked about.
//!
//! There is deliberately no switch, flag or environment variable that skips
//! the question, in any build.

use crate::impact::Impact;
use serde_json::{json, Value};
use std::io::{Read, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::{Duration, Instant};

/// One thing that would be removed.
#[derive(Clone, Debug)]
#[cfg_attr(test, allow(dead_code))]
pub struct Item {
    /// what the caller knows it by (a path, or a clean-up id); comes back if approved
    pub id: String,
    /// shown large (a file name, the name of a cache)
    pub name: String,
    /// shown small under it (the folder it is in, what it is)
    pub detail: String,
    /// `name` is one of Rattib's own English labels ("Temporary files"), not a
    /// file's name: the window shows it in the person's language
    pub label: bool,
    /// what removing it would do: they read it before they can tick anything
    pub impact: Impact,
}

pub struct Request {
    /// who is asking, for the person to read ("Claude Code", "command line")
    pub who: String,
    /// true: deleted for good; false: moved to the Recycle Bin
    pub forever: bool,
    pub items: Vec<Item>,
}

/// How long the window waits for an answer.
pub const PATIENCE: Duration = Duration::from_secs(300);

/// Ask the person at this computer. Returns the ids they ticked and approved
/// (empty: they refused). `Err` means they could not be asked at all.
/// `waiting` is called about once a second while the window is open.
#[cfg_attr(test, allow(dead_code))]
pub fn ask(req: &Request, cancel: &AtomicBool, waiting: &dyn Fn()) -> Result<Vec<String>, String> {
    if req.items.is_empty() {
        return Ok(vec![]);
    }
    let exe = std::env::current_exe().map_err(|e| format!("Could not start the approval window: {e}"))?;
    let mut cmd = Command::new(exe);
    cmd.arg("--approve").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null());
    let mut child = cmd.spawn().map_err(|e| format!("Could not start the approval window: {e}"))?;
    let body = json!({
        "who": req.who,
        "forever": req.forever,
        "items": req.items.iter().map(|i| json!({"name": i.name, "detail": i.detail, "bytes": i.impact.bytes, "label": i.label, "impact": i.impact})).collect::<Vec<_>>(),
    });
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(body.to_string().as_bytes());
        // (dropping it closes the pipe: the window knows the request is complete)
    }
    let t0 = Instant::now();
    let mut ticked = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {}
            Err(e) => return Err(format!("Lost the approval window: {e}")),
        }
        if cancel.load(Relaxed) || t0.elapsed() > PATIENCE + Duration::from_secs(10) {
            let _ = child.kill();
            let _ = child.wait();
            return if cancel.load(Relaxed) { Err("cancelled".into()) } else { Ok(vec![]) };
        }
        if ticked.elapsed() >= Duration::from_secs(1) {
            ticked = Instant::now();
            waiting();
        }
        std::thread::sleep(Duration::from_millis(80));
    };
    let mut out = String::new();
    if let Some(mut o) = child.stdout.take() {
        let _ = o.read_to_string(&mut out);
    }
    if !status.success() {
        return Err("Could not show the approval window on this computer's screen, so nothing was removed. (Removing files needs the person at the computer to approve it there.)".into());
    }
    let answer: Value = serde_json::from_str(out.trim()).map_err(|_| "The approval window gave no answer, so nothing was removed.".to_string())?;
    // the window speaks of items by their position: nothing outside the request can come back
    let picked = answer["approved"].as_array().map(|a| a.as_slice()).unwrap_or(&[]);
    Ok(picked.iter().filter_map(|i| i.as_u64()).filter_map(|i| req.items.get(i as usize)).map(|i| i.id.clone()).collect())
}

/// One item, as the window gets it.
pub struct Row {
    pub name: String,
    pub detail: String,
    pub bytes: u64,
    /// the name is a label of ours
    pub label: bool,
    /// not there when an older copy of Rattib asks: a client can keep one running through an update
    pub impact: Option<Impact>,
}

/// What `rattib --approve` reads from its input.
pub struct Shown {
    pub who: String,
    pub forever: bool,
    pub items: Vec<Row>,
}

pub fn read_request() -> Option<Shown> {
    let mut text = String::new();
    std::io::stdin().read_to_string(&mut text).ok()?;
    parse(&text)
}

fn parse(text: &str) -> Option<Shown> {
    let v: Value = serde_json::from_str(text).ok()?;
    let items: Vec<Row> = v["items"]
        .as_array()?
        .iter()
        .map(|i| Row {
            name: i["name"].as_str().unwrap_or("").to_string(),
            detail: i["detail"].as_str().unwrap_or("").to_string(),
            bytes: i["bytes"].as_u64().unwrap_or(0),
            label: i["label"] == true,
            impact: i.get("impact").and_then(|x| serde_json::from_value(x.clone()).ok()),
        })
        .collect();
    (!items.is_empty()).then(|| Shown { who: v["who"].as_str().unwrap_or("").to_string(), forever: v["forever"] == true, items })
}

/// The window's answer: the positions the person ticked.
pub fn answer(picked: &[usize]) {
    let mut o = std::io::stdout().lock();
    let _ = writeln!(o, "{}", json!({"approved": picked}));
    let _ = o.flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_window_reads_new_and_old_requests() {
        let r = parse(r#"{"who":"Claude Code","forever":true,"items":[{"name":"a","detail":"/x","bytes":5,"label":false,"impact":{"folder":true,"files":7}}]}"#).unwrap();
        assert!(r.forever && r.who == "Claude Code");
        assert_eq!(r.items[0].impact, Some(Impact { folder: true, files: 7, ..Default::default() }));
        // from a copy of Rattib that was started before an update: shown all the same
        let r = parse(r#"{"who":"","forever":false,"items":[{"name":"a","detail":"/x","bytes":5,"label":false}]}"#).unwrap();
        assert_eq!((r.items.len(), r.items[0].bytes, r.items[0].impact.is_none()), (1, 5, true));
        assert!(parse(r#"{"items":[]}"#).is_none() && parse("").is_none());
    }
}
