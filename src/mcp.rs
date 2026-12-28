//! Rattib as a tool for language models.
//!
//! ```text
//! rattib --mcp                      Model Context Protocol server on stdin/stdout
//!                                   (Claude Code, Claude Desktop, Cursor, VS Code, …)
//! rattib --tools [openai|anthropic|mcp]
//!                                   the same tools as JSON, for function calling
//! rattib --call <tool> [name=value … | json | -]
//!                                   run one tool, print its result as JSON
//! ```
//!
//! All three are the same thin layer over the app's own engine (`route` in
//! main.rs): the saved index answers "where is that file" and "what is eating
//! the disk" in milliseconds, without walking the disk again.
//!
//! Nothing here removes anything unless the user switched "allow changes" on
//! in the app (`ai_changes` in settings.json) or started us with
//! `--allow-changes`. Even then there are only two such tools: moving named
//! paths to the Recycle Bin, and emptying the well-known caches.
//!
//! The MCP side speaks both eras of the protocol: the stateless revision
//! (2026-07-28: every request carries its version in `_meta`, `server/discover`)
//! and the older `initialize` handshake.

use crate::impact::Impact;
use crate::index::Index;
use crate::{junk, platform, sysmon, App, Res};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

const MODERN: &[&str] = &["2026-07-28"];
const LEGACY: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
const META_CAPS: &str = "io.modelcontextprotocol/clientCapabilities";
const META_SERVER: &str = "io.modelcontextprotocol/serverInfo";
const META_CLIENT: &str = "io.modelcontextprotocol/clientInfo";

const MB: f64 = 1048576.0;

const INSTRUCTIONS: &str = "Rattib knows every file and folder on this computer from a saved scan, so questions about files, \
disk space and clean-up are answered in milliseconds without walking the disk. Start with `status`: it shows the drives and \
when the last scan ran; call `rescan` if there is no scan yet or it is old. `search_files` matches file and folder names, \
not what is inside files. Every result gives full paths (pass them back as `under` or `path`) and sizes as text plus exact \
bytes. You cannot remove anything by yourself. `move_to_trash` and `clean_up` exist only while the user has \"Let the AI make \
changes\" switched on in Rattib (`status` says whether it is), and each call opens a Rattib window on the user's own screen. It \
shows what removing each item would do, with a tick box next to it, none ticked; then, for what the user ticked, it says once \
more what is about to happen (with a red warning when the files are lost for good) and asks them to confirm. Only what they \
tick and confirm there is removed, and the result tells you which items those were. So first tell the user what you are going \
to ask for, what goes with it, whether it can be restored and how much space it frees, then call the tool once and wait. If \
they refuse or leave items unticked, accept it: do not ask again unless they tell you to.";

const NO_INDEX: &str = "There is no scan of this computer yet. Call `rescan` first (a whole disk usually takes under a minute), \
or ask the user to open Rattib and press Scan.";

const CHANGES_OFF: &str = "Changes are switched off, so nothing was removed. The user can allow them in the Rattib app: \
\"Connect to AI\" page -> \"Let the AI make changes\". Until then, show the user the paths and let them delete the files themselves.";

const NOT_APPROVED: &str = "The user was shown the list on their screen and did not approve it, so nothing was removed. \
Tell them so, and do not ask again unless they tell you to.";

const NO_BIN: &str = "there is no Recycle Bin for it (a USB stick, a network folder, a bin that is switched off or too small), so it \
would be lost for good: the user can delete it themselves in Rattib";

/// After a refusal, a model that asks again straight away gets no window.
const COOL_DOWN: Duration = Duration::from_secs(10);

/// How long to count what would go before asking; past that, the scan's numbers do.
const LOOK: Duration = Duration::from_secs(4);

// ------------------------------------------------------------------ small helpers

fn human(b: u64) -> String {
    const U: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < U.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{b} B")
    } else if v >= 100.0 {
        format!("{v:.0} {}", U[i])
    } else if v >= 10.0 {
        format!("{v:.1} {}", U[i])
    } else {
        format!("{v:.2} {}", U[i])
    }
}

/// Unix time -> (year, month, day, hour, minute), UTC.
fn civil(t: i64) -> (i64, i64, i64, i64, i64) {
    let days = t.div_euclid(86400);
    let secs = t.rem_euclid(86400);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    (y, m, d, secs / 3600, secs % 3600 / 60)
}

fn date(t: i64) -> String {
    if t <= 0 {
        return String::new();
    }
    let (y, m, d, ..) = civil(t);
    format!("{y:04}-{m:02}-{d:02}")
}

fn date_time(t: i64) -> String {
    if t <= 0 {
        return String::new();
    }
    let (y, m, d, h, mi) = civil(t);
    format!("{y:04}-{m:02}-{d:02} {h:02}:{mi:02} UTC")
}

fn span(secs: u64) -> String {
    match secs {
        0..=89 => format!("{secs} s"),
        90..=5399 => format!("{} min", (secs + 30) / 60),
        5400..=172799 => format!("{} h", (secs + 1800) / 3600),
        _ => format!("{} days", (secs + 43200) / 86400),
    }
}

fn rate(bps: f64) -> String {
    format!("{}/s", human(bps.max(0.0) as u64))
}

/// A piece of text; a bare number counts too (a model may send 2024 for "2024").
fn text(a: &Value, k: &str) -> Option<String> {
    match a.get(k)? {
        Value::String(s) => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
    .filter(|s| !s.is_empty())
}

/// A number; models sometimes send "25" instead of 25.
fn num(a: &Value, k: &str) -> Option<f64> {
    match a.get(k)? {
        Value::Number(n) => n.as_f64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
    .filter(|v: &f64| v.is_finite())
}

fn count(a: &Value, k: &str, default: usize, max: usize) -> usize {
    num(a, k).map(|v| v.max(1.0) as usize).unwrap_or(default).min(max)
}

/// A list of strings; a single string counts as a list of one.
fn strings(a: &Value, k: &str) -> Vec<String> {
    match a.get(k) {
        Some(Value::Array(v)) => v.iter().filter_map(|s| s.as_str()).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect(),
        Some(Value::String(s)) if !s.trim().is_empty() => vec![s.trim().to_string()],
        _ => vec![],
    }
}

/// "~" and "~/x" mean the user's home folder.
fn expand(p: &str) -> PathBuf {
    let p = p.trim().trim_matches('"');
    if p == "~" {
        return platform::home();
    }
    if let Some(rest) = p.strip_prefix("~/").or_else(|| p.strip_prefix("~\\")) {
        return platform::home().join(rest);
    }
    crate::normalize_root(p)
}

/// One file or folder as the engine describes it -> what a model should see.
fn item(v: &Value) -> Value {
    let name = v["name"].as_str().unwrap_or("");
    let loc = v["loc"].as_str().unwrap_or("");
    let path = if loc.is_empty() { name.to_string() } else { Path::new(loc).join(name).to_string_lossy().into_owned() };
    let size = v["size"].as_u64().unwrap_or(0);
    let mut o = json!({"path": path, "size": human(size), "bytes": size});
    let m = date(v["mtime"].as_i64().unwrap_or(0));
    if !m.is_empty() {
        o["modified"] = json!(m);
    }
    if v["k"] == "d" {
        o["type"] = json!("folder");
        o["files_inside"] = v["n"].clone();
        if v["denied"] == true {
            o["access_denied"] = json!(true);
        }
    } else {
        o["type"] = json!("file");
        o["kind"] = if v["cat"] == "doc" { json!("document") } else { v["cat"].clone() };
        if v["cloud"] == true {
            o["cloud_only"] = json!(true);
        }
    }
    o
}

fn items(v: &Value) -> Vec<Value> {
    v.as_array().map(|a| a.iter().map(item).collect()).unwrap_or_default()
}

/// The engine's short error codes, said so a model can act on them.
fn explain(e: String) -> String {
    match e.as_str() {
        "no_index" => NO_INDEX.into(),
        "stale" => "The scan was replaced while this was running. Call the tool again.".into(),
        "busy" => "Rattib is busy with another clean-up right now. Try again in a moment.".into(),
        "scan_running" => "A scan is already running. Call `rescan` to wait for it.".into(),
        "roots missing" => "No folder to scan was given.".into(),
        _ => match e.strip_prefix("not_found:") {
            Some(p) => format!("This folder does not exist: {p}"),
            None => e,
        },
    }
}

// ------------------------------------------------------------------ engine

/// What a running tool may ask of its caller.
pub struct Ctx<'a> {
    cancel: &'a AtomicBool,
    report: &'a (dyn Fn(f64, Option<f64>, &str) + Sync),
    last: Mutex<Option<Instant>>,
    /// who is asking, as the approval window names them (the client's own word for itself)
    who: String,
}

impl<'a> Ctx<'a> {
    fn new(cancel: &'a AtomicBool, report: &'a (dyn Fn(f64, Option<f64>, &str) + Sync)) -> Ctx<'a> {
        Ctx { cancel, report, last: Mutex::new(None), who: String::new() }
    }
    fn by(mut self, who: &str) -> Ctx<'a> {
        self.who = who.chars().filter(|c| !c.is_control()).take(48).collect::<String>().trim().to_string();
        self
    }
    fn cancelled(&self) -> bool {
        self.cancel.load(Relaxed)
    }
    /// Progress for long tools, at most about twice a second.
    fn progress(&self, done: f64, total: Option<f64>, msg: &str) {
        let mut last = self.last.lock().unwrap();
        if last.is_some_and(|t| t.elapsed() < Duration::from_millis(600)) {
            return;
        }
        *last = Some(Instant::now());
        (self.report)(done, total, msg);
    }
}

pub struct Engine {
    app: Arc<App>,
    /// `--read-only` / `--allow-changes`; otherwise the switch in the app decides.
    force: Option<bool>,
    /// (modified, length) of the index file this process last loaded or wrote.
    seen: Mutex<Option<(SystemTime, u64)>>,
    /// Tests put an index in memory and must not pick up the real one.
    detached: bool,
    /// the person is looking at an approval window right now
    asking: AtomicBool,
    /// when they last refused one
    refused_at: Mutex<Option<Instant>>,
    /// Tests stand in for the person at the screen (there is no such door in a real build).
    #[cfg(test)]
    answer: Mutex<Option<Box<dyn Fn(&crate::approve::Request) -> Result<Vec<String>, String> + Send>>>,
}

impl Engine {
    pub fn new(force: Option<bool>) -> Engine {
        // tool results are read by a model: plain English, whatever the app's language
        // (tests share one process, and others check the Arabic strings)
        if !cfg!(test) {
            crate::i18n::set("en");
        }
        let app = crate::new_app(String::new(), 0);
        app.loading.store(false, Relaxed);
        Engine {
            app,
            force,
            seen: Mutex::new(None),
            detached: false,
            asking: AtomicBool::new(false),
            refused_at: Mutex::new(None),
            #[cfg(test)]
            answer: Mutex::new(None),
        }
    }

    /// The only way anything is removed for a model: the person at this computer
    /// reads in a window of Rattib's own what removing each item would do, ticks what
    /// may go, and confirms. Returns the ids they approved; an error means they could
    /// not be asked, and in both cases whatever is not in the answer stays where it is.
    fn approval(&self, c: &Ctx, forever: bool, items: Vec<crate::approve::Item>) -> Result<Vec<String>, String> {
        if items.is_empty() {
            return Ok(vec![]);
        }
        if self.refused_at.lock().unwrap().is_some_and(|t| t.elapsed() < COOL_DOWN) {
            return Err("The user refused a removal a moment ago, so nothing was removed and they were not asked again. \
                        Do not repeat the request unless they tell you to."
                .into());
        }
        if self.asking.swap(true, Relaxed) {
            return Err("The user is already looking at another approval window from you. Wait for that answer; nothing was removed by this call.".into());
        }
        let req = crate::approve::Request { who: c.who.clone(), forever, items };
        let said = self.ask(&req, c);
        self.asking.store(false, Relaxed);
        let ids = said?;
        if ids.is_empty() {
            *self.refused_at.lock().unwrap() = Some(Instant::now());
        }
        // only what was asked about can have been approved
        Ok(ids.into_iter().filter(|id| req.items.iter().any(|i| &i.id == id)).collect())
    }

    #[cfg(not(test))]
    fn ask(&self, req: &crate::approve::Request, c: &Ctx) -> Result<Vec<String>, String> {
        let waiting = || {
            // (some clients give up on a call that stays silent)
            c.progress(0.0, None, "Waiting for the user to approve in the Rattib window on their screen");
        };
        crate::approve::ask(req, c.cancel, &waiting)
    }

    /// Tests never open a window: without a stand-in the answer is "could not ask".
    #[cfg(test)]
    fn ask(&self, req: &crate::approve::Request, _c: &Ctx) -> Result<Vec<String>, String> {
        match self.answer.lock().unwrap().as_ref() {
            Some(f) => f(req),
            None => Err("Could not show the approval window (tests have no screen), so nothing was removed.".into()),
        }
    }

    pub fn changes_allowed(&self) -> bool {
        self.force.unwrap_or_else(crate::gui::ai_changes)
    }

    fn stamp() -> Option<(SystemTime, u64)> {
        let m = std::fs::metadata(crate::index_file()).ok()?;
        Some((m.modified().ok()?, m.len()))
    }

    /// The file on disk is what this process has in memory.
    fn own(&self) {
        if !self.detached {
            *self.seen.lock().unwrap() = Self::stamp();
        }
    }

    /// Pick up the scan the app (or an earlier call) saved. Cheap when nothing changed.
    fn sync(&self) {
        if self.detached || self.app.scan.lock().unwrap().running || self.app.saving.load(Relaxed) {
            return;
        }
        let mut seen = self.seen.lock().unwrap();
        let now = Self::stamp();
        if now.is_none() || *seen == now {
            return;
        }
        let gen = self.app.next_gen.fetch_add(1, Relaxed);
        // (a big tree needs a deep stack, like the app's own loader)
        let loaded = std::thread::Builder::new()
            .stack_size(64 << 20)
            .spawn(move || Index::load(&crate::index_file(), gen))
            .ok()
            .and_then(|t| t.join().ok());
        match loaded {
            Some(Ok(ix)) => {
                *self.app.index.write().unwrap() = Some(ix);
                *seen = now;
            }
            // half-written or from another version: keep what we have, look again next time
            _ => eprintln!("rattib: could not read {}", crate::index_file().display()),
        }
    }

    fn need_index(&self) -> Result<(), String> {
        self.sync();
        if self.app.index.read().unwrap().is_some() {
            Ok(())
        } else if self.app.scan.lock().unwrap().running {
            Err("The first scan is still running. Call `rescan` to wait for it.".into())
        } else {
            Err(NO_INDEX.into())
        }
    }

    fn get(&self, path: &str, q: &[(&str, String)]) -> Res {
        let q: HashMap<String, String> = q.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
        crate::route(&self.app, "GET", path, &q, &Value::Null)
    }

    fn post(&self, path: &str, body: Value) -> Res {
        crate::route(&self.app, "POST", path, &HashMap::new(), &body)
    }

    fn roots(&self) -> Vec<String> {
        let g = self.app.index.read().unwrap();
        g.as_ref().map(|ix| ix.roots().iter().map(|r| ix.dirs[*r as usize].name.to_string()).collect()).unwrap_or_default()
    }

    /// A folder path -> its id in the index.
    fn dir_id(&self, path: &str) -> Result<u32, String> {
        let p = expand(path);
        let g = self.app.index.read().unwrap();
        let ix = g.as_ref().ok_or(NO_INDEX)?;
        ix.find_dir(&p).ok_or_else(|| {
            let roots: Vec<String> = ix.roots().iter().map(|r| ix.dirs[*r as usize].name.to_string()).collect();
            format!(
                "This folder is not in the scan: {}. Scanned: {}. Check the spelling (use `search_files` with kind \"folder\"), or `rescan` it.",
                p.display(),
                roots.join(", ")
            )
        })
    }

    /// Wait until the index changed by a tool is on disk (the app saves it a moment later).
    fn flush(&self) {
        let t0 = Instant::now();
        while self.app.saving.load(Relaxed) && t0.elapsed() < Duration::from_secs(30) {
            std::thread::sleep(Duration::from_millis(50));
        }
        self.own();
    }

    /// Tools a caller may see right now, in a fixed order.
    pub fn tools(&self) -> Vec<&'static Tool> {
        let w = self.changes_allowed();
        TOOLS.iter().filter(|t| w || t.kind != Kind::Write).collect()
    }

    pub fn tool(&self, name: &str) -> Option<&'static Tool> {
        TOOLS.iter().find(|t| t.name == name)
    }

    pub fn run(&self, t: &Tool, args: &Value, ctx: &Ctx) -> Res {
        if t.kind == Kind::Write && !self.changes_allowed() {
            return Err(CHANGES_OFF.into());
        }
        for r in t.required {
            if args.get(*r).is_none_or(|v| v.is_null()) {
                return Err(format!("Missing argument `{r}`."));
            }
        }
        (t.run)(self, args, ctx).map_err(explain)
    }

    /// Before the process ends: stop background work, let a pending save finish.
    fn shutdown(&self) {
        self.app.scan.lock().unwrap().progress.cancel.store(true, Relaxed);
        self.app.dupe_ctl.lock().unwrap().cancel.store(true, Relaxed);
        let t0 = Instant::now();
        while self.app.saving.load(Relaxed) && t0.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

// ------------------------------------------------------------------ tools

#[derive(PartialEq, Clone, Copy)]
pub enum Kind {
    /// only looks
    Read,
    /// does something harmless on this computer (rescan, open a folder window)
    Act,
    /// removes files: needs the user's switch
    Write,
}

pub struct Tool {
    pub name: &'static str,
    pub title: &'static str,
    pub about: &'static str,
    /// JSON Schema `properties`
    props: fn() -> Value,
    required: &'static [&'static str],
    pub kind: Kind,
    run: fn(&Engine, &Value, &Ctx) -> Res,
}

impl Tool {
    pub fn schema(&self) -> Value {
        let mut s = json!({"type": "object", "properties": (self.props)(), "additionalProperties": false});
        if !self.required.is_empty() {
            s["required"] = json!(self.required);
        }
        s
    }
    fn mcp(&self) -> Value {
        let ann = match self.kind {
            Kind::Read => json!({"readOnlyHint": true, "openWorldHint": false}),
            Kind::Act => json!({"readOnlyHint": false, "destructiveHint": false, "idempotentHint": true, "openWorldHint": false}),
            Kind::Write => json!({"readOnlyHint": false, "destructiveHint": true, "idempotentHint": false, "openWorldHint": false}),
        };
        json!({"name": self.name, "title": self.title, "description": self.about, "inputSchema": self.schema(), "annotations": ann})
    }
}

const KINDS: [&str; 9] = ["any", "folder", "image", "video", "audio", "document", "archive", "app", "other"];

fn kind_arg(a: &Value, folders: bool) -> Result<Option<&'static str>, String> {
    let Some(k) = text(a, "kind") else { return Ok(None) };
    Ok(Some(match k.to_ascii_lowercase().as_str() {
        "any" | "all" | "file" | "files" => return Ok(None),
        "folder" | "folders" | "directory" | "dir" if folders => "folder",
        "image" | "images" | "photo" | "photos" | "picture" | "pictures" => "image",
        "video" | "videos" | "movie" | "movies" => "video",
        "audio" | "music" | "sound" => "audio",
        "document" | "documents" | "doc" | "docs" => "doc",
        "archive" | "archives" | "zip" => "archive",
        "app" | "apps" | "program" | "programs" | "installer" | "installers" => "app",
        "other" => "other",
        _ => return Err(format!("Unknown kind `{k}`. Use one of: {}.", KINDS.join(", "))),
    }))
}

fn p_kind(folders: bool) -> Value {
    let list: Vec<&str> = KINDS.iter().copied().filter(|k| folders || *k != "folder").collect();
    json!({"type": "string", "enum": list, "description": "Only this kind of file. Default: any."})
}

fn p_under() -> Value {
    json!({"type": "string", "description": "Only look inside this folder (full path, or ~ for the home folder). Default: everything that was scanned."})
}

fn p_limit(default: usize, max: usize) -> Value {
    json!({"type": "integer", "minimum": 1, "maximum": max, "description": format!("How many results to return. Default {default}.")})
}

fn p_min_mb() -> Value {
    json!({"type": "number", "minimum": 0, "description": "Only items at least this big, in megabytes."})
}

fn p_wait(default: u64) -> Value {
    json!({"type": "integer", "minimum": 1, "maximum": 600, "description": format!("How long to wait for it to finish, in seconds. Default {default}. If it takes longer, call again to keep waiting.")})
}

pub static TOOLS: &[Tool] = &[
    Tool {
        name: "status",
        title: "Computer and scan overview",
        about: "Start here. The drives of this computer with free and total space, when Rattib last scanned and how much it covers, \
                and whether removing files is allowed.",
        props: || json!({}),
        required: &[],
        kind: Kind::Read,
        run: status,
    },
    Tool {
        name: "search_files",
        title: "Find files and folders by name",
        about: "Find files and folders anywhere on the computer by name, instantly (from the saved scan). Matches names, not the text \
                inside files. Words can be in any order and case does not matter; * and ? are wildcards, e.g. `*.pdf` or `invoice*2024*`. \
                Leave `query` empty to list by kind or size only.",
        props: || {
            json!({
                "query": {"type": "string", "description": "Part of the name, several words, or a pattern with * and ?."},
                "kind": p_kind(true),
                "min_size_mb": p_min_mb(),
                "under": p_under(),
                "sort": {"type": "string", "enum": ["relevance", "size", "date", "name"], "description": "Default: relevance (size when there is no query). `date` is newest first."},
                "limit": p_limit(50, 200),
            })
        },
        required: &[],
        kind: Kind::Read,
        run: search_files,
    },
    Tool {
        name: "list_folder",
        title: "What is inside a folder, biggest first",
        about: "The sub-folders and files directly inside a folder, biggest first, with the total size of each sub-folder (everything \
                below it). Use it to walk down to what takes the space. Without `path` it lists the scanned drives/folders.",
        props: || {
            json!({
                "path": {"type": "string", "description": "Full path of the folder (or ~ for the home folder). Default: the top of the scan."},
                "limit": p_limit(40, 200),
            })
        },
        required: &[],
        kind: Kind::Read,
        run: list_folder,
    },
    Tool {
        name: "largest_files",
        title: "The biggest files",
        about: "The biggest files on the computer or under one folder, optionally only of one kind or only old ones \
                (not modified for some years). Also returns how many files match and their total size.",
        props: || {
            json!({
                "under": p_under(),
                "kind": p_kind(false),
                "min_size_mb": p_min_mb(),
                "older_than_years": {"type": "integer", "minimum": 1, "description": "Only files not modified for at least this many years."},
                "limit": p_limit(50, 200),
            })
        },
        required: &[],
        kind: Kind::Read,
        run: largest_files,
    },
    Tool {
        name: "file_types",
        title: "Space by kind of file",
        about: "How much space each kind of file takes (images, videos, audio, documents, archives, apps, other) and the file \
                extensions that take the most.",
        props: || json!({}),
        required: &[],
        kind: Kind::Read,
        run: file_types,
    },
    Tool {
        name: "cleanup_plan",
        title: "What can be cleaned, and how much it frees",
        about: "Rattib's suggestions for freeing space, each with its size and example paths. `safety` is \"safe\" for caches and \
                temporary files that programs rebuild by themselves, and \"review\" for things only the user can judge (old downloads, \
                forgotten big files, duplicates...). This only reports; nothing is removed.",
        props: || json!({}),
        required: &[],
        kind: Kind::Read,
        run: cleanup_plan,
    },
    Tool {
        name: "find_duplicates",
        title: "Files that exist more than once",
        about: "Groups of files with exactly the same content (compared by hashing), biggest waste first. Reading the files takes \
                time: seconds to a few minutes. If it has not finished within `wait_seconds`, call it again with the same arguments.",
        props: || {
            json!({
                "min_size_mb": {"type": "number", "minimum": 0.01, "description": "Ignore files smaller than this, in megabytes. Default 10."},
                "limit": p_limit(20, 100),
                "wait_seconds": p_wait(40),
            })
        },
        required: &[],
        kind: Kind::Read,
        run: find_duplicates,
    },
    Tool {
        name: "installed_programs",
        title: "Installed programs and their sizes",
        about: "The programs installed on this computer, biggest first, with version, publisher and install folder.",
        props: || {
            json!({
                "filter": {"type": "string", "description": "Only programs whose name or publisher contains this text."},
                "limit": p_limit(50, 200),
            })
        },
        required: &[],
        kind: Kind::Read,
        run: installed_programs,
    },
    Tool {
        name: "system_info",
        title: "Hardware, health and current load",
        about: "This computer's hardware (CPU, memory, graphics, each disk with its health and temperature when the drive reports \
                them) and what it is doing right now: CPU and memory use, disk activity, network speed, uptime. Takes about two seconds.",
        props: || json!({}),
        required: &[],
        kind: Kind::Read,
        run: system_info,
    },
    Tool {
        name: "rescan",
        title: "Scan the disk again",
        about: "Read the disk again so the other tools see its current state. Needed once before anything else works, and worth \
                repeating when `status` says the scan is old or after big changes. It only reads; no file is touched. If it has not \
                finished within `wait_seconds`, call it again (without `folders`) to keep waiting.",
        props: || {
            json!({
                "folders": {"type": "array", "items": {"type": "string"}, "description": "Drives or folders to scan (full paths). Default: the same ones as the last scan, or all fixed drives the first time."},
                "wait_seconds": p_wait(50),
            })
        },
        required: &[],
        kind: Kind::Act,
        run: rescan,
    },
    Tool {
        name: "show_in_file_manager",
        title: "Show a file or folder to the user",
        about: "Open the computer's file manager (Explorer, Finder...) on the user's screen with this file or folder selected, so \
                they can look at it themselves. It does not open or run the file.",
        props: || json!({"path": {"type": "string", "description": "Full path of the file or folder."}}),
        required: &["path"],
        kind: Kind::Act,
        run: show_in_file_manager,
    },
    Tool {
        name: "move_to_trash",
        title: "Move files or folders to the Recycle Bin",
        about: "Ask the user to let the given files or folders go to the Recycle Bin / Trash, from where they can be restored. \
                The call opens a Rattib window on the user's screen that shows what removing each item would do, with a tick box \
                (none ticked), then asks them to confirm, and waits up to five minutes; only the items they tick and confirm are \
                moved, and the result says which. Tell the user what you are about to ask for before calling. System folders, \
                programs, the user's main folders and anything on a drive without a Recycle Bin are refused. \
                Only listed while the user has \"Let the AI make changes\" switched on in Rattib.",
        props: || json!({"paths": {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 200, "description": "Full paths, exactly as other tools returned them."}}),
        required: &["paths"],
        kind: Kind::Write,
        run: move_to_trash,
    },
    Tool {
        name: "clean_up",
        title: "Empty caches and temporary files",
        about: "Ask the user to let Rattib permanently delete the contents of suggestions from `cleanup_plan` whose `safety` is \
                \"safe\" (temporary files, browser and app caches, package-manager caches, build outputs, the Recycle Bin). The call \
                opens a Rattib window on the user's screen that shows what deleting each suggestion does, with a tick box (none \
                ticked), then warns that it is for good and asks them to confirm, and waits up to five minutes; only what they \
                tick and confirm is deleted, and that cannot be undone. Tell the user what you are about to ask for before \
                calling. \"review\" suggestions are refused: use `move_to_trash` on chosen paths instead. \
                Only listed while the user has \"Let the AI make changes\" switched on in Rattib.",
        props: || json!({"ids": {"type": "array", "items": {"type": "string"}, "minItems": 1, "description": "`id` values from `cleanup_plan`, e.g. [\"temp\", \"browser\"]."}}),
        required: &["ids"],
        kind: Kind::Write,
        run: clean_up,
    },
];

fn status(e: &Engine, _a: &Value, _c: &Ctx) -> Res {
    e.sync();
    let st = e.get("/api/state", &[])?;
    let drives: Vec<Value> = st["drives"]
        .as_array()
        .map(|a| {
            a.iter()
                .map(|d| {
                    let (total, free) = (d["total"].as_u64().unwrap_or(0), d["free"].as_u64().unwrap_or(0));
                    let mut o = json!({
                        "path": d["root"], "kind": d["kind"], "filesystem": d["fs"],
                        "total": human(total), "free": human(free), "free_bytes": free, "total_bytes": total,
                        "used_percent": if total > 0 { ((total - free.min(total)) as f64 * 100.0 / total as f64).round() as u64 } else { 0 },
                    });
                    if d["label"].as_str().is_some_and(|l| !l.is_empty()) {
                        o["label"] = d["label"].clone();
                    }
                    o
                })
                .collect()
        })
        .unwrap_or_default();
    let running = st["scan"]["running"] == true;
    let scan = match &st["index"] {
        Value::Null => json!({"done": false, "note": if running { "The first scan is running. Call `rescan` to wait for it." } else { NO_INDEX }}),
        ix => {
            let at = ix["scanned_at"].as_i64().unwrap_or(0);
            let age = (crate::util::now_unix() - at).max(0) as u64;
            let size = ix["size"].as_u64().unwrap_or(0);
            let mut o = json!({
                "done": true, "scanned_at": date_time(at), "age": span(age), "scanned": ix["roots"],
                "files": ix["files"], "folders": ix["dirs"], "size": human(size), "bytes": size,
            });
            if age > 86400 {
                o["note"] = json!("This scan is more than a day old. Call `rescan` if exact, current numbers matter.");
            }
            if ix["errors"].as_u64().unwrap_or(0) > 0 {
                o["unreadable_folders"] = ix["errors"].clone();
            }
            o
        }
    };
    let allowed = e.changes_allowed();
    Ok(json!({
        "rattib": st["version"], "os": st["os"], "administrator": st["admin"], "home": st["home"],
        "drives": drives, "scan": scan, "scan_running": running,
        "changes_allowed": allowed,
        "changes_note": if allowed {
            "The user allowed asking for removals. Still say first exactly what would go and what that means, and get a clear yes."
        } else {
            "Read-only: nothing can be removed. The user can switch this on in Rattib (Connect to AI page -> Let the AI make changes)."
        },
    }))
}

fn search_files(e: &Engine, a: &Value, _c: &Ctx) -> Res {
    e.need_index()?;
    let query = text(a, "query").unwrap_or_default();
    let limit = count(a, "limit", 50, 200);
    let mut q: Vec<(&str, String)> = vec![("q", query.clone()), ("limit", limit.to_string())];
    if let Some(k) = kind_arg(a, true)? {
        q.push(("cat", k.into()));
    }
    if let Some(mb) = num(a, "min_size_mb") {
        q.push(("min", ((mb.max(0.0) * MB) as u64).to_string()));
    }
    if let Some(u) = text(a, "under") {
        q.push(("under", e.dir_id(&u)?.to_string()));
    }
    let sort = match text(a, "sort").map(|s| s.to_ascii_lowercase()) {
        Some(s) if ["size", "date", "name"].contains(&s.as_str()) => Some(s),
        Some(s) if s == "relevance" => None,
        Some(s) => return Err(format!("Unknown sort `{s}`. Use relevance, size, date or name.")),
        None if query.is_empty() => Some("size".into()),
        None => None,
    };
    if let Some(s) = sort {
        q.push(("sort", s));
    }
    let r = e.get("/api/search", &q)?;
    let list = items(&r["items"]);
    let total = r["total"].as_u64().unwrap_or(0);
    let mut out = json!({"total_matches": total, "returned": list.len(), "results": list});
    if total as usize > list.len() {
        out["note"] = json!("There are more matches than shown. Narrow the query (more words, `kind`, `under`, `min_size_mb`) or raise `limit`.");
    } else if total == 0 {
        out["note"] = json!("Nothing matched. Names are matched, not file contents: try fewer or different words, or a pattern like *part*.");
    }
    Ok(out)
}

fn list_folder(e: &Engine, a: &Value, _c: &Ctx) -> Res {
    e.need_index()?;
    let limit = count(a, "limit", 40, 200);
    let id = match text(a, "path") {
        Some(p) => e.dir_id(&p)?,
        None => 0,
    };
    let r = e.get("/api/dir", &[("id", id.to_string())])?;
    let mut dirs = items(&r["dirs"]);
    let mut files = items(&r["files"]);
    let (nd, nf) = (r["n_dirs"].as_u64().unwrap_or(0) as usize, r["n_files"].as_u64().unwrap_or(0) as usize);
    dirs.truncate(limit);
    files.truncate(limit);
    let size = r["size"].as_u64().unwrap_or(0);
    let mut out = json!({
        "path": if id == 0 { json!("(everything scanned)") } else { r["path"].clone() },
        "size": human(size), "bytes": size, "files_inside": r["n"],
        "folders": dirs, "files": files,
    });
    if nd > limit {
        out["more_folders"] = json!(nd - limit);
    }
    if nf > limit {
        out["more_files"] = json!(nf - limit);
    }
    if r["denied"] == true {
        out["access_denied"] = json!(true);
    }
    Ok(out)
}

fn largest_files(e: &Engine, a: &Value, _c: &Ctx) -> Res {
    e.need_index()?;
    let limit = count(a, "limit", 50, 200);
    let mut q: Vec<(&str, String)> = vec![("limit", limit.to_string())];
    if let Some(k) = kind_arg(a, false)? {
        q.push(("cat", k.into()));
    }
    if let Some(mb) = num(a, "min_size_mb") {
        q.push(("min", ((mb.max(0.0) * MB) as u64).to_string()));
    }
    if let Some(y) = num(a, "older_than_years") {
        q.push(("years", (y.max(1.0) as u64).to_string()));
    }
    if let Some(u) = text(a, "under") {
        q.push(("under", e.dir_id(&u)?.to_string()));
    }
    let r = e.get("/api/top", &q)?;
    let list = items(&r["items"]);
    let bytes = r["bytes"].as_u64().unwrap_or(0);
    Ok(json!({"matching_files": r["count"], "matching_size": human(bytes), "matching_bytes": bytes, "returned": list.len(), "results": list}))
}

fn file_types(e: &Engine, _a: &Value, _c: &Ctx) -> Res {
    e.need_index()?;
    let r = e.get("/api/types", &[])?;
    let row = |name: &Value, v: &Value| {
        let s = v["size"].as_u64().unwrap_or(0);
        json!({"name": name, "size": human(s), "bytes": s, "files": v["n"]})
    };
    let mut kinds: Vec<Value> = r["cats"]
        .as_array()
        .map(|c| c.iter().map(|v| row(&if v["cat"] == "doc" { json!("document") } else { v["cat"].clone() }, v)).collect())
        .unwrap_or_default();
    kinds.sort_by_key(|k| std::cmp::Reverse(k["bytes"].as_u64().unwrap_or(0)));
    let exts: Vec<Value> = r["exts"]
        .as_array()
        .map(|c| c.iter().map(|v| row(&if v["ext"] == "-" { json!("(no extension)") } else { json!(format!(".{}", v["ext"].as_str().unwrap_or(""))) }, v)).collect())
        .unwrap_or_default();
    Ok(json!({"kinds": kinds, "top_extensions": exts, "note": "Files kept only in the cloud (not downloaded) are not counted."}))
}

fn cleanup_plan(e: &Engine, _a: &Value, _c: &Ctx) -> Res {
    e.need_index()?;
    let r = e.get("/api/recs", &[])?;
    let admin = r["admin"] == true;
    let (mut safe, mut review) = (0u64, 0u64);
    let mut list: Vec<Value> = Vec::new();
    for it in r["items"].as_array().map(|a| a.as_slice()).unwrap_or(&[]) {
        let size = it["size"].as_u64().unwrap_or(0);
        if size == 0 && it["count"].as_u64().unwrap_or(0) == 0 {
            continue;
        }
        let is_safe = it["group"] == "safe";
        if is_safe {
            safe += size;
        } else {
            review += size;
        }
        let paths: Vec<&Value> = it["targets"].as_array().map(|t| t.iter().take(6).map(|t| &t["p"]).collect()).unwrap_or_default();
        let more = (it["n_targets"].as_u64().unwrap_or(0) as usize).saturating_sub(paths.len());
        let how = match (it["action"].as_str().unwrap_or(""), is_safe) {
            ("clean" | "recycle", true) => "`clean_up` with this id (permanent).",
            ("tool", _) => "Switches hibernation off in Windows; the user does this in the Rattib app (Recommendations).",
            ("settings", _) => "The user removes it from Windows Settings -> System -> Storage -> Cleanup recommendations.",
            _ => "Let the user choose, then `move_to_trash` the chosen paths (use `list_folder`, `largest_files` or `find_duplicates` to see them).",
        };
        let mut o = json!({
            "id": it["id"], "title": it["title"], "safety": if is_safe { "safe" } else { "review" },
            "size": human(size), "bytes": size, "items": it["count"], "paths": paths, "how_to_free": how,
        });
        if it["sub"].as_str().is_some_and(|s| !s.is_empty()) {
            o["detail"] = it["sub"].clone();
        }
        if more > 0 {
            o["more_paths"] = json!(more);
        }
        if it["admin"] == true && !admin {
            o["needs_administrator"] = json!(true);
        }
        list.push(o);
    }
    list.sort_by_key(|k| (k["safety"] != "safe", std::cmp::Reverse(k["bytes"].as_u64().unwrap_or(0))));
    Ok(json!({
        "safe_total": human(safe), "safe_bytes": safe, "review_total": human(review), "review_bytes": review,
        "suggestions": list,
        "note": "Duplicates appear here after `find_duplicates` has run. Sizes come from the last scan.",
    }))
}

fn find_duplicates(e: &Engine, a: &Value, c: &Ctx) -> Res {
    e.need_index()?;
    let min = (num(a, "min_size_mb").unwrap_or(10.0).max(0.01) * MB) as u64;
    let limit = count(a, "limit", 20, 100);
    let wait = Duration::from_secs(count(a, "wait_seconds", 40, 600) as u64);
    let t0 = Instant::now();
    let mut started = false;
    let mut tick = 0.0;
    loop {
        let gen = crate::with_index(&e.app, |ix| ix.gen)?;
        let d = e.get("/api/dupes", &[])?;
        if d["running"] == true {
            let st = e.get("/api/state", &[])?;
            let (done, total) = (st["dupes"]["done"].as_u64().unwrap_or(0), st["dupes"]["total"].as_u64().unwrap_or(0));
            let msg = format!("comparing files ({}: {done} of {total})", st["dupes"]["phase"].as_str().unwrap_or(""));
            if c.cancelled() {
                let _ = e.post("/api/dupes/cancel", Value::Null);
                return Err("cancelled".into());
            }
            if t0.elapsed() >= wait {
                return Ok(json!({"finished": false, "progress": msg, "note": "Still comparing. Call `find_duplicates` again with the same arguments to get the result."}));
            }
            tick += 1.0;
            c.progress(tick, None, &msg);
            std::thread::sleep(Duration::from_millis(250));
            continue;
        }
        if d["done"] == true && d["gen"].as_u64() == Some(gen) && d["min"].as_u64() == Some(min) && d["error"].is_null() {
            let mut groups: Vec<Value> = Vec::new();
            for g in d["groups"].as_array().map(|a| a.as_slice()).unwrap_or(&[]).iter().take(limit) {
                let size = g["size"].as_u64().unwrap_or(0);
                let files = items(&g["files"]);
                let n = files.len() as u64;
                let shown: Vec<Value> = files.iter().take(20).map(|f| json!({"path": f["path"], "modified": f["modified"]})).collect();
                let mut o = json!({"copies": n, "each": human(size), "each_bytes": size, "wasted": human(size * (n - 1)), "wasted_bytes": size * (n - 1), "files": shown});
                if n > 20 {
                    o["more_copies"] = json!(n - 20);
                }
                groups.push(o);
            }
            let wasted = d["wasted"].as_u64().unwrap_or(0);
            return Ok(json!({
                "finished": true, "groups_found": d["count"], "returned": groups.len(),
                "wasted": human(wasted), "wasted_bytes": wasted, "groups": groups,
                "note": "Every file in a group has identical content. Keeping one copy per group frees the `wasted` space; which one to keep is the user's choice.",
            }));
        }
        if started {
            return Err(d["error"].as_str().map(|s| format!("Could not finish: {s}")).unwrap_or_else(|| "The scan changed while comparing. Call again.".into()));
        }
        e.post("/api/dupes/start", json!({"min": min}))?;
        started = true;
    }
}

fn installed_programs(e: &Engine, a: &Value, _c: &Ctx) -> Res {
    e.sync();
    let limit = count(a, "limit", 50, 200);
    let filter = text(a, "filter").map(|f| f.to_lowercase());
    let r = e.get("/api/apps", &[])?;
    let all = r["items"].as_array().map(|a| a.as_slice()).unwrap_or(&[]);
    let hit = |v: &&Value| match &filter {
        Some(f) => ["name", "publisher"].iter().any(|k| v[*k].as_str().is_some_and(|s| s.to_lowercase().contains(f))),
        None => true,
    };
    let matching: Vec<&Value> = all.iter().filter(hit).collect();
    let list: Vec<Value> = matching
        .iter()
        .take(limit)
        .map(|v| {
            let size = v["size"].as_u64().unwrap_or(0);
            let mut o = json!({"name": v["name"]});
            for (k, src) in [("version", "version"), ("publisher", "publisher"), ("installed", "date"), ("folder", "location")] {
                if v[src].as_str().is_some_and(|s| !s.is_empty()) {
                    o[k] = v[src].clone();
                }
            }
            if size > 0 {
                o["size"] = json!(human(size));
                o["bytes"] = json!(size);
                // measured on disk by the scan, or only what the installer claimed
                o["size_source"] = json!(if v["measured"] == true { "measured" } else { "reported by installer" });
            }
            o
        })
        .collect();
    Ok(json!({"total": matching.len(), "returned": list.len(), "programs": list}))
}

fn system_info(_e: &Engine, _a: &Value, c: &Ctx) -> Res {
    sysmon::touch();
    let mon = sysmon::shared();
    let t0 = Instant::now();
    loop {
        {
            let g = mon.lock().unwrap();
            if g.specs.is_some() && g.samples >= 2 {
                break;
            }
        }
        if t0.elapsed() > Duration::from_secs(8) || c.cancelled() {
            break;
        }
        std::thread::sleep(Duration::from_millis(120));
    }
    let m = mon.lock().unwrap();
    let mut out = json!({});
    let none = |s: &str| s.trim().is_empty();
    if let Some(s) = &m.specs {
        let mut sys = json!({});
        let os = [s.os.as_str(), s.os_version.as_str()].iter().filter(|x| !none(x)).copied().collect::<Vec<_>>().join(" ");
        for (k, v) in [
            ("os", os),
            ("os_build", s.os_build.clone()),
            ("computer_name", s.computer.clone()),
            ("user", s.user.clone()),
            ("maker", s.maker.clone()),
            ("model", s.model.clone()),
            ("motherboard", s.board.clone()),
            ("bios", s.bios.clone()),
            ("os_installed", date(s.installed)),
            ("display", s.display.clone()),
        ] {
            if !none(&v) {
                sys[k] = json!(v);
            }
        }
        out["system"] = sys;
        let mut cpu = json!({"name": s.cpu, "cores": s.cores, "threads": s.logical});
        if s.cpu_mhz > 0 {
            cpu["base_speed_mhz"] = json!(s.cpu_mhz);
        }
        out["cpu"] = cpu;
        let mut mem = json!({"total": human(s.ram_total), "total_bytes": s.ram_total});
        if s.ram_speed > 0 {
            mem["speed_mhz"] = json!(s.ram_speed);
        }
        if !none(&s.ram_kind) {
            mem["type"] = json!(s.ram_kind);
        }
        if s.slots > 0 {
            mem["slots"] = json!(s.slots);
        }
        if !s.modules.is_empty() {
            mem["modules"] = json!(s.modules.iter().map(|x| format!("{} {} {}", human(x.size), x.maker, x.part).trim().to_string()).collect::<Vec<_>>());
        }
        out["memory"] = mem;
        out["graphics"] = json!(s
            .gpus
            .iter()
            .map(|g| {
                let mut o = json!({"name": g.name});
                if g.dedicated > 0 {
                    o["memory"] = json!(human(g.dedicated));
                }
                if !none(&g.driver) {
                    o["driver"] = json!(format!("{} {}", g.driver, g.driver_date).trim());
                }
                o
            })
            .collect::<Vec<_>>());
        out["disks"] = json!(s
            .disks
            .iter()
            .map(|d| {
                let mut o = json!({"model": d.model, "size": human(d.size), "bytes": d.size});
                for (k, v) in [("type", &d.kind), ("connection", &d.bus), ("volumes", &d.letters)] {
                    if !none(v) {
                        o[k] = json!(v);
                    }
                }
                if let Some(h) = &d.health {
                    let mut hv = json!({"percent": h.pct, "status": h.status, "source": h.source});
                    if h.estimated {
                        hv["estimated"] = json!(true);
                    }
                    for (k, v) in [
                        ("temperature_c", h.temp_c.map(|v| json!(v))),
                        ("power_on_hours", h.hours.map(|v| json!(v))),
                        ("written", h.written.map(|v| json!(human(v)))),
                        ("media_errors", h.errors.map(|v| json!(v))),
                        ("reallocated_sectors", h.reallocated.map(|v| json!(v))),
                        ("pending_sectors", h.pending.map(|v| json!(v))),
                        ("spare_percent", h.spare.map(|v| json!(v))),
                        ("unsafe_shutdowns", h.unsafe_shutdowns.map(|v| json!(v))),
                    ] {
                        if let Some(v) = v {
                            hv[k] = v;
                        }
                    }
                    o["health"] = hv;
                }
                if let Some(l) = m.disks.iter().find(|l| l.index == d.index) {
                    o["now"] = json!({"active_percent": l.active.round(), "read": rate(l.read_bps), "write": rate(l.write_bps)});
                }
                o
            })
            .collect::<Vec<_>>());
    }
    if m.samples > 0 {
        out["cpu"]["usage_percent"] = json!(m.cpu.last().round());
        if m.cpu_mhz > 0.0 {
            out["cpu"]["speed_mhz_now"] = json!(m.cpu_mhz.round());
        }
        if m.mem_total > 0 {
            let used = m.mem_total.saturating_sub(m.mem_avail);
            out["memory"]["used"] = json!(human(used));
            out["memory"]["available"] = json!(human(m.mem_avail));
            out["memory"]["used_percent"] = json!((used as f64 * 100.0 / m.mem_total as f64).round());
        }
        out["network"] = json!(m
            .nets
            .iter()
            .filter(|n| n.rx_bps > 0.0 || n.tx_bps > 0.0 || m.nets.len() <= 3)
            .map(|n| json!({"name": n.name, "download": rate(n.rx_bps), "upload": rate(n.tx_bps)}))
            .collect::<Vec<_>>());
        out["processes"] = json!(m.procs);
        out["uptime"] = json!(span(m.uptime_s));
    }
    if out.as_object().is_some_and(|o| o.is_empty()) {
        return Err("Could not read the system information.".into());
    }
    Ok(out)
}

fn rescan(e: &Engine, a: &Value, c: &Ctx) -> Res {
    let wait = Duration::from_secs(count(a, "wait_seconds", 50, 600) as u64);
    let before = Engine::stamp();
    if e.get("/api/state", &[])?["scan"]["running"] != true {
        let mut roots: Vec<String> = strings(a, "folders").iter().map(|r| expand(r).to_string_lossy().into_owned()).collect();
        if roots.is_empty() {
            e.sync();
            roots = e.roots().into_iter().filter(|r| Path::new(r).is_dir()).collect();
        }
        if roots.is_empty() {
            roots = platform::drives().into_iter().filter(|d| d.kind == "fixed").map(|d| d.root).collect();
        }
        e.post("/api/scan", json!({"roots": roots}))?;
    }
    let t0 = Instant::now();
    loop {
        let st = e.get("/api/state", &[])?;
        let sc = &st["scan"];
        let files = sc["files"].as_u64().unwrap_or(0);
        if sc["running"] != true {
            if let Some(err) = sc["error"].as_str() {
                return Err(if err == "cancelled" { "The scan was cancelled.".into() } else { format!("The scan failed: {err}") });
            }
            // the scan saves itself a moment after it finishes
            let s0 = Instant::now();
            while !e.detached && Engine::stamp() == before && s0.elapsed() < Duration::from_secs(5) {
                std::thread::sleep(Duration::from_millis(50));
            }
            e.own();
            let ix = &st["index"];
            let size = ix["size"].as_u64().unwrap_or(0);
            let mut out = json!({
                "finished": true, "scanned": ix["roots"], "files": ix["files"], "folders": ix["dirs"],
                "size": human(size), "bytes": size, "took": span(ix["duration_ms"].as_u64().unwrap_or(0) / 1000),
            });
            if ix["errors"].as_u64().unwrap_or(0) > 0 {
                out["unreadable_folders"] = ix["errors"].clone();
                if st["admin"] != true {
                    out["note"] = json!("Some folders could not be read without administrator rights; their sizes are missing.");
                }
            }
            return Ok(out);
        }
        if c.cancelled() {
            let _ = e.post("/api/scan/cancel", Value::Null);
            return Err("cancelled".into());
        }
        if t0.elapsed() >= wait {
            return Ok(json!({
                "finished": false, "files_so_far": files, "running_for": span(sc["elapsed_ms"].as_u64().unwrap_or(0) / 1000),
                "note": "Still scanning. Call `rescan` again (without `folders`) to keep waiting.",
            }));
        }
        let expected = sc["expected"].as_u64().unwrap_or(0);
        let bytes = sc["bytes"].as_u64().unwrap_or(0);
        c.progress(bytes as f64, if expected > bytes { Some(expected as f64) } else { None }, &format!("{files} files"));
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn show_in_file_manager(_e: &Engine, a: &Value, _c: &Ctx) -> Res {
    let p = expand(&text(a, "path").ok_or("Missing argument `path`.")?);
    if !p.is_absolute() {
        return Err(format!("Give the full path, not a relative one: {}", p.display()));
    }
    if std::fs::symlink_metadata(&p).is_err() {
        return Err(format!("This does not exist (any more): {}", p.display()));
    }
    platform::reveal(&p)?;
    Ok(json!({"shown": p.to_string_lossy()}))
}

/// Why this path must stay where it is (beyond what `junk::protected_reason` knows).
fn keep_reason(e: &Engine, p: &Path) -> Option<String> {
    if !p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir | Component::CurDir)) {
        return Some("give the full path, without `..`".into());
    }
    if let Some(r) = junk::protected_reason(p) {
        return Some(
            match r {
                "root" => "a whole drive cannot be moved to the bin",
                "windows" => "part of Windows",
                "programs" => "an installed program: uninstall it instead",
                "system" => "a system file or folder",
                "userroot" => "one of the user's main folders: choose what is inside it instead",
                other => other,
            }
            .into(),
        );
    }
    if p.components().filter(|c| matches!(c, Component::Normal(_))).count() < 2 && cfg!(not(windows)) {
        return Some("a top-level system folder".into());
    }
    let home = platform::home();
    if home.starts_with(p) {
        return Some("it contains the user's home folder".into());
    }
    if e.roots().iter().any(|r| Path::new(r) == p) {
        return Some("a whole scanned drive or folder: choose what is inside it instead".into());
    }
    let data = platform::data_dir();
    if p.starts_with(&data) || data.starts_with(p) || std::env::current_exe().is_ok_and(|x| x.starts_with(p)) {
        return Some("it holds Rattib itself".into());
    }
    None
}

fn move_to_trash(e: &Engine, a: &Value, c: &Ctx) -> Res {
    let given = strings(a, "paths");
    if given.is_empty() {
        return Err("`paths` must be a list of full paths.".into());
    }
    if given.len() > 200 {
        return Err("At most 200 paths per call.".into());
    }
    e.sync();
    let mut refused: Vec<Value> = Vec::new();
    let mut found: Vec<PathBuf> = Vec::new();
    for g in &given {
        let p = expand(g);
        let no = |why: String| json!({"path": p.to_string_lossy(), "reason": why});
        if let Some(why) = keep_reason(e, &p) {
            refused.push(no(why));
            continue;
        }
        if std::fs::symlink_metadata(&p).is_err() {
            refused.push(no("it does not exist (any more)".into()));
            continue;
        }
        if found.iter().any(|o| p.starts_with(o)) {
            continue; // already going, or inside a folder that is
        }
        found.push(p);
    }
    // a folder given after something inside it: the folder is the question to ask
    let all = found.clone();
    found.retain(|p| !all.iter().any(|o| o != p && p.starts_with(o)));

    // ---- what removing each of them would do
    let until = Instant::now() + LOOK;
    let mut ok: Vec<(PathBuf, Impact)> = Vec::new();
    for p in found {
        let what = crate::impact::of(&p, &e.app.index, until);
        // (this tool only ever moves to the bin: what would really be destroyed is not even asked about)
        if platform::bin_takes(&p, what.bytes) {
            ok.push((p, what));
        } else {
            refused.push(json!({"path": p.to_string_lossy(), "reason": NO_BIN}));
        }
    }

    // ---- the person at the computer decides, item by item
    let items: Vec<crate::approve::Item> = ok
        .iter()
        .enumerate()
        .map(|(i, (p, what))| crate::approve::Item {
            // (by position: two paths can look the same as text)
            id: i.to_string(),
            name: p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| p.to_string_lossy().into_owned()),
            detail: p.parent().map(|d| d.to_string_lossy().into_owned()).unwrap_or_default(),
            label: false,
            impact: what.clone(),
        })
        .collect();
    let asked = ok.len();
    let yes: HashSet<String> = e.approval(c, false, items)?.into_iter().collect();
    let mut left: Vec<String> = Vec::new();
    let mut go: Vec<(PathBuf, u64)> = Vec::new();
    for (i, (p, what)) in ok.into_iter().enumerate() {
        if !yes.contains(&i.to_string()) {
            left.push(p.to_string_lossy().into_owned());
        } else if let Some(why) = keep_reason(e, &p) {
            // (looked at again: minutes may have passed while the window was open)
            refused.push(json!({"path": p.to_string_lossy(), "reason": why}));
        } else {
            go.push((p, what.bytes));
        }
    }

    let mut moved: Vec<String> = Vec::new();
    let mut freed = 0u64;
    if !go.is_empty() {
        if e.app.busy.swap(true, Relaxed) {
            return Err("busy".into());
        }
        let paths: Vec<PathBuf> = go.iter().map(|o| o.0.clone()).collect();
        let err = platform::trash(&paths).err();
        {
            let mut g = e.app.index.write().unwrap();
            for (p, size) in &go {
                let gone = std::fs::symlink_metadata(p).is_err();
                if let Some(ix) = g.as_mut() {
                    match ix.find_path(p) {
                        Some((true, d)) => ix.refresh_dir(d),
                        Some((false, f)) if gone => ix.mark_file_deleted(f),
                        _ => {}
                    }
                }
                if gone {
                    moved.push(p.to_string_lossy().into_owned());
                    freed += size;
                } else {
                    refused.push(json!({"path": p.to_string_lossy(), "reason": err.clone().unwrap_or_else(|| "it is still there (in use, or no permission)".into())}));
                }
            }
        }
        e.app.busy.store(false, Relaxed);
    }
    if !moved.is_empty() {
        crate::save_later(&e.app);
        e.flush();
    }
    let mut out = json!({"moved": moved.len(), "moved_paths": moved, "size": human(freed), "bytes": freed});
    out["note"] = json!(if asked == 0 {
        "None of these paths can be removed, so the user was not asked."
    } else if yes.is_empty() {
        NOT_APPROVED
    } else if left.is_empty() {
        "The user approved these on their screen. They are in the Recycle Bin / Trash and can be restored from there; the disk space comes back when the bin is emptied."
    } else {
        "The user approved only part of the list on their screen. What they approved is in the Recycle Bin / Trash and can be restored from there; the rest stays, do not ask for it again unless they tell you to."
    });
    if !left.is_empty() {
        out["not_approved_by_user"] = json!(left);
    }
    if !refused.is_empty() {
        out["not_moved"] = json!(refused);
    }
    Ok(out)
}

fn clean_up(e: &Engine, a: &Value, c: &Ctx) -> Res {
    e.need_index()?;
    let ids = strings(a, "ids");
    if ids.is_empty() {
        return Err("`ids` must be a list of ids from `cleanup_plan`.".into());
    }
    let plan = e.get("/api/recs", &[])?;
    let known = plan["items"].as_array().map(|a| a.as_slice()).unwrap_or(&[]);
    let (mut ask, mut refused): (Vec<&Value>, Vec<Value>) = (vec![], vec![]);
    for id in &ids {
        match known.iter().find(|k| k["id"] == id.as_str()) {
            None => refused.push(json!({"id": id, "reason": "no such id in `cleanup_plan`"})),
            Some(k) if k["group"] != "safe" || !matches!(k["action"].as_str(), Some("clean" | "recycle")) => {
                refused.push(json!({"id": id, "reason": "needs the user's judgement: let them choose paths, then use `move_to_trash`"}))
            }
            Some(k) if k["size"].as_u64().unwrap_or(0) == 0 && k["count"].as_u64().unwrap_or(0) == 0 => {
                refused.push(json!({"id": id, "reason": "there is nothing in it to delete"}))
            }
            Some(k) if ask.iter().any(|o| o["id"] == k["id"]) => {}
            Some(k) => ask.push(k),
        }
    }
    // ---- the person at the computer decides, suggestion by suggestion
    let items: Vec<crate::approve::Item> = ask
        .iter()
        .map(|k| {
            let first = k["targets"][0]["p"].as_str().unwrap_or("");
            let more = (k["n_targets"].as_u64().unwrap_or(0)).saturating_sub(1);
            crate::approve::Item {
                id: k["id"].as_str().unwrap_or("").to_string(),
                // (one of Rattib's own names: the window shows it in the user's language)
                name: k["title"].as_str().unwrap_or("").to_string(),
                detail: if more > 0 && !first.is_empty() { format!("{first}  (+{more})") } else { first.to_string() },
                label: true,
                impact: Impact {
                    plan: k["id"].as_str().unwrap_or("").to_string(),
                    files: k["count"].as_u64().unwrap_or(0),
                    bytes: k["size"].as_u64().unwrap_or(0),
                    ..Default::default()
                },
            }
        })
        .collect();
    let asked = ask.len();
    let yes = e.approval(c, true, items)?;
    let left: Vec<&Value> = ask.iter().map(|k| &k["id"]).filter(|id| !yes.iter().any(|y| *id == y.as_str())).collect();
    let mut out = json!({});
    if !yes.is_empty() {
        let r = e.post("/api/recs/clean", json!({"ids": yes, "gen": plan["gen"]}))?;
        e.flush();
        let freed = r["freed"].as_u64().unwrap_or(0);
        out = json!({"cleaned": yes, "freed": human(freed), "freed_bytes": freed});
        let failed = r["failed"].as_u64().unwrap_or(0);
        if failed > 0 {
            out["could_not_delete"] = json!(failed);
            out["note"] = json!(if plan["admin"] == true {
                "Some files are in use by running programs and were left alone; that is normal."
            } else {
                "Some files are in use or need administrator rights and were left alone; that is normal."
            });
        }
        if let Some(err) = r["error"].as_str() {
            out["first_error"] = json!(err);
        }
    } else if asked > 0 {
        out["cleaned"] = json!([]);
        out["note"] = json!(NOT_APPROVED);
    }
    if !left.is_empty() && !yes.is_empty() {
        out["not_approved_by_user"] = json!(left);
    }
    if !refused.is_empty() {
        out["refused"] = json!(refused);
    }
    Ok(out)
}

// ------------------------------------------------------------------ prompts

struct Prompt {
    name: &'static str,
    title: &'static str,
    about: &'static str,
    /// (name, description) of the one optional argument
    arg: Option<(&'static str, &'static str)>,
    text: &'static str,
}

static PROMPTS: &[Prompt] = &[
    Prompt {
        name: "free_up_space",
        title: "Free up disk space",
        about: "Find what is eating the disk and propose what to remove, safest first.",
        arg: None,
        text: "Help me free up disk space on this computer with the Rattib tools.\n\
               1. Call `status` (rescan first if there is no scan or it is more than a day old).\n\
               2. Call `cleanup_plan`, then look for the big things with `list_folder` and `largest_files`.\n\
               3. Show me a short table: what it is, where, its size, and how safe it is to remove. Safe caches first.\n\
               Do not remove anything until I have said yes to the exact items.",
    },
    Prompt {
        name: "find_file",
        title: "Find a file",
        about: "Find a file or folder from a rough description of its name.",
        arg: Some(("what", "What you remember: part of the name, the type, roughly when or how big.")),
        text: "Find this on my computer with Rattib's `search_files`: {what}\n\
               Names are matched, not contents, so try a few spellings and patterns (and `kind`, `min_size_mb`, `sort: date`) \
               before giving up. Show me the best candidates with full path, size and date, and offer to open the folder \
               with `show_in_file_manager`.",
    },
    Prompt {
        name: "health_check",
        title: "Check this computer",
        about: "A short health report: disks, memory, load and free space.",
        arg: None,
        text: "Give me a short health check of this computer using Rattib: call `system_info` and `status`. Tell me in plain \
               language about disk health and temperature, how full each drive is, memory and CPU load right now, and \
               anything I should act on. Keep it to what matters.",
    },
];

// ------------------------------------------------------------------ MCP over stdio

type RpcErr = (i64, String, Option<Value>);

fn rpc_error(id: Value, code: i64, msg: &str, data: Option<Value>) -> Value {
    let mut e = json!({"code": code, "message": msg});
    if let Some(d) = data {
        e["data"] = d;
    }
    json!({"jsonrpc": "2.0", "id": id, "error": e})
}

fn server_info() -> Value {
    json!({"name": "rattib", "title": "Rattib", "version": crate::VERSION})
}

fn versions() -> Vec<&'static str> {
    MODERN.iter().chain(LEGACY).copied().collect()
}

pub struct Server {
    engine: Engine,
    out: Mutex<Box<dyn Write + Send>>,
    /// an `initialize` handshake happened: the client is of the older kind
    legacy: AtomicBool,
    /// "allow changes" as the client last saw it (2 = not yet known)
    allowed: AtomicU8,
    /// in-flight tool calls, by request id, with their cancel flag
    calls: Mutex<HashMap<String, Arc<AtomicBool>>>,
    active: AtomicUsize,
    /// what the client calls itself (shown to the user when it asks to remove something)
    client: Mutex<String>,
}

impl Server {
    pub fn new(engine: Engine, out: Box<dyn Write + Send>) -> Arc<Server> {
        Arc::new(Server { engine, out: Mutex::new(out), legacy: AtomicBool::new(false), allowed: AtomicU8::new(2), calls: Mutex::new(HashMap::new()), active: AtomicUsize::new(0), client: Mutex::new(String::new()) })
    }

    fn send(&self, v: &Value) {
        let mut o = self.out.lock().unwrap();
        // one message per line; serde_json never puts a raw newline inside a string
        let ok = serde_json::to_writer(&mut *o, v).is_ok() && o.write_all(b"\n").is_ok() && o.flush().is_ok();
        if !ok {
            // the client is gone
            drop(o);
            self.engine.shutdown();
            std::process::exit(0);
        }
    }

    /// One line from the client.
    pub fn handle(self: &Arc<Self>, line: &str) {
        let msg: Value = match serde_json::from_str(line) {
            Ok(v) => v,
            Err(_) => return self.send(&rpc_error(Value::Null, -32700, "Parse error", None)),
        };
        match msg {
            Value::Array(batch) => {
                if batch.is_empty() {
                    return self.send(&rpc_error(Value::Null, -32600, "Invalid Request", None));
                }
                let never = AtomicBool::new(false);
                let replies: Vec<Value> = batch.iter().filter_map(|m| self.answer(m, &never)).collect();
                if !replies.is_empty() {
                    self.send(&Value::Array(replies));
                }
            }
            m => {
                let id = m.get("id").filter(|i| !i.is_null()).cloned();
                match id {
                    // tools may take a while: never block the reader (it must still hear "cancel")
                    Some(id) if m["method"] == "tools/call" => {
                        let key = id.to_string();
                        let cancel = Arc::new(AtomicBool::new(false));
                        self.calls.lock().unwrap().insert(key.clone(), cancel.clone());
                        self.active.fetch_add(1, Relaxed);
                        let me = self.clone();
                        let work = move || {
                            let reply = me.answer(&m, &cancel);
                            me.calls.lock().unwrap().remove(&key);
                            // nothing more may be said about a cancelled request
                            if let Some(r) = reply.filter(|_| !cancel.load(Relaxed)) {
                                me.send(&r);
                            }
                            me.active.fetch_sub(1, Relaxed);
                        };
                        if std::thread::Builder::new().stack_size(16 << 20).spawn(work).is_err() {
                            self.active.fetch_sub(1, Relaxed);
                            self.send(&rpc_error(id, -32603, "Internal error: could not start the tool", None));
                        }
                    }
                    _ => {
                        let never = AtomicBool::new(false);
                        if let Some(r) = self.answer(&m, &never) {
                            self.send(&r);
                        }
                    }
                }
            }
        }
    }

    /// The reply to one message (none for notifications).
    fn answer(&self, m: &Value, cancel: &AtomicBool) -> Option<Value> {
        let Some(obj) = m.as_object() else {
            return Some(rpc_error(Value::Null, -32600, "Invalid Request", None));
        };
        let id = obj.get("id").filter(|i| !i.is_null()).cloned();
        let Some(method) = obj.get("method").and_then(|v| v.as_str()) else {
            // a reply to something we never asked, or not JSON-RPC at all
            let reply = obj.contains_key("result") || obj.contains_key("error");
            return if reply { None } else { Some(rpc_error(id.unwrap_or(Value::Null), -32600, "Invalid Request", None)) };
        };
        let empty = json!({});
        let params = obj.get("params").filter(|p| p.is_object()).unwrap_or(&empty);
        let Some(id) = id else {
            if method == "notifications/cancelled" {
                if let Some(flag) = self.calls.lock().unwrap().get(&params["requestId"].to_string()) {
                    flag.store(true, Relaxed);
                }
            }
            return None;
        };

        // which era is this request from?
        let meta = &params["_meta"];
        let mut modern = method == "server/discover";
        if let Some(v) = meta.get(META_VERSION) {
            let v = v.as_str().unwrap_or("");
            if MODERN.contains(&v) {
                modern = true;
                if !meta[META_CAPS].is_object() {
                    return Some(rpc_error(id, -32602, &format!("Invalid params: _meta[\"{META_CAPS}\"] is required"), None));
                }
            } else if !LEGACY.contains(&v) {
                return Some(rpc_error(id, -32022, "Unsupported protocol version", Some(json!({"supported": versions(), "requested": v}))));
            }
        }
        if !modern && method != "initialize" {
            self.watch_switch();
        }
        if modern {
            self.named(&meta[META_CLIENT]);
        }

        let result: Result<Value, RpcErr> = match method {
            "initialize" => {
                self.legacy.store(true, Relaxed);
                self.named(&params["clientInfo"]);
                self.allowed.store(self.engine.changes_allowed() as u8, Relaxed);
                let asked = params["protocolVersion"].as_str().unwrap_or("");
                Ok(json!({
                    "protocolVersion": if LEGACY.contains(&asked) { asked } else { LEGACY[0] },
                    "capabilities": {"tools": {"listChanged": true}, "prompts": {"listChanged": false}},
                    "serverInfo": server_info(),
                    "instructions": INSTRUCTIONS,
                }))
            }
            "server/discover" => Ok(json!({
                "supportedVersions": versions(),
                "capabilities": {"tools": {}, "prompts": {}},
                "instructions": INSTRUCTIONS,
                "ttlMs": 3600000, "cacheScope": "public",
            })),
            "ping" => Ok(json!({})),
            "tools/list" => {
                let mut r = json!({"tools": self.engine.tools().iter().map(|t| t.mcp()).collect::<Vec<_>>()});
                if modern {
                    // short: the user may flip "allow changes" at any time
                    r["ttlMs"] = json!(15000);
                    r["cacheScope"] = json!("public");
                }
                Ok(r)
            }
            "tools/call" => self.call(params, cancel),
            "prompts/list" => {
                let list: Vec<Value> = PROMPTS
                    .iter()
                    .map(|p| {
                        let mut o = json!({"name": p.name, "title": p.title, "description": p.about});
                        if let Some((n, d)) = p.arg {
                            o["arguments"] = json!([{"name": n, "description": d, "required": false}]);
                        }
                        o
                    })
                    .collect();
                let mut r = json!({"prompts": list});
                if modern {
                    r["ttlMs"] = json!(3600000);
                    r["cacheScope"] = json!("public");
                }
                Ok(r)
            }
            "prompts/get" => match PROMPTS.iter().find(|p| params["name"] == p.name) {
                Some(p) => {
                    let mut text = p.text.to_string();
                    if let Some((n, _)) = p.arg {
                        let v = params["arguments"][n].as_str().map(str::trim).filter(|s| !s.is_empty()).unwrap_or("(ask me what I am looking for)");
                        text = text.replace(&format!("{{{n}}}"), v);
                    }
                    Ok(json!({"description": p.about, "messages": [{"role": "user", "content": {"type": "text", "text": text}}]}))
                }
                None => Err((-32602, format!("Unknown prompt: {}", params["name"].as_str().unwrap_or("")), None)),
            },
            _ => Err((-32601, format!("Method not found: {method}"), None)),
        };
        Some(match result {
            Ok(mut r) => {
                if modern {
                    r["resultType"] = json!("complete");
                    r["_meta"][META_SERVER] = server_info();
                }
                json!({"jsonrpc": "2.0", "id": id, "result": r})
            }
            Err((code, msg, data)) => rpc_error(id, code, &msg, data),
        })
    }

    /// What the client calls itself, if it says.
    fn named(&self, info: &Value) {
        let name = info["title"].as_str().filter(|s| !s.trim().is_empty()).or_else(|| info["name"].as_str()).unwrap_or("").trim();
        if !name.is_empty() {
            *self.client.lock().unwrap() = name.to_string();
        }
    }

    /// Older clients keep the tool list until told it changed.
    fn watch_switch(&self) {
        if !self.legacy.load(Relaxed) {
            return;
        }
        let now = self.engine.changes_allowed() as u8;
        let was = self.allowed.swap(now, Relaxed);
        if was != 2 && was != now {
            self.send(&json!({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"}));
        }
    }

    fn call(&self, params: &Value, cancel: &AtomicBool) -> Result<Value, RpcErr> {
        let name = params["name"].as_str().ok_or((-32602, "Invalid params: `name` is required".to_string(), None))?;
        let tool = self.engine.tool(name).ok_or((-32602, format!("Unknown tool: {name}"), None))?;
        let empty = json!({});
        let args = match params.get("arguments") {
            None | Some(Value::Null) => &empty,
            Some(a) if a.is_object() => a,
            Some(_) => return Err((-32602, "Invalid params: `arguments` must be an object".into(), None)),
        };
        let token = params["_meta"]["progressToken"].clone();
        let report = |done: f64, total: Option<f64>, msg: &str| {
            if token.is_null() || cancel.load(Relaxed) {
                return;
            }
            let mut p = json!({"progressToken": token, "progress": done, "message": msg});
            if let Some(t) = total {
                p["total"] = json!(t);
            }
            self.send(&json!({"jsonrpc": "2.0", "method": "notifications/progress", "params": p}));
        };
        let ctx = Ctx::new(cancel, &report).by(&self.client.lock().unwrap());
        Ok(match self.engine.run(tool, args, &ctx) {
            Ok(v) => json!({"content": [{"type": "text", "text": v.to_string()}], "isError": false}),
            // said to the model, so it can correct itself
            Err(e) => json!({"content": [{"type": "text", "text": e}], "isError": true}),
        })
    }

    /// The client closed our input: let short calls finish, stop the rest.
    fn finish(&self) {
        let t0 = Instant::now();
        while self.active.load(Relaxed) > 0 && t0.elapsed() < Duration::from_secs(10) {
            std::thread::sleep(Duration::from_millis(20));
        }
        for flag in self.calls.lock().unwrap().values() {
            flag.store(true, Relaxed);
        }
        self.engine.shutdown();
    }
}

fn serve(force: Option<bool>) -> i32 {
    let server = Server::new(Engine::new(force), Box::new(std::io::stdout()));
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let mut buf: Vec<u8> = Vec::new();
    loop {
        buf.clear();
        match input.read_until(b'\n', &mut buf) {
            Ok(0) | Err(_) => break,
            Ok(_) => {}
        }
        let line = String::from_utf8_lossy(&buf);
        let line = line.trim().trim_start_matches('\u{feff}');
        if !line.is_empty() {
            server.handle(line);
        }
    }
    server.finish();
    0
}

// ------------------------------------------------------------------ plain JSON, for any other model

/// A terminal window gets our output even though the Windows build has no console of its own.
#[cfg(windows)]
fn console() {
    use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};
    use windows_sys::Win32::System::Console::{AttachConsole, GetStdHandle, SetConsoleOutputCP, SetStdHandle, ATTACH_PARENT_PROCESS, STD_ERROR_HANDLE, STD_OUTPUT_HANDLE};
    unsafe {
        let missing = |h: windows_sys::Win32::Foundation::HANDLE| h.is_null() || h == INVALID_HANDLE_VALUE;
        if !missing(GetStdHandle(STD_OUTPUT_HANDLE)) {
            return; // piped or redirected: exactly what a program calling us wants
        }
        if AttachConsole(ATTACH_PARENT_PROCESS) == 0 {
            return;
        }
        let name: Vec<u16> = "CONOUT$\0".encode_utf16().collect();
        let h = CreateFileW(name.as_ptr(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, std::ptr::null(), OPEN_EXISTING, 0, std::ptr::null_mut());
        if !missing(h) {
            SetStdHandle(STD_OUTPUT_HANDLE, h);
            if missing(GetStdHandle(STD_ERROR_HANDLE)) {
                SetStdHandle(STD_ERROR_HANDLE, h);
            }
            SetConsoleOutputCP(65001);
        }
    }
}
#[cfg(not(windows))]
fn console() {}

/// The tools in the shape each family of models expects.
pub fn tools_json(e: &Engine, style: &str) -> Result<Value, String> {
    let tools = e.tools();
    Ok(match style {
        "" | "openai" => json!(tools.iter().map(|t| json!({"type": "function", "function": {"name": t.name, "description": t.about, "parameters": t.schema()}})).collect::<Vec<_>>()),
        "anthropic" | "claude" => json!(tools.iter().map(|t| json!({"name": t.name, "description": t.about, "input_schema": t.schema()})).collect::<Vec<_>>()),
        "mcp" => json!(tools.iter().map(|t| t.mcp()).collect::<Vec<_>>()),
        other => return Err(format!("unknown format `{other}`: use openai, anthropic or mcp")),
    })
}

fn print(v: &Value) {
    use std::io::IsTerminal;
    let out = std::io::stdout();
    let s = if out.is_terminal() { serde_json::to_string_pretty(v) } else { serde_json::to_string(v) }.unwrap_or_default();
    let mut o = out.lock();
    let _ = writeln!(o, "{s}");
    let _ = o.flush();
}

/// The arguments of `--call`: `name=value` pairs (a repeated name makes a list), one JSON
/// object, or `-` for JSON on stdin. Pairs survive every shell's quoting rules; JSON often does not.
fn call_args(rest: &[&str]) -> Option<Value> {
    let json_text = match rest.first().copied() {
        None => return Some(json!({})),
        Some("-") => std::io::read_to_string(std::io::stdin()).ok()?,
        Some(s) if s.trim_start().starts_with('{') && rest.len() == 1 => s.to_string(),
        Some(_) => {
            let mut o = serde_json::Map::new();
            for pair in rest {
                let (k, v) = pair.split_once('=')?;
                let (k, v) = (k.trim().to_string(), json!(v));
                match o.remove(&k) {
                    None => o.insert(k, v),
                    Some(Value::Array(mut list)) => {
                        list.push(v);
                        o.insert(k, Value::Array(list))
                    }
                    Some(first) => o.insert(k, json!([first, v])),
                };
            }
            return Some(Value::Object(o));
        }
    };
    let t = json_text.trim().trim_start_matches('\u{feff}');
    match serde_json::from_str(if t.is_empty() { "{}" } else { t }) {
        Ok(v @ Value::Object(_)) => Some(v),
        _ => None,
    }
}

const USAGE: &str = "Rattib for language models

  rattib --mcp [--read-only | --allow-changes]
      Model Context Protocol server on stdin/stdout.
      Claude Code:   claude mcp add --scope user rattib -- <path to rattib> --mcp
      Other clients: {\"mcpServers\": {\"rattib\": {\"command\": \"<path to rattib>\", \"args\": [\"--mcp\"]}}}

  rattib --tools [openai | anthropic | mcp]
      The tools as JSON, ready to pass to a model that supports function calling.

  rattib --call <tool> [name=value ... | '{\"json\": \"object\"}' | -]
      Run one tool and print its result as JSON, e.g.
          rattib --call search_files \"query=*.pdf\" limit=5
          rattib --call move_to_trash \"paths=C:\\a.tmp\" \"paths=C:\\b.tmp\"
      \"-\" reads a JSON object from stdin. Exit code 0 = result, 1 = the tool
      reported an error, 2 = wrong usage.

Removing files is off unless the user allowed it in the app (Connect to AI page) or --allow-changes is given.
Either way, move_to_trash and clean_up remove nothing by themselves: each call opens a window on this
computer's screen that shows what would go, and only what the person there ticks and confirms is
removed. No flag skips that.
";

/// `rattib --mcp | --tools | --call …`; returns the exit code.
pub fn main(mode: &str) -> i32 {
    let args: Vec<String> = std::env::args().skip(2).collect();
    let force = if args.iter().any(|a| a == "--read-only") {
        Some(false)
    } else if args.iter().any(|a| a == "--allow-changes") {
        Some(true)
    } else {
        None
    };
    let rest: Vec<&str> = args.iter().map(|a| a.as_str()).filter(|a| *a != "--read-only" && *a != "--allow-changes").collect();
    if mode == "--mcp" {
        return serve(force);
    }
    console();
    match mode {
        "--tools" => match tools_json(&Engine::new(force), rest.first().copied().unwrap_or("")) {
            Ok(v) => {
                print(&v);
                0
            }
            Err(e) => {
                eprintln!("rattib: {e}");
                2
            }
        },
        "--call" => {
            let Some(name) = rest.first() else {
                eprint!("{USAGE}");
                return 2;
            };
            let e = Engine::new(force);
            let Some(tool) = e.tool(name) else {
                eprintln!("rattib: unknown tool `{name}`. Tools: {}", TOOLS.iter().map(|t| t.name).collect::<Vec<_>>().join(", "));
                return 2;
            };
            let Some(args) = call_args(&rest[1..]) else {
                eprintln!("rattib: give the arguments as name=value pairs (\"query=*.pdf\" limit=5), as one JSON object, or as - to read JSON from stdin");
                return 2;
            };
            let never = AtomicBool::new(false);
            let quiet = |_: f64, _: Option<f64>, _: &str| {};
            let res = e.run(tool, &args, &Ctx::new(&never, &quiet).by("rattib --call"));
            e.shutdown();
            match res {
                Ok(v) => {
                    print(&v);
                    0
                }
                Err(err) => {
                    print(&json!({"error": err}));
                    1
                }
            }
        }
        _ => {
            print!("{USAGE}");
            0
        }
    }
}

// ------------------------------------------------------------------ what the app shows on its "Connect to AI" page

/// The program to point other tools at: the installed copy when there is one.
pub fn exe_path() -> String {
    #[cfg(windows)]
    let own = std::env::current_exe().ok();
    #[cfg(not(windows))]
    let own = platform::self_exe().ok();
    platform::installed_exe().or(own).map(|p| p.to_string_lossy().into_owned()).unwrap_or_else(|| "rattib".into())
}

/// One line to paste into a terminal.
pub fn claude_command(exe: &str) -> String {
    format!("claude mcp add --scope user rattib -- \"{exe}\" --mcp")
}

/// The block every other MCP client wants in its settings file.
pub fn config_json(exe: &str) -> String {
    // written out by hand to keep "command" before "args", the order people expect
    format!("{{\n  \"mcpServers\": {{\n    \"rattib\": {{\n      \"command\": {},\n      \"args\": [\"--mcp\"]\n    }}\n  }}\n}}", json!(exe))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::index::Progress;

    #[derive(Clone, Default)]
    struct Sink(Arc<Mutex<Vec<u8>>>);
    impl Write for Sink {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    impl Sink {
        fn lines(&self) -> Vec<Value> {
            let b = self.0.lock().unwrap();
            String::from_utf8_lossy(&b).lines().map(|l| serde_json::from_str(l).expect("every line is JSON")).collect()
        }
        /// Wait for the reply to request `id`.
        fn reply(&self, id: Value) -> Value {
            // (generous: other tests measure real cache folders on the same thread pool)
            for _ in 0..6000 {
                if let Some(v) = self.lines().into_iter().find(|v| v["id"] == id && v.get("method").is_none()) {
                    return v;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            panic!("no reply to {id}");
        }
    }

    /// An engine over a small scanned folder (in memory only).
    fn engine(tag: &str, force: bool) -> (Engine, PathBuf) {
        let d = std::env::temp_dir().join(format!("rattib_mcp_{tag}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("docs/old")).unwrap();
        std::fs::create_dir_all(d.join("media")).unwrap();
        std::fs::write(d.join("docs/report 2024.pdf"), vec![1u8; 3000]).unwrap();
        std::fs::write(d.join("docs/old/Report draft.PDF"), vec![2u8; 1000]).unwrap();
        std::fs::write(d.join("media/holiday.mp4"), vec![3u8; 50_000]).unwrap();
        std::fs::write(d.join("media/copy of holiday.mp4"), vec![3u8; 50_000]).unwrap();
        std::fs::write(d.join("notes.txt"), b"hello").unwrap();
        let mut e = Engine::new(Some(force));
        e.detached = true;
        *e.app.index.write().unwrap() = Some(crate::index::scan(&[d.clone()], &Progress::default(), 1));
        (e, d)
    }

    fn run(e: &Engine, name: &str, args: Value) -> Res {
        let never = AtomicBool::new(false);
        let quiet = |_: f64, _: Option<f64>, _: &str| {};
        e.run(e.tool(name).unwrap(), &args, &Ctx::new(&never, &quiet))
    }

    #[test]
    fn dates_and_sizes() {
        assert_eq!(date(0), "");
        assert_eq!(date(951782400), "2000-02-29");
        assert_eq!(date(1798675200), "2026-12-31");
        assert_eq!(date_time(1700000000), "2023-11-14 22:13 UTC");
        assert_eq!(human(999), "999 B");
        assert_eq!(human(1536), "1.50 KB");
        assert_eq!(human(5 << 30), "5.00 GB");
        assert_eq!(human(250 << 20), "250 MB");
        assert_eq!(span(45), "45 s");
        assert_eq!(span(7200), "2 h");
    }

    #[test]
    fn tools_answer_from_the_index() {
        let (e, d) = engine("tools", false);
        let r = run(&e, "search_files", json!({"query": "report"})).unwrap();
        assert_eq!(r["total_matches"], 2);
        let top = &r["results"][0];
        assert!(top["path"].as_str().unwrap().starts_with(d.to_str().unwrap()), "{top}");
        assert_eq!(top["type"], "file");
        assert_eq!(top["kind"], "document");
        // pattern, kind, and numbers sent as text
        let r = run(&e, "search_files", json!({"query": "*.mp4", "kind": "video", "limit": "1"})).unwrap();
        assert_eq!((r["total_matches"].as_u64(), r["returned"].as_u64()), (Some(2), Some(1)));
        assert!(r["note"].as_str().unwrap().contains("more matches"));
        assert!(run(&e, "search_files", json!({"kind": "spreadsheet"})).unwrap_err().contains("Unknown kind"));

        let r = run(&e, "list_folder", json!({"path": d.to_str().unwrap()})).unwrap();
        assert_eq!(r["bytes"], 104_005);
        assert_eq!(r["folders"][0]["path"], d.join("media").to_str().unwrap());
        assert_eq!(r["folders"][0]["bytes"], 100_000);
        assert_eq!(r["files"][0]["path"], d.join("notes.txt").to_str().unwrap());
        let top = run(&e, "list_folder", json!({})).unwrap();
        assert_eq!(top["folders"][0]["path"], d.to_str().unwrap());
        assert!(run(&e, "list_folder", json!({"path": "/no/such/folder"})).unwrap_err().contains("not in the scan"));

        let r = run(&e, "largest_files", json!({"under": d.join("docs").to_str().unwrap()})).unwrap();
        assert_eq!(r["matching_files"], 2);
        assert_eq!(r["results"][0]["bytes"], 3000);

        let r = run(&e, "file_types", json!({})).unwrap();
        assert_eq!(r["kinds"][0]["name"], "video");
        assert_eq!(r["top_extensions"][0]["name"], ".mp4");

        let r = run(&e, "find_duplicates", json!({"min_size_mb": 0.01})).unwrap();
        assert_eq!(r["finished"], true);
        assert_eq!(r["groups_found"], 1);
        assert_eq!(r["groups"][0]["copies"], 2);
        assert_eq!(r["wasted_bytes"], 50_000);

        let r = run(&e, "status", json!({})).unwrap();
        assert_eq!(r["changes_allowed"], false);
        assert_eq!(r["scan"]["files"], 5);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn nothing_is_removed_without_the_switch() {
        let (e, d) = engine("guard", false);
        let f = d.join("notes.txt");
        assert!(e.tools().iter().all(|t| t.kind != Kind::Write));
        let err = run(&e, "move_to_trash", json!({"paths": [f.to_str().unwrap()]})).unwrap_err();
        assert!(err.contains("switched off"), "{err}");
        assert!(run(&e, "clean_up", json!({"ids": ["temp"]})).unwrap_err().contains("switched off"));
        assert!(f.exists());
        let _ = std::fs::remove_dir_all(&d);

        // with the switch on, the dangerous paths are still refused (and nothing is touched)
        let (e, d) = engine("guard2", true);
        assert_eq!(e.tools().len(), TOOLS.len());
        let home = platform::home();
        for p in [d.clone(), home.clone(), home.join("Documents"), PathBuf::from("/"), d.join("docs").join("..").join("media")] {
            assert!(keep_reason(&e, &p).is_some(), "{} must be kept", p.display());
        }
        assert!(keep_reason(&e, &d.join("media")).is_none());
        assert!(keep_reason(&e, Path::new("relative/file.txt")).is_some());
        let r = run(&e, "move_to_trash", json!({"paths": [d.to_str().unwrap(), d.join("gone.txt").to_str().unwrap()]})).unwrap();
        assert_eq!(r["moved"], 0);
        assert_eq!(r["not_moved"].as_array().unwrap().len(), 2);
        assert!(d.join("notes.txt").exists());
        // suggestions that need the user's eye are never cleaned in bulk
        let r = run(&e, "clean_up", json!({"ids": ["old_big", "nonsense"]})).unwrap();
        assert_eq!(r["refused"].as_array().unwrap().len(), 2);
        assert!(r.get("cleaned").is_none());
        let _ = std::fs::remove_dir_all(&d);
    }

    /// The person at the screen, played by the test: what they were shown, and what they tick.
    fn person(e: &Engine, tick: impl Fn(&crate::approve::Request) -> Result<Vec<String>, String> + Send + 'static) -> Arc<Mutex<Vec<(String, bool, Vec<String>)>>> {
        let seen: Arc<Mutex<Vec<(String, bool, Vec<String>)>>> = Arc::default();
        let log = seen.clone();
        *e.answer.lock().unwrap() = Some(Box::new(move |req| {
            log.lock().unwrap().push((req.who.clone(), req.forever, req.items.iter().map(|i| format!("{}|{}", i.detail, i.name)).collect()));
            tick(req)
        }));
        seen
    }

    #[test]
    fn nothing_is_removed_unless_the_person_ticks_it() {
        let (e, d) = engine("approve", true);
        let s = |p: &Path| p.to_str().unwrap().to_string();
        // (one part at a time: "media/x" would keep its "/" on Windows, and the answer says "media\x")
        let (notes, mp4, copy) = (d.join("notes.txt"), d.join("media").join("holiday.mp4"), d.join("media").join("copy of holiday.mp4"));
        let all = json!({"paths": [s(&notes), s(&mp4), s(&copy)]});
        let there = || (notes.exists(), mp4.exists(), copy.exists());

        // nobody can be asked (no screen): an error, and everything stays
        let err = run(&e, "move_to_trash", all.clone()).unwrap_err();
        assert!(err.contains("nothing was removed"), "{err}");
        assert_eq!(there(), (true, true, true));

        // asked, and the answer is no
        let seen = person(&e, |_| Ok(vec![]));
        let r = run(&e, "move_to_trash", all.clone()).unwrap();
        assert_eq!(r["moved"], 0, "{r}");
        assert!(r["note"].as_str().unwrap().contains("did not approve"), "{r}");
        assert_eq!(r["not_approved_by_user"].as_array().unwrap().len(), 3);
        assert_eq!(there(), (true, true, true));
        {
            let seen = seen.lock().unwrap();
            // they saw every item, by name and place, and that it goes to the bin
            assert_eq!(seen.len(), 1);
            assert!(!seen[0].1);
            assert_eq!(seen[0].2, vec![format!("{}|notes.txt", s(&d)), format!("{}|holiday.mp4", s(&d.join("media"))), format!("{}|copy of holiday.mp4", s(&d.join("media")))]);
        }

        // a model that asks again straight after a no does not get another window
        let err = run(&e, "move_to_trash", all.clone()).unwrap_err();
        assert!(err.contains("refused") && err.contains("not asked again"), "{err}");
        assert_eq!(seen.lock().unwrap().len(), 1);
        assert_eq!(there(), (true, true, true));
        *e.refused_at.lock().unwrap() = None;

        // an answer naming something that was not in the question changes nothing
        person(&e, |_| Ok(vec!["7".into(), "/etc/passwd".into(), "-1".into()]));
        let r = run(&e, "move_to_trash", all.clone()).unwrap();
        assert_eq!(r["moved"], 0, "{r}");
        assert_eq!(there(), (true, true, true));
        *e.refused_at.lock().unwrap() = None;

        // the window could not be shown at all
        person(&e, |_| Err("Could not show the approval window on this computer's screen, so nothing was removed.".into()));
        assert!(run(&e, "move_to_trash", all.clone()).is_err());
        assert_eq!(there(), (true, true, true));

        // they tick one of the three: that one goes, the other two stay
        person(&e, |req| Ok(vec![req.items.iter().find(|i| i.name == "copy of holiday.mp4").unwrap().id.clone()]));
        let r = run(&e, "move_to_trash", all.clone()).unwrap();
        let trash_works = r["moved"] == 1;
        if trash_works {
            assert_eq!(r["moved_paths"], json!([s(&copy)]), "{r}");
            assert_eq!(r["not_approved_by_user"], json!([s(&notes), s(&mp4)]), "{r}");
            assert_eq!(there(), (true, true, false));
        } else {
            // (a machine without a trash can: it is reported, and still nothing else went)
            assert_eq!(r["not_moved"].as_array().unwrap().len(), 1, "{r}");
            assert_eq!(there(), (true, true, true));
        }

        // a folder and something inside it: one question, about the folder
        let seen = person(&e, |_| Ok(vec![]));
        run(&e, "move_to_trash", json!({"paths": [s(&mp4), s(&d.join("media"))]})).unwrap();
        assert_eq!(seen.lock().unwrap()[0].2, vec![format!("{}|media", s(&d))]);
        assert!(mp4.exists());
        *e.refused_at.lock().unwrap() = None;

        // two windows at once are not a thing
        e.asking.store(true, Relaxed);
        let err = run(&e, "move_to_trash", all.clone()).unwrap_err();
        assert!(err.contains("already looking"), "{err}");
        e.asking.store(false, Relaxed);
        assert!(notes.exists() && mp4.exists());

        // clean-up: without a screen nothing is deleted either (and "review" ids never reach the person)
        *e.answer.lock().unwrap() = None;
        let plan = run(&e, "cleanup_plan", json!({})).unwrap();
        let safe: Vec<String> = plan["suggestions"].as_array().map(|a| a.iter().filter(|s| s["safety"] == "safe").filter_map(|s| s["id"].as_str().map(String::from)).collect()).unwrap_or_default();
        if let Some(id) = safe.first() {
            let err = run(&e, "clean_up", json!({"ids": [id]})).unwrap_err();
            assert!(err.contains("nothing was removed"), "{err}");
            let plan_id = id.clone();
            let seen = person(&e, move |req| {
                assert_eq!(req.items[0].impact.plan, plan_id, "the window explains each suggestion by its id");
                Ok(vec![])
            });
            let r = run(&e, "clean_up", json!({"ids": [id, "old_big"]})).unwrap();
            assert_eq!(r["cleaned"], json!([]), "{r}");
            assert!(r["note"].as_str().unwrap().contains("did not approve"), "{r}");
            let seen = seen.lock().unwrap();
            assert!(seen[0].1, "clean-up is for good, and the window says so");
            assert_eq!(seen[0].2.len(), 1);
        }
        let _ = std::fs::remove_dir_all(&d);
    }

    /// Before they can tick anything, the person reads what would go: as it is now, not as it was scanned.
    #[test]
    fn the_person_is_told_what_removing_does() {
        let (e, d) = engine("impact", true);
        let told: Arc<Mutex<Vec<Impact>>> = Arc::default();
        let log = told.clone();
        *e.answer.lock().unwrap() = Some(Box::new(move |req| {
            log.lock().unwrap().extend(req.items.iter().map(|i| i.impact.clone()));
            Ok(vec![])
        }));
        let (media, notes) = (d.join("media"), d.join("notes.txt"));
        std::fs::write(media.join("added later.jpg"), vec![4u8; 10]).unwrap();
        run(&e, "move_to_trash", json!({"paths": [media.to_str().unwrap(), notes.to_str().unwrap()]})).unwrap();
        let told = told.lock().unwrap();
        assert_eq!((told[0].folder, told[0].files, told[0].bytes), (true, 3, 100_010), "{told:?}");
        assert_eq!((told[0].videos, told[0].images, told[0].docs), (2, 1, 0), "{told:?}");
        assert_eq!((told[1].folder, told[1].files, told[1].bytes, told[1].docs), (false, 1, 5, 1), "{told:?}");
        assert!(told.iter().all(|i| i.changed > 0 && i.plan.is_empty()), "{told:?}");
        assert!(notes.exists() && media.join("added later.jpg").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn the_window_is_told_who_asks() {
        let (e, d) = engine("who", true);
        let seen = person(&e, |_| Ok(vec![]));
        let sink = Sink::default();
        let s = Server::new(e, Box::new(sink.clone()));
        s.handle(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"claude-code","title":"Claude\u0007 Code","version":"2"}}}"#);
        let call = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "move_to_trash", "arguments": {"paths": [d.join("notes.txt").to_str().unwrap()]}}});
        s.handle(&call.to_string());
        let r = sink.reply(json!(2));
        assert_eq!(r["result"]["isError"], false, "{r}");
        assert!(r["result"]["content"][0]["text"].as_str().unwrap().contains("did not approve"), "{r}");
        assert_eq!(seen.lock().unwrap()[0].0, "Claude Code");
        assert!(d.join("notes.txt").exists());
        let _ = std::fs::remove_dir_all(&d);
    }

    fn server(tag: &str) -> (Arc<Server>, Sink, PathBuf) {
        let (e, d) = engine(tag, false);
        let sink = Sink::default();
        (Server::new(e, Box::new(sink.clone())), sink, d)
    }

    #[test]
    fn older_clients_shake_hands_first() {
        let (s, out, d) = server("legacy");
        s.handle(r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}"#);
        let r = out.reply(json!(1));
        assert_eq!(r["result"]["protocolVersion"], "2025-06-18");
        assert_eq!(r["result"]["serverInfo"]["name"], "rattib");
        assert!(r["result"]["capabilities"]["tools"].is_object());
        assert!(r["result"].get("resultType").is_none());
        // a version we never heard of: answer with the newest handshake version we speak
        s.handle(r#"{"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2031-01-01"}}"#);
        assert_eq!(out.reply(json!(2))["result"]["protocolVersion"], LEGACY[0]);
        s.handle(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#);
        s.handle(r#"{"jsonrpc":"2.0","id":3,"method":"ping"}"#);
        assert_eq!(out.reply(json!(3))["result"], json!({}));

        s.handle(r#"{"jsonrpc":"2.0","id":4,"method":"tools/list"}"#);
        let tools = out.reply(json!(4))["result"]["tools"].as_array().unwrap().clone();
        let names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert!(names.contains(&"search_files") && !names.contains(&"move_to_trash"), "{names:?}");
        for t in &tools {
            assert_eq!(t["inputSchema"]["type"], "object", "{t}");
            assert!(t["description"].as_str().unwrap().len() > 40);
            assert_eq!(t["annotations"]["readOnlyHint"], !["rescan", "show_in_file_manager"].contains(&t["name"].as_str().unwrap()));
        }

        s.handle(r#"{"jsonrpc":"2.0","id":"c1","method":"tools/call","params":{"name":"search_files","arguments":{"query":"holiday"}}}"#);
        let r = out.reply(json!("c1"));
        assert_eq!(r["result"]["isError"], false);
        let body: Value = serde_json::from_str(r["result"]["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(body["total_matches"], 2);

        // a tool that cannot do it says so to the model; a tool that does not exist is a protocol error
        s.handle(r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"move_to_trash","arguments":{"paths":["/x/y"]}}}"#);
        let r = out.reply(json!(6));
        assert_eq!(r["result"]["isError"], true);
        assert!(r["result"]["content"][0]["text"].as_str().unwrap().contains("switched off"));
        s.handle(r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"format_disk"}}"#);
        assert_eq!(out.reply(json!(7))["error"]["code"], -32602);
        s.handle(r#"{"jsonrpc":"2.0","id":8,"method":"resources/list"}"#);
        assert_eq!(out.reply(json!(8))["error"]["code"], -32601);
        s.handle("{not json");
        assert!(out.lines().iter().any(|v| v["error"]["code"] == -32700 && v["id"].is_null()));

        s.handle(r#"{"jsonrpc":"2.0","id":9,"method":"prompts/list"}"#);
        assert_eq!(out.reply(json!(9))["result"]["prompts"].as_array().unwrap().len(), PROMPTS.len());
        s.handle(r#"{"jsonrpc":"2.0","id":10,"method":"prompts/get","params":{"name":"find_file","arguments":{"what":"my tax return"}}}"#);
        assert!(out.reply(json!(10))["result"]["messages"][0]["content"]["text"].as_str().unwrap().contains("my tax return"));

        // batches (2025-03-26): one array back, nothing for notifications
        s.handle(r#"[{"jsonrpc":"2.0","id":11,"method":"ping"},{"jsonrpc":"2.0","method":"notifications/initialized"},{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"file_types"}}]"#);
        let batch = out.lines().into_iter().find(|v| v.is_array()).expect("a batch reply");
        assert_eq!(batch.as_array().unwrap().len(), 2);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn newer_clients_need_no_handshake() {
        let (s, out, d) = server("modern");
        let meta = r#""_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}"#;
        s.handle(&format!(r#"{{"jsonrpc":"2.0","id":"d","method":"server/discover","params":{{{meta}}}}}"#));
        let r = out.reply(json!("d"));
        let res = &r["result"];
        assert_eq!(res["resultType"], "complete");
        assert!(res["supportedVersions"].as_array().unwrap().contains(&json!("2026-07-28")));
        assert!(res["capabilities"]["tools"].is_object());
        assert_eq!(res["_meta"][META_SERVER]["name"], "rattib");
        assert!(res["ttlMs"].as_u64().unwrap() > 0 && res["cacheScope"] == "public");

        s.handle(&format!(r#"{{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{{{meta}}}}}"#));
        let r = out.reply(json!(1));
        assert_eq!(r["result"]["resultType"], "complete");
        assert!(r["result"]["ttlMs"].is_u64() && r["result"]["tools"].as_array().unwrap().len() >= 10);

        s.handle(&format!(r#"{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"largest_files","arguments":{{"limit":1}},{meta}}}}}"#));
        let r = out.reply(json!(2));
        assert_eq!(r["result"]["resultType"], "complete");
        assert_eq!(r["result"]["isError"], false);
        assert!(r["result"]["content"][0]["text"].as_str().unwrap().contains("holiday.mp4"));
        assert_eq!(r["result"]["_meta"][META_SERVER]["version"], crate::VERSION);

        // a version nobody speaks: say which ones we do
        s.handle(r#"{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"1900-01-01","io.modelcontextprotocol/clientCapabilities":{}}}}"#);
        let r = out.reply(json!(3));
        assert_eq!(r["error"]["code"], -32022);
        assert_eq!(r["error"]["data"]["requested"], "1900-01-01");
        assert!(r["error"]["data"]["supported"].as_array().unwrap().contains(&json!("2026-07-28")));
        // the capabilities field is not optional
        s.handle(r#"{"jsonrpc":"2.0","id":4,"method":"tools/list","params":{"_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28"}}}"#);
        assert_eq!(out.reply(json!(4))["error"]["code"], -32602);
        // no stray messages: every line was a reply to a request
        assert!(out.lines().iter().all(|v| v.get("method").is_none()));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn arguments_on_the_command_line() {
        assert_eq!(call_args(&[]), Some(json!({})));
        assert_eq!(call_args(&["query=*.pdf", "limit=5"]), Some(json!({"query": "*.pdf", "limit": "5"})));
        assert_eq!(call_args(&["paths=/a b/c", "paths=/d", "paths=/e=f"]), Some(json!({"paths": ["/a b/c", "/d", "/e=f"]})));
        assert_eq!(call_args(&[r#" {"query": "x", "limit": 2}"#]), Some(json!({"query": "x", "limit": 2})));
        assert_eq!(call_args(&["no-equals-sign"]), None);
        assert_eq!(call_args(&["[1,2]"]), None);
        // text-or-number, either way round
        let a = json!({"query": 2024, "limit": "7", "under": "  "});
        assert_eq!(text(&a, "query").as_deref(), Some("2024"));
        assert_eq!(count(&a, "limit", 50, 200), 7);
        assert_eq!(text(&a, "under"), None);
        assert_eq!(strings(&json!({"paths": "/one"}), "paths"), vec!["/one"]);
    }

    #[test]
    fn what_the_app_shows() {
        assert_eq!(claude_command("/opt/rattib"), "claude mcp add --scope user rattib -- \"/opt/rattib\" --mcp");
        let c: Value = serde_json::from_str(&config_json(r"C:\Program Files\Rattib\rattib.exe")).unwrap();
        assert_eq!(c["mcpServers"]["rattib"]["command"], r"C:\Program Files\Rattib\rattib.exe");
        assert_eq!(c["mcpServers"]["rattib"]["args"][0], "--mcp");
        let (e, d) = engine("fmt", true);
        for style in ["openai", "anthropic", "mcp"] {
            assert_eq!(tools_json(&e, style).unwrap().as_array().unwrap().len(), TOOLS.len());
        }
        assert!(tools_json(&e, "xml").is_err());
        let _ = std::fs::remove_dir_all(&d);
    }
}
