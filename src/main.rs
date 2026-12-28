//! Rattib (رتّب) — fast disk search & cleanup for Windows.
//! Native desktop app: the UI is written in Slint (ui/*.slint) and rendered by
//! Slint's pure-Rust software renderer — no browser, no WebView, no network port.
#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

#[macro_use]
mod i18n;
mod dupes;
mod gui;
mod impact;
mod index;
mod approve;
mod junk;
mod mcp;
mod platform;
mod recover;
mod recs;
mod remote;
mod service;
mod sysmon;
mod ssh;
mod tray;
mod update;
mod util;

use index::*;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use util::*;

const VERSION: &str = env!("CARGO_PKG_VERSION");

struct ScanInfo {
    running: bool,
    started: Option<Instant>,
    roots: Vec<String>,
    expected: u64,
    progress: Arc<Progress>,
    last_error: Option<String>,
}

#[allow(dead_code)]
struct App {
    index: RwLock<Option<Index>>,
    scan: Mutex<ScanInfo>,
    dupes: Mutex<dupes::State>,
    dupe_ctl: Mutex<Arc<dupes::Ctl>>,
    recover: recover::Shared,
    next_gen: AtomicU64,
    loading: AtomicBool,
    busy: AtomicBool,
    saving: AtomicBool,
    save_again: AtomicBool,
    token: String,
    port: u16,
}

type Res = Result<Value, String>;

fn index_file() -> PathBuf {
    platform::data_dir().join("index.bin")
}

/// Persist the index in the background (after deletions), at most one save at a time.
fn save_later(app: &Arc<App>) {
    if app.saving.swap(true, Relaxed) {
        app.save_again.store(true, Relaxed);
        return;
    }
    let app = app.clone();
    std::thread::spawn(move || loop {
        std::thread::sleep(Duration::from_millis(800));
        app.save_again.store(false, Relaxed);
        {
            let g = app.index.read().unwrap();
            if let Some(ix) = g.as_ref() {
                let _ = ix.save(&index_file());
            }
        }
        if !app.save_again.load(Relaxed) {
            app.saving.store(false, Relaxed);
            break;
        }
    });
}

// ------------------------------------------------------------------ JSON

fn file_json(ix: &Index, f: u32) -> Value {
    let fr = &ix.files[f as usize];
    json!({
        "k": "f", "id": f, "name": &*fr.name,
        "loc": ix.dir_path(fr.dir).to_string_lossy(),
        "size": fr.size, "mtime": fr.mtime, "cloud": fr.cloud(),
        "cat": CAT_KEYS[category(&fr.name) as usize],
    })
}

fn dir_json(ix: &Index, d: u32) -> Value {
    let dr = &ix.dirs[d as usize];
    let loc = if dr.parent == 0 || dr.parent == NONE { String::new() } else { ix.dir_path(dr.parent).to_string_lossy().into_owned() };
    json!({
        "k": "d", "id": d, "name": &*dr.name, "loc": loc,
        "size": dr.size, "n": dr.nfiles, "mtime": dr.mtime,
        "denied": dr.flags & F_DENIED != 0,
    })
}

fn hit_json(ix: &Index, h: &Hit) -> Value {
    if h.0 {
        dir_json(ix, h.1)
    } else {
        file_json(ix, h.1)
    }
}

fn q_u64(q: &std::collections::HashMap<String, String>, k: &str, d: u64) -> u64 {
    q.get(k).and_then(|v| v.parse().ok()).unwrap_or(d)
}

fn with_index<T>(app: &App, f: impl FnOnce(&Index) -> T) -> Result<T, String> {
    let g = app.index.read().unwrap();
    match g.as_ref() {
        Some(ix) => Ok(f(ix)),
        None => Err("no_index".into()),
    }
}

// ------------------------------------------------------------------ handlers

fn state(app: &App) -> Res {
    let drives: Vec<Value> = platform::drives()
        .into_iter()
        .map(|d| json!({"root": d.root, "label": d.label, "fs": d.fs, "total": d.total, "free": d.free, "kind": d.kind}))
        .collect();
    let index = {
        let g = app.index.read().unwrap();
        g.as_ref().map(|ix| {
            let roots: Vec<String> = ix.roots().iter().map(|r| ix.dirs[*r as usize].name.to_string()).collect();
            json!({"gen": ix.gen, "roots": roots, "scanned_at": ix.scanned_at, "duration_ms": ix.duration_ms,
                   "files": ix.live_files(), "dirs": ix.dirs.len(), "size": ix.total_size(), "errors": ix.errors})
        })
    };
    let scan = {
        let s = app.scan.lock().unwrap();
        let p = &s.progress;
        json!({"running": s.running, "files": p.files.load(Relaxed), "dirs": p.dirs.load(Relaxed),
               "bytes": p.bytes.load(Relaxed), "errors": p.errors.load(Relaxed),
               "current": p.current.lock().map(|c| c.clone()).unwrap_or_default(),
               "elapsed_ms": s.started.map(|t| t.elapsed().as_millis() as u64).unwrap_or(0),
               "expected": s.expected, "roots": s.roots, "error": s.last_error})
    };
    let dupes = {
        let d = app.dupes.lock().unwrap();
        let c = app.dupe_ctl.lock().unwrap().clone();
        let phase = *c.phase.lock().unwrap();
        json!({"running": d.running, "phase": phase, "done": c.done.load(Relaxed), "total": c.total.load(Relaxed)})
    };
    Ok(json!({
        "version": VERSION, "os": std::env::consts::OS, "admin": platform::is_admin(),
        "drives": drives, "loading": app.loading.load(Relaxed), "index": index, "scan": scan, "dupes": dupes,
        "home": platform::home().to_string_lossy(),
        "desktop": cfg!(windows), "installed": platform::is_installed(),
    }))
}

fn normalize_root(r: &str) -> PathBuf {
    let r = r.trim().trim_matches('"');
    #[cfg(windows)]
    {
        let r = r.replace('/', "\\");
        if r.len() == 2 && r.ends_with(':') {
            return PathBuf::from(format!("{r}\\"));
        }
        if r.len() > 3 {
            return PathBuf::from(r.trim_end_matches('\\'));
        }
        PathBuf::from(r)
    }
    #[cfg(not(windows))]
    {
        if r.len() > 1 {
            PathBuf::from(r.trim_end_matches('/'))
        } else {
            PathBuf::from(r)
        }
    }
}

fn start_scan(app: &Arc<App>, body: &Value) -> Res {
    let mut roots: Vec<PathBuf> = Vec::new();
    for r in body["roots"].as_array().ok_or("roots missing")? {
        let p = normalize_root(r.as_str().unwrap_or(""));
        if p.as_os_str().is_empty() || !p.is_dir() {
            return Err(format!("not_found:{}", p.display()));
        }
        if !roots.contains(&p) {
            roots.push(p);
        }
    }
    // Drop roots nested inside other roots.
    let all = roots.clone();
    roots.retain(|r| !all.iter().any(|o| o != r && r.starts_with(o)));
    if roots.is_empty() {
        return Err("roots missing".into());
    }
    let mut si = app.scan.lock().unwrap();
    if si.running {
        return Err("scan_running".into());
    }
    let drives = platform::drives();
    let expected: u64 = roots
        .iter()
        .map(|r| {
            let rs = r.to_string_lossy().to_lowercase();
            drives.iter().find(|d| d.root.to_lowercase() == rs).map(|d| d.total - d.free).unwrap_or(0)
        })
        .sum();
    let prog = Arc::new(Progress::default());
    *si = ScanInfo {
        running: true,
        started: Some(Instant::now()),
        roots: roots.iter().map(|r| r.to_string_lossy().into_owned()).collect(),
        expected,
        progress: prog.clone(),
        last_error: None,
    };
    drop(si);
    let gen = app.next_gen.fetch_add(1, Relaxed);
    let app2 = app.clone();
    std::thread::Builder::new()
        .stack_size(256 << 20)
        .spawn(move || {
            let ix = index::scan(&roots, &prog, gen);
            if prog.cancel.load(Relaxed) {
                let mut si = app2.scan.lock().unwrap();
                si.running = false;
                si.last_error = Some("cancelled".into());
                return;
            }
            *app2.index.write().unwrap() = Some(ix);
            *app2.dupes.lock().unwrap() = dupes::State::default();
            app2.scan.lock().unwrap().running = false;
            let g = app2.index.read().unwrap();
            if let Some(ix) = g.as_ref() {
                if let Err(e) = ix.save(&index_file()) {
                    eprintln!("could not save index: {e}");
                }
            }
        })
        .map_err(|e| e.to_string())?;
    Ok(json!({"ok": true}))
}

fn dir_list(app: &App, q: &std::collections::HashMap<String, String>) -> Res {
    let id = q_u64(q, "id", 0) as u32;
    with_index(app, |ix| {
        let id = if (id as usize) < ix.dirs.len() && ix.dirs[id as usize].live() { id } else { 0 };
        let dr = &ix.dirs[id as usize];
        let mut ds: Vec<u32> = ix.children(id).filter(|c| ix.dirs[*c as usize].live()).collect();
        ds.sort_by(|a, b| ix.dirs[*b as usize].size.cmp(&ix.dirs[*a as usize].size));
        let mut fs_: Vec<u32> = (dr.file_start..dr.file_own_end).filter(|f| ix.files[*f as usize].live()).collect();
        fs_.sort_by(|a, b| ix.files[*b as usize].size.cmp(&ix.files[*a as usize].size));
        let (nd, nf) = (ds.len(), fs_.len());
        ds.truncate(400);
        fs_.truncate(400);
        let crumbs: Vec<Value> = ix.crumbs(id).into_iter().map(|(i, n)| json!({"id": i, "name": n})).collect();
        json!({
            "gen": ix.gen, "id": id, "path": ix.dir_path(id).to_string_lossy(), "size": dr.size, "n": dr.nfiles,
            "denied": dr.flags & F_DENIED != 0, "crumbs": crumbs, "parent": if dr.parent == NONE { Value::Null } else { json!(dr.parent) },
            "dirs": ds.iter().map(|d| dir_json(ix, *d)).collect::<Vec<_>>(),
            "files": fs_.iter().map(|f| file_json(ix, *f)).collect::<Vec<_>>(),
            "n_dirs": nd, "n_files": nf,
        })
    })
}

fn search(app: &App, q: &std::collections::HashMap<String, String>) -> Res {
    let t0 = Instant::now();
    let cat = q.get("cat").filter(|c| !c.is_empty() && *c != "all" && *c != "folder").and_then(|c| cat_from_key(c));
    let opts = SearchOpts {
        q: q.get("q").cloned().unwrap_or_default(),
        cat,
        folders_only: q.get("cat").map(|c| c == "folder").unwrap_or(false),
        min_size: q_u64(q, "min", 0),
        under: q_u64(q, "under", 0) as u32,
        sort: match q.get("sort").map(|s| s.as_str()) {
            Some("size") => Sort::Size,
            Some("date") => Sort::Date,
            Some("name") => Sort::Name,
            _ => Sort::Relevance,
        },
        limit: q_u64(q, "limit", 300).min(2000) as usize,
    };
    let (gen, total, hits, paths) = with_index(app, |ix| {
        let (total, hits) = ix.search(&opts);
        let paths: Vec<Option<PathBuf>> = hits.iter().map(|h| if h.0 { None } else { Some(ix.file_path(h.1)) }).collect();
        (ix.gen, total, hits, paths)
    })?;
    // Files moved or deleted outside Rattib since the last scan: drop them.
    let gone: Vec<u32> = {
        use rayon::prelude::*;
        hits.par_iter()
            .zip(paths.par_iter())
            .filter_map(|(h, p)| p.as_ref().filter(|p| std::fs::symlink_metadata(p).is_err()).map(|_| h.1))
            .collect()
    };
    if !gone.is_empty() {
        let mut g = app.index.write().unwrap();
        if let Some(ix) = g.as_mut().filter(|ix| ix.gen == gen) {
            for f in &gone {
                ix.mark_file_deleted(*f);
            }
        }
    }
    let g = app.index.read().unwrap();
    let ix = g.as_ref().ok_or("no_index")?;
    if ix.gen != gen {
        return Err("stale".into());
    }
    let items: Vec<Value> = hits.iter().filter(|h| h.0 || ix.files[h.1 as usize].live()).map(|h| hit_json(ix, h)).collect();
    Ok(json!({"gen": ix.gen, "total": total - gone.len(), "ms": t0.elapsed().as_millis() as u64, "items": items}))
}

fn top(app: &App, q: &std::collections::HashMap<String, String>) -> Res {
    let cat = q.get("cat").filter(|c| !c.is_empty() && *c != "all").and_then(|c| cat_from_key(c));
    let years = q_u64(q, "years", 0);
    let older = if years > 0 { Some(now_unix() - years as i64 * 365 * 86400) } else { None };
    let min = q_u64(q, "min", 0);
    let limit = q_u64(q, "limit", 300).min(3000) as usize;
    let under = q_u64(q, "under", 0) as u32;
    with_index(app, |ix| {
        let (count, bytes, v) = ix.top_files(cat, under, older, min, limit);
        json!({"gen": ix.gen, "count": count, "bytes": bytes, "items": v.iter().map(|f| file_json(ix, *f)).collect::<Vec<_>>()})
    })
}

fn types(app: &App) -> Res {
    with_index(app, |ix| {
        let (cats, exts) = ix.types();
        let cv: Vec<Value> = cats.iter().enumerate().map(|(i, c)| json!({"cat": CAT_KEYS[i], "size": c.0, "n": c.1})).collect();
        let ev: Vec<Value> = exts.iter().map(|e| json!({"ext": e.0, "size": e.1, "n": e.2})).collect();
        json!({"cats": cv, "exts": ev})
    })
}

fn resolve(ix: &Index, p: &Path) -> Option<Hit> {
    ix.find_path(p)
}

fn insights(app: &App) -> Res {
    with_index(app, |ix| {
        let mut out: Vec<Value> = Vec::new();
        let mut push = |key: &str, p: PathBuf| {
            if let Some(h) = resolve(ix, &p) {
                let mut v = hit_json(ix, &h);
                v["key"] = json!(key);
                v["path"] = json!(p.to_string_lossy());
                out.push(v);
            }
        };
        for r in ix.roots() {
            let rn = ix.dirs[r as usize].name.to_string();
            let is_drive = cfg!(windows) && rn.len() == 3 && rn.ends_with(":\\");
            if !is_drive {
                continue;
            }
            let rp = PathBuf::from(&rn);
            for (k, rel) in [
                ("hiberfil", "hiberfil.sys"),
                ("pagefile", "pagefile.sys"),
                ("swapfile", "swapfile.sys"),
                ("winold", "Windows.old"),
                ("recycle", "$Recycle.Bin"),
                ("sysvol", "System Volume Information"),
                ("winsxs", r"Windows\WinSxS"),
                ("installer", r"Windows\Installer"),
                ("softdist", r"Windows\SoftwareDistribution"),
                ("wintemp", r"Windows\Temp"),
            ] {
                push(k, rp.join(rel));
            }
        }
        let h = platform::home();
        for (k, rel) in [
            ("downloads", "Downloads"),
            ("desktop", "Desktop"),
            ("documents", "Documents"),
            ("pictures", "Pictures"),
            ("videos", "Videos"),
            ("music", "Music"),
            ("onedrive", "OneDrive"),
            ("appdata_local", r"AppData\Local"),
            ("appdata_roaming", r"AppData\Roaming"),
            ("packages", r"AppData\Local\Packages"),
            ("usertemp", r"AppData\Local\Temp"),
        ] {
            push(k, h.join(rel));
        }
        json!({"items": out})
    })
}

fn junk_list() -> Res {
    let cats = junk::categories();
    use rayon::prelude::*;
    let v: Vec<Value> = cats
        .par_iter()
        .map(|c| {
            let sizes: Vec<(u64, u64)> = c.targets.par_iter().map(junk::target_size).collect();
            let (s, n) = sizes.iter().fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1));
            let paths: Vec<String> = c
                .targets
                .iter()
                .zip(&sizes)
                .filter(|(_, sz)| sz.1 > 0)
                .map(|(t, _)| t.path().to_string_lossy().into_owned())
                .collect();
            json!({"id": c.id, "admin": c.admin, "size": s, "files": n, "paths": paths})
        })
        .collect();
    let (rs, rn) = platform::recycle_bin_info();
    Ok(json!({"items": v, "recycle": {"size": rs, "items": rn}, "admin": platform::is_admin()}))
}

fn junk_clean(app: &Arc<App>, body: &Value) -> Res {
    if app.busy.swap(true, Relaxed) {
        return Err("busy".into());
    }
    let ids: HashSet<String> = body["ids"].as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect()).unwrap_or_default();
    let mut st = junk::DelStats::default();
    let mut touched: Vec<junk::Target> = Vec::new();
    for c in junk::categories() {
        if ids.contains(c.id) {
            for t in &c.targets {
                st.add(junk::clean_target(t));
                touched.push(t.clone());
            }
        }
    }
    let mut bin_err = None;
    if ids.contains("recycle") {
        let (s, _) = platform::recycle_bin_info();
        match platform::empty_recycle_bin() {
            Ok(()) => st.freed += s,
            Err(e) => bin_err = Some(e),
        }
    }
    {
        let mut g = app.index.write().unwrap();
        if let Some(ix) = g.as_mut() {
            for t in &touched {
                match t {
                    junk::Target::Contents(p) | junk::Target::Dir(p) => {
                        if let Some(d) = ix.find_dir(p) {
                            ix.refresh_dir(d);
                        }
                    }
                    junk::Target::File(p) => {
                        if let Some((false, f)) = resolve(ix, p) {
                            if !p.exists() {
                                ix.mark_file_deleted(f);
                            }
                        }
                    }
                }
            }
        }
    }
    app.busy.store(false, Relaxed);
    save_later(app);
    Ok(json!({"freed": st.freed, "files": st.files, "failed": st.failed, "first_error": st.first_error, "bin_error": bin_err}))
}

fn delete(app: &Arc<App>, body: &Value) -> Res {
    let gen = body["gen"].as_u64().ok_or("gen missing")?;
    let trash = body["mode"].as_str() == Some("trash");
    let items: Vec<Hit> = body["items"]
        .as_array()
        .ok_or("items missing")?
        .iter()
        .filter_map(|i| Some((i["k"].as_str()? == "d", i["id"].as_u64()? as u32)))
        .collect();
    if app.busy.swap(true, Relaxed) {
        return Err("busy".into());
    }
    let res = (|| -> Res {
        let mut ok: Vec<(Hit, PathBuf)> = Vec::new();
        let mut failed: Vec<Value> = Vec::new();
        let before;
        {
            let g = app.index.read().unwrap();
            let ix = g.as_ref().ok_or("no_index")?;
            if ix.gen != gen {
                return Err("stale".into());
            }
            before = ix.total_size();
            for h in &items {
                let valid = if h.0 { (h.1 as usize) < ix.dirs.len() && h.1 != 0 } else { (h.1 as usize) < ix.files.len() };
                if !valid {
                    continue;
                }
                let p = if h.0 { ix.dir_path(h.1) } else { ix.file_path(h.1) };
                if h.0 && ix.dirs[h.1 as usize].parent == 0 {
                    failed.push(json!({"path": p.to_string_lossy(), "reason": "root"}));
                    continue;
                }
                match junk::protected_reason(&p) {
                    Some(r) => failed.push(json!({"path": p.to_string_lossy(), "reason": r})),
                    None => ok.push((*h, p)),
                }
            }
        }
        let mut st = junk::DelStats::default();
        let mut trash_err = None;
        if trash {
            let paths: Vec<PathBuf> = ok.iter().map(|o| o.1.clone()).collect();
            if let Err(e) = platform::trash(&paths) {
                trash_err = Some(e);
            }
        } else {
            for (_, p) in &ok {
                junk::remove_tree(p, &mut st);
            }
        }
        let mut gone = 0u64;
        let after;
        {
            let mut g = app.index.write().unwrap();
            let ix = g.as_mut().ok_or("no_index")?;
            if ix.gen == gen {
                for (h, p) in &ok {
                    if h.0 {
                        ix.refresh_dir(h.1);
                        if !ix.dirs[h.1 as usize].live() {
                            gone += 1;
                        } else {
                            failed.push(json!({"path": p.to_string_lossy(), "reason": "partial"}));
                        }
                    } else if std::fs::symlink_metadata(p).is_err() {
                        ix.mark_file_deleted(h.1);
                        gone += 1;
                    } else {
                        failed.push(json!({"path": p.to_string_lossy(), "reason": "failed"}));
                    }
                }
            }
            after = ix.total_size();
        }
        Ok(json!({"deleted": gone, "failed": failed, "bytes": before.saturating_sub(after), "freed": st.freed,
                  "mode": if trash { "trash" } else { "perm" }, "error": trash_err.or(st.first_error)}))
    })();
    app.busy.store(false, Relaxed);
    if res.is_ok() {
        save_later(app);
    }
    res
}

fn open(app: &App, body: &Value) -> Res {
    let gen = body["gen"].as_u64().ok_or("gen missing")?;
    let is_dir = body["k"].as_str() == Some("d");
    let id = body["id"].as_u64().ok_or("id missing")? as u32;
    let p = with_index(app, |ix| {
        if ix.gen != gen {
            return None;
        }
        if is_dir && (id as usize) < ix.dirs.len() {
            Some(ix.dir_path(id))
        } else if !is_dir && (id as usize) < ix.files.len() {
            Some(ix.file_path(id))
        } else {
            None
        }
    })?
    .ok_or("stale")?;
    if body["how"].as_str() == Some("reveal") {
        platform::reveal(&p)?;
    } else {
        platform::open_path(&p)?;
    }
    Ok(json!({"ok": true}))
}

fn dupes_start(app: &Arc<App>, body: &Value) -> Res {
    let min = body["min"].as_u64().unwrap_or(1 << 20).max(1);
    let (gen, cands) = with_index(app, |ix| {
        let c: Vec<(u32, PathBuf, u64)> = ix
            .by_size
            .iter()
            .take_while(|f| ix.files[**f as usize].size >= min)
            .filter(|f| {
                let fr = &ix.files[**f as usize];
                fr.live() && !fr.cloud()
            })
            .map(|f| (*f, ix.file_path(*f), ix.files[*f as usize].size))
            .collect();
        (ix.gen, c)
    })?;
    {
        let mut d = app.dupes.lock().unwrap();
        if d.running {
            return Err("busy".into());
        }
        *d = dupes::State { running: true, gen, min_size: min, ..Default::default() };
    }
    let ctl = Arc::new(dupes::Ctl::default());
    *app.dupe_ctl.lock().unwrap() = ctl.clone();
    let app2 = app.clone();
    std::thread::spawn(move || {
        let groups = dupes::find(cands, &ctl);
        let mut d = app2.dupes.lock().unwrap();
        d.running = false;
        d.finished_at = now_unix();
        if ctl.cancel.load(Relaxed) {
            d.error = Some("cancelled".into());
        } else {
            d.groups = groups;
        }
    });
    Ok(json!({"ok": true}))
}

fn dupes_get(app: &App) -> Res {
    let d = app.dupes.lock().unwrap();
    let g = app.index.read().unwrap();
    let mut groups = Vec::new();
    let mut wasted = 0u64;
    if let Some(ix) = g.as_ref() {
        if ix.gen == d.gen {
            for (size, ids) in &d.groups {
                let live: Vec<u32> = ids.iter().copied().filter(|f| ix.files[*f as usize].live()).collect();
                if live.len() < 2 {
                    continue;
                }
                wasted += size * (live.len() as u64 - 1);
                if groups.len() < 400 {
                    groups.push(json!({"size": size, "files": live.iter().map(|f| file_json(ix, *f)).collect::<Vec<_>>()}));
                }
            }
        }
    }
    Ok(json!({"running": d.running, "done": d.finished_at > 0, "error": d.error, "min": d.min_size,
              "count": d.groups.len(), "wasted": wasted, "groups": groups, "gen": d.gen}))
}

fn tree(app: &App, q: &std::collections::HashMap<String, String>) -> Res {
    with_index(app, |ix| {
        let id = match q.get("id").map(|s| s.as_str()) {
            Some("home") | None | Some("") => ix.find_dir(&platform::home()).unwrap_or(0),
            Some(v) => v.parse().unwrap_or(0),
        };
        recs::tree(ix, id, q.get("kind").map(|s| s.as_str()).filter(|s| !s.is_empty()))
    })
}

fn current_dupes(app: &App, gen: u64) -> Option<Vec<(u64, Vec<u32>)>> {
    let d = app.dupes.lock().unwrap();
    if d.gen == gen && d.finished_at > 0 && !d.groups.is_empty() {
        Some(d.groups.clone())
    } else {
        None
    }
}

fn recs_list(app: &App) -> Res {
    let gen = with_index(app, |ix| ix.gen)?;
    let dupes = current_dupes(app, gen);
    with_index(app, |ix| {
        let list = recs::compute(ix, dupes.as_deref());
        json!({"gen": ix.gen, "admin": platform::is_admin(), "disk": recs::disk_stats(ix),
               "items": list.iter().map(|r| r.json()).collect::<Vec<_>>()})
    })
}

fn recs_clean(app: &Arc<App>, body: &Value) -> Res {
    let ids: HashSet<String> = body["ids"].as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(String::from)).collect()).unwrap_or_default();
    if ids.is_empty() {
        return Err("nothing selected".into());
    }
    if app.busy.swap(true, Relaxed) {
        return Err("busy".into());
    }
    let res = (|| -> Res {
        let gen = with_index(app, |ix| ix.gen)?;
        if body["gen"].as_u64().is_some_and(|g| g != gen) {
            return Err("stale".into());
        }
        let dupes = current_dupes(app, gen);
        let selected: Vec<recs::Rec> =
            with_index(app, |ix| recs::compute(ix, dupes.as_deref()))?.into_iter().filter(|r| ids.contains(r.id)).collect();
        let refs: Vec<&recs::Rec> = selected.iter().collect();
        let (freed, failed, error) = recs::clean(&refs);
        {
            let mut g = app.index.write().unwrap();
            if let Some(ix) = g.as_mut().filter(|ix| ix.gen == gen) {
                for r in &selected {
                    for t in &r.targets {
                        match t {
                            junk::Target::Contents(p) | junk::Target::Dir(p) => {
                                if let Some(d) = ix.find_dir(p) {
                                    ix.refresh_dir(d);
                                }
                            }
                            junk::Target::File(p) => {
                                if let Some((false, f)) = ix.find_path(p) {
                                    if std::fs::symlink_metadata(p).is_err() {
                                        ix.mark_file_deleted(f);
                                    }
                                }
                            }
                        }
                    }
                    if r.id == "hiberfil" {
                        for f in &r.file_ids {
                            if std::fs::symlink_metadata(ix.file_path(*f)).is_err() {
                                ix.mark_file_deleted(*f);
                            }
                        }
                    }
                }
            }
        }
        Ok(json!({"freed": freed, "failed": failed, "error": error}))
    })();
    app.busy.store(false, Relaxed);
    if res.is_ok() {
        save_later(app);
    }
    res
}

fn apps(app: &App) -> Res {
    let list = platform::installed_apps();
    let g = app.index.read().unwrap();
    let mut v: Vec<(u64, bool, Value)> = list
        .into_iter()
        .map(|a| {
            let mut size = a.size_kb * 1024;
            let mut measured = false;
            if let Some(ix) = g.as_ref() {
                if !a.location.is_empty() {
                    if let Some(d) = ix.find_dir(Path::new(&a.location)) {
                        let s = ix.dirs[d as usize].size;
                        if s > 0 && ix.dirs[d as usize].parent != 0 {
                            size = s;
                            measured = true;
                        }
                    }
                }
            }
            let val = json!({"key": a.key, "name": a.name, "publisher": a.publisher, "version": a.version,
                             "size": size, "measured": measured, "date": a.install_date, "location": a.location,
                             "can_uninstall": a.can_uninstall});
            (size, measured, val)
        })
        .collect();
    v.sort_by(|a, b| b.0.cmp(&a.0));
    Ok(json!({"items": v.into_iter().map(|x| x.2).collect::<Vec<_>>()}))
}

fn tool(body: &Value) -> Res {
    let name = body["name"].as_str().unwrap_or("");
    match name {
        "elevate" => {
            platform::elevate(body["page"].as_str().unwrap_or(""))?;
            std::thread::spawn(|| {
                std::thread::sleep(Duration::from_millis(400));
                std::process::exit(0);
            });
            Ok(json!({"ok": true}))
        }
        "install" => platform::install().map(|p| json!({"ok": true, "path": p})),
        "empty_bin" => platform::empty_recycle_bin().map(|_| json!({"ok": true})),
        _ => platform::tool(name).map(|o| json!({"ok": true, "out": o})),
    }
}

fn route(app: &Arc<App>, method: &str, path: &str, q: &std::collections::HashMap<String, String>, body: &Value) -> Res {
    match (method, path) {
        ("GET", "/api/state") => state(app),
        ("POST", "/api/scan") => start_scan(app, body),
        ("POST", "/api/scan/cancel") => {
            app.scan.lock().unwrap().progress.cancel.store(true, Relaxed);
            Ok(json!({"ok": true}))
        }
        ("GET", "/api/dir") => dir_list(app, q),
        ("GET", "/api/search") => search(app, q),
        ("GET", "/api/top") => top(app, q),
        ("GET", "/api/types") => types(app),
        ("GET", "/api/insights") => insights(app),
        ("GET", "/api/junk") => junk_list(),
        ("POST", "/api/junk/clean") => junk_clean(app, body),
        ("POST", "/api/delete") => delete(app, body),
        ("POST", "/api/open") => open(app, body),
        ("POST", "/api/dupes/start") => dupes_start(app, body),
        ("POST", "/api/dupes/cancel") => {
            app.dupe_ctl.lock().unwrap().cancel.store(true, Relaxed);
            Ok(json!({"ok": true}))
        }
        ("GET", "/api/dupes") => dupes_get(app),
        ("GET", "/api/apps") => apps(app),
        ("GET", "/api/tree") => tree(app, q),
        ("GET", "/api/recs") => recs_list(app),
        ("POST", "/api/recs/clean") => recs_clean(app, body),
        ("POST", "/api/apps/uninstall") => platform::uninstall(body["key"].as_str().unwrap_or("")).map(|_| json!({"ok": true})),
        ("POST", "/api/tool") => tool(body),
        ("POST", "/api/pick_folder") => Ok(json!({"path": platform::pick_folder().map(|p| p.to_string_lossy().into_owned())})),
        ("POST", "/api/quit") => {
            std::thread::spawn(|| {
                std::thread::sleep(Duration::from_millis(300));
                std::process::exit(0);
            });
            Ok(json!({"ok": true}))
        }
        _ => Err("not_found".into()),
    }
}

// ------------------------------------------------------------------ startup

fn new_app(token: String, port: u16) -> Arc<App> {
    Arc::new(App {
        index: RwLock::new(None),
        scan: Mutex::new(ScanInfo { running: false, started: None, roots: vec![], expected: 0, progress: Arc::new(Progress::default()), last_error: None }),
        dupes: Mutex::new(dupes::State::default()),
        dupe_ctl: Mutex::new(Arc::new(dupes::Ctl::default())),
        recover: Default::default(),
        next_gen: AtomicU64::new(1),
        loading: AtomicBool::new(true),
        busy: AtomicBool::new(false),
        saving: AtomicBool::new(false),
        save_again: AtomicBool::new(false),
        token,
        port,
    })
}

/// Load the saved index in the background so search works instantly.
fn start_loader(app: &Arc<App>) {
    let app = app.clone();
    std::thread::Builder::new()
        .stack_size(64 << 20)
        .spawn(move || {
            let gen = app.next_gen.fetch_add(1, Relaxed);
            let mut refresh: Option<Vec<String>> = None;
            if let Ok(ix) = Index::load(&index_file(), gen) {
                if now_unix() - ix.scanned_at > 12 * 3600 {
                    refresh = Some(ix.roots().iter().map(|r| ix.dirs[*r as usize].name.to_string()).collect());
                }
                let mut g = app.index.write().unwrap();
                if g.is_none() {
                    *g = Some(ix);
                }
            }
            app.loading.store(false, Relaxed);
            // Older than 12 h: refresh quietly in the background (old index keeps working meanwhile).
            if let Some(roots) = refresh {
                let roots: Vec<String> = roots.into_iter().filter(|r| Path::new(r).is_dir()).collect();
                if !roots.is_empty() {
                    let _ = start_scan(&app, &json!({ "roots": roots }));
                }
            }
        })
        .ok();
}

/// A crash must never look like "the window just vanished": write what
/// happened to crash.log and (for the window) say where it is.
fn crash_report(show: bool) {
    std::panic::set_hook(Box::new(move |info| {
        static ONCE: AtomicBool = AtomicBool::new(false);
        if ONCE.swap(true, Relaxed) {
            return;
        }
        let dir = platform::data_dir();
        let _ = std::fs::create_dir_all(&dir);
        let path = dir.join("crash.log");
        let thread = std::thread::current().name().unwrap_or("?").to_string();
        let text = format!(
            "Rattib {} on {} {} (unix time {})\nthread {}: {}\n\n",
            env!("CARGO_PKG_VERSION"),
            std::env::consts::OS,
            std::env::consts::ARCH,
            now_unix(),
            thread,
            info
        );
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
            let _ = f.write_all(text.as_bytes());
        }
        eprintln!("{text}");
        if show {
            platform::message_box(
                i18n::tx("رتّب"),
                &tr!("صار خطأ غير متوقع و«رتّب» لازم يسكّر.\n\nالتفاصيل انحفظت هون (ابعتها للمطوّر):\n{}\n\n{}", path.display(), info),
            );
        }
    }));
}

fn main() {
    let mode = std::env::args().nth(1);
    // no message box where nobody is looking (a service, or a model talking to us through a pipe)
    let quiet = matches!(mode.as_deref(), Some("--service" | "--agent" | "--mcp" | "--tools" | "--call" | "--help" | "-h" | "--approve" | "--update-sign" | "--update-check" | "--read-disk"));
    crash_report(!quiet && std::env::var_os("RATTIB_SHOTS").is_none());
    match mode.as_deref() {
        // for language models (see mcp.rs)
        Some(m @ ("--mcp" | "--tools" | "--call" | "--help" | "-h")) => std::process::exit(mcp::main(m)),
        // the window that asks the person before an AI removes anything (see approve.rs)
        Some("--approve") => std::process::exit(gui::approve()),
        // started by Windows' service manager / by the service (see service.rs)
        Some("--service") => service::service_main(),
        Some("--agent") => service::agent_main(),
        Some("--install-service") => std::process::exit(service::install_cli()),
        Some("--uninstall-service") => std::process::exit(service::uninstall_cli()),
        // publishing a release (signs the update list) / what an update check finds
        Some("--update-sign") => std::process::exit(update::sign_cli(&std::env::args().nth(2).unwrap_or_default())),
        Some("--update-check") => std::process::exit(update::check_cli()),
        // started as root by the window, to read a drive for it (see recover/helper.rs)
        #[cfg(unix)]
        Some("--read-disk") => std::process::exit(recover::helper::main(&std::env::args().nth(2).unwrap_or_default())),
        _ => gui::run(),
    }
}
