//! Glue between the Slint UI (ui/*.slint) and the Rust core.
//!
//! Every heavy call runs on a worker thread; results come back to the UI
//! thread with `upgrade_in_event_loop`. UI-thread-only state lives in `G`.

use super::*;
use crate::i18n::tx;
use slint::{Color, ComponentHandle, Model, ModelRc, SharedString, Timer, TimerMode, VecModel, Weak};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

use rattib_ui::*;

#[path = "gui_perf.rs"]
mod perf;
#[path = "gui_remote.rs"]
mod rc;
#[path = "gui_approve.rs"]
mod approve_window;
#[path = "gui_update.rs"]
mod upd;
#[path = "gui_ssh.rs"]
mod sshui;
#[path = "gui_recover.rs"]
mod back;

/// `rattib --approve`: ask the person about a removal an AI requested.
pub fn approve() -> i32 {
    approve_window::run()
}

pub const TITLE: &str = "رتّب — منظّف ومستكشف الديسك";
const KB: u64 = 1024;
const MB: u64 = KB * 1024;
const GB: u64 = MB * 1024;

// ------------------------------------------------------------------ formatting

fn fmt_size(b: u64) -> String {
    if b < KB {
        return format!("{b} B");
    }
    let units = ["KB", "MB", "GB", "TB"];
    let mut v = b as f64;
    let mut i = 0;
    v /= 1024.0;
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    let s = if v >= 100.0 { format!("{v:.0}") } else if v >= 10.0 { format!("{v:.1}") } else { format!("{v:.2}") };
    format!("{s} {}", units[i])
}

/// Left-to-right isolate so "12.5 GB" keeps its order inside Arabic sentences.
fn iso(s: &str) -> String {
    format!("\u{2066}{s}\u{2069}")
}

fn sz(b: u64) -> String {
    iso(&fmt_size(b))
}

fn n0(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

/// "1 file", "2 files", "1,250 files" (Arabic has a form of its own for 1, for 2 and for 3 to 10).
fn files_text(n: u64) -> String {
    match n {
        1 => tx("ملف واحد").into(),
        2 => tx("ملفين").into(),
        3..=10 => tr!("{} ملفات", n),
        _ => tr!("{} ملف", n0(n)),
    }
}

fn ago(sec: i64) -> String {
    if sec <= 0 {
        return "—".into();
    }
    let d = (now_unix() - sec) as f64;
    if d < 60.0 {
        return tx("هلق").into();
    }
    if d < 3600.0 {
        return tr!("قبل {} دقيقة", (d / 60.0).round());
    }
    if d < 86400.0 {
        return tr!("قبل {} ساعة", (d / 3600.0).round());
    }
    if d < 86400.0 * 30.0 {
        return tr!("قبل {} يوم", (d / 86400.0).round());
    }
    if d < 86400.0 * 365.0 {
        return tr!("قبل {} شهر", (d / 86400.0 / 30.0).round());
    }
    let y = d / 86400.0 / 365.0;
    if y < 10.0 {
        let t = format!("{y:.1}");
        tr!("قبل {} سنة", t.trim_end_matches(".0"))
    } else {
        tr!("قبل {} سنة", y.round())
    }
}

fn ss(s: impl AsRef<str>) -> SharedString {
    SharedString::from(s.as_ref())
}

fn rgb(hex: u32) -> Color {
    Color::from_rgb_u8((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
}

fn mix(a: Color, b: Color, t: f32) -> Color {
    let f = |x: u8, y: u8| (x as f32 * t + y as f32 * (1.0 - t)).round() as u8;
    Color::from_rgb_u8(f(a.red(), b.red()), f(a.green(), b.green()), f(a.blue(), b.blue()))
}

fn cat_color(cat: &str) -> Color {
    rgb(match cat {
        "image" => 0xe8a317,
        "video" => 0x7a5af8,
        "audio" => 0xe5487d,
        "doc" => 0x2e90fa,
        "archive" => 0xef6820,
        "app" => 0x15b79e,
        "folder" => 0x667085,
        _ => 0x98a2b3,
    })
}

fn cat_label(cat: &str) -> &'static str {
    match cat {
        "all" => tx("الكل"),
        "folder" => tx("مجلدات"),
        "image" => tx("صور"),
        "video" => tx("فيديو"),
        "audio" => tx("صوت"),
        "doc" => tx("مستندات"),
        "archive" => tx("مضغوط وصور أقراص"),
        "app" => tx("برامج تثبيت"),
        _ => tx("غير ذلك"),
    }
}

fn kind_color(k: &str) -> Color {
    rgb(match k {
        "media" => 0xe0a33b,
        "code" => 0x6366f1,
        "dev" => 0x0ea5e9,
        "ai" => 0xd946ef,
        "cache" => 0x14b8a6,
        "games" => 0x84cc16,
        "apps" => 0xf97316,
        _ => 0x94a3b8,
    })
}

const KINDS: [(&str, &str); 7] = [
    ("media", "مستندات ووسائط"), // tr
    ("code", "مشاريع برمجة"), // tr
    ("dev", "أدوات برمجة"), // tr
    ("ai", "ذكاء اصطناعي"), // tr
    ("cache", "كاش ومؤقت"), // tr
    ("games", "ألعاب"), // tr
    ("apps", "تثبيت ومضغوط"), // tr
];

fn err_text(code: &str) -> String {
    match code {
        "no_index" => tx("لازم تفحص الديسك أول مرة — من الصفحة الرئيسية.").into(),
        "stale" => tx("الفهرس تغيّر بعد فحص جديد. حدّثنا الصفحة.").into(),
        "busy" => tx("في عملية شغالة هلق، استنى لحظة وجرّب كمان مرة.").into(),
        "scan_running" => tx("الفحص شغال أصلاً.").into(),
        "cancelled" => tx("انلغت العملية.").into(),
        "nothing selected" => tx("حدّد شي أول.").into(),
        c if c.starts_with("not_found:") => tr!("المسار مش موجود: {}", &c[10..]),
        c => c.to_string(),
    }
}

fn reason_text(r: &str) -> &'static str {
    match r {
        "root" => tx("جذر القرص — ممنوع حذفه"),
        "windows" => tx("ملفات نظام ويندوز — الحذف اليدوي بخرب الجهاز"),
        "programs" => tx("ملفات برنامج مثبت — احذفه من «البرامج المثبتة»"),
        "system" => tx("ملف أو مجلد أساسي للنظام"),
        "userroot" => tx("مجلد أساسي للمستخدم — احذف اللي جواته مش المجلد نفسه"),
        "partial" => tx("انحذف قسم منه بس (في ملفات مفتوحة أو محمية)"),
        _ => tx("ما انحذف (يمكن مفتوح ببرنامج أو بدو صلاحيات)"),
    }
}

// ------------------------------------------------------------------ calls into the core

type Q = std::collections::HashMap<String, String>;

fn get(app: &Arc<App>, path: &str, q: &[(&str, String)]) -> Result<Value, String> {
    let m: Q = q.iter().map(|(k, v)| (k.to_string(), v.clone())).collect();
    route(app, "GET", path, &m, &Value::Null)
}

fn post(app: &Arc<App>, path: &str, body: Value) -> Result<Value, String> {
    route(app, "POST", path, &Q::new(), &body)
}

// ------------------------------------------------------------------ UI-thread state

#[derive(Clone)]
struct SelEntry {
    k: String,
    id: u64,
    size: u64,
    /// files that go with it (1 for a file)
    files: u64,
    name: String,
    loc: String,
}

enum Pending {
    Delete(String),
    RecClean,
    JunkClean,
    Tool(String),
    Elevate,
    Info,
    /// someone asks to control this computer (session id)
    RemoteAccept(u64),
    /// install the newer version that was found
    Update,
    /// switch the automatic look for new versions on or off
    UpdAuto(bool),
    /// trust the SSH server's fingerprint (or not, on cancel)
    SshHostKey,
    /// remove a saved SSH server
    SshDelete(String),
    /// remove a key, tunnel or snippet ("key" | "fwd" | "snip", id)
    SshForget(String, String),
    /// choose files that came from Termius
    SshTermius,
    /// save these deleted files in this folder, although it is on the drive they come from
    RecoverSave(u64, Vec<u32>, std::path::PathBuf),
    /// show the folder they were saved in
    RecoverOpen(std::path::PathBuf),
}

#[derive(Default)]
struct G {
    gen: u64,
    os_windows: bool,
    admin: bool,
    has_index: bool,
    loading: bool,
    scanning: bool,
    dupes_running: bool,
    sel: HashMap<String, SelEntry>,
    known: HashMap<String, SelEntry>,
    drive_checked: HashMap<String, bool>,
    drives: Vec<Value>,
    // home
    recs: Vec<Value>,
    recs_admin: bool,
    disk: Value,
    rec_sel: Option<HashSet<String>>,
    rec_gen: u64,
    tree: Option<Value>,
    tm_root: String,
    tm_kind: String,
    tm_w: f32,
    tm_h: f32,
    marks_d: HashMap<u64, String>,
    marks_f: HashMap<u64, String>,
    // pages
    search_seq: u64,
    dir: u64,
    big_cat: String,
    big_under: u64,
    dup_groups: Vec<Value>,
    junk: Option<Value>,
    junk_sel: HashSet<String>,
    junk_init: bool,
    apps: Vec<Value>,
    pending: Option<Pending>,
    toast_seq: u64,
    polling: bool,
}

thread_local! {
    static GS: RefCell<G> = RefCell::new(G::default());
    static TIMERS: RefCell<Vec<Timer>> = const { RefCell::new(Vec::new()) };
    static SEARCH_TIMER: Timer = Timer::default();
}

fn g<R>(f: impl FnOnce(&mut G) -> R) -> R {
    GS.with(|c| f(&mut c.borrow_mut()))
}

struct Ctx {
    app: Arc<App>,
    weak: Weak<AppWindow>,
}

thread_local! {
    static CTX: RefCell<Option<Rc<Ctx>>> = const { RefCell::new(None) };
}

fn ctx() -> Rc<Ctx> {
    CTX.with(|c| c.borrow().clone().expect("ctx"))
}

fn ui() -> Option<AppWindow> {
    ctx().weak.upgrade()
}

/// Run `work` on a worker thread, then `done` on the UI thread.
fn bg<T: Send + 'static>(work: impl FnOnce(&Arc<App>) -> T + Send + 'static, done: impl FnOnce(&AppWindow, T) + Send + 'static) {
    let c = ctx();
    let app = c.app.clone();
    let weak = c.weak.clone();
    std::thread::spawn(move || {
        let r = work(&app);
        let _ = weak.upgrade_in_event_loop(move |ui| done(&ui, r));
    });
}

fn later(ms: u64, f: impl FnOnce() + 'static) {
    Timer::single_shot(std::time::Duration::from_millis(ms), f);
}

fn toast(msg: impl Into<String>, err: bool) {
    let Some(w) = ui() else { return };
    let s = w.global::<S>();
    s.set_toast(ss(msg.into()));
    s.set_toast_err(err);
    let seq = g(|g| {
        g.toast_seq += 1;
        g.toast_seq
    });
    later(if err { 6500 } else { 4200 }, move || {
        if g(|g| g.toast_seq) == seq {
            if let Some(w) = ui() {
                w.global::<S>().set_toast(ss(""));
            }
        }
    });
}

fn fail(e: String) {
    // keep error toasts short and readable
    let mut t = err_text(&e).replace(['\r', '\n'], " ");
    if t.chars().count() > 180 {
        t = t.chars().take(180).collect::<String>() + "…";
    }
    toast(t, true);
}

fn vm<T: Clone + 'static>(v: Vec<T>) -> ModelRc<T> {
    ModelRc::new(VecModel::from(v))
}

/// Rows are laid out left to right; for right-to-left languages the first
/// (logical) item must come last.
fn vis<T>(mut v: Vec<T>) -> Vec<T> {
    if crate::i18n::rtl() {
        v.reverse();
    }
    v
}

// ------------------------------------------------------------------ settings (language, theme)

fn settings_path() -> std::path::PathBuf {
    platform::data_dir().join("settings.json")
}

pub(crate) fn settings() -> Value {
    std::fs::read_to_string(settings_path()).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_else(|| json!({}))
}

/// The AI's permission to ask for removals. Before 3.8 it was "ai_write", and a
/// `rattib --mcp` of that age removes without showing anyone anything. Clients
/// keep theirs running for hours, through an update, so the switch moved to a new
/// name and the old one is kept off: an old copy that is still running sees no
/// permission at all.
pub fn ai_changes() -> bool {
    ai_changes_in(&settings_path())
}

fn ai_changes_in(path: &std::path::Path) -> bool {
    let mut st: Value = std::fs::read_to_string(path).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_else(|| json!({}));
    if st["ai_write"] == true {
        // carried over, and taken away from the old copies
        st["ai_changes"] = json!(true);
        st["ai_write"] = json!(false);
        let _ = platform::write_private(path, serde_json::to_string_pretty(&st).unwrap_or_default().as_bytes());
        return true;
    }
    st["ai_changes"].as_bool().unwrap_or(false)
}

#[cfg(test)]
mod switch_tests {
    use super::*;

    #[test]
    fn old_copies_never_see_the_switch_on() {
        let dir = std::env::temp_dir().join(format!("rattib-switch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("settings.json");
        let read = || -> Value { serde_json::from_str(&std::fs::read_to_string(&f).unwrap()).unwrap() };
        // nothing saved yet: off
        assert!(!ai_changes_in(&f));
        // switched on by 3.7: still on for 3.8, and from now on off for 3.7
        std::fs::write(&f, r#"{"lang":"ar","ai_write":true}"#).unwrap();
        assert!(ai_changes_in(&f));
        let st = read();
        assert_eq!((st["ai_write"].clone(), st["ai_changes"].clone(), st["lang"].clone()), (json!(false), json!(true), json!("ar")));
        assert!(ai_changes_in(&f));
        // switched off in 3.8
        std::fs::write(&f, r#"{"ai_write":false,"ai_changes":false}"#).unwrap();
        assert!(!ai_changes_in(&f));
        let _ = std::fs::remove_dir_all(&dir);
    }
}

fn save_setting(key: &str, v: Value) {
    let mut st = settings();
    st[key] = v;
    let _ = std::fs::create_dir_all(platform::data_dir());
    let _ = platform::write_private(&settings_path(), serde_json::to_string_pretty(&st).unwrap_or_default().as_bytes());
}

/// Switch the language of both the Slint strings and the Rust-built ones.
fn apply_lang(w: &AppWindow, code: &str) {
    let l = crate::i18n::set(code);
    let _ = slint::select_bundled_translation(if l.code == "ar" { "" } else { l.code });
    w.global::<Theme>().set_rtl(l.rtl);
    let langs = crate::i18n::LANGS;
    let next = &langs[(langs.iter().position(|x| x.code == l.code).unwrap_or(0) + 1) % langs.len()];
    w.global::<S>().set_lang_next(ss(next.name));
}

fn next_lang() {
    let Some(w) = ui() else { return };
    let langs = crate::i18n::LANGS;
    let cur = crate::i18n::current().code;
    let next = langs[(langs.iter().position(|x| x.code == cur).unwrap_or(0) + 1) % langs.len()].code;
    apply_lang(&w, next);
    save_setting("lang", json!(next));
    // everything built in Rust is redrawn in the new language and direction
    init_chips(&w);
    install_hint(&w);
    let page = w.global::<S>().get_page().to_string();
    g(|g| g.polling = false);
    poll();
    if g(|g| g.tree.is_some()) {
        draw_tree(&w);
    }
    if g(|g| !g.recs.is_empty()) {
        draw_recs(&w);
        draw_kpis(&w);
    }
    navigate(&page);
}

fn apply_theme(w: &AppWindow, dark: bool) {
    w.invoke_set_scheme(dark);
    platform::set_dark_titlebar(dark);
}

fn toggle_theme() {
    let Some(w) = ui() else { return };
    let dark = !w.global::<Theme>().get_dark();
    apply_theme(&w, dark);
    save_setting("theme", json!(if dark { "dark" } else { "light" }));
    // treemap colours are mixed in Rust from the panel colour
    draw_tree(&w);
}

// ------------------------------------------------------------------ items & selection

fn parse_key(key: &str) -> Option<(String, u64)> {
    let (k, id) = key.split_once(':')?;
    Some((k.to_string(), id.parse().ok()?))
}

fn item_from(v: &Value, parent: Option<u64>) -> Item {
    let k = v["k"].as_str().unwrap_or("f").to_string();
    let id = v["id"].as_u64().unwrap_or(0);
    let key = format!("{k}:{id}");
    let size = v["size"].as_u64().unwrap_or(0);
    let name = v["name"].as_str().unwrap_or("").to_string();
    let loc = v["loc"].as_str().unwrap_or("").to_string();
    let cloud = v["cloud"].as_bool().unwrap_or(false);
    let cat = v["cat"].as_str().unwrap_or("other");
    let (icon, tint) = if k == "d" {
        (if loc.is_empty() { "drive" } else { "folder" }, rgb(0x667085))
    } else if cloud {
        ("cloud", rgb(0x2e5bd8))
    } else {
        (if cat == "other" { "file" } else { cat }, cat_color(cat))
    };
    let extra = if k == "d" {
        tr!("{} ملف", n0(v["n"].as_u64().unwrap_or(0)))
    } else if cloud {
        tx("على السحابة").into()
    } else {
        String::new()
    };
    let pct = parent.map(|p| size as f64 / p.max(1) as f64).unwrap_or(0.0);
    let files = if k == "d" { v["n"].as_u64().unwrap_or(0) } else { 1 };
    let sel = g(|g| {
        g.known.insert(key.clone(), SelEntry { k: k.clone(), id, size, files, name: name.clone(), loc: loc.clone() });
        g.sel.contains_key(&key)
    });
    Item {
        key: ss(&key),
        kind: ss(&k),
        name: ss(&name),
        loc: ss(&loc),
        size: ss(fmt_size(size)),
        date: ss(ago(v["mtime"].as_i64().unwrap_or(0))),
        extra: ss(extra),
        icon: ss(icon),
        tint,
        sel,
        pct: pct as f32,
        pct_text: ss(format!("{:.1}%", pct * 100.0)),
        denied: v["denied"].as_bool().unwrap_or(false),
    }
}

fn items_from(list: &Value, parent: Option<u64>) -> Vec<Item> {
    list.as_array().map(|a| a.iter().map(|v| item_from(v, parent)).collect()).unwrap_or_default()
}

fn refresh_sel_bar(w: &AppWindow) {
    let (n, b) = g(|g| (g.sel.len(), g.sel.values().map(|e| e.size).sum::<u64>()));
    let s = w.global::<S>();
    s.set_sel_count(n as i32);
    s.set_sel_text(ss(tr!("محدد {} · {}", n0(n as u64), sz(b))));
}

fn update_model_sel(m: &ModelRc<Item>) {
    for i in 0..m.row_count() {
        if let Some(mut it) = m.row_data(i) {
            let on = g(|g| g.sel.contains_key(it.key.as_str()));
            if it.sel != on {
                it.sel = on;
                m.set_row_data(i, it);
            }
        }
    }
}

fn sync_sel(w: &AppWindow) {
    let s = w.global::<S>();
    update_model_sel(&s.get_items());
    update_model_sel(&s.get_ex_items());
    update_model_sel(&s.get_big_items());
    update_model_sel(&s.get_old_items());
    let groups = s.get_dup_groups();
    for i in 0..groups.row_count() {
        if let Some(gr) = groups.row_data(i) {
            update_model_sel(&gr.files);
        }
    }
    refresh_sel_bar(w);
}

fn toggle(key: &str, on: bool) {
    g(|g| {
        if on {
            if let Some(e) = g.known.get(key).cloned() {
                g.sel.insert(key.to_string(), e);
            }
        } else {
            g.sel.remove(key);
        }
    });
    if let Some(w) = ui() {
        sync_sel(&w);
    }
}

fn clear_sel() {
    g(|g| g.sel.clear());
    if let Some(w) = ui() {
        sync_sel(&w);
    }
}

// ------------------------------------------------------------------ modal

struct ModalSpec {
    title: String,
    body: String,
    note: String,
    list: Vec<String>,
    ok: String,
    danger: bool,
}

fn modal(spec: ModalSpec, pending: Pending) {
    let Some(w) = ui() else { return };
    let s = w.global::<S>();
    s.set_modal_title(ss(spec.title));
    s.set_modal_body(ss(spec.body));
    s.set_modal_loss(ss(""));
    s.set_modal_note(ss(spec.note));
    s.set_modal_list(vm(spec.list.into_iter().map(SharedString::from).collect()));
    s.set_modal_ok(ss(spec.ok));
    s.set_modal_danger(spec.danger);
    s.set_modal_cancel(ss(tx("تراجع")));
    s.set_modal_busy(false);
    s.set_modal(true);
    g(|g| g.pending = Some(pending));
}

/// The question that was just put is about deleting for good: say in red, before
/// they answer, that they will lose these files (`what`: how much goes).
fn modal_loss(what: String) {
    if let Some(w) = ui() {
        w.global::<S>().set_modal_loss(ss(what));
    }
}

fn modal_busy(text: &str) {
    if let Some(w) = ui() {
        let s = w.global::<S>();
        s.set_modal_title(ss(text));
        s.set_modal_busy(true);
        s.set_modal(true);
    }
}

fn close_modal() {
    if let Some(w) = ui() {
        let s = w.global::<S>();
        s.set_modal(false);
        s.set_modal_busy(false);
    }
    g(|g| g.pending = None);
}

fn modal_cancel() {
    match g(|g| g.pending.take()) {
        Some(Pending::RemoteAccept(sid)) => rc::decide(sid, false),
        Some(Pending::SshHostKey) => return sshui::host_key(false),
        _ => {}
    }
    close_modal();
}

fn info_modal(title: String, body: String, list: Vec<String>) {
    modal(ModalSpec { title, body, note: String::new(), list, ok: String::new(), danger: false }, Pending::Info);
}

fn modal_ok() {
    let p = g(|g| g.pending.take());
    match p {
        Some(Pending::Delete(mode)) => run_delete(mode),
        Some(Pending::RecClean) => run_rec_clean(),
        Some(Pending::JunkClean) => run_junk_clean(),
        Some(Pending::Tool(name)) => {
            close_modal();
            run_tool(name);
        }
        Some(Pending::Elevate) => {
            close_modal();
            run_tool("elevate".into());
        }
        Some(Pending::Update) => upd::go(),
        Some(Pending::SshHostKey) => sshui::host_key(true),
        Some(Pending::SshDelete(id)) => sshui::delete_now(&id),
        Some(Pending::SshForget(kind, id)) => sshui::forget_now(&kind, &id),
        Some(Pending::SshTermius) => sshui::termius_go(),
        Some(Pending::UpdAuto(on)) => upd::set_auto(on),
        Some(Pending::RecoverSave(gen, ids, dir)) => {
            close_modal();
            back::save_to(gen, ids, dir);
        }
        Some(Pending::RecoverOpen(dir)) => {
            close_modal();
            back::open_folder(dir);
        }
        Some(Pending::RemoteAccept(sid)) => {
            close_modal();
            rc::decide(sid, true);
        }
        _ => close_modal(),
    }
}

// ------------------------------------------------------------------ status polling

fn poll() {
    if g(|g| std::mem::replace(&mut g.polling, true)) {
        return;
    }
    bg(|app| state(app), |w, r| {
        g(|g| g.polling = false);
        if let Ok(st) = r {
            apply_state(w, &st);
        }
    });
}

fn apply_state(w: &AppWindow, st: &Value) {
    let s = w.global::<S>();
    let ix = &st["index"];
    let has_index = !ix.is_null();
    let new_gen = ix["gen"].as_u64().unwrap_or(0);
    let loading = st["loading"].as_bool().unwrap_or(false);
    let sc = &st["scan"];
    let scanning = sc["running"].as_bool().unwrap_or(false);
    let dupes_running = st["dupes"]["running"].as_bool().unwrap_or(false);
    let (old_gen, was_loading, was_scanning, was_dupes) = g(|g| {
        let r = (g.gen, g.loading, g.scanning, g.dupes_running);
        g.gen = new_gen;
        g.loading = loading;
        g.scanning = scanning;
        g.dupes_running = dupes_running;
        g.has_index = has_index;
        g.admin = st["admin"].as_bool().unwrap_or(false);
        g.os_windows = st["os"].as_str() == Some("windows");
        r
    });
    s.set_windows(st["os"].as_str() == Some("windows"));
    s.set_admin(st["admin"].as_bool().unwrap_or(false));
    s.set_installed(st["installed"].as_bool().unwrap_or(true));
    s.set_loading(loading);
    s.set_has_index(has_index);
    s.set_scanning(scanning);

    // sidebar status
    if scanning {
        s.set_status_1(ss(tx("عم نفحص…")));
        s.set_status_2(ss(tr!("{} ملف", n0(sc["files"].as_u64().unwrap_or(0)))));
    } else if loading {
        s.set_status_1(ss(tx("عم نحمّل الفهرس…")));
        s.set_status_2(ss(""));
    } else if has_index {
        s.set_status_1(ss(tr!("{} ملف مفهرس", n0(ix["files"].as_u64().unwrap_or(0)))));
        s.set_status_2(ss(tr!("آخر فحص: {}", ago(ix["scanned_at"].as_i64().unwrap_or(0)))));
    } else {
        s.set_status_1(ss(tx("ما في فهرس لسا")));
        s.set_status_2(ss(tx("افحص الديسك أول مرة.")));
    }

    // scan progress
    if scanning {
        let files = sc["files"].as_u64().unwrap_or(0);
        let bytes = sc["bytes"].as_u64().unwrap_or(0);
        let expected = sc["expected"].as_u64().unwrap_or(0);
        let ms = sc["elapsed_ms"].as_u64().unwrap_or(0);
        let roots: Vec<String> = sc["roots"].as_array().map(|a| a.iter().filter_map(|r| r.as_str().map(iso)).collect()).unwrap_or_default();
        let pct = if expected > 0 { (bytes as f64 / expected as f64).min(0.99) } else { -1.0 };
        s.set_scan_pct(pct as f32);
        s.set_scan_title(ss(tr!(
            "عم نفحص {}{}",
            roots.join(tx("، ")),
            if pct >= 0.0 { format!("  {}", iso(&format!("{:.0}%", pct * 100.0))) } else { String::new() }
        )));
        s.set_scan_files(ss(n0(files)));
        s.set_scan_dirs(ss(n0(sc["dirs"].as_u64().unwrap_or(0))));
        s.set_scan_bytes(ss(fmt_size(bytes)));
        s.set_scan_of(ss(if expected > 0 { tr!("من {}", sz(expected)) } else { tx("حجم").into() }));
        s.set_scan_rate(ss(if ms > 1000 { n0(files * 1000 / ms) } else { "—".into() }));
        s.set_scan_time(ss(format!("{}s", ms / 1000)));
        s.set_scan_current(ss(sc["current"].as_str().unwrap_or("")));
    }

    // drives
    let drives: Vec<Value> = st["drives"].as_array().cloned().unwrap_or_default();
    let dr: Vec<Drive> = drives
        .iter()
        .map(|d| {
            let root = d["root"].as_str().unwrap_or("").to_string();
            let total = d["total"].as_u64().unwrap_or(0);
            let free = d["free"].as_u64().unwrap_or(0);
            let used = total.saturating_sub(free);
            let p = if total > 0 { used as f64 / total as f64 } else { 0.0 };
            let kind = d["kind"].as_str().unwrap_or("");
            let checked = g(|g| *g.drive_checked.entry(root.clone()).or_insert(kind == "fixed"));
            let label = d["label"].as_str().unwrap_or("").to_string();
            Drive {
                letter: ss(root.trim_end_matches(['\\', '/', ':']).chars().take(4).collect::<String>().if_empty("/")),
                label: ss(if !label.is_empty() {
                    label
                } else if kind == "removable" {
                    tx("قرص خارجي").into()
                } else {
                    tx("قرص محلي").into()
                }),
                sub: ss(format!(
                    "{}{}",
                    d["fs"].as_str().unwrap_or(""),
                    match kind {
                        "removable" => tx(" · خارجي"),
                        "network" => tx(" · شبكة"),
                        _ => "",
                    }
                )),
                free: ss(tr!("فاضي {}", sz(free))),
                used: ss(iso(&format!("{} / {}", fmt_size(used), fmt_size(total)))),
                pct: p as f32,
                state: ss(if p >= 0.92 { "hot" } else if p >= 0.8 { "warm" } else { "ok" }),
                checked,
                root: ss(&root),
            }
        })
        .collect();
    g(|g| g.drives = drives);
    s.set_drives(vm(vis(dr)));

    // duplicates progress
    if dupes_running {
        let d = &st["dupes"];
        let (done, total) = (d["done"].as_u64().unwrap_or(0), d["total"].as_u64().unwrap_or(0));
        s.set_dup_running(true);
        s.set_dup_pct(if total > 0 { (done as f64 / total as f64).min(0.99) as f32 } else { 0.0 });
        s.set_dup_phase(ss(if d["phase"].as_str() == Some("full") { tx("عم نقارن المحتوى كامل…") } else { tx("عم نقارن بداية الملفات…") }));
        s.set_dup_progress(ss(tr!("{} من {}", sz(done), sz(total))));
    } else {
        s.set_dup_running(false);
    }

    // transitions
    if old_gen != 0 && new_gen != old_gen {
        g(|g| {
            g.sel.clear();
            g.rec_sel = None;
        });
        refresh_sel_bar(w);
    }
    let page = s.get_page().to_string();
    if was_loading && !loading {
        load_page(&page);
    }
    if was_scanning && !scanning {
        match sc["error"].as_str() {
            Some(e) => fail(e.to_string()),
            None => {
                if has_index {
                    toast(
                        tr!(
                            "خلص الفحص: {} ملف خلال {} ثانية ✓",
                            n0(ix["files"].as_u64().unwrap_or(0)),
                            (ix["duration_ms"].as_u64().unwrap_or(0) / 1000).max(1)
                        ),
                        false,
                    );
                }
            }
        }
        s.set_show_scan(false);
        load_page(&page);
    }
    if was_dupes && !dupes_running && page == "dupes" {
        load_dupes();
    }
}

trait IfEmpty {
    fn if_empty(self, d: &str) -> String;
}
impl IfEmpty for String {
    fn if_empty(self, d: &str) -> String {
        if self.is_empty() {
            d.to_string()
        } else {
            self
        }
    }
}

// ------------------------------------------------------------------ navigation

fn navigate(page: &str) {
    if let Some(w) = ui() {
        w.global::<S>().set_page(ss(page));
    }
    if page == "perf" {
        perf::open();
    }
    if page == "remote" {
        rc::open();
    }
    if page == "ai" {
        ai_open();
    }
    if page == "ssh" {
        sshui::open();
    }
    if page == "recover" {
        back::open();
    }
    load_page(page);
}

fn load_page(page: &str) {
    let (has_index, loading) = g(|g| (g.has_index, g.loading));
    if loading {
        return;
    }
    match page {
        "dash" => load_dash(),
        "clean" => load_junk(false),
        "apps" => load_apps(),
        _ if !has_index => {}
        "home" => load_home(),
        "search" => do_search(),
        "explore" => load_dir(),
        "big" => load_big(),
        "old" => load_old(),
        "dupes" => load_dupes(),
        _ => {}
    }
}

// ------------------------------------------------------------------ AI: what to paste into Claude Code & co. (see mcp.rs)

fn ai_open() {
    let Some(w) = ui() else { return };
    let s = w.global::<S>();
    let exe = crate::mcp::exe_path();
    s.set_ai_cmd(ss(crate::mcp::claude_command(&exe)));
    s.set_ai_json(ss(crate::mcp::config_json(&exe)));
    // (PowerShell needs the & to run a quoted path)
    let run = if cfg!(windows) { format!("& \"{exe}\"") } else { format!("\"{exe}\"") };
    s.set_ai_cli(ss(format!("{run} --tools\n{run} --call search_files \"query=*.pdf\" limit=5")));
    s.set_ai_write(ai_changes());
}

fn ai_copy(text: &str) {
    match platform::set_clipboard(text) {
        Ok(()) => toast(tx("انتسخ ✓ الصقه وين ما بدك"), false),
        Err(e) => toast(e, true),
    }
}

fn ai_write(on: bool) {
    save_setting("ai_changes", json!(on));
    save_setting("ai_write", json!(false));
    if let Some(w) = ui() {
        w.global::<S>().set_ai_write(on);
    }
    toast(
        if on { tx("تمام: الذكاء الاصطناعي صار بيقدر يطلب الحذف، وما بينحذف شي إلا بموافقتك") } else { tx("تمام: الذكاء الاصطناعي رجع للقراءة بس") },
        false,
    );
}

// ------------------------------------------------------------------ home: treemap + recommendations

fn load_home() {
    if let Some(w) = ui() {
        if w.global::<S>().get_recs().row_count() == 0 {
            w.global::<S>().set_home_loading(true);
        }
    }
    let (root, kind) = g(|g| (if g.tm_root.is_empty() { "home".to_string() } else { g.tm_root.clone() }, g.tm_kind.clone()));
    bg(
        move |app| (get(app, "/api/recs", &[]), get(app, "/api/tree", &[("id", root), ("kind", kind)])),
        |w, (r, t)| {
            w.global::<S>().set_home_loading(false);
            match (r, t) {
                (Ok(r), Ok(t)) => {
                    apply_recs(&r);
                    g(|g| g.tree = Some(t));
                    draw_recs(w);
                    draw_kpis(w);
                    draw_tree(w);
                }
                (Err(e), _) | (_, Err(e)) => {
                    if e == "stale" {
                        g(|g| g.tm_root = "home".into());
                    } else {
                        fail(e)
                    }
                }
            }
        },
    );
}

fn load_tree(root: String) {
    let kind = g(|g| {
        g.tm_root = root.clone();
        g.tm_kind.clone()
    });
    bg(
        move |app| get(app, "/api/tree", &[("id", root), ("kind", kind)]),
        |w, r| match r {
            Ok(t) => {
                g(|g| g.tree = Some(t));
                draw_tree(w);
            }
            Err(e) => fail(e),
        },
    );
}

fn rec_enabled(g: &G, r: &Value) -> bool {
    r["action"].as_str() != Some("settings") && (!r["admin"].as_bool().unwrap_or(false) || g.recs_admin || !g.os_windows)
}

fn apply_recs(r: &Value) {
    g(|g| {
        g.recs = r["items"].as_array().cloned().unwrap_or_default();
        g.recs_admin = r["admin"].as_bool().unwrap_or(false);
        g.disk = r["disk"].clone();
        let gen = r["gen"].as_u64().unwrap_or(0);
        if g.rec_sel.is_none() || g.rec_gen != gen {
            let init: HashSet<String> = g
                .recs
                .iter()
                .filter(|i| i["group"] == "safe" && i["id"] != "recycle" && rec_enabled(g, i))
                .filter_map(|i| i["id"].as_str().map(String::from))
                .collect();
            g.rec_sel = Some(init);
            g.rec_gen = gen;
        }
        let ids: HashSet<String> = g.recs.iter().filter_map(|i| i["id"].as_str().map(String::from)).collect();
        if let Some(sel) = g.rec_sel.as_mut() {
            sel.retain(|i| ids.contains(i));
        }
        g.marks_d.clear();
        g.marks_f.clear();
        for it in &g.recs {
            let grp = it["group"].as_str().unwrap_or("").to_string();
            for d in it["dirs"].as_array().into_iter().flatten() {
                if let Some(d) = d.as_u64() {
                    g.marks_d.insert(d, grp.clone());
                }
            }
            for f in it["files"].as_array().into_iter().flatten() {
                if let Some(f) = f.as_u64() {
                    g.marks_f.insert(f, grp.clone());
                }
            }
        }
    });
}

struct RecTotals {
    safe: u64,
    safe_n: u64,
    review: u64,
    review_n: u64,
    sel: u64,
    sel_n: u64,
}

fn rec_totals(g: &G) -> RecTotals {
    let mut t = RecTotals { safe: 0, safe_n: 0, review: 0, review_n: 0, sel: 0, sel_n: 0 };
    for it in &g.recs {
        let size = it["size"].as_u64().unwrap_or(0);
        if it["group"] == "safe" {
            t.safe += size;
            t.safe_n += 1;
        } else {
            t.review += size;
            t.review_n += 1;
        }
        let id = it["id"].as_str().unwrap_or("");
        if g.rec_sel.as_ref().is_some_and(|s| s.contains(id)) && rec_enabled(g, it) {
            t.sel += size;
            t.sel_n += 1;
        }
    }
    t
}

fn draw_kpis(w: &AppWindow) {
    let (t, free, total, unscanned) = g(|g| {
        (rec_totals(g), g.disk["free"].as_u64().unwrap_or(0), g.disk["total"].as_u64().unwrap_or(0), g.disk["unscanned"].as_u64().unwrap_or(0))
    });
    let total_f = total.max(1) as f64;
    let used = total.saturating_sub(free);
    let other = used.saturating_sub(t.safe + t.review);
    let frac = |x: u64| (x as f64 / total_f) as f32;
    let used_pct = used as f64 / total_f;
    let headline = if used_pct >= 0.92 {
        tx("قرصك شبه معبّى — خلّينا نفضّيه")
    } else if used_pct >= 0.8 {
        tx("قرصك قرب يتعبّى")
    } else {
        tx("قرصك بخير")
    };
    let hero = Hero {
        used_pct: used_pct as f32,
        headline: ss(headline),
        total: ss(tr!("الحجم الكلي {}", sz(total))),
        free_now: ss(fmt_size(free)),
        free_after: ss(fmt_size(free + t.sel)),
        gain: ss(if t.sel > 0 { tr!("+{} من خطة التنظيف", sz(t.sel)) } else { tx("حدّد شي من الخطة").into() }),
        safe: ss(fmt_size(t.safe)),
        review: ss(fmt_size(t.review)),
        other: ss(fmt_size(other)),
        note: ss(if unscanned > 0 { tr!("{} ما قدرنا نشوفها (ملفات نظام وبرامج محمية)", sz(unscanned)) } else { String::new() }),
        f_free: frac(free),
        f_safe: frac(t.safe),
        f_review: frac(t.review),
        f_other: frac(other),
    };
    let s = w.global::<S>();
    s.set_hero(hero);
}

fn draw_recs(w: &AppWindow) {
    let (rows, t) = g(|g| {
        let mut rows = Vec::new();
        for (grp, label) in [("safe", tx("آمن تماماً")), ("review", tx("قرارك إنت"))] {
            let list: Vec<&Value> = g.recs.iter().filter(|i| i["group"] == grp).collect();
            if list.is_empty() {
                continue;
            }
            let tot: u64 = list.iter().map(|i| i["size"].as_u64().unwrap_or(0)).sum();
            rows.push(Rec {
                id: ss(""),
                header: true,
                group: ss(grp),
                title: ss(label),
                sub: ss(""),
                size: ss(fmt_size(tot)),
                checked: false,
                enabled: false,
                admin: false,
                settings: false,
            });
            for it in list {
                let id = it["id"].as_str().unwrap_or("").to_string();
                rows.push(Rec {
                    checked: g.rec_sel.as_ref().is_some_and(|s| s.contains(&id)),
                    enabled: rec_enabled(g, it),
                    id: ss(&id),
                    header: false,
                    group: ss(grp),
                    title: ss(it["title"].as_str().unwrap_or("")),
                    sub: ss(it["sub"].as_str().unwrap_or("")),
                    size: ss(fmt_size(it["size"].as_u64().unwrap_or(0))),
                    admin: it["admin"].as_bool().unwrap_or(false),
                    settings: it["action"].as_str() == Some("settings"),
                });
            }
        }
        (rows, rec_totals(g))
    });
    let s = w.global::<S>();
    s.set_recs(vm(rows));
    s.set_rec_sel_text(ss(tr!("{} عناصر بالخطة", n0(t.sel_n))));
    s.set_rec_clean_text(ss(if t.sel_n > 0 { tr!("نظّف {}", sz(t.sel)) } else { tx("ما في شي محدد").into() }));
    s.set_rec_can(t.sel_n > 0);
}

fn squarify(values: &[f64], mut x: f64, mut y: f64, mut w: f64, mut h: f64) -> Vec<Option<(f64, f64, f64, f64)>> {
    let n = values.len();
    let mut out = vec![None; n];
    let total: f64 = values.iter().sum();
    if total <= 0.0 || w <= 0.0 || h <= 0.0 {
        return out;
    }
    let scale = w * h / total;
    let worst = |sum: f64, mn: f64, mx: f64, side: f64| {
        let s2 = side * side;
        let q = sum * sum;
        (s2 * mx / q).max(q / (s2 * mn))
    };
    let mut i = 0;
    while i < n {
        let side = w.min(h);
        let (mut j, mut sum, mut mn, mut mx, mut prev) = (i, 0.0, f64::INFINITY, 0.0f64, f64::INFINITY);
        while j < n {
            let a = values[j] * scale;
            let (s, m1, m2) = (sum + a, mn.min(a), mx.max(a));
            let r = worst(s, m1, m2, side);
            if j > i && r > prev {
                break;
            }
            sum = s;
            mn = m1;
            mx = m2;
            prev = r;
            j += 1;
        }
        if w >= h {
            let cw = sum / h;
            let mut cy = y;
            for k in i..j {
                let hh = values[k] * scale / cw;
                out[k] = Some((x, cy, cw, hh));
                cy += hh;
            }
            x += cw;
            w -= cw;
        } else {
            let rh = sum / w;
            let mut cx = x;
            for k in i..j {
                let ww = values[k] * scale / rh;
                out[k] = Some((cx, y, ww, rh));
                cx += ww;
            }
            y += rh;
            h -= rh;
        }
        i = j;
    }
    out
}

struct TileCtx {
    clean_mode: bool,
    panel: Color,
    dark: bool,
}

#[allow(clippy::too_many_arguments)]
fn layout_tiles(items: &[Value], ox: f64, oy: f64, w: f64, h: f64, level: u32, inh: Option<String>, tc: &TileCtx, gs: &G, out: &mut Vec<Tile>) {
    let vals: Vec<f64> = items.iter().map(|i| i["size"].as_f64().unwrap_or(0.0)).collect();
    let rects = squarify(&vals, 0.0, 0.0, w, h);
    for (it, r) in items.iter().zip(rects) {
        let Some((rx, ry, rw, rh)) = r else { continue };
        let gap = if level > 0 { 2.5 } else { 4.0 };
        let (tw, th) = (rw - gap * 2.0, rh - gap * 2.0);
        if tw < 4.0 || th < 4.0 {
            continue;
        }
        let left = if crate::i18n::rtl() { ox + (w - rx - rw) + gap } else { ox + rx + gap };
        let top = oy + ry + gap;
        let k = it["k"].as_str().unwrap_or("d");
        let id = it["id"].as_u64().unwrap_or(0);
        let status = match k {
            "d" => gs.marks_d.get(&id).cloned(),
            "f" => gs.marks_f.get(&id).cloned(),
            _ => None,
        }
        .or_else(|| inh.clone());
        let base = if tc.clean_mode {
            match status.as_deref() {
                Some("safe") => rgb(0x10b981),
                Some("review") => rgb(0xf59e0b),
                _ => rgb(0x94a3b8),
            }
        } else {
            kind_color(it["kind"].as_str().unwrap_or("other"))
        };
        let fill = mix(base, tc.panel, if tc.dark { 0.18 } else { 0.10 });
        let stroke = mix(base, tc.panel, if tc.dark { 0.30 } else { 0.20 }); // hover tint
        let accent = match status.as_deref() {
            Some("safe") => rgb(0x10b981),
            Some("review") => rgb(0xf59e0b),
            _ => base,
        };
        let name = if k == "rest" { tr!("{} عنصر صغير", n0(it["n"].as_u64().unwrap_or(0))) } else { it["name"].as_str().unwrap_or("").to_string() };
        let size = it["size"].as_u64().unwrap_or(0);
        let children = it["children"].as_array();
        let nest = level == 0 && k == "d" && children.is_some_and(|c| !c.is_empty()) && tw > 130.0 && th > 110.0;
        let big = tw > 150.0 && th > 105.0;
        let mid = tw > 66.0 && th > 50.0;
        let only = KINDS.iter().find(|(kk, _)| *kk == gs.tm_kind).map(|(_, t)| tx(t));
        let info = format!(
            "{} — {}{}{}",
            name,
            sz(size),
            match (only, k) {
                (Some(t), _) => tr!(" من «{}»", t),
                (None, "d") => tr!(" · {} ملف", n0(it["n"].as_u64().unwrap_or(0))),
                _ => String::new(),
            },
            match status.as_deref() {
                Some("safe") => tx(" · آمن للحذف"),
                Some("review") => tx(" · بدها مراجعة"),
                _ => "",
            }
        );
        out.push(Tile {
            x: left as f32,
            y: top as f32,
            w: tw as f32,
            h: th as f32,
            key: ss(if k == "f" { String::new() } else { format!("{k}:{id}") }),
            name: ss(&name),
            size: ss(fmt_size(size)),
            show_name: nest || (tw > 54.0 && th > 24.0),
            show_size: !nest && (big || mid),
            size_px: if big { if level > 0 { 16.0 } else { 21.0 } } else { 12.5 },
            header: nest,
            fill,
            stroke,
            accent,
            hatch: match status.as_deref() {
                Some("safe") => 1,
                Some("review") => 2,
                _ => 0,
            },
            sub: level > 0,
            info: ss(info),
        });
        if nest {
            layout_tiles(children.unwrap(), left + 5.0, top + 30.0, tw - 10.0, th - 36.0, 1, status, tc, gs, out);
        }
    }
}

fn draw_tree(w: &AppWindow) {
    let s = w.global::<S>();
    let theme = w.global::<Theme>();
    let tc = TileCtx { clean_mode: s.get_tm_mode() == "clean", panel: theme.get_panel(), dark: theme.get_dark() };
    let built = g(|gs| {
        let t = gs.tree.as_ref()?;
        let (tw, th) = (gs.tm_w as f64, gs.tm_h as f64);
        let crumbs: Vec<(u64, String)> = t["crumbs"]
            .as_array()
            .map(|a| a.iter().map(|c| (c["id"].as_u64().unwrap_or(0), c["name"].as_str().unwrap_or("").to_string())).collect())
            .unwrap_or_default();
        let inh = crumbs.iter().find_map(|(id, _)| gs.marks_d.get(id).cloned());
        let mut tiles = Vec::new();
        if tw > 10.0 && th > 10.0 {
            if let Some(ch) = t["children"].as_array() {
                layout_tiles(ch, 0.0, 0.0, tw, th, 0, inh, &tc, gs, &mut tiles);
            }
        }
        let home = t["home"].as_u64();
        let start = home.and_then(|h| crumbs.iter().position(|(id, _)| *id == h)).unwrap_or(0);
        let cr: Vec<Crumb> = crumbs[start..]
            .iter()
            .map(|(id, name)| Crumb {
                id: *id as i32,
                name: ss(if Some(*id) == home {
                    tx("~ المجلد الشخصي").to_string()
                } else if *id == 0 {
                    tx("هذا الكمبيوتر").to_string()
                } else {
                    name.clone()
                }),
            })
            .collect();
        let cr = vis(cr); // the current folder sits at the reading end
        Some((tiles, cr, t["id"].as_u64().unwrap_or(0), t["size"].as_u64().unwrap_or(0)))
    });
    let Some((tiles, crumbs, id, size)) = built else { return };
    s.set_tiles(vm(tiles));
    s.set_tm_crumbs(vm(crumbs));
    s.set_tm_id(id as i32);
    s.set_tm_size(ss(fmt_size(size)));
    let only = g(|g| g.tm_kind.clone());
    let label = KINDS.iter().find(|(k, _)| *k == only).map(|(_, t)| tx(t)).unwrap_or("");
    s.set_tm_filter(ss(label));
    s.set_tm_filter_c(kind_color(&only));
    let legend: Vec<Legend> = if tc.clean_mode {
        let l = |t: &str, c: u32, h: bool| Legend { key: ss(""), text: ss(t), c: rgb(c), hatch: h, on: false, dim: false };
        vec![l(tx("باقي الملفات"), 0x94a3b8, false), l(tx("قرارك إنت"), 0xf59e0b, true), l(tx("آمن تماماً"), 0x10b981, true)]
    } else {
        vis(KINDS
            .iter()
            .map(|(k, t)| Legend { key: ss(*k), text: ss(tx(t)), c: kind_color(k), hatch: false, on: *k == only, dim: !only.is_empty() && *k != only })
            .collect())
    };
    s.set_legend(vm(legend));
}

fn rec_view(id: &str) {
    let v = g(|g| g.recs.iter().find(|r| r["id"] == id).map(|r| r["view"].clone()));
    let Some(v) = v else { return };
    if let Some(t) = v["tree"].as_u64() {
        load_tree(t.to_string());
    } else if let Some(p) = v["page"].as_str() {
        navigate(p);
    } else if let Some(q) = v["search"].as_str() {
        if let Some(w) = ui() {
            w.global::<S>().set_q(ss(q));
        }
        navigate("search");
    }
}

fn selected_recs() -> Vec<Value> {
    g(|g| {
        g.recs
            .iter()
            .filter(|r| g.rec_sel.as_ref().is_some_and(|s| s.contains(r["id"].as_str().unwrap_or(""))) && rec_enabled(g, r))
            .cloned()
            .collect()
    })
}

fn rec_script() {
    let (list, win) = (selected_recs(), g(|g| g.os_windows));
    let q = |p: &str| if win { format!("'{}'", p.replace('\'', "''")) } else { format!("'{}'", p.replace('\'', "'\\''")) };
    let mut l = vec![if win { tx("# رتّب — سكربت تنظيف. راجعه قبل ما تشغّله في PowerShell.").to_string() } else { "#!/bin/sh\n# Rattib cleanup script - review before running.".into() }];
    for r in &list {
        l.push(String::new());
        // (the marks that keep a Latin name in place on the screen have no business in a script)
        let title = r["title"].as_str().unwrap_or("").replace(['\u{2066}', '\u{2069}'], "");
        l.push(format!("# {title} — {}", fmt_size(r["size"].as_u64().unwrap_or(0))));
        if r["action"] == "recycle" {
            l.push("Clear-RecycleBin -Force -ErrorAction SilentlyContinue".into());
            continue;
        }
        if r["id"] == "hiberfil" {
            // a command that runs as it is, not a sentence: nothing invisible may stand in front of it
            l.push(tx("powercfg /hibernate off   # بحتاج PowerShell كمسؤول").into());
            continue;
        }
        for t in r["targets"].as_array().into_iter().flatten() {
            let p = t["p"].as_str().unwrap_or("");
            let contents = t["k"] == "contents";
            l.push(if win {
                if contents {
                    format!("Get-ChildItem -LiteralPath {} -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue", q(p))
                } else {
                    format!("Remove-Item -LiteralPath {} -Recurse -Force -ErrorAction SilentlyContinue", q(p))
                }
            } else if contents {
                format!("find {} -mindepth 1 -delete", q(p))
            } else {
                format!("rm -rf {}", q(p))
            });
        }
        let (nt, shown) = (r["n_targets"].as_u64().unwrap_or(0), r["targets"].as_array().map(|a| a.len()).unwrap_or(0) as u64);
        if nt > shown {
            l.push(tr!("# … و {} ملف كمان (نظّفهم من البرنامج)", nt - shown));
        }
    }
    let text = l.join("\n") + "\n";
    match platform::set_clipboard(&text) {
        Ok(()) => toast(tx("انتسخ السكربت ✓ الصقه بـ PowerShell وراجعه قبل التشغيل"), false),
        Err(_) => {
            let p = platform::data_dir().join(if win { "cleanup.ps1" } else { "cleanup.sh" });
            let _ = std::fs::create_dir_all(platform::data_dir());
            match std::fs::write(&p, text) {
                Ok(()) => toast(tr!("حفظنا السكربت هون: {}", p.display()), false),
                Err(e) => fail(e.to_string()),
            }
        }
    }
}

fn confirm_rec_clean() {
    let list = selected_recs();
    if list.is_empty() {
        return;
    }
    let tot: u64 = list.iter().map(|r| r["size"].as_u64().unwrap_or(0)).sum();
    let files: u64 = list.iter().map(|r| r["count"].as_u64().unwrap_or(0)).sum();
    let rev: Vec<String> = list.iter().filter(|r| r["group"] == "review").map(|r| r["title"].as_str().unwrap_or("").to_string()).collect();
    modal(
        ModalSpec {
            title: tr!("تنظيف {} عناصر — {}", n0(list.len() as u64), sz(tot)),
            body: tx("المساحة بترجع فوراً. الملفات المفتوحة ببرامج ثانية بنتخطاها.").into(),
            note: if rev.is_empty() { String::new() } else { tr!("في {} عناصر من «راجع أول»: {}. تأكد إنك ما بدك إياهم.", rev.len(), rev.join(tx("، "))) },
            list: list.iter().map(|r| format!("{} — {}", r["title"].as_str().unwrap_or(""), sz(r["size"].as_u64().unwrap_or(0)))).collect(),
            ok: tx("نظّف").into(),
            danger: true,
        },
        Pending::RecClean,
    );
    modal_loss(format!("{} ({})", files_text(files), sz(tot)));
}

fn run_rec_clean() {
    let ids: Vec<String> = selected_recs().iter().filter_map(|r| r["id"].as_str().map(String::from)).collect();
    let gen = g(|g| g.gen);
    modal_busy(tx("عم ننظّف… لا تسكّر البرنامج"));
    bg(
        move |app| post(app, "/api/recs/clean", json!({"ids": ids, "gen": gen})),
        |_, r| {
            close_modal();
            match r {
                Ok(r) => {
                    let freed = r["freed"].as_u64().unwrap_or(0);
                    let failed = r["failed"].as_u64().unwrap_or(0);
                    toast(
                        tr!("تمام! رجعلك {} ✓{}", sz(freed), if failed > 0 { tr!(" (تخطّينا {} ملف مستخدم أو محمي)", n0(failed)) } else { String::new() }),
                        false,
                    );
                    if let (Some(e), 0) = (r["error"].as_str(), freed) {
                        fail(e.to_string());
                    }
                    g(|g| g.rec_sel = None);
                    poll();
                    load_home();
                }
                Err(e) => fail(e),
            }
        },
    );
}

// ------------------------------------------------------------------ dashboard

struct Ins {
    title: &'static str,
    body: &'static str,
    act: &'static str,
}

fn insight_text(key: &str) -> Ins {
    let i = |title, body, act| Ins { title, body, act };
    match key {
        "hiberfil" => i(tx("ملف السبات (hiberfil.sys)"), tx("حجمه قد حجم الرام تقريباً. إذا ما بتستخدم «السبات» فيك توقفه وترجعلك المساحة كلها."), "hib"),
        "pagefile" => i(tx("الذاكرة الافتراضية (pagefile.sys)"), tx("ويندوز بيستخدمه لما الرام تتعبى. لا تحذفه — ويندوز بيدير حجمه لحاله."), ""),
        "swapfile" => i("swapfile.sys", tx("ملف نظام صغير. اتركه."), ""),
        "winold" => i(tx("نسخة ويندوز القديمة (Windows.old)"), tx("بتنعمل بعد كل ترقية كبيرة. إذا كل شي شغال تمام، احذفها من إعدادات التخزين ← الملفات المؤقتة."), "storage"),
        "recycle" => i(tx("سلة المحذوفات"), tx("كل شي فيها لسا حاجز مساحة. فرّغها من «تنظيف سريع»."), "clean"),
        "sysvol" => i(tx("نقاط الاستعادة"), tx("نسخ احتياطية للنظام. فيك تقلّل المساحة المخصصة إلها من إعدادات «حماية النظام»."), "restore"),
        "winsxs" => i(tx("مكوّنات ويندوز (WinSxS)"), tx("حجمها الحقيقي أقل من المعروض. لا تحذف منها شي بإيدك — استخدم زر تنظيف المكوّنات."), "dism"),
        "installer" => i("Windows\\Installer", tx("ملفات ضرورية لتحديث وإزالة البرامج. لا تحذفها بإيدك."), ""),
        "softdist" => i(tx("تحديثات ويندوز"), tx("ملفات التحديثات المنزّلة. نظّفها من «تنظيف سريع» (بدها صلاحيات مسؤول)."), "clean"),
        "wintemp" => i("Windows\\Temp", tx("ملفات مؤقتة للنظام. نظّفها من «تنظيف سريع»."), "clean"),
        "downloads" => i(tx("التنزيلات"), tx("عادةً مليانة ملفات تثبيت وملفات نزّلتها ونسيتها. أول مكان يستاهل ترتّبه."), "cd"),
        "desktop" => i(tx("سطح المكتب"), "", "cd"),
        "documents" => i(tx("المستندات"), "", "cd"),
        "pictures" => i(tx("الصور"), "", "cd"),
        "videos" => i(tx("الفيديوهات"), "", "cd"),
        "music" => i(tx("الموسيقى"), "", "cd"),
        "onedrive" => i("OneDrive", tx("الملفات اللي على السحابة بس ما بتاخد مساحة."), "cd"),
        "appdata_local" => i(tx("بيانات البرامج (AppData\\Local)"), tx("هون البرامج بتخزن الكاش والإعدادات. انتبه: حذف مجلد برنامج بيمسح إعداداته."), "cd"),
        "appdata_roaming" => i(tx("بيانات البرامج (AppData\\Roaming)"), tx("إعدادات وبيانات البرامج. افتحها وشوف مين الأكبر."), "cd"),
        "packages" => i(tx("بيانات تطبيقات المتجر"), tx("غالباً واتساب أو تيمز أو ألعاب. نظّف الوسائط من داخل التطبيق نفسه أحسن."), "cd"),
        "usertemp" => i(tx("الملفات المؤقتة (Temp)"), tx("آمنة للحذف. نظّفها من «تنظيف سريع»."), "clean"),
        _ => i("", "", "cd"),
    }
}

fn load_dash() {
    if !g(|g| g.has_index) {
        return;
    }
    if let Some(w) = ui() {
        w.global::<S>().set_dash_loading(true);
    }
    bg(
        |app| (get(app, "/api/types", &[]), get(app, "/api/insights", &[])),
        |w, (t, ins)| {
            let s = w.global::<S>();
            s.set_dash_loading(false);
            if let Ok(t) = t {
                let mut cats: Vec<(String, u64)> = t["cats"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|c| (c["cat"].as_str().unwrap_or("").to_string(), c["size"].as_u64().unwrap_or(0)))
                    .collect();
                cats.sort_by(|a, b| b.1.cmp(&a.1));
                let tot: u64 = cats.iter().map(|c| c.1).sum::<u64>().max(1);
                let segs: Vec<TypeSeg> = cats
                    .iter()
                    .map(|(c, s)| TypeSeg { label: ss(cat_label(c)), size: ss(fmt_size(*s)), frac: (*s as f64 / tot as f64) as f32, c: cat_color(c), cat: ss(c) })
                    .collect();
                s.set_types(vm(vis(segs.clone())));
                s.set_types_legend(vm(segs));
                let exts: Vec<&Value> = t["exts"].as_array().map(|a| a.iter().take(10).collect()).unwrap_or_default();
                let emax = exts.iter().map(|e| e["size"].as_u64().unwrap_or(0)).max().unwrap_or(1).max(1);
                s.set_exts(vm(exts
                    .iter()
                    .map(|e| {
                        let ext = e["ext"].as_str().unwrap_or("-");
                        ExtRow {
                            ext: ss(if ext == "-" { tx("بدون امتداد").to_string() } else { format!(".{ext}") }),
                            size: ss(fmt_size(e["size"].as_u64().unwrap_or(0))),
                            frac: (e["size"].as_u64().unwrap_or(0) as f64 / emax as f64) as f32,
                        }
                    })
                    .collect()));
            }
            if let Ok(ins) = ins {
                let mut list: Vec<Value> = ins["items"].as_array().cloned().unwrap_or_default();
                list.retain(|i| i["size"].as_u64().unwrap_or(0) > 0 || i["denied"].as_bool().unwrap_or(false));
                list.sort_by(|a, b| b["size"].as_u64().cmp(&a["size"].as_u64()));
                let cards: Vec<Insight> = list
                    .iter()
                    .map(|i| {
                        let key = i["key"].as_str().unwrap_or("");
                        let m = insight_text(key);
                        let k = format!("{}:{}", i["k"].as_str().unwrap_or("d"), i["id"].as_u64().unwrap_or(0));
                        let is_dir = i["k"] == "d";
                        let (a1, a1_id, p1, a2, a2_id) = match m.act {
                            "clean" => (tx("نظّف"), "clean", true, if is_dir { tx("اعرض جوّاته") } else { "" }, "cd"),
                            "hib" => (tx("أوقف السبات"), "hib", true, "", ""),
                            "storage" => (tx("افتح إعدادات التخزين"), "storage", true, if is_dir { tx("اعرض جوّاته") } else { "" }, "cd"),
                            "restore" => (tx("إعدادات حماية النظام"), "restore", false, if is_dir { tx("اعرض جوّاته") } else { "" }, "cd"),
                            "dism" => (tx("نظّف المكوّنات (DISM)"), "dism", false, if is_dir { tx("اعرض جوّاته") } else { "" }, "cd"),
                            "cd" if is_dir => (tx("اعرض جوّاته"), "cd", false, "", ""),
                            _ => ("", "", false, "", ""),
                        };
                        let name = i["name"].as_str().unwrap_or("");
                        Insight {
                            key: ss(&k),
                            title: ss(if m.title.is_empty() { name } else { m.title }),
                            body: ss(if m.body.is_empty() { i["path"].as_str().unwrap_or("").to_string() } else { m.body.to_string() }),
                            size: ss(if i["denied"].as_bool().unwrap_or(false) && i["size"].as_u64().unwrap_or(0) == 0 { tx("محمي").into() } else { fmt_size(i["size"].as_u64().unwrap_or(0)) }),
                            icon: ss(if is_dir { "folder" } else { "file" }),
                            tint: rgb(0x667085),
                            a1: ss(a1),
                            a1_id: ss(a1_id),
                            a1_primary: p1,
                            a2: ss(a2),
                            a2_id: ss(a2_id),
                        }
                    })
                    .collect();
                for c in &cards {
                    let (k, id) = parse_key(&c.key).unwrap_or_default();
                    g(|g| g.known.insert(c.key.to_string(), SelEntry { k, id, size: 0, files: 0, name: c.title.to_string(), loc: String::new() }));
                }
                let rows: Vec<InsightRow> = cards
                    .chunks(3)
                    .map(|ch| {
                        InsightRow { items: vm(vis(ch.to_vec())) }
                    })
                    .collect();
                s.set_insights(vm(rows));
            }
        },
    );
}

fn insight_action(act: &str, key: &str) {
    match act {
        "cd" => cd(key),
        "clean" => navigate("clean"),
        "hib" => tool("hibernate_off"),
        other => tool(other),
    }
}

// ------------------------------------------------------------------ search

fn search_edited(t: SharedString) {
    if let Some(w) = ui() {
        if w.global::<S>().get_page() != "search" {
            w.global::<S>().set_page(ss("search"));
        }
    }
    let _ = t;
    SEARCH_TIMER.with(|tm| tm.start(TimerMode::SingleShot, std::time::Duration::from_millis(110), do_search));
}

fn do_search() {
    let Some(w) = ui() else { return };
    let s = w.global::<S>();
    let q = s.get_q().to_string();
    let cat = s.get_cat().to_string();
    let sort = ["rel", "size", "date", "name"][s.get_sort_index().clamp(0, 3) as usize];
    let min = [0, MB, 100 * MB, GB][s.get_min_index().clamp(0, 3) as usize];
    if q.trim().is_empty() && cat == "all" && min == 0 {
        s.set_items(vm(vec![]));
        s.set_info(ss(""));
        return;
    }
    let seq = g(|g| {
        g.search_seq += 1;
        g.search_seq
    });
    let sort = if sort == "rel" && q.trim().is_empty() { "size" } else { sort };
    let params = vec![("q", q), ("cat", cat), ("sort", sort.to_string()), ("min", min.to_string()), ("limit", "300".to_string())];
    bg(
        move |app| get(app, "/api/search", &params),
        move |w, r| {
            if g(|g| g.search_seq) != seq {
                return;
            }
            match r {
                Ok(r) => {
                    let s = w.global::<S>();
                    let items = items_from(&r["items"], None);
                    let total = r["total"].as_u64().unwrap_or(0);
                    s.set_info(ss(tr!(
                        "{} نتيجة · {}{}",
                        n0(total),
                        iso(&format!("{} ms", r["ms"].as_u64().unwrap_or(0))),
                        if total > items.len() as u64 { tr!(" · بنعرض أول {}", n0(items.len() as u64)) } else { String::new() }
                    )));
                    s.set_items(vm(items));
                }
                Err(e) => fail(e),
            }
        },
    );
}

// ------------------------------------------------------------------ explorer list

fn cd(key: &str) {
    if let Some((k, id)) = parse_key(key) {
        if k == "d" || k == "rest" {
            g(|g| g.dir = id);
            navigate("explore");
        }
    }
}

fn load_dir() {
    let id = g(|g| g.dir);
    bg(
        move |app| get(app, "/api/dir", &[("id", id.to_string())]),
        |w, r| match r {
            Ok(r) => {
                let s = w.global::<S>();
                let id = r["id"].as_u64().unwrap_or(0);
                g(|g| g.dir = id);
                let size = r["size"].as_u64().unwrap_or(0);
                let mut items = items_from(&r["dirs"], Some(size));
                items.extend(items_from(&r["files"], Some(size)));
                let crumbs: Vec<Crumb> = r["crumbs"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .map(|c| {
                        let cid = c["id"].as_u64().unwrap_or(0);
                        Crumb { id: cid as i32, name: ss(if cid == 0 { tx("هذا الكمبيوتر") } else { c["name"].as_str().unwrap_or("") }) }
                    })
                    .collect();
                let crumbs = vis(crumbs);
                let (nd, nf) = (r["n_dirs"].as_u64().unwrap_or(0), r["n_files"].as_u64().unwrap_or(0));
                let (sd, sf) = (r["dirs"].as_array().map(|a| a.len()).unwrap_or(0) as u64, r["files"].as_array().map(|a| a.len()).unwrap_or(0) as u64);
                s.set_ex_more(ss(if nd > sd || nf > sf {
                    tr!("بنعرض الأكبر بس: {} من {} مجلد و {} من {} ملف", n0(sd), n0(nd), n0(sf), n0(nf))
                } else {
                    String::new()
                }));
                s.set_ex_items(vm(items));
                s.set_ex_crumbs(vm(crumbs));
                s.set_ex_size(ss(fmt_size(size)));
                s.set_ex_n(ss(tr!("{} ملف", n0(r["n"].as_u64().unwrap_or(0)))));
                s.set_ex_id(id as i32);
                s.set_ex_parent(r["parent"].as_i64().map(|p| p as i32).unwrap_or(-1));
                s.set_ex_denied(r["denied"].as_bool().unwrap_or(false));
                let path = r["path"].as_str().unwrap_or("").to_string();
                let files = r["n"].as_u64().unwrap_or(0);
                g(|g| g.known.insert(format!("d:{id}"), SelEntry { k: "d".into(), id, size, files, name: path, loc: String::new() }));
            }
            Err(e) => {
                g(|g| g.dir = 0);
                fail(e)
            }
        },
    );
}

// ------------------------------------------------------------------ big / old

fn load_big() {
    let (cat, under) = g(|g| (if g.big_cat.is_empty() { "all".to_string() } else { g.big_cat.clone() }, g.big_under));
    if let Some(w) = ui() {
        w.global::<S>().set_big_cat(ss(&cat));
        w.global::<S>().set_big_under(under != 0);
    }
    bg(
        move |app| get(app, "/api/top", &[("cat", cat), ("limit", "300".into()), ("under", under.to_string())]),
        |w, r| match r {
            Ok(r) => {
                let items = items_from(&r["items"], None);
                let s = w.global::<S>();
                s.set_big_info(ss(tr!("بنعرض أكبر {} ملف", n0(items.len() as u64))));
                s.set_big_items(vm(items));
            }
            Err(e) => fail(e),
        },
    );
}

fn load_old() {
    let Some(w) = ui() else { return };
    let s = w.global::<S>();
    let years = [1u64, 2, 3, 5][s.get_old_years_index().clamp(0, 3) as usize];
    let min = [10u64, 50, 100, 500][s.get_old_min_index().clamp(0, 3) as usize] * MB;
    bg(
        move |app| get(app, "/api/top", &[("years", years.to_string()), ("min", min.to_string()), ("limit", "400".into())]),
        |w, r| match r {
            Ok(r) => {
                let s = w.global::<S>();
                s.set_old_items(vm(items_from(&r["items"], None)));
                s.set_old_total(ss(fmt_size(r["bytes"].as_u64().unwrap_or(0))));
                s.set_old_count(ss(n0(r["count"].as_u64().unwrap_or(0))));
            }
            Err(e) => fail(e),
        },
    );
}

// ------------------------------------------------------------------ duplicates

fn load_dupes() {
    bg(
        |app| get(app, "/api/dupes", &[]),
        |w, r| match r {
            Ok(r) => {
                let s = w.global::<S>();
                let done = r["done"].as_bool().unwrap_or(false);
                s.set_dup_done(done && r["error"].is_null());
                if !done {
                    s.set_dup_msg(ss(tx("اضغط «دوّر على المكرر». بياخد شوي وقت حسب عدد الملفات.")));
                    s.set_dup_groups(vm(vec![]));
                    return;
                }
                if let Some(e) = r["error"].as_str() {
                    s.set_dup_msg(ss(err_text(e)));
                    s.set_dup_groups(vm(vec![]));
                    return;
                }
                let groups = r["groups"].as_array().cloned().unwrap_or_default();
                s.set_dup_msg(ss(if groups.is_empty() { tx("ما في ملفات مكررة بهالحجم 👌") } else { "" }));
                s.set_dup_wasted(ss(fmt_size(r["wasted"].as_u64().unwrap_or(0))));
                s.set_dup_count(ss(n0(r["count"].as_u64().unwrap_or(0))));
                let rows: Vec<DupGroup> = groups
                    .iter()
                    .map(|gr| {
                        let size = gr["size"].as_u64().unwrap_or(0);
                        let n = gr["files"].as_array().map(|a| a.len()).unwrap_or(0) as u64;
                        DupGroup {
                            header: ss(tr!("{} نسخ بحجم {}", iso(&format!("{n}×")), sz(size))),
                            save: ss(tr!("بتوفّر {}", sz(size * n.saturating_sub(1)))),
                            files: vm(items_from(&gr["files"], None)),
                        }
                    })
                    .collect();
                g(|g| g.dup_groups = groups);
                s.set_dup_groups(vm(rows));
            }
            Err(e) => fail(e),
        },
    );
}

fn dup_auto() {
    let groups = g(|g| g.dup_groups.clone());
    for gr in &groups {
        let files = gr["files"].as_array().cloned().unwrap_or_default();
        let keep = files.iter().min_by_key(|f| f["mtime"].as_i64().unwrap_or(0)).and_then(|f| f["id"].as_u64());
        for f in &files {
            let id = f["id"].as_u64().unwrap_or(0);
            let key = format!("f:{id}");
            g(|g| {
                if Some(id) == keep {
                    g.sel.remove(&key);
                } else if let Some(e) = g.known.get(&key).cloned() {
                    g.sel.insert(key, e);
                }
            });
        }
    }
    if let Some(w) = ui() {
        sync_sel(&w);
    }
}

// ------------------------------------------------------------------ cleanup page

fn junk_meta(id: &str) -> (&'static str, &'static str) {
    match id {
        "recycle" => (tx("سلة المحذوفات"), tx("الملفات اللي حذفتها لسا هون وحاجزة مساحة. بعد التفريغ ما فيك ترجّعها.")),
        "temp" => (tx("الملفات المؤقتة للبرامج"), tx("ملفات بتعملها البرامج وبتنساها. آمنة للحذف، والملفات المستخدمة هلق بنتخطاها.")),
        "wintemp" => (tx("ملفات ويندوز المؤقتة"), tx("ملفات مؤقتة للنظام نفسه.")),
        "browser" => (tx("كاش المتصفحات"), tx("\u{2066}Chrome\u{2069} وEdge وBrave وFirefox وOpera. ما بيمسح كلمات السر ولا السجل ولا تسجيل الدخول.")),
        "update" if !cfg!(windows) => (tx("حزم البرامج المنزّلة"), tx("ملفات التثبيت اللي نزّلها مدير الحزم (apt أو dnf أو pacman) وخلص منها. بتنزل من جديد إذا لزمت.")),
        "update" => (tx("ملفات تحديثات ويندوز المنزّلة"), tx("تحديثات تنزّلت وتثبّتت. ويندوز بينزّلها من جديد إذا احتاجها.")),
        "dumps" => (tx("تقارير الأعطال"), tx("ملفات بتنعمل لما برنامج أو النظام يعلّق. ما إلها فايدة للمستخدم العادي.")),
        "apps" => (tx("كاش التطبيقات"), tx("\u{2066}Spotify\u{2069} وDiscord وTeams وSlack وVS Code وكاش كرت الشاشة. بيرجع ينبني لحاله.")),
        "dev" => (tx("كاش أدوات البرمجة"), tx("\u{2066}npm\u{2069} وpip وyarn وNuGet وGradle وCargo. بينزل من جديد وقت الحاجة.")),
        _ => ("", ""),
    }
}

fn load_junk(force: bool) {
    let have = g(|g| g.junk.is_some());
    if have && !force {
        draw_junk();
        return;
    }
    if let Some(w) = ui() {
        w.global::<S>().set_junk_loading(true);
    }
    bg(
        |app| get(app, "/api/junk", &[]),
        |w, r| {
            w.global::<S>().set_junk_loading(false);
            match r {
                Ok(j) => {
                    g(|g| g.junk = Some(j));
                    draw_junk();
                }
                Err(e) => fail(e),
            }
        },
    );
}

fn junk_rows(g: &mut G) -> Vec<(String, u64, u64, bool, Vec<String>)> {
    let Some(j) = g.junk.as_ref() else { return vec![] };
    let mut v = Vec::new();
    if g.os_windows {
        v.push(("recycle".to_string(), j["recycle"]["size"].as_u64().unwrap_or(0), j["recycle"]["items"].as_u64().unwrap_or(0), false, vec![]));
    }
    for i in j["items"].as_array().into_iter().flatten() {
        let paths: Vec<String> = i["paths"].as_array().into_iter().flatten().filter_map(|p| p.as_str().map(String::from)).collect();
        let id = i["id"].as_str().unwrap_or("").to_string();
        if id == "dev" && paths.is_empty() {
            continue;
        }
        v.push((id, i["size"].as_u64().unwrap_or(0), i["files"].as_u64().unwrap_or(0), i["admin"].as_bool().unwrap_or(false), paths));
    }
    v
}

fn draw_junk() {
    let Some(w) = ui() else { return };
    let rows = g(|g| {
        let admin = g.junk.as_ref().and_then(|j| j["admin"].as_bool()).unwrap_or(false);
        let rows = junk_rows(g);
        if !g.junk_init {
            g.junk_sel = rows.iter().filter(|r| r.1 > 0 && (!r.3 || admin) && r.0 != "recycle").map(|r| r.0.clone()).collect();
            g.junk_init = true;
        }
        let mut total = 0u64;
        let out: Vec<Junk> = rows
            .iter()
            .map(|(id, size, files, adm, paths)| {
                let enabled = *size > 0 && (!adm || admin);
                let checked = g.junk_sel.contains(id);
                if enabled && checked {
                    total += size;
                }
                let (t, b) = junk_meta(id);
                Junk {
                    id: ss(id),
                    title: ss(if t.is_empty() { id.as_str() } else { t }),
                    body: ss(b),
                    paths: ss(paths.iter().take(2).cloned().collect::<Vec<_>>().join("  ·  ") + if paths.len() > 2 { "  …" } else { "" }),
                    size: ss(if *size > 0 { fmt_size(*size) } else { tx("فاضي").into() }),
                    files: ss(if *files > 0 { tr!("{} ملف", n0(*files)) } else { String::new() }),
                    checked,
                    enabled,
                    admin: *adm,
                    admin_ok: admin,
                }
            })
            .collect();
        (out, total)
    });
    let s = w.global::<S>();
    s.set_junks(vm(rows.0));
    s.set_junk_total(ss(tr!("المحدد: {}", sz(rows.1))));
}

fn run_junk_clean() {
    let ids: Vec<String> = g(|g| g.junk_sel.iter().cloned().collect());
    modal_busy(tx("عم ننظّف… لا تسكّر البرنامج"));
    bg(
        move |app| post(app, "/api/junk/clean", json!({ "ids": ids })),
        |_, r| {
            close_modal();
            match r {
                Ok(r) => {
                    let failed = r["failed"].as_u64().unwrap_or(0);
                    toast(
                        tr!(
                            "تمام! رجعلك {} ✓{}",
                            sz(r["freed"].as_u64().unwrap_or(0)),
                            if failed > 0 { tr!(" (تخطّينا {} ملف مستخدم أو محمي)", n0(failed)) } else { String::new() }
                        ),
                        false,
                    );
                    g(|g| g.junk_init = false);
                    poll();
                    load_junk(true);
                }
                Err(e) => fail(e),
            }
        },
    );
}

// ------------------------------------------------------------------ apps

fn load_apps() {
    bg(
        |app| get(app, "/api/apps", &[]),
        |w, r| {
            w.global::<S>().set_apps_loading(false);
            match r {
                Ok(r) => {
                    g(|g| g.apps = r["items"].as_array().cloned().unwrap_or_default());
                    draw_apps();
                }
                Err(e) => fail(e),
            }
        },
    );
}

fn draw_apps() {
    let Some(w) = ui() else { return };
    let q = w.global::<S>().get_apps_q().to_lowercase();
    let rows: Vec<AppRow> = g(|g| {
        g.apps
            .iter()
            .filter(|a| {
                q.trim().is_empty()
                    || a["name"].as_str().unwrap_or("").to_lowercase().contains(q.trim())
                    || a["publisher"].as_str().unwrap_or("").to_lowercase().contains(q.trim())
            })
            .take(500)
            .map(|a| {
                let d = a["date"].as_str().unwrap_or("");
                let date = if d.len() == 8 && d.is_ascii() { format!("{}/{}/{}", d[6..].trim_start_matches('0'), d[4..6].trim_start_matches('0'), &d[..4]) } else { "—".into() };
                let size = a["size"].as_u64().unwrap_or(0);
                AppRow {
                    key: ss(a["key"].as_str().unwrap_or("")),
                    name: ss(a["name"].as_str().unwrap_or("")),
                    sub: ss([a["publisher"].as_str().unwrap_or(""), a["version"].as_str().unwrap_or("")].iter().filter(|s| !s.is_empty()).cloned().collect::<Vec<_>>().join(" · ")),
                    size: ss(if size > 0 { fmt_size(size) } else { tx("غير معروف").into() }),
                    date: ss(date),
                    can: a["can_uninstall"].as_bool().unwrap_or(false),
                }
            })
            .collect()
    });
    w.global::<S>().set_apps(vm(rows));
}

// ------------------------------------------------------------------ delete

fn confirm_delete(mode: String) {
    let items: Vec<SelEntry> = g(|g| g.sel.values().cloned().collect());
    if items.is_empty() {
        return;
    }
    let total: u64 = items.iter().map(|i| i.size).sum();
    let perm = mode == "perm";
    // what the bin cannot take is deleted for good, whichever of the two was asked for
    let lost: Vec<&SelEntry> = items.iter().filter(|i| perm || !platform::bin_takes(&std::path::Path::new(&i.loc).join(&i.name), i.size)).collect();
    let lost_text = format!("{} ({})", files_text(lost.iter().map(|i| i.files).sum()), sz(lost.iter().map(|i| i.size).sum()));
    let all_lost = lost.len() == items.len();
    let appdata = items.iter().any(|i| format!("{}\\", i.loc).to_lowercase().contains("\\appdata\\"));
    let mut notes: Vec<String> = Vec::new();
    if !perm && !lost.is_empty() {
        notes.push(tr!("{} من اللي حددته ما بيروح على السلة: يا إما على قرص ما إله سلة (USB أو شبكة أو السلة مطفية)، يا إما أكبر منها.", n0(lost.len() as u64)));
    }
    if appdata {
        notes.push(tx("بعض العناصر داخل AppData — هاي بيانات برامج. حذفها ممكن يمسح إعدادات أو ملفات البرنامج.").into());
    }
    let mut list: Vec<String> = items.iter().take(12).map(|i| format!("{} — {}", i.name, sz(i.size))).collect();
    if items.len() > 12 {
        list.push(tr!("و {} غيرهم…", n0(items.len() as u64 - 12)));
    }
    modal(
        ModalSpec {
            title: tr!("{} — {} عنصر ({})", if all_lost { tx("حذف نهائي") } else { tx("نقل لسلة المحذوفات") }, n0(items.len() as u64), sz(total)),
            body: if all_lost {
                tx("المساحة بترجع فوراً، بس الملفات لأ.").into()
            } else {
                tx("الملفات بتضل بسلة المحذوفات وفيك ترجّعها. المساحة ما بترجع إلا لما تفرّغ السلة (من «تنظيف سريع»).").into()
            },
            note: notes.join("\n"),
            list,
            ok: if all_lost { tx("احذف نهائياً").into() } else { tx("انقل للسلة").into() },
            danger: !lost.is_empty(),
        },
        Pending::Delete(mode),
    );
    if !lost.is_empty() {
        modal_loss(lost_text);
    }
}

fn run_delete(mode: String) {
    let (gen, items) = g(|g| (g.gen, g.sel.values().map(|e| json!({"k": e.k, "id": e.id})).collect::<Vec<_>>()));
    modal_busy(&tr!("عم نحذف {} عنصر…", n0(items.len() as u64)));
    bg(
        move |app| post(app, "/api/delete", json!({"gen": gen, "mode": mode, "items": items})),
        |w, r| {
            close_modal();
            match r {
                Ok(r) => {
                    let deleted = r["deleted"].as_u64().unwrap_or(0);
                    let msg = if r["mode"] == "perm" {
                        tr!("انحذف {} عنصر ورجعلك {}", n0(deleted), sz(r["freed"].as_u64().unwrap_or(0)))
                    } else {
                        tr!("انتقل {} عنصر لسلة المحذوفات ({}). فرّغ السلة لترجع المساحة.", n0(deleted), sz(r["bytes"].as_u64().unwrap_or(0)))
                    };
                    g(|g| g.sel.clear());
                    sync_sel(w);
                    let failed: Vec<String> = r["failed"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .take(20)
                        .map(|f| format!("{} — {}", f["path"].as_str().unwrap_or(""), reason_text(f["reason"].as_str().unwrap_or(""))))
                        .collect();
                    if failed.is_empty() {
                        toast(msg, false);
                    } else {
                        info_modal(msg, tx("هدول ما انحذفوا:").into(), failed);
                    }
                    poll();
                    let page = w.global::<S>().get_page().to_string();
                    load_page(&page);
                }
                Err(e) => fail(e),
            }
        },
    );
}

// ------------------------------------------------------------------ tools / scan

fn tool(name: &str) {
    let (win, admin) = g(|g| (g.os_windows, g.admin));
    let needs_admin = matches!(name, "hibernate_off" | "dism");
    if needs_admin && win && !admin {
        ask_admin();
        return;
    }
    if name == "hibernate_off" {
        modal(
            ModalSpec {
                title: tx("إيقاف وضع السبات؟").into(),
                body: tx("بينحذف ملف hiberfil.sys وبترجع مساحته. بيختفي خيار «السبات» وبيتوقف «التشغيل السريع» — الجهاز بيشتغل عادي. فيك ترجّعه بأي وقت بالأمر powercfg /h on.").into(),
                note: String::new(),
                list: vec![],
                ok: tx("أوقفه").into(),
                danger: false,
            },
            Pending::Tool(name.into()),
        );
        return;
    }
    run_tool(name.to_string());
}

/// Something only works as administrator: offer to start again as one.
fn ask_admin() {
    modal(
        ModalSpec {
            title: tx("هاي العملية بدها صلاحيات المسؤول").into(),
            body: tx("بنعيد تشغيل البرنامج كمسؤول (ويندوز رح يسألك موافقة)، وبعدها جرّب كمان مرة.").into(),
            note: String::new(),
            list: vec![],
            ok: tx("أعد التشغيل كمسؤول").into(),
            danger: false,
        },
        Pending::Elevate,
    );
}

fn run_tool(name: String) {
    let n2 = name.clone();
    // (starting again as administrator comes back to this page)
    let page = ui().map(|w| w.global::<S>().get_page().to_string()).unwrap_or_default();
    bg(
        move |app| post(app, "/api/tool", json!({ "name": n2, "page": page })),
        move |_, r| match r {
            Ok(_) => match name.as_str() {
                "elevate" => info_modal(tx("عم نعيد التشغيل كمسؤول…").into(), tx("رح تنفتح نافذة البرنامج من جديد بعد ثواني.").into(), vec![]),
                "hibernate_off" => {
                    toast(tx("تم إيقاف السبات ✓ أعد الفحص لتشوف المساحة الجديدة"), false);
                    poll();
                }
                "dism" => toast(tx("فتحنا نافذة DISM — خليها لحد ما تخلص (عدة دقائق)"), false),
                "install" => {
                    if cfg!(windows) {
                        toast(tx("تمام! صار في اختصار لـ«رتّب» على سطح المكتب وبقائمة ابدأ ✓"), false);
                    } else {
                        toast(tx("تمام! «رتّب» صار بقائمة البرامج ✓"), false);
                    }
                    if let Some(w) = ui() {
                        w.global::<S>().set_installed(true);
                    }
                }
                _ => {}
            },
            Err(e) => fail(e),
        },
    );
}

fn start_scan() {
    let Some(w) = ui() else { return };
    let custom = w.global::<S>().get_custom_root().trim().to_string();
    let roots: Vec<String> = if !custom.is_empty() {
        vec![custom]
    } else {
        g(|g| {
            g.drives
                .iter()
                .filter_map(|d| d["root"].as_str().map(String::from))
                .filter(|r| g.drive_checked.get(r).copied().unwrap_or(false))
                .collect()
        })
    };
    if roots.is_empty() {
        toast(tx("اختار قرص واحد على الأقل"), true);
        return;
    }
    bg(
        move |app| post(app, "/api/scan", json!({ "roots": roots })),
        |w, r| match r {
            Ok(_) => {
                w.global::<S>().set_show_scan(false);
                g(|g| g.scanning = true);
                w.global::<S>().set_scanning(true);
                poll();
            }
            Err(e) => fail(e),
        },
    );
}

// ------------------------------------------------------------------ images (window icon, hatch pattern)

fn hatch_image() -> slint::Image {
    let n = 8u32;
    let mut buf = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::new(n, n);
    for (i, px) in buf.make_mut_slice().iter_mut().enumerate() {
        let (x, y) = (i as u32 % n, i as u32 / n);
        let on = (x + y) % n < 2; // 45° stripes
        *px = slint::Rgba8Pixel { r: 255, g: 255, b: 255, a: if on { 255 } else { 0 } };
    }
    slint::Image::from_rgba8(buf)
}

fn dots_image() -> slint::Image {
    let n = 10u32;
    let mut buf = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::new(n, n);
    for (i, px) in buf.make_mut_slice().iter_mut().enumerate() {
        let (x, y) = ((i as u32 % n) as f32 + 0.5, (i as u32 / n) as f32 + 0.5);
        let d = ((x - 5.0).powi(2) + (y - 5.0).powi(2)).sqrt();
        let a = (1.0 - (d - 1.3).max(0.0)).clamp(0.0, 1.0); // soft 1.3px dot
        *px = slint::Rgba8Pixel { r: 255, g: 255, b: 255, a: (a * 255.0) as u8 };
    }
    slint::Image::from_rgba8(buf)
}

fn app_icon() -> slint::Image {
    let n = 64u32;
    let mut buf = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::new(n, n);
    let r = 14.0f32;
    for (i, px) in buf.make_mut_slice().iter_mut().enumerate() {
        let (x, y) = ((i as u32 % n) as f32 + 0.5, (i as u32 / n) as f32 + 0.5);
        let (cx, cy) = (x.clamp(2.0 + r, 62.0 - r), y.clamp(2.0 + r, 62.0 - r));
        let inside = ((x - cx).powi(2) + (y - cy).powi(2)).sqrt() <= r && (2.0..=62.0).contains(&x) && (2.0..=62.0).contains(&y);
        if !inside {
            *px = slint::Rgba8Pixel { r: 0, g: 0, b: 0, a: 0 };
            continue;
        }
        let t = y / 64.0;
        let mut c = (11.0 + 4.0 * t, 143.0 + 36.0 * t, 103.0 + 24.0 * t);
        let bar = |y0: f32, x1: f32| (y - y0).abs() <= 3.0 && (16.0..=x1).contains(&(64.0 - x));
        if bar(21.0, 48.0) || bar(32.0, 41.0) || bar(43.0, 33.0) {
            c = (255.0, 255.0, 255.0);
        }
        *px = slint::Rgba8Pixel { r: c.0 as u8, g: c.1 as u8, b: c.2 as u8, a: 255 };
    }
    slint::Image::from_rgba8(buf)
}

// ------------------------------------------------------------------ wiring

fn wire(w: &AppWindow) {
    let api = w.global::<Api>();
    api.on_navigate(|p| navigate(&p));
    api.on_search_edited(search_edited);
    api.on_set_cat(|c| {
        if let Some(w) = ui() {
            w.global::<S>().set_cat(c);
        }
        do_search();
    });
    api.on_set_sort(|_| do_search());
    api.on_set_min(|_| do_search());
    api.on_toggle(|k, on| toggle(&k, on));
    api.on_sel_clear(clear_sel);
    api.on_open(|key, how| {
        let Some((k, id)) = parse_key(&key) else { return };
        let gen = g(|g| g.gen);
        bg(move |app| post(app, "/api/open", json!({"gen": gen, "k": k, "id": id, "how": how.to_string()})), |_, r| {
            if let Err(e) = r {
                fail(e)
            }
        });
    });
    api.on_cd(|k| cd(&k));
    api.on_cd_id(|id| {
        g(|g| g.dir = id.max(0) as u64);
        navigate("explore");
    });
    api.on_del(|m| confirm_delete(m.to_string()));
    api.on_modal_ok(modal_ok);
    api.on_modal_cancel(modal_cancel);
    api.on_tile_click(|key| {
        if let Some((k, id)) = parse_key(&key) {
            match k.as_str() {
                "d" => load_tree(id.to_string()),
                "rest" => {
                    g(|g| g.dir = id);
                    navigate("explore");
                }
                _ => {}
            }
        }
    });
    api.on_tile_hover(|info| {
        if let Some(w) = ui() {
            w.global::<S>().set_tm_hover(info);
        }
    });
    api.on_tm_mode(|m| {
        if let Some(w) = ui() {
            w.global::<S>().set_tm_mode(m);
            draw_tree(&w);
        }
    });
    api.on_tm_root(|id| load_tree(id.max(0).to_string()));
    api.on_tm_kind(|k| {
        // click the active one again (or the ✕ pill) to show everything
        let root = g(|g| {
            g.tm_kind = if g.tm_kind == k.as_str() { String::new() } else { k.to_string() };
            if g.tm_root.is_empty() { "home".to_string() } else { g.tm_root.clone() }
        });
        if let Some(w) = ui() {
            w.global::<S>().set_tm_hover(ss(""));
        }
        load_tree(root);
    });
    api.on_tm_resized(|w_, h_| {
        let changed = g(|g| {
            let c = (g.tm_w - w_).abs() > 0.5 || (g.tm_h - h_).abs() > 0.5;
            g.tm_w = w_;
            g.tm_h = h_;
            c
        });
        if changed {
            if let Some(w) = ui() {
                draw_tree(&w);
            }
        }
    });
    api.on_rec_toggle(|id, on| {
        g(|g| {
            let s = g.rec_sel.get_or_insert_with(HashSet::new);
            if on {
                s.insert(id.to_string());
            } else {
                s.remove(id.as_str());
            }
        });
        if let Some(w) = ui() {
            draw_recs(&w);
            draw_kpis(&w);
        }
    });
    api.on_rec_safe(|| {
        g(|g| {
            let ids: Vec<String> = g.recs.iter().filter(|r| r["group"] == "safe" && rec_enabled(g, r)).filter_map(|r| r["id"].as_str().map(String::from)).collect();
            g.rec_sel.get_or_insert_with(HashSet::new).extend(ids);
        });
        if let Some(w) = ui() {
            draw_recs(&w);
            draw_kpis(&w);
        }
    });
    api.on_rec_script(rec_script);
    api.on_rec_clean(confirm_rec_clean);
    api.on_rec_view(|id| rec_view(&id));
    api.on_scan(start_scan);
    api.on_scan_cancel(|| bg(|app| post(app, "/api/scan/cancel", json!({})), |_, _| {}));
    api.on_pick_folder(|| {
        bg(
            |app| post(app, "/api/pick_folder", json!({})),
            |w, r| {
                if let Ok(r) = r {
                    if let Some(p) = r["path"].as_str() {
                        w.global::<S>().set_custom_root(ss(p));
                    }
                }
            },
        )
    });
    api.on_toggle_drive(|i, on| {
        let root = g(|g| g.drives.get(i as usize).and_then(|d| d["root"].as_str().map(String::from)));
        if let Some(root) = root {
            g(|g| g.drive_checked.insert(root, on));
            poll();
        }
    });
    api.on_rescan(|| {
        if let Some(w) = ui() {
            w.global::<S>().set_show_scan(true);
        }
        navigate("dash");
    });
    api.on_tool(|n| tool(&n));
    api.on_install(|| run_tool("install".into()));
    api.on_big_cat(|c| {
        g(|g| g.big_cat = c.to_string());
        navigate("big");
    });
    api.on_big_all(|| {
        g(|g| g.big_under = 0);
        navigate("big");
    });
    api.on_big_under(|| {
        g(|g| g.big_under = g.dir);
        navigate("big");
    });
    api.on_old_years(|_| load_old());
    api.on_old_min(|_| load_old());
    api.on_dup_min(|_| {});
    api.on_dup_start(|| {
        let Some(w) = ui() else { return };
        let min = [256 * KB, MB, 10 * MB, 100 * MB][w.global::<S>().get_dup_min_index().clamp(0, 3) as usize];
        w.global::<S>().set_dup_running(true);
        bg(move |app| post(app, "/api/dupes/start", json!({ "min": min })), |w, r| {
            if let Err(e) = r {
                w.global::<S>().set_dup_running(false);
                fail(e);
            }
            poll();
        });
    });
    api.on_dup_cancel(|| bg(|app| post(app, "/api/dupes/cancel", json!({})), |_, _| {}));
    api.on_dup_auto(dup_auto);
    api.on_junk_toggle(|id, on| {
        g(|g| {
            if on {
                g.junk_sel.insert(id.to_string());
            } else {
                g.junk_sel.remove(id.as_str());
            }
        });
        draw_junk();
    });
    api.on_junk_clean(|| {
        let (n, total, files, bin) = g(|g| {
            let rows = junk_rows(g);
            let sel: Vec<&(String, u64, u64, bool, Vec<String>)> = rows.iter().filter(|r| g.junk_sel.contains(&r.0) && r.1 > 0).collect();
            (sel.len(), sel.iter().map(|r| r.1).sum::<u64>(), sel.iter().map(|r| r.2).sum::<u64>(), sel.iter().any(|r| r.0 == "recycle"))
        });
        if n == 0 {
            toast(tx("حدّد شي أول"), true);
            return;
        }
        modal(
            ModalSpec {
                title: tr!("تنظيف {} أقسام — {}", n0(n as u64), sz(total)),
                body: tx("المساحة بترجع فوراً، واللي مستخدم هلق بنتخطاه.").into(),
                // (the rest are caches that programs make again; what is in the bin is the person's own)
                note: if bin { tx("من ضمنهم سلة المحذوفات: فيها ملفاتك اللي حذفتها قبل، وبعد هالتنظيف ما بترجع.").into() } else { String::new() },
                list: vec![],
                ok: tx("نظّف").into(),
                danger: true,
            },
            Pending::JunkClean,
        );
        modal_loss(format!("{} ({})", files_text(files), sz(total)));
    });
    api.on_junk_refresh(|| {
        g(|g| g.junk_init = false);
        load_junk(true);
    });
    api.on_apps_filter(|_| draw_apps());
    api.on_uninstall(|key, name| {
        let k = key.to_string();
        bg(move |app| post(app, "/api/apps/uninstall", json!({ "key": k })), move |_, r| match r {
            Ok(_) if cfg!(windows) => toast(tr!("فتحنا برنامج إزالة «{}». كمّل من نافذته.", name), false),
            Ok(_) => {
                toast(tr!("انشال «{}» ✓", name), false);
                load_apps();
            }
            Err(e) if e == "cancelled" => {}
            Err(e) => fail(e),
        });
    });
    api.on_insight(|act, key| insight_action(&act, &key));
    api.on_toggle_theme(toggle_theme);
    api.on_rv_pick(back::pick);
    api.on_rv_mode(back::mode);
    api.on_rv_start(back::start);
    api.on_rv_image(back::image);
    api.on_rv_stop(back::stop);
    api.on_rv_new(back::again);
    api.on_rv_set_cat(back::set_cat);
    api.on_rv_filter(back::filter);
    api.on_rv_toggle(back::toggle);
    api.on_rv_toggle_all(back::toggle_all);
    api.on_rv_look(back::look);
    api.on_rv_save(back::save);
    api.on_rc_host(rc::set_host);
    api.on_rc_new_pass(rc::new_pass);
    api.on_rc_copy(rc::copy_info);
    api.on_ai_copy(|t| ai_copy(&t));
    api.on_ai_write(ai_write);
    api.on_rc_connect(rc::connect);
    api.on_rc_disconnect(rc::disconnect);
    api.on_rc_kick(rc::kick);
    api.on_rc_full(rc::toggle_full);
    api.on_rc_mouse(rc::mouse);
    api.on_rc_view(rc::view);
    api.on_rc_orig(rc::set_orig);
    api.on_upd_show(upd::offer);
    api.on_upd_check(|| upd::look(true));
    api.on_ssh_connect(sshui::connect);
    api.on_ssh_quick(sshui::quick);
    api.on_ssh_new(sshui::new_host);
    api.on_ssh_edit(sshui::edit);
    api.on_ssh_delete(sshui::delete);
    api.on_ssh_save(sshui::save);
    api.on_ssh_edit_cancel(sshui::edit_cancel);
    api.on_ssh_import(sshui::import);
    api.on_ssh_termius(sshui::termius);
    api.on_ssh_tab(sshui::tab);
    api.on_ssh_close(sshui::close);
    api.on_ssh_reconnect(sshui::reconnect);
    api.on_ssh_view(sshui::view);
    api.on_ssh_split(sshui::split);
    api.on_ssh_pane(sshui::focus_pane);
    api.on_files_open(sshui::files_open);
    api.on_files_here(sshui::files_here);
    api.on_fl_pick(sshui::fl_pick);
    api.on_fl_enter(sshui::fl_enter);
    api.on_fl_up(sshui::fl_up);
    api.on_fl_refresh(sshui::fl_refresh);
    api.on_fl_upload(sshui::fl_upload);
    api.on_fl_download(sshui::fl_download);
    api.on_fl_cancel(sshui::fl_cancel);
    api.on_fl_mkdir(sshui::fl_mkdir);
    api.on_fl_open(sshui::fl_open);
    api.on_fl_new_file(sshui::fl_new_file);
    api.on_fe_save(sshui::fe_save);
    api.on_fe_cancel(sshui::fe_cancel);
    api.on_fl_rename(sshui::fl_rename);
    api.on_fl_delete(sshui::fl_delete);
    api.on_guard_open(sshui::guard::open);
    api.on_guard_here(sshui::guard::here);
    api.on_gd_start(sshui::guard::start);
    api.on_gd_stop(sshui::guard::stop);
    api.on_gd_new(sshui::guard::again);
    api.on_gd_tab(sshui::guard::pick_kind);
    api.on_gd_area(sshui::guard::pick_area);
    api.on_gd_toggle(sshui::guard::toggle);
    api.on_gd_save(sshui::guard::save);
    api.on_ssh_key(sshui::key);
    api.on_ssh_mouse(sshui::mouse);
    api.on_ssh_wheel(sshui::wheel);
    api.on_ssh_focus(sshui::focus);
    api.on_ssh_copy(sshui::copy);
    api.on_ssh_paste(sshui::paste);
    api.on_ssh_ask_ok(sshui::ask_ok);
    api.on_ssh_ask_cancel(sshui::ask_cancel);
    api.on_ssh_sec(sshui::section);
    api.on_key_new(sshui::key_new);
    api.on_key_save(sshui::key_save);
    api.on_key_cancel(sshui::key_cancel);
    api.on_key_copy(sshui::key_copy);
    api.on_key_delete(sshui::key_delete);
    api.on_key_import_local(sshui::key_import_local);
    api.on_fwd_new(sshui::fwd_new);
    api.on_fwd_edit(sshui::fwd_edit);
    api.on_fwd_save(sshui::fwd_save);
    api.on_fwd_cancel(sshui::fwd_cancel);
    api.on_fwd_toggle(sshui::fwd_toggle);
    api.on_fwd_delete(sshui::fwd_delete);
    api.on_snip_new(sshui::snip_new);
    api.on_snip_edit(sshui::snip_edit);
    api.on_snip_save(sshui::snip_save);
    api.on_snip_cancel(sshui::snip_cancel);
    api.on_snip_delete(sshui::snip_delete);
    api.on_snip_run(sshui::snip_run);
    api.on_sync_start(sshui::sync_start);
    api.on_sync_join(sshui::sync_join);
    api.on_sync_copy(sshui::sync_copy);
    api.on_sync_stop(sshui::sync_stop);
    api.on_sync_now(sshui::sync_now);
    api.on_rc_calm(rc::set_calm);
    api.on_rc_button(|b, d| rc::button(b, d));
    api.on_rc_wheel(rc::wheel);
    api.on_rc_key(|t, d, c, a, m| rc::key(&t, d, c, a, m));
    api.on_rc_blur(rc::release_keys);
    api.on_rc_monitor(rc::pick_monitor);
    api.on_rc_send_files(rc::send_files_viewer);
    api.on_rc_host_send_files(rc::send_files_host);
    api.on_rc_inbox(rc::open_inbox);
    api.on_rc_save_server(rc::save_server);
    api.on_rc_clear_server(rc::clear_server);
    api.on_rc_set_un(rc::set_unattended);
    api.on_rc_clear_un(rc::clear_unattended);
    api.on_rc_autostart(rc::set_autostart);
    api.on_rc_service(rc::set_service);
    api.on_quit(|| {
        crate::tray::stop();
        slint::quit_event_loop().ok();
    });
    api.on_next_lang(next_lang);
    api.on_perf_select(|id| perf::select(&id));
    api.on_perf_tab(|id| perf::set_tab(&id));
    api.on_perf_copy(perf::copy);
    api.on_perf_refresh(perf::refresh);
    api.on_perf_graph_size(perf::graph_size);
}

fn init_chips(w: &AppWindow) {
    let s = w.global::<S>();
    let chips: Vec<ChipDef> = vis(["all", "folder", "image", "video", "audio", "doc", "archive", "app", "other"]
        .iter()
        .map(|c| ChipDef { id: ss(c), text: ss(cat_label(c)), c: if *c == "all" { Color::from_argb_u8(0, 0, 0, 0) } else { cat_color(c) } })
        .collect());
    let big: Vec<ChipDef> = chips.iter().filter(|c| c.id != "folder").cloned().collect();
    s.set_cat_chips(vm(chips));
    s.set_big_chips(vm(big));
}

/// Fonts this Linux system really has: fontconfig's choice for the UI
/// language (so Arabic gets an Arabic font) and for fixed-width text.
fn linux_fonts() -> (String, String) {
    if std::env::var_os("RATTIB_SHOTS").is_some() {
        return ("Noto Sans Arabic UI".into(), "DejaVu Sans Mono".into());
    }
    let ask = |pattern: &str| {
        std::process::Command::new("fc-match")
            .args(["-f", "%{family[0]}", pattern])
            .output()
            .ok()
            .filter(|o| o.status.success())
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
            .unwrap_or_default()
    };
    (ask(&format!("sans-serif:lang={}", crate::i18n::current().code)), ask("monospace"))
}

/// The fonts of this system: (text, fixed width).
fn fonts() -> (String, String) {
    if cfg!(windows) {
        ("Segoe UI".into(), "Consolas".into())
    } else if cfg!(target_os = "macos") {
        // empty: the system font (San Francisco; Arabic comes from SF Arabic)
        (String::new(), "Menlo".into())
    } else {
        linux_fonts()
    }
}

fn init_static(w: &AppWindow) {
    let theme = w.global::<Theme>();
    theme.set_hatch(hatch_image());
    theme.set_dots(dots_image());
    let (font, mono) = fonts();
    theme.set_font(ss(font));
    theme.set_mono(ss(mono));
    w.set_app_icon(app_icon());
    init_chips(w);
    let s = w.global::<S>();
    s.set_windows(cfg!(windows));
    s.set_os(ss(std::env::consts::OS));
    s.set_can_install(platform::can_install());
    s.set_can_pick(platform::can_pick());
    s.set_rc_can_quit(!cfg!(windows));
    install_hint(w);
}

/// Built in Rust, so it is set again when the language changes.
fn install_hint(w: &AppWindow) {
    w.global::<S>().set_install_hint(ss(if cfg!(windows) {
        tx("ثبّت «رتّب» على جهازك: اختصار على سطح المكتب وبقائمة ابدأ.")
    } else {
        tx("ثبّت «رتّب» على جهازك: بيصير بقائمة البرامج.")
    }));
}

fn setup(app: Arc<App>) -> AppWindow {
    let w = AppWindow::new().expect("window");
    CTX.with(|c| *c.borrow_mut() = Some(Rc::new(Ctx { app, weak: w.as_weak() })));
    let st = settings();
    let lang = std::env::var("RATTIB_LANG").ok().or_else(|| st["lang"].as_str().map(String::from)).unwrap_or_else(|| "ar".into());
    apply_lang(&w, &lang);
    match st["theme"].as_str() {
        Some("dark") => w.invoke_set_scheme(true),
        Some("light") => w.invoke_set_scheme(false),
        _ => {}
    }
    g(|g| {
        g.loading = true;
        g.tm_root = "home".into();
        g.big_cat = "all".into();
        g.os_windows = cfg!(windows);
    });
    init_static(&w);
    wire(&w);
    upd::init(&w);
    sshui::init(&w);
    let t = Timer::default();
    t.start(TimerMode::Repeated, std::time::Duration::from_millis(900), poll);
    TIMERS.with(|v| v.borrow_mut().push(t));
    poll();
    w
}

pub fn run() {
    let args: Vec<String> = std::env::args().collect();
    let restarted_as_admin = args.iter().any(|a| a == "--elevated");
    // started by the old version after an update: let it close first
    if let Some(pid) = args.iter().position(|a| a == "--after").and_then(|i| args.get(i + 1)).and_then(|p| p.parse().ok()) {
        crate::update::wait_for(pid);
    }
    // started with Windows: stay hidden next to the clock
    let background = args.iter().any(|a| a == "--background");
    if !platform::single_instance(&crate::i18n::variants(TITLE), restarted_as_admin) {
        return;
    }
    let app = new_app(String::new(), 0);
    start_loader(&app);
    platform::tidy_install();

    #[cfg(feature = "shots")]
    if let Some(dir) = std::env::var_os("RATTIB_SHOTS") {
        shots::run(app, std::path::PathBuf::from(dir));
        return;
    }

    let w = setup(app);
    rc::init(&w, background);
    // started again as administrator: back to the page that asked for it
    // (a remote session is over by then)
    if let Some(p) = args.iter().position(|a| a == "--page").and_then(|i| args.get(i + 1)).filter(|p| *p != "viewer") {
        navigate(p);
    }
    w.window().set_maximized(true);
    w.window().on_close_requested(on_close);
    platform::on_wake(|| {
        let _ = slint::invoke_from_event_loop(show_main);
    });
    if background && cfg!(windows) {
        start_tray();
    } else if let Err(e) = w.show() {
        platform::message_box(tx("رتّب"), &tr!("ما قدرنا نفتح النافذة: {}", e));
        return;
    } else {
        grab_hwnd();
        if background {
            // no icon next to the clock here: wait minimized
            w.window().set_minimized(true);
        }
    }
    if let Err(e) = slint::run_event_loop_until_quit() {
        platform::message_box(tx("رتّب"), &tr!("ما قدرنا نفتح النافذة: {}", e));
    }
    rc::shutdown();
    crate::tray::stop();
    crate::remote::host_stop();
}

/// The native window exists once the event loop has shown it.
fn grab_hwnd() {
    #[cfg(windows)]
    later(400, || {
        use raw_window_handle::{HasWindowHandle, RawWindowHandle};
        if let Some(w) = ui() {
            if let Ok(h) = w.window().window_handle().window_handle() {
                if let RawWindowHandle::Win32(h) = h.as_raw() {
                    platform::set_parent_hwnd(h.hwnd.get());
                    // keep the title bar in step with a theme picked in the app
                    if settings()["theme"].is_string() {
                        platform::set_dark_titlebar(w.global::<Theme>().get_dark());
                    }
                }
            }
        }
    });
}

thread_local! {
    static TOLD_TRAY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Closing the window: keep running next to the clock when this computer
/// should stay reachable (unattended access, start with Windows, a session).
fn on_close() -> slint::CloseRequestResponse {
    if rc::stay_in_background() && cfg!(windows) {
        rc::on_hide();
        start_tray();
        if !TOLD_TRAY.with(|t| t.replace(true)) {
            crate::tray::notify(tx("رتّب لسا شغّال"), tx("جهازك جاهز للاتصال. افتح «رتّب» من الأيقونة جنب الساعة، أو اطلع منه من هناك."));
        }
    } else if rc::stay_in_background() {
        // Linux, macOS: stay reachable as a minimized window
        if let Some(w) = ui() {
            w.window().set_minimized(true);
        }
        if !TOLD_TRAY.with(|t| t.replace(true)) {
            platform::notify(tx("رتّب لسا شغّال"), tx("جهازك جاهز للاتصال. للخروج نهائياً: التحكم عن بعد ← إعدادات الوصول ← «اطلع من رتّب»."));
        }
        return slint::CloseRequestResponse::KeepWindowShown;
    } else {
        slint::quit_event_loop().ok();
    }
    slint::CloseRequestResponse::HideWindow
}

fn start_tray() {
    crate::tray::start(tx("رتّب — التحكم عن بعد جاهز"), tx("افتح رتّب"), tx("اطلع من رتّب"), tray_action);
}

fn tray_action(a: crate::tray::Action) {
    let _ = slint::invoke_from_event_loop(move || match a {
        crate::tray::Action::Open => show_main(),
        crate::tray::Action::Quit => {
            crate::tray::stop();
            slint::quit_event_loop().ok();
        }
    });
}

/// Bring the (maybe hidden) window back.
pub fn show_main() {
    let Some(w) = ui() else { return };
    if !w.window().is_visible() {
        let _ = w.show();
        grab_hwnd();
    }
    w.window().set_minimized(false);
    platform::attention();
}

// ------------------------------------------------------------------ screenshot harness (dev only)

#[cfg(feature = "shots")]
mod shots {
    use super::*;
    use slint::platform::software_renderer::{MinimalSoftwareWindow, PremultipliedRgbaColor, RepaintBufferType};
    use slint::platform::{EventLoopProxy, Platform, WindowAdapter};
    use std::sync::atomic::AtomicBool;
    use std::sync::Mutex;

    type Job = Box<dyn FnOnce() + Send>;

    struct Plat {
        win: Rc<MinimalSoftwareWindow>,
        queue: Arc<Mutex<Vec<Job>>>,
        quit: Arc<AtomicBool>,
    }

    struct Proxy {
        queue: Arc<Mutex<Vec<Job>>>,
        quit: Arc<AtomicBool>,
    }

    impl EventLoopProxy for Proxy {
        fn quit_event_loop(&self) -> Result<(), slint::EventLoopError> {
            self.quit.store(true, Relaxed);
            Ok(())
        }
        fn invoke_from_event_loop(&self, f: Job) -> Result<(), slint::EventLoopError> {
            self.queue.lock().unwrap().push(f);
            Ok(())
        }
    }

    impl Platform for Plat {
        fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
            Ok(self.win.clone())
        }
        fn run_event_loop(&self) -> Result<(), slint::PlatformError> {
            while !self.quit.load(Relaxed) {
                let jobs: Vec<Job> = std::mem::take(&mut *self.queue.lock().unwrap());
                for j in jobs {
                    j();
                }
                slint::platform::update_timers_and_animations();
                std::thread::sleep(std::time::Duration::from_millis(8));
            }
            Ok(())
        }
        fn new_event_loop_proxy(&self) -> Option<Box<dyn EventLoopProxy>> {
            Some(Box::new(Proxy { queue: self.queue.clone(), quit: self.quit.clone() }))
        }
    }

    thread_local! {
        static WIN: RefCell<Option<Rc<MinimalSoftwareWindow>>> = const { RefCell::new(None) };
    }

    fn shot(path: &std::path::Path) {
        let (wd, ht) = shot_px();
        WIN.with(|w| {
            let w = w.borrow();
            let win = w.as_ref().unwrap();
            win.request_redraw();
            let mut buf = vec![PremultipliedRgbaColor::default(); (wd * ht) as usize];
            win.draw_if_needed(|r| {
                r.render(&mut buf, wd as usize);
            });
            let f = std::fs::File::create(path).unwrap();
            let mut e = png::Encoder::new(std::io::BufWriter::new(f), wd, ht);
            e.set_color(png::ColorType::Rgba);
            e.set_depth(png::BitDepth::Eight);
            let mut wr = e.write_header().unwrap();
            let data: Vec<u8> = buf.iter().flat_map(|p| [p.red, p.green, p.blue, 255]).collect();
            wr.write_image_data(&data).unwrap();
        });
        eprintln!("shot {}", path.display());
    }

    fn env_num(k: &str, d: f32) -> f32 {
        std::env::var(k).ok().and_then(|v| v.parse().ok()).unwrap_or(d)
    }

    /// Display scaling to render at (1.25 = "125%" in Windows' settings).
    fn shot_scale() -> f32 {
        env_num("RATTIB_SHOT_SCALE", 1.0)
    }

    /// The pointer moves to (x, y), in logical pixels of the window.
    fn point(x: f32, y: f32) {
        WIN.with(|w| {
            let w = w.borrow();
            let win = w.as_ref().unwrap();
            win.window().dispatch_event(slint::platform::WindowEvent::PointerMoved { position: slint::LogicalPosition::new(x, y) });
        });
    }

    /// The wheel turns over (x, y).
    fn scroll(x: f32, y: f32, dy: f32) {
        point(x, y);
        WIN.with(|w| {
            let w = w.borrow();
            let win = w.as_ref().unwrap();
            win.window().dispatch_event(slint::platform::WindowEvent::PointerScrolled { position: slint::LogicalPosition::new(x, y), delta_x: 0.0, delta_y: dy });
        });
    }

    /// Size of the pictures in physical pixels: RATTIB_SHOT_W × RATTIB_SHOT_H are logical.
    fn shot_px() -> (u32, u32) {
        let s = shot_scale();
        ((env_num("RATTIB_SHOT_W", 1440.0) * s) as u32, (env_num("RATTIB_SHOT_H", 900.0) * s) as u32)
    }

    pub fn run(app: Arc<App>, dir: std::path::PathBuf) {
        let _ = std::fs::create_dir_all(&dir);
        let win = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
        let quit = Arc::new(AtomicBool::new(false));
        slint::platform::set_platform(Box::new(Plat { win: win.clone(), queue: Arc::new(Mutex::new(Vec::new())), quit: quit.clone() })).unwrap();
        WIN.with(|w| *w.borrow_mut() = Some(win.clone()));
        let w = setup(app);
        if std::env::var_os("RATTIB_DARK").is_some() {
            w.invoke_set_scheme(true);
        }

        w.show().unwrap();
        let (pw, ph) = shot_px();
        if shot_scale() != 1.0 {
            win.window().dispatch_event(slint::platform::WindowEvent::ScaleFactorChanged { scale_factor: shot_scale() });
        }
        win.set_size(slint::PhysicalSize::new(pw, ph));
        let root = std::env::var("RATTIB_SHOT_ROOT").unwrap_or_default();
        let steps: Vec<(u64, Box<dyn Fn()>)> = vec![
            (1300, Box::new({ let d = dir.clone(); move || shot(&d.join("00_welcome.png")) })),
            (200, Box::new(move || {
                if !g(|g| g.has_index) && !root.is_empty() {
                    ui().unwrap().global::<S>().set_custom_root(ss(&root));
                    start_scan();
                }
            })),
            (2500, Box::new(|| navigate("home"))),
            (1500, Box::new(|| {})),
            (100, Box::new({ let d = dir.clone(); move || shot(&d.join("01_home.png")) })),
            (100, Box::new(|| ui().unwrap().global::<Api>().invoke_tm_kind(ss("media")))),
            (900, Box::new({ let d = dir.clone(); move || shot(&d.join("01b_home_only_media.png")) })),
            (100, Box::new(|| ui().unwrap().global::<Api>().invoke_tm_kind(ss("games")))),
            (900, Box::new({ let d = dir.clone(); move || shot(&d.join("01c_home_only_games.png")) })),
            (100, Box::new(|| ui().unwrap().global::<Api>().invoke_tm_kind(ss("")))),
            (700, Box::new(|| {})),
            (100, Box::new(|| ui().unwrap().global::<Api>().invoke_tm_mode(ss("clean")))),
            (600, Box::new({ let d = dir.clone(); move || shot(&d.join("02_home_clean.png")) })),
            (100, Box::new(|| {
                let w = ui().unwrap();
                w.global::<Api>().invoke_tm_mode(ss("cat"));
                let t = w.global::<S>().get_tiles();
                let key = (0..t.row_count()).filter_map(|i| t.row_data(i)).find(|t| t.key.starts_with("d:") && t.header).map(|t| t.key.to_string());
                if let Some(k) = key {
                    w.global::<Api>().invoke_tile_click(ss(k));
                }
            })),
            (1200, Box::new({ let d = dir.clone(); move || shot(&d.join("03_drill.png")) })),
            (100, Box::new(|| navigate("dash"))),
            (1500, Box::new({ let d = dir.clone(); move || shot(&d.join("04_dash.png")) })),
            (100, Box::new(|| {
                let w = ui().unwrap();
                w.global::<S>().set_q(ss("img"));
                search_edited(ss("img"));
            })),
            (1200, Box::new(|| {
                let w = ui().unwrap();
                let m = w.global::<S>().get_items();
                if let Some(it) = m.row_data(0) {
                    toggle(&it.key, true);
                }
            })),
            (400, Box::new({ let d = dir.clone(); move || shot(&d.join("05_search.png")) })),
            (100, Box::new(|| confirm_delete("perm".into()))),
            (400, Box::new({ let d = dir.clone(); move || shot(&d.join("06_confirm.png")) })),
            (100, Box::new(|| {
                close_modal();
                clear_sel();
                g(|g| g.dir = 1);
                navigate("explore");
            })),
            (1200, Box::new({ let d = dir.clone(); move || shot(&d.join("07_explore.png")) })),
            (100, Box::new(|| navigate("big"))),
            (1200, Box::new({ let d = dir.clone(); move || shot(&d.join("08_big.png")) })),
            (100, Box::new(|| navigate("old"))),
            (1200, Box::new({ let d = dir.clone(); move || shot(&d.join("09_old.png")) })),
            (100, Box::new(|| {
                navigate("dupes");
                let w = ui().unwrap();
                w.global::<S>().set_dup_min_index(0);
                w.global::<Api>().invoke_dup_start();
            })),
            (3500, Box::new(|| dup_auto())),
            (500, Box::new({ let d = dir.clone(); move || shot(&d.join("10_dupes.png")) })),
            (100, Box::new(|| {
                clear_sel();
                navigate("clean");
            })),
            (2500, Box::new({ let d = dir.clone(); move || shot(&d.join("11_clean.png")) })),
            (100, Box::new(|| navigate("apps"))),
            (1200, Box::new({ let d = dir.clone(); move || shot(&d.join("12_apps.png")) })),
            (100, Box::new(|| navigate("perf"))),
            (1500, Box::new({ let d = dir.clone(); move || shot(&d.join("14_perf_cpu.png")) })),
            (100, Box::new(|| perf::select("mem"))),
            (500, Box::new({ let d = dir.clone(); move || shot(&d.join("15_perf_mem.png")) })),
            (100, Box::new(|| perf::select("disk0"))),
            (500, Box::new({ let d = dir.clone(); move || shot(&d.join("16_perf_disk.png")) })),
            (100, Box::new(|| perf::select("net0"))),
            (500, Box::new({ let d = dir.clone(); move || shot(&d.join("17_perf_net.png")) })),
            (100, Box::new(|| perf::select("gpu1"))),
            (500, Box::new({ let d = dir.clone(); move || shot(&d.join("18_perf_gpu.png")) })),
            (100, Box::new(|| perf::set_tab("specs"))),
            (700, Box::new({ let d = dir.clone(); move || shot(&d.join("19_perf_specs.png")) })),
            (100, Box::new(|| perf::set_tab("live"))),
            (100, Box::new(|| navigate("ssh"))),
            (700, Box::new({ let d = dir.clone(); move || shot(&d.join("20_ssh.png")) })),
            (100, Box::new(sshui::termius)),
            (400, Box::new({ let d = dir.clone(); move || shot(&d.join("20b_ssh_termius.png")) })),
            (100, Box::new(close_modal)),
            // the files tab as it looks when connected: the menu of the right button, then a text file
            (100, Box::new(|| {
                let w = ui().unwrap();
                let s = w.global::<S>();
                let row = |name: &str, dir: bool, size: &str| SshFile { name: ss(name), dir, size: ss(size), date: ss("2026-11-20") };
                s.set_fl_title(ss("web"));
                s.set_fl_rpath(ss("/home/ubuntu"));
                s.set_fl_r(vm(vec![row("apps", true, ""), row("backups", true, ""), row(".bashrc", false, "3.68 KB"), row("app.conf", false, "220 B")]));
                s.set_fl_rsel(3);
                s.set_fl_ready(true);
                s.set_ssh_kind(1);
                s.set_ssh_active(1);
                s.set_fl_mx(300.0);
                s.set_fl_my(330.0);
                s.set_fl_menu(true);
            })),
            (400, Box::new({ let d = dir.clone(); move || shot(&d.join("20c_ssh_files_menu.png")) })),
            (100, Box::new(|| {
                let w = ui().unwrap();
                let s = w.global::<S>();
                s.set_fl_menu(false);
                s.set_fe_title(ss("web  \u{2066}/home/ubuntu/app.conf\u{2069}"));
                s.set_fe_text(ss("# app\nport = 8080\nname = web\n"));
                s.set_fe_open(true);
            })),
            (400, Box::new({ let d = dir.clone(); move || shot(&d.join("20d_ssh_file_open.png")) })),
            (100, Box::new(|| ui().unwrap().global::<S>().set_fe_open(false))),
            // the security check: before it starts, halfway, the report, and what is under it
            (100, Box::new(|| sshui::guard::show(1))),
            (400, Box::new({ let d = dir.clone(); move || shot(&d.join("20e_guard_ready.png")) })),
            (100, Box::new(|| sshui::guard::show(2))),
            (400, Box::new({ let d = dir.clone(); move || shot(&d.join("20f_guard_running.png")) })),
            (100, Box::new(|| sshui::guard::show(3))),
            (400, Box::new({ let d = dir.clone(); move || shot(&d.join("20g_guard_report.png")) })),
            (100, Box::new(|| scroll(env_num("RATTIB_SHOT_W", 1440.0) * 0.4, env_num("RATTIB_SHOT_H", 900.0) * 0.6, -480.0))),
            (700, Box::new({ let d = dir.clone(); move || shot(&d.join("20h_guard_list.png")) })),
            (100, Box::new(|| {
                sshui::close(9);
                let w = ui().unwrap();
                let s = w.global::<S>();
                s.set_ssh_active(0);
                s.set_ssh_kind(0);
            })),
            (100, Box::new(|| navigate("remote"))),
            (1500, Box::new({ let d = dir.clone(); move || shot(&d.join("22_remote.png")) })),
            (100, Box::new(|| {
                let w = ui().unwrap();
                let s = w.global::<S>();
                let id = s.get_rc_id().to_string();
                let pass = s.get_rc_pass().to_string();
                s.set_rc_target(ss(id));
                s.set_rc_target_pass(ss(pass));
                rc::connect();
            })),
            (1500, Box::new({ let d = dir.clone(); move || shot(&d.join("23_incoming.png")) })),
            (100, Box::new(modal_ok)),
            (2500, Box::new({ let d = dir.clone(); move || shot(&d.join("24_viewer.png")) })),
            (100, Box::new(|| rc::set_orig(true))),
            (2000, Box::new({ let d = dir.clone(); move || shot(&d.join("24c_viewer_actual.png")) })),
            // the pointer at the bottom right corner: the picture pans until that corner shows
            // (the picture's corner, on whichever side the sidebar is not)
            (100, Box::new(|| point(if crate::i18n::rtl() { env_num("RATTIB_SHOT_W", 1440.0) - 110.0 } else { env_num("RATTIB_SHOT_W", 1440.0) - 30.0 }, env_num("RATTIB_SHOT_H", 900.0) - 18.0))),
            (2000, Box::new({
                let d = dir.clone();
                move || {
                    shot(&d.join("24d_viewer_panned.png"));
                    eprintln!("panned: pointer on the other screen at {:?}", rc::last_mouse());
                }
            })),
            (100, Box::new(|| point(20.0, 20.0))),
            (100, Box::new(|| rc::set_orig(false))),
            (1200, Box::new(|| {})),
            (100, Box::new(|| {
                // the second screen chip, whichever side it is drawn on
                let n = ui().unwrap().global::<S>().get_rc_mons().row_count() as i32;
                rc::pick_monitor(if crate::i18n::rtl() { n - 2 } else { 1 });
                rc::send_files_viewer();
            })),
            (1800, Box::new({ let d = dir.clone(); move || shot(&d.join("24b_viewer_screen2.png")) })),
            (100, Box::new(rc::disconnect)),
            (1500, Box::new({ let d = dir.clone(); move || shot(&d.join("25_after.png")) })),
            // phase 3 settings, as they look on Windows with a server and unattended access
            (100, Box::new(|| {
                let w = ui().unwrap();
                let s = w.global::<S>();
                s.set_rc_svc(0);
                s.set_rc_un_on(true);
                s.set_rc_autostart(true);
                s.set_rc_server(ss("rattib://203.0.113.7:21116?id=jf3mr3h6wzx35u5ltmmbboklu464cwghfqjao7l4nzc7kg3l5txa&relay=http://203.0.113.7:21117&token=vfmsnmwbx7k42pg7qetwneyy"));
                s.set_rc_id_short(true);
                s.set_rc_id(ss("482 913 557"));
                s.set_rc_set_msg(ss(tx("تمام ✓ بتقدر تدخل على هالجهاز من أي مكان بالرقم وهالكلمة، بدون ما حدا يوافق. «رتّب» رح يضل شغّال جنب الساعة لما تسكّر النافذة.")));
                s.set_rc_set_err(false);
            })),
            (900, Box::new({ let d = dir.clone(); move || shot(&d.join("26_remote_settings.png")) })),
            (100, Box::new(|| {
                let w = ui().unwrap();
                let s = w.global::<S>();
                s.set_rc_svc(1);
                s.set_rc_set_msg(ss(""));
            })),
            (700, Box::new({ let d = dir.clone(); move || shot(&d.join("26b_remote_service.png")) })),
            // the AI page, first read-only, then with changes allowed
            (100, Box::new(|| navigate("ai"))),
            (900, Box::new({ let d = dir.clone(); move || shot(&d.join("27_ai.png")) })),
            (100, Box::new(|| ai_write(true))),
            (700, Box::new({ let d = dir.clone(); move || shot(&d.join("27b_ai_write.png")) })),
            (100, Box::new(|| ai_write(false))),
            (100, Box::new(|| {
                next_lang();
                navigate("home");
            })),
            (1500, Box::new({ let d = dir.clone(); move || shot(&d.join("20_lang_switched.png")) })),
            (100, Box::new(toggle_theme)),
            (600, Box::new({ let d = dir.clone(); move || shot(&d.join("21_theme_toggled.png")) })),
            (100, Box::new(|| {
                next_lang();
                toggle_theme();
                let _ = std::fs::remove_file(settings_path());
            })),
            (100, Box::new(|| {
                navigate("home");
                toast(tx("تمام! رجعلك 13.4 GB ✓"), false);
            })),
            (1500, Box::new({ let d = dir.clone(); move || shot(&d.join("13_toast.png")) })),
            (100, Box::new(|| { let _ = slint::quit_event_loop(); })),
        ];
        let mut t = 0u64;
        for (delay, f) in steps {
            t += delay;
            let f = Rc::new(f);
            later(t, move || f());
        }
        let _ = quit;
        slint::run_event_loop().unwrap();
    }
}
