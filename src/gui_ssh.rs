//! The SSH page: servers, tabs with terminals, and the questions a connection asks.

#[path = "gui_guard.rs"]
pub mod guard;

use super::*;
use crate::ssh::conn::{self, Ev, Session, Status};
use crate::ssh::keys::{self, Mods};
use crate::ssh::term::{self, Fonts};
use crate::ssh::vault::{self, Host};
use alacritty_terminal::term::TermMode;
use std::cell::Cell;
use std::collections::VecDeque;
use std::sync::Arc;
use tokio::sync::oneshot;

/// Terminal text size, in logical pixels.
const FONT: f32 = 13.5;

type SecretReply = oneshot::Sender<Option<(String, bool)>>;

/// Who is waiting for the answer in the little question box.
enum Asking {
    /// a connection (password, passphrase, code)
    Conn(SecretReply),
    /// this page (a folder name, a new name)
    Here(Box<dyn FnOnce(String)>),
}

thread_local! {
    static SESS: RefCell<Vec<Arc<Session>>> = const { RefCell::new(Vec::new()) };
    static ACTIVE: Cell<u64> = const { Cell::new(0) };
    /// a tab's second terminal (split view): tab → session
    static SPLIT: RefCell<HashMap<u64, Arc<Session>>> = RefCell::new(HashMap::new());
    /// which of the two panes has the keys
    static PANE: Cell<usize> = const { Cell::new(0) };
    /// each pane's room, in device pixels
    static ROOM: Cell<[(f32, f32); 2]> = const { Cell::new([(800.0, 480.0), (400.0, 480.0)]) };
    static FOCUS: Cell<bool> = const { Cell::new(false) };
    static SELECTING: Cell<bool> = const { Cell::new(false) };
    // when the last double click was: a click right after it selects the whole line
    static DOUBLE: Cell<Option<std::time::Instant>> = const { Cell::new(None) };
    static WHEEL: Cell<f32> = const { Cell::new(0.0) };
    static BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static ASKS: RefCell<VecDeque<(String, String, bool, bool, SecretReply)>> = const { RefCell::new(VecDeque::new()) };
    static ASKING: RefCell<Option<Asking>> = const { RefCell::new(None) };
    static KEYQ: RefCell<VecDeque<(String, String, String, Option<String>, oneshot::Sender<bool>)>> = const { RefCell::new(VecDeque::new()) };
    static KEYING: RefCell<Option<oneshot::Sender<bool>>> = const { RefCell::new(None) };
    /// the editor: which host, and the ids behind its two lists
    static EDITING: RefCell<(String, Vec<String>, Vec<String>)> = const { RefCell::new((String::new(), Vec::new(), Vec::new())) };
}

fn scale() -> f32 {
    ui().map(|w| w.window().scale_factor()).unwrap_or(1.0)
}

fn fonts() -> Arc<Fonts> {
    term::fonts(FONT * scale())
}

fn cells() -> (usize, usize, usize, usize) {
    cells_in(0)
}

fn cells_in(pane: usize) -> (usize, usize, usize, usize) {
    let f = fonts();
    let (w, h) = ROOM.with(|r| r.get()[pane]);
    ((w / f.cw as f32).floor().max(2.0) as usize, (h / f.ch as f32).floor().max(1.0) as usize, f.cw, f.ch)
}

fn active() -> Option<Arc<Session>> {
    let id = ACTIVE.with(|a| a.get());
    SESS.with(|s| s.borrow().iter().find(|x| x.id == id).cloned())
}

fn second() -> Option<Arc<Session>> {
    let id = ACTIVE.with(|a| a.get());
    SPLIT.with(|s| s.borrow().get(&id).cloned())
}

/// The session in this pane of the active tab.
fn pane(i: usize) -> Option<Arc<Session>> {
    if i == 1 {
        second()
    } else {
        active()
    }
}

/// The session the keys go to.
fn target() -> Option<Arc<Session>> {
    pane(PANE.with(|p| p.get())).or_else(active)
}

fn on_event() -> conn::Ui {
    Arc::new(|ev| {
        let _ = slint::invoke_from_event_loop(move || handle(ev));
    })
}

fn handle(ev: Ev) {
    match ev {
        Ev::Changed(id) => {
            let shown = active().is_some_and(|s| s.id == id) || second().is_some_and(|s| s.id == id);
            if shown {
                draw();
            } else {
                let all: Vec<Arc<Session>> = SESS.with(|v| v.borrow().clone()).into_iter().chain(SPLIT.with(|v| v.borrow().values().cloned().collect::<Vec<_>>())).collect();
                if let Some(s) = all.iter().find(|x| x.id == id) {
                    s.dirty.store(false, Relaxed);
                }
            }
            tabs();
        }
        Ev::HostKey { name, kind, fingerprint, old, reply } => {
            KEYQ.with(|q| q.borrow_mut().push_back((name, kind, fingerprint, old, reply)));
            next_key();
        }
        Ev::Secret { title, prompt, echo, save, reply } => {
            ASKS.with(|q| q.borrow_mut().push_back((title, prompt, echo, save, reply)));
            next_ask();
        }
    }
}

// ------------------------------------------------------------------ the page

pub fn init(w: &AppWindow) {
    let s = w.global::<S>();
    s.set_ssh_can_import(vault::home().is_some_and(|h| h.join(".ssh").join("config").is_file()));
    hosts();
    sync_timers();
}

/// Also called after a language change: everything built here is made again.
pub fn open() {
    hosts();
    keys_list();
    fwds_list();
    snips_list();
    sync_view();
    tabs();
    guard::refresh();
    if ACTIVE.with(|a| a.get()) != 0 {
        draw();
    }
}

/// The servers list, by group.
fn hosts() {
    let Some(w) = ui() else { return };
    let v = vault::get();
    let mut groups: Vec<SshGroup> = Vec::new();
    let mut count = 0;
    for g in v.groups() {
        let mut list: Vec<&Host> = v.hosts.iter().filter(|h| !h.deleted && h.group.trim() == g).collect();
        list.sort_by_key(|h| h.title().to_lowercase());
        count += list.len();
        let items: Vec<SshHost> = list
            .iter()
            .map(|h| SshHost { id: ss(&h.id), title: ss(h.title()), target: ss(h.target()), tags: ss(h.tags.join(" · ")), key: !h.key.is_empty() })
            .collect();
        let name = if g.is_empty() { tx("بدون مجموعة").to_string() } else { g.clone() };
        groups.push(SshGroup { name: ss(format!("{name}  ({})", items.len())), hosts: vm(items) });
    }
    let s = w.global::<S>();
    s.set_ssh_groups(vm(groups));
    s.set_ssh_count(count as i32);
}

fn tabs() {
    let Some(w) = ui() else { return };
    let mut list: Vec<SshTab> = SESS.with(|v| {
        v.borrow()
            .iter()
            .map(|x| SshTab {
                id: x.id as i32,
                title: ss(x.host.title()),
                state: match x.status() {
                    Status::Connecting => 0,
                    Status::Connected => 1,
                    Status::Closed(_) => 2,
                },
            })
            .collect()
    });
    FILES.with(|v| {
        for f in v.borrow().iter() {
            list.push(SshTab { id: f.id as i32, title: ss(tr!("ملفات {}", f.host.title())), state: *f.state.lock().unwrap() });
        }
    });
    guard::tabs_into(&mut list);
    list.sort_by_key(|t| t.id);
    // (right to left: the newest tab furthest from "Servers")
    if crate::i18n::rtl() {
        list.reverse();
    }
    let s = w.global::<S>();
    s.set_ssh_tabs(vm(list));
    let id = ACTIVE.with(|a| a.get());
    s.set_ssh_active(id as i32);
    let is_files = FILES.with(|v| v.borrow().iter().any(|f| f.id == id));
    s.set_ssh_kind(if is_files { 1 } else if guard::is(id) { 2 } else { 0 });
    s.set_ssh_split(second().is_some());
    s.set_ssh_pane(PANE.with(|p| p.get()) as i32);
    if let Some(x) = target() {
        let (state, text) = match x.status() {
            Status::Connecting => (0, tr!("عم نتصل بـ {}…", x.host.target())),
            Status::Connected => (1, tr!("متصل بـ {} · مشفّر", x.host.target())),
            Status::Closed(why) => (2, why),
        };
        s.set_ssh_state(state);
        s.set_ssh_status(ss(text));
    }
}

/// A name inside a sentence keeps its own direction (a Latin file name in an Arabic sentence, and the other way).
fn iso(name: &str) -> String {
    format!("\u{2068}{name}\u{2069}")
}

fn draw() {
    let Some(w) = ui() else { return };
    let f = fonts();
    let focused = FOCUS.with(|c| c.get());
    let keys_in = PANE.with(|p| p.get());
    for i in 0..2 {
        let Some(x) = pane(i) else { continue };
        x.dirty.store(false, Relaxed);
        BUF.with(|b| {
            let mut buf = b.borrow_mut();
            let (pw, ph) = x.screen.lock().unwrap().draw(&f, &mut buf, focused && keys_in == i);
            let pix = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::clone_from_slice(&buf, pw as u32, ph as u32);
            let s = w.global::<S>();
            if i == 0 {
                s.set_ssh_img(slint::Image::from_rgba8(pix));
                s.set_ssh_pw(pw as i32);
                s.set_ssh_ph(ph as i32);
            } else {
                s.set_ssh_img2(slint::Image::from_rgba8(pix));
                s.set_ssh_pw2(pw as i32);
                s.set_ssh_ph2(ph as i32);
            }
        });
    }
}

/// Opens a tab for this server and connects.
fn start(h: Host) {
    let (cols, rows, cw, ch) = cells();
    let s = conn::open(h, cols, rows, on_event());
    s.resize(cols, rows, cw, ch);
    ACTIVE.with(|a| a.set(s.id));
    SESS.with(|v| v.borrow_mut().push(s));
    tabs();
    draw();
}

pub fn connect(id: SharedString) {
    let h = vault::get().host(&id).cloned();
    if let Some(h) = h {
        start(h);
    }
}

/// "user@server:port", or the name of a saved server.
pub fn quick(text: SharedString) {
    let t = text.trim();
    if t.is_empty() {
        return;
    }
    let saved = {
        let v = vault::get();
        let l = t.to_lowercase();
        v.hosts.iter().find(|h| !h.deleted && (h.title().to_lowercase() == l || h.target().to_lowercase() == l)).cloned()
    };
    if let Some(h) = saved {
        start(h);
    } else if let Some(h) = parse_target(t) {
        start(h);
    } else {
        toast(tx("اكتب العنوان هيك: user@server أو user@server:2222"), true);
        return;
    }
    if let Some(w) = ui() {
        w.global::<S>().set_ssh_quick(ss(""));
    }
}

pub fn parse_target(t: &str) -> Option<Host> {
    let t = t.trim().trim_start_matches("ssh://");
    let t = t.strip_prefix("ssh ").map(str::trim).unwrap_or(t);
    let (user, rest) = match t.rsplit_once('@') {
        Some((u, r)) => (u.to_string(), r),
        None => (String::new(), t),
    };
    let (addr, port) = if let Some(r) = rest.strip_prefix('[') {
        let (a, p) = r.split_once(']')?;
        (a.to_string(), p.strip_prefix(':').and_then(|p| p.parse().ok()).unwrap_or(22))
    } else if rest.matches(':').count() == 1 {
        let (a, p) = rest.split_once(':')?;
        (a.to_string(), p.parse().ok()?)
    } else {
        (rest.to_string(), 22)
    };
    if addr.is_empty() || addr.contains(char::is_whitespace) || user.contains(char::is_whitespace) {
        return None;
    }
    Some(Host { label: if user.is_empty() { addr.clone() } else { format!("{user}@{addr}") }, addr, port, user, ..Default::default() })
}

pub fn tab(id: i32) {
    ACTIVE.with(|a| a.set(id.max(0) as u64));
    PANE.with(|p| p.set(0));
    fit();
    tabs();
    if id != 0 {
        draw();
        files_ui();
        guard::refresh();
    }
}

/// The active tab's terminals take the size of their panes.
fn fit() {
    for i in 0..2 {
        if let Some(s) = pane(i) {
            let (cols, rows, cw, ch) = cells_in(i);
            s.resize(cols, rows, cw, ch);
        }
    }
}

pub fn close(id: i32) {
    let id = id as u64;
    let gone = SESS.with(|v| {
        let mut v = v.borrow_mut();
        let i = v.iter().position(|x| x.id == id)?;
        let s = v.remove(i);
        Some((s, i))
    });
    if let Some(f) = FILES.with(|v| {
        let mut v = v.borrow_mut();
        let i = v.iter().position(|x| x.id == id)?;
        Some(v.remove(i))
    }) {
        f.cancel.store(true, Relaxed);
        if ACTIVE.with(|a| a.get()) == id {
            ACTIVE.with(|a| a.set(0));
        }
    }
    if guard::close(id) && ACTIVE.with(|a| a.get()) == id {
        ACTIVE.with(|a| a.set(0));
    }
    if let Some(sec) = SPLIT.with(|v| v.borrow_mut().remove(&id)) {
        sec.close();
    }
    if let Some((s, i)) = gone {
        s.close();
        if ACTIVE.with(|a| a.get()) == id {
            let next = SESS.with(|v| {
                let v = v.borrow();
                v.get(i.min(v.len().saturating_sub(1))).map(|x| x.id).unwrap_or(0)
            });
            ACTIVE.with(|a| a.set(next));
        }
    }
    tabs();
    draw();
}

pub fn reconnect() {
    if PANE.with(|p| p.get()) == 1 {
        if let Some(old) = second() {
            let h = vault::get().host(&old.host.id).cloned().unwrap_or_else(|| old.host.clone());
            let (cols, rows, cw, ch) = cells_in(1);
            let s = conn::open(h, cols, rows, on_event());
            s.resize(cols, rows, cw, ch);
            let id = ACTIVE.with(|a| a.get());
            SPLIT.with(|v| v.borrow_mut().insert(id, s));
            tabs();
            draw();
            return;
        }
    }
    let Some(old) = active() else { return };
    let h = vault::get().host(&old.host.id).cloned().unwrap_or_else(|| old.host.clone());
    let (cols, rows, cw, ch) = cells();
    let s = conn::open(h, cols, rows, on_event());
    s.resize(cols, rows, cw, ch);
    if let Some(sec) = SPLIT.with(|v| v.borrow_mut().remove(&old.id)) {
        SPLIT.with(|v| v.borrow_mut().insert(s.id, sec));
    }
    SESS.with(|v| {
        let mut v = v.borrow_mut();
        if let Some(slot) = v.iter_mut().find(|x| x.id == old.id) {
            *slot = s.clone();
        }
    });
    ACTIVE.with(|a| a.set(s.id));
    tabs();
    draw();
}

// ------------------------------------------------------------------ the terminal

pub fn view(pane_i: i32, w: f32, h: f32) {
    if !(w > 0.0 && h > 0.0) {
        return;
    }
    let i = pane_i.clamp(0, 1) as usize;
    ROOM.with(|r| {
        let mut a = r.get();
        a[i] = (w, h);
        r.set(a);
    });
    if let Some(s) = pane(i) {
        let (cols, rows, cw, ch) = cells_in(i);
        s.resize(cols, rows, cw, ch);
    }
    draw();
}

/// Two terminals side by side (a second shell on the same server), or back to one.
pub fn split() {
    let Some(s) = active() else { return };
    if let Some(sec) = SPLIT.with(|v| v.borrow_mut().remove(&s.id)) {
        sec.close();
        PANE.with(|p| p.set(0));
    } else {
        let h = vault::get().host(&s.host.id).cloned().unwrap_or_else(|| s.host.clone());
        // (half the room until the pane says how big it really is)
        ROOM.with(|r| {
            let mut a = r.get();
            a[1] = (a[0].0 / 2.0, a[0].1);
            r.set(a);
        });
        let (cols, rows, cw, ch) = cells_in(1);
        let sec = conn::open(h, cols, rows, on_event());
        sec.resize(cols, rows, cw, ch);
        SPLIT.with(|v| v.borrow_mut().insert(s.id, sec));
        PANE.with(|p| p.set(1));
    }
    tabs();
    draw();
}

pub fn focus_pane(i: i32) {
    PANE.with(|p| p.set(i.clamp(0, 1) as usize));
    tabs();
    draw();
}

pub fn focus(on: bool) {
    FOCUS.with(|f| f.set(on));
    draw();
}

pub fn key(text: SharedString, ctrl: bool, alt: bool, shift: bool, meta: bool) -> bool {
    let Some(s) = target() else { return false };
    let t = text.as_str();
    // copy and paste: Ctrl+Shift+C / V (Cmd+C / V on a Mac), Shift+Insert
    let letter = t.to_lowercase();
    if (ctrl && shift && letter == "c") || (meta && letter == "c") {
        copy();
        return true;
    }
    if (ctrl && shift && letter == "v") || (meta && letter == "v") || (shift && t == "\u{F727}") {
        paste();
        return true;
    }
    if meta {
        return false;
    }
    if s.status() != Status::Connected {
        // a closed tab: Enter connects again
        if matches!(s.status(), Status::Closed(_)) && t == "\n" {
            reconnect();
            return true;
        }
        return false;
    }
    let app = s.screen.lock().unwrap().mode().contains(TermMode::APP_CURSOR);
    let Some(bytes) = keys::bytes(t, Mods { ctrl, alt, shift }, app) else { return false };
    {
        let mut sc = s.screen.lock().unwrap();
        sc.select_clear();
        sc.scroll_to_bottom();
    }
    s.send(bytes);
    true
}

pub fn copy() {
    let Some(s) = target() else { return };
    let text = s.screen.lock().unwrap().selection();
    if let Some(t) = text {
        let _ = crate::platform::set_clipboard(&t);
        toast(tx("انتسخ"), false);
    }
}

pub fn paste() {
    let Some(s) = target() else { return };
    if s.status() != Status::Connected {
        return;
    }
    let Some(t) = crate::platform::get_clipboard().filter(|t| !t.is_empty()) else { return };
    let bracketed = s.screen.lock().unwrap().mode().contains(TermMode::BRACKETED_PASTE);
    s.send(keys::paste(&t, bracketed));
}

fn at(x: f32, y: f32) -> (usize, usize, bool) {
    let f = fonts();
    let col = (x.max(0.0) / f.cw as f32) as usize;
    let row = (y.max(0.0) / f.ch as f32) as usize;
    let right = (x.max(0.0) % f.cw as f32) > f.cw as f32 / 2.0;
    (col, row, right)
}

/// Tells the program about a click, if it asked to hear about them (htop, mc, vim with mouse).
fn report(s: &Session, button: u8, col: usize, row: usize, press: bool) -> bool {
    let mode = s.screen.lock().unwrap().mode();
    if !mode.intersects(TermMode::MOUSE_MODE) || s.status() != Status::Connected {
        return false;
    }
    let msg = if mode.contains(TermMode::SGR_MOUSE) {
        format!("\x1b[<{button};{};{}{}", col + 1, row + 1, if press { 'M' } else { 'm' }).into_bytes()
    } else {
        let b = if press { button } else { 3 };
        let enc = |v: usize| (32 + v.min(222) + 1) as u8;
        vec![0x1b, b'[', b'M', 32 + b, enc(col), enc(row)]
    };
    s.send(msg);
    true
}

/// 0 down, 10 down with Shift (always selects), 1 drag, 2 up, 3 double click, 4 right, 5 middle
pub fn mouse(pane_i: i32, kind: i32, x: f32, y: f32) {
    let i = pane_i.clamp(0, 1) as usize;
    if matches!(kind, 0 | 10 | 3 | 4 | 5) && PANE.with(|p| p.replace(i)) != i {
        tabs();
    }
    let Some(s) = pane(i) else { return };
    let (col, row, right) = at(x, y);
    match kind {
        0 if report(&s, 0, col, row, true) => {}
        0 | 10 if DOUBLE.with(|d| d.take()).is_some_and(|t| t.elapsed() < Duration::from_millis(500)) => {
            s.screen.lock().unwrap().select_start(col, row, right, false, true);
        }
        0 | 10 => {
            s.screen.lock().unwrap().select_start(col, row, right, false, false);
            SELECTING.with(|c| c.set(true));
        }
        1 if SELECTING.with(|c| c.get()) => s.screen.lock().unwrap().select_to(col, row, right),
        2 if !SELECTING.with(|c| c.get()) => {
            report(&s, 0, col, row, false);
        }
        2 => {
            SELECTING.with(|c| c.set(false));
            let mut sc = s.screen.lock().unwrap();
            if sc.selection().is_none() {
                sc.select_clear();
            }
        }
        3 => {
            s.screen.lock().unwrap().select_start(col, row, right, true, false);
            DOUBLE.with(|d| d.set(Some(std::time::Instant::now())));
        }
        4 => {
            if report(&s, 2, col, row, true) {
                report(&s, 2, col, row, false);
            } else if s.screen.lock().unwrap().selection().is_some() {
                copy();
                s.screen.lock().unwrap().select_clear();
            } else {
                paste();
            }
        }
        5 => paste(),
        _ => {}
    }
    draw();
}

pub fn wheel(pane_i: i32, dy: f32) -> bool {
    let Some(s) = pane(pane_i.clamp(0, 1) as usize) else { return false };
    let line = fonts().ch as f32 / scale();
    let acc = WHEEL.with(|w| w.get()) + dy / line;
    let lines = acc.trunc() as i32;
    WHEEL.with(|w| w.set(acc - lines as f32));
    if lines == 0 {
        return true;
    }
    let mode = s.screen.lock().unwrap().mode();
    if mode.intersects(TermMode::MOUSE_MODE) && s.status() == Status::Connected {
        let b = if lines > 0 { 64 } else { 65 };
        for _ in 0..lines.unsigned_abs().min(10) {
            report(&s, b, 0, 0, true);
        }
    } else if mode.contains(TermMode::ALT_SCREEN) && mode.contains(TermMode::ALTERNATE_SCROLL) && s.status() == Status::Connected {
        // (less, man, vim without mouse: the wheel moves by lines)
        let k = if lines > 0 { "\u{F700}" } else { "\u{F701}" };
        let app = mode.contains(TermMode::APP_CURSOR);
        for _ in 0..lines.unsigned_abs().min(10) {
            if let Some(b) = keys::bytes(k, Mods::default(), app) {
                s.send(b);
            }
        }
    } else {
        s.screen.lock().unwrap().scroll(lines);
        draw();
    }
    true
}

// ------------------------------------------------------------------ questions

fn next_ask() {
    if ASKING.with(|a| a.borrow().is_some()) {
        return;
    }
    let Some((title, prompt, echo, save, reply)) = ASKS.with(|q| q.borrow_mut().pop_front()) else { return };
    ASKING.with(|a| *a.borrow_mut() = Some(Asking::Conn(reply)));
    if let Some(w) = ui() {
        let s = w.global::<S>();
        s.set_ask_title(ss(title));
        s.set_ask_prompt(ss(prompt));
        s.set_ask_echo(echo);
        s.set_ask_offer(save);
        s.set_ask_save(false);
        s.set_ask_text(ss(""));
        s.set_ssh_ask(true);
    }
}

pub fn ask_ok() {
    let Some(w) = ui() else { return };
    let s = w.global::<S>();
    let answer = (s.get_ask_text().to_string(), s.get_ask_save());
    s.set_ask_text(ss(""));
    s.set_ssh_ask(false);
    match ASKING.with(|a| a.borrow_mut().take()) {
        Some(Asking::Conn(r)) => {
            let _ = r.send(Some(answer));
        }
        Some(Asking::Here(f)) => f(answer.0),
        None => {}
    }
    next_ask();
}

/// A one-line question from this page (a folder name…), in the same box.
fn prompt(title: String, label: String, start: String, then: impl FnOnce(String) + 'static) {
    if ASKING.with(|a| a.borrow().is_some()) {
        return;
    }
    ASKING.with(|a| *a.borrow_mut() = Some(Asking::Here(Box::new(then))));
    if let Some(w) = ui() {
        let s = w.global::<S>();
        s.set_ask_title(ss(title));
        s.set_ask_prompt(ss(label));
        s.set_ask_echo(true);
        s.set_ask_offer(false);
        s.set_ask_save(false);
        s.set_ask_text(ss(start));
        s.set_ssh_ask(true);
    }
}

pub fn ask_cancel() {
    if let Some(w) = ui() {
        let s = w.global::<S>();
        s.set_ask_text(ss(""));
        s.set_ssh_ask(false);
    }
    if let Some(Asking::Conn(r)) = ASKING.with(|a| a.borrow_mut().take()) {
        let _ = r.send(None);
    }
    next_ask();
}

fn next_key() {
    if KEYING.with(|k| k.borrow().is_some()) {
        return;
    }
    let Some((name, kind, fp, old, reply)) = KEYQ.with(|q| q.borrow_mut().pop_front()) else { return };
    KEYING.with(|k| *k.borrow_mut() = Some(reply));
    let shown = name.trim_start_matches('[').replace("]:", ":");
    match old {
        None => modal(
            ModalSpec {
                title: tr!("أول مرة بتتصل بـ {}", shown),
                body: tx("هاد السيرفر عرّف عن حاله بهالبصمة. إذا بتعرف إنه سيرفرك (أو بتقدر تقارنها مع اللي عند صاحبه)، كمّل: «رتّب» رح يتذكّرها، ويوقّفك إذا تغيّرت بأي يوم.").to_string(),
                note: String::new(),
                list: vec![format!("\u{2066}{fp}\u{2069}"), format!("\u{2066}{kind}\u{2069}")],
                ok: tx("بثق فيه، كمّل").to_string(),
                danger: false,
            },
            Pending::SshHostKey,
        ),
        Some(prev) => modal(
            ModalSpec {
                title: tr!("انتبه: بصمة {} تغيّرت!", shown),
                body: tx("السيرفر عم يعرّف عن حاله ببصمة غير اللي وثقت فيها قبل. ممكن يكون انعمل له تثبيت من جديد، وممكن حدا عم يحاول يوقف بالنص ويسرق كلمة السر. إذا مش متأكد، اقطع الاتصال واسأل صاحب السيرفر.").to_string(),
                note: tx("ما في شي انبعت للسيرفر لسا.").to_string(),
                list: vec![tr!("البصمة القديمة: {}", format!("\u{2066}{prev}\u{2069}")), tr!("البصمة الجديدة: {}", format!("\u{2066}{fp}\u{2069}"))],
                ok: tx("بثق بالبصمة الجديدة").to_string(),
                danger: true,
            },
            Pending::SshHostKey,
        ),
    }
    if let Some(w) = ui() {
        w.global::<S>().set_modal_cancel(ss(tx("اقطع الاتصال")));
    }
}

/// The answer to the fingerprint question (from the modal).
pub fn host_key(yes: bool) {
    close_modal();
    if let Some(r) = KEYING.with(|k| k.borrow_mut().take()) {
        let _ = r.send(yes);
    }
    next_key();
}

// ------------------------------------------------------------------ the editor

fn editor(h: &Host, title: String) {
    let Some(w) = ui() else { return };
    let v = vault::get();
    let mut key_names = vec![ss(tx("بدون (مفاتيح \u{2066}~/.ssh\u{2069}، بعدها كلمة السر)"))];
    let mut key_ids = vec![String::new()];
    for k in v.keys.iter().filter(|k| !k.deleted) {
        key_names.push(ss(&k.label));
        key_ids.push(k.id.clone());
    }
    let mut snip_names = vec![ss(tx("ولا شي"))];
    let mut snip_ids = vec![String::new()];
    for sn in v.snippets.iter().filter(|s| !s.deleted) {
        snip_names.push(ss(&sn.label));
        snip_ids.push(sn.id.clone());
    }
    let s = w.global::<S>();
    s.set_ed_title(ss(title));
    s.set_ed_label(ss(&h.label));
    s.set_ed_addr(ss(&h.addr));
    s.set_ed_port(ss(if h.port == 0 { "22".to_string() } else { h.port.to_string() }));
    s.set_ed_user(ss(&h.user));
    s.set_ed_group(ss(&h.group));
    s.set_ed_tags(ss(h.tags.join(", ")));
    s.set_ed_pass(ss(""));
    s.set_ed_has_pass(!h.secret.is_empty());
    s.set_ed_forget(false);
    s.set_ed_key(key_ids.iter().position(|k| *k == h.key).unwrap_or(0) as i32);
    s.set_ed_keys(vm(key_names));
    s.set_ed_snip(snip_ids.iter().position(|k| *k == h.startup).unwrap_or(0) as i32);
    s.set_ed_snips(vm(snip_names));
    s.set_ed_error(ss(""));
    s.set_ssh_edit(true);
    EDITING.with(|e| *e.borrow_mut() = (h.id.clone(), key_ids, snip_ids));
}

pub fn new_host() {
    editor(&Host { port: 22, ..Default::default() }, tx("سيرفر جديد").into());
}

pub fn edit(id: SharedString) {
    let h = vault::get().host(&id).cloned();
    if let Some(h) = h {
        editor(&h, tr!("تعديل «{}»", iso(&h.title())));
    }
}

pub fn edit_cancel() {
    if let Some(w) = ui() {
        let s = w.global::<S>();
        s.set_ed_pass(ss(""));
        s.set_ssh_edit(false);
    }
}

pub fn save(and_connect: bool) {
    let Some(w) = ui() else { return };
    let s = w.global::<S>();
    let addr = s.get_ed_addr().trim().to_string();
    let port: Option<u16> = s.get_ed_port().trim().parse().ok().filter(|p| *p > 0);
    let err = |t: &str| s.set_ed_error(ss(t));
    if addr.is_empty() || addr.contains(char::is_whitespace) {
        return err(tx("اكتب عنوان السيرفر (اسم أو IP)."));
    }
    let Some(port) = port else { return err(tx("المنفذ لازم يكون رقم بين 1 و65535.")) };
    let (id, key_ids, snip_ids) = EDITING.with(|e| e.borrow().clone());
    let mut v = vault::get();
    let mut h = v.host(&id).cloned().unwrap_or_default();
    h.label = s.get_ed_label().trim().to_string();
    h.addr = addr;
    h.port = port;
    h.user = s.get_ed_user().trim().to_string();
    h.group = s.get_ed_group().trim().to_string();
    h.tags = s.get_ed_tags().split([',', '،']).map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect();
    h.key = key_ids.get(s.get_ed_key().max(0) as usize).cloned().unwrap_or_default();
    h.startup = snip_ids.get(s.get_ed_snip().max(0) as usize).cloned().unwrap_or_default();
    let pass = s.get_ed_pass().to_string();
    if !pass.is_empty() {
        h.secret = vault::seal(&pass);
    } else if s.get_ed_forget() {
        h.secret.clear();
    }
    let id = v.put_host(h);
    saved(&v);
    drop(v);
    s.set_ed_pass(ss(""));
    s.set_ssh_edit(false);
    hosts();
    if and_connect {
        connect(ss(&id));
    }
}

pub fn delete(id: SharedString) {
    let Some(h) = vault::get().host(&id).cloned() else { return };
    modal(
        ModalSpec {
            title: tr!("نمسح «{}» من السيرفرات؟", iso(&h.title())),
            body: tx("بينمسح من القائمة مع كلمة السر المحفوظة إلو. السيرفر نفسه ما بيصير له شي.").to_string(),
            note: String::new(),
            list: vec![h.target()],
            ok: tx("امسحه").to_string(),
            danger: true,
        },
        Pending::SshDelete(id.to_string()),
    );
}

pub fn delete_now(id: &str) {
    close_modal();
    let mut v = vault::get();
    vault::forget!(v.hosts, id);
    saved(&v);
    drop(v);
    hosts();
}

pub fn import() {
    let Some(text) = vault::home().and_then(|h| std::fs::read_to_string(h.join(".ssh").join("config")).ok()) else {
        toast(tx("ما لقينا ملف \u{2066}~/.ssh/config\u{2069}"), true);
        return;
    };
    let mut v = vault::get();
    let mut n = 0;
    for h in vault::from_ssh_config(&text) {
        if !v.has_server(&h) {
            v.put_host(Host { group: "~/.ssh/config".into(), ..h });
            n += 1;
        }
    }
    saved(&v);
    drop(v);
    hosts();
    toast(if n == 0 { tx("كل السيرفرات اللي بالملف موجودة عندك").to_string() } else { tr!("ضفنا {} سيرفر من \u{2066}~/.ssh/config\u{2069}", n) }, false);
}

/// Termius has no button that exports everything: say which files of its can be read, then choose them.
pub fn termius() {
    modal(
        ModalSpec {
            title: tx("استورد من Termius").into(),
            body: tx("تطبيق Termius ما فيه زر بيصدّر كل شي، بس هالملفات منه بنعرف نقراها. اختار واحد أو أكثر مع بعض:").into(),
            note: String::new(),
            list: vec![
                tx("ملف CSV بقالب Termius: سيرفرات ومجموعات ووسوم وكلمات سر").into(),
                tx("\u{2066}~/.termius/sshconfig\u{2069}، بيكتبه الأمر \u{2066}termius export-ssh-config\u{2069}").into(),
                tx("ملفات المفاتيح الخاصة (بيبلّشوا بـ \u{2066}-----BEGIN\u{2069})").into(),
            ],
            ok: tx("اختار الملفات").into(),
            danger: false,
        },
        Pending::SshTermius,
    );
}

pub fn termius_go() {
    use crate::ssh::termius;
    close_modal();
    let paths = platform::pick_files(tx("اختار ملفات Termius"));
    if paths.is_empty() {
        return;
    }
    let mut found = termius::read(&paths);
    let (skipped, open, errors) = (found.skipped, found.open_passwords, std::mem::take(&mut found.errors));
    let mut v = vault::get();
    let done = termius::add(&mut v, found);
    let new = done.servers + done.keys > 0;
    if new {
        saved(&v);
    }
    drop(v);
    hosts();
    keys_list();
    let (title, more) = termius::summary(&done, skipped, open, errors);
    if more.is_empty() {
        toast(title, !new);
    } else {
        info_modal(title, more.join("\n"), vec![]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets() {
        let h = parse_target("deploy@10.0.0.5:2200").unwrap();
        assert_eq!((h.user.as_str(), h.addr.as_str(), h.port), ("deploy", "10.0.0.5", 2200));
        let h = parse_target("ssh root@example.com").unwrap();
        assert_eq!((h.user.as_str(), h.addr.as_str(), h.port), ("root", "example.com", 22));
        let h = parse_target("me@[fe80::1]:2222").unwrap();
        assert_eq!((h.addr.as_str(), h.port), ("fe80::1", 2222));
        let h = parse_target("fe80::1").unwrap();
        assert_eq!((h.addr.as_str(), h.port), ("fe80::1", 22));
        assert!(parse_target("a b").is_none());
        assert!(parse_target("host:notaport").is_none());
    }

    #[test]
    fn line_ends() {
        assert!(all_crlf("a\r\nb\r\n"));
        assert!(!all_crlf("a\r\nb\n"));
        assert!(!all_crlf("a\nb"));
        assert!(!all_crlf("one line"));
    }
}

// ------------------------------------------------------------------ sections

pub fn section(name: SharedString) {
    if let Some(w) = ui() {
        w.global::<S>().set_ssh_sec(name.clone());
    }
    match name.as_str() {
        "keys" => keys_list(),
        "fwd" => fwds_list(),
        "snips" => snips_list(),
        "sync" => sync_view(),
        _ => hosts(),
    }
}

/// Something in the vault changed here: save, and tell the other computers soon.
/// (`v` is the locked vault: nothing here may lock it again)
fn saved(v: &vault::Vault) {
    vault::save(v);
    if crate::ssh::sync::secret(v).is_some() {
        SYNC_TIMER.with(|t| t.start(TimerMode::SingleShot, Duration::from_secs(3), sync_now));
    }
}

// ------------------------------------------------------------------ keys

fn keys_list() {
    let Some(w) = ui() else { return };
    let v = vault::get();
    let items: Vec<SshKey> = v
        .keys
        .iter()
        .filter(|k| !k.deleted)
        .map(|k| SshKey { id: ss(&k.id), label: ss(&k.label), kind: ss(crate::ssh::keychain::kind(&k.public)), fp: ss(crate::ssh::keychain::fingerprint(&k.public)) })
        .collect();
    let have: Vec<String> = v.keys.iter().filter(|k| !k.deleted).map(|k| k.public.split_whitespace().take(2).collect::<Vec<_>>().join(" ")).collect();
    drop(v);
    // ~/.ssh keys not brought in yet (by their public half)
    let local: Vec<SharedString> = crate::ssh::keychain::local()
        .into_iter()
        .filter(|(_, p)| {
            let pubf = p.with_extension("pub");
            let line = std::fs::read_to_string(&pubf).unwrap_or_default();
            let line = line.split_whitespace().take(2).collect::<Vec<_>>().join(" ");
            line.is_empty() || !have.contains(&line)
        })
        .map(|(n, _)| ss(n))
        .collect();
    let s = w.global::<S>();
    s.set_ssh_keys(vm(items));
    s.set_ssh_local_keys(vm(local));
}

pub fn key_new(mode: i32) {
    let Some(w) = ui() else { return };
    let s = w.global::<S>();
    s.set_kd_mode(mode);
    s.set_kd_label(ss(""));
    s.set_kd_text(ss(""));
    s.set_kd_error(ss(""));
    s.set_kd_open(true);
}

pub fn key_cancel() {
    if let Some(w) = ui() {
        let s = w.global::<S>();
        s.set_kd_text(ss(""));
        s.set_kd_open(false);
    }
}

pub fn key_save() {
    let Some(w) = ui() else { return };
    let s = w.global::<S>();
    let label = s.get_kd_label().to_string();
    let made = if s.get_kd_mode() == 0 {
        crate::ssh::keychain::generate(if label.trim().is_empty() { tx("مفتاحي") } else { &label })
    } else {
        crate::ssh::keychain::import(&label, &s.get_kd_text())
    };
    match made {
        Ok(k) => {
            let generated = s.get_kd_mode() == 0;
            let public = k.public.clone();
            let mut v = vault::get();
            v.put_key(k);
            saved(&v);
            drop(v);
            key_cancel();
            keys_list();
            if generated {
                let _ = crate::platform::set_clipboard(&public);
                toast(tx("انعمل المفتاح، ونصّه العام صار بالحافظة: حطّه بـ \u{2066}~/.ssh/authorized_keys\u{2069} عالسيرفر"), false);
            }
        }
        Err(e) => s.set_kd_error(ss(e)),
    }
}

pub fn key_import_local(name: SharedString) {
    let Some((n, p)) = crate::ssh::keychain::local().into_iter().find(|(n, _)| *n == name.as_str()) else { return };
    let Ok(text) = std::fs::read_to_string(&p) else { return };
    match crate::ssh::keychain::import(&n, &text) {
        Ok(k) => {
            let mut v = vault::get();
            v.put_key(k);
            saved(&v);
            drop(v);
            keys_list();
            toast(tr!("استوردنا المفتاح {}", n), false);
        }
        Err(e) => toast(e, true),
    }
}

pub fn key_copy(id: SharedString) {
    let public = vault::get().key(&id).map(|k| k.public.clone());
    if let Some(p) = public {
        let _ = crate::platform::set_clipboard(&p);
        toast(tx("النص العام للمفتاح صار بالحافظة"), false);
    }
}

pub fn key_delete(id: SharedString) {
    let Some(k) = vault::get().key(&id).cloned() else { return };
    let users: Vec<String> = vault::get().hosts.iter().filter(|h| !h.deleted && h.key == k.id).map(|h| h.title()).collect();
    modal(
        ModalSpec {
            title: tr!("نمسح المفتاح «{}»؟", iso(&k.label)),
            body: tx("بينمسح من «رتّب» نهائياً. إذا ما عندك نسخة ثانية منه، السيرفرات اللي بتدخلها فيه بس ما رح تقدر تدخلها فيه بعد.").to_string(),
            note: if users.is_empty() { String::new() } else { tx("هالسيرفرات عم تستخدمه:").to_string() },
            list: users,
            ok: tx("امسح المفتاح").to_string(),
            danger: true,
        },
        Pending::SshForget("key".into(), k.id),
    );
}

// ------------------------------------------------------------------ tunnels

thread_local! {
    static TUNNELS: RefCell<Vec<Arc<crate::ssh::tunnel::Tunnel>>> = const { RefCell::new(Vec::new()) };
    static FWD_EDIT: RefCell<(String, Vec<String>)> = const { RefCell::new((String::new(), Vec::new())) };
}

fn fwds_list() {
    let Some(w) = ui() else { return };
    use crate::ssh::tunnel::State as T;
    let v = vault::get();
    let items: Vec<SshFwd> = v
        .forwards
        .iter()
        .filter(|f| !f.deleted)
        .map(|f| {
            let t = TUNNELS.with(|t| t.borrow().iter().find(|x| x.rule.id == f.id).cloned());
            let (state, info) = match t.map(|t| (t.state(), t.open.load(Relaxed))) {
                None | Some((T::Stopped, _)) => (0, String::new()),
                Some((T::Starting, _)) => (1, tx("عم يتصل…").to_string()),
                Some((T::Running, 0)) => (2, tx("شغّال").to_string()),
                Some((T::Running, n)) => (2, tr!("شغّال · {} اتصال", n)),
                Some((T::Failed(e), _)) => (3, e),
            };
            let host = v.host(&f.host).map(|h| h.title()).unwrap_or_else(|| tx("سيرفر ممسوح").to_string());
            SshFwd {
                id: ss(&f.id),
                label: ss(if f.label.trim().is_empty() { crate::ssh::tunnel::describe(f) } else { f.label.clone() }),
                desc: ss(format!("{}  ·  {host}", crate::ssh::tunnel::describe(f))),
                state,
                info: ss(info),
            }
        })
        .collect();
    w.global::<S>().set_ssh_fwds(vm(items));
}

fn fwd_editor(f: &vault::Forward, title: String) {
    let Some(w) = ui() else { return };
    let v = vault::get();
    let hosts: Vec<&Host> = v.hosts.iter().filter(|h| !h.deleted).collect();
    let names: Vec<SharedString> = hosts.iter().map(|h| ss(format!("{}  ({})", h.title(), h.target()))).collect();
    let ids: Vec<String> = hosts.iter().map(|h| h.id.clone()).collect();
    let s = w.global::<S>();
    s.set_fd_title(ss(title));
    s.set_fd_label(ss(&f.label));
    s.set_fd_host(ids.iter().position(|i| *i == f.host).unwrap_or(0) as i32);
    s.set_fd_hosts(vm(names));
    s.set_fd_kind(match f.kind.as_str() {
        "R" => 1,
        "D" => 2,
        _ => 0,
    });
    s.set_fd_bind(ss(&f.bind));
    s.set_fd_port(ss(if f.port == 0 { String::new() } else { f.port.to_string() }));
    s.set_fd_to_host(ss(&f.to_host));
    s.set_fd_to_port(ss(if f.to_port == 0 { String::new() } else { f.to_port.to_string() }));
    s.set_fd_error(ss(""));
    s.set_fd_open(true);
    FWD_EDIT.with(|e| *e.borrow_mut() = (f.id.clone(), ids));
}

pub fn fwd_new() {
    fwd_editor(&vault::Forward { kind: "L".into(), to_host: "localhost".into(), ..Default::default() }, tx("نفق جديد").into());
}

pub fn fwd_edit(id: SharedString) {
    let f = vault::get().forwards.iter().find(|f| f.id == id.as_str() && !f.deleted).cloned();
    if let Some(f) = f {
        fwd_editor(&f, tx("تعديل النفق").into());
    }
}

pub fn fwd_cancel() {
    if let Some(w) = ui() {
        w.global::<S>().set_fd_open(false);
    }
}

pub fn fwd_save() {
    let Some(w) = ui() else { return };
    let s = w.global::<S>();
    let (id, ids) = FWD_EDIT.with(|e| e.borrow().clone());
    let err = |t: &str| s.set_fd_error(ss(t));
    let Some(host) = ids.get(s.get_fd_host().max(0) as usize).cloned() else { return err(tx("اختار سيرفر.")) };
    let kind = ["L", "R", "D"][s.get_fd_kind().clamp(0, 2) as usize];
    let Some(port) = s.get_fd_port().trim().parse::<u16>().ok().filter(|p| *p > 0) else { return err(tx("المنفذ لازم يكون رقم بين 1 و65535.")) };
    let bind = s.get_fd_bind().trim().to_string();
    let (to_host, to_port) = if kind == "D" {
        (String::new(), 0)
    } else {
        let h = s.get_fd_to_host().trim().to_string();
        let Some(p) = s.get_fd_to_port().trim().parse::<u16>().ok().filter(|p| *p > 0) else { return err(tx("منفذ الوجهة لازم يكون رقم بين 1 و65535.")) };
        if h.is_empty() {
            return err(tx("اكتب لوين بيوصل النفق (مثلاً localhost)."));
        }
        (h, p)
    };
    if kind != "R" && !matches!(bind.as_str(), "" | "127.0.0.1" | "localhost" | "::1") && !s.get_fd_error().contains('!') {
        // listening beyond this computer opens the tunnel to the whole network: say so once
        return err(tx("انتبه! هالعنوان بيفتح النفق لكل الشبكة مش بس لهالجهاز. إذا متأكد، اكبس «احفظ» كمان مرة."));
    }
    let mut v = vault::get();
    let mut f = v.forwards.iter().find(|f| f.id == id).cloned().unwrap_or_default();
    f.label = s.get_fd_label().trim().to_string();
    f.host = host;
    f.kind = kind.into();
    f.bind = bind;
    f.port = port;
    f.to_host = to_host;
    f.to_port = to_port;
    v.put_forward(f);
    saved(&v);
    drop(v);
    fwd_cancel();
    fwds_list();
}

pub fn fwd_toggle(id: SharedString) {
    use crate::ssh::tunnel::State as T;
    let running = TUNNELS.with(|t| t.borrow().iter().find(|x| x.rule.id == id.as_str()).cloned());
    if let Some(t) = running {
        if matches!(t.state(), T::Starting | T::Running) {
            t.stop();
            TUNNELS.with(|v| v.borrow_mut().retain(|x| x.rule.id != id.as_str()));
            fwds_list();
            return;
        }
        TUNNELS.with(|v| v.borrow_mut().retain(|x| x.rule.id != id.as_str()));
    }
    let (rule, host) = {
        let v = vault::get();
        let Some(rule) = v.forwards.iter().find(|f| f.id == id.as_str() && !f.deleted).cloned() else { return };
        let Some(host) = v.host(&rule.host).cloned() else {
            toast(tx("السيرفر تبع هالنفق انمسح."), true);
            return;
        };
        (rule, host)
    };
    let changed: crate::ssh::tunnel::Changed = Arc::new(|| {
        let _ = slint::invoke_from_event_loop(fwds_list);
    });
    let t = crate::ssh::tunnel::start(rule, host, on_event(), changed);
    TUNNELS.with(|v| v.borrow_mut().push(t));
    fwds_list();
}

pub fn fwd_delete(id: SharedString) {
    let Some(f) = vault::get().forwards.iter().find(|f| f.id == id.as_str() && !f.deleted).cloned() else { return };
    modal(
        ModalSpec {
            title: tx("نمسح هالنفق؟").to_string(),
            body: crate::ssh::tunnel::describe(&f),
            note: String::new(),
            list: vec![],
            ok: tx("امسحه").to_string(),
            danger: true,
        },
        Pending::SshForget("fwd".into(), f.id),
    );
}

// ------------------------------------------------------------------ snippets

thread_local! {
    static SNIP_EDIT: RefCell<String> = const { RefCell::new(String::new()) };
}

fn snips_list() {
    let Some(w) = ui() else { return };
    let v = vault::get();
    let items: Vec<SshSnip> = v
        .snippets
        .iter()
        .filter(|s| !s.deleted)
        .map(|s| {
            let lines: Vec<&str> = s.script.lines().filter(|l| !l.trim().is_empty()).collect();
            let preview = match lines.len() {
                0 => String::new(),
                1 => lines[0].to_string(),
                n => format!("{}  (+{})", lines[0], n - 1),
            };
            SshSnip { id: ss(&s.id), label: ss(&s.label), preview: ss(preview) }
        })
        .collect();
    w.global::<S>().set_ssh_snips(vm(items));
}

fn snip_editor(sn: &vault::Snippet, title: String) {
    let Some(w) = ui() else { return };
    let s = w.global::<S>();
    s.set_sd_title(ss(title));
    s.set_sd_label(ss(&sn.label));
    s.set_sd_script(ss(&sn.script));
    s.set_sd_error(ss(""));
    s.set_sd_open(true);
    SNIP_EDIT.with(|e| *e.borrow_mut() = sn.id.clone());
}

pub fn snip_new() {
    snip_editor(&vault::Snippet::default(), tx("أمر جديد").into());
}

pub fn snip_edit(id: SharedString) {
    let sn = vault::get().snippets.iter().find(|s| s.id == id.as_str() && !s.deleted).cloned();
    if let Some(sn) = sn {
        snip_editor(&sn, tr!("تعديل «{}»", iso(&sn.label)));
    }
}

pub fn snip_cancel() {
    if let Some(w) = ui() {
        w.global::<S>().set_sd_open(false);
    }
}

pub fn snip_save() {
    let Some(w) = ui() else { return };
    let s = w.global::<S>();
    let script = s.get_sd_script().to_string();
    if script.trim().is_empty() {
        return s.set_sd_error(ss(tx("اكتب الأمر.")));
    }
    let id = SNIP_EDIT.with(|e| e.borrow().clone());
    let mut v = vault::get();
    let mut sn = v.snippets.iter().find(|x| x.id == id).cloned().unwrap_or_default();
    let label = s.get_sd_label().trim().to_string();
    sn.label = if label.is_empty() { script.lines().next().unwrap_or("").chars().take(40).collect() } else { label };
    sn.script = script;
    v.put_snippet(sn);
    saved(&v);
    drop(v);
    snip_cancel();
    snips_list();
}

pub fn snip_delete(id: SharedString) {
    let Some(sn) = vault::get().snippets.iter().find(|s| s.id == id.as_str() && !s.deleted).cloned() else { return };
    modal(
        ModalSpec {
            title: tr!("نمسح «{}»؟", iso(&sn.label)),
            body: tx("بينمسح الأمر المحفوظ بس، وما بيتغيّر شي على أي سيرفر.").to_string(),
            note: String::new(),
            list: vec![],
            ok: tx("امسحه").to_string(),
            danger: true,
        },
        Pending::SshForget("snip".into(), sn.id),
    );
}

/// Runs a saved command in the active terminal (and in every open one with `all`).
pub fn snip_run(id: SharedString, all: bool) {
    let Some(sn) = vault::get().snippets.iter().find(|s| s.id == id.as_str() && !s.deleted).cloned() else { return };
    let mut cmd = sn.script.replace("\r\n", "\n").replace('\n', "\r");
    if !cmd.ends_with('\r') {
        cmd.push('\r');
    }
    let targets: Vec<Arc<Session>> = if all {
        SESS.with(|v| v.borrow().clone()).into_iter().chain(SPLIT.with(|v| v.borrow().values().cloned().collect::<Vec<_>>())).collect()
    } else {
        target().into_iter().collect()
    };
    let mut n = 0;
    for s in targets.iter().filter(|s| s.status() == Status::Connected) {
        s.screen.lock().unwrap().scroll_to_bottom();
        s.send(cmd.clone().into_bytes());
        n += 1;
    }
    if all {
        toast(tr!("انبعت الأمر لـ {} جلسة", n), false);
    }
}

/// The modal's yes for a deletion in the SSH section.
pub fn forget_now(kind: &str, id: &str) {
    close_modal();
    let mut v = vault::get();
    match kind {
        "key" => {
            vault::forget!(v.keys, id);
            for h in v.hosts.iter_mut().filter(|h| h.key == id) {
                h.key.clear();
                h.updated = vault::now();
            }
        }
        "fwd" => {
            TUNNELS.with(|t| {
                t.borrow_mut().retain(|x| {
                    if x.rule.id == id {
                        x.stop();
                    }
                    x.rule.id != id
                })
            });
            vault::forget!(v.forwards, id);
        }
        "snip" => vault::forget!(v.snippets, id),
        "rdir" | "rfile" => {
            drop(v);
            return fl_delete_now(kind == "rdir", id.to_string());
        }
        _ => {}
    }
    saved(&v);
    drop(v);
    keys_list();
    fwds_list();
    snips_list();
}

// ------------------------------------------------------------------ sync

thread_local! {
    static SYNC_TIMER: Timer = Timer::default();
    static SYNC_EVERY: Timer = Timer::default();
}
static SYNCING: AtomicBool = AtomicBool::new(false);

fn sync_view() {
    let Some(w) = ui() else { return };
    let v = vault::get();
    let on = crate::ssh::sync::secret(&v).is_some();
    let last = v.sync["last"].as_i64().unwrap_or(0);
    drop(v);
    let s = w.global::<S>();
    s.set_sync_server(crate::ssh::sync::server().is_some());
    s.set_sync_on(on);
    if on && s.get_sync_status().is_empty() {
        s.set_sync_status(ss(if last == 0 {
            tx("لسا ما تزامن.").to_string()
        } else {
            tr!("آخر مزامنة: {}", fmt_time(last / 1000))
        }));
    }
}

fn fmt_time(secs: i64) -> String {
    let ago = crate::util::now_unix() - secs;
    if ago < 60 {
        tx("هلق").to_string()
    } else if ago < 3600 {
        tr!("من {} دقيقة", ago / 60)
    } else if ago < 86_400 {
        tr!("من {} ساعة", ago / 3600)
    } else {
        tr!("من {} يوم", ago / 86_400)
    }
}

pub fn sync_start() {
    let mut v = vault::get();
    crate::ssh::sync::set_secret(&mut v, Some(crate::ssh::sync::new_secret()));
    vault::save(&v);
    drop(v);
    sync_view();
    sync_now();
}

pub fn sync_join(text: SharedString) {
    let Some(secret) = crate::ssh::sync::parse_code(&text) else {
        toast(tx("هاد مش رمز مزامنة. انسخه كامل من الجهاز الثاني (بيبلّش بـ rattib-sync:)."), true);
        return;
    };
    let mut v = vault::get();
    crate::ssh::sync::set_secret(&mut v, Some(secret));
    vault::save(&v);
    drop(v);
    if let Some(w) = ui() {
        w.global::<S>().set_sync_join_text(ss(""));
    }
    sync_view();
    sync_now();
}

pub fn sync_copy() {
    let code = crate::ssh::sync::secret(&vault::get()).map(|s| crate::ssh::sync::code(&s));
    if let Some(c) = code {
        let _ = crate::platform::set_clipboard(&c);
        toast(tx("رمز المزامنة صار بالحافظة. هاد سر: ما تبعته إلا لأجهزتك"), false);
    }
}

pub fn sync_stop() {
    let mut v = vault::get();
    crate::ssh::sync::set_secret(&mut v, None);
    vault::save(&v);
    drop(v);
    if let Some(w) = ui() {
        w.global::<S>().set_sync_status(ss(""));
    }
    sync_view();
    toast(tx("وقّفنا المزامنة على هالجهاز. بياناتك بتضل هون وعلى أجهزتك الثانية."), false);
}

pub fn sync_now() {
    if SYNCING.swap(true, Relaxed) {
        return;
    }
    if let Some(w) = ui() {
        let s = w.global::<S>();
        s.set_sync_busy(true);
        s.set_sync_status(ss(tx("عم نزامن…")));
    }
    conn::rt().spawn(async {
        let r = crate::ssh::sync::run().await;
        let _ = slint::invoke_from_event_loop(move || {
            SYNCING.store(false, Relaxed);
            if let Some(w) = ui() {
                let s = w.global::<S>();
                s.set_sync_busy(false);
                match &r {
                    Ok(t) => s.set_sync_status(ss(format!("{t} {}", tr!("({})", fmt_time(crate::util::now_unix()))))),
                    Err(e) => s.set_sync_status(ss(e)),
                }
            }
            // what came in shows at once
            hosts();
            keys_list();
            fwds_list();
            snips_list();
        });
    });
}

/// Every ten minutes while Rattib is open (and once shortly after it opens).
pub fn sync_timers() {
    SYNC_EVERY.with(|t| {
        t.start(TimerMode::Repeated, Duration::from_secs(600), || {
            if crate::ssh::sync::secret(&vault::get()).is_some() && crate::ssh::sync::server().is_some() {
                sync_now();
            }
        })
    });
    SYNC_TIMER.with(|t| {
        t.start(TimerMode::SingleShot, Duration::from_secs(20), || {
            if crate::ssh::sync::secret(&vault::get()).is_some() && crate::ssh::sync::server().is_some() {
                sync_now();
            }
        })
    });
}

// ------------------------------------------------------------------ files (SFTP)

use crate::ssh::files::{self, Entry};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::Mutex;

pub struct Files {
    id: u64,
    host: Host,
    remote: Mutex<Option<Arc<files::Remote>>>,
    /// 0 connecting, 1 ready, 2 failed
    state: Mutex<i32>,
    status: Mutex<String>,
    rdir: Mutex<String>,
    ldir: Mutex<PathBuf>,
    rlist: Mutex<Vec<Entry>>,
    llist: Mutex<Vec<Entry>>,
    rsel: Mutex<i32>,
    lsel: Mutex<i32>,
    busy: AtomicBool,
    done: AtomicU64,
    total: AtomicU64,
    cancel: AtomicBool,
}

thread_local! {
    static FILES: RefCell<Vec<Arc<Files>>> = const { RefCell::new(Vec::new()) };
}

fn files_tab() -> Option<Arc<Files>> {
    let id = ACTIVE.with(|a| a.get());
    FILES.with(|v| v.borrow().iter().find(|f| f.id == id).cloned())
}

fn refresh_later() {
    let _ = slint::invoke_from_event_loop(|| {
        files_ui();
        tabs();
    });
}

/// A files tab for a saved server (its own connection)…
pub fn files_open(id: SharedString) {
    let h = vault::get().host(&id).cloned();
    if let Some(h) = h {
        files_start(h, None);
    }
}

/// …or for the terminal in front (same connection: no second sign-in).
pub fn files_here() {
    let Some(s) = target() else { return };
    let handle = s.handle.lock().unwrap().clone();
    if handle.is_none() {
        toast(tx("الجلسة مش متصلة."), true);
        return;
    }
    files_start(s.host.clone(), handle);
}

fn files_start(host: Host, handle: Option<Arc<russh::client::Handle<conn::Client>>>) {
    let home = vault::home().unwrap_or_else(|| PathBuf::from("/"));
    let f = Arc::new(Files {
        id: conn::next_id(),
        host: host.clone(),
        remote: Mutex::new(None),
        state: Mutex::new(0),
        status: Mutex::new(tr!("عم نتصل بـ {}…", host.target())),
        rdir: Mutex::new(String::new()),
        llist: Mutex::new(files::local_list(&home).unwrap_or_default()),
        ldir: Mutex::new(home),
        rlist: Mutex::new(Vec::new()),
        rsel: Mutex::new(-1),
        lsel: Mutex::new(-1),
        busy: AtomicBool::new(false),
        done: AtomicU64::new(0),
        total: AtomicU64::new(0),
        cancel: AtomicBool::new(false),
    });
    FILES.with(|v| v.borrow_mut().push(f.clone()));
    ACTIVE.with(|a| a.set(f.id));
    tabs();
    files_ui();
    let ui = on_event();
    conn::rt().spawn(async move {
        let r = async {
            let handle = match handle {
                Some(h) => h,
                None => Arc::new(conn::connect(&host, &ui, &|_| {}).await?.0),
            };
            let remote = Arc::new(files::open(handle).await?);
            let home = remote.home().await;
            let list = remote.list(&home).await?;
            Ok::<_, String>((remote, home, list))
        }
        .await;
        match r {
            Ok((remote, home, list)) => {
                *f.remote.lock().unwrap() = Some(remote);
                *f.rdir.lock().unwrap() = home;
                *f.rlist.lock().unwrap() = list;
                *f.state.lock().unwrap() = 1;
                *f.status.lock().unwrap() = tr!("متصل بـ {} · مشفّر", host.target());
            }
            Err(e) => {
                *f.state.lock().unwrap() = 2;
                *f.status.lock().unwrap() = e;
            }
        }
        refresh_later();
    });
}

fn ymd(secs: i64) -> String {
    if secs <= 0 {
        return String::new();
    }
    // days → civil date (UTC), Howard Hinnant's algorithm
    let z = secs.div_euclid(86_400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}-{m:02}-{d:02}")
}

fn rows(list: &[Entry]) -> Vec<SshFile> {
    list.iter().map(|e| SshFile { name: ss(&e.name), dir: e.dir, size: ss(if e.dir { String::new() } else { fmt_size(e.size) }), date: ss(ymd(e.mtime)) }).collect()
}

fn files_ui() {
    let Some(w) = ui() else { return };
    let Some(f) = files_tab() else { return };
    let s = w.global::<S>();
    s.set_fl_title(ss(f.host.title()));
    s.set_fl_rpath(ss(f.rdir.lock().unwrap().clone()));
    s.set_fl_lpath(ss(f.ldir.lock().unwrap().to_string_lossy()));
    s.set_fl_r(vm(rows(&f.rlist.lock().unwrap())));
    s.set_fl_l(vm(rows(&f.llist.lock().unwrap())));
    s.set_fl_rsel(*f.rsel.lock().unwrap());
    s.set_fl_lsel(*f.lsel.lock().unwrap());
    s.set_fl_ready(*f.state.lock().unwrap() == 1);
    let busy = f.busy.load(Relaxed);
    s.set_fl_busy(busy);
    let (d, t) = (f.done.load(Relaxed), f.total.load(Relaxed));
    s.set_fl_pct(if busy && t > 0 { (d as f32 / t as f32).min(1.0) } else { 0.0 });
    s.set_fl_status(ss(f.status.lock().unwrap().clone()));
}

pub fn fl_pick(side: i32, i: i32) {
    let Some(f) = files_tab() else { return };
    *(if side == 0 { &f.lsel } else { &f.rsel }).lock().unwrap() = i;
    files_ui();
}

/// Lists a folder again (remote: in the background).
fn reload(f: &Arc<Files>, side: i32) {
    if side == 0 {
        let dir = f.ldir.lock().unwrap().clone();
        match files::local_list(&dir) {
            Ok(l) => *f.llist.lock().unwrap() = l,
            Err(e) => *f.status.lock().unwrap() = e,
        }
        *f.lsel.lock().unwrap() = -1;
        files_ui();
        return;
    }
    let Some(remote) = f.remote.lock().unwrap().clone() else { return };
    let f = f.clone();
    conn::rt().spawn(async move {
        let dir = f.rdir.lock().unwrap().clone();
        match remote.list(&dir).await {
            Ok(l) => {
                *f.rlist.lock().unwrap() = l;
                *f.rsel.lock().unwrap() = -1;
            }
            Err(e) => *f.status.lock().unwrap() = e,
        }
        refresh_later();
    });
}

pub fn fl_enter(side: i32, i: i32) {
    let Some(f) = files_tab() else { return };
    if side == 0 {
        let e = f.llist.lock().unwrap().get(i as usize).cloned();
        if let Some(e) = e.filter(|e| e.dir) {
            let d = f.ldir.lock().unwrap().join(&e.name);
            *f.ldir.lock().unwrap() = d;
            reload(&f, 0);
        }
    } else {
        let e = f.rlist.lock().unwrap().get(i as usize).cloned();
        if let Some(e) = e {
            let path = files::join(&f.rdir.lock().unwrap(), &e.name);
            if e.dir {
                *f.rdir.lock().unwrap() = path;
                reload(&f, 1);
            } else {
                text_open(&f, path);
            }
        }
    }
}

pub fn fl_up(side: i32) {
    let Some(f) = files_tab() else { return };
    if side == 0 {
        let p = f.ldir.lock().unwrap().parent().map(|p| p.to_path_buf());
        if let Some(p) = p {
            *f.ldir.lock().unwrap() = p;
        }
    } else {
        let p = files::parent(&f.rdir.lock().unwrap());
        *f.rdir.lock().unwrap() = p;
    }
    reload(&f, side);
}

pub fn fl_refresh() {
    let Some(f) = files_tab() else { return };
    reload(&f, 0);
    reload(&f, 1);
}

/// Copies in the background with a progress bar; `up`: here → server.
fn transfer(up: bool) {
    let Some(f) = files_tab() else { return };
    let Some(remote) = f.remote.lock().unwrap().clone() else { return };
    if f.busy.swap(true, Relaxed) {
        return;
    }
    let pick = if up { *f.lsel.lock().unwrap() } else { *f.rsel.lock().unwrap() };
    let entry = if up { f.llist.lock().unwrap().get(pick as usize).cloned() } else { f.rlist.lock().unwrap().get(pick as usize).cloned() };
    let Some(e) = entry else {
        f.busy.store(false, Relaxed);
        return;
    };
    f.cancel.store(false, Relaxed);
    f.done.store(0, Relaxed);
    f.total.store(0, Relaxed);
    *f.status.lock().unwrap() = if up { tr!("عم نرفع «{}»…", iso(&e.name)) } else { tr!("عم ننزّل «{}»…", iso(&e.name)) };
    files_ui();
    // the bar moves a few times a second
    let tick = Timer::default();
    tick.start(TimerMode::Repeated, Duration::from_millis(250), files_ui);
    let fid = f.id;
    TICKS.with(|t| t.borrow_mut().insert(fid, tick));
    let f2 = f.clone();
    conn::rt().spawn(async move {
        let f = f2;
        let rdir = f.rdir.lock().unwrap().clone();
        let ldir = f.ldir.lock().unwrap().clone();
        let progress = |n: u64, _: &str| {
            f.done.fetch_add(n, Relaxed);
        };
        let r = if up {
            let src = ldir.join(&e.name);
            f.total.store(files::local_size(&src).max(1), Relaxed);
            remote.upload(&src, &rdir, &progress, &f.cancel).await
        } else {
            let src = files::join(&rdir, &e.name);
            f.total.store(remote.size(&src, e.dir).await.max(1), Relaxed);
            remote.download(&src, e.dir, &ldir, &progress, &f.cancel).await
        };
        *f.status.lock().unwrap() = match r {
            Ok(()) => {
                if up {
                    tr!("انرفع «{}»", iso(&e.name))
                } else {
                    tr!("نزل «{}»", iso(&e.name))
                }
            }
            Err(x) if x == "cancelled" => tx("وقّفنا النسخ.").into(),
            Err(x) => tr!("ما زبط النسخ: {}", x),
        };
        f.busy.store(false, Relaxed);
        let _ = slint::invoke_from_event_loop(move || {
            TICKS.with(|t| t.borrow_mut().remove(&fid));
            if let Some(f) = FILES.with(|v| v.borrow().iter().find(|x| x.id == fid).cloned()) {
                reload(&f, if up { 1 } else { 0 });
            }
            files_ui();
        });
    });
}

thread_local! {
    static TICKS: RefCell<HashMap<u64, Timer>> = RefCell::new(HashMap::new());
}

pub fn fl_upload() {
    transfer(true);
}

pub fn fl_download() {
    transfer(false);
}

pub fn fl_cancel() {
    if let Some(f) = files_tab() {
        f.cancel.store(true, Relaxed);
    }
}

pub fn fl_mkdir() {
    let Some(f) = files_tab() else { return };
    prompt(tx("مجلد جديد عالسيرفر").into(), tx("اسم المجلد").into(), String::new(), move |name| {
        let name = name.trim().to_string();
        if name.is_empty() || name.contains('/') {
            return;
        }
        let Some(remote) = f.remote.lock().unwrap().clone() else { return };
        let path = files::join(&f.rdir.lock().unwrap(), &name);
        let f2 = f.clone();
        conn::rt().spawn(async move {
            if let Err(e) = remote.mkdir(&path).await {
                *f2.status.lock().unwrap() = e;
            }
            let _ = slint::invoke_from_event_loop(move || reload(&f2, 1));
        });
    });
}

/// "Open" in the menu: what is picked on the server.
pub fn fl_open() {
    if let Some(f) = files_tab() {
        let i = *f.rsel.lock().unwrap();
        fl_enter(1, i);
    }
}

/// A new empty file on the server, opened right away to write in it.
pub fn fl_new_file() {
    let Some(f) = files_tab() else { return };
    prompt(tx("ملف جديد عالسيرفر").into(), tx("اسم الملف").into(), String::new(), move |name| {
        let name = name.trim().to_string();
        if name.is_empty() || name.contains('/') {
            return;
        }
        let Some(remote) = f.remote.lock().unwrap().clone() else { return };
        let path = files::join(&f.rdir.lock().unwrap(), &name);
        conn::rt().spawn(async move {
            let r = remote.new_file(&path).await;
            let _ = slint::invoke_from_event_loop(move || match r {
                Ok(()) => {
                    reload(&f, 1);
                    text_open(&f, path);
                }
                Err(e) => toast(tr!("ما انعمل الملف: {}", e), true),
            });
        });
    });
}

pub fn fl_rename() {
    let Some(f) = files_tab() else { return };
    let i = *f.rsel.lock().unwrap();
    let Some(e) = f.rlist.lock().unwrap().get(i as usize).cloned() else { return };
    prompt(tr!("تغيير اسم «{}»", iso(&e.name)), tx("الاسم الجديد").into(), e.name.clone(), move |name| {
        let name = name.trim().to_string();
        if name.is_empty() || name.contains('/') || name == e.name {
            return;
        }
        let Some(remote) = f.remote.lock().unwrap().clone() else { return };
        let dir = f.rdir.lock().unwrap().clone();
        let f2 = f.clone();
        conn::rt().spawn(async move {
            if let Err(x) = remote.rename(&files::join(&dir, &e.name), &files::join(&dir, &name)).await {
                *f2.status.lock().unwrap() = x;
            }
            let _ = slint::invoke_from_event_loop(move || reload(&f2, 1));
        });
    });
}

pub fn fl_delete() {
    let Some(f) = files_tab() else { return };
    let i = *f.rsel.lock().unwrap();
    let Some(e) = f.rlist.lock().unwrap().get(i as usize).cloned() else { return };
    let path = files::join(&f.rdir.lock().unwrap(), &e.name);
    modal(
        ModalSpec {
            title: tr!("نمسح «{}» من السيرفر؟", iso(&e.name)),
            body: if e.dir { tx("المجلد بينمسح مع كل اللي جوّاه.").to_string() } else { String::new() },
            note: String::new(),
            list: vec![format!("\u{2066}{path}\u{2069}")],
            ok: tx("امسح من السيرفر").to_string(),
            danger: true,
        },
        Pending::SshForget(if e.dir { "rdir".into() } else { "rfile".into() }, path),
    );
    // (there is no recycle bin on the server)
    modal_loss(iso(&e.name));
}

// ------------------------------------------------------------------ a text file of the server, to read and change

struct Doc {
    tab: Arc<Files>,
    path: String,
    /// as it was read, with \n line ends
    text: String,
    /// its lines end in \r\n, and will again when it is saved
    crlf: bool,
    stamp: files::Stamp,
    /// the changes that "close" already warned about
    warned: Option<String>,
}

thread_local! {
    static DOC: RefCell<Option<Doc>> = const { RefCell::new(None) };
}

/// Do all its lines end in \r\n? (Mixed ones are left exactly as they are.)
fn all_crlf(text: &str) -> bool {
    let n = text.matches("\r\n").count();
    n > 0 && n == text.matches('\n').count()
}

fn text_open(f: &Arc<Files>, path: String) {
    let Some(remote) = f.remote.lock().unwrap().clone() else { return };
    let name = path.rsplit('/').next().unwrap_or("").to_string();
    let before = std::mem::replace(&mut *f.status.lock().unwrap(), tr!("عم نفتح «{}»…", iso(&name)));
    files_ui();
    let f = f.clone();
    conn::rt().spawn(async move {
        let r = remote.open_text(&path).await;
        let _ = slint::invoke_from_event_loop(move || {
            *f.status.lock().unwrap() = before;
            match r {
                Ok(files::Opened::Text(text, stamp)) => text_show(f, path, text, stamp),
                Ok(files::Opened::Dir) => {
                    *f.rdir.lock().unwrap() = path;
                    reload(&f, 1);
                }
                Ok(files::Opened::Other) => toast(tr!("«{}» مش ملف نصّي، أو أكبر من {}. نزّله لهالجهاز وافتحه من هناك.", iso(&name), fmt_size(files::MAX_TEXT)), true),
                Err(e) => toast(tr!("ما انفتح «{}»: {}", iso(&name), e), true),
            }
            files_ui();
        });
    });
}

fn text_show(tab: Arc<Files>, path: String, text: String, stamp: files::Stamp) {
    let Some(w) = ui() else { return };
    // (two quick double clicks: the first one is open, and maybe being written in)
    if DOC.with(|d| d.borrow().is_some()) {
        return;
    }
    let crlf = all_crlf(&text);
    let text = if crlf { text.replace("\r\n", "\n") } else { text };
    let s = w.global::<S>();
    s.set_fe_title(ss(format!("{}  \u{2066}{path}\u{2069}", iso(&tab.host.title()))));
    s.set_fe_text(ss(&text));
    s.set_fe_error(ss(""));
    s.set_fe_busy(false);
    s.set_fe_open(true);
    DOC.with(|d| *d.borrow_mut() = Some(Doc { tab, path, text, crlf, stamp, warned: None }));
}

fn text_close() {
    DOC.with(|d| *d.borrow_mut() = None);
    if let Some(w) = ui() {
        let s = w.global::<S>();
        s.set_fe_open(false);
        s.set_fe_text(ss(""));
    }
}

/// Close; changes that were not saved need a second press.
pub fn fe_cancel() {
    let Some(w) = ui() else { return };
    let s = w.global::<S>();
    if s.get_fe_busy() {
        return;
    }
    let text = s.get_fe_text().to_string();
    let stay = DOC.with(|d| {
        d.borrow_mut().as_mut().is_some_and(|d| {
            let stay = text != d.text && d.warned.as_ref() != Some(&text);
            d.warned = Some(text);
            stay
        })
    });
    if stay {
        s.set_fe_error(ss(tx("في تغييرات ما انحفظت. اكبس «سكّر» كمان مرة لتتركها.")));
    } else {
        text_close();
    }
}

pub fn fe_save() {
    let Some(w) = ui() else { return };
    let s = w.global::<S>();
    if s.get_fe_busy() {
        return;
    }
    let text = s.get_fe_text().to_string();
    let job = DOC.with(|d| {
        d.borrow().as_ref().filter(|d| d.text != text).map(|d| {
            let out = if d.crlf { text.replace("\r\n", "\n").replace('\n', "\r\n") } else { text.clone() };
            (d.tab.clone(), d.path.clone(), out, d.stamp)
        })
    });
    // nothing changed: nothing to write
    let Some((f, path, out, stamp)) = job else { return text_close() };
    let Some(remote) = f.remote.lock().unwrap().clone() else { return };
    s.set_fe_busy(true);
    s.set_fe_error(ss(""));
    conn::rt().spawn(async move {
        let r = remote.save_text(&path, &out, stamp).await;
        let _ = slint::invoke_from_event_loop(move || {
            let Some(w) = ui() else { return };
            let s = w.global::<S>();
            s.set_fe_busy(false);
            match r {
                Ok(None) => {
                    text_close();
                    toast(tx("انحفظ عالسيرفر ✓"), false);
                    reload(&f, 1);
                }
                Ok(Some(now)) => {
                    DOC.with(|d| {
                        if let Some(d) = d.borrow_mut().as_mut() {
                            d.stamp = now;
                        }
                    });
                    s.set_fe_error(ss(tx("الملف تغيّر عالسيرفر من وقت ما فتحته، وما كتبنا شي. اكبس «احفظ» كمان مرة إذا بدك تكتب فوقه.")));
                }
                // (the text stays in the box: try again, or copy it)
                Err(e) => s.set_fe_error(ss(tr!("ما انحفظ: {}", e))),
            }
        });
    });
}

/// The modal's yes for deleting on the server.
pub fn fl_delete_now(dir: bool, path: String) {
    close_modal();
    let Some(f) = files_tab() else { return };
    let Some(remote) = f.remote.lock().unwrap().clone() else { return };
    *f.status.lock().unwrap() = tr!("عم نمسح «{}»…", iso(path.rsplit('/').next().unwrap_or("")));
    files_ui();
    conn::rt().spawn(async move {
        let r = remote.remove(&path, dir).await;
        *f.status.lock().unwrap() = match r {
            Ok(()) => tx("انمسح.").into(),
            Err(e) => tr!("ما انمسح: {}", e),
        };
        let _ = slint::invoke_from_event_loop(move || reload(&f, 1));
    });
}
