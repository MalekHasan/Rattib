//! The security check's tab: what is going to happen on the server, how far it is, and the
//! report with what to do about it.

use super::*;
use crate::ssh::guard::{self, export, text, As, Conn, Finding, How, Report, Server, Severity, Step, Sudo};
use std::collections::HashSet;

pub struct Guard {
    pub id: u64,
    pub host: Host,
    now: Mutex<Now>,
    cancel: AtomicBool,
}

#[derive(Default)]
struct Now {
    /// 0 looking at the server, 1 ready to start, 2 running, 3 the report, 4 it did not work
    at: i32,
    conn: Option<Conn>,
    server: Server,
    doing: String,
    step: String,
    pct: f32,
    note: String,
    report: Option<Arc<Report>>,
    // what is shown of the report: which kind, which area (0 = all), and the checks that are opened
    kind: Kind,
    area: usize,
    open: HashSet<String>,
}

#[derive(Clone, Copy, Default, PartialEq)]
enum Kind {
    #[default]
    Plan,
    InPlace,
    Lists,
    Unchecked,
}

const KINDS: [(Kind, &str); 4] = [(Kind::Plan, "plan"), (Kind::InPlace, "pass"), (Kind::Lists, "info"), (Kind::Unchecked, "skip")];

fn kind_of(f: &Finding) -> Kind {
    match f.status {
        guard::Status::Fail | guard::Status::Warn => Kind::Plan,
        guard::Status::Pass => Kind::InPlace,
        guard::Status::Info => Kind::Lists,
        guard::Status::Skip | guard::Status::Error => Kind::Unchecked,
    }
}

thread_local! {
    static GUARDS: RefCell<Vec<Arc<Guard>>> = const { RefCell::new(Vec::new()) };
}

/// The check in the tab in front.
fn front() -> Option<Arc<Guard>> {
    let id = ACTIVE.with(|a| a.get());
    GUARDS.with(|v| v.borrow().iter().find(|g| g.id == id).cloned())
}

pub fn is(id: u64) -> bool {
    GUARDS.with(|v| v.borrow().iter().any(|g| g.id == id))
}

pub fn tabs_into(list: &mut Vec<SshTab>) {
    GUARDS.with(|v| {
        for g in v.borrow().iter() {
            let state = match g.now.lock().unwrap().at {
                0 | 2 => 0,
                4 => 2,
                _ => 1,
            };
            list.push(SshTab { id: g.id as i32, title: ss(tr!("فحص {}", g.host.title())), state });
        }
    });
}

/// Its tab is closed: a check that runs stops, and its folder goes from the server.
pub fn close(id: u64) -> bool {
    let gone = GUARDS.with(|v| {
        let mut v = v.borrow_mut();
        let i = v.iter().position(|g| g.id == id)?;
        Some(v.remove(i))
    });
    if let Some(g) = &gone {
        g.cancel.store(true, Relaxed);
    }
    gone.is_some()
}

fn later() {
    let _ = slint::invoke_from_event_loop(|| {
        refresh();
        tabs();
    });
}

impl Guard {
    fn set(&self, f: impl FnOnce(&mut Now)) {
        f(&mut self.now.lock().unwrap());
        later();
    }
    fn fail(&self, why: String) {
        self.set(|n| {
            n.at = 4;
            n.note = why;
        });
    }
}

// ------------------------------------------------------------------ the way in

/// A saved server (its own connection)…
pub fn open(id: SharedString) {
    let h = vault::get().host(&id).cloned();
    if let Some(h) = h {
        begin(h, None);
    }
}

/// …or the one of the terminal in front (same connection: no second sign-in).
pub fn here() {
    let Some(s) = target() else { return };
    let conn = s.handle.lock().unwrap().clone();
    if conn.is_none() {
        toast(tx("الجلسة مش متصلة."), true);
        return;
    }
    begin(s.host.clone(), conn);
}

fn begin(host: Host, conn: Option<Conn>) {
    let g = Arc::new(Guard { id: conn::next_id(), host, now: Mutex::new(Now { conn, ..Default::default() }), cancel: AtomicBool::new(false) });
    GUARDS.with(|v| v.borrow_mut().push(g.clone()));
    ACTIVE.with(|a| a.set(g.id));
    look(g);
}

/// Connects if there is no connection (any more), and sees what kind of server it is.
fn look(g: Arc<Guard>) {
    let old = {
        let mut n = g.now.lock().unwrap();
        n.at = 0;
        n.doing = tr!("عم نتطلّع على {}…", g.host.target());
        n.conn.take().filter(|c| !c.is_closed())
    };
    tabs();
    refresh();
    let ui = on_event();
    conn::rt().spawn(async move {
        let r = async {
            let c = match old {
                Some(c) => c,
                None => Arc::new(conn::connect(&g.host, &ui, &|_| {}).await?.0),
            };
            let s = guard::look(&c).await?;
            Ok::<_, String>((c, s))
        }
        .await;
        match r {
            Ok((c, s)) => g.set(|n| {
                n.at = 1;
                n.conn = Some(c);
                n.server = s;
            }),
            Err(e) => g.fail(e),
        }
    });
}

/// Back to the start page (after a report, or when it did not work).
pub fn again() {
    if let Some(g) = front() {
        look(g);
    }
}

pub fn stop() {
    if let Some(g) = front() {
        g.cancel.store(true, Relaxed);
        g.set(|n| n.doing = tx("عم نوقّف الفحص وننظّف السيرفر…").into());
    }
}

// ------------------------------------------------------------------ the check

/// Who ServerGuard will run as: asks for sudo's password where it takes one.
async fn rights(g: &Guard, c: &Conn, s: &Server, ui: &conn::Ui) -> Result<As, String> {
    let no = |why: String| {
        let _ = slint::invoke_from_event_loop(move || toast(tr!("\u{2066}sudo\u{2069} مش مسموح لهالمستخدم، فكمّلنا بدونه. {}", why), true));
        Ok(As::Me)
    };
    match guard::sudo(c, None).await? {
        Sudo::Yes => return Ok(As::Sudo),
        Sudo::No(why) => return no(why),
        Sudo::Password => {}
    }
    // the remembered sign-in password first: it is nearly always the same one
    let saved = vault::get().host(&g.host.id).and_then(|h| vault::unseal(&h.secret));
    if let Some(p) = saved {
        match guard::sudo(c, Some(&p)).await? {
            Sudo::Yes => return Ok(As::Password(p)),
            Sudo::No(why) => return no(why),
            Sudo::Password => {}
        }
    }
    let user = if g.host.user.is_empty() { s.user.clone() } else { g.host.user.clone() };
    for i in 0..3 {
        let prompt = if i == 0 { tr!("كلمة سر \u{2066}{}\u{2069} لـ sudo", user) } else { tx("كلمة السر غلط، جرّب كمان مرة").into() };
        let title = tr!("صلاحيات المسؤول على «{}»", g.host.title());
        let Some((p, _)) = conn::ask(ui, title, prompt, false, false).await else { return Err("cancelled".into()) };
        match guard::sudo(c, Some(&p)).await? {
            Sudo::Yes => return Ok(As::Password(p)),
            Sudo::No(why) => return no(why),
            Sudo::Password => {}
        }
    }
    Err(tx("\u{2066}sudo\u{2069} ما قبل كلمة السر. جرّب كمان مرة، أو شيل علامة sudo وافحص بدونها.").into())
}

pub fn start() {
    let (Some(g), Some(w)) = (front(), ui()) else { return };
    let (want, deep) = {
        let s = w.global::<S>();
        (s.get_gd_sudo(), s.get_gd_deep())
    };
    let (c, s) = {
        let mut n = g.now.lock().unwrap();
        let Some(c) = n.conn.clone().filter(|_| n.at == 1) else { return };
        n.at = 2;
        n.pct = 0.0;
        n.doing = tr!("عم نفحص «{}»…", g.host.title());
        n.step = tx("عم نجهّز السيرفر…").into();
        (c, n.server.clone())
    };
    g.cancel.store(false, Relaxed);
    tabs();
    refresh();
    let ui = on_event();
    conn::rt().spawn(async move {
        let r = async {
            let who = if want && s.sudo && !s.root { rights(&g, &c, &s, &ui).await? } else { As::Me };
            guard::run(&c, &s, &How { who, deep }, &|p| g.set(|n| (n.pct, n.step) = shown(&p)), &g.cancel).await
        }
        .await;
        match r {
            Ok(r) => g.set(|n| {
                n.at = 3;
                (n.kind, n.area) = (Kind::Plan, 0);
                // the first one is opened: that shows what is inside them all
                n.open = r.plan().first().map(|f| f.id.clone()).into_iter().collect();
                n.report = Some(Arc::new(r));
            }),
            Err(e) if e == "cancelled" => g.set(|n| n.at = 1),
            Err(e) => g.fail(e),
        }
    });
}

/// How full the bar is, and the words under it. (Copying is a small part of the way.)
fn shown(p: &Step) -> (f32, String) {
    const COPY: f32 = 0.1;
    match p {
        Step::Copying(x) => (x * COPY, tx("عم ننسخ برنامج الفحص للسيرفر…").into()),
        Step::Checking(done, total, next) => {
            let x = *done as f32 / (*total).max(1) as f32;
            let n = (done + 1).min(*total);
            (COPY + x * (1.0 - COPY), if next.is_empty() { tx("عم نقرا النتيجة…").into() } else { format!("{}  ·  {}", tr!("{} من {}", n, total), text::line(next)) })
        }
    }
}

// ------------------------------------------------------------------ the window

/// Puts the tab in front on the screen (nothing, when it is no check).
pub fn refresh() {
    let (Some(w), Some(g)) = (ui(), front()) else { return };
    let s = w.global::<S>();
    let n = g.now.lock().unwrap();
    s.set_gd_state(n.at);
    s.set_gd_name(ss(g.host.title()));
    s.set_gd_doing(ss(&n.doing));
    s.set_gd_step(ss(&n.step));
    s.set_gd_pct(n.pct);
    s.set_gd_note(ss(&n.note));
    let sv = &n.server;
    s.set_gd_windows(sv.windows);
    s.set_gd_rights(if sv.root { 2 } else { i32::from(sv.sudo) });
    s.set_gd_what(ss([g.host.target(), sv.name.clone(), sv.arch.clone()].iter().filter(|x| !x.is_empty()).cloned().collect::<Vec<_>>().join("  ·  ")));
    if let Some(r) = n.report.clone().filter(|_| n.at == 3) {
        report(&s, &g, &n, &r);
    }
}

fn sev(s: Severity) -> i32 {
    s as i32
}

fn me(g: &Guard, n: &Now) -> text::Me {
    let port = [n.server.port, g.host.port].into_iter().find(|p| *p != 0).unwrap_or(22);
    text::Me { host: g.host.title(), user: if g.host.user.is_empty() { n.server.user.clone() } else { g.host.user.clone() }, port }
}

fn report(s: &S, g: &Guard, n: &Now, r: &Report) {
    s.set_gd_score((r.summary.score / 100.0) as f32);
    s.set_gd_grade(ss(&r.summary.grade));
    s.set_gd_met(r.summary.met);
    s.set_gd_verdict(ss(text::verdict(r)));
    s.set_gd_meta(ss([r.host.os.pretty_name.clone(), r.host.kernel.clone(), export::when(r)].join("  ·  ")));
    s.set_gd_part(!r.host.run_as_root);
    s.set_gd_counts(vm(vis([Severity::Critical, Severity::High, Severity::Medium, Severity::Low].iter().map(|v| GdCount { n: ss(r.missing(*v).to_string()), text: ss(text::severity(*v)), sev: sev(*v) }).collect())));
    s.set_gd_advice(vm(text::advice(r).into_iter().map(ss).collect()));

    let areas = export::areas(r);
    let mut names = vec![ss(tx("كل المجالات"))];
    names.extend(areas.iter().map(|(a, _)| ss(text::of(a))));
    s.set_gd_area_names(vm(names));
    s.set_gd_area(n.area as i32);
    s.set_gd_areas(vm(areas
        .iter()
        .map(|(a, c)| GdArea { name: ss(text::of(a)), n: ss(if c[0] + c[1] + c[2] == 0 { "—".into() } else { format!("{}/{}", c[0], c[0] + c[1] + c[2]) }), share: export::share(c).unwrap_or(-1.0) })
        .collect()));

    let area = n.area.checked_sub(1).and_then(|i| areas.get(i)).map(|a| a.0);
    let here: Vec<&Finding> = match n.kind {
        Kind::Plan => r.plan(),
        _ => r.findings.iter().collect(),
    }
    .into_iter()
    .filter(|f| area.is_none_or(|a| a == f.category_name))
    .collect();
    let count = |k: Kind| r.findings.iter().filter(|f| kind_of(f) == k && area.is_none_or(|a| a == f.category_name)).count();
    let chip = |(k, id): &(Kind, &str)| {
        let (text, c) = match k {
            Kind::Plan => (tx("خطة العمل"), 0xef4444),
            Kind::InPlace => (tx("مطبّق"), 0x10b981),
            Kind::Lists => (tx("للعلم"), 0x2e90fa),
            Kind::Unchecked => (tx("ما انفحص"), 0x98a2b3),
        };
        RvCat { id: ss(id), text: ss(text), n: ss(count(*k).to_string()), c: rgb(c) }
    };
    s.set_gd_tabs(vm(vis(KINDS.iter().map(chip).collect())));
    s.set_gd_tab(ss(KINDS.iter().find(|k| k.0 == n.kind).map_or("", |k| k.1)));
    let me = me(g, n);
    s.set_gd_rows(vm(here.into_iter().filter(|f| kind_of(f) == n.kind).map(|f| row(r, f, &me, n.open.contains(&f.id))).collect()));
}

fn row(r: &Report, f: &Finding, me: &text::Me, open: bool) -> GdRow {
    GdRow {
        id: ss(&f.id),
        title: ss(text::of(&f.title)),
        sev: sev(f.severity),
        sev_text: ss(text::severity(f.severity)),
        st: match f.status {
            guard::Status::Pass => 0,
            guard::Status::Fail => 1,
            guard::Status::Warn => 2,
            guard::Status::Skip | guard::Status::Error => 3,
            guard::Status::Info => 4,
        },
        // (the other lists say it above themselves)
        st_text: ss(if kind_of(f) == Kind::Plan || f.status == guard::Status::Error { text::status(f.status) } else { "" }),
        why: ss(text::of(&f.rationale)),
        found: vm(f.details.iter().map(|d| ss(text::line(d))).collect()),
        tip: ss(text::tip(r, f, me).unwrap_or_default()),
        // (what is in place needs no fix, even where ServerGuard has one at hand)
        fix: ss(if kind_of(f) == Kind::Plan { f.remediation.as_str() } else { "" }),
        refs: ss(f.references.join("  ·  ")),
        open,
    }
}

pub fn pick_kind(id: SharedString) {
    if let (Some(g), Some(k)) = (front(), KINDS.iter().find(|k| k.1 == id.as_str())) {
        g.now.lock().unwrap().kind = k.0;
        refresh();
    }
}

pub fn pick_area(i: i32) {
    if let Some(g) = front() {
        g.now.lock().unwrap().area = i.max(0) as usize;
        refresh();
    }
}

/// Opens or closes one check (only its row is drawn again: the page stays where it is).
pub fn toggle(i: i32) {
    let (Some(g), Some(w)) = (front(), ui()) else { return };
    let rows = w.global::<S>().get_gd_rows();
    let Some(mut r) = rows.row_data(i.max(0) as usize) else { return };
    r.open = !r.open;
    let mut n = g.now.lock().unwrap();
    if r.open {
        n.open.insert(r.id.to_string());
    } else {
        n.open.remove(r.id.as_str());
    }
    drop(n);
    rows.set_row_data(i.max(0) as usize, r);
}

// ------------------------------------------------------------------ to keep

/// Saves the report as a page for the browser, or the fixes as a script, and opens the page.
pub fn save(script: bool) {
    let Some(g) = front() else { return };
    let (r, me) = {
        let n = g.now.lock().unwrap();
        let Some(r) = n.report.clone() else { return };
        (r, me(&g, &n))
    };
    let title = tx("وين نحفظ التقرير؟");
    bg(
        move |_| {
            let dir = if platform::can_pick() { platform::pick_folder_for(title) } else { Some(platform::inbox_dir()) }?;
            let (kind, ext) = match (script, r.windows()) {
                (false, _) => ("security", "html"),
                (true, false) => ("fix", "sh"),
                (true, true) => ("fix", "ps1"),
            };
            let host: String = me.host.chars().map(|c| if c.is_alphanumeric() || c == '-' || c == '.' { c } else { '_' }).take(60).collect();
            let day = export::when(&r);
            let name = files::free_name(&format!("rattib-{kind}-{host}-{}.{ext}", day.get(..10).unwrap_or("")), |n| dir.join(n).exists());
            let out = if script { export::script(&r) } else { export::html(&r, &me) };
            let _ = std::fs::create_dir_all(&dir);
            let path = dir.join(name);
            Some(platform::write_private(&path, out.as_bytes()).map(|_| path).map_err(|e| e.to_string()))
        },
        move |_, r| match r {
            None => {}
            Some(Err(e)) => toast(tr!("ما انحفظ: {}", e), true),
            Some(Ok(p)) => {
                let at = format!("\u{2066}{}\u{2069}", p.to_string_lossy());
                if script {
                    toast(tr!("انحفظ: {}. كل أمر فيه معطّل بـ #: اقراه، وشيلها عن اللي بدك ينفّذ.", at), false);
                } else {
                    toast(tr!("انحفظ التقرير: {}", at), false);
                    let _ = platform::open_path(&p);
                }
            }
        },
    );
}

/// The tab as it looks with a server at the other end, for the screenshot tool:
/// 1 ready to start, 2 running, 3 the report.
#[cfg(feature = "shots")]
pub fn show(at: i32) {
    let host = Host { label: "web01".into(), addr: "203.0.113.20".into(), port: 22, user: "deploy".into(), ..Default::default() };
    let mut server = Server::default();
    (server.name, server.arch, server.user, server.sudo, server.port) = ("Ubuntu 24.04.1 LTS".into(), "x86_64".into(), "deploy".into(), true, 22);
    let r = Report::sample();
    let (pct, step) = shown(&Step::Checking(49, 130, "No world-writable files".into()));
    let now = Now { at, server, doing: tr!("عم نفحص «{}»…", host.title()), step, pct, open: r.plan().first().map(|f| f.id.clone()).into_iter().collect(), report: Some(Arc::new(r)), ..Default::default() };
    GUARDS.with(|v| *v.borrow_mut() = vec![Arc::new(Guard { id: 9, host, now: Mutex::new(now), cancel: AtomicBool::new(false) })]);
    ACTIVE.with(|a| a.set(9));
    tabs();
    refresh();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_bar_only_goes_forward() {
        let steps = [Step::Copying(0.0), Step::Copying(0.5), Step::Copying(1.0), Step::Checking(0, 130, "a".into()), Step::Checking(64, 130, "b".into()), Step::Checking(130, 130, String::new())];
        let at: Vec<f32> = steps.iter().map(|s| shown(s).0).collect();
        assert!(at.windows(2).all(|w| w[0] <= w[1]) && at[0] == 0.0 && (at[5] - 1.0).abs() < 1e-6, "{at:?}");
        assert!(shown(&steps[4]).1.starts_with("65 من 130"));
        // (a server that says nonsense)
        assert!(shown(&Step::Checking(0, 0, "x".into())).0.is_finite());
    }
}
