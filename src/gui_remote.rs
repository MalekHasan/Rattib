//! «التحكم عن بعد»: share this computer (ID + one-time password + approval)
//! or control another one. Networking lives in `crate::remote`.

use super::*;
use crate::remote::{self, agent, proto::Input, proto::Reason, ClientEvent, Event, Fail, KeyMap, XState};
use std::cell::Cell;

thread_local! {
    static PASS: RefCell<String> = const { RefCell::new(String::new()) };
    static ID: RefCell<String> = const { RefCell::new(String::new()) };
    static KEYS: RefCell<HashSet<u16>> = RefCell::new(HashSet::new());
    static REMOTE: Cell<(u16, u16)> = const { Cell::new((0, 0)) };
    static SAW_FRAME: Cell<bool> = const { Cell::new(false) };
    static LAST_MOUSE: Cell<(u16, u16)> = const { Cell::new((u16::MAX, u16::MAX)) };
    static CODEC: Cell<bool> = const { Cell::new(false) };
    static CLIP_TIMER: Timer = Timer::default();
    static CLIP_SEQ: Cell<u32> = const { Cell::new(0) };
    static CLIP_LAST: RefCell<String> = const { RefCell::new(String::new()) };
    static XFER_SEQ: Cell<u64> = const { Cell::new(0) };
    /// while someone watches this screen: the desktop without its wallpaper (put back on drop)
    static CALM: RefCell<Option<platform::CalmDesktop>> = const { RefCell::new(None) };
}

/// A plain black desktop while this computer is being shared (and the wallpaper back afterwards).
fn calm_desktop(on: bool) {
    if on && settings()["rc_calm"].as_bool().unwrap_or(true) {
        if CALM.with(|c| c.borrow().is_none()) {
            if let Some(c) = platform::calm_desktop() {
                // (remembered on disk: if we do not get to put it back, the next start does)
                save_setting("desk_calm", json!(true));
                CALM.with(|x| *x.borrow_mut() = Some(c));
            }
        }
    } else if CALM.with(|c| c.borrow_mut().take()).is_some() {
        save_setting("desk_calm", json!(false));
    }
}

/// Before the program ends.
pub fn shutdown() {
    calm_desktop(false);
}

pub fn set_calm(on: bool) {
    save_setting("rc_calm", json!(on));
    let mut hosted = remote::host_session_active();
    if let Some(w) = ui() {
        w.global::<S>().set_rc_calm(on);
        // (also when the service's agent is the one holding the session)
        hosted |= w.global::<S>().get_rc_hosted();
    }
    // (takes effect at once if someone is connected right now)
    calm_desktop(on && hosted);
}

// ------------------------------------------------------------------ shared clipboard

/// Poll our clipboard while a session runs and pass new text to the other side.
fn clip_watch(on: bool) {
    CLIP_TIMER.with(|t| {
        if !on {
            t.stop();
            return;
        }
        if t.running() {
            return;
        }
        // only what is copied from now on is shared
        CLIP_SEQ.with(|c| c.set(platform::clipboard_seq()));
        t.start(TimerMode::Repeated, std::time::Duration::from_millis(500), || {
            let Some(w) = ui() else { return };
            let viewer = remote::client_connected() && w.global::<S>().get_rc_clip();
            if !viewer && !remote::host_session_active() {
                return;
            }
            let seq = platform::clipboard_seq();
            if CLIP_SEQ.with(|c| c.replace(seq)) == seq {
                return;
            }
            if let Some(t) = platform::get_clipboard() {
                if CLIP_LAST.with(|l| *l.borrow() != t) {
                    CLIP_LAST.with(|l| *l.borrow_mut() = t.clone());
                    remote::clip_out(&t);
                }
            }
        });
    });
}

fn clip_in(w: &AppWindow, t: String) {
    let viewer_ok = remote::client_connected() && w.global::<S>().get_rc_clip();
    if !viewer_ok && !remote::host_session_active() {
        return;
    }
    CLIP_LAST.with(|l| *l.borrow_mut() = t.clone());
    if platform::set_clipboard(&t).is_ok() {
        // don't send it straight back
        CLIP_SEQ.with(|c| c.set(platform::clipboard_seq()));
    }
}

// ------------------------------------------------------------------ files

pub fn send_files_viewer() {
    let paths = platform::pick_files(tx("اختار الملفات اللي بدك تبعتها"));
    if !paths.is_empty() {
        remote::client_send_files(paths, ui_cb());
    }
}

pub fn send_files_host() {
    let paths = platform::pick_files(tx("اختار الملفات اللي بدك تبعتها"));
    if paths.is_empty() {
    } else if agent::attached() {
        agent::send_files(&paths);
    } else {
        remote::host_send_files(paths, ui_cb());
    }
}

pub fn open_inbox() {
    let dir = platform::inbox_dir();
    let _ = std::fs::create_dir_all(&dir);
    if let Err(e) = platform::open_path(&dir) {
        fail(e);
    }
}

/// `i` is the chip's position on screen (the list is in visual order).
pub fn pick_monitor(i: i32) {
    let Some(w) = ui() else { return };
    let s = w.global::<S>();
    let n = s.get_rc_mons().row_count() as i32;
    s.set_rc_mon_cur(i);
    let logical = if crate::i18n::rtl() { n - 1 - i } else { i };
    remote::pick_monitor(logical.max(0) as usize);
}

fn on_xfer(w: &AppWindow, x: remote::Xfer) {
    let s = w.global::<S>();
    let arrow = if x.incoming { "↓" } else { "↑" };
    match x.state {
        XState::Running => {
            let pct = if x.total > 0 { x.done * 100 / x.total } else { 0 };
            s.set_rc_xfer(ss(format!("{} {}  {}", arrow, iso(&x.name), iso(&format!("{pct}%")))));
        }
        XState::Done(_) => {
            s.set_rc_xfer(ss(""));
            if x.incoming {
                toast(tr!("وصلك ملف «{}» ✓ لقيته بمجلد التنزيلات ← Rattib", iso(&x.name)), false);
            } else {
                toast(tr!("انبعت «{}» ✓", iso(&x.name)), false);
            }
        }
        XState::Failed => {
            s.set_rc_xfer(ss(""));
            toast(tr!("ما زبط نقل «{}»", iso(&x.name)), true);
        }
    }
    XFER_SEQ.with(|c| c.set(x.id));
}

fn pretty_pass(p: &str) -> String {
    if p.len() == 6 {
        format!("{} {}", &p[..3], &p[3..])
    } else {
        p.to_string()
    }
}

/// Events from the network threads, delivered on the UI thread.
fn ui_cb() -> remote::Ui {
    let weak = ctx().weak.clone();
    Arc::new(move |ev: Event| {
        let _ = weak.upgrade_in_event_loop(move |w| on_event(&w, ev));
    })
}

fn set_host_status(w: &AppWindow, state: i32, text: String) {
    let s = w.global::<S>();
    s.set_rc_state(state);
    s.set_rc_status(ss(text));
}

// ------------------------------------------------------------------ settings (own server, unattended, startup)

/// At startup: the saved server and permanent password. With unattended access
/// on (or when started in the background) the host starts right away.
pub fn init(w: &AppWindow, background: bool) {
    let st = settings();
    let s = w.global::<S>();
    s.set_rc_calm(st["rc_calm"].as_bool().unwrap_or(true));
    s.set_rc_orig(st["rc_orig"].as_bool().unwrap_or(false));
    // a session that ended without us (crash, power cut): give the desktop its wallpaper back
    if st["desk_calm"].as_bool() == Some(true) {
        platform::restore_desktop();
        save_setting("desk_calm", json!(false));
    }
    if let Some(code) = st["rc_server"].as_str().and_then(remote::dirproto::ServerCode::parse) {
        s.set_rc_server(ss(code.to_string()));
        remote::set_server(Some(code));
    }
    if let Some(h) = st["rc_unattended"].as_str().filter(|h| h.starts_with("pbkdf2-")) {
        remote::set_unattended(Some(h.to_string()));
        s.set_rc_un_on(true);
    }
    s.set_rc_autostart(crate::tray::autostart());
    refresh_service(w);
    // the service shares this computer: listen to its agent from the start,
    // so "allow?" questions show up here
    if s.get_rc_svc() == 1 && try_attach(w) {
        return;
    }
    if background || remote::unattended_on() {
        open();
    }
}

/// Keep running next to the clock when the window closes?
pub fn stay_in_background() -> bool {
    let service = crate::service::status() == 1;
    (remote::unattended_on() && !service) || crate::tray::autostart() || remote::host_session_active()
}

fn restart_host(w: &AppWindow) {
    if agent::attached() {
        return;
    }
    if remote::host_running() {
        remote::host_kick();
        remote::host_stop();
        w.global::<S>().set_rc_state(0);
        if w.global::<S>().get_rc_host_on() {
            start_host(w);
        }
    }
    show_id(w);
}

fn settings_msg(w: &AppWindow, text: &str, err: bool) {
    let s = w.global::<S>();
    s.set_rc_set_msg(ss(text));
    s.set_rc_set_err(err);
}

pub fn save_server() {
    let Some(w) = ui() else { return };
    let s = w.global::<S>();
    let text = s.get_rc_server_edit().to_string();
    let Some(code) = remote::dirproto::ServerCode::parse(&text) else {
        settings_msg(&w, tx("هاد مش رمز سيرفر. انسخ السطر اللي بيبلش بـ rattib:// من شاشة السيرفر."), true);
        return;
    };
    save_setting("rc_server", json!(code.to_string()));
    s.set_rc_server(ss(code.to_string()));
    s.set_rc_server_edit(ss(""));
    remote::set_server(Some(code));
    settings_msg(&w, tx("انحفظ ✓ صار جهازك يستخدم سيرفرك ورقمه قصير. لازم تضيف نفس الرمز على الأجهزة الثانية."), false);
    push_config();
    restart_host(&w);
}

pub fn clear_server() {
    let Some(w) = ui() else { return };
    save_setting("rc_server", Value::Null);
    w.global::<S>().set_rc_server(ss(""));
    remote::set_server(None);
    settings_msg(&w, tx("رجعنا للسيرفرات العامة. رقم جهازك رجع الرقم الطويل."), false);
    push_config();
    restart_host(&w);
}

pub fn set_unattended() {
    let Some(w) = ui() else { return };
    let s = w.global::<S>();
    let (p1, p2) = (s.get_rc_un_pass().to_string(), s.get_rc_un_pass2().to_string());
    let p = remote::normalize_password(&p1);
    if p.chars().count() < 8 {
        settings_msg(&w, tx("كلمة السر الثابتة لازم تكون 8 حروف أو أكثر."), true);
        return;
    }
    if p.chars().all(|c| c.is_ascii_digit()) && p.len() < 10 {
        settings_msg(&w, tx("اختار كلمة سر فيها حروف كمان، مش أرقام بس."), true);
        return;
    }
    if remote::normalize_password(&p2) != p {
        settings_msg(&w, tx("الكلمتين مش متطابقتين."), true);
        return;
    }
    let hash = remote::hash_password(&p);
    save_setting("rc_unattended", json!(hash));
    remote::set_unattended(Some(hash));
    s.set_rc_un_pass(ss(""));
    s.set_rc_un_pass2(ss(""));
    s.set_rc_un_on(true);
    push_config();
    settings_msg(&w, tx("تمام ✓ بتقدر تدخل على هالجهاز من أي مكان بالرقم وهالكلمة، بدون ما حدا يوافق. «رتّب» رح يضل شغّال جنب الساعة لما تسكّر النافذة."), false);
    if !remote::host_running() {
        open();
    }
}

pub fn clear_unattended() {
    let Some(w) = ui() else { return };
    save_setting("rc_unattended", Value::Null);
    remote::set_unattended(None);
    w.global::<S>().set_rc_un_on(false);
    push_config();
    settings_msg(&w, tx("انلغت كلمة السر الثابتة. صار لازم حدا يوافق على كل اتصال."), false);
}

pub fn set_autostart(on: bool) {
    let Some(w) = ui() else { return };
    match crate::tray::set_autostart(on) {
        Ok(()) => {
            w.global::<S>().set_rc_autostart(on);
            settings_msg(&w, if on { tx("«رتّب» رح يشتغل لحاله لما يشتغل ويندوز، مخفي جنب الساعة.") } else { tx("«رتّب» ما عاد يشتغل لحاله مع ويندوز.") }, false);
        }
        Err(e) => settings_msg(&w, &tr!("ما زبط: {}", e), true),
    }
}

fn refresh_service(w: &AppWindow) {
    w.global::<S>().set_rc_svc(crate::service::status());
}

fn agent_config() -> agent::AgentConfig {
    let st = settings();
    let s = |k: &str| st[k].as_str().filter(|s| !s.is_empty()).map(String::from);
    agent::AgentConfig { server: s("rc_server"), unattended: s("rc_unattended"), lang: crate::i18n::current().code.to_string() }
}

/// Our settings changed: the agent keeps its own copy.
pub fn push_config() {
    if agent::attached() {
        agent::config(&agent_config());
    }
}

/// Connect to the service's agent; from then on it shares this computer.
fn try_attach(w: &AppWindow) -> bool {
    if !agent::attach(ui_cb()) {
        return false;
    }
    // one host per computer: ours would show up with the same number
    if remote::host_running() {
        remote::host_kick();
        remote::host_stop();
    }
    agent::config(&agent_config());
    w.global::<S>().set_rc_agent(true);
    true
}

fn on_agent(w: &AppWindow, i: agent::AgentInfo) {
    let s = w.global::<S>();
    s.set_rc_agent(true);
    ID.with(|x| *x.borrow_mut() = i.id.clone());
    PASS.with(|x| *x.borrow_mut() = i.pass.clone());
    s.set_rc_pass(ss(pretty_pass(&i.pass)));
    s.set_rc_host_on(i.host_on);
    show_id(w);
    match (i.host_on, i.status) {
        (false, _) => set_host_status(w, 0, tx("الاستقبال موقّف — ما حدا بيقدر يتصل بجهازك").into()),
        (_, 2) => set_host_status(w, 2, tx("جاهز — أعطِ الرقم وكلمة السر للي بدو يساعدك").into()),
        (_, 3) => set_host_status(w, 3, tx("ما قدرنا نوصل لسيرفر الاتصال. تأكد من الإنترنت — منضل نحاول.").into()),
        _ => set_host_status(w, 1, tx("عم نجهّز الاتصال…").into()),
    }
}

fn on_agent_lost(w: &AppWindow) {
    let s = w.global::<S>();
    s.set_rc_agent(false);
    s.set_rc_hosted(false);
    refresh_service(w);
    // the service restarts its agent (new session, crash): look again shortly
    later(3000, || {
        let Some(w) = ui() else { return };
        refresh_service(&w);
        let s = w.global::<S>();
        if s.get_rc_svc() == 1 && try_attach(&w) {
            return;
        }
        if s.get_rc_svc() != 1 {
            // no service any more: share from this window again
            set_host_status(&w, 0, String::new());
            if s.get_page() == "remote" || remote::unattended_on() {
                open();
            }
        } else {
            on_agent_lost(&w);
        }
    });
}

pub fn set_service(on: bool) {
    let Some(w) = ui() else { return };
    settings_msg(&w, tx("استنى… ويندوز رح يطلب صلاحية المسؤول."), false);
    let args = if on {
        format!("--install-service --from \"{}\" --lang {}", platform::data_dir().display(), crate::i18n::current().code)
    } else {
        "--uninstall-service".to_string()
    };
    let weak = ctx().weak.clone();
    std::thread::spawn(move || {
        let r = crate::service::run_elevated(&args);
        let _ = weak.upgrade_in_event_loop(move |w| service_done(&w, on, r));
    });
}

fn service_done(w: &AppWindow, on: bool, r: Result<u32, String>) {
    refresh_service(w);
    match r {
        Ok(0) if on => {
            settings_msg(w, tx("تركّبت الخدمة ✓ هلق بتقدر تشوف شاشة صلاحيات المسؤول وشاشة القفل وتتحكم فيهن، وجهازك بيضل متاح حتى قبل ما حدا يفتح «رتّب»."), false);
            // the agent needs a moment to start
            for ms in [1500, 4000, 8000] {
                later(ms, || {
                    if let Some(w) = ui() {
                        if !agent::attached() && crate::service::status() == 1 && try_attach(&w) {
                            refresh_service(&w);
                            if let Some(i) = agent::info() {
                                on_agent(&w, i);
                            }
                        }
                    }
                });
            }
        }
        Ok(0) => settings_msg(w, tx("انشالت الخدمة. «رتّب» رجع يشارك جهازك من النافذة بس."), false),
        Ok(_) => settings_msg(w, tx("ما زبط. جرّب مرة ثانية."), true),
        Err(e) if e == "cancelled" => settings_msg(w, tx("ما وافقت على صلاحية المسؤول، فما تغيّر شي."), true),
        Err(e) => settings_msg(w, &tr!("ما زبط: {}", e), true),
    }
}

/// Called when the page opens: start accepting connections (unless switched off).
pub fn open() {
    let Some(w) = ui() else { return };
    let s = w.global::<S>();
    refresh_service(&w);
    // the Rattib service shares this computer: just show what it says
    if agent::attached() || (s.get_rc_svc() == 1 && try_attach(&w)) {
        if let Some(i) = agent::info() {
            on_agent(&w, i);
        }
        return;
    }
    // can this computer's screen be shared at all? (viewing others always works)
    if let Err(why) = remote::host_supported() {
        use remote::HostBlock::*;
        s.set_rc_host_ok(false);
        set_host_status(&w, 3, match why {
            Wayland => tx("جلسة Wayland: «رتّب» ما بيقدر يشارك شاشة هالجهاز هلق. إذا بدك حدا يتحكم بجهازك، اختار جلسة «Xorg» من شاشة تسجيل الدخول. الاتصال بأجهزة ثانية شغّال عادي."),
            NoDisplay => tx("ما لقينا شاشة نشاركها على هالجهاز."),
            ScreenPermission => tx("اسمح لـ«رتّب» بـ«تسجيل الشاشة»: إعدادات النظام ← الخصوصية والأمان ← تسجيل الشاشة. بعدها سكّر «رتّب» وافتحه من جديد."),
            InputPermission => tx("اسمح لـ«رتّب» بـ«تسهيلات الاستخدام» (Accessibility): إعدادات النظام ← الخصوصية والأمان. بعدها سكّر «رتّب» وافتحه من جديد."),
            Unsupported => tx("مشاركة شاشة هالجهاز مش مدعومة على هالنظام. الاتصال بأجهزة ثانية شغّال عادي."),
        }.into());
        return;
    }
    s.set_rc_host_ok(true);
    if PASS.with(|p| p.borrow().is_empty()) {
        PASS.with(|p| *p.borrow_mut() = remote::new_password());
    }
    s.set_rc_pass(ss(pretty_pass(&PASS.with(|p| p.borrow().clone()))));
    if s.get_rc_host_on() && !remote::host_running() {
        start_host(&w);
    }
}

/// The number people type to reach us: the short one with our own server, else the long ID.
fn show_id(w: &AppWindow) {
    let s = w.global::<S>();
    if let Some(i) = agent::info() {
        let short = i.short.map(remote::dirproto::pretty_short);
        s.set_rc_id_short(short.is_some());
        s.set_rc_id(ss(short.unwrap_or_else(|| if i.id.is_empty() { "…".into() } else { remote::pretty_id(&i.id) })));
        return;
    }
    if remote::server().is_some() {
        s.set_rc_id_short(true);
        s.set_rc_id(ss(remote::my_short().map(remote::dirproto::pretty_short).unwrap_or_else(|| "…".into())));
    } else {
        s.set_rc_id_short(false);
        let id = ID.with(|i| i.borrow().clone());
        s.set_rc_id(ss(if id.is_empty() { "…".into() } else { remote::pretty_id(&id) }));
    }
}

fn on_short_id(w: &AppWindow, _n: Option<u32>) {
    show_id(w);
}

fn start_host(w: &AppWindow) {
    if agent::attached() {
        agent::host_on(true);
        return;
    }
    let pass = PASS.with(|p| p.borrow().clone());
    let id = remote::host_start(platform::data_dir(), pass, ui_cb());
    ID.with(|i| *i.borrow_mut() = id.clone());
    let s = w.global::<S>();
    show_id(w);
    if s.get_rc_state() == 0 {
        set_host_status(w, 1, tx("عم نجهّز الاتصال…").into());
    }
}

pub fn set_host(on: bool) {
    let Some(w) = ui() else { return };
    w.global::<S>().set_rc_host_on(on);
    if agent::attached() {
        agent::host_on(on);
    } else if on {
        start_host(&w);
    } else {
        remote::host_kick();
        remote::host_stop();
        set_host_status(&w, 0, tx("الاستقبال موقّف — ما حدا بيقدر يتصل بجهازك").into());
    }
}

pub fn new_pass() {
    if agent::attached() {
        agent::new_pass();
        return;
    }
    let p = remote::new_password();
    PASS.with(|x| *x.borrow_mut() = p.clone());
    remote::set_password(&p);
    if let Some(w) = ui() {
        w.global::<S>().set_rc_pass(ss(pretty_pass(&p)));
    }
}

pub fn copy_info() {
    let (id, pass, short) = match agent::info() {
        Some(i) => (i.id, i.pass, i.short),
        None => (ID.with(|i| i.borrow().clone()), PASS.with(|p| p.borrow().clone()), remote::my_short()),
    };
    if id.is_empty() {
        return;
    }
    let text = match (remote::server(), short) {
        (Some(sc), Some(n)) => tr!("رتّب — رقم جهازي: {}\nكلمة السر: {}\nالسيرفر: {}", remote::dirproto::pretty_short(n), pretty_pass(&pass), sc),
        _ => tr!("رتّب — رقم جهازي: {}\nكلمة السر: {}", remote::pretty_id(&id), pretty_pass(&pass)),
    };
    match platform::set_clipboard(&text) {
        Ok(_) => toast(tx("انتسخت معلومات الاتصال ✓ ابعتها للي بدو يساعدك"), false),
        Err(e) => fail(e),
    }
}

fn fail_text(f: Fail) -> &'static str {
    match f {
        Fail::BadId => tx("رقم الجهاز مش صحيح. انسخه كامل (52 حرف ورقم) أو الصق الرسالة اللي وصلتك."),
        Fail::SelfId => tx("هاد رقم جهازك نفسه 🙂"),
        Fail::Unreachable => tx("ما قدرنا نوصل للجهاز. تأكد إنه «رتّب» مفتوح عليه على صفحة «التحكم عن بعد» وإنه متصل بالإنترنت."),
        Fail::Refused(r) => match r {
            Reason::BadPassword => tx("كلمة السر غلط."),
            Reason::Rejected => tx("صاحب الجهاز رفض الاتصال (أو ما رد خلال دقيقة)."),
            Reason::Busy => tx("في حدا ثاني متصل بهالجهاز هلق."),
            Reason::Blocked => tx("الجهاز موقّف الاستقبال مؤقتاً بسبب محاولات كثيرة بكلمة سر غلط. جرّب بعد 5 دقايق."),
            Reason::Version => tx("نسخة «رتّب» على الجهاز الثاني مختلفة. حدّثوا الاثنين لآخر نسخة."),
            Reason::Timeout => tx("ما حدا وافق على الجهاز الثاني."),
            Reason::Closed => tx("الجهاز الثاني سكّر الاتصال."),
            Reason::Impostor => tx("قطعنا الاتصال للأمان: الجهاز اللي ردّ ما قدر يثبت إنه بيعرف كلمة السر. تأكد من الرقم وكلمة السر وجرّب مرة ثانية."),
        },
        Fail::NeedServer => tx("هاد رقم قصير من سيرفر خاص. الصق الرسالة اللي وصلتك كاملة (فيها رمز السيرفر)، أو ضيف السيرفر من الإعدادات تحت."),
        Fail::UnknownNumber => tx("السيرفر ما بيعرف هالرقم. تأكد منه."),
        Fail::Offline => tx("الجهاز مش متصل هلق. لازم يكون «رتّب» شغّال عليه وعنده إنترنت."),
        Fail::ServerDown => tx("ما قدرنا نوصل للسيرفر الخاص. تأكد إنه شغّال وإنه رمز السيرفر صحيح."),
        Fail::ServerDenied => tx("السيرفر الخاص رفض الاتصال. يمكن رمز السيرفر قديم، انسخه من جديد."),
    }
}

pub fn connect() {
    let Some(w) = ui() else { return };
    let s = w.global::<S>();
    let target = s.get_rc_target().to_string();
    let mut pass = s.get_rc_target_pass().to_string();
    // a pasted message may carry the password too
    if pass.trim().is_empty() {
        if let (_, Some(p)) = remote::proto::parse_shared(&target) {
            pass = p.clone();
            s.set_rc_target_pass(ss(pretty_pass(&p)));
        }
    }
    if pass.trim().is_empty() {
        s.set_rc_msg(ss(tx("اكتب كلمة السر اللي على الجهاز الثاني.")));
        s.set_rc_msg_err(true);
        return;
    }
    SAW_FRAME.with(|c| c.set(false));
    match remote::connect(&target, &pass, ui_cb()) {
        Ok(()) => {
            s.set_rc_phase(1);
            s.set_rc_msg(ss(tx("عم نتصل…")));
            s.set_rc_msg_err(false);
        }
        Err(f) => {
            s.set_rc_msg(ss(fail_text(f)));
            s.set_rc_msg_err(true);
        }
    }
}

pub fn disconnect() {
    release_keys();
    remote::disconnect();
}

/// The window goes to the tray: don't keep watching another computer unseen.
pub fn on_hide() {
    if remote::client_connected() {
        disconnect();
    }
}

pub fn kick() {
    if agent::attached() {
        agent::kick();
    } else {
        remote::host_kick();
    }
}

pub fn decide(sid: u64, allow: bool) {
    if agent::attached() {
        agent::decide(sid, allow);
    } else {
        remote::decide(sid, allow);
    }
}

pub fn toggle_full() {
    let Some(w) = ui() else { return };
    let s = w.global::<S>();
    let full = !s.get_rc_full();
    s.set_rc_full(full);
    w.window().set_fullscreen(full);
}

fn leave_viewer(w: &AppWindow) {
    let s = w.global::<S>();
    if s.get_rc_full() {
        s.set_rc_full(false);
        w.window().set_fullscreen(false);
    }
    s.set_rc_w(0);
    s.set_rc_h(0);
    s.set_rc_pw(0);
    s.set_rc_ph(0);
    s.set_rc_link(ss(""));
    if s.get_page() == "viewer" {
        navigate("remote");
    }
}

// ------------------------------------------------------------------ input from the viewer

/// The pointer, as a share (0..1) of the picture; sent in the host's own screen pixels.
pub fn mouse(fx: f32, fy: f32) {
    let (w, h) = REMOTE.with(|c| c.get());
    if w == 0 || !fx.is_finite() || !fy.is_finite() {
        return;
    }
    let x = (fx * w as f32).clamp(0.0, (w - 1) as f32) as u16;
    let y = (fy * h as f32).clamp(0.0, (h - 1) as f32) as u16;
    // (the two axes arrive as two changes: say each place once)
    if LAST_MOUSE.with(|c| c.replace((x, y))) != (x, y) {
        remote::send_input(Input::Mouse { x, y });
    }
}

/// Show the other screen pixel for pixel (panned), or fitted into the window.
pub fn set_orig(on: bool) {
    save_setting("rc_orig", json!(on));
    if let Some(w) = ui() {
        w.global::<S>().set_rc_orig(on);
    }
}

/// Where the pointer was last put on the other screen.
#[cfg(feature = "shots")]
pub fn last_mouse() -> (u16, u16) {
    LAST_MOUSE.with(|c| c.get())
}

/// The room the picture has, in device pixels: the host sends exactly that size.
pub fn view(w: f32, h: f32) {
    if w.is_finite() && h.is_finite() && w >= 1.0 && h >= 1.0 {
        remote::set_view(w as u32, h as u32, ui_cb());
    }
}

pub fn button(b: i32, down: bool) {
    let button = match b {
        1 => 0, // left
        2 => 1, // right
        3 => 2, // middle
        _ => return,
    };
    remote::send_input(Input::Button { button, down });
}

pub fn wheel(dx: f32, dy: f32) {
    // Slint reports 60 px per wheel notch, Windows wants 120 per notch
    let c = |v: f32| (v * 2.0).clamp(-2400.0, 2400.0) as i16;
    remote::send_input(Input::Wheel { dx: c(dx), dy: c(dy) });
}

pub fn key(text: &str, down: bool, ctrl: bool, alt: bool, meta: bool) {
    match remote::map_key(text, ctrl, alt, meta) {
        KeyMap::Vk(vk) => {
            KEYS.with(|k| {
                let mut k = k.borrow_mut();
                if down {
                    k.insert(vk);
                } else {
                    k.remove(&vk);
                }
            });
            remote::send_input(Input::Key { vk, down });
        }
        KeyMap::Text(t) if down => remote::send_input(Input::Text(t)),
        _ => {}
    }
}

/// The viewer lost focus: don't leave keys held down on the other computer.
pub fn release_keys() {
    let held: Vec<u16> = KEYS.with(|k| k.borrow_mut().drain().collect());
    for vk in held {
        remote::send_input(Input::Key { vk, down: false });
    }
}

// ------------------------------------------------------------------ events

fn on_event(w: &AppWindow, ev: Event) {
    let s = w.global::<S>();
    match ev {
        Event::HostStatus { online, .. } => {
            if !s.get_rc_host_on() {
                return;
            }
            match online {
                None => set_host_status(w, 1, tx("عم نجهّز الاتصال…").into()),
                Some(true) => set_host_status(w, 2, tx("جاهز — أعطِ الرقم وكلمة السر للي بدو يساعدك").into()),
                Some(false) if remote::server().is_some() => set_host_status(w, 3, tx("ما قدرنا نوصل لسيرفرك الخاص. تأكد إنه شغّال وإنه الإنترنت شغّال — منضل نحاول.").into()),
                Some(false) => set_host_status(w, 3, tx("ما قدرنا نوصل لسيرفر الاتصال. تأكد من الإنترنت — منضل نحاول.").into()),
            }
        }
        Event::HostError(e) if e == "server-denied" => set_host_status(w, 3, tx("السيرفر الخاص رفض جهازك. يمكن رمز السيرفر قديم، انسخه من جديد.").into()),
        Event::HostError(e) => set_host_status(w, 3, tr!("ما قدرنا نشغّل الاستقبال: {}", e)),
        Event::Incoming { sid, peer, name } => {
            // the window may be hidden next to the clock
            super::show_main();
            let who = if name.is_empty() { tx("جهاز ما بنعرف اسمه").to_string() } else { name };
            modal(
                ModalSpec {
                    title: tx("في حدا بدو يتحكم بجهازك").into(),
                    body: tr!("«{}» (الجهاز {}…) بدو يشوف شاشتك ويتحكم بالماوس والكيبورد.", iso(&who), iso(&peer[..8.min(peer.len())])),
                    note: tx("لا توافق إلا إذا بتعرف هالشخص وإنت اللي طلبت منه المساعدة. ما في بنك ولا شركة بتطلب منك تعمل هيك.").into(),
                    list: vec![],
                    ok: tx("اسمح").into(),
                    danger: false,
                },
                Pending::RemoteAccept(sid),
            );
            s.set_modal_cancel(ss(tx("ارفض")));
        }
        Event::IncomingGone { sid } => {
            if g(|g| matches!(g.pending, Some(Pending::RemoteAccept(x)) if x == sid)) {
                close_modal();
                toast(tx("انتهت مهلة طلب الاتصال"), false);
            }
        }
        Event::HostSession { active, name, unattended } => {
            calm_desktop(active);
            clip_watch(active || remote::client_connected());
            s.set_rc_hosted(active);
            s.set_rc_hosted_by(ss(iso(&name)));
            if active && unattended {
                toast(tr!("«{}» دخل على جهازك بكلمة السر الثابتة", iso(&name)), false);
            } else if active {
                toast(tr!("«{}» متصل بجهازك هلق", iso(&name)), false);
            } else {
                toast(tx("انتهت جلسة التحكم بجهازك"), false);
            }
        }
        Event::Password(p) => {
            PASS.with(|x| *x.borrow_mut() = p.clone());
            s.set_rc_pass(ss(pretty_pass(&p)));
        }
        Event::ShortId(n) => on_short_id(w, n),
        Event::Agent(i) => on_agent(w, i),
        Event::AgentLost => on_agent_lost(w),
        Event::Blocked => toast(tx("في محاولات اتصال بكلمة سر غلط — وقفنا الاستقبال 5 دقايق"), true),
        Event::ClipSet(t) => clip_in(w, t),
        Event::File(x) => on_xfer(w, x),
        Event::Client(c) => match c {
            ClientEvent::Connecting => {
                s.set_rc_phase(1);
                s.set_rc_msg(ss(tx("عم نتصل…")));
                s.set_rc_msg_err(false);
            }
            ClientEvent::Waiting => {
                s.set_rc_phase(2);
                s.set_rc_msg(ss(tx("وصلنا ✓ استنى صاحب الجهاز يوافق على الاتصال…")));
            }
            ClientEvent::Connected { w: rw, h: rh, name, h264 } => {
                REMOTE.with(|c| c.set((rw, rh)));
                CODEC.with(|c| c.set(h264));
                s.set_rc_mons(vm(vec![]));
                s.set_rc_mon_cur(0);
                clip_watch(true);
                s.set_rc_phase(3);
                s.set_rc_peer(ss(&name));
                s.set_rc_msg(ss(""));
                s.set_rc_w(rw as i32);
                s.set_rc_h(rh as i32);
                navigate("viewer");
            }
            ClientEvent::Frame => {
                if let Some(pic) = remote::take_frame() {
                    // already the size it is shown at: drawn pixel for pixel, nothing rescaled on screen
                    let buf = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::clone_from_slice(&pic.rgba, pic.w as u32, pic.h as u32);
                    s.set_rc_frame(slint::Image::from_rgba8(buf));
                    if (pic.w as i32, pic.h as i32) != (s.get_rc_pw(), s.get_rc_ph()) {
                        s.set_rc_pw(pic.w as i32);
                        s.set_rc_ph(pic.h as i32);
                    }
                    let (sw, sh) = pic.screen;
                    if sw > 0 && (sw as i32, sh as i32) != (s.get_rc_w(), s.get_rc_h()) {
                        s.set_rc_w(sw as i32);
                        s.set_rc_h(sh as i32);
                        REMOTE.with(|c| c.set((sw as u16, sh as u16)));
                    }
                    SAW_FRAME.with(|c| c.set(true));
                    s.set_rc_live(true);
                }
            }
            ClientEvent::Link { direct, rtt_ms } => {
                let codec = if CODEC.with(|c| c.get()) { "H.264" } else { "JPEG" };
                let ms = iso(&format!("{rtt_ms} ms · {codec}"));
                s.set_rc_link(ss(if direct { tr!("مشفّر · اتصال مباشر · {}", ms) } else { tr!("مشفّر · عبر سيرفر وسيط · {}", ms) }));
            }
            ClientEvent::Monitors { list, cur } => {
                let names: Vec<SharedString> = if list.len() > 1 { (1..=list.len()).map(|i| ss(tr!("الشاشة {}", i))).collect() } else { vec![] };
                s.set_rc_mons(vm(vis(names)));
                // the chips are laid out in visual order
                let n = list.len() as i32;
                s.set_rc_mon_cur(if crate::i18n::rtl() && n > 1 { n - 1 - cur as i32 } else { cur as i32 });
            }
            ClientEvent::Failed(f) => {
                clip_watch(remote::host_session_active());
                s.set_rc_phase(0);
                s.set_rc_live(false);
                s.set_rc_msg(ss(fail_text(f)));
                s.set_rc_msg_err(true);
                leave_viewer(w);
            }
            ClientEvent::Closed { by_me } => {
                clip_watch(remote::host_session_active());
                s.set_rc_phase(0);
                s.set_rc_live(false);
                s.set_rc_msg(ss(if by_me { "" } else { tx("انقطع الاتصال بالجهاز الثاني.") }));
                s.set_rc_msg_err(!by_me);
                leave_viewer(w);
            }
        },
    }
}
