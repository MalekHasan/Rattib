//! The update card in the sidebar, its dialogs, and the work behind them (update.rs).

use super::*;
use crate::update::{self, Done, Offer};

thread_local! {
    static OFFER: RefCell<Option<Offer>> = const { RefCell::new(None) };
}
static BUSY: AtomicBool = AtomicBool::new(false);
static CANCEL: AtomicBool = AtomicBool::new(false);

/// First look shortly after opening, then every few hours.
const FIRST: Duration = Duration::from_secs(25);
const EVERY: Duration = Duration::from_secs(6 * 3600);

fn auto_on() -> bool {
    settings()["upd_auto"].as_bool().unwrap_or(true)
}

pub fn init(w: &AppWindow) {
    w.global::<S>().set_upd_current(ss(crate::VERSION));
    // started again as the new version
    let st = settings();
    if let Some(from) = st["upd_from"].as_str().filter(|v| *v != crate::VERSION) {
        let from = from.to_string();
        save_setting("upd_from", Value::Null);
        let svc_failed = st["upd_svc"] == false;
        save_setting("upd_svc", Value::Null);
        let once = Timer::default();
        once.start(TimerMode::SingleShot, Duration::from_millis(900), move || {
            toast(tr!("صار عندك «رتّب» {} (كان {})", crate::VERSION, from), false);
            if svc_failed {
                info_modal(
tx("الخدمة ما تحدّثت").into(),
                    tx("«رتّب» تحدّث، بس خدمة رتّب ما تحدّثت لأنه ما انعطت موافقة المسؤول. من التحكم عن بعد ← إعدادات الوصول: شيل الخدمة وركّبها من جديد.").into(),
                    vec![],
                );
            }
        });
        TIMERS.with(|v| v.borrow_mut().push(once));
    }
    let first = Timer::default();
    first.start(TimerMode::SingleShot, FIRST, || {
        if auto_on() {
            look(false);
        }
    });
    let every = Timer::default();
    every.start(TimerMode::Repeated, EVERY, || {
        if auto_on() {
            look(false);
        }
    });
    TIMERS.with(|v| v.borrow_mut().extend([first, every]));
}

/// Is there a newer version? (`manual`: the person asked, so say what came out of it)
pub fn look(manual: bool) {
    if BUSY.swap(true, Relaxed) {
        return;
    }
    if manual {
        modal_busy(&tx("عم نتطلّع إذا في نسخة جديدة…"));
    }
    let lang = crate::i18n::current().code;
    std::thread::spawn(move || {
        let r = update::check(lang);
        let _ = slint::invoke_from_event_loop(move || {
            BUSY.store(false, Relaxed);
            found(r, manual);
        });
    });
}

fn found(r: Result<Option<Offer>, String>, manual: bool) {
    match r {
        Ok(Some(o)) => {
            if let Some(w) = ui() {
                w.global::<S>().set_upd_version(ss(&o.version));
            }
            OFFER.with(|c| *c.borrow_mut() = Some(o));
            if manual {
                offer();
            }
        }
        Ok(None) => {
            if let Some(w) = ui() {
                w.global::<S>().set_upd_version(ss(""));
            }
            OFFER.with(|c| *c.borrow_mut() = None);
            if manual {
                up_to_date();
            }
        }
        Err(e) => {
            if manual {
                close_modal();
                info_modal(
tx("ما قدرنا نتطلّع على التحديثات").into(), format!("{e}\n\n{}", tr!("بتقدر تشوف آخر نسخة هون: {}", update::page())), vec![]);
            } else {
                eprintln!("update check: {e}");
            }
        }
    }
}

/// The card's button: what is new, and the question.
pub fn offer() {
    let Some(o) = OFFER.with(|c| c.borrow().clone()) else {
        look(true);
        return;
    };
    let service = cfg!(windows) && crate::service::status() > 0;
    modal(
        ModalSpec {
            title: tr!("في نسخة جديدة من «رتّب»: {}", o.version),
            body: if o.notes.trim().is_empty() { tx("فيها تحسينات وتصليحات.").to_string() } else { o.notes.clone() },
            note: if service { tx("خدمة رتّب كمان رح تتحدّث، وويندوز رح يطلب موافقة المسؤول.").to_string() } else { String::new() },
            list: vec![
                tr!("النسخة اللي عندك: {}", crate::VERSION),
                tr!("حجم التحميل: {}", fmt_size(o.size)),
                tx("النسخة موقّعة، و«رتّب» بيتأكد من التوقيع قبل ما يركّبها.").to_string(),
            ],
            ok: tx("حدّث هلق").to_string(),
            danger: false,
        },
        Pending::Update,
    );
    if let Some(w) = ui() {
        w.global::<S>().set_modal_cancel(ss(tx("لاحقاً")));
    }
}

fn up_to_date() {
    let auto = auto_on();
    modal(
        ModalSpec {
            title: tr!("عندك آخر نسخة ({})", crate::VERSION),
            body: if auto {
                tx("«رتّب» بيتطلّع لحاله على النسخ الجديدة كل كم ساعة، وبيسألك قبل ما يحدّث.").to_string()
            } else {
                tx("الفحص التلقائي مطفي: «رتّب» ما بيتطلّع على النسخ الجديدة إلا لما تكبس «تحقق من التحديثات».").to_string()
            },
            note: String::new(),
            list: vec![],
            ok: if auto { tx("وقّف الفحص التلقائي") } else { tx("شغّل الفحص التلقائي") }.to_string(),
            danger: false,
        },
        Pending::UpdAuto(!auto),
    );
    if let Some(w) = ui() {
        w.global::<S>().set_modal_cancel(ss(tx("تمام")));
    }
}

pub fn set_auto(on: bool) {
    save_setting("upd_auto", json!(on));
    close_modal();
    toast(if on { tx("رح يتطلّع «رتّب» على النسخ الجديدة لحاله") } else { tx("وقّفنا الفحص التلقائي على النسخ الجديدة") }, false);
}

/// "Update now": download, check, put in place, start the new version.
pub fn go() {
    let Some(o) = OFFER.with(|c| c.borrow().clone()) else {
        close_modal();
        return;
    };
    if BUSY.swap(true, Relaxed) {
        return;
    }
    CANCEL.store(false, Relaxed);
    let v = o.version.clone();
    modal_busy(&tr!("عم ننزّل النسخة {}… {}%", v, 0));
    let service = cfg!(windows) && crate::service::status() > 0;
    std::thread::spawn(move || {
        let last = std::sync::Mutex::new(std::time::Instant::now());
        let shown = v.clone();
        let progress = move |n: u64, t: u64| {
            let mut l = last.lock().unwrap();
            if l.elapsed() < Duration::from_millis(200) && n < t {
                return;
            }
            *l = std::time::Instant::now();
            let pct = (n * 100 / t.max(1)).min(100);
            let shown = shown.clone();
            let _ = slint::invoke_from_event_loop(move || modal_busy(&tr!("عم ننزّل النسخة {}… {}%", shown, pct)));
        };
        let r = update::download(&o, &progress, &CANCEL).and_then(|f| {
            let _ = slint::invoke_from_event_loop(|| modal_busy(&tx("عم نركّب النسخة الجديدة…")));
            update::install(&f)
        });
        // the service runs its own copy (in Program Files): Windows asks the person first
        let svc = match (&r, service) {
            (Ok(Done::Restart(_)), true) => Some(matches!(crate::service::run_elevated("--install-service"), Ok(0))),
            _ => None,
        };
        let _ = slint::invoke_from_event_loop(move || {
            BUSY.store(false, Relaxed);
            installed(r, svc);
        });
    });
}

fn installed(r: Result<Done, String>, svc: Option<bool>) {
    match r {
        Ok(Done::Restart(exe)) => {
            save_setting("upd_from", json!(crate::VERSION));
            if let Some(ok) = svc {
                save_setting("upd_svc", json!(ok));
            }
            match update::relaunch(&exe) {
                Ok(()) => {
                    modal_busy(&tx("عم نفتح النسخة الجديدة…"));
                    crate::tray::stop();
                    slint::quit_event_loop().ok();
                }
                Err(e) => {
                    close_modal();
                    info_modal(
tx("تحدّث «رتّب»، بس ما قدرنا نفتحه من جديد").into(), format!("{}\n\n{e}", tx("سكّره وافتحه إنت لتشتغل النسخة الجديدة.")), vec![]);
                }
            }
        }
        Ok(Done::Opened) => {
            close_modal();
            info_modal(
tx("نزّلنا النسخة الجديدة").into(), tx("انفتح ملف التثبيت: اسحب «رتّب» لمجلد Applications مكان القديم، وبعدها افتحه من جديد.").to_string(), vec![]);
        }
        Err(e) => {
            close_modal();
            info_modal(
tx("ما زبط التحديث، وما تغيّر شي").into(), format!("{e}\n\n{}", tr!("بتقدر تنزّلها بإيدك من: {}", update::page())), vec![]);
        }
    }
}
