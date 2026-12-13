//! The window of `rattib --approve`: what an AI asked to remove, for the person
//! to tick and approve (see `crate::approve`).

use super::*;
use crate::approve;

thread_local! {
    static ANSWERED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn finish(w: &ApproveWindow, approved: bool) {
    if ANSWERED.with(|a| a.replace(true)) {
        return;
    }
    let s = w.global::<S>();
    let picked: Vec<usize> = if approved { s.get_ap_items().iter().enumerate().filter(|(_, i)| i.checked).map(|(n, _)| n).collect() } else { vec![] };
    approve::answer(&picked);
    let _ = w.hide();
    let _ = slint::quit_event_loop();
}

fn count(w: &ApproveWindow, sizes: &[u64]) {
    let s = w.global::<S>();
    let items = s.get_ap_items();
    let (mut n, mut bytes) = (0, 0u64);
    for (i, it) in items.iter().enumerate() {
        if it.checked {
            n += 1;
            bytes += sizes.get(i).copied().unwrap_or(0);
        }
    }
    s.set_ap_picked(n);
    s.set_ap_picked_size(ss(if n == 0 { String::new() } else { iso(&fmt_size(bytes)) }));
}

/// Show the request and wait for the person. Returns the process exit code:
/// 0 = they answered (the answer is on stdout), anything else = they could not be asked.
pub fn run() -> i32 {
    let Some(req) = approve::read_request() else { return 2 };
    let Ok(w) = ApproveWindow::new() else { return 3 };
    // the person's own language and colours
    let st = settings();
    let lang = std::env::var("RATTIB_LANG").ok().or_else(|| st["lang"].as_str().map(String::from)).unwrap_or_else(|| "ar".into());
    let l = crate::i18n::set(&lang);
    let _ = slint::select_bundled_translation(if l.code == "ar" { "" } else { l.code });
    let theme = w.global::<Theme>();
    theme.set_rtl(l.rtl);
    let (font, mono) = fonts();
    theme.set_font(ss(font));
    theme.set_mono(ss(mono));
    match st["theme"].as_str() {
        Some("dark") => w.invoke_set_scheme(true),
        Some("light") => w.invoke_set_scheme(false),
        _ => {}
    }
    w.set_app_icon(app_icon());

    let s = w.global::<S>();
    let sizes: Rc<Vec<u64>> = Rc::new(req.items.iter().map(|i| i.2).collect());
    let rows: Vec<Ask> = req
        .items
        .iter()
        // (a mark in front keeps a path's leading slash where it belongs in right-to-left text)
        .map(|(name, detail, bytes, label)| Ask { name: ss(if *label { crate::i18n::back(name).unwrap_or(name) } else { name }), r#where: ss(format!("\u{200e}{detail}")), size: ss(if *bytes > 0 { iso(&fmt_size(*bytes)) } else { String::new() }), checked: false })
        .collect();
    s.set_ap_items(vm(rows));
    s.set_ap_forever(req.forever);
    s.set_ap_who(ss(if req.who.is_empty() { String::new() } else { tr!("الطلب من: {}", iso(&req.who)) }));
    count(&w, &sizes);

    let api = w.global::<Api>();
    let set = {
        let (weak, sizes) = (w.as_weak(), sizes.clone());
        move |which: Option<usize>, to: Option<bool>| {
            let Some(w) = weak.upgrade() else { return };
            let model = w.global::<S>().get_ap_items();
            for i in 0..model.row_count() {
                if which.is_none_or(|n| n == i) {
                    if let Some(mut it) = model.row_data(i) {
                        it.checked = to.unwrap_or(!it.checked);
                        model.set_row_data(i, it);
                    }
                }
            }
            count(&w, &sizes);
        }
    };
    api.on_ap_toggle({
        let set = set.clone();
        move |i| set(Some(i.max(0) as usize), None)
    });
    api.on_ap_all(move |on| set(None, Some(on)));
    api.on_ap_ok({
        let weak = w.as_weak();
        move || {
            if let Some(w) = weak.upgrade() {
                // (the button is off while nothing is ticked; this is the same rule once more)
                if w.global::<S>().get_ap_picked() > 0 && w.global::<S>().get_ap_ready() {
                    finish(&w, true);
                }
            }
        }
    });
    api.on_ap_no({
        let weak = w.as_weak();
        move || {
            if let Some(w) = weak.upgrade() {
                finish(&w, false);
            }
        }
    });
    w.window().on_close_requested({
        let weak = w.as_weak();
        move || {
            if let Some(w) = weak.upgrade() {
                finish(&w, false);
            }
            slint::CloseRequestResponse::HideWindow
        }
    });
    // a window that pops up under the pointer must not catch a click meant for something else
    let ready = Timer::default();
    ready.start(TimerMode::SingleShot, std::time::Duration::from_millis(900), {
        let weak = w.as_weak();
        move || {
            if let Some(w) = weak.upgrade() {
                w.global::<S>().set_ap_ready(true);
            }
        }
    });
    // nobody there: that is a no
    let patience = Timer::default();
    patience.start(TimerMode::SingleShot, approve::PATIENCE, {
        let weak = w.as_weak();
        move || {
            if let Some(w) = weak.upgrade() {
                finish(&w, false);
            }
        }
    });
    if w.show().is_err() {
        return 3;
    }
    if slint::run_event_loop_until_quit().is_err() {
        return 3;
    }
    if ANSWERED.with(|a| a.get()) {
        0
    } else {
        3
    }
}
