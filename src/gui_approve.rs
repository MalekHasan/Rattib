//! The window of `rattib --approve`: what an AI asked to remove, for the person
//! to approve (see `crate::approve`).
//!
//! It asks in two steps. First every item with what removing it would do, and a
//! box to tick. Then only what was ticked, what is about to happen to it (in red
//! when it cannot be undone), and the button that does it.

use super::*;
use crate::approve::{self, Row};

thread_local! {
    static ANSWERED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

// ------------------------------------------------------------------ what is said

/// Changed within this many seconds: the person may be in the middle of it.
const LATELY: i64 = 7 * 86400;

/// What it means to delete one of Rattib's own clean-up suggestions.
fn plan_effect(id: &str) -> &'static str {
    match id {
        "npm" | "yarn" | "pip" | "gradle" | "nuget" | "cargo" => tx("كاش أدوات برمجة: بينزل من جديد من الإنترنت وقت ما تحتاجه."),
        "build" => tx("مخرجات بناء: بتنعمل من جديد أول ما تبني المشروع."),
        _ => junk_meta(id).1,
    }
}

/// What removing one item does: (what goes, what to think of first).
fn effect(r: &Row) -> (String, String) {
    let Some(i) = &r.impact else { return Default::default() };
    if i.plan == "recycle" {
        // (not a cache: these are the person's own files, and this is the last copy)
        return (tr!("{} عنصر", n0(i.files)), plan_effect("recycle").into());
    }
    if !i.plan.is_empty() {
        let count = if i.files > 0 { files_text(i.files) } else { String::new() };
        return ([count.as_str(), plan_effect(&i.plan)].iter().filter(|s| !s.is_empty()).copied().collect::<Vec<_>>().join(" · "), String::new());
    }

    let mut says: Vec<String> = Vec::new();
    if i.folder && i.files == 0 && !i.more {
        says.push(tx("مجلد فاضي").into());
    } else if i.folder {
        let kinds: Vec<String> = [("image", i.images), ("video", i.videos), ("audio", i.audio), ("doc", i.docs)]
            .iter()
            .filter(|(_, n)| *n > 0)
            .map(|(k, n)| format!("{}: {}", cat_label(k), n0(*n)))
            .collect();
        let holds = tr!("مجلد فيه {}", at_least(files_text(i.files), i.more));
        says.push(if kinds.is_empty() { holds } else { format!("{holds} ({})", kinds.join(tx("، "))) });
    }
    let lately = i.changed > 0 && now_unix() - i.changed < LATELY;
    if i.changed > 0 && !lately {
        says.push(tr!("آخر تعديل: {}", ago(i.changed)));
    }

    let mut mind: Vec<String> = Vec::new();
    if lately && i.folder {
        mind.push(tr!("في شي جوّاه انعدّل {}: يمكن لسا بتستخدمه.", ago(i.changed)));
    } else if lately {
        mind.push(tr!("انعدّل {}: يمكن لسا بتستخدمه.", ago(i.changed)));
    }
    if i.projects > 0 {
        mind.push(tx("فيه مشروع برمجة (git): أي شغل ما رفعته بيروح معه.").into());
    }
    if i.app_data {
        mind.push(tx("في برنامج بيحفظ بياناته هون: حذفه ممكن يمسح إعداداته.").into());
    }
    if !i.synced.is_empty() {
        mind.push(tr!("بمجلد {}: إذا المزامنة شغّالة بينحذف كمان من السحابة ومن أجهزتك الثانية.", iso(&i.synced)));
    }
    (says.join(" · "), mind.join("\n"))
}

fn at_least(what: String, more: bool) -> String {
    if more {
        tr!("أكثر من {}", what)
    } else {
        what
    }
}

/// How much goes altogether: "1,250 files (4.2 GB)".
fn total(picked: &[&Row]) -> String {
    let bytes: u64 = picked.iter().map(|r| r.bytes).sum();
    let files: Option<u64> = picked.iter().map(|r| r.impact.as_ref().map(|i| i.files)).sum();
    let more = picked.iter().any(|r| r.impact.as_ref().is_some_and(|i| i.more));
    let what = match files {
        Some(n) if n > 0 => at_least(files_text(n), more),
        // (empty folders, or an older copy of Rattib that does not say)
        _ => tr!("{} عنصر", n0(picked.len() as u64)),
    };
    if bytes > 0 {
        format!("{what} ({})", sz(bytes))
    } else {
        what
    }
}

fn shown(r: &Row) -> Ask {
    let (effect, warn) = effect(r);
    Ask {
        name: ss(if r.label { crate::i18n::back(&r.name).unwrap_or(&r.name) } else { &r.name }),
        // (a mark in front keeps a path's leading slash where it belongs in right-to-left text;
        // the Recycle Bin has no path to show)
        r#where: ss(if r.detail.is_empty() { String::new() } else { format!("\u{200e}{}", r.detail) }),
        size: ss(if r.bytes > 0 { iso(&fmt_size(r.bytes)) } else { String::new() }),
        effect: ss(effect),
        warn: ss(warn),
        checked: false,
    }
}

// ------------------------------------------------------------------ the window

/// The ticked items, by position.
fn ticked(w: &ApproveWindow) -> Vec<usize> {
    let items = w.global::<S>().get_ap_items();
    (0..items.row_count()).filter(|i| items.row_data(*i).is_some_and(|it| it.checked)).collect()
}

fn finish(w: &ApproveWindow, approved: bool) {
    if ANSWERED.with(|a| a.replace(true)) {
        return;
    }
    let picked = if approved { ticked(w) } else { vec![] };
    approve::answer(&picked);
    let _ = w.hide();
    let _ = slint::quit_event_loop();
}

fn count(w: &ApproveWindow, rows: &[Row]) {
    let picked = ticked(w);
    let bytes: u64 = picked.iter().filter_map(|i| rows.get(*i)).map(|r| r.bytes).sum();
    let s = w.global::<S>();
    s.set_ap_picked(picked.len() as i32);
    s.set_ap_picked_size(ss(if picked.is_empty() { String::new() } else { iso(&fmt_size(bytes)) }));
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
    let rows: Rc<Vec<Row>> = Rc::new(req.items);
    s.set_ap_items(vm(rows.iter().map(shown).collect()));
    s.set_ap_forever(req.forever);
    s.set_ap_who(ss(if req.who.is_empty() { String::new() } else { tr!("الطلب من: {}", iso(&req.who)) }));
    count(&w, &rows);

    // A window that pops up under the pointer must not catch a click meant for something
    // else, nor may the second click of a double click land on the button that comes next:
    // after every change of what is on screen the buttons that go forward rest for a moment.
    let hold = {
        let (weak, timer) = (w.as_weak(), Rc::new(Timer::default()));
        move || {
            if let Some(w) = weak.upgrade() {
                w.global::<S>().set_ap_ready(false);
            }
            let weak = weak.clone();
            timer.start(TimerMode::SingleShot, std::time::Duration::from_millis(900), move || {
                if let Some(w) = weak.upgrade() {
                    w.global::<S>().set_ap_ready(true);
                }
            });
        }
    };
    hold();

    let api = w.global::<Api>();
    let set = {
        let (weak, rows) = (w.as_weak(), rows.clone());
        move |which: Option<usize>, to: Option<bool>| {
            let Some(w) = weak.upgrade() else { return };
            // (what is being confirmed is what was ticked: that no longer changes)
            if w.global::<S>().get_ap_sure() {
                return;
            }
            let model = w.global::<S>().get_ap_items();
            for i in 0..model.row_count() {
                if which.is_none_or(|n| n == i) {
                    if let Some(mut it) = model.row_data(i) {
                        it.checked = to.unwrap_or(!it.checked);
                        model.set_row_data(i, it);
                    }
                }
            }
            count(&w, &rows);
        }
    };
    api.on_ap_toggle({
        let set = set.clone();
        move |i| set(Some(i.max(0) as usize), None)
    });
    api.on_ap_all(move |on| set(None, Some(on)));
    // on to the second step: what was ticked, and what is about to happen to it
    api.on_ap_next({
        let (weak, rows, hold) = (w.as_weak(), rows.clone(), hold.clone());
        move || {
            let Some(w) = weak.upgrade() else { return };
            let s = w.global::<S>();
            let picked = ticked(&w);
            // (the button is off while nothing is ticked; this is the same rule once more)
            if picked.is_empty() || s.get_ap_sure() || !s.get_ap_ready() {
                return;
            }
            let all = s.get_ap_items();
            s.set_ap_chosen(vm(picked.iter().filter_map(|i| all.row_data(*i)).collect()));
            let picked: Vec<&Row> = picked.iter().filter_map(|i| rows.get(*i)).collect();
            s.set_ap_total(ss(total(&picked)));
            s.set_ap_sure(true);
            hold();
        }
    });
    api.on_ap_back({
        let (weak, hold) = (w.as_weak(), hold.clone());
        move || {
            if let Some(w) = weak.upgrade() {
                w.global::<S>().set_ap_sure(false);
                hold();
            }
        }
    });
    // the only way to a yes: from the second step, with its button
    api.on_ap_ok({
        let weak = w.as_weak();
        move || {
            if let Some(w) = weak.upgrade() {
                let s = w.global::<S>();
                if s.get_ap_sure() && s.get_ap_picked() > 0 && s.get_ap_ready() {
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::impact::Impact;

    fn item(bytes: u64, impact: Impact) -> Row {
        Row { name: "x".into(), detail: "/d".into(), bytes, label: false, impact: Some(impact) }
    }

    // (tests see the source strings: Arabic)
    #[test]
    fn says_what_a_folder_holds() {
        let long_ago = now_unix() - 400 * 86400;
        let (does, mind) = effect(&item(9000, Impact { folder: true, files: 1250, images: 240, docs: 18, changed: long_ago, ..Default::default() }));
        assert!(does.contains("1,250") && does.contains("240") && does.contains("18"), "{does}");
        assert!(does.contains("آخر تعديل"), "{does}");
        assert_eq!(mind, "", "old, plain files need no second thought");
        // counting stopped early: never less than the truth
        let (does, _) = effect(&item(9000, Impact { folder: true, files: 1250, more: true, ..Default::default() }));
        assert!(does.contains("أكثر من"), "{does}");
        let (does, _) = effect(&item(0, Impact { folder: true, ..Default::default() }));
        assert_eq!(does, "مجلد فاضي");
    }

    #[test]
    fn says_what_to_think_of_first() {
        let i = Impact { folder: true, files: 3, changed: now_unix() - 7200, projects: 1, app_data: true, synced: "OneDrive".into(), ..Default::default() };
        let (does, mind) = effect(&item(10, i));
        assert_eq!(mind.lines().count(), 4, "{mind}");
        assert!(mind.contains("git") && mind.contains("OneDrive"), "{mind}");
        // (said once: as a warning, not again as a plain date)
        assert!(!does.contains("آخر تعديل"), "{does}");
    }

    #[test]
    fn says_what_a_clean_up_deletes() {
        // every suggestion the AI may ask for (group "safe" in recs.rs) has something to say
        for id in ["temp", "wintemp", "browser", "update", "dumps", "apps", "npm", "yarn", "pip", "gradle", "nuget", "cargo", "build", "recycle"] {
            assert!(!plan_effect(id).is_empty(), "{id}");
        }
        let (does, mind) = effect(&item(10, Impact { plan: "browser".into(), files: 12, ..Default::default() }));
        assert!(does.contains("12") && does.contains("Chrome") && mind.is_empty(), "{does} / {mind}");
        // emptying the bin takes the person's own files: that is a warning
        let (does, mind) = effect(&item(10, Impact { plan: "recycle".into(), files: 12, ..Default::default() }));
        assert!(does.contains("12") && !mind.is_empty(), "{does} / {mind}");
    }

    #[test]
    fn adds_up_what_was_ticked() {
        let a = item(1024, Impact { folder: true, files: 1000, ..Default::default() });
        let b = item(1024, Impact { files: 1, ..Default::default() });
        let t = total(&[&a, &b]);
        assert!(t.contains("1,001") && t.contains("2.00 KB"), "{t}");
        // an older copy of Rattib asks without saying what goes: count the items instead
        let old = Row { impact: None, ..item(1024, Impact::default()) };
        assert_eq!(effect(&old), (String::new(), String::new()));
        assert!(total(&[&a, &old]).contains("2 عنصر"), "{}", total(&[&a, &old]));
    }
}
