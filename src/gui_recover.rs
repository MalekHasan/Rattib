//! «استعادة المحذوف»: where to look, what was found, and saving it somewhere safe.
//! The work itself is done in `crate::recover`; this file puts it on the screen.

use super::*;
use crate::recover::places::{self, Place};
use crate::recover::save::{self, Look, Report};
use crate::recover::{self, Chance};
use std::path::PathBuf;

/// Rows on the screen at most. (The filters and "select all" work on everything.)
const ROWS: usize = 1000;
/// How often the list is drawn again while it still grows.
const REDRAW: Duration = Duration::from_secs(3);

#[derive(Default)]
struct Rv {
    places: Vec<Value>,
    /// the ticked files, and the search they are from
    sel: HashSet<u32>,
    gen: u64,
    running: bool,
    saving: bool,
    /// some drive could not be searched
    failed: bool,
    /// the language that what is said about the open file is in
    lang: &'static str,
    /// only the newest answer is drawn: how often the list, and a single file, were asked for
    asked: u64,
    looked: u64,
    /// goes up when a search or a save starts: how far it was before that is no news any more
    begun: u64,
    /// how many files there were when the list was drawn last, and when that was
    drawn: (u64, Option<Instant>),
    /// what is being done, and since when
    step: (String, Option<Instant>),
}

thread_local! {
    static RV: RefCell<Rv> = RefCell::new(Rv::default());
    static TICK: Timer = Timer::default();
    static TYPING: Timer = Timer::default();
}

fn rv<R>(f: impl FnOnce(&mut Rv) -> R) -> R {
    RV.with(|c| f(&mut c.borrow_mut()))
}

/// The page is on the screen (again).
pub fn open() {
    TICK.with(|t| {
        if !t.running() {
            t.start(TimerMode::Repeated, Duration::from_millis(600), tick);
        }
    });
    let lang = crate::i18n::current().code;
    if rv(|r| std::mem::replace(&mut r.lang, lang)) != lang {
        if let Some(w) = ui() {
            w.global::<S>().set_rv_cur(-1);
        }
    }
    load_places();
    tick();
    if rv(|r| r.gen > 0) {
        refresh();
        draw_sel();
    }
}

fn tick() {
    let Some(w) = ui() else { return };
    if w.global::<S>().get_page() != "recover" && !rv(|r| r.running || r.saving) {
        TICK.with(|t| t.stop());
        return;
    }
    let begun = rv(|r| r.begun);
    bg(
        |app| recover::progress(&app.recover),
        move |w, p| {
            if rv(|r| r.begun) == begun {
                draw_progress(w, &p);
            }
        },
    );
}

// ------------------------------------------------------------------ where to look

fn load_places() {
    bg(
        |_| (places::list().iter().map(Place::json).collect::<Vec<_>>(), !cfg!(windows) || platform::is_admin()),
        |w, (list, admin)| {
            w.global::<S>().set_rv_admin(admin);
            rv(|r| r.places = list);
            draw_places(w);
        },
    );
}

fn draw_places(w: &AppWindow) {
    let list = rv(|r| r.places.clone());
    let s = w.global::<S>();
    let text = |p: &Value, k: &str| p[k].as_str().unwrap_or("").to_string();
    let mut rows: Vec<RvPlace> = Vec::new();
    let drives: Vec<&Value> = list.iter().filter(|p| p["kind"] == "volume").collect();
    if drives.len() > 1 {
        let names: Vec<String> = drives.iter().map(|p| text(p, "name")).collect();
        rows.push(RvPlace {
            id: ss("all"),
            title: ss(tx("الجهاز كامل")),
            sub: ss(tr!("كل الأقراص مرة وحدة: {}", iso(&names.join("  ·  ")))),
            size: ss(fmt_size(list.iter().map(|p| p["size"].as_u64().unwrap_or(0)).sum())),
            icon: ss("monitor"),
            tag: ss(""),
        });
    }
    for p in &list {
        let (name, label, fs) = (text(p, "name"), text(p, "label"), text(p, "fs"));
        let beyond = p["kind"] == "disk";
        let mut about: Vec<&str> = Vec::new();
        if beyond {
            about.push(tx("مساحة ما إلها حرف: أقسام انحذفت أو ويندوز ما بيقدر يقراها"));
        } else if !fs.is_empty() {
            about.push(&fs);
        } else if cfg!(windows) {
            about.push(tx("النظام ما بيقدر يقرا هالقرص. لا تفرمته قبل ما ندوّر فيه"));
        } else {
            about.push(tx("موجود بالجهاز، بس مش مفتوح هلق"));
        }
        if p["removable"] == true {
            about.push(tx("خارجي"));
        }
        rows.push(RvPlace {
            id: ss(text(p, "id")),
            title: ss(iso(&if label.is_empty() || label == name { name } else { format!("{name}  {label}") })),
            sub: ss(about.join(" · ")),
            size: ss(fmt_size(p["size"].as_u64().unwrap_or(0))),
            icon: ss(if beyond { "search" } else { "drive" }),
            tag: ss(if p["wipes"] == true { "SSD" } else { "" }),
        });
    }
    // (the drive that was chosen may be unplugged by now)
    let chosen = s.get_rv_place();
    if !rows.iter().any(|r| r.id == chosen) {
        if let Some(r) = rows.first() {
            s.set_rv_place(r.id.clone());
        }
    }
    s.set_rv_places(vm(rows));
    draw_choice(w);
}

/// What there is to know about the chosen drive.
fn draw_choice(w: &AppWindow) {
    let s = w.global::<S>();
    let id = s.get_rv_place().to_string();
    let (wipes, all, beyond) = rv(|r| {
        let mine: Vec<&Value> = r.places.iter().filter(|p| id == "all" || p["id"] == id.as_str()).collect();
        (mine.iter().any(|p| p["wipes"] == true), id == "all", mine.iter().any(|p| p["kind"] == "disk") && id != "all")
    });
    // (there is no list to read quickly where no drive is)
    if beyond {
        s.set_rv_deep(true);
    }
    let rows = s.get_rv_places();
    let title = (0..rows.row_count()).filter_map(|i| rows.row_data(i)).find(|r| r.id == id.as_str()).map(|r| r.title.to_string());
    let how = if s.get_rv_deep() { tx("فحص عميق") } else { tx("فحص سريع") };
    s.set_rv_choice(ss(title.map(|t| format!("{t}  ·  {how}")).unwrap_or_default()));
    s.set_rv_warn(ss(match (wipes, all) {
        (false, _) => "",
        (true, false) => tx("هالقرص SSD، وهيك أقراص بتمسح محتوى الملف بعد دقايق من حذفه، فأغلب الملفات ما بترجع منه. اللي بيرجع غالباً: اللي بسلة المحذوفات، والملفات الصغيرة، واللي إلها نسخة بنقاط استعادة ويندوز، و«رتّب» بيدوّر فيهم كلهم."),
        (true, true) => tx("في عندك قرص SSD، وهيك أقراص بتمسح محتوى الملف بعد دقايق من حذفه، فأغلب الملفات ما بترجع منها. اللي بيرجع غالباً: اللي بسلة المحذوفات، والملفات الصغيرة، واللي إلها نسخة بنقاط استعادة ويندوز، و«رتّب» بيدوّر فيهم كلهم."),
    }));
}

pub fn pick(id: SharedString) {
    if let Some(w) = ui() {
        w.global::<S>().set_rv_place(id);
        draw_choice(&w);
    }
}

pub fn mode(deep: bool) {
    if let Some(w) = ui() {
        w.global::<S>().set_rv_deep(deep);
        draw_choice(&w);
    }
}

// ------------------------------------------------------------------ searching

pub fn start() {
    let Some(w) = ui() else { return };
    let s = w.global::<S>();
    if !s.get_rv_admin() {
        ask_admin();
        return;
    }
    let (id, deep) = (s.get_rv_place().to_string(), s.get_rv_deep());
    go(deep, move |_| {
        // (a quick search has nothing to read where no drive is)
        Ok(places::list().into_iter().filter(|p| if id == "all" { deep || p.kind == "volume" } else { p.id == id }).collect())
    });
}

/// Search a disk image instead of a drive.
pub fn image() {
    let Some(w) = ui() else { return };
    let deep = w.global::<S>().get_rv_deep();
    go(deep, |_| {
        let files = platform::pick_files(tx("اختار صورة القرص (img أو dd أو iso)"));
        let first = files.first().ok_or("")?;
        Ok(vec![Place::image(first)])
    });
}

/// Find out where to look (on a worker thread) and start there.
fn go(deep: bool, wanted: impl FnOnce(&Arc<App>) -> Result<Vec<Place>, String> + Send + 'static) {
    bg(
        move |app| wanted(app).and_then(|p| recover::start(&app.recover, p, deep)),
        |w, r| match r {
            Ok(()) => {
                rv(|r| {
                    r.sel.clear();
                    r.running = true;
                    r.drawn = (0, None);
                    // (what is still on its way belongs to the search before)
                    r.asked += 1;
                    r.looked += 1;
                    r.begun += 1;
                });
                let s = w.global::<S>();
                s.set_rv_running(true);
                s.set_rv_pct(-1.0);
                s.set_rv_title(ss(tx("عم نبلّش…")));
                s.set_rv_sub(ss(""));
                s.set_rv_note(ss(""));
                s.set_rv_info(ss(""));
                s.set_rv_more(ss(""));
                s.set_rv_empty(ss(tx("لسا عم ندوّر…")));
                s.set_rv_rows(vm(vec![]));
                s.set_rv_cats(vm(vec![]));
                s.set_rv_cat(ss("all"));
                s.set_rv_q(ss(""));
                s.set_rv_junk_n(ss(""));
                s.set_rv_gone_n(ss(""));
                s.set_rv_junk(false);
                s.set_rv_gone(false);
                s.set_rv_all(false);
                s.set_rv_cur(-1);
                s.set_rv_view(ss("list"));
                draw_sel();
                tick();
            }
            // (nothing was picked: that is an answer too)
            Err(e) if e.is_empty() => {}
            Err(e) => fail(e),
        },
    );
}

pub fn stop() {
    bg(|app| app.recover.lock().unwrap().ctl.cancel.store(true, Relaxed), |_, _| {});
    if let Some(w) = ui() {
        w.global::<S>().set_rv_title(ss(tx("عم نوقّف…")));
    }
}

/// Back to choosing a drive. (What was found stays until the next search starts.)
pub fn again() {
    if let Some(w) = ui() {
        w.global::<S>().set_rv_view(ss("pick"));
    }
    load_places();
}

/// 75 -> "1:15", 3700 -> "1:01:40"
fn clock(s: u64) -> String {
    if s >= 3600 {
        format!("{}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
    } else {
        format!("{}:{:02}", s / 60, s % 60)
    }
}

fn why(e: &str) -> String {
    match e {
        "need_admin" => tx("بده صلاحيات المسؤول").into(),
        "no_names" => tx("ما فيه قائمة ملفات بنعرف نقراها، جرّب الفحص العميق").into(),
        "drive_gone" => tx("القرص ما عاد يرد، يمكن انفصل").into(),
        "full" => tx("ما ضل مساحة بالمكان اللي اخترته").into(),
        e => err_text(e),
    }
}

fn draw_progress(w: &AppWindow, p: &Value) {
    let n = |k: &str| p[k].as_u64().unwrap_or(0);
    let (running, saving, found) = (p["running"] == true, p["saving"] == true, n("found"));
    let (what, on, i, of) = (p["step"].as_str().unwrap_or(""), p["on"].as_str().unwrap_or(""), n("n"), n("of"));
    let (done, total) = (n("done"), n("total"));
    let (was_running, was_saving, since) = rv(|r| {
        let was = (r.running, r.saving);
        (r.running, r.saving, r.gen) = (running, saving, n("gen"));
        let step = if saving { "save".to_string() } else { format!("{what} {on} {i}") };
        if r.step.0 != step {
            r.step = (step, Some(Instant::now()));
        }
        (was.0, was.1, r.step.1.map_or(0, |t| t.elapsed().as_secs()))
    });
    let s = w.global::<S>();
    s.set_rv_running(running);
    s.set_rv_saving(saving);
    if running || saving {
        let part = if total > 0 { (done as f64 / total as f64).min(1.0) } else { -1.0 };
        s.set_rv_pct(part as f32);
        let on = iso(on);
        s.set_rv_title(ss(match what {
            "check" => tr!("عم نشوف شو اللي لسا محتواه موجود على {}", on),
            "content" => tr!("عم نفتّش المساحة الفاضية على {} حتة حتة", on),
            "points" => tr!("عم ندوّر بنقاط استعادة ويندوز على {}", on),
            "save" => tr!("عم نرجّع {}", on),
            _ => tr!("عم نقرا قائمة الملفات على {}", on),
        }));
        let mut says: Vec<String> = Vec::new();
        if of > 1 {
            says.push(if saving { tr!("ملف {} من {}", n0(i), n0(of)) } else { tr!("قرص {} من {}", i, of) });
        }
        if running {
            says.push(tr!("لقينا {}", files_text(found)));
        }
        if matches!(what, "content" | "save") && total > 0 {
            says.push(iso(&format!("{} / {}", fmt_size(done), fmt_size(total))));
        }
        if running {
            says.push(tr!("صار إلنا {}", clock(n("secs"))));
        }
        // (the first seconds say little about the rest)
        if part > 0.01 && since >= 8 && matches!(what, "content" | "save") {
            says.push(tr!("باقي تقريباً {}", clock((since as f64 * (1.0 - part) / part) as u64)));
        }
        if n("bad") > 0 {
            says.push(tr!("{} ما انقرت (القرص فيه خراب)", sz(n("bad"))));
        }
        s.set_rv_sub(ss(says.join("  ·  ")));
    }
    let failed: Vec<String> = p["failed"].as_array().into_iter().flatten().map(|f| format!("{} ({})", iso(f[0].as_str().unwrap_or("")), why(f[1].as_str().unwrap_or("")))).collect();
    let mixed: Vec<String> = p["mixed"].as_array().into_iter().flatten().filter_map(|m| m.as_str().map(iso)).collect();
    let mut notes: Vec<String> = Vec::new();
    if !failed.is_empty() {
        notes.push(tr!("ما قدرنا نفتّش: {}", failed.join(tx("، "))));
    }
    if !mixed.is_empty() {
        notes.push(tr!("على {} بيطلعوا كمان ملفات لسا موجودة: ما بنقدر نعرف أي مساحة فيه فاضية.", mixed.join(tx("، "))));
    }
    s.set_rv_note(ss(notes.join("\n")));
    rv(|r| r.failed = !failed.is_empty());

    if was_running && !running {
        refresh();
        if s.get_page() == "recover" && found == 0 && !failed.is_empty() {
            toast(tx("ما قدرنا ندوّر هون. السبب مكتوب فوق."), true);
        } else if s.get_page() == "recover" {
            toast(tr!("خلص التدوير ✓ {}", clock(n("secs"))), false);
        } else {
            toast(tx("خلص التدوير على الملفات المحذوفة ✓ شوفها من «استعادة المحذوف»"), false);
        }
    } else if running && rv(|r| r.drawn.0 != found && r.drawn.1.is_none_or(|t| t.elapsed() > REDRAW)) {
        refresh();
    }
    if was_saving && !saving {
        bg(|app| app.recover.lock().unwrap().saved.take(), |_, r| {
            if let Some(r) = r {
                saved(r);
            }
        });
    }
}

// ------------------------------------------------------------------ the list

/// What the filters ask for.
fn query(s: &S) -> Value {
    let sort = ["best", "size", "date", "name"][s.get_rv_sort().clamp(0, 3) as usize];
    json!({
        "q": s.get_rv_q().as_str(),
        "cat": s.get_rv_cat().as_str(),
        "sort": sort,
        "junk": s.get_rv_junk(),
        "gone": s.get_rv_gone(),
        "limit": ROWS,
    })
}

fn refresh() {
    let Some(w) = ui() else { return };
    let q = query(&w.global::<S>());
    let asked = rv(|r| {
        r.asked += 1;
        r.drawn.1 = Some(Instant::now());
        r.asked
    });
    bg(
        move |app| (recover::list(&app.recover, &q), app.recover.lock().unwrap().found.len() as u64),
        move |w, (l, found)| {
            if rv(|r| {
                let newest = r.asked == asked;
                if newest {
                    r.drawn.0 = found;
                }
                newest
            }) {
                draw_list(w, &l);
            }
        },
    );
}

fn state_of(key: &str) -> i32 {
    match key {
        "full" => 3,
        "good" => 2,
        "poor" => 1,
        _ => 0,
    }
}

/// Where a file was: its folder, and what else there is to say about that.
fn place_text(f: &Value) -> String {
    let on = f["on"].as_str().unwrap_or("");
    let how = match f["how"].as_str().unwrap_or("") {
        "content" => return tr!("لقيناه من محتواه، بدون اسم ({})", iso(on)),
        "lost" => tx("من قسم انحذف أو انفرمت"),
        "bin" => tx("لسا بسلة المحذوفات"),
        "point" => tx("من نقطة استعادة"),
        _ => "",
    };
    let sep = std::path::MAIN_SEPARATOR;
    let folder = f["folder"].as_str().unwrap_or("");
    let path = match folder.strip_prefix('?') {
        Some(rest) => format!("{on}{sep}…{rest}"),
        None => format!("{}{sep}{folder}", on.trim_end_matches(sep)),
    };
    if how.is_empty() {
        iso(&path)
    } else {
        format!("{}  ·  {how}", iso(&path))
    }
}

fn row(f: &Value, sel: &HashSet<u32>) -> RvRow {
    let id = f["id"].as_u64().unwrap_or(0) as u32;
    let cat = f["cat"].as_str().unwrap_or("other");
    let (deleted, changed) = (f["deleted"].as_i64().unwrap_or(0), f["mtime"].as_i64().unwrap_or(0));
    RvRow {
        id: id as i32,
        name: ss(f["name"].as_str().unwrap_or("")),
        place: ss(place_text(f)),
        size: ss(fmt_size(f["size"].as_u64().unwrap_or(0))),
        date: ss(if deleted > 0 {
            tr!("انحذف {}", ago(deleted))
        } else if changed > 0 {
            ago(changed)
        } else {
            String::new()
        }),
        icon: ss(if cat == "other" { "file" } else { cat }),
        tint: cat_color(cat),
        state: state_of(f["chance"].as_str().unwrap_or("")),
        sel: sel.contains(&id),
    }
}

fn draw_list(w: &AppWindow, l: &Value) {
    let s = w.global::<S>();
    let (total, gone, junk) = (l["total"].as_u64().unwrap_or(0), l["gone"].as_u64().unwrap_or(0), l["junk"].as_u64().unwrap_or(0));
    let items = l["items"].as_array().cloned().unwrap_or_default();
    let rows: Vec<RvRow> = rv(|r| items.iter().map(|f| row(f, &r.sel)).collect());
    s.set_rv_all(!rows.is_empty() && rows.iter().all(|r| r.sel) && total <= rv(|r| r.sel.len()) as u64);
    s.set_rv_info(ss(format!("{}  ·  {}", files_text(total), sz(l["bytes"].as_u64().unwrap_or(0)))));
    s.set_rv_more(ss(if total > rows.len() as u64 { tr!("بنعرض أول {} من {}", n0(rows.len() as u64), n0(total)) } else { String::new() }));
    s.set_rv_junk_n(ss(if junk > 0 { tr!("ملفات النظام والبرامج ({})", n0(junk)) } else { String::new() }));
    s.set_rv_gone_n(ss(if gone > 0 { tr!("اللي محتواها ضاع ({})", n0(gone)) } else { String::new() }));
    let filtered = !s.get_rv_q().is_empty() || s.get_rv_cat() != "all";
    s.set_rv_empty(ss(if s.get_rv_running() {
        tx("لسا عم ندوّر…").to_string()
    } else if filtered {
        tx("ما في شي بهالفلتر. جرّب كلمة ثانية أو نوع ثاني.").to_string()
    } else if gone > 0 && !s.get_rv_gone() {
        tr!("لقينا أسماء {}، بس محتواهم ما عاد موجود على القرص: يا إما انكتب شي مكانه، يا إما القرص SSD ومسحه لحاله. هدول ما في برنامج بيرجّعهم.", files_text(gone))
    } else if rv(|r| r.failed) {
        tx("ما قدرنا ندوّر هون. السبب مكتوب فوق.").to_string()
    } else {
        tx("ما لقينا ملفات محذوفة هون. إذا ملفك كان على هالقرص جرّب الفحص العميق.").to_string()
    }));
    let count = |k: &str| l["cats"].as_array().into_iter().flatten().find(|c| c[0] == k).and_then(|c| c[1].as_u64()).unwrap_or(0);
    let mut cats = vec![RvCat { id: ss("all"), text: ss(cat_label("all")), n: ss(""), c: Color::from_argb_u8(0, 0, 0, 0) }];
    for k in ["image", "video", "audio", "doc", "archive", "app", "other"] {
        // (a kind that is chosen stays, even if nothing of it is left)
        if count(k) > 0 || s.get_rv_cat() == k {
            cats.push(RvCat { id: ss(k), text: ss(cat_label(k)), n: ss(n0(count(k))), c: cat_color(k) });
        }
    }
    s.set_rv_cats(vm(vis(cats)));
    s.set_rv_rows(vm(rows));
}

pub fn set_cat(id: SharedString) {
    if let Some(w) = ui() {
        w.global::<S>().set_rv_cat(id);
    }
    refresh();
}

/// Something about the filters changed (a moment ago: the person may still be typing).
pub fn filter() {
    TYPING.with(|t| t.start(TimerMode::SingleShot, Duration::from_millis(180), refresh));
}

// ------------------------------------------------------------------ ticking files

fn draw_sel() {
    let sel = rv(|r| r.sel.clone());
    let n = sel.len();
    bg(
        move |app| recover::sum(&app.recover, &sel),
        move |w, (files, bytes)| {
            if rv(|r| r.sel.len()) != n {
                return;
            }
            let s = w.global::<S>();
            s.set_rv_sel(files as i32);
            s.set_rv_sel_text(ss(if files > 0 { tr!("محدد {} · {}", files_text(files), sz(bytes)) } else { tx("علّم على الملفات اللي بدك ترجّعها").into() }));
        },
    );
}

/// The ticks on the screen as they should be.
fn show_sel(w: &AppWindow) {
    let m = w.global::<S>().get_rv_rows();
    rv(|r| {
        for i in 0..m.row_count() {
            if let Some(mut x) = m.row_data(i) {
                let on = r.sel.contains(&(x.id as u32));
                if x.sel != on {
                    x.sel = on;
                    m.set_row_data(i, x);
                }
            }
        }
    });
}

pub fn toggle(id: i32, on: bool) {
    rv(|r| if on { r.sel.insert(id as u32) } else { r.sel.remove(&(id as u32)) });
    if let Some(w) = ui() {
        show_sel(&w);
        if !on {
            w.global::<S>().set_rv_all(false);
        }
    }
    draw_sel();
}

/// Everything the filters show, not only the rows on the screen.
pub fn toggle_all(on: bool) {
    let Some(w) = ui() else { return };
    w.global::<S>().set_rv_all(on);
    let q = query(&w.global::<S>());
    bg(
        move |app| recover::all_ids(&app.recover, &q),
        move |w, ids| {
            rv(|r| {
                for i in ids {
                    if on {
                        r.sel.insert(i);
                    } else {
                        r.sel.remove(&i);
                    }
                }
            });
            show_sel(w);
            draw_sel();
        },
    );
}

// ------------------------------------------------------------------ a look at one file

fn says(c: Chance) -> &'static str {
    match c {
        Chance::Full => tx("شفنا محتواه: موجود، ومطابق لنوع الملف."),
        Chance::Good => tx("مكانه على القرص لسا فاضي، فالأغلب إنه كامل."),
        Chance::Poor => tx("في قسم منه انكتب مكانه شي ثاني، أو مش أكيدين إنه محتواه. ممكن يفتح وممكن لأ."),
        Chance::Gone => tx("محتواه ما عاد موجود على القرص. ما في شي نرجّعه."),
    }
}

pub fn look(id: i32) {
    let Some(w) = ui() else { return };
    let s = w.global::<S>();
    let rows = s.get_rv_rows();
    let Some(at) = (0..rows.row_count()).find(|i| rows.row_data(*i).is_some_and(|r| r.id == id)) else { return };
    let Some(r) = rows.row_data(at) else { return };
    let info = [iso(&r.size), r.date.to_string()].into_iter().filter(|x| !x.is_empty()).collect::<Vec<_>>().join(" · ");
    s.set_rv_cur(id);
    s.set_rv_cur_name(r.name.clone());
    s.set_rv_cur_place(r.place.clone());
    s.set_rv_cur_info(ss(&info));
    s.set_rv_cur_icon(r.icon.clone());
    s.set_rv_cur_tint(r.tint);
    s.set_rv_cur_state(r.state);
    s.set_rv_cur_says(ss(""));
    s.set_rv_cur_kind(0);
    s.set_rv_cur_busy(true);
    let (gen, looked) = rv(|r| {
        r.looked += 1;
        (r.gen, r.looked)
    });
    bg(
        move |app| save::preview(&app.recover, gen, id as u32, 520),
        move |w, p| {
            if rv(|r| r.looked) != looked {
                return;
            }
            let s = w.global::<S>();
            s.set_rv_cur_busy(false);
            let Some((look, chance)) = p else { return };
            match look {
                Look::Picture { rgba, w: pw, h: ph, real } => {
                    let px = slint::SharedPixelBuffer::<slint::Rgba8Pixel>::clone_from_slice(&rgba, pw, ph);
                    s.set_rv_cur_img(slint::Image::from_rgba8(px));
                    s.set_rv_cur_info(ss(format!("{info} · {}", iso(&format!("{} × {}", real.0, real.1)))));
                    s.set_rv_cur_kind(1);
                }
                Look::Text(t) => {
                    s.set_rv_cur_text(ss(t));
                    s.set_rv_cur_kind(2);
                }
                Look::None => {}
            }
            let state = state_of(chance.key());
            s.set_rv_cur_state(state);
            s.set_rv_cur_says(ss(says(chance)));
            // (looking into it may have told more than the list knew)
            let rows = s.get_rv_rows();
            for i in 0..rows.row_count() {
                if let Some(mut r) = rows.row_data(i).filter(|r| r.id == id && r.state != state) {
                    r.state = state;
                    rows.set_row_data(i, r);
                }
            }
        },
    );
}

// ------------------------------------------------------------------ bringing files back

/// `id`: one file, or -1 for the ticked ones.
pub fn save(id: i32) {
    let ids: Vec<u32> = if id >= 0 { vec![id as u32] } else { rv(|r| r.sel.iter().copied().collect()) };
    if ids.is_empty() {
        toast(tx("حدّد شي أول"), true);
        return;
    }
    let gen = rv(|r| r.gen);
    bg(
        move |app| {
            let dir = if platform::can_pick() { platform::pick_folder_for(tx("وين نحفظ الملفات اللي بترجع؟ (الأحسن على قرص ثاني)")) } else { Some(platform::inbox_dir()) }?;
            let _ = std::fs::create_dir_all(&dir);
            let on = save::on_searched_drive(&app.recover, &ids, &dir);
            Some((ids, dir, on))
        },
        move |_, r| match r {
            Some((ids, dir, None)) => save_to(gen, ids, dir),
            Some((ids, dir, Some(drive))) => {
                modal(
                    ModalSpec {
                        title: tx("هالمجلد على نفس القرص اللي عم نسترجع منه").into(),
                        body: tr!("كل شي بينكتب هلق على {} ممكن ينكتب فوق ملفات لسا ما رجعت، ووقتها بتضيع عن جد. الأحسن تختار قرص ثاني أو فلاشة USB.", iso(&drive)),
                        note: tx("إذا ما عندك غير هالقرص، رجّع أهم ملفاتك أول.").into(),
                        list: vec![iso(&dir.to_string_lossy())],
                        ok: tx("احفظ هون على أي حال").into(),
                        danger: false,
                    },
                    Pending::RecoverSave(gen, ids, dir),
                );
            }
            None => {}
        },
    );
}

pub fn save_to(gen: u64, ids: Vec<u32>, dir: PathBuf) {
    let folders = ui().is_none_or(|w| w.global::<S>().get_rv_folders());
    bg(
        move |app| save::start(&app.recover, gen, ids, dir, folders),
        |w, r| match r {
            Ok(()) => {
                rv(|r| {
                    r.saving = true;
                    r.begun += 1;
                });
                w.global::<S>().set_rv_saving(true);
                tick();
            }
            Err(e) => fail(e),
        },
    );
}

/// How it went, and the way to the files.
fn saved(r: Report) {
    let mut notes: Vec<String> = Vec::new();
    if r.empty > 0 {
        notes.push(tr!("{} ما حفظناهم: ما كان ضايل فيهم ولا إشي (القرص مسح محتواهم).", files_text(r.empty)));
    }
    if r.partly > 0 {
        notes.push(tr!("{} يمكن يكونوا ناقصين أو ما يفتحوا.", files_text(r.partly)));
    }
    if r.stopped {
        notes.push(tx("وقّفنا قبل ما نخلّصهم كلهم.").into());
    }
    if !r.failed.is_empty() {
        notes.push(tr!("{} ما انحفظوا:", files_text(r.failed.len() as u64)));
    }
    let title = if r.saved > 0 { tr!("رجع {} ✓", files_text(r.saved)) } else { tx("ما رجع ولا ملف").to_string() };
    let body = if r.saved > 0 { tr!("{} بهالمجلد: {}", sz(r.bytes), iso(&r.dir.to_string_lossy())) } else { String::new() };
    let list = r.failed.iter().take(12).map(|(n, e)| format!("{n} — {}", why(e))).collect();
    let ok = if r.saved > 0 { tx("افتح المجلد") } else { "" };
    modal(ModalSpec { title, body, note: notes.join("\n"), list, ok: ok.into(), danger: false }, Pending::RecoverOpen(r.dir));
    if let Some(w) = ui() {
        w.global::<S>().set_modal_cancel(ss(tx("تمام")));
    }
}

pub fn open_folder(dir: PathBuf) {
    if let Err(e) = platform::open_path(&dir) {
        fail(e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_and_places() {
        assert_eq!((clock(5), clock(75), clock(3700)), ("0:05".into(), "1:15".into(), "1:01:40".into()));
        let sep = std::path::MAIN_SEPARATOR;
        let f = |on: &str, folder: &str, how: &str| place_text(&json!({"on": on, "folder": folder, "how": how})).replace(['\u{2066}', '\u{2069}'], "");
        assert_eq!(f("C:", "Users", "table"), format!("C:{sep}Users"));
        assert_eq!(f("C:", &format!("?{sep}sub"), "table"), format!("C:{sep}…{sep}sub"));
        assert!(f("C:", "x", "bin").starts_with(&format!("C:{sep}x  ·  ")));
        assert!(!f("C:", "", "content").contains(sep));
    }
}
