//! «أداء الجهاز»: Task-Manager style live graphs, the full hardware
//! inventory and disk health. Data comes from `sysmon`; this file only
//! turns it into Slint models once a second while the page is open.

use super::*;
use crate::sysmon::{self, DiskSpec, Health, Monitor, Series, Specs, HIST};
use std::cell::Cell;
use std::fmt::Write as _;

thread_local! {
    static TICK: Timer = Timer::default();
    static SPECS_DRAWN: Cell<u64> = const { Cell::new(u64::MAX) };
    static GRAPH: Cell<(f32, f32)> = const { Cell::new((800.0, 360.0)) };
}

const SPARK: (f32, f32) = (66.0, 44.0);

pub fn graph_size(w: f32, h: f32) {
    if w < 10.0 || h < 10.0 {
        return;
    }
    let old = GRAPH.with(|c| c.replace((w, h)));
    if (old.0 - w).abs() > 0.5 || (old.1 - h).abs() > 0.5 {
        draw();
    }
}

const C_CPU: u32 = 0x0ea5e9;
const C_MEM: u32 = 0x8b5cf6;
const C_DISK: u32 = 0x10b981;
const C_NET: u32 = 0xf59e0b;
const C_NET2: u32 = 0xc2410c;
const C_GPU: u32 = 0xf43f5e;

pub fn open() {
    sysmon::touch();
    let _ = sysmon::shared();
    TICK.with(|t| {
        if !t.running() {
            t.start(TimerMode::Repeated, std::time::Duration::from_millis(1000), tick);
        }
    });
    SPECS_DRAWN.with(|c| c.set(u64::MAX));
    draw();
    // the first samples arrive within a second; draw again quickly
    later(350, draw);
}

fn tick() {
    let Some(w) = ui() else { return };
    if w.global::<S>().get_page() != "perf" {
        TICK.with(|t| t.stop());
        return;
    }
    draw();
}

pub fn select(id: &str) {
    if let Some(w) = ui() {
        w.global::<S>().set_perf_sel(ss(id));
    }
    draw();
}

pub fn set_tab(id: &str) {
    if let Some(w) = ui() {
        w.global::<S>().set_perf_tab(ss(id));
    }
    SPECS_DRAWN.with(|c| c.set(u64::MAX));
    draw();
}

pub fn refresh() {
    sysmon::refresh_specs();
    toast(tx("عم نعيد قراءة مواصفات الجهاز…"), false);
}

pub fn copy() {
    let snap = sysmon::shared().lock().unwrap().clone();
    let Some(sp) = snap.specs.as_ref() else { return };
    let (admin, win) = g(|g| (g.admin, g.os_windows));
    let mut out = String::from(tx("مواصفات الجهاز — من برنامج «رتّب»\n"));
    for gr in groups(sp, &snap, admin, win) {
        let _ = writeln!(out, "\n■ {}{}", gr.title, if gr.sub.is_empty() { String::new() } else { format!(" — {}", gr.sub) });
        for (k, v) in &gr.rows {
            let _ = writeln!(out, "  {k}: {v}");
        }
        if let Some(h) = &gr.health {
            if h.known {
                let _ = writeln!(out, "  {}", tr!("صحة الديسك: {}% ({})", (h.pct * 100.0).round(), h.status));
            }
        }
    }
    let out = out.replace(['\u{2066}', '\u{2069}'], "");
    match platform::set_clipboard(&out) {
        Ok(_) => toast(tx("نسخنا كل المواصفات ✓ الصقها وين ما بدك (Ctrl+V)"), false),
        Err(e) => fail(e),
    }
}

// ------------------------------------------------------------------ formatting

fn pct(v: f32) -> String {
    format!("{}%", v.round() as i64)
}

fn ghz(mhz: f64) -> String {
    if mhz <= 0.0 {
        return String::new();
    }
    format!("{:.2} GHz", mhz / 1000.0)
}

fn rate(bps: f64) -> String {
    if bps < 1.0 {
        return "0 KB/s".into();
    }
    format!("{}/s", fmt_size(bps as u64))
}

fn bits(bps: f64) -> String {
    let b = bps.max(0.0);
    if b >= 1e9 {
        format!("{:.1} Gbps", b / 1e9)
    } else if b >= 1e6 {
        format!("{:.1} Mbps", b / 1e6)
    } else {
        format!("{:.0} Kbps", b / 1e3)
    }
}

/// A round axis maximum for network graphs, like Task Manager.
fn nice_max(v: f64) -> f64 {
    let steps = [1e5, 5e5, 1e6, 5e6, 1e7, 5e7, 1e8, 5e8, 1e9, 5e9, 1e10];
    steps.iter().copied().find(|s| *s >= v).unwrap_or(1e11)
}

fn uptime(s: u64) -> String {
    format!("{}:{:02}:{:02}:{:02}", s / 86400, s / 3600 % 24, s / 60 % 60, s % 60)
}

fn date(unix: i64) -> String {
    if unix <= 0 {
        return String::new();
    }
    // civil-from-days (Howard Hinnant)
    let z = unix.div_euclid(86400) + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{d}/{m}/{y}")
}

/// Registry driver dates look like "6-14-2023" (month-day-year).
fn driver_date(s: &str) -> String {
    let p: Vec<&str> = s.split(['-', '/']).collect();
    if p.len() == 3 && p[2].len() == 4 {
        format!("{}/{}/{}", p[1], p[0], p[2])
    } else {
        s.to_string()
    }
}

fn mem_size(b: u64) -> String {
    // installed RAM / VRAM read nicer as whole GB
    if b >= GB && b % (GB / 4) == 0 {
        let g = b as f64 / GB as f64;
        if (g - g.round()).abs() < 0.01 {
            return format!("{} GB", g.round() as u64);
        }
    }
    fmt_size(b)
}

fn kv(k: &str, v: impl Into<String>) -> KV {
    KV { k: ss(k), v: ss(v.into()) }
}

/// Items are listed in right-to-left visual order (the first reading item last).
fn row(mut items: Vec<KV>) -> KVRow {
    if !crate::i18n::rtl() {
        items.reverse();
    }
    KVRow { items: vm(items) }
}

/// Area + line path commands in pixel coordinates of a `w`×`h` box.
fn paths(s: &Series, max: f32, (w, h): (f32, f32)) -> (String, String) {
    let n = s.0.len();
    if n < 2 || max <= 0.0 {
        return (String::new(), String::new());
    }
    let step = w / (HIST - 1) as f32;
    let mut line = String::with_capacity(n * 14);
    let mut last_x = 0.0;
    // newest sample at the reading start: left for Arabic, right for English (like Task Manager)
    let rtl = crate::i18n::rtl();
    for (i, v) in s.0.iter().rev().enumerate() {
        let x = if rtl { i as f32 * step } else { w - i as f32 * step };
        let y = (h - v / max * h).clamp(1.0, h - 1.0);
        let _ = write!(line, "{}{:.1} {:.1} ", if i == 0 { "M" } else { "L" }, x, y);
        last_x = x;
    }
    let first_x = if rtl { 0.0 } else { w };
    let area = format!("{line}L{last_x:.1} {h:.1} L{first_x:.1} {h:.1} Z");
    (area, line)
}

fn bus_text(d: &DiskSpec) -> String {
    match (d.kind.as_str(), d.bus.as_str()) {
        ("", "") => String::new(),
        (k, "") => k.to_string(),
        ("", b) => b.to_string(),
        (k, b) => format!("{k} ({b})"),
    }
}

fn disk_title(idx: u32, letters: &str) -> String {
    if letters.is_empty() || letters == "/" {
        tr!("الديسك {}", iso(&idx.to_string()))
    } else {
        tr!("الديسك {}", iso(&format!("{idx} ({letters})")))
    }
}

// ------------------------------------------------------------------ disk health view

fn health_view(d: Option<&DiskSpec>, admin: bool, win: bool) -> DiskHealth {
    let mut v = DiskHealth { show: true, ..Default::default() };
    v.rows = vm(vec![]);
    let Some(h) = d.and_then(|d| d.health.as_ref()) else {
        v.admin_hint = win && !admin;
        v.note = ss(if win && !admin {
            tx("ويندوز بيطلب صلاحيات المسؤول لقراءة صحة بعض الأقراص.")
        } else {
            tx("هالديسك ما بيعطي معلومات عن صحته (بعض أقراص USB ووحدات RAID ما بتدعمها).")
        });
        return v;
    };
    let p = h.pct.min(100);
    v.known = true;
    v.pct = p as f32 / 100.0;
    v.good = ss(tr!("سليم {}", iso(&format!("{p}%"))));
    v.bad = ss(tr!("مستهلك أو فيه أعطال {}", iso(&format!("{}%", 100 - p))));
    let (status, level) = match h.status {
        "bad" => (tx("خطر — خذ نسخة احتياطية"), 2),
        "warn" => (tx("انتبه"), 1),
        _ => (tx("ممتاز"), 0),
    };
    v.status = ss(status);
    v.level = level;
    let mut note = match (h.source, h.estimated) {
        ("NVMe", _) => tx("النسبة من قراءة الديسك نفسه (NVMe). الجزء «المستهلك» هو اللي انصرف من عمر الكتابة اللي بتضمنه الشركة، مش ملفات خربانة.").to_string(),
        (_, false) => tx("النسبة من قراءة SMART: كم بقي من عمر الديسك حسب الشركة المصنعة.").to_string(),
        _ => tx("النسبة تقدير من عدد القطاعات التالفة بقراءة SMART. 100% يعني ما في ولا قطاع تالف.").to_string(),
    };
    let bad_sectors = h.reallocated.unwrap_or(0) + h.pending.unwrap_or(0);
    if bad_sectors > 0 {
        note.push_str(&tr!(" في {} قطاع تالف — الأفضل تاخد نسخة احتياطية لملفاتك المهمة.", iso(&n0(bad_sectors))));
    }
    v.note = ss(note);
    v.rows = vm(health_rows(h));
    v
}

fn health_rows(h: &Health) -> Vec<KV> {
    let mut r = Vec::new();
    if let Some(t) = h.temp_c {
        r.push(kv(tx("الحرارة"), format!("{t}°C")));
    }
    if let Some(x) = h.hours {
        r.push(kv(tx("ساعات التشغيل"), tr!("{} ساعة", iso(&n0(x)))));
    }
    if let Some(x) = h.written.filter(|x| *x > 0) {
        r.push(kv(tx("بيانات انكتبت عليه"), fmt_size(x)));
    }
    if let Some(x) = h.read.filter(|x| *x > 0) {
        r.push(kv(tx("بيانات انقرأت منه"), fmt_size(x)));
    }
    if let Some(x) = h.spare {
        r.push(kv(tx("المساحة الاحتياطية"), format!("{x}%")));
    }
    if let Some(x) = h.reallocated {
        r.push(kv(tx("قطاعات تالفة (مستبدلة)"), n0(x)));
    }
    if let Some(x) = h.pending {
        r.push(kv(tx("قطاعات مشكوك فيها"), n0(x)));
    }
    if let Some(x) = h.errors {
        r.push(kv(tx("أخطاء قراءة/كتابة"), n0(x)));
    }
    if let Some(x) = h.unsafe_shutdowns {
        r.push(kv(tx("مرات انطفى فجأة"), n0(x)));
    }
    r
}

// ------------------------------------------------------------------ live page

struct Dev {
    id: String,
    title: String,
    model: String,
    sub: String,
    sub2: String,
    c: u32,
    series: Series,
    max: f32,
}

fn devices(m: &Monitor) -> Vec<Dev> {
    let sp = m.specs.as_ref();
    let mut v = Vec::new();
    let cpu_now = m.cpu.last();
    v.push(Dev {
        id: "cpu".into(),
        title: tx("المعالج").into(),
        model: sp.map(|s| s.cpu.clone()).unwrap_or_default(),
        sub: [pct(cpu_now), ghz(if m.cpu_mhz > 0.0 { m.cpu_mhz } else { sp.map(|s| s.cpu_mhz as f64).unwrap_or(0.0) })].iter().filter(|x| !x.is_empty()).cloned().collect::<Vec<_>>().join("   "),
        sub2: String::new(),
        c: C_CPU,
        series: m.cpu.clone(),
        max: 100.0,
    });
    let used = m.mem_total.saturating_sub(m.mem_avail);
    v.push(Dev {
        id: "mem".into(),
        title: tx("الذاكرة").into(),
        model: sp.map(|s| format!("{} {}", mem_size(s.ram_installed.max(m.mem_total)), s.ram_kind).trim().to_string()).unwrap_or_default(),
        sub: format!("{:.1}/{:.1} GB ({})", used as f64 / GB as f64, m.mem_total as f64 / GB as f64, pct(m.mem.last())),
        sub2: String::new(),
        c: C_MEM,
        series: m.mem.clone(),
        max: 100.0,
    });
    // disks: live counters matched with the inventory by index
    let mut idxs: Vec<u32> = m.disks.iter().map(|d| d.index).collect();
    if let Some(s) = sp {
        idxs.extend(s.disks.iter().map(|d| d.index));
    }
    idxs.sort();
    idxs.dedup();
    for i in idxs {
        let live = m.disks.iter().find(|d| d.index == i);
        let spec = sp.and_then(|s| s.disks.iter().find(|d| d.index == i));
        if spec.is_none() && sp.is_some() && cfg!(windows) {
            continue;
        }
        let letters = spec.map(|d| d.letters.clone()).filter(|l| !l.is_empty()).or_else(|| live.map(|d| d.label.clone())).unwrap_or_default();
        let mut sub2 = live.map(|d| iso(&pct(d.active))).unwrap_or_default();
        if let Some(h) = spec.and_then(|d| d.health.as_ref()) {
            sub2 = tr!("{}  ·  صحة {}", sub2, iso(&format!("{}%", h.pct)));
        }
        v.push(Dev {
            id: format!("disk{i}"),
            title: disk_title(i, &letters),
            model: spec.map(|d| d.model.clone()).unwrap_or_default(),
            sub: spec.map(bus_text).filter(|s| !s.is_empty()).unwrap_or_else(|| spec.map(|d| fmt_size(d.size)).unwrap_or_default()),
            sub2,
            c: C_DISK,
            series: live.map(|d| d.hist.clone()).unwrap_or_default(),
            max: 100.0,
        });
    }
    for (i, n) in m.nets.iter().enumerate() {
        let peak = n.rx.0.iter().chain(n.tx.0.iter()).fold(0f32, |a, b| a.max(*b)) as f64;
        let mut series = n.rx.clone();
        // the sidebar thumbnail shows the busier direction
        if n.tx.0.iter().sum::<f32>() > n.rx.0.iter().sum::<f32>() {
            series = n.tx.clone();
        }
        v.push(Dev {
            id: format!("net{i}"),
            title: tx("الشبكة").into(),
            model: n.name.clone(),
            sub: n.name.clone(),
            sub2: iso(&format!("↓ {}   ↑ {}", bits(n.rx_bps * 8.0), bits(n.tx_bps * 8.0))),
            c: C_NET,
            series,
            max: nice_max(peak) as f32,
        });
    }
    if let Some(s) = sp {
        for (i, gs) in s.gpus.iter().enumerate() {
            let live = m.gpus.iter().find(|x| x.luid.eq_ignore_ascii_case(&gs.luid));
            v.push(Dev {
                id: format!("gpu{i}"),
                title: tr!("كرت الشاشة {}", iso(&i.to_string())),
                model: gs.name.clone(),
                sub: gs.name.clone(),
                sub2: live.map(|l| iso(&pct(l.util))).unwrap_or_default(),
                c: C_GPU,
                series: live.map(|l| l.hist.clone()).unwrap_or_default(),
                max: 100.0,
            });
        }
    }
    v
}

/// Update a model in place when the row count is unchanged, so hover state
/// and scroll positions survive the once-a-second refresh.
fn sync_model<T: Clone + 'static>(cur: ModelRc<T>, rows: Vec<T>, set: impl FnOnce(ModelRc<T>)) {
    if let Some(vm) = cur.as_any().downcast_ref::<VecModel<T>>() {
        if vm.row_count() == rows.len() {
            for (i, r) in rows.into_iter().enumerate() {
                vm.set_row_data(i, r);
            }
            return;
        }
    }
    set(super::vm(rows));
}

fn draw() {
    let Some(w) = ui() else { return };
    let s = w.global::<S>();
    sysmon::touch();
    let m = sysmon::shared().lock().unwrap().clone();
    let (admin, win) = g(|g| (g.admin, g.os_windows));
    s.set_perf_ready(m.specs.is_some() || m.samples >= 3);
    let tab = s.get_perf_tab().to_string();
    s.set_perf_sub(ss(if tab == "specs" {
        tx("كل قطعة بجهازك: المعالج، الذاكرة، كرت الشاشة، الأقراص وصحتها.")
    } else if cfg!(windows) {
        tx("قراءات مباشرة كل ثانية من عدّادات ويندوز نفسها — نفس مصدر «مدير المهام».")
    } else {
        tx("قراءات مباشرة كل ثانية من النظام نفسه: المعالج، الذاكرة، الأقراص والشبكة.")
    }));

    if tab == "specs" {
        if let Some(sp) = m.specs.as_ref() {
            if SPECS_DRAWN.with(|c| c.replace(m.specs_gen)) != m.specs_gen {
                let gs = groups(sp, &m, admin, win);
                // balance two columns by row count; the right column (RTL) fills first
                let (mut right, mut left) = (Vec::new(), Vec::new());
                let (mut hr, mut hl) = (0usize, 0usize);
                for gr in gs {
                    let wgt = gr.rows.len() + 3 + if gr.health.is_some() { 4 } else { 0 };
                    let sg = gr.into_view();
                    if hr <= hl {
                        hr += wgt;
                        right.push(sg);
                    } else {
                        hl += wgt;
                        left.push(sg);
                    }
                }
                s.set_spec_right(vm(right));
                s.set_spec_left(vm(left));
            }
        }
        return;
    }

    let devs = devices(&m);
    let mut sel = s.get_perf_sel().to_string();
    if !devs.iter().any(|d| d.id == sel) {
        sel = "cpu".into();
        s.set_perf_sel(ss(&sel));
    }
    let rows: Vec<PerfDev> = devs
        .iter()
        .map(|d| {
            let (area, line) = paths(&d.series, d.max, SPARK);
            PerfDev { id: ss(&d.id), title: ss(&d.title), sub: ss(&d.sub), sub2: ss(&d.sub2), area: ss(area), line: ss(line), c: rgb(d.c) }
        })
        .collect();
    sync_model(s.get_perf_devs(), rows, |m| s.set_perf_devs(m));

    let d = devs.iter().find(|d| d.id == sel).unwrap();
    s.set_perf_title(ss(&d.title));
    s.set_perf_model(ss(&d.model));
    s.set_perf_c(rgb(d.c));
    let gsz = GRAPH.with(|c| c.get());
    let (area, line) = paths(&d.series, d.max, gsz);
    s.set_perf_area(ss(area));
    s.set_perf_line(ss(line));
    s.set_perf_line2(ss(""));
    s.set_perf_legend1(ss(""));
    s.set_perf_legend2(ss(""));
    s.set_perf_gmax(ss("100%"));
    let sp = m.specs.clone().unwrap_or_default();
    let mut stats: Vec<KVRow> = Vec::new();
    let mut specs: Vec<KV> = Vec::new();
    let mut segs: Vec<Seg> = Vec::new();
    let mut health = DiskHealth { rows: vm(vec![]), ..Default::default() };

    if sel == "cpu" {
        s.set_perf_gtitle(ss(tx("نسبة استخدام المعالج")));
        let speed = if m.cpu_mhz > 0.0 { m.cpu_mhz } else { sp.cpu_mhz as f64 };
        stats.push(row(vec![kv(tx("الاستخدام"), pct(m.cpu.last())), kv(tx("السرعة الحالية"), ghz(speed))]));
        let mut r2 = vec![kv(tx("العمليات"), n0(m.procs as u64))];
        if m.threads > 0 {
            r2.push(kv(tx("الخيوط"), n0(m.threads as u64)));
        }
        if m.handles > 0 {
            r2.push(kv(tx("المقابض"), n0(m.handles as u64)));
        }
        stats.push(row(r2));
        stats.push(row(vec![kv(tx("مدة التشغيل"), uptime(m.uptime_s))]));
        specs.push(kv(tx("السرعة الأساسية"), ghz(sp.cpu_mhz as f64)));
        specs.push(kv(tx("المقابس"), sp.sockets.max(1).to_string()));
        specs.push(kv(tx("الأنوية"), sp.cores.to_string()));
        specs.push(kv(tx("المعالجات المنطقية"), sp.logical.to_string()));
        if let Some(v) = sp.virt {
            specs.push(kv(tx("المحاكاة الافتراضية"), if v { tx("مفعّلة") } else { tx("مش مفعّلة") }));
        }
        for (k, v) in [(tx("ذاكرة L1"), sp.l1), (tx("ذاكرة L2"), sp.l2), (tx("ذاكرة L3"), sp.l3)] {
            if v > 0 {
                specs.push(kv(k, fmt_size(v)));
            }
        }
    } else if sel == "mem" {
        s.set_perf_gtitle(ss(tx("استخدام الذاكرة")));
        s.set_perf_gmax(ss(fmt_size(m.mem_total)));
        let used = m.mem_total.saturating_sub(m.mem_avail);
        let standby = m.cached.min(m.mem_avail);
        let free = m.mem_avail - standby;
        let tot = m.mem_total.max(1) as f32;
        let c = rgb(C_MEM);
        // drawn right-to-left: in use, cached, free
        segs.push(Seg { label: ss(tx("فاضية")), value: ss(fmt_size(free)), frac: free as f32 / tot, c: Color::from_argb_u8(0, 0, 0, 0) });
        segs.push(Seg { label: ss(tx("مخزّنة مؤقتاً")), value: ss(fmt_size(standby)), frac: standby as f32 / tot, c: mix(c, rgb(0xffffff), 0.6) });
        segs.push(Seg { label: ss(tx("قيد الاستخدام")), value: ss(fmt_size(used)), frac: used as f32 / tot, c });
        stats.push(row(vec![kv(tx("المتاح"), fmt_size(m.mem_avail)), kv(tx("قيد الاستخدام"), fmt_size(used))]));
        let mut r2 = vec![];
        if m.cached > 0 {
            r2.push(kv(tx("مخزّنة مؤقتاً"), fmt_size(m.cached)));
        }
        if m.commit_limit > 0 {
            r2.push(kv(tx("المحجوزة (Committed)"), format!("{:.1}/{:.1} GB", m.commit as f64 / GB as f64, m.commit_limit as f64 / GB as f64)));
        }
        stats.push(row(r2));
        if m.paged > 0 || m.nonpaged > 0 {
            stats.push(row(vec![kv("Non-paged pool", fmt_size(m.nonpaged)), kv("Paged pool", fmt_size(m.paged))]));
        }
        if sp.ram_speed > 0 {
            specs.push(kv(tx("السرعة"), format!("{} MT/s", sp.ram_speed)));
        }
        if sp.slots > 0 || !sp.modules.is_empty() {
            specs.push(kv(tx("الفتحات المستخدمة"), tr!("{} من {}", iso(&sp.modules.len().to_string()), iso(&sp.slots.max(sp.modules.len() as u32).to_string()))));
        }
        let kind = [sp.ram_kind.as_str(), sp.ram_form.as_str()].iter().filter(|x| !x.is_empty()).cloned().collect::<Vec<_>>().join(" · ");
        if !kind.is_empty() {
            specs.push(kv(tx("النوع"), kind));
        }
        if sp.ram_installed > m.mem_total && m.mem_total > 0 {
            specs.push(kv(tx("محجوزة للأجهزة"), fmt_size(sp.ram_installed - m.mem_total)));
        }
        specs.push(kv(tx("المثبتة"), mem_size(sp.ram_installed.max(m.mem_total))));
    } else if let Some(i) = sel.strip_prefix("disk").and_then(|x| x.parse::<u32>().ok()) {
        s.set_perf_gtitle(ss(tx("نسبة وقت النشاط")));
        let live = m.disks.iter().find(|d| d.index == i).cloned().unwrap_or_default();
        let spec = sp.disks.iter().find(|d| d.index == i);
        stats.push(row(vec![kv(tx("متوسط زمن الاستجابة"), format!("{:.1} ms", live.resp_ms)), kv(tx("وقت النشاط"), pct(live.active))]));
        stats.push(row(vec![kv(tx("سرعة الكتابة"), rate(live.write_bps)), kv(tx("سرعة القراءة"), rate(live.read_bps))]));
        if let Some(d) = spec {
            specs.push(kv(tx("السعة"), fmt_size(d.size)));
            let b = bus_text(d);
            if !b.is_empty() {
                specs.push(kv(tx("النوع"), b));
            }
            if !d.letters.is_empty() {
                specs.push(kv(tx("الأقسام"), d.letters.clone()));
            }
        }
        if let Some(h) = spec.and_then(|d| d.health.as_ref()) {
            specs.extend(health_rows(h));
        }
        health = health_view(spec, admin, win);
    } else if let Some(i) = sel.strip_prefix("net").and_then(|x| x.parse::<usize>().ok()) {
        let n = m.nets.get(i).cloned().unwrap_or_default();
        let peak = n.rx.0.iter().chain(n.tx.0.iter()).fold(0f32, |a, b| a.max(*b)) as f64;
        let max = nice_max(peak);
        s.set_perf_gtitle(ss(tx("السرعة")));
        s.set_perf_gmax(ss(bits(max)));
        let (area, line) = paths(&n.rx, max as f32, gsz);
        s.set_perf_area(ss(area));
        s.set_perf_line(ss(line));
        s.set_perf_line2(ss(paths(&n.tx, max as f32, gsz).1));
        s.set_perf_c2(rgb(C_NET2));
        s.set_perf_legend1(ss(tx("استقبال")));
        s.set_perf_legend2(ss(tx("إرسال")));
        stats.push(row(vec![kv(tx("إرسال"), bits(n.tx_bps * 8.0)), kv(tx("استقبال"), bits(n.rx_bps * 8.0))]));
        specs.push(kv(tx("المحوّل"), n.name.clone()));
        if n.bandwidth > 0.0 {
            specs.push(kv(tx("سرعة الاتصال"), bits(n.bandwidth)));
        }
    } else if let Some(i) = sel.strip_prefix("gpu").and_then(|x| x.parse::<usize>().ok()) {
        s.set_perf_gtitle(ss(tx("نسبة استخدام كرت الشاشة")));
        if let Some(gs) = sp.gpus.get(i) {
            let live = m.gpus.iter().find(|x| x.luid.eq_ignore_ascii_case(&gs.luid)).cloned().unwrap_or_default();
            stats.push(row(vec![kv(tx("الاستخدام"), pct(live.util))]));
            let mut r2 = vec![];
            if gs.shared > 0 {
                r2.push(kv(tx("الذاكرة المشتركة"), format!("{:.1}/{:.1} GB", live.shared_used as f64 / GB as f64, gs.shared as f64 / GB as f64)));
            }
            if gs.dedicated > 0 {
                r2.push(kv(tx("ذاكرة الكرت المخصصة"), format!("{:.1}/{:.1} GB", live.ded_used as f64 / GB as f64, gs.dedicated as f64 / GB as f64)));
            }
            stats.push(row(r2));
            gpu_rows(gs, &mut specs);
            if i == 0 && !sp.display.is_empty() {
                specs.push(kv(tx("الشاشة"), sp.display.clone()));
            }
        }
    }
    stats.retain(|r| r.items.row_count() > 0);
    specs.retain(|k| !k.v.is_empty());
    s.set_perf_stats(vm(stats));
    sync_model(s.get_perf_specs(), specs, |m| s.set_perf_specs(m));
    // segments were pushed in right-to-left visual order
    if !crate::i18n::rtl() {
        segs.reverse();
    }
    sync_model(s.get_perf_segs(), segs, |m| s.set_perf_segs(m));
    s.set_perf_health(health);
}

fn gpu_rows(gs: &sysmon::GpuSpec, out: &mut Vec<KV>) {
    if !gs.vendor.is_empty() {
        out.push(kv(tx("الشركة"), gs.vendor.clone()));
    }
    out.push(kv(tx("الذاكرة المخصصة (VRAM)"), if gs.dedicated > 0 { mem_size(gs.dedicated) } else { tx("بتستخدم ذاكرة الجهاز").into() }));
    if gs.shared > 0 {
        out.push(kv(tx("ذاكرة مشتركة من الرام"), fmt_size(gs.shared)));
    }
    if !gs.driver.is_empty() {
        out.push(kv(tx("إصدار التعريف"), gs.driver.clone()));
    }
    if !gs.driver_date.is_empty() {
        out.push(kv(tx("تاريخ التعريف"), driver_date(&gs.driver_date)));
    }
}

// ------------------------------------------------------------------ full inventory

struct Grp {
    title: String,
    sub: String,
    icon: &'static str,
    c: u32,
    rows: Vec<(String, String)>,
    health: Option<DiskHealth>,
}

impl Grp {
    fn new(title: impl Into<String>, sub: impl Into<String>, icon: &'static str, c: u32) -> Grp {
        Grp { title: title.into(), sub: sub.into(), icon, c, rows: vec![], health: None }
    }
    fn add(&mut self, k: &str, v: impl Into<String>) {
        let v = v.into();
        if !v.trim().is_empty() {
            self.rows.push((k.to_string(), v));
        }
    }
    fn into_view(self) -> SpecGroup {
        SpecGroup {
            title: ss(self.title),
            sub: ss(self.sub),
            icon: ss(self.icon),
            c: rgb(self.c),
            rows: vm(self.rows.into_iter().map(|(k, v)| kv(&k, v)).collect()),
            health: self.health.unwrap_or_else(|| DiskHealth { rows: vm(vec![]), ..Default::default() }),
        }
    }
}

fn groups(sp: &Specs, m: &Monitor, admin: bool, win: bool) -> Vec<Grp> {
    let mut out = Vec::new();

    let mut g = Grp::new(tx("النظام"), sp.computer.clone(), "win", 0x2e90fa);
    g.add(tx("نظام التشغيل"), sp.os.clone());
    g.add(tx("الإصدار"), sp.os_version.clone());
    g.add(tx("رقم البناء"), sp.os_build.clone());
    g.add(tx("تاريخ التثبيت"), date(sp.installed));
    g.add(tx("اسم الجهاز"), sp.computer.clone());
    g.add(tx("المستخدم"), sp.user.clone());
    if m.uptime_s > 0 {
        g.add(tx("مدة التشغيل"), uptime(m.uptime_s));
    }
    out.push(g);

    let mut g = Grp::new(tx("الجهاز واللوحة الأم"), [sp.maker.as_str(), sp.model.as_str()].join(" ").trim().to_string(), "board", 0x7a5af8);
    g.add(tx("الشركة المصنعة"), sp.maker.clone());
    g.add(tx("الموديل"), sp.model.clone());
    g.add(tx("اللوحة الأم"), sp.board.clone());
    g.add("BIOS", sp.bios.clone());
    if !g.rows.is_empty() {
        out.push(g);
    }

    let mut g = Grp::new(tx("المعالج"), sp.cpu.clone(), "cpu", C_CPU);
    g.add(tx("الاسم"), sp.cpu.clone());
    g.add(tx("السرعة الأساسية"), ghz(sp.cpu_mhz as f64));
    g.add(tx("الأنوية"), if sp.cores > 0 { sp.cores.to_string() } else { String::new() });
    g.add(tx("المعالجات المنطقية"), if sp.logical > 0 { sp.logical.to_string() } else { String::new() });
    if sp.sockets > 1 {
        g.add(tx("المقابس"), sp.sockets.to_string());
    }
    for (k, v) in [(tx("ذاكرة L1"), sp.l1), (tx("ذاكرة L2"), sp.l2), (tx("ذاكرة L3"), sp.l3)] {
        if v > 0 {
            g.add(k, fmt_size(v));
        }
    }
    if let Some(v) = sp.virt {
        g.add(tx("المحاكاة الافتراضية"), if v { tx("مفعّلة") } else { tx("مش مفعّلة") });
    }
    out.push(g);

    let total = sp.ram_installed.max(sp.ram_total);
    let mut g = Grp::new(tx("الذاكرة (RAM)"), mem_size(total), "ram", C_MEM);
    g.add(tx("المثبتة"), mem_size(total));
    g.add(if cfg!(windows) { tx("المتاحة لويندوز") } else { tx("المتاحة للنظام") }, fmt_size(sp.ram_total));
    g.add(tx("النوع"), [sp.ram_kind.as_str(), sp.ram_form.as_str()].iter().filter(|x| !x.is_empty()).cloned().collect::<Vec<_>>().join(" · "));
    if sp.ram_speed > 0 {
        g.add(tx("السرعة"), format!("{} MT/s", sp.ram_speed));
    }
    if sp.slots > 0 || !sp.modules.is_empty() {
        g.add(tx("الفتحات المستخدمة"), tr!("{} من {}", iso(&sp.modules.len().to_string()), iso(&sp.slots.max(sp.modules.len() as u32).to_string())));
    }
    for (i, md) in sp.modules.iter().enumerate() {
        let name = if md.slot.is_empty() { tr!("شريحة {}", i + 1) } else { md.slot.clone() };
        let mut parts = vec![mem_size(md.size)];
        if !md.kind.is_empty() {
            parts.push(md.kind.clone());
        }
        if md.speed > 0 {
            parts.push(format!("{} MT/s", md.speed));
        }
        let maker = [md.maker.as_str(), md.part.as_str()].iter().filter(|x| !x.is_empty() && !x.eq_ignore_ascii_case(&"unknown")).cloned().collect::<Vec<_>>().join(" ");
        if !maker.is_empty() {
            parts.push(maker);
        }
        g.add(&name, parts.join(" · "));
    }
    out.push(g);

    for (i, gs) in sp.gpus.iter().enumerate() {
        let title = if sp.gpus.len() > 1 { tr!("كرت الشاشة {}", iso(&i.to_string())) } else { tx("كرت الشاشة").into() };
        let mut g = Grp::new(title, gs.name.clone(), "gpu", C_GPU);
        g.add(tx("الاسم"), gs.name.clone());
        let mut rows = vec![];
        gpu_rows(gs, &mut rows);
        for r in rows {
            g.add(&r.k, r.v.to_string());
        }
        out.push(g);
    }
    if !sp.display.is_empty() {
        let mut g = Grp::new(tx("الشاشة"), String::new(), "monitor", 0x0ba5ec);
        g.add(tx("الدقة ومعدل التحديث"), sp.display.clone());
        out.push(g);
    }

    for d in &sp.disks {
        let mut g = Grp::new(disk_title(d.index, &d.letters), d.model.clone(), "drive", C_DISK);
        g.add(tx("الموديل"), d.model.clone());
        g.add(tx("النوع"), bus_text(d));
        g.add(tx("السعة"), fmt_size(d.size));
        if d.letters != "/" {
            g.add(tx("الأقسام"), d.letters.clone());
        }
        if let Some(h) = &d.health {
            for r in health_rows(h) {
                g.add(&r.k, r.v.to_string());
            }
        }
        g.health = Some(health_view(Some(d), admin, win));
        out.push(g);
    }
    out
}
