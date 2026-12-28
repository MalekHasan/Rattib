//! Getting deleted files back.
//!
//! Deleting a file only takes it off the list; what was in it stays on the drive
//! until something else is written there. Three ways to find it again, each a module:
//!
//! * `ntfs`, `fat`: the drive's own lists still have the entry, with its name, folder
//!   and place (what Recuva does). Quick.
//! * `carve`, driven by `deep`: go through all the free space and recognise files by
//!   what is in them (what PhotoRec does). Slow, no names, but it works after
//!   formatting and on a damaged drive.
//! * `parts` and `deep`: find partitions that are no longer there and read their lists
//!   (what TestDisk does).
//!
//! `shadow` adds what Windows itself still has: the Recycle Bin and restore points.
//! `save` writes the files the person picked somewhere else. **Nothing here writes to
//! the drive that is searched.**

pub mod carve;
pub mod deep;
pub mod disk;
pub mod ext;
pub mod fat;
#[cfg(unix)]
pub mod helper;
#[cfg(test)]
mod live;
pub mod ntfs;
pub mod parts;
pub mod places;
pub mod save;
pub mod shadow;

use crate::util::*;
use disk::{Disk, Raw};
use places::Place;
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

// ------------------------------------------------------------------ what is found

/// A piece of a file on its drive, in bytes. `pos` is `HOLE` where nothing was stored (zeros).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Run {
    pub pos: u64,
    pub len: u64,
}

pub const HOLE: u64 = u64::MAX;

/// Where the contents of a file are.
#[allow(dead_code)] // (`File` only on Windows)
#[derive(Clone, Debug, PartialEq)]
pub enum Data {
    /// right here (NTFS keeps small files inside their entry)
    Inline(Box<[u8]>),
    /// these pieces, one after the other
    Runs(Box<[Run]>),
    /// the same, compressed by NTFS in blocks of this many bytes
    Packed(Box<[Run]>, u32),
    /// an ordinary file: it is still in the Recycle Bin, or in a restore point
    File(PathBuf),
}

impl Data {
    /// The position of its first byte on the drive, if it is on one.
    pub fn first(&self) -> Option<u64> {
        match self {
            Data::Runs(r) | Data::Packed(r, _) => r.first().map(|r| r.pos).filter(|p| *p != HOLE),
            _ => None,
        }
    }
}

/// How it was found.
#[allow(dead_code)] // (the last two only on Windows)
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum How {
    /// its entry is still in the drive's list
    Table,
    /// recognised by what is in it; it has no name
    Content,
    /// in the list of a partition that is gone, or from before formatting
    Lost,
    /// still in the Recycle Bin
    Bin,
    /// in a Windows restore point
    Point,
}

/// What to expect of it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Chance {
    /// overwritten or wiped
    Gone,
    /// some of it is missing, or it may not be the right data
    Poor,
    /// nothing speaks against it
    Good,
    /// looked into: it is what it should be
    Full,
}

impl Chance {
    pub fn key(self) -> &'static str {
        match self {
            Chance::Gone => "gone",
            Chance::Poor => "poor",
            Chance::Good => "good",
            Chance::Full => "full",
        }
    }
}

#[derive(Clone, Debug)]
pub struct Found {
    pub name: Box<str>,
    /// the folder it was in, without the drive ("" = the top one); starts with "?" where
    /// the folder above is no longer known
    pub folder: Arc<str>,
    pub size: u64,
    pub mtime: i64,
    /// when it was deleted, if the Recycle Bin remembers (else 0)
    pub deleted: i64,
    /// which of `State::sources` it is on
    pub src: u16,
    pub how: How,
    pub chance: Chance,
    /// its contents were looked at (else `chance` is only what the lists promise)
    pub checked: bool,
    /// temporary files, and those of Windows and programs: listed only when asked for
    pub junk: bool,
    /// found twice, and the other one knows more
    pub dup: bool,
    pub data: Data,
}

/// A drive (or a part of one) that was searched.
pub struct Source {
    /// "C:", or what the drive is called
    pub name: String,
    /// where it is in use ("C:\"): nothing may be saved there without a warning
    pub root: String,
    pub disk: Arc<dyn Disk>,
}

/// How far the work is, and the way to stop it.
#[derive(Default)]
pub struct Ctl {
    pub cancel: Arc<AtomicBool>,
    /// bytes gone through in this step, and how many there are (0 = not known)
    pub done: AtomicU64,
    pub total: AtomicU64,
    /// bytes that could not be read
    pub bad: AtomicU64,
    pub step: Mutex<Step>,
}

#[derive(Clone, Default)]
pub struct Step {
    /// "names" | "check" | "content" | "points" | "save"
    pub what: &'static str,
    /// the drive, or the file that is being saved
    pub on: String,
    pub n: usize,
    pub of: usize,
}

impl Ctl {
    pub fn stopped(&self) -> bool {
        self.cancel.load(Relaxed)
    }

    fn begin(&self, total: u64) {
        self.done.store(0, Relaxed);
        self.total.store(total, Relaxed);
    }

    fn step(&self, what: &'static str) {
        self.begin(0);
        self.step.lock().unwrap().what = what;
    }

    /// For something done on the way: it stops with this one, but has its own count.
    fn child(&self) -> Ctl {
        Ctl { cancel: self.cancel.clone(), ..Default::default() }
    }
}

#[derive(Default)]
pub struct State {
    pub running: bool,
    pub saving: bool,
    pub deep: bool,
    /// goes up with every search, so an answer to an older one is not mixed up with this
    pub gen: u64,
    pub started: Option<Instant>,
    /// how long the last search took
    pub took: Duration,
    pub sources: Vec<Source>,
    pub found: Vec<Found>,
    /// drives that could not be searched: (name, why)
    pub failed: Vec<(String, String)>,
    /// drives in use where nothing says which space is free: what is still there shows up too
    pub mixed: Vec<String>,
    /// how the last saving went
    pub saved: Option<save::Report>,
    pub ctl: Arc<Ctl>,
}

pub type Shared = Arc<Mutex<State>>;

// ------------------------------------------------------------------ small tools for reading formats

/// Numbers in a file format. What lies beyond the end reads as 0: damaged data is the
/// normal case here, and must never bring the program down.
pub fn le16(b: &[u8], o: usize) -> u16 {
    b.get(o..o + 2).map_or(0, |x| u16::from_le_bytes([x[0], x[1]]))
}
pub fn le32(b: &[u8], o: usize) -> u32 {
    b.get(o..o + 4).map_or(0, |x| u32::from_le_bytes([x[0], x[1], x[2], x[3]]))
}
pub fn le64(b: &[u8], o: usize) -> u64 {
    le32(b, o) as u64 | (le32(b, o + 4) as u64) << 32
}
pub fn be16(b: &[u8], o: usize) -> u16 {
    le16(b, o).swap_bytes()
}
pub fn be32(b: &[u8], o: usize) -> u32 {
    le32(b, o).swap_bytes()
}
pub fn be64(b: &[u8], o: usize) -> u64 {
    le64(b, o).swap_bytes()
}

pub fn utf16(b: &[u8]) -> String {
    let w: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    String::from_utf16_lossy(&w)
}

/// Windows' file times count from 1601 in steps of 100 ns.
pub fn filetime(t: u64) -> i64 {
    sane((t / 10_000_000) as i64 - 11_644_473_600)
}

/// Damaged data is full of dates that cannot be right (before 1970, after 2200): those
/// count as not known.
pub fn sane(t: i64) -> i64 {
    if (0..7_258_118_400).contains(&t) {
        t
    } else {
        0
    }
}

/// A date and the seconds into that day -> seconds since 1970.
pub fn unix_time(y: i64, m: i64, d: i64, secs: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let (era, yoe) = (y.div_euclid(400), y.rem_euclid(400));
    let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    (era * 146_097 + doe - 719_468) * 86400 + secs
}

// ------------------------------------------------------------------ pieces of a file

/// Add a piece, joined to the one before if it goes on from there.
pub fn push_run(runs: &mut Vec<Run>, pos: u64, len: u64) {
    if len == 0 {
        return;
    }
    if let Some(last) = runs.last_mut() {
        if (last.pos == HOLE && pos == HOLE) || (last.pos != HOLE && pos != HOLE && last.pos + last.len == pos) {
            last.len += len;
            return;
        }
    }
    runs.push(Run { pos, len });
}

/// Keep only the first `len` bytes.
pub fn cut(runs: &mut Vec<Run>, len: u64) {
    let mut left = len;
    runs.retain_mut(|r| {
        r.len = r.len.min(left);
        left -= r.len;
        r.len > 0
    });
}

/// Read a file by its pieces, from `pos` on. Zeros where nothing is stored, or nothing can
/// be read; the result is how many bytes could not be read.
pub fn read_runs(disk: &dyn Disk, runs: &[Run], pos: u64, buf: &mut [u8]) -> u64 {
    walk_runs(runs, pos, buf, |at, piece| disk.read(at, piece))
}

fn walk_runs(runs: &[Run], pos: u64, buf: &mut [u8], mut read: impl FnMut(u64, &mut [u8]) -> u64) -> u64 {
    let (mut bad, mut done, mut start) = (0, 0usize, 0u64);
    for r in runs {
        if done == buf.len() {
            break;
        }
        let at = pos + done as u64;
        let end = start.saturating_add(r.len);
        if at < end {
            let n = (end - at).min((buf.len() - done) as u64) as usize;
            let piece = &mut buf[done..done + n];
            if r.pos == HOLE {
                piece.fill(0);
            } else {
                bad += read(r.pos + (at - start), piece);
            }
            done += n;
        }
        start = end;
    }
    buf[done..].fill(0);
    bad
}

// ------------------------------------------------------------------ which clusters are taken

/// The clusters of a volume that belong to files that are still there.
pub struct Used {
    /// one bit each
    pub bits: Vec<u8>,
    /// where the first cluster is, in bytes
    pub start: u64,
    pub cluster: u64,
    pub count: u64,
}

impl Used {
    pub fn taken(&self, i: u64) -> bool {
        self.bits.get((i / 8) as usize).is_none_or(|b| b >> (i % 8) & 1 != 0)
    }

    /// How many bytes of these pieces belong to other files by now.
    pub fn overlap(&self, runs: &[Run]) -> u64 {
        let mut n = 0;
        for r in runs.iter().filter(|r| r.pos != HOLE && r.len > 0 && r.pos >= self.start) {
            let from = (r.pos - self.start) / self.cluster;
            let to = (r.pos - self.start + r.len - 1) / self.cluster;
            // (damaged entries may claim more than there is)
            let to = to.min(self.count.max(from + 1) - 1);
            n += (from..=to).filter(|i| self.taken(*i)).count() as u64 * self.cluster;
        }
        n
    }

    /// The free stretches: (start, length) in bytes.
    pub fn free(&self) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        let mut from: Option<u64> = None;
        let mut i = 0;
        while i < self.count {
            let b = self.bits.get((i / 8) as usize).copied().unwrap_or(0xFF);
            // whole bytes at a time where they are all the same
            let whole = i % 8 == 0 && i + 8 <= self.count && (b == 0 || b == 0xFF);
            if b >> (i % 8) & 1 == 0 {
                from.get_or_insert(i);
            } else if let Some(f) = from.take() {
                out.push((self.start + f * self.cluster, (i - f) * self.cluster));
            }
            i += if whole { 8 } else { 1 };
        }
        if let Some(f) = from {
            out.push((self.start + f * self.cluster, (self.count - f) * self.cluster));
        }
        out
    }
}

/// What the lists alone promise. `whole`: all of its pieces are known.
fn chance(data: &Data, whole: bool, used: Option<&Used>) -> Chance {
    let runs = match data {
        Data::Runs(r) | Data::Packed(r, _) => r,
        _ => return Chance::Full,
    };
    let stored: u64 = runs.iter().filter(|r| r.pos != HOLE).map(|r| r.len).sum();
    if stored == 0 {
        return Chance::Gone;
    }
    let Some(u) = used else { return if whole { Chance::Good } else { Chance::Poor } };
    let lost = u.overlap(runs);
    let head = runs.first().is_some_and(|r| r.pos != HOLE && r.pos >= u.start && u.taken((r.pos - u.start) / u.cluster));
    if lost >= stored || (head && lost * 2 > stored) {
        Chance::Gone
    } else if lost > 0 || !whole {
        Chance::Poor
    } else {
        Chance::Good
    }
}

/// Files nobody misses: temporary ones, and those of Windows and of programs.
fn is_junk(folder: &str, name: &str) -> bool {
    const TOP: [&str; 13] = [
        "windows", "windows.old", "$windows.~bt", "$windows.~ws", "program files", "program files (x86)", "programdata", "system volume information", "$extend", "msocache",
        "perflogs", "$winreagent", "config.msi",
    ];
    const INSIDE: [&str; 10] = ["/appdata/", "/temp/", "/tmp/", "/cache/", "/caches/", "/.cache/", "/node_modules/", "/.git/", "/__pycache__/", "/.vs/"];
    // (where the folder is no longer known, the endings tell)
    const ENDS: [&str; 18] = [
        ".tmp", ".temp", ".log", ".etl", ".pf", ".dll", ".sys", ".mui", ".cat", ".manifest", ".mum", ".evtx", ".lnk", ".crdownload", ".partial", ".pyc", ".ldb", ".sst",
    ];
    let f = format!("/{}/", folder.to_ascii_lowercase().replace('\\', "/"));
    let top = f[1..].split('/').next().unwrap_or("");
    if TOP.contains(&top) || INSIDE.iter().any(|p| f.contains(p)) {
        return true;
    }
    let n = name.to_ascii_lowercase();
    n.starts_with("~$") || n.starts_with("$i") || ENDS.iter().any(|e| n.ends_with(e))
}

// ------------------------------------------------------------------ searching

/// Start looking on these places. Fails with "busy" while a search or a save is running.
pub fn start(st: &Shared, places: Vec<Place>, deep: bool) -> Result<(), String> {
    if places.is_empty() {
        return Err("nothing selected".into());
    }
    let ctl = {
        let mut g = st.lock().unwrap();
        if g.running || g.saving {
            return Err("busy".into());
        }
        *g = State { running: true, deep, gen: g.gen + 1, started: Some(Instant::now()), ..Default::default() };
        g.ctl.clone()
    };
    let mine = st.clone();
    std::thread::Builder::new()
        .stack_size(16 << 20)
        .spawn(move || {
            let st = mine;
            for (i, p) in places.iter().enumerate() {
                if ctl.stopped() {
                    break;
                }
                *ctl.step.lock().unwrap() = Step { what: "names", on: p.name(), n: i + 1, of: places.len() };
                if let Err(e) = look(&st, &ctl, p, deep) {
                    let no_password = e == "cancelled";
                    st.lock().unwrap().failed.push((p.name(), e));
                    if no_password {
                        break;
                    }
                }
            }
            let mut g = st.lock().unwrap();
            mark_doubles(&mut g.found);
            g.took = g.started.map(|t| t.elapsed()).unwrap_or_default();
            g.running = false;
        })
        .map(|_| ())
        .map_err(|e| {
            st.lock().unwrap().running = false;
            e.to_string()
        })
}

fn look(st: &Shared, ctl: &Ctl, p: &Place, deep: bool) -> Result<(), String> {
    let add = |name: String, disk: &Arc<dyn Disk>| -> u16 {
        let mut g = st.lock().unwrap();
        g.sources.push(Source { name, root: p.root.clone(), disk: disk.clone() });
        (g.sources.len() - 1) as u16
    };
    if p.kind == "image" {
        let disk: Arc<dyn Disk> = Arc::new(Raw::image(Path::new(&p.path))?);
        if Fs::open(&disk).is_some() {
            return volume(st, ctl, add(p.name(), &disk), &disk, deep);
        }
        // a whole disk: each of its partitions, and then the space between them
        let parts = parts::table(&*disk);
        let mut read = Err("no_names".to_string());
        for (i, x) in parts.iter().enumerate().filter(|(_, x)| !x.service) {
            let part: Arc<dyn Disk> = Arc::new(disk::Part { disk: disk.clone(), start: x.start, len: x.len });
            // (one that cannot be read says nothing about the others)
            read = volume(st, ctl, add(format!("{} ({})", p.name(), i + 1), &part), &part, deep).or(read);
        }
        if deep {
            let holes = parts::holes(disk.len(), parts.iter().map(|x| (x.start, x.len)));
            return deep::search(st, ctl, add(p.name(), &disk), &disk, holes, None);
        }
        return read;
    }
    let disk: Arc<dyn Disk> = Arc::new(Raw::device(&p.path)?);
    if p.kind == "disk" {
        // what no drive letter covers: partitions that were deleted, or that Windows cannot read
        return deep::search(st, ctl, add(p.name(), &disk), &disk, p.holes.clone(), None);
    }
    let src = add(p.name(), &disk);
    let known = shadow::bin(&p.root, src);
    push(st, known);
    volume(st, ctl, src, &disk, deep)?;
    if !ctl.stopped() {
        shadow::points(st, ctl, &p.root, src);
    }
    Ok(())
}

/// A volume with lists that we can read.
enum Fs {
    Ntfs(ntfs::Volume),
    Fat(fat::Volume),
    Ext(ext::Volume),
}

impl Fs {
    fn open(disk: &Arc<dyn Disk>) -> Option<Fs> {
        ntfs::Volume::open(disk.clone())
            .map(Fs::Ntfs)
            .or_else(|| fat::Volume::open(disk.clone()).map(Fs::Fat))
            .or_else(|| ext::Volume::open(disk.clone()).map(Fs::Ext))
    }

    /// Where its file table is, if it has one in one place (NTFS).
    fn table(&self) -> &[Run] {
        match self {
            Fs::Ntfs(v) => v.table(),
            _ => &[],
        }
    }

    fn used(&self) -> Option<Used> {
        match self {
            Fs::Ntfs(v) => v.used(),
            Fs::Fat(v) => Some(v.used()),
            Fs::Ext(v) => v.used(),
        }
    }

    /// The deleted files in its lists. `all`: the volume was lost as a whole, so every file.
    fn read(&self, all: bool, used: Option<&Used>, src: u16, ctl: &Ctl) -> Vec<Found> {
        let how = if all { How::Lost } else { How::Table };
        match self {
            Fs::Ntfs(v) => v.read(all, ctl).finish(v.cluster, used, how, src),
            Fs::Fat(v) => used.map(|u| v.read(all, u, how, src, ctl)).unwrap_or_default(),
            // (Linux wipes the place of a file when it is deleted: only its contents can be found)
            Fs::Ext(_) => Vec::new(),
        }
    }
}

/// One volume: its lists first, then (deep) all of its free space.
fn volume(st: &Shared, ctl: &Ctl, src: u16, disk: &Arc<dyn Disk>, deep: bool) -> Result<(), String> {
    ctl.step("names");
    let fs = Fs::open(disk);
    let used = fs.as_ref().and_then(|f| f.used());
    let mut found = fs.as_ref().map(|f| f.read(false, used.as_ref(), src, ctl)).unwrap_or_default();
    ctl.step("check");
    check(&**disk, &mut found, ctl, Duration::from_secs(60));
    push(st, found);
    if ctl.stopped() {
        return Ok(());
    }
    if deep {
        if used.is_none() {
            let mut g = st.lock().unwrap();
            if let Some(name) = g.sources.get(src as usize).filter(|s| !s.root.is_empty()).map(|s| s.name.clone()) {
                g.mixed.push(name);
            }
        }
        let free = used.as_ref().map_or_else(|| vec![(0, disk.len())], |u| u.free());
        let old = match &fs {
            Some(Fs::Ntfs(v)) => Some((v.cluster, v.record)),
            _ => None,
        };
        return deep::search(st, ctl, src, disk, free, used.as_ref().map(|u| (u, old)));
    }
    if matches!(fs, None | Some(Fs::Ext(_))) {
        return Err("no_names".into());
    }
    Ok(())
}

fn push(st: &Shared, v: Vec<Found>) {
    if !v.is_empty() {
        st.lock().unwrap().found.extend(v);
    }
}

/// Look into the files: a list may promise what is long gone (an SSD wipes deleted files,
/// and a cluster may have been used and freed again). Files people care about first, in the
/// order they lie on the drive, for at most `time`.
fn check(disk: &dyn Disk, found: &mut [Found], ctl: &Ctl, time: Duration) {
    let mut order: Vec<(bool, bool, u64, usize)> = found
        .iter()
        .enumerate()
        .filter(|(_, f)| f.chance != Chance::Gone && !f.checked)
        .filter_map(|(i, f)| Some((f.junk, category(&f.name) == CAT_OTHER, f.data.first()?, i)))
        .collect();
    order.sort_unstable();
    ctl.begin(order.len() as u64);
    let t0 = Instant::now();
    for (_, _, _, i) in order {
        if ctl.stopped() || t0.elapsed() > time {
            break;
        }
        look_into(disk, &mut found[i]);
        ctl.done.fetch_add(1, Relaxed);
    }
}

/// Is what is on the drive what the name says?
pub fn look_into(disk: &dyn Disk, f: &mut Found) {
    let runs = match &f.data {
        Data::Runs(r) | Data::Packed(r, _) => r,
        _ => return,
    };
    let mut head = [0u8; 4096];
    let n = f.size.min(4096) as usize;
    read_runs(disk, runs, 0, &mut head[..n]);
    f.checked = true;
    if head[..n].iter().all(|b| *b == 0) {
        // nothing at the start: is there anything further in?
        let mut more = [0u8; 4096];
        let empty = n < 4096
            || [f.size / 2, f.size - 4096].iter().all(|at| {
                read_runs(disk, runs, *at, &mut more);
                more.iter().all(|b| *b == 0)
            });
        if empty {
            f.chance = Chance::Gone;
        } else if carve::fits(&f.name, &head[..n]).is_some() {
            f.chance = f.chance.min(Chance::Poor);
        }
        return;
    }
    if matches!(f.data, Data::Packed(..)) {
        return;
    }
    match carve::fits(&f.name, &head[..n]) {
        Some(true) if f.chance == Chance::Good => f.chance = Chance::Full,
        Some(false) => f.chance = f.chance.min(Chance::Poor),
        _ => {}
    }
}

/// The same data found in more than one way: keep the one that knows most.
fn mark_doubles(found: &mut [Found]) {
    let rank = |f: &Found| match f.how {
        How::Bin | How::Point => 3,
        How::Table => 2,
        How::Lost => 1,
        How::Content => 0,
    };
    let mut best: HashMap<(u16, u64), usize> = HashMap::new();
    let mut small: HashSet<(u16, Arc<str>, Box<str>, u64)> = HashSet::new();
    for i in 0..found.len() {
        let Some(at) = found[i].data.first() else {
            // (small files that are kept in their entry have no place of their own)
            let f = &mut found[i];
            if f.how == How::Lost && !small.insert((f.src, f.folder.clone(), f.name.clone(), f.size)) {
                f.dup = true;
            }
            continue;
        };
        // (what was overwritten says nothing about what is there now)
        if found[i].chance == Chance::Gone {
            continue;
        }
        match best.entry((found[i].src, at)) {
            std::collections::hash_map::Entry::Vacant(e) => {
                e.insert(i);
            }
            std::collections::hash_map::Entry::Occupied(mut e) => {
                let j = *e.get();
                // two names for one place: only one can be right, but which is for the person to see
                if rank(&found[i]) > 0 && rank(&found[j]) > 0 && found[i].name != found[j].name {
                    continue;
                }
                let (keep, drop) = if rank(&found[i]) > rank(&found[j]) { (i, j) } else { (j, i) };
                found[drop].dup = true;
                e.insert(keep);
            }
        }
    }
}

// ------------------------------------------------------------------ for the window

fn how_key(h: How) -> &'static str {
    match h {
        How::Table => "table",
        How::Content => "content",
        How::Lost => "lost",
        How::Bin => "bin",
        How::Point => "point",
    }
}

/// How far it is.
pub fn progress(st: &Shared) -> Value {
    let g = st.lock().unwrap();
    let step = g.ctl.step.lock().unwrap().clone();
    json!({
        "running": g.running, "saving": g.saving, "gen": g.gen, "deep": g.deep, "found": g.found.len(),
        "done": g.ctl.done.load(Relaxed), "total": g.ctl.total.load(Relaxed), "bad": g.ctl.bad.load(Relaxed),
        "step": step.what, "on": step.on, "n": step.n, "of": step.of,
        "secs": if g.running { g.started.map_or(0, |t| t.elapsed().as_secs()) } else { g.took.as_secs() },
        "failed": g.failed.iter().map(|(n, e)| json!([n, e])).collect::<Vec<_>>(), "mixed": g.mixed,
        "ready": g.gen > 0,
    })
}

/// What to show of what was found.
pub struct Filter {
    /// a part of the name or the folder
    pub q: String,
    pub cat: Option<u8>,
    /// also temporary files and those of Windows and programs
    pub junk: bool,
    /// also files whose contents are gone
    pub gone: bool,
}

impl Filter {
    pub fn from(v: &Value) -> Filter {
        Filter {
            q: norm(v["q"].as_str().unwrap_or("").trim()),
            cat: v["cat"].as_str().and_then(cat_from_key),
            junk: v["junk"].as_bool().unwrap_or(false),
            gone: v["gone"].as_bool().unwrap_or(false),
        }
    }

    /// (everything but the kind, which has counts of its own)
    fn shows(&self, f: &Found) -> bool {
        if f.dup || (f.junk && !self.junk) || (f.chance == Chance::Gone && !self.gone) {
            return false;
        }
        self.q.is_empty() || {
            let hit = |s: &str| if self.q.is_ascii() { contains_ascii_ci(s.as_bytes(), self.q.as_bytes()) } else { norm(s).contains(&self.q) };
            hit(&f.name) || hit(&f.folder)
        }
    }

    fn fits(&self, f: &Found) -> bool {
        self.shows(f) && self.cat.is_none_or(|c| category(&f.name) == c)
    }
}

/// The files to show, best first, with counts for the buttons above them.
pub fn list(st: &Shared, body: &Value) -> Value {
    let flt = Filter::from(body);
    let limit = body["limit"].as_u64().unwrap_or(1000) as usize;
    let g = st.lock().unwrap();
    let mut counts = [0u64; CAT_KEYS.len()];
    let (mut ids, mut bytes) = (Vec::new(), 0u64);
    let (mut gone, mut junk) = (0u64, 0u64);
    for (i, f) in g.found.iter().enumerate() {
        if !f.dup {
            gone += (f.chance == Chance::Gone && (flt.junk || !f.junk)) as u64;
            junk += (f.junk && (flt.gone || f.chance != Chance::Gone)) as u64;
        }
        if !flt.shows(f) {
            continue;
        }
        let c = category(&f.name);
        counts[c as usize] += 1;
        if flt.cat.is_none_or(|x| x == c) {
            ids.push(i as u32);
            bytes += f.size;
        }
    }
    let f = |i: &u32| &g.found[*i as usize];
    match body["sort"].as_str() {
        Some("size") => ids.sort_by(|a, b| f(b).size.cmp(&f(a).size)),
        Some("date") => ids.sort_by_key(|i| std::cmp::Reverse(f(i).deleted.max(f(i).mtime))),
        Some("name") => ids.sort_by_cached_key(|i| norm(&f(i).name)),
        // the best chance first; among those what people miss most: their own, named, latest
        _ => ids.sort_by_key(|i| {
            let x = f(i);
            (std::cmp::Reverse(x.chance), x.junk, category(&x.name) == CAT_OTHER, x.how == How::Content, std::cmp::Reverse(x.deleted.max(x.mtime)))
        }),
    }
    let items: Vec<Value> = ids.iter().take(limit).map(|i| item(&g, *i)).collect();
    json!({
        "gen": g.gen, "items": items, "total": ids.len(), "bytes": bytes, "gone": gone, "junk": junk,
        "cats": CAT_KEYS.iter().zip(counts).map(|(k, n)| json!([k, n])).collect::<Vec<_>>(),
    })
}

fn item(g: &State, id: u32) -> Value {
    let f = &g.found[id as usize];
    json!({
        "id": id, "name": &*f.name, "folder": &*f.folder, "size": f.size, "mtime": f.mtime, "deleted": f.deleted,
        "chance": f.chance.key(), "how": how_key(f.how), "cat": CAT_KEYS[category(&f.name) as usize],
        "on": g.sources.get(f.src as usize).map_or("", |s| &s.name),
    })
}

/// The ids of everything the filter shows ("select all" means more than the rows on screen).
pub fn all_ids(st: &Shared, body: &Value) -> Vec<u32> {
    let flt = Filter::from(body);
    let g = st.lock().unwrap();
    g.found.iter().enumerate().filter(|(_, f)| flt.fits(f)).map(|(i, _)| i as u32).collect()
}

/// How many files these are, and how big.
pub fn sum(st: &Shared, ids: &HashSet<u32>) -> (u64, u64) {
    let g = st.lock().unwrap();
    ids.iter().filter_map(|i| g.found.get(*i as usize)).fold((0, 0), |a, f| (a.0 + 1, a.1 + f.size))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_and_dates() {
        let b = [1u8, 2, 3, 4, 5, 6, 7, 8, 9];
        assert_eq!((le16(&b, 0), be16(&b, 0), le32(&b, 1), be32(&b, 1)), (0x0201, 0x0102, 0x0504_0302, 0x0203_0405));
        assert_eq!((le64(&b, 0), be64(&b, 1)), (0x0807_0605_0403_0201, 0x0203_0405_0607_0809));
        assert_eq!((le32(&b, 6), le16(&b, 100)), (0, 0));
        assert_eq!(unix_time(1970, 1, 1, 0), 0);
        assert_eq!(unix_time(2024, 5, 12, 37_800), 1_715_509_800);
        assert_eq!(unix_time(2000, 2, 29, 1), 951_782_401);
        assert_eq!(filetime(ntfs::sample::stamp(1_715_509_800)), 1_715_509_800);
        // (nothing there, and nonsense)
        assert_eq!((filetime(0), filetime(1), filetime(u64::MAX), sane(i64::MAX), sane(-1)), (0, 0, 0, 0, 0));
    }

    #[test]
    fn pieces() {
        let mut r = Vec::new();
        for (p, n) in [(100, 10), (110, 5), (HOLE, 3), (HOLE, 4), (50, 0), (200, 10)] {
            push_run(&mut r, p, n);
        }
        assert_eq!(r, [Run { pos: 100, len: 15 }, Run { pos: HOLE, len: 7 }, Run { pos: 200, len: 10 }]);
        let disk: Vec<u8> = (0..=255).collect();
        let mut b = [9u8; 12];
        assert_eq!(read_runs(&disk, &r, 13, &mut b), 0);
        assert_eq!(b, [113, 114, 0, 0, 0, 0, 0, 0, 0, 200, 201, 202]);
        assert_eq!(read_runs(&disk, &r, 30, &mut b), 0);
        assert_eq!(b, [208, 209, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        cut(&mut r, 17);
        assert_eq!(r, [Run { pos: 100, len: 15 }, Run { pos: HOLE, len: 2 }]);
        cut(&mut r, 0);
        assert!(r.is_empty());
    }

    #[test]
    fn free_space() {
        // clusters 0, 9 and 20 are taken, of 22
        let u = Used { bits: vec![1, 2, 0b1_0000], start: 1000, cluster: 10, count: 22 };
        assert_eq!(u.free(), [(1010, 80), (1100, 100), (1210, 10)]);
        assert!(u.taken(9) && !u.taken(10) && u.taken(100));
        assert_eq!(u.overlap(&[Run { pos: 1085, len: 10 }, Run { pos: HOLE, len: 50 }, Run { pos: 1010, len: 20 }]), 10);
        let none = Used { bits: vec![0xFF, 0xFF], start: 0, cluster: 1, count: 16 };
        assert!(none.free().is_empty());
    }

    fn file(name: &str, folder: &str, size: u64, how: How, chance: Chance, pos: u64) -> Found {
        Found {
            name: name.into(),
            folder: folder.into(),
            size,
            mtime: 5,
            deleted: 0,
            src: 0,
            how,
            chance,
            checked: false,
            junk: is_junk(folder, name),
            dup: false,
            data: Data::Runs(vec![Run { pos, len: size }].into()),
        }
    }

    #[test]
    fn looks_into_files() {
        let mut disk = vec![0u8; 100_000];
        disk[4096..4100].copy_from_slice(b"\xFF\xD8\xFF\xE0");
        disk[20_000..20_010].copy_from_slice(b"not a jpeg");
        disk[60_000] = 1;
        let mut v = vec![
            file("a.jpg", "", 5000, How::Table, Chance::Good, 4096),
            file("b.jpg", "", 5000, How::Table, Chance::Good, 20_000),
            file("wiped.jpg", "", 9000, How::Table, Chance::Good, 30_000),
            // nothing at the start is normal for some (a disk image), and wrong for others
            file("c.iso", "", 10_000, How::Table, Chance::Good, 54_500),
            file("c.jpg", "", 10_000, How::Table, Chance::Good, 54_500),
            file("small.txt", "", 3, How::Table, Chance::Good, 40_000),
        ];
        check(&disk, &mut v, &Ctl::default(), Duration::from_secs(60));
        let got: Vec<_> = v.iter().map(|f| f.chance).collect();
        assert_eq!(got, [Chance::Full, Chance::Poor, Chance::Gone, Chance::Good, Chance::Poor, Chance::Gone]);
        assert!(v.iter().all(|f| f.checked));
    }

    #[test]
    fn one_thing_at_a_time() {
        let st = Shared::default();
        assert_eq!(start(&st, vec![], false), Err("nothing selected".into()));
        let nowhere = Place::image(Path::new("/nowhere/at/all.img"));
        st.lock().unwrap().saving = true;
        assert_eq!(start(&st, vec![nowhere.clone()], false), Err("busy".into()));
        st.lock().unwrap().saving = false;
        start(&st, vec![nowhere], false).unwrap();
        while st.lock().unwrap().running {
            std::thread::sleep(Duration::from_millis(2));
        }
        // a place that cannot be read is reported by name
        let p = progress(&st);
        assert_eq!((p["gen"].as_u64(), p["failed"][0][0].as_str(), p["found"].as_u64()), (Some(1), Some("all.img"), Some(0)));
    }

    #[test]
    fn lists_what_matters() {
        let st = Shared::default();
        {
            let mut g = st.lock().unwrap();
            g.gen = 4;
            g.sources.push(Source { name: "C:".into(), root: "C:\\".into(), disk: Arc::new(vec![0u8; 10]) });
            g.found = vec![
                file("صورة أحمد.jpg", "Users/me", 100, How::Table, Chance::Good, 10),
                file("old.docx", "Users/me/work", 50, How::Table, Chance::Full, 20),
                file("x.tmp", "Users/me", 9, How::Table, Chance::Good, 30),
                file("lost.png", "Users/me", 70, How::Table, Chance::Gone, 40),
                // the same photo, found again by its contents
                file("IMG_1.jpg", "", 100, How::Content, Chance::Full, 10),
                file("cache.png", "Users/me/AppData/Local/x", 7, How::Table, Chance::Good, 60),
            ];
            mark_doubles(&mut g.found);
        }
        let names = |q: Value| -> Vec<String> { list(&st, &q)["items"].as_array().unwrap().iter().map(|i| i["name"].as_str().unwrap().to_string()).collect() };
        assert_eq!(names(json!({})), ["old.docx", "صورة أحمد.jpg"]);
        assert_eq!(names(json!({"sort": "size"})), ["صورة أحمد.jpg", "old.docx"]);
        // Arabic letters match whichever way they are written; folders count too
        assert_eq!(names(json!({"q": "احمد"})), ["صورة أحمد.jpg"]);
        assert_eq!(names(json!({"q": "WORK"})), ["old.docx"]);
        assert_eq!(names(json!({"cat": "doc"})), ["old.docx"]);
        assert_eq!(names(json!({"gone": true, "cat": "image"})).len(), 2);
        let all = list(&st, &json!({"gone": true, "junk": true, "limit": 2}));
        assert_eq!((all["total"].as_u64(), all["items"].as_array().unwrap().len(), all["gone"].as_u64()), (Some(5), 2, Some(1)));
        assert_eq!(all["cats"][1], json!(["image", 3]));
        let ids = all_ids(&st, &json!({"cat": "image"}));
        assert_eq!(ids, [0]);
        assert_eq!(sum(&st, &ids.into_iter().collect()), (1, 100));
        assert!(is_junk("Windows\\Temp", "a.jpg") && is_junk("Users\\me\\AppData\\Local\\Temp", "a.jpg") && !is_junk("Users\\me\\Pictures", "a.jpg"));
    }
}
