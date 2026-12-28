//! FAT12, FAT16, FAT32 and exFAT: USB sticks, and the memory cards of cameras and phones.
//!
//! Deleting a file there marks its line in the folder and frees its clusters. On FAT
//! the list of those clusters is wiped with it, so what is left is where the file
//! started and how long it was: the free clusters from there on are taken to be the
//! rest of it. (That is right unless it was in pieces.)

use super::disk::Disk;
use super::{carve, chance, cut, is_junk, le16, le32, le64, push_run, read_runs, unix_time, Chance, Ctl, Data, Found, How, Run, Used, HOLE};
use std::collections::HashSet;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::{Duration, Instant};

const SEP: char = std::path::MAIN_SEPARATOR;
/// the longest folder that is read (FAT stops at 2 MB by itself)
const LONGEST: u64 = 64 << 20;
/// how long to look for the right start of files (see `start`)
const SEEK: Duration = Duration::from_secs(120);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    F12,
    F16,
    F32,
    Ex,
}

/// What the first sector of a volume says (positions and lengths in bytes).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Boot {
    kind: Kind,
    pub cluster: u64,
    pub len: u64,
    /// the table that says which cluster comes after which
    fat: u64,
    /// where the clusters start (the first one is number 2)
    data: u64,
    count: u32,
    /// the top folder's first cluster; on FAT12 and FAT16 it has a place of its own
    root: u32,
    root_at: Run,
    /// where the spare copy of the first sector is
    pub spare: u64,
}

pub fn boot(b: &[u8]) -> Option<Boot> {
    if b.get(510..512)? != [0x55, 0xAA] {
        return None;
    }
    if &b[3..11] == b"EXFAT   " {
        let (s, c) = (b[108] as u32, b[109] as u32);
        if !(9..=12).contains(&s) || s + c > 25 {
            return None;
        }
        let sector = 1u64 << s;
        let (sectors, count, root) = (le64(b, 72), le32(b, 92), le32(b, 96));
        let (cluster, data) = (sector << c, le32(b, 88) as u64 * sector);
        if sectors > 1 << 48 || count == 0 || root < 2 || root - 2 >= count || data + count as u64 * cluster > sectors * sector {
            return None;
        }
        let none = Run { pos: 0, len: 0 };
        return Some(Boot { kind: Kind::Ex, cluster, len: sectors * sector, fat: le32(b, 80) as u64 * sector, data, count, root, root_at: none, spare: 12 * sector });
    }
    let sector = le16(b, 11) as u64;
    let per = b[13] as u64;
    let reserved = le16(b, 14) as u64;
    let fats = b[16] as u64;
    let sectors = if le16(b, 19) != 0 { le16(b, 19) as u64 } else { le32(b, 32) as u64 };
    let short = le16(b, 22) as u64;
    let table = if short != 0 { short } else { le32(b, 36) as u64 };
    let fine = matches!(sector, 512 | 1024 | 2048 | 4096)
        && per.is_power_of_two()
        && reserved > 0
        && (1..=2).contains(&fats)
        && (b[21] == 0xF0 || b[21] >= 0xF8)
        && (b[0] == 0xEB || b[0] == 0xE9)
        && table > 0;
    if !fine {
        return None;
    }
    let root_at = Run { pos: (reserved + fats * table) * sector, len: (le16(b, 17) as u64 * 32).div_ceil(sector) * sector };
    let data = root_at.pos + root_at.len;
    let cluster = sector * per;
    let count = (sectors * sector).checked_sub(data)? / cluster;
    let (kind, bits) = match count {
        _ if short == 0 => (Kind::F32, 32),
        0..=4084 => (Kind::F12, 12),
        4085..=65524 => (Kind::F16, 16),
        _ => return None,
    };
    // (never more clusters than the table has room for)
    let count = count.min((table * sector * 8 / bits).saturating_sub(2)) as u32;
    let root = if kind == Kind::F32 { le32(b, 44) } else { 0 };
    if count == 0 || count > 0x0FFF_FFF5 || (kind == Kind::F32 && (root < 2 || root - 2 >= count)) {
        return None;
    }
    let spare = if kind == Kind::F32 { le16(b, 50) as u64 * sector } else { 0 };
    Some(Boot { kind, cluster, len: sectors * sector, fat: reserved * sector, data, count, root, root_at, spare })
}

pub struct Volume {
    disk: Arc<dyn Disk>,
    b: Boot,
    fat: Vec<u8>,
    /// exFAT keeps a map of the clusters that are taken (one bit each)
    map: Vec<u8>,
}

/// One line of a folder.
#[derive(Clone, Debug, PartialEq)]
struct Entry {
    name: String,
    deleted: bool,
    dir: bool,
    hidden: bool,
    first: u32,
    size: u64,
    /// how much of it was ever written (exFAT)
    valid: u64,
    mtime: i64,
    /// its clusters follow each other, whatever the table says (exFAT)
    straight: bool,
}

impl Volume {
    pub fn open(disk: Arc<dyn Disk>) -> Option<Volume> {
        // where the first sector is damaged, there is a spare copy a little further in
        let b = [0, 6 * 512, 12 * 512, 6 * 4096, 12 * 4096].into_iter().find_map(|at| boot(&disk.bytes(at, 512)).filter(|b| at == 0 || b.spare == at))?;
        Volume::with(disk, b)
    }

    /// The volume that this first sector (or the spare copy of it) describes.
    pub fn with(disk: Arc<dyn Disk>, b: Boot) -> Option<Volume> {
        // (a table that goes on beyond the drive is none)
        let n = (b.count as u64 + 2) * 4;
        if n > 1 << 30 || b.fat + n > disk.len() {
            return None;
        }
        let mut v = Volume { fat: disk.bytes(b.fat, n as usize), disk, b, map: Vec::new() };
        if b.kind == Kind::Ex {
            // the map is a file of its own, named in the top folder
            let top = v.load(&v.chain(b.root, LONGEST));
            let e = top.chunks_exact(32).find(|e| e[0] == 0x81)?;
            let mut runs = v.chain(le32(e, 20), LONGEST);
            cut(&mut runs, (b.count as u64).div_ceil(8));
            v.map = v.load(&runs);
        }
        Some(v)
    }

    /// Is it really here? The table starts with marks that are always the same.
    pub fn sound(&self) -> bool {
        match self.b.kind {
            Kind::F12 => self.next(0) >= 0xFF0,
            Kind::F16 => self.next(0) >= 0xFFF0,
            Kind::F32 => self.next(0) >= 0x0FFF_FFF0,
            Kind::Ex => self.next(0) == 0xFFFF_FFF8,
        }
    }

    // -------------------------------------------------------------- clusters

    fn valid(&self, c: u32) -> bool {
        c >= 2 && c - 2 < self.b.count
    }

    fn pos(&self, c: u32) -> u64 {
        self.b.data + (c as u64 - 2) * self.b.cluster
    }

    /// The table's entry for a cluster: 0 if it is free, or the one after it, or an end mark.
    fn next(&self, c: u32) -> u32 {
        let i = c as usize;
        match self.b.kind {
            Kind::F12 if i % 2 == 0 => le16(&self.fat, i * 3 / 2) as u32 & 0xFFF,
            Kind::F12 => le16(&self.fat, i * 3 / 2) as u32 >> 4,
            Kind::F16 => le16(&self.fat, i * 2) as u32,
            Kind::F32 => le32(&self.fat, i * 4) & 0x0FFF_FFFF,
            Kind::Ex => le32(&self.fat, i * 4),
        }
    }

    fn taken(&self, c: u32) -> bool {
        if self.b.kind == Kind::Ex {
            let i = c as usize - 2;
            self.map.get(i / 8).is_some_and(|b| b >> (i % 8) & 1 != 0)
        } else {
            self.next(c) != 0
        }
    }

    pub fn used(&self) -> Used {
        let n = self.b.count;
        let mut bits = vec![0u8; n.div_ceil(8) as usize];
        for i in 0..n {
            if self.taken(i + 2) {
                bits[i as usize / 8] |= 1 << (i % 8);
            }
        }
        Used { bits, start: self.b.data, cluster: self.b.cluster, count: n as u64 }
    }

    /// Follow the table from a file's first cluster, for at most this many bytes.
    fn chain(&self, first: u32, most: u64) -> Vec<Run> {
        let mut runs = Vec::new();
        let (mut c, mut got) = (first, 0u64);
        // (a damaged table may go round in circles)
        while self.valid(c) && got < most && got < self.b.count as u64 * self.b.cluster {
            push_run(&mut runs, self.pos(c), self.b.cluster);
            got += self.b.cluster;
            c = self.next(c);
        }
        runs
    }

    /// The free clusters from `first` on: what a deleted file most likely had. The answer also
    /// says whether they follow each other without a gap.
    fn free_from(&self, first: u32, size: u64) -> (Vec<Run>, bool) {
        let mut runs = vec![Run { pos: self.pos(first), len: self.b.cluster }];
        let (mut c, mut got, mut straight) = (first + 1, self.b.cluster, true);
        while got < size && self.valid(c) {
            if self.taken(c) {
                straight = false;
            } else {
                push_run(&mut runs, self.pos(c), self.b.cluster);
                got += self.b.cluster;
            }
            c += 1;
        }
        (runs, straight && got >= size)
    }

    fn load(&self, runs: &[Run]) -> Vec<u8> {
        let n = runs.iter().map(|r| r.len).sum::<u64>().min(LONGEST);
        let mut b = vec![0u8; n as usize];
        read_runs(&*self.disk, runs, 0, &mut b);
        b
    }

    // -------------------------------------------------------------- deleted files and folders

    /// Where a deleted file may have started. When Windows deletes from FAT32 it clears the
    /// upper half of that number, so on anything but a small volume there are several.
    fn starts(&self, e: &Entry) -> Vec<u32> {
        if self.b.kind != Kind::F32 || e.first >> 16 != 0 {
            return if self.valid(e.first) { vec![e.first] } else { vec![] };
        }
        (0..=(self.b.count + 1) >> 16).map(|h| h << 16 | e.first).filter(|c| self.valid(*c)).collect()
    }

    /// The most likely start of a deleted file, and whether that is certain. `look`: there is
    /// time to read what is there (on a big drive that can be a thousand places for one file).
    fn start(&self, e: &Entry, near: u32, look: bool) -> Option<(u32, bool)> {
        let all = self.starts(e);
        if all.len() <= 1 {
            return all.first().map(|c| (*c, true));
        }
        let free: Vec<u32> = all.iter().copied().filter(|c| !self.taken(*c)).collect();
        // what is there has to look like a file of this kind, if those have a look of their own
        let look = look && carve::fits(&e.name, &[]).is_some();
        let fits: Vec<u32> = free.iter().copied().filter(|c| look && carve::fits(&e.name, &self.disk.bytes(self.pos(*c), 512)) == Some(true)).collect();
        let pick = |v: &[u32]| v.iter().copied().min_by_key(|c| c.abs_diff(near));
        match fits.len() {
            0 => pick(&free).or(pick(&all)).map(|c| (c, false)),
            1 => Some((fits[0], true)),
            _ => pick(&fits).map(|c| (c, false)),
        }
    }

    /// The contents of a deleted folder on FAT: it starts with lines for itself and the one above.
    fn old_folder(&self, e: &Entry) -> Vec<Run> {
        let itself = |c: &u32| {
            // (not free: it was only renamed or moved, and is read where it is now)
            if self.taken(*c) {
                return false;
            }
            let b = self.disk.bytes(self.pos(*c), 64);
            &b[..11] == b".          " && &b[32..43] == b"..         " && (self.b.kind != Kind::F32 || cluster_of(&b) == *c)
        };
        let Some(first) = self.starts(e).into_iter().find(itself) else { return vec![] };
        let mut runs = vec![Run { pos: self.pos(first), len: self.b.cluster }];
        // how long it was is not known: go on while there are more lines
        let mut c = first;
        while (c - first) as u64 * self.b.cluster < 2 << 20 {
            let last = self.disk.bytes(self.pos(c) + self.b.cluster - 32, 32);
            c += 1;
            if last[0] == 0 || !self.valid(c) || self.taken(c) || !lines_here(&self.disk.bytes(self.pos(c), 128)) {
                break;
            }
            push_run(&mut runs, self.pos(c), self.b.cluster);
        }
        runs
    }

    /// Where a file's contents are, and what to expect of them.
    fn place(&self, e: &Entry, gone: bool, near: u32, look: bool, used: &Used) -> Option<(Data, Chance)> {
        let sure = |mut runs: Vec<Run>, whole: bool, used: Option<&Used>| {
            let whole = whole && runs.iter().map(|r| r.len).sum::<u64>() >= e.size;
            cut(&mut runs, e.size);
            if e.valid > 0 && e.valid < e.size {
                cut(&mut runs, e.valid);
                push_run(&mut runs, HOLE, e.size - e.valid);
            }
            let data = Data::Runs(runs.into());
            let c = chance(&data, whole, used);
            (data, c)
        };
        if self.b.kind == Kind::Ex {
            if !self.valid(e.first) {
                return None;
            }
            // (deleting leaves the table alone here, so the way through it is still known)
            let table = self.chain(e.first, e.size);
            let known = table.iter().map(|r| r.len).sum::<u64>() >= e.size;
            let runs = if e.straight || !known { vec![Run { pos: self.pos(e.first), len: e.size.min(self.b.len) }] } else { table };
            return Some(sure(runs, e.straight || known, gone.then_some(used)));
        }
        if !gone {
            return self.valid(e.first).then(|| sure(self.chain(e.first, e.size), true, None));
        }
        let (first, certain) = self.start(e, near, look)?;
        let (runs, straight) = self.free_from(first, e.size);
        let (data, chance) = sure(runs, certain && straight, Some(used));
        // (its start is another file's by now. Or its own: it was only renamed or moved)
        Some((data, if self.taken(first) { Chance::Gone } else { chance }))
    }

    /// Go through all folders, deleted ones too. `all`: also list the files that are not
    /// deleted (the volume itself is what was lost).
    pub fn read(&self, all: bool, used: &Used, how: How, src: u16, ctl: &Ctl) -> Vec<Found> {
        struct Stop {
            runs: Vec<Run>,
            path: Arc<str>,
            gone: bool,
            first: u32,
        }
        ctl.begin(0);
        let ex = self.b.kind == Kind::Ex;
        let t0 = Instant::now();
        let top = if self.b.root == 0 { vec![self.b.root_at] } else { self.chain(self.b.root, LONGEST) };
        let mut seen: HashSet<u64> = top.iter().map(|r| r.pos).collect();
        let mut todo = vec![Stop { runs: top, path: "".into(), gone: false, first: self.b.root.max(2) }];
        let mut out = Vec::new();
        while let Some(at) = todo.pop() {
            if ctl.stopped() {
                break;
            }
            let data = self.load(&at.runs);
            let list = if ex { ex_lines(&data) } else { lines(&data) };
            for e in list {
                if ctl.stopped() {
                    break;
                }
                let gone = at.gone || e.deleted;
                if e.dir {
                    let runs = match (gone, ex) {
                        (true, false) => self.old_folder(&e),
                        // (not free: it was only renamed or moved)
                        (true, true) if self.valid(e.first) && self.taken(e.first) => vec![],
                        _ if e.straight && self.valid(e.first) => vec![Run { pos: self.pos(e.first), len: e.size.min(LONGEST) }],
                        _ => self.chain(e.first, LONGEST),
                    };
                    let Some(r) = runs.first().copied() else { continue };
                    if seen.insert(r.pos) {
                        let path: Arc<str> = if at.path.is_empty() { e.name.as_str().into() } else { format!("{}{SEP}{}", at.path, e.name).into() };
                        let first = ((r.pos - self.b.data) / self.b.cluster) as u32 + 2;
                        todo.push(Stop { runs, path, gone, first });
                    }
                    continue;
                }
                if e.size == 0 || e.size > self.b.len || !(gone || all) {
                    continue;
                }
                let Some((data, chance)) = self.place(&e, gone, at.first, t0.elapsed() < SEEK, used) else { continue };
                let junk = e.hidden || is_junk(&at.path, &e.name);
                out.push(Found {
                    name: e.name.into(),
                    folder: at.path.clone(),
                    size: e.size,
                    mtime: e.mtime,
                    deleted: 0,
                    src,
                    how,
                    chance,
                    checked: false,
                    junk,
                    dup: false,
                    data,
                });
            }
            ctl.done.fetch_add(1, Relaxed);
        }
        out
    }
}

// ------------------------------------------------------------------ the lines of a folder

/// Date and time as DOS wrote them (they are local time; which zone is not known).
fn dos_time(date: u16, time: u16) -> i64 {
    let (y, m, d) = (1980 + (date >> 9) as i64, (date >> 5 & 15) as i64, (date & 31) as i64);
    if !(1..=12).contains(&m) || d == 0 {
        return 0;
    }
    unix_time(y, m, d, (time >> 11) as i64 * 3600 + (time >> 5 & 63) as i64 * 60 + (time & 31) as i64 * 2)
}

/// The first cluster in a line of a FAT folder.
fn cluster_of(e: &[u8]) -> u32 {
    (le16(e, 20) as u32) << 16 | le16(e, 26) as u32
}

fn utf16_part(e: &[u8]) -> impl Iterator<Item = u16> + '_ {
    [1..11, 14..26, 28..32].into_iter().flat_map(move |r| e[r].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])))
}

/// Could this be the line of a file or folder?
fn is_line(e: &[u8]) -> bool {
    (e[0] == 0xE5 || e[0] == 5 || e[0] > 0x20) && e[11] & 0xC0 == 0 && e[1..11].iter().all(|c| *c >= 0x20)
}

/// Do these look like lines of a folder? (Part of a long name, or a line with a date.)
fn lines_here(b: &[u8]) -> bool {
    let e = &b[..32];
    e[11] & 0x3F == 0x0F || (is_line(e) && le16(e, 24) != 0)
}

/// The sum that ties the pieces of a long name to the short one they belong to.
fn short_sum(short: &[u8]) -> u8 {
    short.iter().fold(0u8, |s, c| s.rotate_right(1).wrapping_add(*c))
}

/// The lines of a FAT folder.
fn lines(data: &[u8]) -> Vec<Entry> {
    let mut out = Vec::new();
    // the pieces of a long name come before the line itself, the last piece first
    let mut long: Vec<&[u8]> = Vec::new();
    for e in data.chunks_exact(32) {
        if e[0] == 0 {
            break;
        }
        if e[11] & 0x3F == 0x0F {
            let goes_on = long.last().is_some_and(|p| p[13] == e[13] && (p[0] == 0xE5) == (e[0] == 0xE5) && (e[0] == 0xE5 || e[0] & 0x40 == 0));
            if !goes_on {
                long.clear();
            }
            long.push(e);
            continue;
        }
        let long = std::mem::take(&mut long);
        let deleted = e[0] == 0xE5;
        // a label, the folder itself, the one above, or no line at all
        if e[11] & 0x08 != 0 || e[0] == b'.' || !is_line(e) {
            continue;
        }
        let known = long.first().is_some_and(|p| (p[0] == 0xE5) == deleted && (deleted || p[13] == short_sum(&e[..11])));
        let name = if known {
            let w: Vec<u16> = long.iter().rev().flat_map(|p| utf16_part(p)).take_while(|c| *c != 0).collect();
            String::from_utf16_lossy(&w)
        } else {
            short_name(e)
        };
        let dir = e[11] & 0x10 != 0;
        let size = le32(e, 28) as u64;
        out.push(Entry { name, deleted, dir, hidden: e[11] & 6 == 6, first: cluster_of(e), size, valid: size, mtime: dos_time(le16(e, 24), le16(e, 22)), straight: false });
    }
    out
}

/// "IMG_0001JPG" -> "IMG_0001.JPG". (The first letter of a deleted one is lost.)
fn short_name(e: &[u8]) -> String {
    let part = |b: &[u8], small: bool| -> String {
        let s: String = b.iter().map(|c| *c as char).collect();
        let s = s.trim_end();
        if small {
            s.to_ascii_lowercase()
        } else {
            s.to_string()
        }
    };
    let mut base = part(&e[..8], e[12] & 8 != 0);
    if e[0] == 0xE5 || e[0] == 5 {
        base = format!("_{}", base.chars().skip(1).collect::<String>());
    }
    let ext = part(&e[8..11], e[12] & 16 != 0);
    if ext.is_empty() {
        base
    } else {
        format!("{base}.{ext}")
    }
}

/// The lines of an exFAT folder: each file has one for itself, one for where it is, and
/// one for every 15 letters of its name.
fn ex_lines(data: &[u8]) -> Vec<Entry> {
    let e: Vec<&[u8]> = data.chunks_exact(32).collect();
    let mut out = Vec::new();
    let mut i = 0;
    while i < e.len() && e[i][0] != 0 {
        let (f, more) = (e[i], e[i][1] as usize);
        let live = f[0] & 0x80;
        i += 1;
        if f[0] & 0x7F != 5 || !(2..=18).contains(&more) || i + more > e.len() || e[i][0] != 0x40 | live {
            continue;
        }
        let s = e[i];
        let n = s[3] as usize;
        let w: Vec<u16> = e[i + 1..i + more]
            .iter()
            .take_while(|p| p[0] == 0x41 | live)
            .flat_map(|p| p[2..].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])))
            .take(n)
            .collect();
        if n == 0 || w.len() < n {
            continue;
        }
        i += more;
        // (time zones in quarters of an hour)
        let zone = if f[23] & 0x80 != 0 { ((f[23] << 1) as i8 >> 1) as i64 * 900 } else { 0 };
        let time = dos_time(le16(f, 14), le16(f, 12));
        let attr = le16(f, 4);
        out.push(Entry {
            name: String::from_utf16_lossy(&w),
            deleted: live == 0,
            dir: attr & 0x10 != 0,
            hidden: attr & 6 == 6,
            first: le32(s, 20),
            size: le64(s, 24),
            valid: le64(s, 8),
            mtime: if time > 0 { time - zone } else { 0 },
            straight: s[1] & 2 != 0,
        });
    }
    out
}

// ------------------------------------------------------------------ tests

#[cfg(test)]
mod tests {
    use super::*;

    const S: usize = 512;

    /// A FAT32 volume with clusters of one sector: 32 reserved sectors, one table.
    struct Card {
        img: Vec<u8>,
        table: usize,
    }

    impl Card {
        fn new(clusters: usize) -> Card {
            let table = ((clusters + 2) * 4).div_ceil(S);
            let sectors = 32 + table + clusters;
            let mut img = vec![0u8; sectors * S];
            img[0] = 0xEB;
            img[11..13].copy_from_slice(&(S as u16).to_le_bytes());
            img[13] = 1;
            img[14..16].copy_from_slice(&32u16.to_le_bytes());
            img[16] = 1;
            img[21] = 0xF8;
            img[32..36].copy_from_slice(&(sectors as u32).to_le_bytes());
            img[36..40].copy_from_slice(&(table as u32).to_le_bytes());
            img[44..48].copy_from_slice(&2u32.to_le_bytes());
            img[50..52].copy_from_slice(&6u16.to_le_bytes());
            img[510..512].copy_from_slice(&[0x55, 0xAA]);
            // the marks at the start of the table
            img[32 * S..32 * S + 8].copy_from_slice(&[0xF8, 0xFF, 0xFF, 0x0F, 0xFF, 0xFF, 0xFF, 0x0F]);
            let mut c = Card { img, table };
            c.link(&[2]);
            c
        }

        fn at(&self, cluster: usize) -> usize {
            (32 + self.table + cluster - 2) * S
        }

        fn write(&mut self, cluster: usize, data: &[u8]) {
            let at = self.at(cluster);
            self.img[at..at + data.len()].copy_from_slice(data);
        }

        /// These clusters belong together, and are taken.
        fn link(&mut self, c: &[usize]) {
            for (i, x) in c.iter().enumerate() {
                let next = c.get(i + 1).map_or(0x0FFF_FFFF, |n| *n as u32);
                self.img[32 * S + x * 4..32 * S + x * 4 + 4].copy_from_slice(&next.to_le_bytes());
            }
        }
    }

    fn line(short: &[u8; 11], attr: u8, first: u32, size: u32) -> Vec<u8> {
        let mut e = vec![0u8; 32];
        e[..11].copy_from_slice(short);
        e[11] = attr;
        e[20..22].copy_from_slice(&((first >> 16) as u16).to_le_bytes());
        // 2024-05-12 10:30:00
        e[22..24].copy_from_slice(&(10u16 << 11 | 30 << 5).to_le_bytes());
        e[24..26].copy_from_slice(&(44u16 << 9 | 5 << 5 | 12).to_le_bytes());
        e[26..28].copy_from_slice(&(first as u16).to_le_bytes());
        e[28..32].copy_from_slice(&size.to_le_bytes());
        e
    }

    /// The pieces of a long name, and the line itself.
    fn long_line(name: &str, short: &[u8; 11], attr: u8, first: u32, size: u32, deleted: bool) -> Vec<u8> {
        let mut w: Vec<u16> = name.encode_utf16().collect();
        if w.len() % 13 != 0 {
            w.push(0);
        }
        w.resize(w.len().div_ceil(13) * 13, 0xFFFF);
        let n = w.len() / 13;
        let mut out = Vec::new();
        for (i, part) in w.chunks(13).enumerate().rev() {
            let mut e = [0u8; 32];
            e[0] = if deleted { 0xE5 } else { (i + 1) as u8 | if i + 1 == n { 0x40 } else { 0 } };
            e[11] = 0x0F;
            e[13] = short_sum(short);
            let slots = (1..11).step_by(2).chain((14..26).step_by(2)).chain((28..32).step_by(2));
            for (o, c) in slots.zip(part) {
                e[o..o + 2].copy_from_slice(&c.to_le_bytes());
            }
            out.extend_from_slice(&e);
        }
        let mut e = line(short, attr, first, size);
        if deleted {
            e[0] = 0xE5;
        }
        out.extend(e);
        out
    }

    fn read(img: Vec<u8>, all: bool) -> Vec<Found> {
        let v = Volume::open(Arc::new(img)).expect("a FAT volume");
        let used = v.used();
        v.read(all, &used, How::Table, 0, &Ctl::default())
    }

    fn find<'a>(v: &'a [Found], name: &str) -> &'a Found {
        v.iter().find(|f| &*f.name == name).unwrap_or_else(|| panic!("{name} is missing: {:?}", v.iter().map(|f| f.name.to_string()).collect::<Vec<_>>()))
    }

    const WHEN: i64 = 1_715_509_800;

    #[test]
    fn deleted_from_a_memory_card() {
        let mut c = Card::new(200);
        c.link(&[3]); // DCIM
        c.link(&[10, 11]); // keep.jpg
        let mut top = long_line("DCIM", b"DCIM       ", 0x10, 3, 0, false);
        top.extend(long_line("رحلة البحر 2024.jpg", b"_______1JPG", 0x20, 20, 1300, true));
        c.write(2, &top);
        let mut dcim = line(b".          ", 0x10, 3, 0);
        dcim.extend(line(b"..         ", 0x10, 0, 0));
        dcim.extend(line(b"KEEP    JPG", 0x20, 10, 1000));
        let mut gone = line(b"IMG_0001JPG", 0x20, 9, 1500);
        gone[0] = 0xE5;
        dcim.extend(gone);
        // a deleted folder with a deleted file in it
        dcim.extend(long_line("old trip", b"OLDTRI~1   ", 0x10, 30, 0, true));
        c.write(3, &dcim);
        let mut old = line(b".          ", 0x10, 30, 0);
        old.extend(line(b"..         ", 0x10, 3, 0));
        old.extend(long_line("a.png", b"A       PNG", 0x20, 40, 10, true));
        c.write(30, &old);

        let found = read(c.img.clone(), false);
        assert_eq!(found.len(), 3, "{found:?}");
        let pos = |n: usize| c.at(n) as u64;
        let f = find(&found, "رحلة البحر 2024.jpg");
        assert_eq!((&*f.folder, f.size, f.mtime, f.chance), ("", 1300, WHEN, Chance::Good));
        assert_eq!(f.data, Data::Runs(vec![Run { pos: pos(20), len: 1300 }].into()));
        // cluster 9, then around the two that keep.jpg has: that is a guess
        let f = find(&found, "_MG_0001.JPG");
        assert_eq!((&*f.folder, f.chance), ("DCIM", Chance::Poor));
        assert_eq!(f.data, Data::Runs(vec![Run { pos: pos(9), len: 512 }, Run { pos: pos(12), len: 988 }].into()));
        let f = find(&found, "a.png");
        assert_eq!((f.folder.to_string(), f.size), (format!("DCIM{SEP}old trip"), 10));

        // a card that is lost as a whole: what was not deleted counts too
        let all = read(c.img, true);
        assert_eq!((all.len(), find(&all, "KEEP.JPG").chance), (4, Chance::Good));
    }

    #[test]
    fn renamed_and_moved_is_not_deleted() {
        // giving a folder or a file another name leaves a deleted line that leads to the same place
        let mut c = Card::new(200);
        c.link(&[3]);
        c.link(&[10, 11, 12, 13]);
        let mut top = long_line("New folder", b"NEWFOL~1   ", 0x10, 3, 0, true);
        top.extend(long_line("Photos", b"PHOTOS     ", 0x10, 3, 0, false));
        c.write(2, &top);
        let mut dir = line(b".          ", 0x10, 3, 0);
        dir.extend(line(b"..         ", 0x10, 0, 0));
        dir.extend(long_line("IMG_1.jpg", b"IMG_1   JPG", 0x20, 10, 2000, true));
        dir.extend(long_line("beach.jpg", b"BEACH   JPG", 0x20, 10, 2000, false));
        c.write(3, &dir);
        let found = read(c.img.clone(), false);
        assert_eq!((found.len(), find(&found, "IMG_1.jpg").chance), (1, Chance::Gone), "{found:?}");
        let all = read(c.img, true);
        let f = find(&all, "beach.jpg");
        assert_eq!((all.len(), &*f.folder, f.chance), (2, "Photos", Chance::Good));
    }

    #[test]
    fn upper_half_of_the_cluster_number_is_gone() {
        // Windows clears it when it deletes: 0x1_0064 is left as 0x0064
        let mut c = Card::new(70_000);
        let mut top = long_line("photo.jpg", b"PHOTO   JPG", 0x20, 0x64, 2000, true);
        top.extend(long_line("album", b"ALBUM      ", 0x10, 0x80, 0, true));
        c.write(2, &top);
        c.write(0x1_0064, b"\xFF\xD8\xFF\xE1and so on");
        c.write(0x64, b"something else");
        let mut old = line(b".          ", 0x10, 0x1_0080, 0);
        old.extend(line(b"..         ", 0x10, 0, 0));
        old.extend(long_line("inside.txt", b"INSIDE  TXT", 0x20, 0x1_0090, 5, true));
        c.write(0x1_0080, &old);
        let found = read(c.img.clone(), false);
        let f = find(&found, "photo.jpg");
        assert_eq!((f.data.clone(), f.chance), (Data::Runs(vec![Run { pos: c.at(0x1_0064) as u64, len: 2000 }].into()), Chance::Good));
        assert_eq!(&*find(&found, "inside.txt").folder, "album");
    }

    /// The lines of one file on exFAT.
    fn ex_line(name: &str, dir: bool, first: u32, size: u64, straight: bool, deleted: bool) -> Vec<u8> {
        let live = if deleted { 0 } else { 0x80 };
        let mut w: Vec<u16> = name.encode_utf16().collect();
        let n = w.len();
        w.resize(n.div_ceil(15) * 15, 0);
        let mut out = vec![0u8; 64];
        out[0] = 5 | live;
        out[1] = 1 + (w.len() / 15) as u8;
        out[4] = if dir { 0x10 } else { 0x20 };
        out[12..14].copy_from_slice(&(13u16 << 11 | 30 << 5).to_le_bytes());
        out[14..16].copy_from_slice(&(44u16 << 9 | 5 << 5 | 12).to_le_bytes());
        out[23] = 0x80 | 12; // three hours ahead
        out[32] = 0x40 | live;
        out[33] = 1 | if straight { 2 } else { 0 };
        out[35] = n as u8;
        out[40..48].copy_from_slice(&size.to_le_bytes());
        out[52..56].copy_from_slice(&first.to_le_bytes());
        out[56..64].copy_from_slice(&size.to_le_bytes());
        for part in w.chunks(15) {
            out.extend_from_slice(&[0x41 | live, 0]);
            out.extend(part.iter().flat_map(|c| c.to_le_bytes()));
        }
        out
    }

    #[test]
    fn deleted_from_exfat() {
        let count = 100usize;
        let (fat, heap) = (24usize, 32usize);
        let mut img = vec![0u8; (heap + count) * S];
        img[3..11].copy_from_slice(b"EXFAT   ");
        img[72..80].copy_from_slice(&((heap + count) as u64).to_le_bytes());
        img[80..84].copy_from_slice(&(fat as u32).to_le_bytes());
        img[84..88].copy_from_slice(&1u32.to_le_bytes());
        img[88..92].copy_from_slice(&(heap as u32).to_le_bytes());
        img[92..96].copy_from_slice(&(count as u32).to_le_bytes());
        img[96..100].copy_from_slice(&4u32.to_le_bytes());
        img[108] = 9;
        img[510..512].copy_from_slice(&[0x55, 0xAA]);
        let at = |c: usize| (heap + c - 2) * S;
        let mut link = |c: usize, next: u32| img[fat * S + c * 4..fat * S + c * 4 + 4].copy_from_slice(&next.to_le_bytes());
        link(2, u32::MAX);
        link(4, u32::MAX);
        // a file in two pieces: the table still knows the way
        link(20, 21);
        link(21, 30);
        link(30, u32::MAX);
        // clusters 2 (the map), 4 (the top folder) and 51 are taken
        img[at(2)..at(2) + 2].copy_from_slice(&[0b101, 0]);
        img[at(2) + 49 / 8] |= 1 << (49 % 8);
        let mut top = vec![0u8; 32];
        top[0] = 0x81;
        top[20..24].copy_from_slice(&2u32.to_le_bytes());
        top[24..32].copy_from_slice(&13u64.to_le_bytes());
        top.extend(ex_line("a video with a long name.mp4", false, 40, 2000, true, true));
        top.extend(ex_line("pieces.bin", false, 20, 1200, false, true));
        top.extend(ex_line("half.bin", false, 50, 1024, true, true));
        top.extend(ex_line("still here.txt", false, 60, 10, true, false));
        img[at(4)..at(4) + top.len()].copy_from_slice(&top);
        let found = read(img.clone(), false);
        assert_eq!(found.len(), 3, "{found:?}");
        let f = find(&found, "a video with a long name.mp4");
        assert_eq!((f.mtime, f.chance), (WHEN, Chance::Good));
        assert_eq!(f.data, Data::Runs(vec![Run { pos: at(40) as u64, len: 2000 }].into()));
        assert_eq!(find(&found, "pieces.bin").data, Data::Runs(vec![Run { pos: at(20) as u64, len: 1024 }, Run { pos: at(30) as u64, len: 176 }].into()));
        assert_eq!(find(&found, "half.bin").chance, Chance::Poor);
        assert_eq!(read(img, true).len(), 4);
    }

    #[test]
    fn nonsense_is_skipped() {
        assert_eq!(boot(&[0u8; 512]), None);
        let mut b = Card::new(100).img[..512].to_vec();
        assert!(boot(&b).is_some());
        // the first sector is damaged: the spare copy does
        let mut c = Card::new(100);
        c.img.copy_within(0..512, 6 * 512);
        c.img[..512].fill(0);
        assert!(Volume::open(Arc::new(c.img)).is_some_and(|v| v.sound()));
        b[44] = 0; // no top folder
        assert_eq!(boot(&b), None);
        // a card full of noise behind a good first sector: nothing falls over
        let mut c = Card::new(300);
        let mut seed = 7u64;
        for x in c.img[32 * S..].iter_mut() {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            *x = (seed >> 40) as u8;
        }
        read(c.img.clone(), true);
        c.img[3..11].copy_from_slice(b"EXFAT   ");
        let _ = boot(&c.img);
        for n in 0..200 {
            let from = 32 * S + n * 7;
            lines(&c.img[from..from + 4096]);
            ex_lines(&c.img[from..from + 4096]);
        }
    }
}
