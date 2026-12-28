//! NTFS (Windows' own drives). Its file table keeps the entry of a deleted file until
//! another file takes the place: name, folder, dates, and where on the disk the
//! contents are. The contents stay too, until something new is written over them.

use super::disk::{Buf, Disk};
use super::{carve, chance, cut, filetime, is_junk, le16, le32, le64, push_run, read_runs, utf16, Chance, Ctl, Data, Found, How, Run, Used, HOLE};
use std::collections::HashMap;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;

const STANDARD: u32 = 0x10;
const LIST: u32 = 0x20;
const NAME: u32 = 0x30;
const DATA: u32 = 0x80;
/// the entry of the top folder
const ROOT: u64 = 5;
/// a reference to an entry: its number, and above it how often the entry was used
const NUMBER: u64 = (1 << 48) - 1;
const SEP: char = std::path::MAIN_SEPARATOR;

// ------------------------------------------------------------------ the volume

/// What the first sector of a volume says.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Boot {
    pub cluster: u64,
    /// bytes from the first sector to the spare copy of it at the very end
    pub len: u64,
    /// where the file table starts
    pub table: u64,
    /// the size of one entry of the table
    pub record: usize,
}

pub fn boot(b: &[u8]) -> Option<Boot> {
    if b.get(3..11)? != b"NTFS    " || b.get(510..512)? != [0x55, 0xAA] {
        return None;
    }
    let sector = le16(b, 11) as u64;
    let per = match b[13] {
        n @ 1..=128 => n as u64,
        // very large clusters are written as a power of two
        n @ 244..=255 => 1 << (256 - n as u32),
        _ => return None,
    };
    let cluster = sector * per;
    let sectors = le64(b, 40);
    let table = le64(b, 48);
    let record = match b[64] as i8 {
        n @ -16..=-9 => 1usize << -(n as i32),
        n @ 1..=8 => n as usize * cluster as usize,
        _ => return None,
    };
    let fine = (512..=4096).contains(&sector) && cluster.is_power_of_two() && record.is_power_of_two() && record <= 1 << 16;
    if !fine || sectors == 0 || sectors > 1 << 48 || table >= sectors / per + 1 {
        return None;
    }
    Some(Boot { cluster, len: sectors * sector, table: table * cluster, record })
}

pub struct Volume {
    disk: Arc<dyn Disk>,
    pub cluster: u64,
    pub record: usize,
    clusters: u64,
    /// the file table: its pieces, and how long it is
    table: Vec<Run>,
    table_len: u64,
}

impl Volume {
    /// None if there is no NTFS volume here, or its file table cannot be found.
    pub fn open(disk: Arc<dyn Disk>) -> Option<Volume> {
        // where the first sector is damaged, there is a spare copy in the very last one
        let spare = |sector: u64| {
            let last = disk.len().checked_sub(sector)?;
            boot(&disk.bytes(last, 512)).filter(|b| b.len == last)
        };
        let b = boot(&disk.bytes(0, 512)).or_else(|| spare(512)).or_else(|| spare(4096))?;
        Volume::with(disk, b)
    }

    /// The volume that this first sector (or the spare copy of it) describes.
    pub fn with(disk: Arc<dyn Disk>, b: Boot) -> Option<Volume> {
        // to begin with, only the first entries: they describe the table itself
        let table = vec![Run { pos: b.table, len: 16 * b.record as u64 }];
        let mut v = Volume { disk, cluster: b.cluster, record: b.record, clusters: b.len / b.cluster, table, table_len: 0 };
        let first = v.record(0)?;
        let mut st = stream(&first)?;
        let more = v.further(&first, 0);
        v.table_len = st.size.min(v.disk.len());
        v.table = st.clone().runs(v.cluster).0;
        for n in more {
            // (each of these entries lies in the part of the table that is known by then)
            if let Some(s) = v.record(n).and_then(|r| stream(&r)) {
                st.lists.extend(s.lists);
                v.table = st.clone().runs(v.cluster).0;
            }
        }
        (v.table_len >= v.record as u64).then_some(v)
    }

    /// One entry of the file table.
    fn record(&self, n: u64) -> Option<Vec<u8>> {
        let mut b = vec![0u8; self.record];
        read_runs(&*self.disk, &self.table, n.checked_mul(self.record as u64)?, &mut b);
        fix(&mut b).then_some(b)
    }

    /// The contents of a file in very many pieces are described in more entries than its own
    /// (number `n`): which ones, in the right order.
    fn further(&self, rec: &[u8], n: u64) -> Vec<u64> {
        let mut more: Vec<(u64, u64)> = Vec::new();
        for a in attrs(rec).filter(|a| le32(a, 0) == LIST) {
            let list = self.contents(a);
            let mut at = 0;
            while at + 26 <= list.len() {
                let (len, entry) = (le16(&list, at + 4) as usize, le64(&list, at + 16) & NUMBER);
                if le32(&list, at) == DATA && list[at + 6] == 0 && entry != n {
                    more.push((le64(&list, at + 8), entry));
                }
                at += len.max(26);
            }
        }
        more.sort_unstable();
        more.into_iter().map(|m| m.1).collect()
    }

    /// What a (small) attribute holds, wherever it is kept.
    fn contents(&self, a: &[u8]) -> Vec<u8> {
        if a[8] == 0 {
            return value(a).to_vec();
        }
        let mut runs = Vec::new();
        for (at, n) in clusters(a) {
            push_run(&mut runs, at.map_or(HOLE, |c| c * self.cluster), n * self.cluster);
        }
        let mut b = vec![0u8; le64(a, 48).min(1 << 20) as usize];
        read_runs(&*self.disk, &runs, 0, &mut b);
        b
    }

    /// Where the file table is.
    pub fn table(&self) -> &[Run] {
        &self.table
    }

    /// Which clusters are taken: the volume keeps a map of that itself.
    pub fn used(&self) -> Option<Used> {
        let rec = self.record(6)?;
        let mut st = stream(&rec)?;
        for n in self.further(&rec, 6) {
            if let Some(s) = self.record(n).and_then(|r| stream(&r)) {
                st.lists.extend(s.lists);
            }
        }
        let need = self.clusters.div_ceil(8);
        if st.size < need || need > 1 << 30 {
            return None;
        }
        let mut bits = vec![0u8; need as usize];
        if let Some(b) = st.inline.as_deref() {
            bits.copy_from_slice(b.get(..need as usize)?);
        } else {
            let (runs, whole) = st.runs(self.cluster);
            // (half a map is worse than none: the rest would look free)
            if !whole {
                return None;
            }
            read_runs(&*self.disk, &runs, 0, &mut bits);
        }
        Some(Used { bits, start: 0, cluster: self.cluster, count: self.clusters })
    }

    /// Go through the whole file table. `all`: also the files that are not deleted
    /// (the volume itself is what was lost).
    pub fn read(&self, all: bool, ctl: &Ctl) -> Table {
        let mut t = Table::default();
        let mut buf = Buf::new((4 << 20) / self.record * self.record);
        ctl.begin(self.table_len);
        let mut pos = 0;
        while pos < self.table_len && !ctl.stopped() {
            let n = (self.table_len - pos).min(buf.len() as u64) as usize;
            let bad = read_runs(&*self.disk, &self.table, pos, &mut buf[..n]);
            ctl.bad.fetch_add(bad, Relaxed);
            for (i, rec) in buf[..n].chunks_exact_mut(self.record).enumerate() {
                if fix(rec) {
                    t.add(pos / self.record as u64 + i as u64, rec, all, false);
                }
            }
            pos += n as u64;
            ctl.done.store(pos, Relaxed);
        }
        t
    }
}

// ------------------------------------------------------------------ one entry

/// Undo what NTFS does to notice half-written entries (the last two bytes of every
/// 512 are kept elsewhere). False if this is no entry, or half of one.
pub fn fix(rec: &mut [u8]) -> bool {
    if rec.len() < 48 || &rec[..4] != b"FILE" {
        return false;
    }
    let (at, n) = (le16(rec, 4) as usize, le16(rec, 6) as usize);
    if n < 2 || at + n * 2 > rec.len() || (n - 1) * 512 > rec.len() {
        return false;
    }
    let mark = le16(rec, at);
    for i in 1..n {
        let end = i * 512 - 2;
        if le16(rec, end) != mark {
            return false;
        }
        rec[end] = rec[at + i * 2];
        rec[end + 1] = rec[at + i * 2 + 1];
    }
    true
}

/// The attributes of an entry, each with its header (24 bytes at least).
fn attrs(rec: &[u8]) -> impl Iterator<Item = &[u8]> + '_ {
    let mut at = le16(rec, 20) as usize;
    std::iter::from_fn(move || {
        let (kind, len) = (le32(rec, at), le32(rec, at + 4) as usize);
        if kind == 0 || kind == u32::MAX || len < 24 {
            return None;
        }
        let a = rec.get(at..at + len)?;
        at += len;
        Some(a)
    })
}

/// What an attribute holds if that is kept right in the entry.
fn value(a: &[u8]) -> &[u8] {
    if a[8] != 0 {
        return &[];
    }
    let (at, n) = (le16(a, 20) as usize, le32(a, 16) as usize);
    a.get(at..at + n).unwrap_or(&[])
}

/// The clusters of an attribute that is kept outside the entry: (first one, how many);
/// no first one where nothing is stored (zeros).
fn clusters(a: &[u8]) -> Vec<(Option<u64>, u64)> {
    let mut out = Vec::new();
    let mut at = le16(a, 32) as usize;
    let mut here = 0i64;
    while let Some(&h) = a.get(at) {
        let (ln, on) = ((h & 15) as usize, (h >> 4) as usize);
        if ln == 0 || ln > 8 || on > 8 {
            break;
        }
        let Some(b) = a.get(at + 1..at + 1 + ln + on) else { break };
        let n = b[..ln].iter().rev().fold(0u64, |v, x| v << 8 | *x as u64);
        if n == 0 || n > 1 << 40 {
            break;
        }
        let start = if on == 0 {
            None
        } else {
            // the distance from the piece before, forwards or back
            let sign = if b[ln + on - 1] & 0x80 != 0 { -1i64 } else { 0 };
            here = here.wrapping_add(b[ln..].iter().rev().fold(sign, |v, x| v << 8 | *x as i64));
            if !(0..1 << 42).contains(&here) {
                break;
            }
            Some(here as u64)
        };
        out.push((start, n));
        at += 1 + ln + on;
    }
    out
}

/// A file's contents as its entry describes them.
#[derive(Clone, Debug, Default)]
struct Stream {
    inline: Option<Box<[u8]>>,
    size: u64,
    /// how much of that was ever written (the rest reads as zeros)
    valid: u64,
    flags: u16,
    /// compressed in blocks of 2^unit clusters
    unit: u16,
    /// (how many clusters of the file come before these, the clusters)
    lists: Vec<(u64, Vec<(Option<u64>, u64)>)>,
}

const COMPRESSED: u16 = 1;
const ENCRYPTED: u16 = 0x4000;

fn stream(rec: &[u8]) -> Option<Stream> {
    let mut s: Option<Stream> = None;
    // (a[9] is the length of a name: only the main contents have none)
    for a in attrs(rec).filter(|a| le32(a, 0) == DATA && a[9] == 0) {
        let st = s.get_or_insert_with(Stream::default);
        if a[8] == 0 {
            let v = value(a);
            st.size = v.len() as u64;
            st.inline = Some(v.into());
        } else {
            let before = le64(a, 16);
            if before == 0 {
                st.size = le64(a, 48);
                st.valid = le64(a, 56);
                st.flags = le16(a, 12);
                st.unit = le16(a, 34);
            }
            st.lists.push((before, clusters(a)));
        }
    }
    s
}

impl Stream {
    /// The pieces on the disk, and whether they are all there.
    fn runs(mut self, cluster: u64) -> (Vec<Run>, bool) {
        self.lists.sort_by_key(|l| l.0);
        let mut runs = Vec::new();
        let mut have = 0;
        for (before, list) in self.lists {
            if before < have {
                continue;
            }
            if before > have {
                break;
            }
            for (at, n) in list {
                push_run(&mut runs, at.map_or(HOLE, |c| c * cluster), n * cluster);
                have += n;
            }
        }
        (runs, have * cluster >= self.size)
    }

    fn place(mut self, cluster: u64) -> (Data, bool) {
        let (size, valid, unit) = (self.size, self.valid, self.unit);
        // (blocks are 64 KB at most; a damaged entry can say anything)
        let packed = self.flags & COMPRESSED != 0 && (1..=8).contains(&unit) && cluster << unit <= 1 << 20;
        if let Some(b) = self.inline.take() {
            return (Data::Inline(b), true);
        }
        let (mut runs, whole) = self.runs(cluster);
        if packed {
            return (Data::Packed(runs.into(), (cluster << unit) as u32), whole);
        }
        cut(&mut runs, size);
        if valid > 0 && valid < size {
            cut(&mut runs, valid);
            push_run(&mut runs, HOLE, size - valid);
        }
        (Data::Runs(runs.into()), whole)
    }
}

// ------------------------------------------------------------------ everything in the table

struct Dir {
    name: Box<str>,
    parent: u64,
    parent_seq: u16,
    seq: u16,
    live: bool,
}

struct File {
    n: u64,
    seq: u16,
    live: bool,
    name: Box<str>,
    parent: u64,
    parent_seq: u16,
    mtime: i64,
    hidden: bool,
    /// some of it is described in other entries
    more: bool,
    data: Option<Stream>,
}

/// What the Recycle Bin remembers about a file: where it came from and when it was deleted.
struct Note {
    folder: Arc<str>,
    name: Box<str>,
    deleted: i64,
}

/// (the bin's folder, the part that `$I…` and `$R…` have in common)
type BinKey = (u64, Box<str>);

/// The entries that matter, collected from the file table or from loose pieces of an old one.
#[derive(Default)]
pub struct Table {
    files: Vec<File>,
    dirs: HashMap<u64, Dir>,
    bins: HashMap<BinKey, Note>,
    extra: HashMap<u64, Vec<(u16, Stream)>>,
}

struct Name<'a> {
    parent: u64,
    parent_seq: u16,
    /// 2 is the short name kept for old programs (HOLIDA~1.JPG)
    kind: u8,
    text: &'a [u8],
}

fn name(v: &[u8]) -> Option<Name<'_>> {
    let text = v.get(66..66 + *v.get(64)? as usize * 2).filter(|t| !t.is_empty())?;
    let parent = le64(v, 0);
    Some(Name { parent: parent & NUMBER, parent_seq: (parent >> 48) as u16, kind: v[65], text })
}

/// The `$I…` file next to each deleted file in the Recycle Bin.
pub fn bin_note(v: &[u8]) -> Option<(String, i64)> {
    let path = match le64(v, 0) {
        1 => v.get(24..)?,
        2 => v.get(28..28 + (le32(v, 24) as usize).min(1 << 15) * 2)?,
        _ => return None,
    };
    let text = utf16(path);
    let text = text.split('\0').next().unwrap_or("");
    (text.len() > 3).then(|| (text.to_string(), filetime(le64(v, 16))))
}

/// `C:\Users\me\a.jpg` -> (`Users\me`, `a.jpg`)
pub fn split_path(path: &str) -> (String, &str) {
    let rest = path.get(3..).filter(|_| path.as_bytes()[1] == b':').unwrap_or(path);
    let (folder, name) = rest.rsplit_once('\\').unwrap_or(("", rest));
    (folder.trim_start_matches('\\').replace('\\', &SEP.to_string()), name)
}

impl Table {
    pub fn len(&self) -> usize {
        self.files.len()
    }

    /// Entry number `n`. `all`: also if it is not deleted. `loose`: it was not found in the
    /// table but lying around: the volume was formatted since, so everything in it is gone.
    pub fn add(&mut self, n: u64, rec: &[u8], all: bool, loose: bool) {
        let flags = le16(rec, 22);
        let live = flags & 1 != 0 && !loose;
        let seq = le16(rec, 16);
        let base = le64(rec, 32);
        if base != 0 {
            // the rest of a file that is in many pieces
            if all || loose || !live {
                if let Some(s) = stream(rec) {
                    self.extra.entry(base & NUMBER).or_default().push(((base >> 48) as u16, s));
                }
            }
            return;
        }
        let mut best: Option<Name> = None;
        let (mut mtime, mut hidden, mut more) = (0, false, false);
        for a in attrs(rec) {
            match le32(a, 0) {
                STANDARD => {
                    let v = value(a);
                    mtime = filetime(le64(v, 8));
                    // hidden and system: Windows' own
                    hidden = le32(v, 32) & 6 == 6;
                }
                LIST => more = true,
                NAME => {
                    if let Some(x) = name(value(a)) {
                        if best.as_ref().is_none_or(|b| b.kind == 2 && x.kind != 2) {
                            best = Some(x);
                        }
                    }
                }
                _ => {}
            }
        }
        let Some(nm) = best else { return };
        let text: Box<str> = utf16(nm.text).into();
        if flags & 2 != 0 {
            self.dirs.insert(n, Dir { name: text, parent: nm.parent, parent_seq: nm.parent_seq, seq, live });
            return;
        }
        let note = text.strip_prefix("$I").map(Box::<str>::from);
        if note.is_none() && live && !all {
            return;
        }
        let data = stream(rec);
        if let Some(key) = note {
            let found = data.as_ref().and_then(|s| s.inline.as_deref()).and_then(bin_note);
            if let Some((path, deleted)) = found {
                let (folder, name) = split_path(&path);
                self.bins.insert((nm.parent, key), Note { folder: folder.into(), name: name.into(), deleted });
                return;
            }
            if live && !all {
                return;
            }
        }
        // (the first entries are the volume's own workings)
        if n < 24 || (data.is_none() && !more) {
            return;
        }
        self.files.push(File { n, seq, live, name: text, parent: nm.parent, parent_seq: nm.parent_seq, mtime, hidden, more, data });
    }

    /// Where the volume of these entries started, and how big its clusters were, if nothing
    /// else says so: try what is usual, and see where the files are what their names say.
    pub fn guess(&self, disk: &dyn Disk, starts: &[u64]) -> Option<(u64, u64)> {
        let files: Vec<(&str, u64)> = self
            .files
            .iter()
            .filter(|f| carve::fits(&f.name, &[]).is_some())
            .filter_map(|f| {
                let list = f.data.as_ref()?.lists.iter().find(|l| l.0 == 0)?;
                Some((&*f.name, list.1.first()?.0?))
            })
            .take(40)
            .collect();
        let mut best = (2, None);
        for cluster in [4096u64, 8192, 16384, 32768, 65536, 2048, 1024, 512] {
            for start in starts {
                let right = files.iter().filter(|(name, c)| carve::fits(name, &disk.bytes(start + c * cluster, 512)) == Some(true)).count();
                if right > best.0 {
                    best = (right, Some((*start, cluster)));
                }
                if right * 2 > files.len() && right > 2 {
                    return best.1;
                }
            }
        }
        best.1
    }

    /// Everything that was collected: names with their folders, and where the contents are.
    /// `used`: the clusters that belong to files that are still there.
    pub fn finish(self, cluster: u64, used: Option<&Used>, how: How, src: u16) -> Vec<Found> {
        let Table { files, dirs, bins, mut extra } = self;
        let mut paths = Paths { dirs: &dirs, bins: &bins, known: HashMap::new() };
        let mut out = Vec::with_capacity(files.len());
        for f in files {
            let mut st = f.data.unwrap_or_default();
            if f.more {
                for (seq, s) in extra.remove(&f.n).unwrap_or_default() {
                    // (the number goes up by one when the entry is freed)
                    if seq != f.seq && (f.live || seq.wrapping_add(1) != f.seq) {
                        continue;
                    }
                    if st.size == 0 {
                        (st.size, st.valid, st.flags, st.unit) = (s.size, s.valid, s.flags, s.unit);
                    }
                    st.lists.extend(s.lists);
                }
            }
            let size = st.size;
            // (more than any drive holds: not a real entry)
            if size == 0 || size > 1 << 50 {
                continue;
            }
            let locked = st.flags & ENCRYPTED != 0;
            let (data, whole) = st.place(cluster);
            let (name, folder, deleted) = match paths.note(f.parent, &f.name) {
                Some(n) => (n.name.clone(), n.folder.clone(), n.deleted),
                None => (f.name, paths.folder(f.parent, f.parent_seq, 0), 0),
            };
            let junk = f.hidden || is_junk(&folder, &name);
            // (a file that is still there owns its clusters: they were not taken from it)
            let chance = if locked { Chance::Gone } else { chance(&data, whole, if f.live { None } else { used }) };
            out.push(Found { name, folder, size, mtime: f.mtime, deleted, src, how, chance, checked: false, junk, dup: false, data });
        }
        out
    }
}

/// Works out folders from the entries of the folders.
struct Paths<'a> {
    dirs: &'a HashMap<u64, Dir>,
    bins: &'a HashMap<BinKey, Note>,
    known: HashMap<(u64, u16), Arc<str>>,
}

impl<'a> Paths<'a> {
    /// What the Recycle Bin says about something it calls `$R…`.
    fn note(&self, parent: u64, name: &str) -> Option<&'a Note> {
        let key: BinKey = (parent, name.strip_prefix("$R")?.into());
        self.bins.get(&key)
    }

    /// The path of a folder ("" is the top, "?" one that is no longer known).
    fn folder(&mut self, n: u64, seq: u16, deep: u32) -> Arc<str> {
        if n == ROOT {
            return "".into();
        }
        if let Some(p) = self.known.get(&(n, seq)) {
            return p.clone();
        }
        let dirs = self.dirs;
        let path: Arc<str> = match dirs.get(&n) {
            // the same folder, not a later one in its place
            Some(d) if deep < 200 && (d.seq == seq || (!d.live && d.seq == seq.wrapping_add(1))) => match self.note(d.parent, &d.name) {
                Some(b) if b.folder.is_empty() => b.name.clone().into(),
                Some(b) => format!("{}{SEP}{}", b.folder, b.name).into(),
                None => {
                    let up = self.folder(d.parent, d.parent_seq, deep + 1);
                    if up.is_empty() {
                        d.name.clone().into()
                    } else {
                        format!("{up}{SEP}{}", d.name).into()
                    }
                }
            },
            _ => "?".into(),
        };
        self.known.insert((n, seq), path.clone());
        path
    }
}

// ------------------------------------------------------------------ tests

/// A tiny NTFS volume, made by hand.
#[cfg(test)]
pub mod sample {
    use super::*;

    pub const CLUSTER: usize = 4096;
    pub const RECORD: usize = 1024;
    pub const CLUSTERS: usize = 256;
    /// where the file table starts
    const TABLE: usize = 4;
    const TABLE_LEN: usize = 16;

    pub struct Volume {
        pub img: Vec<u8>,
        used: Vec<u8>,
    }

    /// 2024-05-12 10:30:00 UTC
    pub const WHEN: i64 = 1_715_509_800;

    pub fn stamp(unix: i64) -> u64 {
        ((unix + 11_644_473_600) * 10_000_000) as u64
    }

    fn attr(kind: u32, value: &[u8]) -> Vec<u8> {
        let mut a = vec![0u8; 24];
        a.extend_from_slice(value);
        a.resize(a.len().div_ceil(8) * 8, 0);
        let len = a.len() as u32;
        a[..4].copy_from_slice(&kind.to_le_bytes());
        a[4..8].copy_from_slice(&len.to_le_bytes());
        a[16..20].copy_from_slice(&(value.len() as u32).to_le_bytes());
        a[20..22].copy_from_slice(&24u16.to_le_bytes());
        a
    }

    /// Contents outside the entry: `runs` are (cluster or None, count).
    pub fn attr_runs(size: u64, before: u64, flags: u16, unit: u16, runs: &[(Option<u64>, u64)]) -> Vec<u8> {
        let mut a = vec![0u8; 64];
        a[..4].copy_from_slice(&DATA.to_le_bytes());
        a[8] = 1;
        a[12..14].copy_from_slice(&flags.to_le_bytes());
        a[16..24].copy_from_slice(&before.to_le_bytes());
        a[32..34].copy_from_slice(&64u16.to_le_bytes());
        a[34..36].copy_from_slice(&unit.to_le_bytes());
        a[48..56].copy_from_slice(&size.to_le_bytes());
        a[56..64].copy_from_slice(&size.to_le_bytes());
        let mut last = 0i64;
        for (at, n) in runs {
            match at {
                Some(c) => {
                    a.push(0x42);
                    a.extend_from_slice(&(*n as u16).to_le_bytes());
                    a.extend_from_slice(&((*c as i64 - last) as i32).to_le_bytes());
                    last = *c as i64;
                }
                None => {
                    a.push(0x02);
                    a.extend_from_slice(&(*n as u16).to_le_bytes());
                }
            }
        }
        a.push(0);
        a.resize(a.len().div_ceil(8) * 8, 0);
        let len = a.len() as u32;
        a[4..8].copy_from_slice(&len.to_le_bytes());
        a
    }

    pub fn attr_name(parent: u64, parent_seq: u16, kind: u8, text: &str) -> Vec<u8> {
        let w: Vec<u16> = text.encode_utf16().collect();
        let mut v = vec![0u8; 66];
        v[..8].copy_from_slice(&(parent | (parent_seq as u64) << 48).to_le_bytes());
        v[64] = w.len() as u8;
        v[65] = kind;
        v.extend(w.iter().flat_map(|c| c.to_le_bytes()));
        attr(NAME, &v)
    }

    pub fn record(n: u64, seq: u16, flags: u16, base: u64, attrs: &[Vec<u8>]) -> Vec<u8> {
        let mut r = vec![0u8; RECORD];
        r[..4].copy_from_slice(b"FILE");
        r[4..6].copy_from_slice(&48u16.to_le_bytes());
        r[6..8].copy_from_slice(&3u16.to_le_bytes());
        r[16..18].copy_from_slice(&seq.to_le_bytes());
        r[20..22].copy_from_slice(&56u16.to_le_bytes());
        r[22..24].copy_from_slice(&flags.to_le_bytes());
        r[32..40].copy_from_slice(&base.to_le_bytes());
        r[44..48].copy_from_slice(&(n as u32).to_le_bytes());
        let mut at = 56;
        let mut dates = vec![0u8; 48];
        dates[8..16].copy_from_slice(&stamp(WHEN).to_le_bytes());
        for a in std::iter::once(&attr(STANDARD, &dates)).chain(attrs) {
            r[at..at + a.len()].copy_from_slice(a);
            at += a.len();
        }
        r[at..at + 4].copy_from_slice(&u32::MAX.to_le_bytes());
        // the last two bytes of each sector are kept in the header
        r[48..50].copy_from_slice(&[7, 0]);
        for i in 1..3 {
            let (e, k) = (i * 512 - 2, 48 + i * 2);
            r.copy_within(e..e + 2, k);
            r[e..e + 2].copy_from_slice(&[7, 0]);
        }
        r
    }

    impl Volume {
        pub fn new() -> Volume {
            let mut v = Volume { img: vec![0u8; CLUSTERS * CLUSTER], used: vec![0u8; CLUSTERS / 8] };
            let b = &mut v.img;
            b[3..11].copy_from_slice(b"NTFS    ");
            b[11..13].copy_from_slice(&512u16.to_le_bytes());
            b[13] = (CLUSTER / 512) as u8;
            b[40..48].copy_from_slice(&((CLUSTERS * CLUSTER / 512 - 1) as u64).to_le_bytes());
            b[48..56].copy_from_slice(&(TABLE as u64).to_le_bytes());
            b[64] = 0xF6;
            b[510..512].copy_from_slice(&[0x55, 0xAA]);
            // the spare copy at the end
            let last = CLUSTERS * CLUSTER - 512;
            b.copy_within(0..512, last);
            v.take(0, 1);
            v.take(TABLE, TABLE_LEN);
            v.take(2, 1);
            let len = (TABLE_LEN * CLUSTER) as u64;
            v.put(0, record(0, 1, 1, 0, &[attr_name(5, 5, 3, "$MFT"), attr_runs(len, 0, 0, 0, &[(Some(TABLE as u64), TABLE_LEN as u64)])]));
            v.put(5, record(5, 5, 3, 0, &[attr_name(5, 5, 3, ".")]));
            v.put(6, record(6, 6, 1, 0, &[attr_name(5, 5, 3, "$Bitmap"), attr_runs((CLUSTERS / 8) as u64, 0, 0, 0, &[(Some(2), 1)])]));
            v
        }

        pub fn put(&mut self, n: usize, rec: Vec<u8>) {
            let at = TABLE * CLUSTER + n * RECORD;
            self.img[at..at + RECORD].copy_from_slice(&rec);
        }

        /// These clusters belong to a file that is still there.
        pub fn take(&mut self, first: usize, n: usize) {
            for c in first..first + n {
                self.used[c / 8] |= 1 << (c % 8);
            }
            self.img[2 * CLUSTER..2 * CLUSTER + self.used.len()].copy_from_slice(&self.used);
        }

        pub fn write(&mut self, cluster: usize, data: &[u8]) {
            self.img[cluster * CLUSTER..cluster * CLUSTER + data.len()].copy_from_slice(data);
        }
    }

    /// A `$I` file of the Recycle Bin (as Windows 10 and later write it).
    pub fn note(path: &str, deleted: i64) -> Vec<u8> {
        let w: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
        let mut v = 2u64.to_le_bytes().to_vec();
        v.extend_from_slice(&1234u64.to_le_bytes());
        v.extend_from_slice(&stamp(deleted).to_le_bytes());
        v.extend_from_slice(&(w.len() as u32).to_le_bytes());
        v.extend(w.iter().flat_map(|c| c.to_le_bytes()));
        attr(DATA, &v)
    }

    pub fn inline(data: &[u8]) -> Vec<u8> {
        attr(DATA, data)
    }
}

#[cfg(test)]
mod tests {
    use super::sample::{attr_name, attr_runs, inline, note, record, Volume as Sample, CLUSTER, WHEN};
    use super::*;

    fn by_name<'a>(v: &'a [Found], name: &str) -> &'a Found {
        v.iter().find(|f| &*f.name == name).unwrap_or_else(|| panic!("{name} is missing: {:?}", v.iter().map(|f| f.name.to_string()).collect::<Vec<_>>()))
    }

    fn open(img: Vec<u8>) -> Volume {
        Volume::open(Arc::new(img)).expect("an NTFS volume")
    }

    fn path(parts: &[&str]) -> String {
        parts.join(&SEP.to_string())
    }

    #[test]
    fn deleted_files_with_their_folders() {
        let mut s = Sample::new();
        let run = |c: u64, n: u64| (Some(c), n);
        s.put(24, record(24, 1, 3, 0, &[attr_name(5, 5, 3, "Users")]));
        s.put(25, record(25, 4, 3, 0, &[attr_name(24, 1, 2, "PICTUR~1"), attr_name(24, 1, 1, "Pictures")]));
        // still there: not listed, and its clusters are taken
        s.put(26, record(26, 1, 1, 0, &[attr_name(25, 4, 3, "keep.jpg"), attr_runs(5000, 0, 0, 0, &[run(40, 2)])]));
        s.take(40, 2);
        // deleted, in two pieces, nothing written over it
        s.put(27, record(27, 2, 0, 0, &[attr_name(25, 4, 3, "صورة العرس.jpg"), attr_runs(12_000, 0, 0, 0, &[run(50, 2), run(45, 1)])]));
        // a deleted folder (its number went up by one) with a small file in it
        s.put(28, record(28, 3, 2, 0, &[attr_name(25, 4, 3, "old")]));
        s.put(29, record(29, 2, 0, 0, &[attr_name(28, 2, 3, "note.txt"), inline(b"hello")]));
        // its folder's entry was taken by another folder since
        s.put(30, record(30, 2, 0, 0, &[attr_name(25, 3, 3, "who.txt"), inline(b"?")]));
        // half of it now belongs to keep.jpg; all of it
        s.put(31, record(31, 2, 0, 0, &[attr_name(5, 5, 3, "half.bin"), attr_runs(16_384, 0, 0, 0, &[run(38, 4)])]));
        s.put(32, record(32, 2, 0, 0, &[attr_name(5, 5, 3, "over.bin"), attr_runs(8192, 0, 0, 0, &[run(40, 2)])]));
        let v = open(s.img);
        assert_eq!((v.cluster, v.record, v.clusters), (4096, 1024, 255));
        let used = v.used().unwrap();
        assert!(used.taken(40) && used.taken(4) && !used.taken(50));

        let t = v.read(false, &Ctl::default());
        let found = t.finish(v.cluster, Some(&used), How::Table, 3);
        assert_eq!(found.len(), 5, "{found:?}");
        let f = by_name(&found, "صورة العرس.jpg");
        assert_eq!((&*f.folder, f.size, f.mtime, f.src, f.chance), (path(&["Users", "Pictures"]).as_str(), 12_000, WHEN, 3, Chance::Good));
        let c = CLUSTER as u64;
        assert_eq!(f.data, Data::Runs(vec![Run { pos: 50 * c, len: 2 * c }, Run { pos: 45 * c, len: 12_000 - 2 * c }].into()));
        let f = by_name(&found, "note.txt");
        assert_eq!((&*f.folder, f.chance, &f.data), (path(&["Users", "Pictures", "old"]).as_str(), Chance::Full, &Data::Inline(b"hello".to_vec().into())));
        assert_eq!(&*by_name(&found, "who.txt").folder, "?");
        assert_eq!(by_name(&found, "half.bin").chance, Chance::Poor);
        assert_eq!(by_name(&found, "over.bin").chance, Chance::Gone);

        // a volume that is lost as a whole: the files that were still there count too
        let all = v.read(true, &Ctl::default()).finish(v.cluster, Some(&used), How::Lost, 0);
        let f = by_name(&all, "keep.jpg");
        assert_eq!((all.len(), f.chance, &*f.folder), (6, Chance::Good, path(&["Users", "Pictures"]).as_str()));
    }

    #[test]
    fn emptied_recycle_bin() {
        let mut s = Sample::new();
        s.put(24, record(24, 1, 3, 0, &[attr_name(5, 5, 3, "$Recycle.Bin")]));
        s.put(25, record(25, 1, 3, 0, &[attr_name(24, 1, 3, "S-1-5-21-1-1001")]));
        s.put(26, record(26, 2, 0, 0, &[attr_name(25, 1, 3, "$IAB12CD.jpg"), note(r"C:\Users\me\Desktop\beach.jpg", WHEN + 60)]));
        s.put(27, record(27, 2, 0, 0, &[attr_name(25, 1, 3, "$RAB12CD.jpg"), inline(b"beach")]));
        // a whole folder
        s.put(28, record(28, 2, 0, 0, &[attr_name(25, 1, 3, "$IXYZ123"), note(r"C:\Trip", WHEN)]));
        s.put(29, record(29, 2, 2, 0, &[attr_name(25, 1, 3, "$RXYZ123")]));
        s.put(30, record(30, 2, 2, 0, &[attr_name(29, 1, 3, "day 1")]));
        s.put(31, record(31, 2, 0, 0, &[attr_name(30, 1, 3, "a.jpg"), inline(b"a")]));
        let v = open(s.img);
        let found = v.read(false, &Ctl::default()).finish(v.cluster, None, How::Table, 0);
        assert_eq!(found.len(), 2, "{found:?}");
        let f = by_name(&found, "beach.jpg");
        assert_eq!((&*f.folder, f.deleted, f.mtime), (path(&["Users", "me", "Desktop"]).as_str(), WHEN + 60, WHEN));
        assert_eq!(&*by_name(&found, "a.jpg").folder, path(&["Trip", "day 1"]));
        // the older kind of note: always 260 characters
        let mut old = 1u64.to_le_bytes().to_vec();
        old.extend_from_slice(&[0; 16]);
        old.extend(r"D:\x.txt".encode_utf16().chain(std::iter::repeat(0)).take(260).flat_map(|c| c.to_le_bytes()));
        assert_eq!(bin_note(&old), Some((r"D:\x.txt".into(), 0)));
        assert_eq!(bin_note(b"\x03\0\0\0\0\0\0\0rest"), None);
    }

    #[test]
    fn pieces_in_other_entries_and_old_entries() {
        let mut s = Sample::new();
        let mut list = vec![0u8; 24];
        list[..4].copy_from_slice(&LIST.to_le_bytes());
        list[4..8].copy_from_slice(&24u32.to_le_bytes());
        s.put(24, record(24, 6, 0, 0, &[list, attr_name(5, 5, 3, "movie.mp4"), attr_runs(3 * 4096, 0, 0, 0, &[(Some(60), 1)])]));
        s.put(25, record(25, 2, 0, 24 | 5 << 48, &[attr_runs(0, 1, 0, 0, &[(Some(70), 2)])]));
        // (belongs to an earlier file that had this entry)
        s.put(26, record(26, 2, 0, 24 | 2 << 48, &[attr_runs(0, 1, 0, 0, &[(Some(80), 2)])]));
        let v = open(s.img.clone());
        let found = v.read(false, &Ctl::default()).finish(v.cluster, None, How::Table, 0);
        let c = CLUSTER as u64;
        assert_eq!(by_name(&found, "movie.mp4").data, Data::Runs(vec![Run { pos: 60 * c, len: c }, Run { pos: 70 * c, len: 2 * c }].into()));

        // an entry of the table from before formatting, found lying around
        let mut t = Table::default();
        let mut d = record(900, 1, 3, 0, &[attr_name(5, 5, 3, "Photos")]);
        let mut f = record(901, 1, 1, 0, &[attr_name(900, 1, 3, "a.jpg"), attr_runs(100, 0, 0, 0, &[(Some(90), 1)])]);
        assert!(fix(&mut d) && fix(&mut f));
        t.add(900, &d, true, true);
        t.add(901, &f, true, true);
        let found = t.finish(4096, None, How::Lost, 0);
        assert_eq!((found.len(), &*found[0].folder, found[0].how), (1, "Photos", How::Lost));
    }

    #[test]
    fn a_map_in_two_entries() {
        let mut s = Sample::new();
        s.take(200, 1);
        // the second half of the list of taken clusters is described in another entry
        let mut list = vec![0u8; 24 + 32];
        list[..4].copy_from_slice(&LIST.to_le_bytes());
        list[4..8].copy_from_slice(&56u32.to_le_bytes());
        list[16..20].copy_from_slice(&32u32.to_le_bytes());
        list[20..22].copy_from_slice(&24u16.to_le_bytes());
        list[24..28].copy_from_slice(&DATA.to_le_bytes());
        list[28..30].copy_from_slice(&32u16.to_le_bytes());
        list[32..40].copy_from_slice(&1u64.to_le_bytes());
        list[40..48].copy_from_slice(&30u64.to_le_bytes());
        let map = |size: u64, before: u64, cluster: u64| attr_runs(size, before, 0, 0, &[(Some(cluster), 1)]);
        s.put(6, record(6, 6, 1, 0, &[list, attr_name(5, 5, 3, "$Bitmap"), map(8192, 0, 2)]));
        s.put(30, record(30, 1, 1, 6 | 6 << 48, &[map(0, 1, 3)]));
        let used = open(s.img.clone()).used().unwrap();
        assert!(used.taken(200) && used.taken(4) && !used.taken(201));
        // without that entry it is not known
        s.put(30, vec![0; 1024]);
        assert!(open(s.img).used().is_none());
    }

    #[test]
    fn nonsense_is_not_a_volume() {
        assert_eq!(boot(&[0u8; 512]), None);
        assert!(Volume::open(Arc::new(vec![0u8; 100])).is_none());
        // the first sector is damaged: the spare copy at the end does
        let mut s = Sample::new();
        s.img[..512].fill(0);
        assert!(Volume::open(Arc::new(s.img)).is_some());
        // the first sector looks right, but there is no file table where it says
        let s = Sample::new();
        let mut img = s.img.clone();
        img[4 * CLUSTER..4 * CLUSTER + 4].copy_from_slice(b"BAAD");
        assert!(Volume::open(Arc::new(img)).is_none());
        // damaged entries are skipped, whatever is in them
        let mut rec = record(24, 1, 0, 0, &[attr_name(5, 5, 3, "x")]);
        rec[510] ^= 1;
        assert!(!fix(&mut rec));
        let mut seed = 1u64;
        for _ in 0..3000 {
            let mut rec = record(24, 1, 0, 0, &[attr_name(5, 5, 3, "name.txt"), attr_runs(9000, 0, 0, 0, &[(Some(9), 3), (None, 2)])]);
            assert!(fix(&mut rec));
            for _ in 0..4 {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                rec[40 + (seed >> 33) as usize % 300] = (seed >> 20) as u8;
            }
            let mut t = Table::default();
            t.add(24, &rec, true, seed % 2 == 0);
            t.finish(4096, None, How::Table, 0);
        }
        // very large clusters are written as a power of two
        let mut b = s.img[..512].to_vec();
        b[13] = 0xF8;
        b[48..56].copy_from_slice(&0u64.to_le_bytes());
        assert_eq!(boot(&b).map(|b| b.cluster), Some(256 * 512));
    }
}
