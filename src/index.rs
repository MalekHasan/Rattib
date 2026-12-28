//! Parallel scanner and the in-memory file index.
//!
//! Layout: directories are stored in DFS pre-order, so every directory's
//! subtree is the contiguous id range `[d, sub_end)`, and the files of that
//! subtree are the contiguous range `[file_start, file_sub_end)`.
//! dirs[0] is a virtual root ("This PC"); its children are the scanned roots,
//! whose names are their full paths.

use crate::util::*;
use rayon::prelude::*;
use std::collections::HashMap;
use std::fs;
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::Mutex;

pub const NONE: u32 = u32::MAX;
pub const F_DELETED: u8 = 1;
pub const F_CLOUD: u8 = 2;
pub const F_DENIED: u8 = 4;

pub struct FileRec {
    pub name: Box<str>,
    pub size: u64,
    pub mtime: i64,
    pub dir: u32,
    pub flags: u8,
}

impl FileRec {
    #[inline]
    pub fn live(&self) -> bool {
        self.flags & F_DELETED == 0
    }
    #[inline]
    pub fn cloud(&self) -> bool {
        self.flags & F_CLOUD != 0
    }
    /// Bytes this file really occupies on the local disk.
    #[inline]
    pub fn disk(&self) -> u64 {
        if self.flags & (F_DELETED | F_CLOUD) != 0 {
            0
        } else {
            self.size
        }
    }
}

pub struct DirRec {
    pub name: Box<str>,
    pub parent: u32,
    pub size: u64,
    pub nfiles: u64,
    pub mtime: i64,
    pub file_start: u32,
    pub file_own_end: u32,
    pub file_sub_end: u32,
    pub sub_end: u32,
    pub flags: u8,
}

impl DirRec {
    #[inline]
    pub fn live(&self) -> bool {
        self.flags & F_DELETED == 0
    }
}

pub struct Index {
    pub dirs: Vec<DirRec>,
    pub files: Vec<FileRec>,
    /// File ids sorted by size, largest first.
    pub by_size: Vec<u32>,
    pub scanned_at: i64,
    pub duration_ms: u64,
    pub errors: u64,
    pub gen: u64,
}

#[derive(Default)]
pub struct Progress {
    pub files: AtomicU64,
    pub dirs: AtomicU64,
    pub bytes: AtomicU64,
    pub errors: AtomicU64,
    pub cancel: AtomicBool,
    pub current: Mutex<String>,
}

// ---------------------------------------------------------------- scanning

struct FileTmp {
    name: String,
    size: u64,
    mtime: i64,
    flags: u8,
}

struct Sub {
    name: String,
    mtime: i64,
    files: Vec<FileTmp>,
    children: Vec<Sub>,
    denied: bool,
}

#[cfg(windows)]
pub fn cloud_flag(md: &fs::Metadata) -> u8 {
    use std::os::windows::fs::MetadataExt;
    const OFFLINE: u32 = 0x1000;
    const RECALL_ON_OPEN: u32 = 0x40000;
    const RECALL_ON_DATA_ACCESS: u32 = 0x400000;
    if md.file_attributes() & (OFFLINE | RECALL_ON_OPEN | RECALL_ON_DATA_ACCESS) != 0 {
        F_CLOUD
    } else {
        0
    }
}

#[cfg(not(windows))]
pub fn cloud_flag(_md: &fs::Metadata) -> u8 {
    0
}

/// Folders that aren't files on this disk: kernel views, other volumes, and
/// (macOS) the second view of the data volume.
#[cfg(not(windows))]
fn skip_dir(p: &Path) -> bool {
    matches!(
        p.to_str(),
        Some("/proc" | "/sys" | "/dev" | "/run" | "/snap" | "/System/Volumes" | "/Volumes" | "/net" | "/private/var/vm" | "/.vol" | "/cores")
    )
}

/// Linux: stay on the disk being scanned. Other disks mounted inside it
/// (/home on its own partition, USB sticks under /media…) are scanned as
/// their own entries, so here they would be counted twice.
#[cfg(target_os = "linux")]
fn other_disk(parent_dev: Option<u64>, md: Option<&fs::Metadata>) -> bool {
    use std::os::unix::fs::MetadataExt;
    matches!((parent_dev, md), (Some(d), Some(m)) if m.dev() != d)
}
#[cfg(not(target_os = "linux"))]
fn other_disk(_parent_dev: Option<u64>, _md: Option<&fs::Metadata>) -> bool {
    false
}

#[cfg(target_os = "linux")]
fn dev_of(p: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    fs::metadata(p).ok().map(|m| m.dev())
}
#[cfg(not(target_os = "linux"))]
fn dev_of(_p: &Path) -> Option<u64> {
    None
}

/// The space a file really takes. Sparse files (disk images, some logs) claim
/// far more than they use.
#[cfg(unix)]
pub fn file_size(m: &fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    let used = m.blocks() * 512;
    if used + (1 << 20) < m.len() {
        used
    } else {
        m.len()
    }
}
#[cfg(not(unix))]
pub fn file_size(m: &fs::Metadata) -> u64 {
    m.len()
}
#[cfg(windows)]
fn skip_dir(_p: &Path) -> bool {
    false
}

fn scan_dir(path: PathBuf, name: String, mtime: i64, p: &Progress) -> Sub {
    let mut sub = Sub { name, mtime, files: Vec::new(), children: Vec::new(), denied: false };
    if p.cancel.load(Relaxed) {
        return sub;
    }
    let rd = match fs::read_dir(&path) {
        Ok(r) => r,
        Err(_) => {
            sub.denied = true;
            p.errors.fetch_add(1, Relaxed);
            return sub;
        }
    };
    let mut subdirs: Vec<(PathBuf, String, i64)> = Vec::new();
    let mut bytes = 0u64;
    let here = dev_of(&path);
    for e in rd {
        let e = match e {
            Ok(e) => e,
            Err(_) => {
                p.errors.fetch_add(1, Relaxed);
                continue;
            }
        };
        let ft = match e.file_type() {
            Ok(t) => t,
            Err(_) => continue,
        };
        // Never follow symlinks / junctions (avoids loops and double counting).
        if ft.is_symlink() {
            continue;
        }
        let md = e.metadata().ok();
        let mt = md.as_ref().and_then(|m| m.modified().ok()).map(to_unix).unwrap_or(0);
        let nm = e.file_name().to_string_lossy().into_owned();
        if ft.is_dir() {
            let pp = e.path();
            if skip_dir(&pp) || other_disk(here, md.as_ref()) {
                continue;
            }
            subdirs.push((pp, nm, mt));
        } else {
            let (size, flags) = match &md {
                Some(m) => (file_size(m), cloud_flag(m)),
                None => (0, 0),
            };
            if flags & F_CLOUD == 0 {
                bytes += size;
            }
            sub.files.push(FileTmp { name: nm, size, mtime: mt, flags });
        }
    }
    p.files.fetch_add(sub.files.len() as u64, Relaxed);
    p.bytes.fetch_add(bytes, Relaxed);
    let nd = p.dirs.fetch_add(1, Relaxed);
    if nd % 256 == 0 {
        if let Ok(mut c) = p.current.try_lock() {
            *c = path.to_string_lossy().into_owned();
        }
    }
    sub.children = subdirs.into_par_iter().map(|(pp, n, m)| scan_dir(pp, n, m, p)).collect();
    sub
}

fn flatten(sub: Sub, parent: u32, dirs: &mut Vec<DirRec>, files: &mut Vec<FileRec>) {
    let id = dirs.len() as u32;
    dirs.push(DirRec {
        name: sub.name.into_boxed_str(),
        parent,
        size: 0,
        nfiles: 0,
        mtime: sub.mtime,
        file_start: files.len() as u32,
        file_own_end: 0,
        file_sub_end: 0,
        sub_end: 0,
        flags: if sub.denied { F_DENIED } else { 0 },
    });
    for f in sub.files {
        files.push(FileRec { name: f.name.into_boxed_str(), size: f.size, mtime: f.mtime, dir: id, flags: f.flags });
    }
    dirs[id as usize].file_own_end = files.len() as u32;
    for c in sub.children {
        flatten(c, id, dirs, files);
    }
    dirs[id as usize].sub_end = dirs.len() as u32;
    dirs[id as usize].file_sub_end = files.len() as u32;
}

/// Scan the given roots in parallel. Must be called on a thread with a big stack.
pub fn scan(roots: &[PathBuf], p: &Progress, gen: u64) -> Index {
    let t0 = std::time::Instant::now();
    let threads = (std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4) * 2).clamp(4, 32);
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(threads)
        .stack_size(32 << 20)
        .build()
        .expect("thread pool");
    let subs: Vec<Sub> = pool.install(|| {
        roots
            .par_iter()
            .map(|r| {
                let mt = fs::metadata(r).ok().and_then(|m| m.modified().ok()).map(to_unix).unwrap_or(0);
                scan_dir(r.clone(), r.to_string_lossy().into_owned(), mt, p)
            })
            .collect()
    });
    let nfiles = p.files.load(Relaxed) as usize;
    let ndirs = p.dirs.load(Relaxed) as usize;
    let mut dirs = Vec::with_capacity(ndirs + 2);
    let mut files = Vec::with_capacity(nfiles + 1);
    dirs.push(DirRec {
        name: "".into(),
        parent: NONE,
        size: 0,
        nfiles: 0,
        mtime: 0,
        file_start: 0,
        file_own_end: 0,
        file_sub_end: 0,
        sub_end: 0,
        flags: 0,
    });
    for s in subs {
        flatten(s, 0, &mut dirs, &mut files);
    }
    dirs[0].sub_end = dirs.len() as u32;
    dirs[0].file_sub_end = files.len() as u32;
    let mut ix = Index {
        dirs,
        files,
        by_size: Vec::new(),
        scanned_at: now_unix(),
        duration_ms: t0.elapsed().as_millis() as u64,
        errors: p.errors.load(Relaxed),
        gen,
    };
    ix.finish();
    ix
}

// ---------------------------------------------------------------- index ops

impl Index {
    fn finish(&mut self) {
        self.recompute(0);
        let mut v: Vec<u32> = (0..self.files.len() as u32).collect();
        let files = &self.files;
        v.par_sort_unstable_by(|a, b| files[*b as usize].size.cmp(&files[*a as usize].size));
        self.by_size = v;
    }

    pub fn total_size(&self) -> u64 {
        self.dirs.first().map(|d| d.size).unwrap_or(0)
    }

    pub fn live_files(&self) -> u64 {
        self.dirs.first().map(|d| d.nfiles).unwrap_or(0)
    }

    /// Recompute sizes / counts of the subtree at `a` and propagate the change upwards.
    pub fn recompute(&mut self, a: u32) {
        let a = a as usize;
        let end = self.dirs[a].sub_end as usize;
        let (old_s, old_n) = (self.dirs[a].size, self.dirs[a].nfiles);
        for d in a..end {
            self.dirs[d].size = 0;
            self.dirs[d].nfiles = 0;
        }
        for d in (a..end).rev() {
            let (fs_, fe) = (self.dirs[d].file_start as usize, self.dirs[d].file_own_end as usize);
            let mut s = 0u64;
            let mut n = 0u64;
            for f in &self.files[fs_..fe] {
                if f.live() {
                    s += f.disk();
                    n += 1;
                }
            }
            self.dirs[d].size += s;
            self.dirs[d].nfiles += n;
            if d != a {
                let p = self.dirs[d].parent as usize;
                let (cs, cn) = (self.dirs[d].size, self.dirs[d].nfiles);
                self.dirs[p].size += cs;
                self.dirs[p].nfiles += cn;
            }
        }
        let (new_s, new_n) = (self.dirs[a].size, self.dirs[a].nfiles);
        let mut p = self.dirs[a].parent;
        while p != NONE {
            let d = &mut self.dirs[p as usize];
            d.size = d.size.wrapping_sub(old_s).wrapping_add(new_s);
            d.nfiles = d.nfiles.wrapping_sub(old_n).wrapping_add(new_n);
            p = d.parent;
        }
    }

    pub fn children(&self, d: u32) -> ChildIter<'_> {
        ChildIter { ix: self, cur: d + 1, end: self.dirs[d as usize].sub_end }
    }

    pub fn roots(&self) -> Vec<u32> {
        if self.dirs.is_empty() {
            return vec![];
        }
        self.children(0).collect()
    }

    pub fn dir_path(&self, d: u32) -> PathBuf {
        let mut parts: Vec<&str> = Vec::new();
        let mut cur = d;
        while cur != 0 && cur != NONE {
            parts.push(&self.dirs[cur as usize].name);
            cur = self.dirs[cur as usize].parent;
        }
        let mut pb = PathBuf::from(parts.pop().unwrap_or(""));
        for part in parts.iter().rev() {
            pb.push(part);
        }
        pb
    }

    pub fn file_path(&self, f: u32) -> PathBuf {
        let fr = &self.files[f as usize];
        self.dir_path(fr.dir).join(&*fr.name)
    }

    pub fn crumbs(&self, d: u32) -> Vec<(u32, String)> {
        let mut v = Vec::new();
        let mut cur = d;
        while cur != NONE {
            v.push((cur, self.dirs[cur as usize].name.to_string()));
            cur = self.dirs[cur as usize].parent;
        }
        v.reverse();
        v
    }

    /// Find the directory id for an absolute path, if it is inside the index.
    pub fn find_dir(&self, path: &Path) -> Option<u32> {
        let ps = path.to_string_lossy().replace('/', "\\");
        for r in self.roots() {
            let rs = self.dirs[r as usize].name.replace('/', "\\");
            let rs_t = rs.trim_end_matches('\\');
            if ps.len() < rs_t.len() || !ps.is_char_boundary(rs_t.len()) {
                continue;
            }
            let (head, rest) = ps.split_at(rs_t.len());
            if !name_eq(head, rs_t) || !(rest.is_empty() || rest.starts_with('\\')) {
                continue;
            }
            let mut cur = r;
            let mut ok = true;
            for comp in rest.split('\\').filter(|c| !c.is_empty()) {
                match self.children(cur).find(|c| self.dirs[*c as usize].live() && name_eq(&self.dirs[*c as usize].name, comp)) {
                    Some(c) => cur = c,
                    None => {
                        ok = false;
                        break;
                    }
                }
            }
            if ok {
                return Some(cur);
            }
        }
        None
    }

    /// Directory or file at an absolute path.
    pub fn find_path(&self, p: &Path) -> Option<Hit> {
        if let Some(d) = self.find_dir(p) {
            return Some((true, d));
        }
        let parent = self.find_dir(p.parent()?)?;
        let name = p.file_name()?.to_string_lossy();
        self.find_file_in(parent, &name).map(|f| (false, f))
    }

    #[cfg_attr(not(windows), allow(dead_code))]
    pub fn find_child_dir(&self, d: u32, name: &str) -> Option<u32> {
        self.children(d).find(|c| self.dirs[*c as usize].live() && name_eq(&self.dirs[*c as usize].name, name))
    }

    pub fn find_file_in(&self, d: u32, name: &str) -> Option<u32> {
        let dr = &self.dirs[d as usize];
        (dr.file_start..dr.file_own_end).find(|f| {
            let fr = &self.files[*f as usize];
            fr.live() && name_eq(&fr.name, name)
        })
    }

    pub fn mark_file_deleted(&mut self, f: u32) {
        let fr = &mut self.files[f as usize];
        if !fr.live() {
            return;
        }
        let s = fr.disk();
        fr.flags |= F_DELETED;
        let mut d = fr.dir;
        while d != NONE {
            let dr = &mut self.dirs[d as usize];
            dr.size = dr.size.saturating_sub(s);
            dr.nfiles = dr.nfiles.saturating_sub(1);
            d = dr.parent;
        }
    }

    pub fn mark_dir_deleted(&mut self, d: u32) {
        let (a, b) = (d as usize, self.dirs[d as usize].sub_end as usize);
        for x in a..b {
            self.dirs[x].flags |= F_DELETED;
        }
        let (fa, fb) = (self.dirs[a].file_start as usize, self.dirs[a].file_sub_end as usize);
        for f in &mut self.files[fa..fb] {
            f.flags |= F_DELETED;
        }
        self.recompute(d);
    }

    /// Re-check which files of a subtree still exist on disk (after a delete / clean).
    pub fn refresh_dir(&mut self, d: u32) {
        if !Path::new(&self.dir_path(d)).exists() {
            self.mark_dir_deleted(d);
            return;
        }
        let (a, b) = (d as usize, self.dirs[d as usize].sub_end as usize);
        let mut paths: HashMap<u32, PathBuf> = HashMap::new();
        for x in a..b {
            if self.dirs[x].live() {
                paths.insert(x as u32, self.dir_path(x as u32));
            }
        }
        for x in (a + 1)..b {
            if self.dirs[x].live() {
                if let Some(p) = paths.get(&(x as u32)) {
                    if fs::symlink_metadata(p).is_err() {
                        let e = self.dirs[x].sub_end as usize;
                        for y in x..e {
                            self.dirs[y].flags |= F_DELETED;
                        }
                        let (fa, fb) = (self.dirs[x].file_start as usize, self.dirs[x].file_sub_end as usize);
                        for f in &mut self.files[fa..fb] {
                            f.flags |= F_DELETED;
                        }
                    }
                }
            }
        }
        let (fa, fb) = (self.dirs[a].file_start as usize, self.dirs[a].file_sub_end as usize);
        for f in fa..fb {
            let fr = &self.files[f];
            if !fr.live() {
                continue;
            }
            if let Some(dp) = paths.get(&fr.dir) {
                if fs::symlink_metadata(dp.join(&*fr.name)).is_err() {
                    self.files[f].flags |= F_DELETED;
                }
            }
        }
        self.recompute(d);
    }

    // ------------------------------------------------------------ persistence

    pub fn save(&self, path: &Path) -> io::Result<()> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let tmp = path.with_extension("tmp");
        {
            let mut w = BufWriter::with_capacity(1 << 20, fs::File::create(&tmp)?);
            w.write_all(b"RATTIB02")?;
            w.write_all(&self.scanned_at.to_le_bytes())?;
            w.write_all(&self.duration_ms.to_le_bytes())?;
            w.write_all(&self.errors.to_le_bytes())?;
            w.write_all(&(self.dirs.len() as u32).to_le_bytes())?;
            w.write_all(&(self.files.len() as u32).to_le_bytes())?;
            for d in &self.dirs {
                w.write_all(&d.parent.to_le_bytes())?;
                w.write_all(&d.mtime.to_le_bytes())?;
                w.write_all(&[d.flags])?;
                w.write_all(&(d.file_own_end - d.file_start).to_le_bytes())?;
                write_str(&mut w, &d.name)?;
            }
            for f in &self.files {
                w.write_all(&f.size.to_le_bytes())?;
                w.write_all(&f.mtime.to_le_bytes())?;
                w.write_all(&[f.flags])?;
                write_str(&mut w, &f.name)?;
            }
            w.flush()?;
        }
        fs::rename(&tmp, path)
    }

    pub fn load(path: &Path, gen: u64) -> io::Result<Index> {
        let mut r = BufReader::with_capacity(1 << 20, fs::File::open(path)?);
        let mut magic = [0u8; 8];
        r.read_exact(&mut magic)?;
        if &magic != b"RATTIB02" {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad index file"));
        }
        let scanned_at = read_i64(&mut r)?;
        let duration_ms = read_u64(&mut r)?;
        let errors = read_u64(&mut r)?;
        let nd = read_u32(&mut r)? as usize;
        let nf = read_u32(&mut r)? as usize;
        let mut dirs = Vec::with_capacity(nd);
        let mut own = Vec::with_capacity(nd);
        for _ in 0..nd {
            let parent = read_u32(&mut r)?;
            let mtime = read_i64(&mut r)?;
            let flags = read_u8(&mut r)?;
            let cnt = read_u32(&mut r)?;
            let name = read_str(&mut r)?;
            if parent != NONE && parent as usize >= dirs.len() {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "bad parent"));
            }
            own.push(cnt);
            dirs.push(DirRec {
                name: name.into_boxed_str(),
                parent,
                size: 0,
                nfiles: 0,
                mtime,
                file_start: 0,
                file_own_end: 0,
                file_sub_end: 0,
                sub_end: 0,
                flags,
            });
        }
        let mut files = Vec::with_capacity(nf);
        let mut fpos = 0u32;
        for (i, d) in dirs.iter_mut().enumerate() {
            d.file_start = fpos;
            fpos += own[i];
            d.file_own_end = fpos;
            d.sub_end = i as u32 + 1;
            d.file_sub_end = fpos;
        }
        if fpos as usize != nf {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "bad counts"));
        }
        for i in (1..nd).rev() {
            let p = dirs[i].parent as usize;
            let (se, fe) = (dirs[i].sub_end, dirs[i].file_sub_end);
            if se > dirs[p].sub_end {
                dirs[p].sub_end = se;
            }
            if fe > dirs[p].file_sub_end {
                dirs[p].file_sub_end = fe;
            }
        }
        let mut di = 0usize;
        for f in 0..nf {
            while di < nd && (dirs[di].file_own_end as usize) <= f {
                di += 1;
            }
            let size = read_u64(&mut r)?;
            let mtime = read_i64(&mut r)?;
            let flags = read_u8(&mut r)?;
            let name = read_str(&mut r)?;
            files.push(FileRec { name: name.into_boxed_str(), size, mtime, dir: di as u32, flags });
        }
        let mut ix = Index { dirs, files, by_size: Vec::new(), scanned_at, duration_ms, errors, gen };
        ix.finish();
        Ok(ix)
    }
}

pub struct ChildIter<'a> {
    ix: &'a Index,
    cur: u32,
    end: u32,
}

impl Iterator for ChildIter<'_> {
    type Item = u32;
    fn next(&mut self) -> Option<u32> {
        if self.cur >= self.end {
            return None;
        }
        let c = self.cur;
        self.cur = self.ix.dirs[c as usize].sub_end;
        Some(c)
    }
}

#[cfg(windows)]
pub fn name_eq(a: &str, b: &str) -> bool {
    a.eq_ignore_ascii_case(b) || ((!a.is_ascii() || !b.is_ascii()) && a.to_lowercase() == b.to_lowercase())
}
#[cfg(not(windows))]
pub fn name_eq(a: &str, b: &str) -> bool {
    a == b
}

fn write_str<W: Write>(w: &mut W, s: &str) -> io::Result<()> {
    let b = s.as_bytes();
    let n = b.len().min(u16::MAX as usize);
    w.write_all(&(n as u16).to_le_bytes())?;
    w.write_all(&b[..n])
}
fn read_str<R: Read>(r: &mut R) -> io::Result<String> {
    let mut l = [0u8; 2];
    r.read_exact(&mut l)?;
    let mut v = vec![0u8; u16::from_le_bytes(l) as usize];
    r.read_exact(&mut v)?;
    Ok(String::from_utf8_lossy(&v).into_owned())
}
fn read_u8<R: Read>(r: &mut R) -> io::Result<u8> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b)?;
    Ok(b[0])
}
fn read_u32<R: Read>(r: &mut R) -> io::Result<u32> {
    let mut b = [0u8; 4];
    r.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b))
}
fn read_u64<R: Read>(r: &mut R) -> io::Result<u64> {
    let mut b = [0u8; 8];
    r.read_exact(&mut b)?;
    Ok(u64::from_le_bytes(b))
}
fn read_i64<R: Read>(r: &mut R) -> io::Result<i64> {
    Ok(read_u64(r)? as i64)
}

// ---------------------------------------------------------------- queries

pub enum Sort {
    Relevance,
    Size,
    Date,
    Name,
}

pub struct SearchOpts {
    pub q: String,
    pub cat: Option<u8>,
    pub folders_only: bool,
    pub min_size: u64,
    pub under: u32,
    pub sort: Sort,
    pub limit: usize,
}

/// (is_dir, id)
pub type Hit = (bool, u32);

enum Matcher {
    All,
    Terms(Vec<String>),
    Glob(Vec<u8>),
}

impl Matcher {
    fn new(q: &str) -> Matcher {
        let n = norm(q.trim());
        if n.is_empty() {
            Matcher::All
        } else if n.contains('*') || n.contains('?') {
            Matcher::Glob(n.into_bytes())
        } else {
            Matcher::Terms(n.split_whitespace().map(|s| s.to_string()).collect())
        }
    }
    fn matches(&self, name: &str, buf: &mut String) -> bool {
        match self {
            Matcher::All => true,
            Matcher::Terms(ts) => {
                if name.is_ascii() {
                    ts.iter().all(|t| contains_ascii_ci(name.as_bytes(), t.as_bytes()))
                } else {
                    norm_into(name, buf);
                    ts.iter().all(|t| buf.contains(t.as_str()))
                }
            }
            Matcher::Glob(g) => {
                norm_into(name, buf);
                glob_match(g, buf.as_bytes())
            }
        }
    }
    /// 0 = exact, 1 = prefix, 2 = contains
    fn rank(&self, name: &str) -> u8 {
        match self {
            Matcher::Terms(ts) if ts.len() == 1 => {
                let n = norm(name);
                let stem = n.rsplit_once('.').map(|(a, _)| a).unwrap_or(&n);
                if n == ts[0] || stem == ts[0] {
                    0
                } else if n.starts_with(ts[0].as_str()) {
                    1
                } else {
                    2
                }
            }
            _ => 2,
        }
    }
}

impl Index {
    pub fn search(&self, o: &SearchOpts) -> (usize, Vec<Hit>) {
        if self.dirs.is_empty() {
            return (0, vec![]);
        }
        let m = Matcher::new(&o.q);
        let under = if (o.under as usize) < self.dirs.len() { o.under } else { 0 };
        let ud = &self.dirs[under as usize];
        let (fa, fb) = (ud.file_start, ud.file_sub_end);
        let (da, db) = (under + 1, ud.sub_end);
        let want_dirs = o.cat.is_none();
        let mut hits: Vec<Hit> = Vec::new();
        if !o.folders_only {
            let fh: Vec<Hit> = (fa..fb)
                .into_par_iter()
                .map_init(String::new, |buf, f| {
                    let fr = &self.files[f as usize];
                    let ok = fr.live()
                        && fr.size >= o.min_size
                        && o.cat.map_or(true, |c| category(&fr.name) == c)
                        && m.matches(&fr.name, buf);
                    if ok {
                        Some((false, f))
                    } else {
                        None
                    }
                })
                .flatten()
                .collect();
            hits = fh;
        }
        if want_dirs && !matches!(m, Matcher::All) {
            let dh: Vec<Hit> = (da..db)
                .into_par_iter()
                .map_init(String::new, |buf, d| {
                    let dr = &self.dirs[d as usize];
                    if dr.live() && dr.parent != 0 && dr.size >= o.min_size && m.matches(&dr.name, buf) {
                        Some((true, d))
                    } else {
                        None
                    }
                })
                .flatten()
                .collect();
            hits.extend(dh);
        }
        let total = hits.len();
        let size_of = |h: &Hit| if h.0 { self.dirs[h.1 as usize].size } else { self.files[h.1 as usize].size };
        let mtime_of = |h: &Hit| if h.0 { self.dirs[h.1 as usize].mtime } else { self.files[h.1 as usize].mtime };
        let name_of = |h: &Hit| -> &str { if h.0 { &self.dirs[h.1 as usize].name } else { &self.files[h.1 as usize].name } };
        match o.sort {
            Sort::Size => hits.par_sort_unstable_by(|a, b| size_of(b).cmp(&size_of(a))),
            Sort::Date => hits.par_sort_unstable_by(|a, b| mtime_of(b).cmp(&mtime_of(a))),
            Sort::Name => hits.par_sort_unstable_by(|a, b| name_of(a).to_lowercase().cmp(&name_of(b).to_lowercase())),
            Sort::Relevance => {
                // Rank only the best candidates to keep huge result sets fast.
                if hits.len() > 20000 {
                    hits.par_sort_unstable_by(|a, b| size_of(b).cmp(&size_of(a)));
                    hits.truncate(20000);
                }
                let mut keyed: Vec<(u8, u8, u64, Hit)> = hits
                    .par_iter()
                    .map(|h| (m.rank(name_of(h)), if h.0 { 0 } else { 1 }, u64::MAX - size_of(h), *h))
                    .collect();
                keyed.par_sort_unstable_by(|a, b| (a.0, a.1, a.2).cmp(&(b.0, b.1, b.2)));
                hits = keyed.into_iter().map(|k| k.3).collect();
            }
        }
        hits.truncate(o.limit);
        (total, hits)
    }

    /// Largest live, local files (optionally filtered).
    pub fn top_files(&self, cat: Option<u8>, under: u32, older_than: Option<i64>, min_size: u64, limit: usize) -> (u64, u64, Vec<u32>) {
        if self.dirs.is_empty() {
            return (0, 0, vec![]);
        }
        let under = if (under as usize) < self.dirs.len() { under } else { 0 };
        let ud = &self.dirs[under as usize];
        let (fa, fb) = (ud.file_start, ud.file_sub_end);
        let mut out = Vec::new();
        let (mut count, mut bytes) = (0u64, 0u64);
        for &f in &self.by_size {
            let fr = &self.files[f as usize];
            if fr.size < min_size {
                break;
            }
            if !fr.live() || fr.cloud() || f < fa || f >= fb {
                continue;
            }
            if let Some(c) = cat {
                if category(&fr.name) != c {
                    continue;
                }
            }
            if let Some(t) = older_than {
                if fr.mtime <= 0 || fr.mtime > t {
                    continue;
                }
            }
            count += 1;
            bytes += fr.size;
            if out.len() < limit {
                out.push(f);
            }
        }
        (count, bytes, out)
    }

    /// Bytes / counts per category plus the heaviest extensions.
    pub fn types(&self) -> ([(u64, u64); 7], Vec<(String, u64, u64)>) {
        let mut cats = [(0u64, 0u64); 7];
        let mut exts: HashMap<Vec<u8>, (u64, u64)> = HashMap::new();
        let mut buf = [0u8; 12];
        for f in &self.files {
            if !f.live() || f.cloud() {
                continue;
            }
            let c = category(&f.name) as usize;
            cats[c].0 += f.size;
            cats[c].1 += 1;
            let n = ext_lower(&f.name, &mut buf);
            let key = if n == 0 { b"-".to_vec() } else { buf[..n].to_vec() };
            let e = exts.entry(key).or_insert((0, 0));
            e.0 += f.size;
            e.1 += 1;
        }
        let mut ev: Vec<(String, u64, u64)> =
            exts.into_iter().map(|(k, v)| (String::from_utf8_lossy(&k).into_owned(), v.0, v.1)).collect();
        ev.sort_by(|a, b| b.1.cmp(&a.1));
        ev.truncate(20);
        (cats, ev)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk(dir: &Path) {
        let _ = fs::remove_dir_all(dir);
        fs::create_dir_all(dir.join("a/b/c")).unwrap();
        fs::create_dir_all(dir.join("photos")).unwrap();
        fs::write(dir.join("a/one.txt"), vec![1u8; 100]).unwrap();
        fs::write(dir.join("a/b/two.bin"), vec![2u8; 1000]).unwrap();
        fs::write(dir.join("a/b/c/three.bin"), vec![3u8; 10]).unwrap();
        fs::write(dir.join("photos/صورة العيد.jpg"), vec![4u8; 500]).unwrap();
        fs::write(dir.join("photos/IMG_001.JPG"), vec![5u8; 50]).unwrap();
    }

    #[test]
    fn scan_and_query() {
        let dir = std::env::temp_dir().join("rattib_test_idx");
        mk(&dir);
        let p = Progress::default();
        let ix = scan(&[dir.clone()], &p, 1);
        assert_eq!(ix.total_size(), 1660);
        assert_eq!(ix.live_files(), 5);
        let r = ix.roots()[0];
        let a = ix.find_dir(&dir.join("a")).unwrap();
        assert_eq!(ix.dirs[a as usize].size, 1110);
        assert_eq!(ix.dir_path(a), dir.join("a"));
        let opts = |q: &str| SearchOpts { q: q.into(), cat: None, folders_only: false, min_size: 0, under: 0, sort: Sort::Relevance, limit: 50 };
        assert_eq!(ix.search(&opts("img")).0, 1);
        assert_eq!(ix.search(&opts("صوره")).0, 1); // ة vs ه
        assert_eq!(ix.search(&opts("*.bin")).0, 2);
        assert_eq!(ix.search(&opts("photos")).1[0], (true, ix.find_dir(&dir.join("photos")).unwrap()));
        let (_, _, top) = ix.top_files(None, 0, None, 0, 2);
        assert_eq!(&*ix.files[top[0] as usize].name, "two.bin");
        // save/load roundtrip
        let f = std::env::temp_dir().join("rattib_test_idx.bin");
        ix.save(&f).unwrap();
        let mut ix2 = Index::load(&f, 2).unwrap();
        assert_eq!(ix2.total_size(), 1660);
        assert_eq!(ix2.dirs.len(), ix.dirs.len());
        for i in 0..ix.dirs.len() {
            assert_eq!(ix.dirs[i].sub_end, ix2.dirs[i].sub_end);
            assert_eq!(ix.dirs[i].file_sub_end, ix2.dirs[i].file_sub_end);
            assert_eq!(ix.dirs[i].size, ix2.dirs[i].size);
        }
        for i in 0..ix.files.len() {
            assert_eq!(ix.files[i].dir, ix2.files[i].dir);
        }
        // delete + refresh
        fs::remove_dir_all(dir.join("a/b")).unwrap();
        ix2.refresh_dir(r);
        assert_eq!(ix2.total_size(), 650);
        assert_eq!(ix2.dirs[a as usize].size, 100);
        let photos = ix2.find_dir(&dir.join("photos")).unwrap();
        let fid = ix2.find_file_in(photos, "IMG_001.JPG").unwrap();
        ix2.mark_file_deleted(fid);
        assert_eq!(ix2.total_size(), 600);
        assert_eq!(ix2.search(&opts("img")).0, 0);
    }
}
