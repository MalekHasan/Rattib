//! Writing the files that were picked somewhere safe, and looking at one beforehand.

use super::disk::Disk;
use super::{le16, look_into, walk_runs, Chance, Data, Found, How, Run, Shared, Step, HOLE};
use crate::platform;
use crate::util::*;
use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, UNIX_EPOCH};

/// How it went.
#[derive(Clone, Debug, Default)]
pub struct Report {
    pub dir: PathBuf,
    pub saved: u64,
    pub bytes: u64,
    /// saved, but something in them could not be read or belongs to another file by now
    pub partly: u64,
    /// there was nothing left in them, so nothing was written
    pub empty: u64,
    /// (name, why)
    pub failed: Vec<(String, String)>,
    pub stopped: bool,
}

// ------------------------------------------------------------------ is that a safe place?

/// Which of the searched drives is this folder on? Saving there could overwrite the very
/// files that are still to be brought back.
pub fn on_searched_drive(st: &Shared, ids: &[u32], dir: &Path) -> Option<String> {
    let g = st.lock().unwrap();
    let mut seen = HashSet::new();
    for i in ids {
        // (what comes out of a file is not in danger)
        let Some(f) = g.found.get(*i as usize).filter(|f| !matches!(f.data, Data::File(_))) else { continue };
        if !seen.insert(f.src) {
            continue;
        }
        let Some(s) = g.sources.get(f.src as usize) else { continue };
        if !s.root.is_empty() && same_drive(dir, Path::new(&s.root)) {
            return Some(s.name.clone());
        }
    }
    None
}

#[cfg(windows)]
fn same_drive(dir: &Path, root: &Path) -> bool {
    use std::path::{Component, Prefix};
    let letter = |p: &Path| {
        // (a folder may be a link to another drive)
        let p = fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        match p.components().next() {
            Some(Component::Prefix(x)) => match x.kind() {
                Prefix::Disk(d) | Prefix::VerbatimDisk(d) => Some(d.to_ascii_uppercase()),
                _ => None,
            },
            _ => None,
        }
    };
    letter(dir).is_some_and(|d| Some(d) == letter(root))
}

#[cfg(unix)]
fn same_drive(dir: &Path, root: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    let dev = |p: &Path| fs::metadata(p).ok().map(|m| m.dev());
    dev(dir).is_some_and(|d| Some(d) == dev(root))
}

// ------------------------------------------------------------------ saving

/// Save these files (of search number `gen`) in `dir`. `folders`: in folders like the ones
/// they were in. Nothing that is there already is written over.
pub fn start(st: &Shared, gen: u64, ids: Vec<u32>, dir: PathBuf, folders: bool) -> Result<(), String> {
    let (ctl, todo) = {
        let mut g = st.lock().unwrap();
        if g.running || g.saving {
            return Err("busy".into());
        }
        // (a new search was started since they were picked: the numbers mean other files now)
        if g.gen != gen {
            return Err("nothing selected".into());
        }
        let todo: Vec<(Found, Arc<dyn Disk>, String)> = ids
            .iter()
            .filter_map(|i| g.found.get(*i as usize))
            .filter_map(|f| g.sources.get(f.src as usize).map(|s| (f.clone(), s.disk.clone(), s.name.clone())))
            .collect();
        if todo.is_empty() {
            return Err("nothing selected".into());
        }
        g.saving = true;
        g.saved = None;
        g.ctl = Default::default();
        (g.ctl.clone(), todo)
    };
    let st = st.clone();
    std::thread::spawn(move || {
        ctl.begin(todo.iter().map(|t| real_size(&t.0)).sum());
        let mut r = Report { dir: dir.clone(), ..Default::default() };
        let mut names = Names::default();
        for (i, (f, disk, on)) in todo.iter().enumerate() {
            if ctl.stopped() {
                break;
            }
            *ctl.step.lock().unwrap() = Step { what: "save", on: f.name.to_string(), n: i + 1, of: todo.len() };
            let before = ctl.done.load(Relaxed);
            let to = if folders { dir.join(folder_for(f, on)) } else { dir.clone() };
            let told = |n| {
                ctl.done.fetch_add(n, Relaxed);
            };
            // (one that is too big is not even begun. The smaller ones behind it may still fit)
            let fits = platform::free_at(&dir).is_none_or(|n| n > real_size(f));
            let done = if fits { save(&**disk, f, &to, &mut names, &ctl.cancel, &told) } else { Err("full".to_string()) };
            match done {
                Ok(Some((bytes, whole))) => {
                    r.saved += 1;
                    r.bytes += bytes;
                    r.partly += (!whole || f.chance == Chance::Poor) as u64;
                }
                Ok(None) => r.empty += 1,
                Err(e) if e == "stopped" => break,
                Err(e) => r.failed.push((f.name.to_string(), e)),
            }
            ctl.done.store(before + real_size(f), Relaxed);
        }
        r.stopped = ctl.stopped();
        let mut g = st.lock().unwrap();
        g.saved = Some(r);
        g.saving = false;
    });
    Ok(())
}

/// How much there is to write. (A damaged entry may claim more than its pieces hold.)
fn real_size(f: &Found) -> u64 {
    match &f.data {
        Data::Runs(r) | Data::Packed(r, _) => f.size.min(r.iter().fold(0, |n, r| r.len.saturating_add(n))),
        Data::Inline(b) => f.size.min(b.len() as u64),
        Data::File(_) => f.size,
    }
}

/// The folder for a file, below the one that was picked: its drive, and the folders it was in.
fn folder_for(f: &Found, on: &str) -> PathBuf {
    let mut p = PathBuf::from(clean_name(on.trim_end_matches([':', '\\', '/']).trim_start_matches('/')));
    if f.how == How::Content {
        // these have no folder: at least the kinds are kept apart
        return p.join(match category(&f.name) {
            CAT_IMAGE => "Pictures",
            CAT_VIDEO => "Videos",
            CAT_AUDIO => "Audio",
            CAT_DOC => "Documents",
            _ => "Other",
        });
    }
    for part in f.folder.split(['\\', '/']).filter(|s| !s.is_empty()) {
        p.push(clean_name(if part == "?" { "Unknown folder" } else { part }));
    }
    p
}

/// A name that every system takes. (What is left of a deleted file's name can hold anything.)
pub fn clean_name(name: &str) -> String {
    let s: String = name.chars().map(|c| if c.is_control() || "<>:\"/\\|?*".contains(c) { '_' } else { c }).collect();
    let mut s = s.trim_end_matches(['.', ' ']).to_string();
    // names that mean a device to Windows, whatever comes behind the dot
    let stem = s.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
    let numbered = stem.len() == 4 && (stem.starts_with("COM") || stem.starts_with("LPT")) && stem.ends_with(|c: char| c.is_ascii_digit());
    if s.is_empty() || matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL") || numbered {
        s.insert(0, '_');
    }
    // very long (Linux and macOS count bytes, and most letters take two): the ending has to stay
    if s.chars().count() > 180 || (cfg!(unix) && s.len() > 240) {
        let ext = s.rsplit_once('.').map(|x| x.1.to_string()).filter(|e| e.chars().count() <= 12);
        s = s.chars().take(160).collect();
        while cfg!(unix) && s.len() > 200 {
            s.pop();
        }
        if let Some(e) = ext {
            s = format!("{s}.{e}");
        }
    }
    s
}

/// How many files of each name there are by now. (Thousands may have the same one.)
type Names = HashMap<PathBuf, u32>;

/// A new file next to whatever is there: "photo.jpg", or "photo (2).jpg".
fn create(dir: &Path, name: &str, names: &mut Names) -> io::Result<(File, PathBuf)> {
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => name.split_at(i),
        _ => (name, ""),
    };
    let n = names.entry(dir.join(name)).or_insert(0);
    loop {
        *n += 1;
        let p = if *n == 1 { dir.join(name) } else { dir.join(format!("{stem} ({n}){ext}")) };
        match OpenOptions::new().write(true).create_new(true).open(&p) {
            Ok(f) => return Ok((f, p)),
            // (there is one already)
            Err(_) if *n < 1_000_000 && fs::symlink_metadata(&p).is_ok() => {}
            Err(e) => return Err(e),
        }
    }
}

/// Save one file: how much was written, and whether that is all of it. None: there was nothing
/// but zeros left where it was, and nothing was written.
fn save(disk: &dyn Disk, f: &Found, dir: &Path, names: &mut Names, stop: &AtomicBool, told: &dyn Fn(u64)) -> Result<Option<(u64, bool)>, String> {
    let why = |e: io::Error| if e.kind() == io::ErrorKind::StorageFull { "full".to_string() } else { e.to_string() };
    fs::create_dir_all(dir).map_err(why)?;
    let name = clean_name(&f.name);
    let (mut out, path) = create(dir, &name, names).map_err(why)?;
    let r = pour(disk, f, &mut out, &mut |n| {
        told(n);
        !stop.load(Relaxed)
    });
    match r {
        Ok(p) if p.something => {
            if let Some(t) = UNIX_EPOCH.checked_add(Duration::from_secs(f.mtime.max(0) as u64)).filter(|_| f.mtime > 0) {
                let _ = out.set_modified(t);
            }
            Ok(Some((p.len, p.bad == 0 && p.len == f.size)))
        }
        other => {
            // half a file, or an empty shell, helps nobody
            drop(out);
            if fs::remove_file(&path).is_ok() {
                // (its name is free again)
                names.entry(dir.join(name)).and_modify(|n| *n -= 1);
            }
            match other {
                Ok(_) => Ok(None),
                Err(e) if e.kind() == io::ErrorKind::Interrupted => Err("stopped".into()),
                Err(e) => Err(why(e)),
            }
        }
    }
}

struct Poured {
    /// bytes written
    len: u64,
    /// bytes that could not be read
    bad: u64,
    /// was there anything but zeros?
    something: bool,
}

/// Read a file piece by piece into `out`. `go_on` hears how much each piece was, and says
/// whether to carry on.
fn pour(disk: &dyn Disk, f: &Found, out: &mut dyn Write, go_on: &mut dyn FnMut(u64) -> bool) -> io::Result<Poured> {
    let size = real_size(f);
    let mut p = Poured { len: 0, bad: 0, something: f.size == 0 };
    let mut put = |b: &[u8], something: &mut bool| -> io::Result<()> {
        *something |= b.iter().any(|x| *x != 0);
        out.write_all(b)?;
        if go_on(b.len() as u64) {
            Ok(())
        } else {
            Err(io::ErrorKind::Interrupted.into())
        }
    };
    let careful = |at: u64, b: &mut [u8]| disk.read_careful(at, b);
    match &f.data {
        Data::Inline(b) => {
            put(&b[..size as usize], &mut p.something)?;
            p.len = size;
        }
        Data::Runs(runs) => {
            let mut buf = vec![0u8; 1 << 20];
            while p.len < size {
                let n = (size - p.len).min(buf.len() as u64) as usize;
                p.bad += walk_runs(runs, p.len, &mut buf[..n], careful);
                put(&buf[..n], &mut p.something)?;
                p.len += n as u64;
            }
        }
        Data::Packed(runs, unit) => {
            let unit = *unit as u64;
            while p.len < size {
                // a block that is stored whole is not compressed; one with a gap behind it is
                let block = slice(runs, p.len, unit);
                let stored: u64 = block.iter().filter(|r| r.pos != HOLE).map(|r| r.len).sum();
                let mut plain = vec![0u8; unit as usize];
                if stored >= unit {
                    p.bad += walk_runs(&block, 0, &mut plain, careful);
                } else if stored > 0 {
                    let kept: Vec<Run> = block.into_iter().filter(|r| r.pos != HOLE).collect();
                    let mut packed = vec![0u8; stored as usize];
                    p.bad += walk_runs(&kept, 0, &mut packed, careful);
                    unpack(&packed, &mut plain);
                }
                let n = (size - p.len).min(unit) as usize;
                put(&plain[..n], &mut p.something)?;
                p.len += n as u64;
            }
        }
        Data::File(path) => {
            let mut from = File::open(path)?;
            let mut buf = vec![0u8; 1 << 20];
            loop {
                let n = from.read(&mut buf)?;
                if n == 0 {
                    break;
                }
                put(&buf[..n], &mut p.something)?;
                p.len += n as u64;
            }
            // (an ordinary file is what it is, even if that is zeros)
            p.something = true;
        }
    }
    Ok(p)
}

/// The pieces that make up `len` bytes from `at` on.
fn slice(runs: &[Run], at: u64, len: u64) -> Vec<Run> {
    let mut out = Vec::new();
    let mut start = 0;
    for r in runs {
        let (from, to) = (at.max(start), (at + len).min(start + r.len));
        if from < to {
            out.push(Run { pos: if r.pos == HOLE { HOLE } else { r.pos + (from - start) }, len: to - from });
        }
        start += r.len;
    }
    out
}

/// Undo NTFS' compression (LZNT1): blocks of 4 KB, each made of single bytes and of
/// "the same as so many bytes back". Damaged data simply ends early.
fn unpack(src: &[u8], out: &mut [u8]) {
    let (mut i, mut block) = (0, 0);
    while i + 2 <= src.len() && block < out.len() {
        let head = le16(src, i) as usize;
        if head == 0 {
            break;
        }
        i += 2;
        let end = (i + (head & 0xFFF) + 1).min(src.len());
        let full = (block + 4096).min(out.len());
        if head & 0x8000 == 0 {
            let n = (end - i).min(full - block);
            out[block..block + n].copy_from_slice(&src[i..i + n]);
        } else {
            let mut o = block;
            'block: while i < end {
                let flags = src[i];
                i += 1;
                for bit in 0..8 {
                    if i >= end || o >= full {
                        break 'block;
                    }
                    if flags >> bit & 1 == 0 {
                        out[o] = src[i];
                        o += 1;
                        i += 1;
                        continue;
                    }
                    let (pair, done) = (le16(src, i) as usize, o - block);
                    i += 2;
                    // the further into the block, the more bits say how far back
                    let mut low = 12;
                    while low > 4 && done > 1 << (16 - low) {
                        low -= 1;
                    }
                    let (back, n) = ((pair >> low) + 1, (pair & ((1 << low) - 1)) + 3);
                    if back > done {
                        break 'block;
                    }
                    for _ in 0..n.min(full - o) {
                        out[o] = out[o - back];
                        o += 1;
                    }
                }
            }
        }
        i = end;
        block += 4096;
    }
}

// ------------------------------------------------------------------ looking at one

pub enum Look {
    /// red, green, blue and see-through for each point; and how big the picture really is
    Picture { rgba: Vec<u8>, w: u32, h: u32, real: (usize, usize) },
    Text(String),
    /// this kind cannot be shown here
    None,
}

/// Bigger files are not read just for a look.
const MOST: u64 = 64 << 20;

/// What is in a file (made to fit `max` points if it is a picture), and what can be expected
/// of it now that it was looked into.
pub fn preview(st: &Shared, gen: u64, id: u32, max: usize) -> Option<(Look, Chance)> {
    let (mut f, disk) = {
        let g = st.lock().unwrap();
        let f = g.found.get(id as usize).filter(|_| g.gen == gen)?;
        (f.clone(), g.sources.get(f.src as usize)?.disk.clone())
    };
    if !f.checked {
        look_into(&*disk, &mut f);
        let mut g = st.lock().unwrap();
        if g.gen == gen {
            if let Some(x) = g.found.get_mut(id as usize) {
                (x.checked, x.chance) = (true, f.chance);
            }
        }
    }
    let ext = f.name.rsplit_once('.').map_or(String::new(), |x| x.1.to_ascii_lowercase());
    let text = matches!(ext.as_str(), "txt" | "csv" | "md" | "json" | "xml" | "html" | "htm" | "css" | "js" | "ts" | "py" | "c" | "cpp" | "h" | "cs" | "java" | "rs" | "sql" | "ini" | "log" | "srt" | "yml" | "yaml" | "ps1" | "sh" | "bat");
    let picture = matches!(ext.as_str(), "jpg" | "jpeg" | "jfif" | "png");
    if f.chance == Chance::Gone || !(text || picture) || (picture && f.size > MOST) {
        return Some((Look::None, f.chance));
    }
    let mut data = Vec::new();
    let mut left = if text { 8192 } else { MOST };
    let _ = pour(&*disk, &f, &mut data, &mut |n| {
        left = left.saturating_sub(n);
        left > 0
    });
    let look = if text {
        data.truncate(8192);
        as_text(&data).map_or(Look::None, Look::Text)
    } else {
        let shown = if data.starts_with(b"\x89PNG") { png(&data) } else { jpeg(&data) };
        shown.map_or(Look::None, |(rgba, w, h)| smaller(&rgba, w, h, max))
    };
    Some((look, f.chance))
}

/// (red, green, blue, see-through) for each point, width, height
type Points = (Vec<u8>, usize, usize);

fn jpeg(data: &[u8]) -> Option<Points> {
    use zune_jpeg::zune_core::{colorspace::ColorSpace, options::DecoderOptions};
    let opts = DecoderOptions::default().jpeg_set_out_colorspace(ColorSpace::RGBA);
    let mut d = zune_jpeg::JpegDecoder::new_with_options(io::Cursor::new(data), opts);
    // (a damaged one may claim any size; phones make up to 108 million points)
    d.decode_headers().ok()?;
    let (w, h) = d.dimensions()?;
    if w * h > 120_000_000 {
        return None;
    }
    let px = d.decode().ok()?;
    (px.len() >= w * h * 4).then_some((px, w, h))
}

fn png(data: &[u8]) -> Option<Points> {
    let mut d = png::Decoder::new_with_limits(data, png::Limits { bytes: 256 << 20 });
    d.set_transformations(png::Transformations::normalize_to_color8());
    let mut r = d.read_info().ok()?;
    let size = r.output_buffer_size();
    if size > 256 << 20 {
        return None;
    }
    let mut b = vec![0u8; size];
    let i = r.next_frame(&mut b).ok()?;
    let b = &b[..i.buffer_size()];
    let rgba = match i.color_type {
        png::ColorType::Rgba => b.to_vec(),
        png::ColorType::Rgb => b.chunks_exact(3).flat_map(|p| [p[0], p[1], p[2], 255]).collect(),
        png::ColorType::GrayscaleAlpha => b.chunks_exact(2).flat_map(|p| [p[0], p[0], p[0], p[1]]).collect(),
        png::ColorType::Grayscale => b.iter().flat_map(|p| [*p, *p, *p, 255]).collect(),
        png::ColorType::Indexed => return None,
    };
    Some((rgba, i.width as usize, i.height as usize))
}

/// Fit a picture into `max` × `max` points, each the average of those it stands for.
fn smaller(rgba: &[u8], w: usize, h: usize, max: usize) -> Look {
    if w == 0 || h == 0 || rgba.len() < w * h * 4 {
        return Look::None;
    }
    let real = (w, h);
    if w <= max && h <= max {
        return Look::Picture { rgba: rgba[..w * h * 4].to_vec(), w: w as u32, h: h as u32, real };
    }
    let (nw, nh) = if w >= h { (max, (h * max / w).max(1)) } else { ((w * max / h).max(1), max) };
    let mut out = Vec::with_capacity(nw * nh * 4);
    for y in 0..nh {
        let (y0, y1) = (y * h / nh, ((y + 1) * h / nh).max(y * h / nh + 1));
        for x in 0..nw {
            let (x0, x1) = (x * w / nw, ((x + 1) * w / nw).max(x * w / nw + 1));
            // (a few points of each square are enough to look right, and much faster)
            let (sy, sx) = (((y1 - y0) / 4).max(1), ((x1 - x0) / 4).max(1));
            let (mut sum, mut n) = ([0u32; 4], 0);
            for yy in (y0..y1).step_by(sy) {
                for xx in (x0..x1).step_by(sx) {
                    let o = (yy * w + xx) * 4;
                    for (s, p) in sum.iter_mut().zip(&rgba[o..o + 4]) {
                        *s += *p as u32;
                    }
                    n += 1;
                }
            }
            out.extend(sum.iter().map(|s| (s / n) as u8));
        }
    }
    Look::Picture { rgba: out, w: nw as u32, h: nh as u32, real }
}

/// The beginning of a text file, if that is what it is.
fn as_text(b: &[u8]) -> Option<String> {
    let s = if b.starts_with(&[0xFF, 0xFE]) {
        super::utf16(&b[2..])
    } else {
        let b = b.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(b);
        match std::str::from_utf8(b) {
            Ok(s) => s.to_string(),
            // (cut off in the middle of a letter)
            Err(e) if e.valid_up_to() + 4 > b.len() => String::from_utf8_lossy(&b[..e.valid_up_to()]).into_owned(),
            Err(_) => return None,
        }
    };
    let odd = s.chars().filter(|c| c.is_control() && !c.is_whitespace()).count();
    if s.trim().is_empty() || odd * 50 > s.len() {
        return None;
    }
    Some(s.chars().take(1500).collect())
}

#[cfg(test)]
mod tests {
    use super::super::{Source, State};
    use super::*;
    use std::sync::Mutex;
    use std::time::Instant;

    fn file(name: &str, folder: &str, size: u64, data: Data) -> Found {
        Found {
            name: name.into(),
            folder: folder.into(),
            size,
            mtime: 1_700_000_000,
            deleted: 0,
            src: 0,
            how: How::Table,
            chance: Chance::Good,
            checked: false,
            junk: false,
            dup: false,
            data,
        }
    }

    fn state(disk: Vec<u8>, found: Vec<Found>) -> Shared {
        Arc::new(Mutex::new(State { gen: 1, sources: vec![Source { name: "C:".into(), root: String::new(), disk: Arc::new(disk) }], found, ..Default::default() }))
    }

    fn runs(r: &[(u64, u64)]) -> Data {
        Data::Runs(r.iter().map(|(pos, len)| Run { pos: *pos, len: *len }).collect())
    }

    fn done(st: &Shared) -> Report {
        let t0 = Instant::now();
        loop {
            if let Some(r) = st.lock().unwrap().saved.clone() {
                return r;
            }
            assert!(t0.elapsed() < Duration::from_secs(60));
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    #[test]
    fn brings_files_back() {
        let dir = std::env::temp_dir().join(format!("rattib_save_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let disk: Vec<u8> = (0..3_000_000u32).map(|i| if i < 1_000_000 { (i % 251) as u8 + 1 } else { 0 }).collect();
        let ordinary = dir.join("in the bin.txt");
        fs::create_dir_all(&dir).unwrap();
        fs::write(&ordinary, "still here").unwrap();
        let mut content = file("IMG_00001.jpg", "", 100, runs(&[(5, 100)]));
        content.how = How::Content;
        let st = state(
            disk.clone(),
            vec![
                file("two parts.bin", "Users/me\\Pictures", 1_000_500 - 400, runs(&[(500, 999_000), (0, 1000), (HOLE, 100)])),
                file("a.txt", "Users/me/Pictures", 5, Data::Inline(b"hello"[..].to_vec().into())),
                file("a.txt", "Users/me/Pictures", 6, Data::Inline(b"hello2"[..].to_vec().into())),
                file("wiped.jpg", "", 500_000, runs(&[(2_000_000, 500_000)])),
                content,
                file("bad:name?.txt", "?/sub", 3, Data::Inline(b"abc"[..].to_vec().into())),
                file("bin.txt", "x", 10, Data::File(ordinary)),
            ],
        );
        start(&st, 1, (0..7).collect(), dir.join("out"), true).unwrap();
        let r = done(&st);
        assert_eq!((r.saved, r.empty, r.partly, r.failed.len(), r.stopped), (6, 1, 0, 0, false), "{r:?}");
        assert_eq!(r.bytes, 1_000_100 + 5 + 6 + 100 + 3 + 10);
        let c = dir.join("out").join("C");
        let got = fs::read(c.join("Users").join("me").join("Pictures").join("two parts.bin")).unwrap();
        assert_eq!(got.len(), 1_000_100);
        assert!(got[..999_000] == disk[500..999_500] && got[999_000..1_000_000] == disk[..1000] && got[1_000_000..].iter().all(|b| *b == 0));
        let pics = c.join("Users").join("me").join("Pictures");
        assert_eq!((fs::read(pics.join("a.txt")).unwrap(), fs::read(pics.join("a (2).txt")).unwrap()), (b"hello".to_vec(), b"hello2".to_vec()));
        let when = fs::metadata(pics.join("a.txt")).unwrap().modified().unwrap();
        assert_eq!(to_unix(when), 1_700_000_000);
        assert_eq!(fs::read(c.join("Pictures").join("IMG_00001.jpg")).unwrap(), disk[5..105]);
        assert_eq!(fs::read(c.join("Unknown folder").join("sub").join("bad_name_.txt")).unwrap(), b"abc");
        assert_eq!(fs::read(c.join("x").join("bin.txt")).unwrap(), b"still here");
        assert!(!c.join("wiped.jpg").exists());

        // all in one folder, and nothing is written over
        start(&st, 1, vec![1, 2], dir.join("flat"), false).unwrap();
        done(&st);
        start(&st, 1, vec![1], dir.join("flat"), false).unwrap();
        done(&st);
        let mut names: Vec<_> = fs::read_dir(dir.join("flat")).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        assert_eq!(names, ["a (2).txt", "a (3).txt", "a.txt"]);
        assert_eq!(start(&st, 1, vec![99], dir.clone(), false), Err("nothing selected".into()));
        // (these numbers are from an earlier search)
        assert_eq!(start(&st, 0, vec![1], dir.clone(), false), Err("nothing selected".into()));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn entries_that_claim_too_much() {
        let dir = std::env::temp_dir().join(format!("rattib_claims_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let mut late = file("late.bin", "", 4, runs(&[(0, 4)]));
        late.mtime = i64::MAX;
        let st = state(
            vec![7u8; 1000],
            vec![
                // far more than its pieces hold, more than any drive has room for, and a date that cannot be
                file("short.bin", "", 1 << 45, runs(&[(10, 300)])),
                file("huge.bin", "", 1 << 49, runs(&[(0, 100), (HOLE, 1 << 49)])),
                late,
                // nothing is left of the first of these, so the second one gets the name
                file("same.bin", "", 100, runs(&[(5000, 100)])),
                file("same.bin", "", 100, runs(&[(0, 100)])),
            ],
        );
        start(&st, 1, (0..5).collect(), dir.clone(), false).unwrap();
        let r = done(&st);
        assert_eq!((r.saved, r.empty, r.partly, r.bytes), (3, 1, 1, 300 + 4 + 100), "{r:?}");
        assert_eq!(r.failed, [("huge.bin".to_string(), "full".to_string())]);
        let mut names: Vec<_> = fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        names.sort();
        assert_eq!(names, ["late.bin", "same.bin", "short.bin"]);
        assert_eq!(fs::read(dir.join("short.bin")).unwrap(), [7; 300]);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn names_that_every_system_takes() {
        for (from, to) in [("a.txt", "a.txt"), ("a<b>:c.txt", "a_b__c.txt"), ("con.txt", "_con.txt"), ("COM1", "_COM1"), ("common.txt", "common.txt"), ("end. .", "end"), ("..", "_"), ("صورة?.jpg", "صورة_.jpg"), ("a\0b", "a_b")] {
            assert_eq!(clean_name(from), to);
        }
        let long = clean_name(&format!("{}.docx", "ا".repeat(300)));
        assert!(long.ends_with(".docx") && long.chars().count() < 180);
    }

    #[test]
    fn knows_the_drive_it_must_not_write_to() {
        let here = std::env::temp_dir();
        let st = state(vec![], vec![file("a", "", 1, runs(&[(0, 1)])), file("b", "", 1, Data::File(here.join("b")))]);
        // (not in use anywhere: safe)
        assert_eq!(on_searched_drive(&st, &[0], &here), None);
        st.lock().unwrap().sources[0].root = here.to_string_lossy().into_owned();
        assert_eq!(on_searched_drive(&st, &[0, 1], &here), Some("C:".into()));
        // (what is copied out of a file is not in danger)
        assert_eq!(on_searched_drive(&st, &[1], &here), None);
    }

    #[test]
    fn compressed_by_ntfs() {
        // the example of Microsoft's own description of the format (MS-XCA, LZNT1)
        let packed = [
            0x38, 0xb0, 0x88, 0x46, 0x23, 0x20, 0x00, 0x20, 0x47, 0x20, 0x41, 0x00, 0x10, 0xa2, 0x47, 0x01, 0xa0, 0x45, 0x20, 0x44, 0x00, 0x08, 0x45, 0x01, 0x50, 0x79, 0x00, 0xc0, 0x45, 0x20,
            0x05, 0x24, 0x13, 0x88, 0x05, 0xb4, 0x02, 0x4a, 0x44, 0xef, 0x03, 0x58, 0x02, 0x8c, 0x09, 0x16, 0x01, 0x48, 0x45, 0x00, 0xbe, 0x00, 0x9e, 0x00, 0x04, 0x01, 0x18, 0x90, 0x00,
        ];
        let plain = b"F# F# G A A G F# E D D E F# F# E E F# F# G A A G F# E D D E F# E D D E E F# D E F# G F# D E F# G F# E D E A F# F# G A A G F# E D D E F# E D D\0";
        let mut out = vec![0u8; plain.len()];
        unpack(&packed, &mut out);
        assert_eq!(String::from_utf8_lossy(&out), String::from_utf8_lossy(plain));

        // a file of three blocks: packed (with the gap that saved space), stored as it is, empty
        let unit = 65_536u64;
        let mut disk = vec![0u8; 200_000];
        disk[4096..4096 + packed.len()].copy_from_slice(&packed);
        disk[100_000..100_000 + unit as usize].fill(7);
        let data = Data::Packed(vec![Run { pos: 4096, len: 4096 }, Run { pos: HOLE, len: unit - 4096 }, Run { pos: 100_000, len: unit }, Run { pos: HOLE, len: unit }].into(), unit as u32);
        let f = file("x", "", 2 * unit + 10, data);
        let mut out = Vec::new();
        let p = pour(&disk, &f, &mut out, &mut |_| true).unwrap();
        assert_eq!((out.len() as u64, p.bad, p.something), (2 * unit + 10, 0, true));
        assert!(&out[..plain.len()] == plain && out[plain.len()..unit as usize].iter().all(|b| *b == 0));
        assert!(out[unit as usize..2 * unit as usize].iter().all(|b| *b == 7) && out[2 * unit as usize..].iter().all(|b| *b == 0));
        // damaged: whatever comes out, nothing falls over
        let mut seed = 9u64;
        for _ in 0..2000 {
            let mut bad = packed.to_vec();
            for _ in 0..3 {
                seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                bad[(seed >> 33) as usize % packed.len()] = (seed >> 20) as u8;
            }
            unpack(&bad, &mut vec![0u8; 5000]);
        }
    }

    #[test]
    fn a_look_before_saving() {
        // a picture of two colours, 40 × 20
        let mut png_ = Vec::new();
        {
            let mut e = png::Encoder::new(&mut png_, 40, 20);
            e.set_color(png::ColorType::Rgb);
            let px: Vec<u8> = (0..40 * 20).flat_map(|i| if i % 40 < 20 { [200, 0, 0] } else { [0, 0, 100] }).collect();
            e.write_header().unwrap().write_image_data(&px).unwrap();
        }
        let n = png_.len() as u64;
        let mut disk = png_;
        disk.extend_from_slice("مرحبا\nhello".as_bytes());
        let t = disk.len() as u64 - n;
        disk.extend_from_slice(&[0; 5000]);
        let st = state(disk, vec![file("a.png", "", n, runs(&[(0, n)])), file("a.txt", "", t, runs(&[(n, t)])), file("b.png", "", 4000, runs(&[(n + t, 4000)])), file("c.docx", "", n, runs(&[(0, n)]))]);
        let Some((Look::Picture { rgba, w, h, real }, chance)) = preview(&st, 1, 0, 10) else { panic!("a picture") };
        assert_eq!((w, h, real, chance), (10, 5, (40, 20), Chance::Full));
        assert_eq!((&rgba[..4], &rgba[rgba.len() - 4..]), (&[200, 0, 0, 255][..], &[0, 0, 100, 255][..]));
        let Some((Look::Text(s), _)) = preview(&st, 1, 1, 10) else { panic!("text") };
        assert_eq!(s, "مرحبا\nhello");
        // wiped; not what its name says; and an answer to an older search
        assert!(matches!(preview(&st, 1, 2, 10), Some((Look::None, Chance::Gone))));
        assert!(matches!(preview(&st, 1, 3, 10), Some((Look::None, Chance::Poor))));
        assert_eq!(st.lock().unwrap().found[2].chance, Chance::Gone);
        assert!(preview(&st, 7, 0, 10).is_none());
        assert_eq!(as_text(&[0xFF, 0xFE, b'h', 0, b'i', 0]), Some("hi".into()));
        assert_eq!(as_text(&[1, 2, 3, 4, 5, 6]), None);
        assert!(as_text("أ".repeat(3).as_bytes().split_last().unwrap().1).is_some_and(|s| s == "أأ"));
    }
}
