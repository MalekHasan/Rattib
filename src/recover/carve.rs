//! Recognising files by what is in them.
//!
//! Most kinds of file start with bytes of their own, and say inside how long their parts
//! are. `spot` looks for such a start; the function it answers with then follows the file
//! from part to part to its end. That works without any list of names, so it finds files
//! after a drive was formatted, or when its lists are damaged.

use super::deep::Space;
use super::{be16, be32, be64, filetime, le16, le32, le64, unix_time, Chance};

/// A file that was recognised.
#[derive(Clone, Debug, PartialEq)]
pub struct Hit {
    pub len: u64,
    pub ext: &'static str,
    /// Full: followed from start to end. Good: it starts well, but where it ends is only what
    /// it says itself, or a guess. Poor: something else is in the middle of it.
    pub chance: Chance,
    /// when it was made, if it says so (else 0)
    pub time: i64,
    /// its end was seen, so no other file starts before that
    pub sure: bool,
}

pub type Measure = fn(&mut Peek) -> Option<Hit>;

/// Longer than this is not believed of a file whose end has to be looked for.
const FAR: u64 = 512 << 20;

fn hit(len: u64, ext: &'static str, chance: Chance) -> Option<Hit> {
    Some(Hit { len, ext, chance, time: 0, sure: chance == Chance::Full })
}

// ------------------------------------------------------------------ reading ahead

/// What follows a possible start of a file, read as it is asked for.
pub struct Peek<'a> {
    space: &'a Space,
    start: u64,
    /// the part that was read last, and where it is (counted from the start of the space)
    win: Vec<u8>,
    at: u64,
}

impl<'a> Peek<'a> {
    pub fn new(space: &'a Space) -> Peek<'a> {
        Peek { space, start: 0, win: Vec::new(), at: 0 }
    }

    /// Look at the file that starts here.
    pub fn from(&mut self, start: u64) -> &mut Self {
        self.start = start;
        self
    }

    /// How much there is from the start of the file to the end of the space.
    pub fn left(&self) -> u64 {
        self.space.len() - self.start
    }

    /// Up to `n` bytes at `off` (fewer where the space ends).
    pub fn get(&mut self, off: u64, n: usize) -> &[u8] {
        let from = self.start.saturating_add(off).min(self.space.len());
        let n = (self.space.len() - from).min(n as u64) as usize;
        if from < self.at || from + n as u64 > self.at + self.win.len() as u64 {
            let len = (self.space.len() - from).min(n.max(32 << 10) as u64) as usize;
            self.win.resize(len, 0);
            self.space.read(from, &mut self.win);
            self.at = from;
        }
        let i = (from - self.at) as usize;
        &self.win[i..i + n]
    }

    fn byte(&mut self, off: u64) -> Option<u8> {
        self.get(off, 1).first().copied()
    }

    /// The position of `what` from `off` on, not further than `far`.
    fn find(&mut self, what: &[u8], off: u64, far: u64) -> Option<u64> {
        let mut at = off;
        while at < off.saturating_add(far) {
            let b = self.get(at, 128 << 10);
            if b.len() < what.len() {
                return None;
            }
            if let Some(i) = b.windows(what.len()).position(|w| w == what) {
                return Some(at + i as u64);
            }
            // (nothing but zeros for a long stretch: the file is over)
            if b.iter().all(|c| *c == 0) {
                return None;
            }
            at += (b.len() - what.len() + 1) as u64;
        }
        None
    }

    /// A file that was followed to its end, which is here.
    fn ends(&self, len: u64, ext: &'static str) -> Option<Hit> {
        if len <= self.left() {
            hit(len, ext, Chance::Full)
        } else {
            None
        }
    }

    /// A file that only says itself how long it is.
    fn says(&self, len: u64, ext: &'static str) -> Option<Hit> {
        self.ends(len, ext).map(|h| Hit { chance: Chance::Good, sure: false, ..h })
    }
}

// ------------------------------------------------------------------ the starts

/// Is this the start of a kind of file we know? Then this follows it to its end.
pub fn spot(b: &[u8]) -> Option<Measure> {
    let h = b.get(..32)?;
    // (called for every 512 bytes of the drive: most of them must be done with here)
    match h[0] {
        0xFF if h[1] == 0xD8 && h[2] == 0xFF => return Some(jpeg),
        0xFF if mp3_frame(h).is_some() => return Some(mp3),
        0x89 if h.starts_with(b"\x89PNG\r\n\x1A\n") => return Some(png),
        b'G' if h.starts_with(b"GIF8") => return Some(gif),
        b'B' if h.starts_with(b"BM") => return Some(bmp),
        b'R' if h.starts_with(b"RIFF") => return Some(riff),
        b'R' if h.starts_with(b"Rar!\x1A\x07") => return Some(rar),
        b'I' if h.starts_with(b"ID3") => return Some(mp3),
        b'I' | b'M' if is_tiff(h) => return Some(tiff),
        b'%' if h.starts_with(b"%PDF-") => return Some(pdf),
        b'P' if h.starts_with(b"PK\x03\x04") => return Some(zip),
        0xD0 if h.starts_with(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1") => return Some(ole),
        b'7' if h.starts_with(b"7z\xBC\xAF\x27\x1C") => return Some(seven),
        b'O' if h.starts_with(b"OggS\0\x02") => return Some(ogg),
        b'f' if h.starts_with(b"fLaC") => return Some(flac),
        b'F' if h.starts_with(b"FLV\x01") => return Some(flv),
        b'8' if h.starts_with(b"8BPS\0") => return Some(psd),
        b'S' if h.starts_with(b"SQLite format 3\0") => return Some(sqlite),
        b'{' if h.starts_with(b"{\\rtf") => return Some(rtf),
        b'!' if h.starts_with(b"!BDN") => return Some(pst),
        0x1A if h.starts_with(b"\x1A\x45\xDF\xA3") => return Some(mkv),
        0x30 if h.starts_with(&ASF) => return Some(asf),
        _ => {}
    }
    match &h[4..8] {
        b"ftyp" => return Some(movie),
        b"moov" if &h[12..16] == b"mvhd" => return Some(movie),
        b"wide" if &h[12..16] == b"mdat" => return Some(movie),
        _ => {}
    }
    if h[0] == 0x47 && packets(b, 0, 188) {
        return Some(ts);
    }
    if h[4] == 0x47 && packets(b, 4, 192) {
        return Some(m2ts);
    }
    None
}

/// Does the start of a file look like what its name says? None if files of that kind have
/// no telling start.
pub fn fits(name: &str, b: &[u8]) -> Option<bool> {
    let ext = name.rsplit_once('.')?.1.to_ascii_lowercase();
    let has = |o: usize, s: &[u8]| b.get(o..o + s.len()) == Some(s);
    let old_office = has(0, b"\xD0\xCF\x11\xE0");
    let zipped = has(0, b"PK\x03\x04") || has(0, b"PK\x05\x06");
    Some(match ext.as_str() {
        "jpg" | "jpeg" | "jfif" | "jpe" => has(0, b"\xFF\xD8\xFF"),
        "png" => has(0, b"\x89PNG"),
        "gif" => has(0, b"GIF8"),
        "bmp" => has(0, b"BM"),
        "webp" | "wav" | "avi" => has(0, b"RIFF"),
        "tif" | "tiff" | "cr2" | "nef" | "arw" | "dng" | "pef" | "srw" => is_tiff(b),
        "heic" | "heif" | "avif" | "cr3" => has(4, b"ftyp"),
        "mp4" | "m4v" | "mov" | "m4a" | "3gp" | "3g2" => [b"ftyp", b"moov", b"mdat", b"wide", b"free", b"skip", b"pnot"].iter().any(|t| has(4, *t)),
        "mkv" | "webm" => has(0, b"\x1A\x45\xDF\xA3"),
        "wmv" | "wma" | "asf" => has(0, &ASF),
        "flv" => has(0, b"FLV"),
        "mp3" => has(0, b"ID3") || (b.len() > 1 && b[0] == 0xFF && b[1] & 0xE0 == 0xE0),
        "flac" => has(0, b"fLaC") || has(0, b"ID3"),
        "ogg" | "oga" | "opus" | "ogv" => has(0, b"OggS"),
        "psd" | "psb" => has(0, b"8BPS"),
        "pdf" => b.get(..b.len().min(1024))?.windows(5).any(|w| w == b"%PDF-"),
        // (with a password, the new Office files are kept in the old format)
        "docx" | "xlsx" | "pptx" | "docm" | "xlsm" | "pptm" => zipped || old_office,
        "zip" | "odt" | "ods" | "odp" | "epub" | "apk" | "jar" => zipped,
        "ppt" | "msi" | "msg" | "vsd" => old_office,
        "rar" => has(0, b"Rar!"),
        "7z" => has(0, b"7z\xBC\xAF"),
        "gz" | "tgz" => has(0, b"\x1F\x8B"),
        "xz" => has(0, b"\xFD7zXZ"),
        "bz2" => has(0, b"BZh"),
        "exe" => has(0, b"MZ"),
        "rtf" => has(0, b"{\\rtf"),
        "sqlite" | "sqlite3" => has(0, b"SQLite format 3"),
        "pst" | "ost" => has(0, b"!BDN"),
        _ => return None,
    })
}

// ------------------------------------------------------------------ pictures

fn jpeg(p: &mut Peek) -> Option<Hit> {
    let (mut at, mut size, mut shown, mut time, mut padding) = (2u64, false, false, 0, 0);
    // (what came so far may still be most of the picture)
    let broken = |at: u64, shown: bool, time: i64| if shown && at > 4096 { Some(Hit { len: at, ext: "jpg", chance: Chance::Poor, time, sure: false }) } else { None };
    loop {
        let h = p.get(at, 9);
        if h.len() < 2 || h[0] != 0xFF {
            return broken(at, shown, time);
        }
        let (mark, len, wide) = (h[1], be16(h, 2) as u64, be16(h, 7));
        match mark {
            0xD9 if size && shown => return Some(Hit { len: at + 2, ext: "jpg", chance: Chance::Full, time, sure: true }),
            // padding, and marks without anything behind them
            0xFF if padding < 1000 => {
                at += 1;
                padding += 1;
                continue;
            }
            0x01 | 0xD0..=0xD7 => {
                at += 2;
                continue;
            }
            0xC0..=0xCF | 0xDA..=0xFE if len >= 2 => {}
            _ => return broken(at, shown, time),
        }
        match mark {
            0xC4 | 0xC8 | 0xCC => {}
            0xC0..=0xCF if wide == 0 => return None,
            0xC0..=0xCF => size = true,
            0xE1 if time == 0 => {
                let e = p.get(at + 4, len as usize - 2);
                if e.starts_with(b"Exif\0\0") {
                    time = taken(&e[6..]);
                }
            }
            _ => {}
        }
        at += 2 + len;
        if mark == 0xDA {
            shown = true;
            match picture(p, at) {
                (next, true) => at = next,
                (next, false) => return broken(next, shown, time),
            }
        }
    }
}

/// The picture data itself runs to the next mark: (where that is, true), or as far as it
/// goes if there is none.
fn picture(p: &mut Peek, from: u64) -> (u64, bool) {
    let mut at = from;
    while at - from < FAR {
        let b = p.get(at, 64 << 10);
        if b.len() < 2 {
            return (at, false);
        }
        let end = b.len() - 1;
        let mut i = 0;
        while i < end {
            let Some(k) = b[i..end].iter().position(|c| *c == 0xFF) else { break };
            let next = b[i + k + 1];
            if next != 0 && !(0xD0..=0xD7).contains(&next) {
                return (at + (i + k) as u64, true);
            }
            i += k + 2;
        }
        // (a long stretch of zeros is no picture)
        if b.len() >= 4096 && b[b.len() - 4096..].iter().all(|c| *c == 0) {
            let used = b.iter().rposition(|c| *c != 0).map_or(0, |i| i + 1);
            return (at + used as u64, false);
        }
        at += i.max(end) as u64;
    }
    (at, false)
}

fn png(p: &mut Peek) -> Option<Hit> {
    if p.get(8, 8) != b"\0\0\0\x0DIHDR" {
        return None;
    }
    let mut at = 8;
    loop {
        let h = p.get(at, 8);
        if h.len() < 8 || be32(h, 0) > 1 << 30 || !h[4..8].iter().all(|c| c.is_ascii_alphabetic()) {
            return if at > 4096 { hit(at, "png", Chance::Poor) } else { None };
        }
        let last = &h[4..8] == b"IEND";
        at += 12 + be32(h, 0) as u64;
        if last {
            return p.ends(at, "png");
        }
    }
}

fn gif(p: &mut Peek) -> Option<Hit> {
    let h = p.get(0, 13);
    if h.len() < 13 || !matches!(&h[4..6], b"7a" | b"9a") {
        return None;
    }
    let colours = |f: u8| if f & 0x80 != 0 { 6u64 << (f & 7) } else { 0 };
    let mut at = 13 + colours(h[10]);
    let mut pictures = 0;
    loop {
        match p.byte(at)? {
            0x3B if pictures > 0 => return hit(at + 1, "gif", Chance::Full),
            0x21 => at += 2,
            0x2C => {
                at += 11 + colours(p.byte(at + 9)?);
                pictures += 1;
            }
            _ => return if pictures > 0 { hit(at, "gif", Chance::Poor) } else { None },
        }
        // blocks with their length in front; an empty one is the last
        loop {
            let n = p.byte(at)? as u64;
            at += 1 + n;
            if n == 0 {
                break;
            }
            // (no picture is that long: this is something else)
            if at > FAR {
                return None;
            }
        }
    }
}

fn bmp(p: &mut Peek) -> Option<Hit> {
    let h = p.get(0, 30);
    let (len, data, head) = (le32(h, 2) as u64, le32(h, 10) as u64, le32(h, 14));
    let depth = matches!(le16(h, 28), 1 | 4 | 8 | 16 | 24 | 32);
    let fine = le32(h, 6) == 0 && matches!(head, 40 | 52 | 56 | 64 | 108 | 124) && le16(h, 26) == 1 && depth && data >= 54 && data < len && len < 1 << 30;
    if fine {
        p.says(len, "bmp")
    } else {
        None
    }
}

fn psd(p: &mut Peek) -> Option<Hit> {
    let h = p.get(0, 26);
    if h.len() < 26 {
        return None;
    }
    // (2 is the format for very large pictures: longer numbers in two places)
    let big = match be16(h, 4) {
        1 => false,
        2 => true,
        _ => return None,
    };
    let (channels, high, wide, depth) = (be16(h, 12) as u64, be32(h, 14) as u64, be32(h, 18) as u64, be16(h, 22) as u64);
    if !(1..=56).contains(&channels) || !matches!(depth, 1 | 8 | 16 | 32) || high == 0 || wide == 0 || high > 300_000 || wide > 300_000 {
        return None;
    }
    let mut at = 26;
    for part in 0..3 {
        let n = p.get(at, 8);
        at = at.checked_add(if big && part == 2 { be64(n, 0).checked_add(8)? } else { be32(n, 0) as u64 + 4 })?;
        if at > p.left() {
            return None;
        }
    }
    let packed = be16(p.get(at, 2), 0);
    at += 2;
    let rows = channels * high;
    at += match packed {
        0 => rows * (wide * depth).div_ceil(8),
        1 => {
            // the length of every row comes first
            let size = if big { 4 } else { 2 };
            let table = p.get(at, (rows * size) as usize);
            rows * size + table.chunks_exact(size as usize).map(|c| if big { be32(c, 0) as u64 } else { be16(c, 0) as u64 }).sum::<u64>()
        }
        _ => return None,
    };
    p.says(at, "psd")
}

// ---- TIFF, and the raw pictures of most cameras, which are TIFF inside

fn is_tiff(h: &[u8]) -> bool {
    h.starts_with(b"II\x2A\0") || h.starts_with(b"MM\0\x2A")
}

/// One value of a TIFF table: (tag, type, count, where the value is).
type Tag = (u16, u16, u64, u64);

struct Tiff<'p, 'a> {
    p: &'p mut Peek<'a>,
    big_end: bool,
    /// the furthest byte that anything in it refers to
    end: u64,
}

impl Tiff<'_, '_> {
    fn n16(&self, b: &[u8], o: usize) -> u16 {
        if self.big_end {
            be16(b, o)
        } else {
            le16(b, o)
        }
    }

    fn n32(&self, b: &[u8], o: usize) -> u64 {
        (if self.big_end { be32(b, o) } else { le32(b, o) }) as u64
    }

    /// The table at `at`: its values, and where the next table is.
    fn table(&mut self, at: u64) -> Option<(Vec<Tag>, u64)> {
        let h = self.p.get(at, 2).to_vec();
        let n = self.n16(&h, 0) as usize;
        if n == 0 || n > 500 {
            return None;
        }
        let b = self.p.get(at + 2, n * 12 + 4).to_vec();
        if b.len() < n * 12 {
            return None;
        }
        self.end = self.end.max(at + 6 + n as u64 * 12);
        let mut tags = Vec::with_capacity(n);
        for i in 0..n {
            let o = i * 12;
            let (tag, kind, count) = (self.n16(&b, o), self.n16(&b, o + 2), self.n32(&b, o + 4));
            let size = match kind {
                1 | 2 | 6 | 7 => 1,
                3 | 8 => 2,
                4 | 9 | 11 | 13 => 4,
                5 | 10 | 12 => 8,
                _ => return None,
            };
            let place = if count * size <= 4 { at + 2 + o as u64 + 8 } else { self.n32(&b, o + 8) };
            self.end = self.end.max(place + count * size);
            tags.push((tag, kind, count, place));
        }
        Some((tags, self.n32(&b, n * 12)))
    }

    /// The numbers a value holds.
    fn numbers(&mut self, t: Tag) -> Vec<u64> {
        let short = t.1 == 3;
        let n = t.2.min(100_000) as usize;
        let b = self.p.get(t.3, n * if short { 2 } else { 4 }).to_vec();
        (0..n).map(|i| if short { self.n16(&b, i * 2) as u64 } else { self.n32(&b, i * 4) }).collect()
    }

    fn text(&mut self, t: Tag) -> String {
        let b = self.p.get(t.3, t.2.min(64) as usize);
        String::from_utf8_lossy(b).trim_end_matches('\0').to_string()
    }
}

fn tiff(p: &mut Peek) -> Option<Hit> {
    let h = p.get(0, 12).to_vec();
    let mut t = Tiff { p, big_end: h.starts_with(b"MM"), end: 0 };
    let mut ext = if matches!(h.get(8..10), Some(b"CR")) { "cr2" } else { "tif" };
    let mut todo = vec![t.n32(&h, 4)];
    let mut seen: Vec<u64> = Vec::new();
    let (mut time, mut pictures) = (0, 0);
    while let Some(at) = todo.pop() {
        if at < 8 || seen.contains(&at) || seen.len() > 64 {
            continue;
        }
        seen.push(at);
        let Some((tags, next)) = t.table(at) else {
            // (the first table has to be right; a maker's own additions may be odd)
            if seen.len() == 1 {
                return None;
            }
            continue;
        };
        if next != 0 {
            todo.push(next);
        }
        let find = |n: u16| tags.iter().copied().find(|x| x.0 == n);
        // the picture is in strips, in tiles, or a JPEG of its own: (where, how long)
        for (from, len) in [(0x111, 0x117), (0x144, 0x145), (0x201, 0x202)] {
            if let (Some(a), Some(b)) = (find(from), find(len)) {
                let (a, b) = (t.numbers(a), t.numbers(b));
                for (x, n) in a.iter().zip(&b) {
                    t.end = t.end.max(x + n);
                    pictures += 1;
                }
            }
        }
        // more tables: smaller versions of the picture, and how it was taken
        for tag in [0x14A, 0x8769] {
            if let Some(x) = find(tag) {
                todo.extend(t.numbers(x));
            }
        }
        if let Some(x) = find(0x10F) {
            let maker = t.text(x).to_ascii_uppercase();
            if ext == "tif" {
                ext = [("NIKON", "nef"), ("SONY", "arw"), ("PENTAX", "pef"), ("SAMSUNG", "srw")].iter().find(|x| maker.starts_with(x.0)).map_or(ext, |x| x.1);
            }
        }
        if find(0xC612).is_some() {
            ext = "dng";
        }
        for tag in [0x9003, 0x132] {
            if let (0, Some(x)) = (time, find(tag)) {
                time = exif_date(&t.text(x));
            }
        }
    }
    let (end, left) = (t.end, t.p.left());
    (pictures > 0 && end > 256 && end <= left).then_some(Hit { len: end, ext, chance: Chance::Good, time, sure: false })
}

/// "2024:05:12 10:30:00" -> seconds since 1970 (as if it were UTC: the zone is not known).
fn exif_date(s: &str) -> i64 {
    let n: Vec<i64> = s.split([':', ' ']).filter_map(|x| x.parse().ok()).collect();
    match n[..] {
        [y, m, d, h, mi, s] if (1980..2200).contains(&y) && (1..=12).contains(&m) && (1..=31).contains(&d) && (0..24).contains(&h) && (0..60).contains(&mi) && (0..=60).contains(&s) => {
            unix_time(y, m, d, h * 3600 + mi * 60 + s)
        }
        _ => 0,
    }
}

/// When a photo was taken, from the notes in a JPEG (which are a small TIFF).
fn taken(b: &[u8]) -> i64 {
    let big = b.starts_with(b"MM");
    let n16 = |o: usize| (if big { be16(b, o) } else { le16(b, o) }) as usize;
    let n32 = |o: usize| (if big { be32(b, o) } else { le32(b, o) }) as usize;
    let find = |table: usize, tag: usize| (0..n16(table).min(200)).map(|i| table + 2 + i * 12).find(|o| n16(*o) == tag).map(|o| n32(o + 8));
    if !is_tiff(b) {
        return 0;
    }
    let first = n32(4);
    let when = find(first, 0x8769).and_then(|t| find(t, 0x9003)).or_else(|| find(first, 0x132));
    when.and_then(|o| b.get(o..o + 19)).and_then(|t| std::str::from_utf8(t).ok()).map_or(0, exif_date)
}

// ------------------------------------------------------------------ sound and video

/// WAV, AVI and WebP.
fn riff(p: &mut Peek) -> Option<Hit> {
    let h = p.get(0, 16).to_vec();
    let ext = match h.get(8..12)? {
        b"WAVE" => "wav",
        b"AVI " => "avi",
        b"WEBP" => "webp",
        _ => return None,
    };
    let size = le32(&h, 4) as u64;
    if size < 20 || !h[12..].iter().all(|c| (0x20..0x7F).contains(c)) {
        return None;
    }
    let mut len = 8 + size + size % 2;
    // a long video goes on in further pieces
    while ext == "avi" {
        let n = p.get(len, 12);
        if n.len() < 12 || !n.starts_with(b"RIFF") || &n[8..] != b"AVIX" {
            break;
        }
        len += 8 + le32(n, 4) as u64;
    }
    p.says(len, ext)
}

/// MP4, MOV, M4A, 3GP and the photos of newer phones (HEIC): boxes, one after the other.
fn movie(p: &mut Peek) -> Option<Hit> {
    let h = p.get(0, 12).to_vec();
    let mut ext = match h.get(8..12)? {
        _ if &h[4..8] != b"ftyp" => "mov",
        b"qt  " => "mov",
        b"heic" | b"heix" | b"heim" | b"heis" | b"hevc" | b"mif1" | b"msf1" => "heic",
        b"avif" | b"avis" => "avif",
        b"crx " => "cr3",
        b"M4A " | b"M4B " => "m4a",
        b"M4V " => "m4v",
        [b'3', b'g', ..] => "3gp",
        _ => "mp4",
    };
    let (mut at, mut data, mut index, mut open, mut time) = (0u64, false, false, false, 0);
    loop {
        let h = p.get(at, 16).to_vec();
        let Some(kind) = h.get(4..8) else { break };
        let n = if be32(&h, 0) == 1 { be64(&h, 8) } else { be32(&h, 0) as u64 };
        let known = matches!(
            kind,
            b"ftyp" | b"moov" | b"mdat" | b"free" | b"skip" | b"wide" | b"uuid" | b"moof" | b"mfra" | b"sidx" | b"ssix" | b"styp" | b"meta" | b"udta" | b"pnot" | b"PICT" | b"prft" | b"emsg" | b"junk"
        );
        if !known || n < 8 || at.saturating_add(n) > p.left() || (at == 0 && kind == b"ftyp" && n > 4096) {
            break;
        }
        match kind {
            b"mdat" => data = true,
            b"meta" | b"moof" => index = true,
            b"moov" => {
                index = true;
                let m = p.get(at + 8, 24);
                if m.len() == 24 && &m[4..8] == b"mvhd" {
                    // (these count from 1904)
                    let t = (if m[8] == 0 { be32(m, 12) as u64 } else { be64(m, 12) }) as i64;
                    time = if t > 2_082_844_800 { t - 2_082_844_800 } else { 0 };
                }
            }
            _ => {}
        }
        // (that the picture and sound end where they say is only seen if another box follows)
        open = kind == b"mdat";
        at += n;
    }
    if !data {
        return None;
    }
    if ext == "mp4" && !has_picture(p, at) {
        ext = "m4a";
    }
    // without its index nothing can play it (it lies somewhere else on the drive)
    let chance = match (index, open) {
        (false, _) => Chance::Poor,
        (true, true) => Chance::Good,
        (true, false) => Chance::Full,
    };
    Some(Hit { len: at, ext, chance, time, sure: chance == Chance::Full })
}

/// Is there a video track? (Voice messages are MP4 files with only sound.)
fn has_picture(p: &mut Peek, len: u64) -> bool {
    let mut at = 0;
    while at < len {
        let h = p.get(at, 16).to_vec();
        let n = if be32(&h, 0) == 1 { be64(&h, 8) } else { be32(&h, 0) as u64 };
        if matches!(h.get(4..8), Some(b"moov")) {
            let b = p.get(at, n.min(8 << 20) as usize);
            return !b.windows(8).any(|w| w == b"soun\0\0\0\0") || b.windows(8).any(|w| w == b"vide\0\0\0\0");
        }
        at += n.max(8);
    }
    true
}

/// A number of the Matroska format: (value, bytes it takes, "not known").
fn vint(b: &[u8]) -> Option<(u64, u64, bool)> {
    let n = b.first()?.leading_zeros() as usize + 1;
    if n > 8 || b.len() < n {
        return None;
    }
    let v = b[1..n].iter().fold(b[0] as u64 & (0xFF >> n), |v, x| v << 8 | *x as u64);
    Some((v, n as u64, v == (1 << (7 * n)) - 1))
}

/// MKV and WebM.
fn mkv(p: &mut Peek) -> Option<Hit> {
    let (n, l, _) = vint(p.get(4, 8))?;
    if n > 1024 {
        return None;
    }
    let ext = if p.get(4 + l, n as usize).windows(4).any(|w| w == b"webm") { "webm" } else { "mkv" };
    let mut at = 4 + l + n;
    let h = p.get(at, 12);
    if !h.starts_with(b"\x18\x53\x80\x67") {
        return None;
    }
    let (n, l, open) = vint(&h[4..])?;
    at += 4 + l;
    if !open {
        return p.says(at + n, ext);
    }
    // recorded live, so its length was not written: go from part to part
    loop {
        let h = p.get(at, 12);
        let id = if h.first() == Some(&0xEC) { 1 } else { 4 };
        let known = id == 1 || [0x1F43_B675, 0x1C53_BB6B, 0x114D_9B74, 0x1549_A966, 0x1654_AE6B, 0x1254_C367, 0x1941_A469, 0x1043_A770].contains(&be32(h, 0));
        match h.get(id..).and_then(vint) {
            Some((n, l, false)) if known && at + n < p.left() => at += id as u64 + l + n,
            _ => break,
        }
    }
    hit(at, ext, Chance::Good).filter(|h| h.len > 10_000)
}

/// The length of the piece of sound that starts here.
fn mp3_frame(h: &[u8]) -> Option<u64> {
    const V1: [u64; 15] = [0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320];
    const V2: [u64; 15] = [0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160];
    if h.len() < 4 || h[0] != 0xFF || h[1] & 0xE6 != 0xE2 {
        return None;
    }
    let (version, rate, freq, pad) = (h[1] >> 3 & 3, h[2] >> 4, h[2] >> 2 & 3, h[2] >> 1 & 1);
    if version == 1 || rate == 0 || rate == 15 || freq == 3 {
        return None;
    }
    let hz = [44_100u64, 48_000, 32_000][freq as usize];
    let n = match version {
        3 => 144_000 * V1[rate as usize] / hz,
        2 => 72_000 * V2[rate as usize] / (hz / 2),
        _ => 72_000 * V2[rate as usize] / (hz / 4),
    };
    Some(n + pad as u64)
}

fn mp3(p: &mut Peek) -> Option<Hit> {
    let h = p.get(0, 10);
    let mut at = 0;
    if h.starts_with(b"ID3") {
        if h.len() < 10 || h[3] > 4 || h[6..].iter().any(|b| b & 0x80 != 0) {
            return None;
        }
        at = 10 + h[6..].iter().fold(0u64, |v, b| v << 7 | *b as u64);
    }
    // (two bytes happen by chance easily, many pieces in a row do not)
    let need = if at > 0 { 5 } else { 30 };
    let mut pieces = 0;
    while let Some(n) = mp3_frame(p.get(at, 4)) {
        at += n;
        pieces += 1;
    }
    if p.get(at, 3) == b"TAG" {
        at += 128;
    }
    if pieces >= need {
        p.ends(at.min(p.left()), "mp3")
    } else {
        None
    }
}

/// OGG and Opus (voice messages): pages, one after the other.
fn ogg(p: &mut Peek) -> Option<Hit> {
    let (mut at, mut last, mut ext) = (0, false, "ogg");
    loop {
        let h = p.get(at, 27);
        if h.len() < 27 || !h.starts_with(b"OggS\0") {
            break;
        }
        last = h[5] & 4 != 0;
        let n = h[26] as usize;
        let body = p.get(at + 27, n).iter().map(|b| *b as u64).sum::<u64>();
        if at == 0 {
            let b = p.get(27 + n as u64, 8);
            ext = if b == b"OpusHead" {
                "opus"
            } else if b.starts_with(b"\x80theora") {
                "ogv"
            } else {
                "ogg"
            };
        }
        at += 27 + n as u64 + body;
    }
    if at < 100 || at > p.left() {
        return None;
    }
    hit(at, ext, if last { Chance::Full } else { Chance::Good })
}

/// FLAC says nothing about its length: it ends where something else starts.
fn flac(p: &mut Peek) -> Option<Hit> {
    let mut at = 4;
    loop {
        let h = p.get(at, 4);
        // (the first part is about the sound, and none of the others is)
        if h.len() < 4 || h[0] & 0x7F > 6 || (h[0] & 0x7F == 0) != (at == 4) || at > 64 << 20 {
            return None;
        }
        let last = h[0] & 0x80 != 0;
        at += 4 + (be32(h, 0) & 0xFF_FFFF) as u64;
        if last {
            break;
        }
    }
    if p.get(at, 2).first() != Some(&0xFF) {
        return None;
    }
    let mut at = at.div_ceil(512) * 512;
    while at < FAR {
        let b = p.get(at, 512);
        // (packed sound looks like anything: starts of two or three bytes say nothing in it)
        if b.len() < 512 || b.iter().all(|c| *c == 0) || (spot(b).is_some() && !b.starts_with(b"BM") && mp3_frame(b).is_none()) {
            break;
        }
        at += 512;
    }
    hit(at.min(p.left()), "flac", Chance::Good)
}

const ASF: [u8; 16] = [0x30, 0x26, 0xB2, 0x75, 0x8E, 0x66, 0xCF, 0x11, 0xA6, 0xD9, 0x00, 0xAA, 0x00, 0x62, 0xCE, 0x6C];

/// WMV and WMA.
fn asf(p: &mut Peek) -> Option<Hit> {
    const ABOUT: [u8; 8] = [0xA1, 0xDC, 0xAB, 0x8C, 0x47, 0xA9, 0xCF, 0x11];
    const VIDEO: [u8; 8] = [0xC0, 0xEF, 0x19, 0xBC, 0x4D, 0x5B, 0xCF, 0x11];
    let head = le64(p.get(16, 8), 0).min(4 << 20);
    let b = p.get(0, head as usize).to_vec();
    let (mut at, mut len, mut time, mut video) = (30, 0, 0, false);
    while at + 24 <= b.len() {
        let n = le64(&b, at + 16);
        if b[at..].starts_with(&ABOUT) {
            len = le64(&b, at + 40);
            time = filetime(le64(&b, at + 48));
        }
        if b.get(at + 24..at + 32) == Some(&VIDEO[..]) {
            video = true;
        }
        if n < 24 || n > head {
            break;
        }
        at += n as usize;
    }
    if len < head || len == 0 {
        return None;
    }
    p.says(len, if video { "wmv" } else { "wma" }).map(|h| Hit { time: time.max(0), ..h })
}

fn flv(p: &mut Peek) -> Option<Hit> {
    let mut at = 13;
    loop {
        let h = p.get(at, 4);
        if h.len() < 4 || !matches!(h[0], 8 | 9 | 18) {
            break;
        }
        let n = (be32(h, 0) & 0xFF_FFFF) as u64 + 11;
        // (its length is written again behind each piece)
        if be32(p.get(at + n, 4), 0) as u64 != n {
            break;
        }
        at += n + 4;
    }
    hit(at, "flv", Chance::Full).filter(|h| h.len > 10_000)
}

/// Is there a 0x47 every `step` bytes? (Eight in a row do not happen by chance.)
fn packets(b: &[u8], first: usize, step: usize) -> bool {
    (0..8).all(|i| b.get(first + i * step) == Some(&0x47))
}

fn stream(p: &mut Peek, first: u64, step: u64, ext: &'static str) -> Option<Hit> {
    let mut at = 0;
    loop {
        let b = p.get(at, 64 << 10);
        let whole = b.len() as u64 / step;
        let good = (0..whole).take_while(|i| b[(i * step + first) as usize] == 0x47).count() as u64;
        at += good * step;
        if good < whole || whole == 0 {
            break;
        }
    }
    // (every packet was seen)
    hit(at, ext, Chance::Full).filter(|h| h.len > 50_000)
}

/// Television recordings.
fn ts(p: &mut Peek) -> Option<Hit> {
    stream(p, 0, 188, "ts")
}

/// Camcorders (AVCHD).
fn m2ts(p: &mut Peek) -> Option<Hit> {
    stream(p, 4, 192, "mts")
}

// ------------------------------------------------------------------ documents and archives

/// Does a PDF go on here, behind an "%%EOF"? What was changed in it later is written there.
fn pdf_goes_on(p: &mut Peek, at: u64) -> bool {
    let b = p.get(at, 64);
    let b = &b[b.iter().position(|c| !c.is_ascii_whitespace()).unwrap_or(b.len())..];
    // "12 0 obj"
    let n = b.iter().take_while(|c| c.is_ascii_digit() || **c == b' ').count();
    // (at the start of a sector, "%PDF-" is the next file)
    (n > 2 && b[n..].starts_with(b"obj")) || b.starts_with(b"xref") || (b.starts_with(b"%") && !(at % 512 == 0 && b.starts_with(b"%PDF-")))
}

fn pdf(p: &mut Peek) -> Option<Hit> {
    let mut at = 0;
    let b = p.get(0, 1024);
    // one made for the web says how long it was at first
    if b.windows(11).any(|w| w == b"/Linearized") {
        let len = b.windows(3).position(|w| w == b"/L ").map(|i| b[i + 3..].iter().take_while(|c| c.is_ascii_digit()).fold(0u64, |v, c| (v * 10 + (c - b'0') as u64).min(1 << 40)));
        if let Some(len) = len.filter(|n| *n > 1024 && *n <= p.left()) {
            if p.get(len - 1024, 1024).windows(5).any(|w| w == b"%%EOF") {
                at = len;
            }
        }
    }
    // up to the last "%%EOF": there is one more for every time it was changed
    while at == 0 || pdf_goes_on(p, at) {
        let Some(e) = p.find(b"%%EOF", at, 128 << 20) else { break };
        // another one starts before that: the end of this one was written over
        let mut from = at.max(512);
        while let Some(i) = p.find(b"%PDF-", from, e.saturating_sub(from)).filter(|i| *i < e) {
            if i % 512 == 0 {
                return hit(i, "pdf", Chance::Poor);
            }
            from = i + 5;
        }
        at = e + 5;
        let t = p.get(at, 2);
        at += if t == b"\r\n" { 2 } else { matches!(t.first(), Some(b'\r' | b'\n')) as u64 };
    }
    if at == 0 {
        None
    } else {
        hit(at, "pdf", Chance::Full)
    }
}

/// ZIP, and what is one inside: the newer Office files, OpenDocument, e-books, Android apps.
fn zip(p: &mut Peek) -> Option<Hit> {
    let (mut at, mut ext, mut files, mut listed) = (0u64, "zip", 0, 0);
    let broken = |at: u64, ext: &'static str, files: u32| if files > 1 { hit(at, ext, Chance::Poor) } else { None };
    loop {
        let h = p.get(at, 46).to_vec();
        match h.get(..4) {
            Some(b"PK\x03\x04") => {
                let (flags, n, extra) = (le16(&h, 6), le16(&h, 26) as usize, le16(&h, 28) as usize);
                let mut size = le32(&h, 18) as u64;
                let b = p.get(at + 30, n + extra).to_vec();
                if n > 1024 || b.len() < n + extra {
                    return broken(at, ext, files);
                }
                let name = &b[..n];
                if ext == "zip" {
                    ext = zip_kind(name, p.get(at + 30 + (n + extra) as u64, 64), files);
                }
                if size == u32::MAX as u64 {
                    // more than 4 GB: the real sizes are among the additions
                    let x = &b[n..];
                    let mut i = 0;
                    while i + 4 <= x.len() {
                        if le16(x, i) == 1 {
                            size = le64(x, i + 12);
                        }
                        i += 4 + le16(x, i + 2) as usize;
                    }
                }
                let from = at + 30 + (n + extra) as u64;
                if flags & 8 != 0 && size == 0 {
                    // its length was not known when it was written, and comes behind it
                    let Some(next) = zip_next(p, from) else { return broken(at, ext, files) };
                    at = next;
                } else {
                    at = from.checked_add(size)?;
                    if flags & 8 != 0 && p.get(at, 4) == b"PK\x07\x08" {
                        at += 16;
                    }
                }
                files += 1;
            }
            // the list of what is in it
            Some(b"PK\x01\x02") if h.len() == 46 => {
                at += 46 + le16(&h, 28) as u64 + le16(&h, 30) as u64 + le16(&h, 32) as u64;
                listed += 1;
            }
            Some(b"PK\x06\x06") => at = at.checked_add(le64(&h, 4))?.checked_add(12)?,
            Some(b"PK\x06\x07") => at += 20,
            Some(b"PK\x05\x06") if h.len() >= 22 => {
                at += 22 + le16(&h, 20) as u64;
                return if listed > 0 { p.ends(at, ext) } else { None };
            }
            _ => return broken(at.min(p.left()), ext, files),
        }
    }
}

/// Where the next entry of a ZIP starts, when the length of this one is only written behind it.
fn zip_next(p: &mut Peek, from: u64) -> Option<u64> {
    let mut at = from;
    loop {
        let i = p.find(b"PK", at, FAR)?;
        let h = p.get(i, 24).to_vec();
        let size = i - from;
        if size > FAR {
            return None;
        }
        if h.starts_with(b"PK\x07\x08") && le32(&h, 8) as u64 == size {
            // (the lengths in it take 4 bytes each, or 8: whichever leads to the next entry)
            let long = le64(&h, 8) == size && p.get(i + 24, 2) == b"PK";
            return Some(i + if long { 24 } else { 16 });
        }
        // (the note behind it may do without a mark of its own)
        if h.starts_with(b"PK\x01\x02") || h.starts_with(b"PK\x03\x04") {
            return Some(i);
        }
        at = i + 2;
    }
}

fn zip_kind(name: &[u8], data: &[u8], files: u32) -> &'static str {
    if name == b"mimetype" {
        return [("epub", "application/epub"), ("odt", "application/vnd.oasis.opendocument.text"), ("ods", "application/vnd.oasis.opendocument.spreadsheet"), ("odp", "application/vnd.oasis.opendocument.presentation")]
            .iter()
            .find(|x| data.starts_with(x.1.as_bytes()))
            .map_or("zip", |x| x.0);
    }
    if files < 20 {
        for (start, ext) in [("word/", "docx"), ("xl/", "xlsx"), ("ppt/", "pptx"), ("AndroidManifest.xml", "apk"), ("classes.dex", "apk")] {
            if name.starts_with(start.as_bytes()) {
                return ext;
            }
        }
    }
    "zip"
}

/// The older Office files: a small file system of their own, in sectors.
fn ole(p: &mut Peek) -> Option<Hit> {
    let h = p.get(0, 512).to_vec();
    let shift = le16(&h, 30) as u32;
    if h.len() < 512 || !matches!(shift, 9 | 12) || le16(&h, 28) != 0xFFFE {
        return None;
    }
    let size = 1u64 << shift;
    let place = |s: u32| (s as u64 + 1) << shift;
    let per = size as usize / 4;
    let tables = le32(&h, 44) as usize;
    if tables == 0 || tables > 1 << 16 {
        return None;
    }
    // the sectors with the table: the first 109 are named right here, the rest in a chain
    let mut list: Vec<u32> = (0..109).map(|i| le32(&h, 76 + i * 4)).take_while(|s| *s < 0xFFFF_FFFA).take(tables).collect();
    let mut more = le32(&h, 68);
    while list.len() < tables && more < 0xFFFF_FFFA {
        let b = p.get(place(more), size as usize).to_vec();
        if b.len() < size as usize {
            return None;
        }
        list.extend((0..per - 1).map(|i| le32(&b, i * 4)).take(tables - list.len()));
        more = le32(&b, (per - 1) * 4);
    }
    if list.len() < tables {
        return None;
    }
    // the last sector that is in use
    let mut last = None;
    for (i, s) in list.iter().enumerate().rev() {
        let b = p.get(place(*s), size as usize);
        if b.len() < size as usize {
            return None;
        }
        if let Some(k) = (0..per).rev().find(|k| le32(b, k * 4) != u32::MAX) {
            last = Some((i * per + k) as u64);
            break;
        }
    }
    let len = (last? + 2) << shift;
    // what it is stands in the names of its parts
    let mut ext = "ole";
    let mut dir = le32(&h, 48);
    for _ in 0..32 {
        let b = p.get(place(dir), size as usize).to_vec();
        for e in b.chunks_exact(128) {
            let name = super::utf16(&e[..(le16(e, 64) as usize).clamp(2, 64) - 2]);
            ext = match name.as_str() {
                "WordDocument" => "doc",
                "Workbook" | "Book" => "xls",
                "PowerPoint Document" => "ppt",
                "VisioDocument" => "vsd",
                "__properties_version1.0" => "msg",
                "Root Entry" if e[80..84] == [0x84, 0x10, 0x0C, 0x00] => "msi",
                _ => continue,
            };
            break;
        }
        let Some(t) = list.get(dir as usize / per).filter(|_| ext == "ole") else { break };
        dir = le32(p.get(place(*t) + (dir as usize % per) as u64 * 4, 4), 0);
        if dir >= 0xFFFF_FFFA {
            break;
        }
    }
    p.ends(len, ext)
}

fn rtf(p: &mut Peek) -> Option<Hit> {
    let (mut at, mut deep, mut skip) = (0u64, 0i64, false);
    while at < 64 << 20 {
        let b = p.get(at, 32 << 10);
        if b.is_empty() {
            return None;
        }
        for (i, c) in b.iter().enumerate() {
            if std::mem::take(&mut skip) {
                continue;
            }
            match c {
                b'\\' => skip = true,
                b'{' => deep += 1,
                b'}' => deep -= 1,
                0 => return None,
                _ => {}
            }
            if deep == 0 {
                return hit(at + i as u64 + 1, "rtf", Chance::Full);
            }
        }
        at += b.len() as u64;
    }
    None
}

fn seven(p: &mut Peek) -> Option<Hit> {
    let h = p.get(0, 32);
    let list = le64(h, 12).checked_add(32)?;
    let len = list.checked_add(le64(h, 20))?;
    if len == 32 {
        return None;
    }
    // (what is in it is listed at its end: without that nothing can be got out of it)
    if matches!(p.byte(list), Some(0x01 | 0x17)) {
        p.ends(len, "7z")
    } else {
        p.says(len, "7z").map(|h| Hit { chance: Chance::Poor, ..h })
    }
}

fn rar(p: &mut Peek) -> Option<Hit> {
    let new = p.get(6, 2) == b"\x01\0";
    let mut at = if new { 8 } else { 7 };
    for blocks in 0..1_000_000 {
        let h = p.get(at, 48).to_vec();
        let (last, n) = if new {
            // checksum, then numbers of 7 bits per byte: size, kind, flags, extra size, data size
            let mut i = 4;
            let mut num = || {
                let mut v = 0u64;
                for k in 0..9 {
                    let b = *h.get(i)?;
                    i += 1;
                    v |= ((b & 0x7F) as u64) << (7 * k);
                    if b & 0x80 == 0 {
                        return Some(v);
                    }
                }
                None
            };
            let size = num()?;
            let behind = {
                let (kind, flags) = (num()?, num()?);
                if flags & 1 != 0 {
                    num()?;
                }
                (kind, if flags & 2 != 0 { num()? } else { 0 })
            };
            // (the size counts from behind itself)
            let own = 4 + h[4..].iter().position(|b| b & 0x80 == 0)? as u64 + 1;
            if size == 0 || size > 1 << 21 {
                return None;
            }
            (behind.0 == 5, (own + size).checked_add(behind.1)?)
        } else {
            let (kind, flags, size) = (*h.get(2)?, le16(&h, 3), le16(&h, 5) as u64);
            if !(0x72..=0x7B).contains(&kind) || size < 7 {
                return if blocks > 2 { hit(at, "rar", Chance::Good) } else { None };
            }
            let data = if flags & 0x8000 != 0 { le32(&h, 7) as u64 } else { 0 };
            let high = if kind == 0x74 && flags & 0x100 != 0 { (le32(&h, 32) as u64) << 32 } else { 0 };
            (kind == 0x7B, size.checked_add(data | high)?)
        };
        at = at.checked_add(n)?;
        if last {
            return p.ends(at, "rar");
        }
        if at > p.left() {
            return None;
        }
    }
    None
}

fn sqlite(p: &mut Peek) -> Option<Hit> {
    let h = p.get(0, 100);
    let page = match be16(h, 16) {
        1 => 65_536,
        n if n >= 512 && n.is_power_of_two() => n as u64,
        _ => return None,
    };
    let len = page * be32(h, 28) as u64;
    if len == 0 {
        return None;
    }
    p.says(len, "sqlite")
}

/// Outlook's mailbox.
fn pst(p: &mut Peek) -> Option<Hit> {
    let h = p.get(0, 256);
    let len = match le16(h, 10) {
        14 | 15 => le32(h, 0xA8) as u64,
        23..=40 => le64(h, 0xB8),
        _ => return None,
    };
    if len < 1024 {
        return None;
    }
    p.says(len, "pst")
}

// ------------------------------------------------------------------ tests

/// Small files of each kind, made by hand.
#[cfg(test)]
pub mod sample {
    pub fn jpeg(fill: usize) -> Vec<u8> {
        let mut e = b"Exif\0\0MM\0\x2A\0\0\0\x08".to_vec();
        // one table with the date (tag 0x132, text, 20 letters, behind the table)
        e.extend_from_slice(b"\0\x01\x01\x32\0\x02\0\0\0\x14\0\0\0\x1A\0\0\0\0");
        e.extend_from_slice(b"2024:05:12 10:30:00\0");
        let mut v = b"\xFF\xD8\xFF\xE1".to_vec();
        v.extend_from_slice(&(e.len() as u16 + 2).to_be_bytes());
        v.extend(e);
        v.extend_from_slice(b"\xFF\xC0\0\x0B\x08\0\x10\0\x10\x01\x01\x11\0");
        v.extend_from_slice(b"\xFF\xDA\0\x08\x01\x01\0\0\x3F\0");
        v.extend((0..fill).map(|i| (i % 200) as u8 + 1));
        v.extend_from_slice(b"\xFF\0\x12\xFF\xD3\x34\xFF\xD9");
        v
    }

    pub fn png() -> Vec<u8> {
        let mut v = b"\x89PNG\r\n\x1A\n\0\0\0\x0DIHDR".to_vec();
        v.extend_from_slice(&[0; 17]);
        v.extend_from_slice(b"\0\0\x03\xE8IDAT");
        v.extend_from_slice(&[7; 1004]);
        v.extend_from_slice(b"\0\0\0\0IEND\xAE\x42\x60\x82");
        v
    }

    fn zip_entry(name: &str, data: &[u8], later: bool) -> Vec<u8> {
        let mut v = b"PK\x03\x04\x14\0".to_vec();
        v.extend_from_slice(&(if later { 8u16 } else { 0 }).to_le_bytes());
        v.extend_from_slice(&[0; 10]);
        let n = if later { 0 } else { data.len() as u32 };
        v.extend_from_slice(&n.to_le_bytes());
        v.extend_from_slice(&n.to_le_bytes());
        v.extend_from_slice(&(name.len() as u16).to_le_bytes());
        v.extend_from_slice(&[0, 0]);
        v.extend_from_slice(name.as_bytes());
        v.extend_from_slice(data);
        if later {
            v.extend_from_slice(b"PK\x07\x08\0\0\0\0");
            v.extend_from_slice(&(data.len() as u32).to_le_bytes());
            v.extend_from_slice(&(data.len() as u32).to_le_bytes());
        }
        v
    }

    pub fn zip(names: &[&str]) -> Vec<u8> {
        let mut v = Vec::new();
        for (i, n) in names.iter().enumerate() {
            v.extend(zip_entry(n, b"some contents, PK and all", i % 2 == 1));
        }
        for n in names {
            let mut e = vec![0u8; 46];
            e[..4].copy_from_slice(b"PK\x01\x02");
            e[28..30].copy_from_slice(&(n.len() as u16).to_le_bytes());
            v.extend(e);
            v.extend_from_slice(n.as_bytes());
        }
        v.extend_from_slice(b"PK\x05\x06");
        v.extend_from_slice(&[0; 16]);
        v.extend_from_slice(&[2, 0]);
        v.extend_from_slice(b"hi");
        v
    }

    pub fn mp4(brand: &[u8; 4], track: &[u8; 4]) -> Vec<u8> {
        let part = |kind: &[u8; 4], body: &[u8]| {
            let mut v = (body.len() as u32 + 8).to_be_bytes().to_vec();
            v.extend_from_slice(kind);
            v.extend_from_slice(body);
            v
        };
        let mut head = vec![0u8; 100];
        head[4..8].copy_from_slice(&(2_082_844_800u32 + 1_715_509_800).to_be_bytes());
        let mut moov = part(b"mvhd", &head);
        let mut track = track.to_vec();
        track.extend_from_slice(&[0; 12]);
        moov.extend(part(b"hdlr", &track));
        let mut v = part(b"ftyp", &[&brand[..], &[0; 4], &brand[..]].concat());
        v.extend(part(b"mdat", &[5; 3000]));
        v.extend(part(b"moov", &moov));
        v
    }

    pub fn pdf(changed: bool) -> Vec<u8> {
        let mut v = b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\nxref\n0 1\ntrailer\nstartxref\n9\n%%EOF\n".to_vec();
        if changed {
            v.extend_from_slice(b"2 0 obj\n<<>>\nendobj\nstartxref\n70\n%%EOF\r\n");
        }
        v
    }

    pub fn doc() -> Vec<u8> {
        let mut v = vec![0u8; 512 * 6];
        v[..8].copy_from_slice(b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1");
        v[28..30].copy_from_slice(&[0xFE, 0xFF]);
        v[30] = 9;
        v[44] = 1;
        v[48] = 1;
        v[68..72].fill(0xFF);
        v[76..512].fill(0xFF);
        v[76..80].fill(0);
        // the table: sector 0 is itself, 1 the names, 2 to 4 the text
        v[512..1024].fill(0xFF);
        for (i, n) in [0xFFFF_FFFDu32, 0xFFFF_FFFE, 3, 4, 0xFFFF_FFFE].iter().enumerate() {
            v[512 + i * 4..516 + i * 4].copy_from_slice(&n.to_le_bytes());
        }
        for (i, name) in ["Root Entry", "WordDocument"].iter().enumerate() {
            let at = 1024 + i * 128;
            for (k, c) in name.encode_utf16().enumerate() {
                v[at + k * 2..at + k * 2 + 2].copy_from_slice(&c.to_le_bytes());
            }
            v[at + 64] = (name.len() * 2 + 2) as u8;
        }
        v
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// Recognise `file` with something else behind it.
    fn look(file: &[u8], behind: &[u8]) -> Option<Hit> {
        let mut d = file.to_vec();
        d.extend_from_slice(behind);
        d.resize((d.len() + 40_000).div_ceil(512) * 512, 0);
        let m = spot(&d)?;
        let n = d.len() as u64;
        let space = Space::new(Arc::new(d), vec![(0, n)]);
        let mut p = Peek::new(&space);
        m(p.from(0))
    }

    /// Recognised, with the right length.
    #[track_caller]
    fn known(file: &[u8], ext: &str, chance: Chance) -> Hit {
        for behind in [&b""[..], b"\0\0\0\0", b"\xFF\x3Bsomething else \xFF\xD8\xFF"] {
            let h = look(file, behind).unwrap_or_else(|| panic!("{ext} was not recognised"));
            assert_eq!((h.len, h.ext, h.chance, h.sure), (file.len() as u64, ext, chance, chance == Chance::Full), "with {behind:?} behind it");
        }
        look(file, b"").unwrap()
    }

    /// One that can be followed to its end.
    #[track_caller]
    fn whole(file: &[u8], ext: &str) -> Hit {
        known(file, ext, Chance::Full)
    }

    /// One that only says how long it is.
    #[track_caller]
    fn says(file: &[u8], ext: &str) -> Hit {
        known(file, ext, Chance::Good)
    }

    #[test]
    fn pictures() {
        assert_eq!(whole(&sample::jpeg(9000), "jpg").time, 1_715_509_800);
        whole(&sample::png(), "png");
        // overwritten from the middle on: what is left of it is still worth having
        let mut j = sample::jpeg(200_000);
        j[100_000..].fill(0);
        let h = look(&j, b"").unwrap();
        assert_eq!((h.len, h.chance), (100_000, Chance::Poor));
        let mut j = sample::jpeg(200_000);
        j[100_000..100_003].copy_from_slice(b"\xFF\x3B\x01");
        assert_eq!(look(&j, b"").map(|h| (h.len, h.chance)), Some((100_000, Chance::Poor)));

        let mut g = b"GIF89a\x01\0\x01\0\x80\0\0".to_vec();
        g.extend_from_slice(&[1; 6]);
        g.extend_from_slice(b"\x21\xF9\x04\0\0\0\0\0\x2C\0\0\0\0\x01\0\x01\0\0\x02\x02\x44\x01\0\x3B");
        whole(&g, "gif");
        let mut b = b"BM".to_vec();
        b.extend_from_slice(&154u32.to_le_bytes());
        b.extend_from_slice(&[0, 0, 0, 0, 54, 0, 0, 0, 40, 0, 0, 0, 5, 0, 0, 0, 5, 0, 0, 0, 1, 0, 24, 0]);
        b.resize(154, 9);
        says(&b, "bmp");
        let mut p = b"8BPS\0\x01\0\0\0\0\0\0\0\x03\0\0\0\x0A\0\0\0\x14\0\x08\0\x03".to_vec();
        p.extend_from_slice(b"\0\0\0\0\0\0\0\x02ab\0\0\0\0\0\0");
        p.resize(p.len() + 600, 1);
        says(&p, "psd");
    }

    #[test]
    fn raw_pictures() {
        // the first table: maker, one strip, and a second table with a bigger picture
        let mut t = b"II\x2A\0\x08\0\0\0".to_vec();
        let tag = |v: &mut Vec<u8>, id: u16, kind: u16, n: u32, x: u32| {
            v.extend_from_slice(&id.to_le_bytes());
            v.extend_from_slice(&kind.to_le_bytes());
            v.extend_from_slice(&n.to_le_bytes());
            v.extend_from_slice(&x.to_le_bytes());
        };
        t.extend_from_slice(&5u16.to_le_bytes());
        tag(&mut t, 0x10F, 2, 18, 200);
        tag(&mut t, 0x111, 4, 1, 300);
        tag(&mut t, 0x117, 4, 1, 50);
        tag(&mut t, 0x132, 2, 20, 220);
        tag(&mut t, 0x14A, 4, 1, 120);
        t.resize(120, 0);
        t.extend_from_slice(&2u16.to_le_bytes());
        tag(&mut t, 0x111, 4, 1, 400);
        tag(&mut t, 0x117, 4, 1, 5000);
        t.resize(200, 0);
        t.extend_from_slice(b"NIKON CORPORATION\0\0\0");
        t.extend_from_slice(b"2024:05:12 10:30:00\0");
        t.resize(5400, 3);
        assert_eq!(says(&t, "nef").time, 1_715_509_800);
        assert_eq!((exif_date("0000:00:00 00:00:00"), exif_date("2024:05:12 99999999999999:30:00")), (0, 0));
    }

    #[test]
    fn sound_and_video() {
        assert_eq!(whole(&sample::mp4(b"isom", b"vide"), "mp4").time, 1_715_509_800);
        whole(&sample::mp4(b"isom", b"soun"), "m4a");
        whole(&sample::mp4(b"qt  ", b"vide"), "mov");
        whole(&sample::mp4(b"heic", b"pict"), "heic");
        // the index is somewhere else
        let mut m = sample::mp4(b"isom", b"vide");
        m.truncate(20 + 3008);
        assert_eq!(look(&m, b"").map(|h| (h.len, h.chance)), Some((3028, Chance::Poor)));
        // the index comes first: that the rest is all there is only what it says
        let m = sample::mp4(b"isom", b"vide");
        says(&[&m[..20], &m[3028..], &m[20..3028]].concat(), "mp4");

        let mut w = b"RIFF".to_vec();
        w.extend_from_slice(&1036u32.to_le_bytes());
        w.extend_from_slice(b"WAVEfmt ");
        w.resize(1044, 2);
        says(&w, "wav");
        // MPEG 1, 128 kbit/s, 44100 Hz: 417 bytes each
        let one: Vec<u8> = [0xFF, 0xFB, 0x90, 0].into_iter().chain(std::iter::repeat(3).take(413)).collect();
        let mut m = b"ID3\x03\0\0\0\0\x01\x00".to_vec();
        m.resize(10 + 128, 0);
        m.extend(one.repeat(6));
        whole(&m, "mp3");
        assert_eq!(whole(&one.repeat(40), "mp3").len, 40 * 417);
        assert!(look(&one.repeat(3), b"").is_none());
        let page = |flags: u8, body: &[u8]| {
            let mut v = b"OggS\0".to_vec();
            v.push(flags);
            v.extend_from_slice(&[0; 20]);
            v.extend_from_slice(&[1, body.len() as u8]);
            v.extend_from_slice(body);
            v
        };
        let o = [page(2, b"OpusHead and more"), page(0, &[1; 200]), page(4, &[2; 90])].concat();
        whole(&o, "opus");
        // FLAC ends where nothing or something else follows, but not at bytes that look a little like it
        let mut f = b"fLaC\0\0\0\x22".to_vec();
        f.resize(42, 1);
        f.extend_from_slice(b"\x84\0\0\x04\0\0\0\0\xFF\xF8");
        f.resize(512 * 9, 0x55);
        f[512 * 3..512 * 3 + 4].copy_from_slice(&[0xFF, 0xFB, 0x90, 0]);
        f[512 * 5..512 * 5 + 2].copy_from_slice(b"BM");
        assert_eq!(look(&f, b"").map(|h| (h.len, h.ext, h.sure)), Some((512 * 9, "flac", false)));
        assert_eq!(look(&f, &sample::jpeg(600)).map(|h| h.len), Some(512 * 9));
        f[8..].fill(0);
        assert!(look(&f, b"").is_none());
        let mut k = b"\x1A\x45\xDF\xA3\x88\x42\x82\x84webm\xEC\x18\x53\x80\x67\x41\0".to_vec();
        k.resize(k.len() + 256, 1);
        says(&k, "webm");
        let mut s = vec![0u8; 188 * 400];
        s.iter_mut().step_by(188).for_each(|b| *b = 0x47);
        assert_eq!(look(&s, b"").map(|h| (h.len, h.ext, h.sure)), Some((s.len() as u64, "ts", true)));
        let mut a = ASF.to_vec();
        a.extend_from_slice(&134u64.to_le_bytes());
        a.extend_from_slice(&[1, 0, 0, 0, 1, 2]);
        a.extend_from_slice(&[0xA1, 0xDC, 0xAB, 0x8C, 0x47, 0xA9, 0xCF, 0x11, 0x8E, 0xE4, 0, 0xC0, 0x0C, 0x20, 0x53, 0x65]);
        a.extend_from_slice(&104u64.to_le_bytes());
        a.extend_from_slice(&[0; 16]);
        a.extend_from_slice(&2000u64.to_le_bytes());
        a.resize(2000, 0);
        says(&a, "wma");
    }

    #[test]
    fn documents_and_archives() {
        whole(&sample::pdf(false), "pdf");
        whole(&sample::pdf(true), "pdf");
        // made for the web (so it says how long it is), and changed after that
        let mut w = b"%PDF-1.5\n1 0 obj\n<</Linearized 1/L 2000/N 1>>\nendobj\n".to_vec();
        w.resize(1994, b' ');
        w.extend_from_slice(b"%%EOF\n");
        whole(&w, "pdf");
        w.extend_from_slice(b"7 0 obj\n<<>>\nendobj\nstartxref\n2000\n%%EOF");
        whole(&w, "pdf");
        // the end of the first one was written over by the second
        let mut two = sample::pdf(false)[..40].to_vec();
        two.resize(1024, b' ');
        two.extend(sample::pdf(true));
        assert_eq!(look(&two, b"").map(|h| (h.len, h.chance, h.sure)), Some((1024, Chance::Poor, false)));
        whole(&sample::zip(&["a.txt", "b/c.txt"]), "zip");
        whole(&sample::zip(&["[Content_Types].xml", "_rels/.rels", "word/document.xml"]), "docx");
        whole(&sample::zip(&["[Content_Types].xml", "xl/workbook.xml"]), "xlsx");
        whole(&sample::doc(), "doc");
        whole(b"{\\rtf1 {\\b bold\\}} text}", "rtf");
        let mut s = b"7z\xBC\xAF\x27\x1C\0\x04\0\0\0\0".to_vec();
        s.extend_from_slice(&100u64.to_le_bytes());
        s.extend_from_slice(&30u64.to_le_bytes());
        s.resize(162, 8);
        assert_eq!(look(&s, b"").map(|h| h.chance), Some(Chance::Poor));
        s[132] = 0x17;
        whole(&s, "7z");
        let mut q = b"SQLite format 3\0\x10\0".to_vec();
        q.resize(28, 0);
        q.extend_from_slice(&2u32.to_be_bytes());
        q.resize(8192, 1);
        says(&q, "sqlite");
        // RAR 4: archive header, one file with data, the end
        let mut r = b"Rar!\x1A\x07\0".to_vec();
        r.extend_from_slice(b"\0\0\x73\0\0\x0D\0\0\0\0\0\0\0");
        r.extend_from_slice(b"\0\0\x74\0\x80\x20\0\x64\0\0\0");
        r.resize(r.len() + 32 - 11 + 100, 4);
        r.extend_from_slice(b"\0\0\x7B\0\x40\x07\0");
        whole(&r, "rar");
        // RAR 5
        let mut r = b"Rar!\x1A\x07\x01\0".to_vec();
        r.extend_from_slice(b"\0\0\0\0\x03\x01\0\0");
        r.extend_from_slice(b"\0\0\0\0\x05\x02\x02\xC8\x01\0");
        r.resize(r.len() + 200, 6);
        r.extend_from_slice(b"\0\0\0\0\x03\x05\0\0");
        whole(&r, "rar");
    }

    #[test]
    fn names_and_noise() {
        assert_eq!(fits("a.JPG", &sample::jpeg(10)), Some(true));
        assert_eq!(fits("a.jpg", b"PK\x03\x04"), Some(false));
        assert_eq!(fits("a.docx", &sample::zip(&["x"])), Some(true));
        assert_eq!(fits("a.mp4", &sample::mp4(b"isom", b"vide")), Some(true));
        assert_eq!(fits("notes.txt", b"hello"), None);
        assert_eq!(fits("no ending", b"hello"), None);
        // damaged files of every kind: whatever comes out, nothing falls over
        let files = [sample::jpeg(3000), sample::png(), sample::zip(&["a", "word/b", "c"]), sample::mp4(b"isom", b"vide"), sample::doc(), sample::pdf(true)];
        let mut seed = 3u64;
        let mut next = || {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (seed >> 33) as usize
        };
        for i in 0..1500 {
            let mut f = files[i % files.len()].clone();
            for _ in 0..3 {
                let at = 12 + next() % (f.len() - 12);
                f[at] = next() as u8;
            }
            f.truncate(20 + next() % f.len());
            look(&f, b"");
        }
    }
}
