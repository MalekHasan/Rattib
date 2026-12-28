//! The slow way: go through all of the free space, piece by piece.
//!
//! Three things are looked for there: files that can be recognised by what is in them
//! (`carve`), whole volumes that are no longer in the disk's table (`parts`), and loose
//! entries of an NTFS file table from before the drive was formatted (`ntfs`).

use super::carve::{self, Hit, Peek};
use super::disk::{Buf, Disk};
use super::{chance, check, le32, ntfs, parts, push, push_run, sane, Chance, Ctl, Data, Found, How, Run, Shared, Used, HOLE};
use crate::util::*;
use std::collections::HashSet;
use std::sync::atomic::Ordering::Relaxed;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How much is searched in one go, and how much is read beyond it, so that what starts at
/// the end of a piece is seen whole.
const CHUNK: usize = 4 << 20;
const AHEAD: usize = 16 << 10;
/// Free stretches that lie this close together are read in one go: faster than jumping.
const GAP: u64 = 128 << 10;
/// How long to look into the files of a list that was found on the way.
const LOOK: Duration = Duration::from_secs(60);

// ------------------------------------------------------------------ the free space as one piece

/// The parts of a disk that are searched, seen as one long piece. A file that was written
/// around others, because the free space was in pieces, is in one piece again here.
pub struct Space {
    disk: Arc<dyn Disk>,
    /// (where it starts here, where it is on the disk, how long it is)
    parts: Vec<(u64, u64, u64)>,
    len: u64,
}

impl Space {
    /// `list`: (position on the disk, length), in order.
    pub fn new(disk: Arc<dyn Disk>, list: Vec<(u64, u64)>) -> Space {
        let mut len = 0;
        let mut parts = Vec::with_capacity(list.len());
        for (pos, n) in list.into_iter().filter(|x| x.1 > 0) {
            parts.push((len, pos, n));
            len += n;
        }
        Space { disk, parts, len }
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    /// The parts from the one that holds `at` on.
    fn from(&self, at: u64) -> &[(u64, u64, u64)] {
        let i = self.parts.partition_point(|p| p.0 <= at);
        &self.parts[i.saturating_sub(1)..]
    }

    /// Where a stretch of it is on the disk.
    pub fn runs(&self, at: u64, len: u64) -> Vec<Run> {
        let mut runs = Vec::new();
        let mut left = len;
        for (start, pos, n) in self.from(at) {
            if left == 0 {
                break;
            }
            let skip = (at + (len - left)).saturating_sub(*start);
            let take = n.saturating_sub(skip).min(left);
            push_run(&mut runs, pos + skip, take);
            left -= take;
        }
        runs
    }

    /// The position on the disk.
    pub fn pos(&self, at: u64) -> u64 {
        self.runs(at, 1).first().map_or(0, |r| r.pos)
    }

    /// Read from it; zeros beyond the end. The result is how many bytes could not be read.
    pub fn read(&self, at: u64, buf: &mut [u8]) -> u64 {
        // (position on the disk, position in `buf`, length)
        let mut todo: Vec<(u64, usize, usize)> = Vec::new();
        let mut done = 0;
        for r in self.runs(at, buf.len() as u64) {
            todo.push((r.pos, done, r.len as usize));
            done += r.len as usize;
        }
        buf[done..].fill(0);
        let mut bad = 0;
        let mut tmp = Buf::new(0);
        let mut i = 0;
        while i < todo.len() {
            // as many as lie close together
            let first = todo[i].0;
            let mut end = first + todo[i].2 as u64;
            let mut j = i + 1;
            while j < todo.len() && todo[j].0 >= end && todo[j].0 - end <= GAP && todo[j].0 - first <= CHUNK as u64 {
                end = todo[j].0 + todo[j].2 as u64;
                j += 1;
            }
            if j == i + 1 {
                let (pos, o, n) = todo[i];
                bad += self.disk.read(pos, &mut buf[o..o + n]);
            } else {
                let n = (end - first) as usize;
                if tmp.len() < n {
                    tmp = Buf::new(n);
                }
                bad += self.disk.read(first, &mut tmp[..n]);
                for (pos, o, n) in &todo[i..j] {
                    let from = (pos - first) as usize;
                    buf[*o..o + n].copy_from_slice(&tmp[from..from + n]);
                }
            }
            i = j;
        }
        bad.min(buf.len() as u64)
    }
}

// ------------------------------------------------------------------ the search

/// Search these stretches of a disk. `volume` is what is known if they are the free space of
/// a volume: which clusters are taken, and (NTFS) how big its clusters and entries are.
pub(super) fn search(
    st: &Shared,
    ctl: &Ctl,
    src: u16,
    disk: &Arc<dyn Disk>,
    list: Vec<(u64, u64)>,
    volume: Option<(&Used, Option<(u64, usize)>)>,
) -> Result<(), String> {
    ctl.step("content");
    let used = volume.map(|v| v.0);
    let sizes = volume.and_then(|v| v.1);
    // where a volume usually starts: at the start of a stretch, or at the next full MB
    let mut starts: Vec<u64> = vec![0, 1 << 20];
    starts.extend(list.iter().take(8).flat_map(|(s, _)| [*s, s.div_ceil(1 << 20) << 20]));
    starts.sort_unstable();
    starts.dedup();
    let space = Space::new(disk.clone(), list);
    ctl.begin(space.len());

    // what the lists gave already, by where it starts: nobody needs to see it twice
    let mut known: HashSet<u64> = st.lock().unwrap().found.iter().filter(|f| f.src == src && f.chance == Chance::Full).filter_map(|f| f.data.first()).collect();
    let mut volumes: HashSet<u64> = HashSet::new();
    if volume.is_some() {
        volumes.insert(0);
    }
    // the file tables of the volumes that were found: those entries are no news
    let mut tables: Vec<Run> = Vec::new();
    let mut old = ntfs::Table::default();
    let mut out: Vec<Found> = Vec::new();
    let mut told = Instant::now();
    let mut peek = Peek::new(&space);
    let mut buf = Buf::new(CHUNK + AHEAD);
    let (mut at, mut count, mut silent, mut since) = (0u64, 0u32, 0u64, Instant::now());
    // A file that only says itself how long it is, and where that would be. It is held back until
    // that much was searched: if another file starts inside, this one was written over in part.
    // (Files start where a cluster does. Anything else is a part of this one, like the small
    // picture inside a photo.)
    let mut open: Option<(Found, u64)> = None;
    let (first, cluster) = used.map_or((0, 4096), |u| (u.start, u.cluster));
    while at < space.len() && !ctl.stopped() {
        let len = (space.len() - at).min((CHUNK + AHEAD) as u64) as usize;
        let bad = space.read(at, &mut buf[..len]);
        ctl.bad.fetch_add(bad, Relaxed);
        // nothing at all comes back, and at once: it was unplugged. (A damaged spot takes its time)
        if bad < len as u64 {
            silent = 0;
            since = Instant::now();
        } else {
            silent += 1;
        }
        if silent > 16 && since.elapsed() < Duration::from_secs(silent) {
            out.extend(open.map(|o| o.0));
            push(st, out);
            return Err("drive_gone".into());
        }
        let end = at + len.min(CHUNK) as u64;
        let mut here = at;
        while here < end {
            let b = &buf[(here - at) as usize..len];
            let mut step = 512;
            if open.as_ref().is_some_and(|o| here >= o.1) {
                out.extend(open.take().map(|o| o.0));
            }
            if b.starts_with(b"FILE") {
                if let Some((n, rec)) = entry(b, sizes.map(|x| x.1)) {
                    let pos = space.pos(here);
                    if !tables.iter().any(|t| (t.pos..t.pos + t.len).contains(&pos)) {
                        old.add(n, &rec, true, true);
                    }
                    step = rec.len() as u64;
                }
            } else if starts_volume(b) {
                if let Some((start, fs)) = parts::volume_at(disk, space.pos(here), &b[..512]) {
                    if volumes.insert(start) {
                        tables.extend(fs.table().iter().filter(|r| r.pos != HOLE).map(|r| Run { pos: r.pos + start, len: r.len }));
                        let mine = ctl.child();
                        let its = fs.used();
                        let mut v = fs.read(true, its.as_ref(), src, &mine);
                        v.iter_mut().for_each(|f| shift(f, start, used));
                        check(&**disk, &mut v, &mine, LOOK);
                        known.extend(v.iter().filter(|f| f.chance == Chance::Full).filter_map(|f| f.data.first()));
                        push(st, v);
                    }
                }
            } else if let Some(measure) = carve::spot(b) {
                let pos = space.pos(here);
                let inside = open.is_some() && pos.wrapping_sub(first) % cluster != 0;
                let h = if inside { None } else { measure(peek.from(here)) };
                if let Some(h) = h {
                    if let Some((mut f, _)) = open.take() {
                        f.chance = f.chance.min(Chance::Poor);
                        out.push(f);
                    }
                    if h.sure {
                        // (what is inside a file that is whole is not a file of its own)
                        step = h.len.div_ceil(512).max(1) * 512;
                    }
                    if !known.contains(&pos) {
                        count += 1;
                        let f = nameless(&h, space.runs(here, h.len), count, src);
                        if h.sure {
                            out.push(f);
                        } else {
                            open = Some((f, here + h.len));
                        }
                    }
                }
            }
            here += step;
        }
        at = here;
        ctl.done.store(at.min(space.len()), Relaxed);
        if !out.is_empty() && told.elapsed() > Duration::from_secs(1) {
            push(st, std::mem::take(&mut out));
            told = Instant::now();
        }
    }
    out.extend(open.map(|o| o.0));
    push(st, out);

    // the loose entries: on a volume that was formatted they still tell names and places
    if old.len() > 0 {
        let place = sizes.map(|x| (0, x.0)).or_else(|| old.guess(&**disk, &starts));
        if let Some((start, cluster)) = place {
            let mine = ctl.child();
            let mut v = old.finish(cluster, None, How::Lost, src);
            v.iter_mut().for_each(|f| shift(f, start, used));
            check(&**disk, &mut v, &mine, LOOK);
            push(st, v);
        }
    }
    Ok(())
}

/// The first bytes of a volume, or of the spare copy of them. (Checked in full after this.)
fn starts_volume(b: &[u8]) -> bool {
    b.len() >= 512 && b[510..512] == [0x55, 0xAA] && (&b[3..8] == b"NTFS " || &b[3..8] == b"EXFAT" || &b[82..87] == b"FAT32" || &b[54..57] == b"FAT")
}

/// An entry of an NTFS file table that lies around: (its number, the entry).
fn entry(b: &[u8], size: Option<usize>) -> Option<(u64, Vec<u8>)> {
    let size = size.unwrap_or(if le32(b, 28) == 4096 { 4096 } else { 1024 });
    let mut rec = b.get(..size)?.to_vec();
    if !ntfs::fix(&mut rec) {
        return None;
    }
    Some((le32(&rec, 44) as u64, rec))
}

/// A file of a volume that starts at `start`: where it is on the disk itself. What was
/// written there since by the volume that is there now is gone.
fn shift(f: &mut Found, start: u64, used: Option<&Used>) {
    if let Data::Runs(r) | Data::Packed(r, _) = &mut f.data {
        r.iter_mut().filter(|r| r.pos != HOLE).for_each(|r| r.pos += start);
    }
    if used.is_some() {
        f.chance = f.chance.min(chance(&f.data, true, used));
    }
}

/// A file that was recognised by its contents gets a name of our own.
fn nameless(h: &Hit, runs: Vec<Run>, n: u32, src: u16) -> Found {
    let cat = category(&format!("x.{}", h.ext));
    let kind = match cat {
        CAT_IMAGE => "IMG",
        CAT_VIDEO => "VID",
        CAT_AUDIO => "AUD",
        CAT_DOC => "DOC",
        _ => "FILE",
    };
    Found {
        name: format!("{kind}_{n:05}.{}", h.ext).into(),
        folder: "".into(),
        size: h.len,
        mtime: sane(h.time),
        deleted: 0,
        src,
        how: How::Content,
        chance: h.chance,
        checked: true,
        // (tiny pictures are what web pages are made of)
        junk: cat == CAT_IMAGE && h.len < 10_000,
        dup: false,
        data: Data::Runs(runs.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::super::ntfs::sample::{attr_name, attr_runs, inline, record, Volume as Sample};
    use super::super::places::Place;
    use super::*;
    use crate::recover::{self, list};
    use serde_json::json;

    #[test]
    fn one_piece_out_of_many() {
        let disk: Vec<u8> = (0..2_000_000u32).map(|i| (i % 249) as u8).collect();
        let s = Space::new(Arc::new(disk.clone()), vec![(100, 50), (0, 0), (200, 10), (1_500_000, 1000)]);
        assert_eq!(s.len(), 1060);
        assert_eq!((s.pos(0), s.pos(49), s.pos(50), s.pos(60)), (100, 149, 200, 1_500_000));
        let run = |pos, len| Run { pos, len };
        assert_eq!(s.runs(40, 30), [run(140, 10), run(200, 10), run(1_500_000, 10)]);
        // (the last one ends with the space)
        assert_eq!(s.runs(1050, 100), [run(1_500_990, 10)]);
        let mut b = vec![1u8; 200];
        assert_eq!(s.read(45, &mut b), 0);
        let want: Vec<u8> = [&disk[145..150], &disk[200..210], &disk[1_500_000..1_500_185]].concat();
        assert_eq!(b, want);
        s.read(1055, &mut b);
        assert_eq!((&b[..5], &b[5..]), (&disk[1_500_995..1_501_000], &[0u8; 195][..]));
        let none = Space::new(Arc::new(disk), vec![]);
        assert_eq!((none.len(), none.read(0, &mut b)), (0, 0));
    }

    fn search_image(img: &[u8], tag: &str, deep: bool) -> Shared {
        let p = std::env::temp_dir().join(format!("rattib_deep_{tag}_{}.img", std::process::id()));
        std::fs::write(&p, img).unwrap();
        let st = Shared::default();
        recover::start(&st, vec![Place::image(&p)], deep).unwrap();
        let t0 = Instant::now();
        while st.lock().unwrap().running {
            assert!(t0.elapsed() < Duration::from_secs(60));
            std::thread::sleep(Duration::from_millis(5));
        }
        let _ = std::fs::remove_file(p);
        st
    }

    /// (name, folder, how, chance) of everything that is shown.
    fn shown(st: &Shared) -> Vec<(String, String, String, String)> {
        let l = list(st, &json!({"sort": "name", "gone": true, "junk": true}));
        let s = |v: &serde_json::Value| v.as_str().unwrap().to_string();
        l["items"].as_array().unwrap().iter().map(|i| (s(&i["name"]), s(&i["folder"]), s(&i["how"]), s(&i["chance"]))).collect()
    }

    fn row(name: &str, folder: &str, how: &str, chance: &str) -> (String, String, String, String) {
        (name.into(), folder.into(), how.into(), chance.into())
    }

    #[test]
    fn a_volume_that_was_used_and_formatted() {
        let jpg = carve::sample::jpeg(12_000);
        let size = jpg.len() as u64;
        let mut s = Sample::new();
        // deleted a moment ago: the list still has it
        s.put(24, record(24, 2, 0, 0, &[attr_name(5, 5, 3, "new.jpg"), attr_runs(size, 0, 0, 0, &[(Some(200), 4)])]));
        s.write(200, &jpg);
        // no name any more, and written around another file (cluster 101)
        s.write(100, &jpg[..4096]);
        s.write(102, &jpg[4096..]);
        s.write(101, &[0xAA; 4096]);
        s.take(101, 1);
        // from before the volume was formatted: an entry lies around, and the file
        s.write(150, &record(900, 1, 3, 0, &[attr_name(5, 5, 3, "Photos")]));
        s.write(151, &record(901, 1, 1, 0, &[attr_name(900, 1, 3, "summer.jpg"), attr_runs(size, 0, 0, 0, &[(Some(160), 4)])]));
        s.write(152, &record(902, 1, 1, 0, &[attr_name(900, 1, 3, "note.txt"), inline(b"hi")]));
        // (this one was written over since, by the file in cluster 101)
        s.write(153, &record(903, 1, 1, 0, &[attr_name(900, 1, 3, "over.jpg"), attr_runs(4000, 0, 0, 0, &[(Some(101), 1)])]));
        s.write(160, &jpg);

        let st = search_image(&s.img, "used", false);
        assert_eq!(shown(&st), [row("new.jpg", "", "table", "full")]);
        let st = search_image(&s.img, "deep", true);
        let got = shown(&st);
        assert_eq!(
            got,
            [
                row("IMG_00001.jpg", "", "content", "full"),
                row("new.jpg", "", "table", "full"),
                row("note.txt", "Photos", "lost", "full"),
                row("over.jpg", "Photos", "lost", "gone"),
                row("summer.jpg", "Photos", "lost", "full"),
            ]
        );
        // the nameless one is put together from both pieces
        let g = st.lock().unwrap();
        let f = g.found.iter().find(|f| f.how == How::Content && !f.dup).unwrap();
        assert_eq!((f.data.clone(), f.mtime), (Data::Runs(vec![Run { pos: 100 * 4096, len: 4096 }, Run { pos: 102 * 4096, len: size - 4096 }].into()), 1_715_509_800));
        assert!(g.failed.is_empty(), "{:?}", g.failed);
    }

    #[test]
    fn what_is_inside_and_what_only_looks_like_it() {
        // a recording of 4000 packets: one file, not one for every packet that starts a sector
        let mut d = vec![0u8; 1 << 20];
        d[64 << 10..].iter_mut().step_by(188).take(4000).for_each(|b| *b = 0x47);
        let got = shown(&search_image(&d, "tv", true));
        assert_eq!((got.len(), got[0].3.as_str()), (1, "full"));

        // a WAV that says it is 600,000 bytes long
        let mut d = vec![0u8; 1 << 20];
        let at = 128 << 10;
        d[at..at + 600_008].fill(3);
        d[at..at + 4].copy_from_slice(b"RIFF");
        d[at + 4..at + 8].copy_from_slice(&600_000u32.to_le_bytes());
        d[at + 8..at + 16].copy_from_slice(b"WAVEfmt ");
        let jpg = carve::sample::jpeg(12_000);
        // (a picture in the middle of a cluster is a part of it)
        d[at + 100 * 512..at + 100 * 512 + jpg.len()].copy_from_slice(&jpg);
        let got = shown(&search_image(&d, "wav", true));
        assert_eq!((got.len(), got[0].3.as_str()), (1, "good"));
        // another file starts inside: both are there, and this one is damaged
        let other = at + 64 * 4096;
        d[other..other + jpg.len()].copy_from_slice(&jpg);
        let got = shown(&search_image(&d, "over", true));
        assert_eq!(got.iter().map(|r| r.3.as_str()).collect::<Vec<_>>(), ["poor", "full"], "{got:?}");
    }

    #[test]
    fn a_disk_whose_partition_is_gone() {
        let jpg = carve::sample::jpeg(12_000);
        let mut s = Sample::new();
        s.put(24, record(24, 1, 3, 0, &[attr_name(5, 5, 3, "Work")]));
        s.put(25, record(25, 1, 1, 0, &[attr_name(24, 1, 3, "plan.jpg"), attr_runs(jpg.len() as u64, 0, 0, 0, &[(Some(60), 4)])]));
        s.take(60, 4);
        s.write(60, &jpg);
        s.write(120, &jpg);
        // the table of the disk is empty; the volume starts at 1 MB
        let mut d = vec![0u8; 3 << 20];
        d[1 << 20..2 << 20].copy_from_slice(&s.img);
        let st = search_image(&d, "lost", true);
        assert_eq!(shown(&st), [row("IMG_00001.jpg", "", "content", "full"), row("plan.jpg", "Work", "lost", "full")]);
        // its first sector and its list are damaged as well: only what is in the files is left
        d[1 << 20..(1 << 20) + 20 * 4096].fill(0xEE);
        let st = search_image(&d, "worse", true);
        let got = shown(&st);
        assert_eq!((got.len(), got[0].2.as_str(), got[1].2.as_str()), (2, "content", "content"));
        // nothing on it: that is said, not hidden
        let st = search_image(&vec![0u8; 1 << 20], "empty", false);
        assert_eq!(st.lock().unwrap().failed.len(), 1);
    }

    #[test]
    fn loose_entries_tell_where_their_volume_was() {
        // four photos and their entries, but nothing that says where the volume started
        let jpg = carve::sample::jpeg(3000);
        let start = 1u64 << 20;
        let mut d = vec![0u8; 3 << 20];
        let mut t = ntfs::Table::default();
        for i in 0..4u64 {
            let c = 20 + i * 10;
            let at = (start + c * 4096) as usize;
            d[at..at + jpg.len()].copy_from_slice(&jpg);
            let mut r = record(30 + i, 1, 1, 0, &[attr_name(5, 5, 3, &format!("{i}.jpg")), attr_runs(jpg.len() as u64, 0, 0, 0, &[(Some(c), 1)])]);
            assert!(ntfs::fix(&mut r));
            t.add(30 + i, &r, true, true);
        }
        assert_eq!(t.guess(&d, &[0, start]), Some((start, 4096)));
        assert_eq!(t.guess(&vec![0u8; 100], &[0, start]), None);
    }
}
