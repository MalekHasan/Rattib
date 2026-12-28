//! How a disk is divided, and how to tell that a partition used to be somewhere.

use super::disk::{Disk, Part};
use super::{fat, le32, le64, ntfs, Fs};
use std::sync::Arc;

/// A partition: where it is, in bytes.
#[derive(Clone, Debug, PartialEq)]
pub struct Partition {
    pub start: u64,
    pub len: u64,
    /// part of the machinery (starting up, the maker's recovery system): nobody's files are there
    pub service: bool,
}

/// The first bytes of the kinds of partition nobody keeps files on, as they are on the disk.
const SERVICE: [[u8; 4]; 3] = [
    [0x28, 0x73, 0x2A, 0xC1], // EFI system partition, C12A7328-…
    [0x16, 0xE3, 0xC9, 0xE3], // Microsoft reserved, E3C9E316-…
    [0xA4, 0xBB, 0x94, 0xDE], // Windows recovery, DE94BBA4-…
];

/// The partitions in a disk's table (GPT or MBR), in order. Empty if it has none.
pub fn table(disk: &dyn Disk) -> Vec<Partition> {
    let first = disk.bytes(0, 512);
    if first[510..] != [0x55, 0xAA] {
        return vec![];
    }
    // a GPT has one entry here that covers the whole disk, for programs that do not know better
    if (0..4).any(|i| first[450 + i * 16] == 0xEE) {
        // (the sector size is not written down: the place of its header tells. Where that is
        // damaged, there is a spare one in the last sector)
        for sector in [512u64, 4096] {
            for at in [sector, disk.len().saturating_sub(sector)] {
                let h = disk.bytes(at, 512);
                if &h[..8] == b"EFI PART" {
                    return gpt(disk, &h, sector);
                }
            }
        }
    }
    mbr(disk, &first)
}

fn gpt(disk: &dyn Disk, h: &[u8], sector: u64) -> Vec<Partition> {
    let (at, n, size) = (le64(h, 72), le32(h, 80).min(1024) as usize, le32(h, 84) as usize);
    if !(128..=4096).contains(&size) || at > disk.len() / sector {
        return vec![];
    }
    let t = disk.bytes(at * sector, n * size);
    let mut v: Vec<Partition> = t
        .chunks_exact(size)
        .filter(|e| e[..16].iter().any(|b| *b != 0))
        .filter_map(|e| {
            let (a, b) = (le64(e, 32), le64(e, 40));
            let start = a.checked_mul(sector)?;
            let end = b.checked_add(1)?.checked_mul(sector)?;
            (a > 0 && start < end && start < disk.len()).then(|| Partition { start, len: end.min(disk.len()) - start, service: SERVICE.iter().any(|s| e[..4] == *s) })
        })
        .collect();
    v.sort_by_key(|p| p.start);
    v
}

fn mbr(disk: &dyn Disk, first: &[u8]) -> Vec<Partition> {
    let entry = |b: &[u8], i: usize| {
        let e = &b[446 + i * 16..462 + i * 16];
        (e[0], e[4], le32(e, 8) as u64 * 512, le32(e, 12) as u64 * 512)
    };
    let mut v = Vec::new();
    for i in 0..4 {
        let (boot, kind, start, len) = entry(first, i);
        // (0xEE: there was a GPT, and it is gone. That entry says nothing about where files are)
        if kind == 0 || kind == 0xEE {
            continue;
        }
        // (the first sector of a volume without a table ends in the same two bytes)
        if boot & 0x7F != 0 || start == 0 || len == 0 || start >= disk.len() {
            return vec![];
        }
        if matches!(kind, 0x05 | 0x0F | 0x85) {
            // a chain of tables, each with one partition and the way to the next table
            let mut at = start;
            for _ in 0..128 {
                let b = disk.bytes(at, 512);
                if b[510..] != [0x55, 0xAA] {
                    break;
                }
                let (_, kind, from, len) = entry(&b, 0);
                if kind != 0 && len > 0 {
                    v.push(Partition { start: at + from, len, service: false });
                }
                let (_, kind, next, _) = entry(&b, 1);
                if kind == 0 || next == 0 {
                    break;
                }
                at = start + next;
            }
        } else {
            v.push(Partition { start, len, service: matches!(kind, 0x27 | 0xEF) });
        }
    }
    v.retain(|p| p.start < disk.len());
    for p in &mut v {
        p.len = p.len.min(disk.len() - p.start);
    }
    v.sort_by_key(|p| p.start);
    v
}

/// What is left of `len` bytes after taking out these stretches (in any order).
pub fn holes(len: u64, taken: impl Iterator<Item = (u64, u64)>) -> Vec<(u64, u64)> {
    let mut t: Vec<(u64, u64)> = taken.collect();
    t.sort_unstable();
    let mut out = Vec::new();
    let mut at = 0;
    for (start, n) in t {
        if start > at {
            out.push((at, start.min(len) - at));
        }
        at = at.max(start.saturating_add(n));
        if at >= len {
            return out;
        }
    }
    out.push((at, len - at));
    out
}

/// Does this sector start a volume, or is it the spare copy that NTFS keeps at the end of
/// one and FAT a few sectors in? Then this is where the volume starts, and the volume, as
/// long as its own lists are there too. `pos` is where the sector is on `disk`.
pub(super) fn volume_at(disk: &Arc<dyn Disk>, pos: u64, sector: &[u8]) -> Option<(u64, Fs)> {
    let part = |start: u64, len: u64| -> Arc<dyn Disk> { Arc::new(Part { disk: disk.clone(), start, len: len.min(disk.len().saturating_sub(start)) }) };
    if let Some(b) = ntfs::boot(sector) {
        let starts = [Some(pos), pos.checked_sub(b.len)];
        return starts.into_iter().flatten().find_map(|s| Some((s, Fs::Ntfs(ntfs::Volume::with(part(s, b.len + 512), b)?))));
    }
    let b = fat::boot(sector)?;
    // (the spare one first: its table would be looked for in the wrong place, but close to the right one)
    let starts = [pos.checked_sub(b.spare).filter(|_| b.spare > 0), Some(pos)];
    starts.into_iter().flatten().find_map(|s| Some((s, Fs::Fat(fat::Volume::with(part(s, b.len), b).filter(|v| v.sound())?))))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mbr_entry(img: &mut [u8], at: usize, i: usize, kind: u8, start: u32, len: u32) {
        let o = at + 446 + i * 16;
        img[o + 4] = kind;
        img[o + 8..o + 12].copy_from_slice(&start.to_le_bytes());
        img[o + 12..o + 16].copy_from_slice(&len.to_le_bytes());
        img[at + 510..at + 512].copy_from_slice(&[0x55, 0xAA]);
    }

    fn p(start: u64, len: u64, service: bool) -> Partition {
        Partition { start: start * 512, len: len * 512, service }
    }

    #[test]
    fn reads_both_kinds_of_table() {
        let mut d = vec![0u8; 1000 * 512];
        assert!(table(&d).is_empty());
        mbr_entry(&mut d, 0, 0, 0x07, 10, 100);
        mbr_entry(&mut d, 0, 1, 0x0F, 200, 300);
        mbr_entry(&mut d, 0, 2, 0x27, 900, 500);
        // two more partitions, one behind the other
        mbr_entry(&mut d, 200 * 512, 0, 0x0B, 5, 50);
        mbr_entry(&mut d, 200 * 512, 1, 0x05, 100, 60);
        mbr_entry(&mut d, 300 * 512, 0, 0x07, 1, 40);
        // (the last one claims more than the disk has)
        assert_eq!(table(&d), [p(10, 100, false), p(205, 50, false), p(301, 40, false), p(900, 100, true)]);

        let mut d = vec![0u8; 1000 * 512];
        mbr_entry(&mut d, 0, 0, 0xEE, 1, 999);
        d[512..520].copy_from_slice(b"EFI PART");
        d[512 + 72..512 + 80].copy_from_slice(&2u64.to_le_bytes());
        d[512 + 80..512 + 84].copy_from_slice(&128u32.to_le_bytes());
        d[512 + 84..512 + 88].copy_from_slice(&128u32.to_le_bytes());
        for (i, (kind, a, b)) in [([1u8, 2, 3, 4], 300u64, 399u64), (SERVICE[0], 40, 99)].iter().enumerate() {
            let o = 1024 + i * 128;
            d[o..o + 4].copy_from_slice(kind);
            d[o + 32..o + 40].copy_from_slice(&a.to_le_bytes());
            d[o + 40..o + 48].copy_from_slice(&b.to_le_bytes());
        }
        let t = table(&d);
        assert_eq!(t, [p(40, 60, true), p(300, 100, false)]);
        // its header is damaged: the spare one does, and without that there is no table
        let mut spare = d.clone();
        spare[512..1024].fill(0);
        assert!(table(&spare).is_empty());
        let end = spare.len() - 512;
        spare[end..].copy_from_slice(&d[512..1024]);
        assert_eq!(table(&spare), t);
        assert_eq!(holes(1000 * 512, t.iter().map(|x| (x.start, x.len))), [(0, 40 * 512), (100 * 512, 200 * 512), (400 * 512, 600 * 512)]);
        assert_eq!(holes(10, [(5, 5), (0, 3)].into_iter()), [(3, 2)]);
        assert_eq!(holes(10, std::iter::empty()), [(0, 10)]);
    }

    #[test]
    fn finds_a_lost_volume_from_either_end() {
        let v = ntfs::sample::Volume::new();
        let n = v.img.len();
        let mut d = vec![0u8; 3 * n];
        d[n..2 * n].copy_from_slice(&v.img);
        let disk: Arc<dyn Disk> = Arc::new(d.clone());
        let start = |disk: &Arc<dyn Disk>, pos: usize, sector: &[u8]| volume_at(disk, pos as u64, sector).map(|v| v.0 as usize);
        assert_eq!(start(&disk, n, &d[n..n + 512]), Some(n));
        assert_eq!(start(&disk, 0, &d[..512]), None);
        // its first sector is gone: the spare copy in its last sector tells
        d[n..n + 512].fill(0);
        let end = 2 * n - 512;
        let disk: Arc<dyn Disk> = Arc::new(d.clone());
        assert_eq!(start(&disk, end, &d[end..end + 512]), Some(n));
        // a stray copy with no volume around it
        d[512..1024].copy_from_slice(&v.img[..512]);
        let disk: Arc<dyn Disk> = Arc::new(d.clone());
        assert_eq!(start(&disk, 512, &d[512..1024]), None);
    }
}
