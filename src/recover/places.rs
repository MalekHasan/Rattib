//! Where to look: the drives of this computer, what their disks have beyond them, and
//! image files.

use super::parts;
use crate::platform;
use serde_json::{json, Value};
use std::path::Path;

#[derive(Clone, Debug, Default)]
pub struct Place {
    /// what the window calls it
    pub id: String,
    /// "volume" | "disk" (what no drive covers of it) | "image"
    pub kind: &'static str,
    /// what the system calls it: `\\.\C:`, `/dev/sda1`, or the image's path
    pub path: String,
    /// where it is in use: `C:\`, `/home` ("" = nowhere)
    pub root: String,
    pub label: String,
    pub fs: String,
    pub size: u64,
    pub free: u64,
    pub removable: bool,
    /// an SSD that is told what was deleted, and wipes it (TRIM)
    pub wipes: bool,
    /// of a disk: the stretches that no drive covers
    pub holes: Vec<(u64, u64)>,
}

/// Stretches shorter than this are only the gaps that every disk has between partitions.
const GAP: u64 = 8 << 20;
/// Less than this in all is not worth showing.
const WORTH: u64 = 64 << 20;

impl Place {
    pub fn image(p: &Path) -> Place {
        Place { id: "image".into(), kind: "image", path: p.to_string_lossy().into_owned(), size: std::fs::metadata(p).map_or(0, |m| m.len()), ..Default::default() }
    }

    /// Short, for a list: "C:", "/home", "USB DISK", "card.img".
    pub fn name(&self) -> String {
        if self.kind == "image" {
            return Path::new(&self.path).file_name().map_or_else(|| self.path.clone(), |n| n.to_string_lossy().into_owned());
        }
        match self.root.trim_end_matches('\\') {
            "" if self.label.is_empty() => self.path.clone(),
            "" => self.label.clone(),
            r => r.to_string(),
        }
    }

    pub fn json(&self) -> Value {
        json!({
            "id": self.id, "kind": self.kind, "name": self.name(), "label": self.label, "root": self.root, "fs": self.fs,
            "size": self.size, "free": self.free, "removable": self.removable, "wipes": self.wipes,
        })
    }
}

/// What a disk has that is in none of these stretches, if that is worth a look.
fn beyond(size: u64, taken: impl Iterator<Item = (u64, u64)>) -> Vec<(u64, u64)> {
    let holes: Vec<(u64, u64)> = parts::holes(size, taken).into_iter().filter(|h| h.1 >= GAP).collect();
    if holes.iter().map(|h| h.1).sum::<u64>() >= WORTH {
        holes
    } else {
        vec![]
    }
}

#[cfg(windows)]
pub fn list() -> Vec<Place> {
    use super::disk::{win, Disk, Raw};
    let known = platform::drives();
    let mut out = Vec::new();
    let mut taken: Vec<(u32, u64, u64)> = Vec::new();
    for (letter, removable) in win::letters() {
        let root = format!("{letter}:\\");
        let path = format!(r"\\.\{letter}:");
        taken.extend(win::extents(letter));
        // (Windows cannot read some: a damaged one asks to be formatted. Those need this most)
        let d = known.iter().find(|d| d.root == root);
        let size = d.map_or_else(|| win::partition_len(letter), |d| d.total);
        if size == 0 {
            continue;
        }
        out.push(Place {
            id: format!("vol:{letter}"),
            kind: "volume",
            wipes: win::wipes_deleted(&path),
            path,
            root,
            label: d.map(|d| d.label.clone()).unwrap_or_default(),
            fs: d.map(|d| d.fs.clone()).unwrap_or_default(),
            size,
            free: d.map_or(0, |d| d.free),
            removable,
            holes: vec![],
        });
    }
    if !platform::is_admin() {
        return out;
    }
    let mut misses = 0;
    for n in 0..32 {
        let Some((label, _)) = win::physical(n) else {
            misses += 1;
            if misses > 4 {
                break;
            }
            continue;
        };
        let path = format!(r"\\.\PhysicalDrive{n}");
        let Ok(raw) = Raw::device(&path) else { continue };
        let mut full: Vec<(u64, u64)> = taken.iter().filter(|t| t.0 == n).map(|t| (t.1, t.2)).collect();
        full.extend(parts::table(&raw).iter().filter(|p| p.service).map(|p| (p.start, p.len)));
        let holes = beyond(raw.len(), full.into_iter());
        if !holes.is_empty() {
            out.push(Place { id: format!("disk:{n}"), kind: "disk", wipes: win::wipes_deleted(&path), path, label, size: holes.iter().map(|h| h.1).sum(), holes, ..Default::default() });
        }
    }
    out
}

#[cfg(target_os = "linux")]
pub fn list() -> Vec<Place> {
    let real = |dev: &str| std::fs::canonicalize(dev).map_or_else(|_| dev.to_string(), |p| p.to_string_lossy().into_owned());
    let used: Vec<(String, String, String)> = platform::volumes().into_iter().map(|(dev, at, fs)| (real(&dev), at, fs)).collect();
    let drives = platform::drives();
    let mut out = Vec::new();
    for (dev, at, fs) in &used {
        // (the small ones that start the computer are not listed anywhere)
        let Some(d) = drives.iter().find(|d| d.root == *at) else { continue };
        out.push(Place {
            id: format!("vol:{dev}"),
            kind: "volume",
            path: dev.clone(),
            root: at.clone(),
            label: d.label.clone(),
            fs: fs.clone(),
            size: d.total,
            free: d.free,
            removable: d.kind == "removable",
            wipes: wipes(dev),
            holes: vec![],
        });
    }
    // what is there but not in use, and the space between partitions
    for e in std::fs::read_dir("/sys/block").into_iter().flatten().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if ["loop", "ram", "zram", "sr", "fd", "dm-", "md", "nbd"].iter().any(|p| name.starts_with(p)) {
            continue;
        }
        let disk = e.path();
        let (size, removable) = (number(&disk.join("size")) * 512, number(&disk.join("removable")) != 0);
        let model = std::fs::read_to_string(disk.join("device/model")).unwrap_or_default().trim().to_string();
        let mut full: Vec<(u64, u64)> = Vec::new();
        let mut idle: Vec<(String, u64)> = Vec::new();
        for p in std::fs::read_dir(&disk).into_iter().flatten().flatten().filter(|p| p.path().join("partition").exists()) {
            let (part, len) = (p.file_name().to_string_lossy().into_owned(), number(&p.path().join("size")) * 512);
            full.push((number(&p.path().join("start")) * 512, len));
            idle.push((part, len));
        }
        let whole = full.is_empty();
        if whole {
            idle.push((name.clone(), size));
        }
        for (part, len) in idle {
            let dev = format!("/dev/{part}");
            // (something may be built on top of it: encryption, LVM)
            let busy = used.iter().any(|u| u.0 == dev) || std::fs::read_dir(format!("/sys/class/block/{part}/holders")).is_ok_and(|mut d| d.next().is_some());
            if !busy && len >= WORTH {
                out.push(Place { id: format!("vol:{dev}"), kind: "volume", wipes: wipes(&dev), label: part, path: dev, size: len, removable, ..Default::default() });
            }
        }
        let holes = if whole { vec![] } else { beyond(size, full.into_iter()) };
        if !holes.is_empty() {
            let dev = format!("/dev/{name}");
            out.push(Place { id: format!("disk:{name}"), kind: "disk", wipes: wipes(&dev), path: dev, label: if model.is_empty() { name } else { model }, size: holes.iter().map(|h| h.1).sum(), removable, holes, ..Default::default() });
        }
    }
    out
}

/// A number in a file of /sys (0 if there is none).
#[cfg(target_os = "linux")]
fn number(p: &Path) -> u64 {
    std::fs::read_to_string(p).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0)
}

/// Is the drive this is on an SSD that is told what was deleted?
#[cfg(target_os = "linux")]
fn wipes(dev: &str) -> bool {
    let Some(name) = Path::new(dev).file_name() else { return false };
    let Ok(at) = std::fs::canonicalize(Path::new("/sys/class/block").join(name)) else { return false };
    // (a partition is a folder inside its disk's)
    let queue = [Some(at.as_path()), at.parent()].into_iter().flatten().map(|p| p.join("queue")).find(|q| q.is_dir());
    queue.is_some_and(|q| number(&q.join("rotational")) == 0 && number(&q.join("discard_max_bytes")) > 0)
}

/// macOS: drives that were plugged in. (The Mac's own disk is encrypted: below its files
/// there is nothing to be read.)
#[cfg(target_os = "macos")]
pub fn list() -> Vec<Place> {
    let drives = platform::drives();
    platform::volumes()
        .into_iter()
        .filter(|(dev, at, fs)| at.starts_with("/Volumes/") && dev.starts_with("/dev/disk") && fs != "apfs")
        .filter_map(|(dev, at, fs)| {
            let d = drives.iter().find(|d| d.root == at)?;
            Some(Place {
                id: format!("vol:{dev}"),
                kind: "volume",
                path: dev.replacen("/dev/disk", "/dev/rdisk", 1),
                label: d.label.clone(),
                root: at,
                fs,
                size: d.total,
                free: d.free,
                removable: true,
                ..Default::default()
            })
        })
        .collect()
}

#[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
pub fn list() -> Vec<Place> {
    vec![]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        let p = |kind, path: &str, root: &str, label: &str| Place { kind, path: path.into(), root: root.into(), label: label.into(), ..Default::default() }.name();
        assert_eq!(p("volume", r"\\.\C:", r"C:\", "Windows"), "C:");
        assert_eq!(p("volume", "/dev/sda2", "/", "System"), "/");
        assert_eq!(p("volume", "/dev/sdb1", "", "sdb1"), "sdb1");
        assert_eq!(p("disk", r"\\.\PhysicalDrive1", "", "WD Blue"), "WD Blue");
        assert_eq!(p("disk", r"\\.\PhysicalDrive1", "", ""), r"\\.\PhysicalDrive1");
        assert_eq!(Place::image(&Path::new("some").join("card.img")).name(), "card.img");
    }

    #[test]
    fn only_what_is_worth_a_look() {
        const MB: u64 = 1 << 20;
        // the gaps at both ends of a disk with one partition
        assert!(beyond(1000 * MB, [(MB, 996 * MB)].into_iter()).is_empty());
        assert_eq!(beyond(1000 * MB, [(MB, 499 * MB)].into_iter()), [(500 * MB, 500 * MB)]);
        assert!(beyond(1000 * MB, [(20 * MB, 980 * MB)].into_iter()).is_empty());
    }

    /// What this computer has (prints; nothing is changed): `cargo test places_here -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn places_here() {
        for p in list() {
            println!("{:<18} {:<7} {:<12} {:<10} {:>7} MB  wipes: {}  {:?}", p.id, p.kind, p.name(), p.fs, p.size >> 20, p.wipes, p.holes);
        }
    }
}
