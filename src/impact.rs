//! What a removal would do, worked out before anybody is asked to agree to it.
//!
//! When a language model asks to remove something, the person at this computer
//! reads this in the approval window first (see `approve`): how many files go
//! and of what kind, whether any of it was changed lately, and what goes along
//! with it (a program's settings, the copy in the cloud, work that was never
//! pushed). It only looks; nothing here removes anything.

use crate::index::{self, Index};
use crate::platform;
use crate::util::*;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Component, Path};
use std::sync::RwLock;
use std::time::Instant;

/// What goes if one item goes. Travels to the approval window as JSON.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Impact {
    /// the id of one of Rattib's clean-up suggestions ("temp", "browser"…); empty for a file or folder
    pub plan: String,
    pub folder: bool,
    /// the files that go (1 for a file), and the space they take on this disk
    pub files: u64,
    pub bytes: u64,
    /// there are more than that: counting took too long, or a folder could not be read
    pub more: bool,
    /// what people miss most, among those files
    pub images: u64,
    pub videos: u64,
    pub audio: u64,
    pub docs: u64,
    /// when any of it was last changed (0: not known)
    pub changed: i64,
    /// a program keeps its settings or data there
    pub app_data: bool,
    /// code projects in it (folders with a .git)
    pub projects: u64,
    /// the cloud drive it is in ("OneDrive"): with sync on, it goes there too
    pub synced: String,
}

impl Impact {
    fn add_file(&mut self, name: &str, bytes: u64, changed: i64) {
        self.files += 1;
        self.bytes += bytes;
        self.changed = self.changed.max(changed);
        match category(name) {
            CAT_IMAGE => self.images += 1,
            CAT_VIDEO => self.videos += 1,
            CAT_AUDIO => self.audio += 1,
            CAT_DOC => self.docs += 1,
            _ => {}
        }
    }

    fn and(mut self, o: Impact) -> Impact {
        self.files += o.files;
        self.bytes += o.bytes;
        self.more |= o.more;
        self.images += o.images;
        self.videos += o.videos;
        self.audio += o.audio;
        self.docs += o.docs;
        self.changed = self.changed.max(o.changed);
        self.projects += o.projects;
        self
    }

    fn add_from_disk(&mut self, name: &str, md: &fs::Metadata) {
        // (a file that is only in the cloud takes no space here)
        let bytes = if index::cloud_flag(md) != 0 { 0 } else { index::file_size(md) };
        self.add_file(name, bytes, md.modified().map(to_unix).unwrap_or(0));
    }
}

/// What goes if the file or folder `p` goes. Counted on the disk, since the scan
/// may be hours old; a folder that is not counted by `until` is taken from the scan.
pub fn of(p: &Path, scan: &RwLock<Option<Index>>, until: Instant) -> Impact {
    let mut i = on_disk(p, until);
    if i.more {
        let known = scan.read().unwrap().as_ref().and_then(|ix| in_scan(ix, p));
        if let Some(k) = known {
            if k.files > i.files {
                i = k;
            }
        }
    }
    i.app_data = is_app_data(p);
    i.synced = cloud_drive(p).to_string();
    i
}

fn on_disk(p: &Path, until: Instant) -> Impact {
    let mut i = Impact::default();
    let Ok(md) = fs::symlink_metadata(p) else { return i };
    let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
    if md.is_dir() {
        i = walk(p, until);
        i.folder = true;
        i.projects += (name == ".git") as u64;
    } else {
        i.add_from_disk(&name, &md);
    }
    i
}

/// Everything below `dir`, until the time is up. Links are not followed: what they point to stays.
fn walk(dir: &Path, until: Instant) -> Impact {
    let mut here = Impact::default();
    let entries = match fs::read_dir(dir) {
        Ok(rd) if Instant::now() < until => rd,
        _ => {
            here.more = true;
            return here;
        }
    };
    let mut inside = Vec::new();
    for e in entries.flatten() {
        let Ok(kind) = e.file_type() else { continue };
        if kind.is_dir() {
            here.projects += (e.file_name() == ".git") as u64;
            inside.push(e.path());
        } else if !kind.is_symlink() {
            if let Ok(md) = e.metadata() {
                here.add_from_disk(&e.file_name().to_string_lossy(), &md);
            }
        }
    }
    inside.par_iter().map(|d| walk(d, until)).reduce(Impact::default, Impact::and).and(here)
}

/// The same for a folder as the last scan has it.
fn in_scan(ix: &Index, p: &Path) -> Option<Impact> {
    let d = ix.find_dir(p)? as usize;
    let mut i = Impact { folder: true, ..Default::default() };
    for f in &ix.files[ix.dirs[d].file_start as usize..ix.dirs[d].file_sub_end as usize] {
        if f.live() {
            i.add_file(&f.name, f.disk(), f.mtime);
        }
    }
    i.projects = ix.dirs[d..ix.dirs[d].sub_end as usize].iter().filter(|x| x.live() && &*x.name == ".git").count() as u64;
    Some(i)
}

/// The names in a path, in lower case.
fn names(p: &Path) -> impl Iterator<Item = String> + '_ {
    p.components().filter_map(|c| match c {
        Component::Normal(n) => Some(n.to_string_lossy().to_lowercase()),
        _ => None,
    })
}

/// Do programs keep their settings and data here? (Not their caches: those they make again.)
fn is_app_data(p: &Path) -> bool {
    if names(p).any(|n| n == "temp" || n == "tmp" || n.contains("cache")) {
        return false;
    }
    if cfg!(windows) && names(p).any(|n| n == "appdata" || n == "programdata") {
        return true;
    }
    // something hidden right in the home folder (~/.ssh, ~/.config, ~/.mozilla…), or ~/Library on a Mac
    let top = p.strip_prefix(platform::home()).ok().and_then(|rest| names(rest).next());
    top.is_some_and(|n| n.starts_with('.') || (cfg!(target_os = "macos") && n == "library"))
}

/// The cloud drive whose folder this is in, by the name such folders have.
fn cloud_drive(p: &Path) -> &'static str {
    for n in names(p) {
        match n.as_str() {
            "google drive" | "googledrive" | "my drive" => return "Google Drive",
            "iclouddrive" | "icloud drive" | "mobile documents" => return "iCloud",
            _ if n == "onedrive" || n.starts_with("onedrive - ") => return "OneDrive",
            _ if n == "dropbox" || n.starts_with("dropbox (") => return "Dropbox",
            _ => {}
        }
    }
    ""
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::time::Duration;

    fn sample(tag: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rattib_impact_{tag}_{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("site").join(".git")).unwrap();
        fs::create_dir_all(d.join("photos").join("2024")).unwrap();
        fs::write(d.join("site").join(".git").join("HEAD"), b"ref").unwrap();
        fs::write(d.join("site").join("notes.md"), vec![1u8; 100]).unwrap();
        fs::write(d.join("photos").join("a.jpg"), vec![2u8; 1000]).unwrap();
        fs::write(d.join("photos").join("2024").join("b.PNG"), vec![3u8; 2000]).unwrap();
        fs::write(d.join("photos").join("2024").join("c.mp4"), vec![4u8; 5000]).unwrap();
        d
    }

    fn soon() -> Instant {
        Instant::now() + Duration::from_secs(60)
    }

    #[test]
    fn counts_what_is_there_now() {
        let d = sample("now");
        let ix = index::scan(&[d.clone()], &index::Progress::default(), 1);
        // added after the scan: it goes too, so it counts
        fs::write(d.join("photos").join("new.jpg"), vec![5u8; 10]).unwrap();
        let scan = RwLock::new(Some(ix));

        let i = of(&d, &scan, soon());
        assert!(i.folder && !i.more, "{i:?}");
        assert_eq!((i.files, i.bytes), (6, 8113), "{i:?}");
        assert_eq!((i.images, i.videos, i.audio, i.docs, i.projects), (3, 1, 0, 1, 1), "{i:?}");
        assert!(now_unix() - i.changed < 3600, "{i:?}");

        let i = of(&d.join("photos").join("a.jpg"), &scan, soon());
        assert_eq!((i.folder, i.files, i.bytes, i.images), (false, 1, 1000, 1), "{i:?}");

        // no time to count: as the scan has it (without the new file)
        let i = of(&d, &scan, Instant::now() - Duration::from_millis(1));
        assert_eq!((i.folder, i.more, i.files, i.images, i.projects), (true, false, 5, 2, 1), "{i:?}");
        // and without a scan it says that there is more
        let i = of(&d, &RwLock::new(None), Instant::now() - Duration::from_millis(1));
        assert!(i.folder && i.more, "{i:?}");
        let _ = fs::remove_dir_all(&d);
    }

    #[test]
    fn knows_the_places_that_matter() {
        let home = platform::home();
        let (settings, cache) = if cfg!(windows) {
            (home.join("AppData").join("Roaming").join("Some App"), home.join("AppData").join("Local").join("npm-cache"))
        } else {
            (home.join(".config").join("some-app"), home.join(".cache").join("pip"))
        };
        assert!(is_app_data(&settings));
        assert!(is_app_data(&home.join(".ssh").join("id_ed25519")));
        assert!(!is_app_data(&cache));
        assert!(!is_app_data(&home.join("Desktop").join("work")));
        assert_eq!(cloud_drive(&home.join("OneDrive").join("a.txt")), "OneDrive");
        assert_eq!(cloud_drive(&home.join("OneDrive - Company").join("a.txt")), "OneDrive");
        assert_eq!(cloud_drive(&home.join("Dropbox").join("x")), "Dropbox");
        assert_eq!(cloud_drive(&home.join("Desktop").join("a.txt")), "");
    }

    #[test]
    fn survives_the_trip_to_the_window() {
        let i = Impact { folder: true, files: 3, bytes: 9, images: 2, changed: 1700000000, synced: "OneDrive".into(), ..Default::default() };
        let text = serde_json::to_string(&i).unwrap();
        assert_eq!(serde_json::from_str::<Impact>(&text).unwrap(), i);
        // what is missing is simply not known
        assert_eq!(serde_json::from_str::<Impact>(r#"{"files": 3}"#).unwrap(), Impact { files: 3, ..Default::default() });
    }
}
