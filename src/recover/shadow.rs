//! What Windows itself still has of deleted files: the Recycle Bin, and restore points.
//!
//! A restore point is a copy of the whole drive as it was on some day. On an SSD this is
//! often the only place where a deleted file still is: the drive wipes the file itself
//! within minutes (TRIM), but not the copy.

#[cfg(not(windows))]
use super::{Ctl, Found, Shared};

#[cfg(not(windows))]
pub fn bin(_root: &str, _src: u16) -> Vec<Found> {
    vec![]
}

#[cfg(not(windows))]
pub fn points(_st: &Shared, _ctl: &Ctl, _root: &str, _src: u16) {}

#[cfg(windows)]
pub use win::{bin, points};

#[cfg(any(windows, test))]
mod walk {
    use crate::recover::{is_junk, ntfs, Chance, Data, Found, How};
    use crate::util::to_unix;
    use std::fs;
    use std::path::Path;
    use std::sync::Arc;

    /// An ordinary file as a find: it was in `folder`, and what is in it is at `path`.
    pub fn found(path: &Path, name: &str, folder: &Arc<str>, md: &fs::Metadata, deleted: i64, src: u16, how: How) -> Found {
        Found {
            name: name.into(),
            folder: folder.clone(),
            size: md.len(),
            mtime: md.modified().map_or(0, to_unix),
            deleted,
            src,
            how,
            chance: Chance::Full,
            checked: true,
            junk: is_junk(folder, name),
            dup: false,
            data: Data::File(path.to_path_buf()),
        }
    }

    fn below(folder: &str, name: &str) -> Arc<str> {
        if folder.is_empty() {
            name.into()
        } else {
            format!("{folder}{}{name}", std::path::MAIN_SEPARATOR).into()
        }
    }

    /// Every file below `dir`, which used to be `folder`. `keep` can leave out folders and files.
    pub fn files(dir: &Path, folder: &Arc<str>, keep: &mut dyn FnMut(&Path, &str, &str, bool) -> bool, out: &mut dyn FnMut(&Path, &str, &Arc<str>, &fs::Metadata)) {
        let mut todo = vec![(dir.to_path_buf(), folder.clone())];
        while let Some((dir, folder)) = todo.pop() {
            for e in fs::read_dir(&dir).into_iter().flatten().flatten() {
                let (Ok(md), name) = (e.metadata(), e.file_name().to_string_lossy().into_owned()) else { continue };
                // (links lead somewhere else: what is there is not in this folder)
                if md.file_type().is_symlink() || !keep(&e.path(), &folder, &name, md.is_dir()) {
                    continue;
                }
                if md.is_dir() {
                    todo.push((e.path(), below(&folder, &name)));
                } else {
                    out(&e.path(), &name, &folder, &md);
                }
            }
        }
    }

    /// The files in one person's part of the Recycle Bin: `$I…` says what `$R…` was.
    pub fn bin(dir: &Path, src: u16, out: &mut Vec<Found>) {
        for e in fs::read_dir(dir).into_iter().flatten().flatten() {
            let file = e.file_name().to_string_lossy().into_owned();
            let Some(key) = file.strip_prefix("$I") else { continue };
            // (a note is a few hundred bytes)
            if e.metadata().map_or(true, |m| m.len() > 1 << 17) {
                continue;
            }
            let Some((was, deleted)) = fs::read(e.path()).ok().and_then(|b| ntfs::bin_note(&b)) else { continue };
            let there = dir.join(format!("$R{key}"));
            let Ok(md) = fs::symlink_metadata(&there) else { continue };
            let (folder, name) = ntfs::split_path(&was);
            let folder: Arc<str> = folder.into();
            if md.is_dir() {
                files(&there, &below(&folder, name), &mut |_, _, _, _| true, &mut |p, n, f, md| out.push(found(p, n, f, md, deleted, src, How::Bin)));
            } else {
                out.push(found(&there, name, &folder, &md, deleted, src, How::Bin));
            }
        }
    }
}

#[cfg(windows)]
mod win {
    use super::walk;
    use crate::recover::{Chance, Ctl, Data, Found, How, Shared};
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::ptr::null_mut;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    /// What is in the Recycle Bin of this drive (`C:\`) right now.
    pub fn bin(root: &str, src: u16) -> Vec<Found> {
        let mut out = Vec::new();
        if !root.is_empty() {
            // one folder for each person who uses this computer
            for e in fs::read_dir(Path::new(root).join("$Recycle.Bin")).into_iter().flatten().flatten() {
                walk::bin(&e.path(), src, &mut out);
            }
        }
        out
    }

    /// The number a volume got when it was formatted. A copy of the volume has the same.
    fn serial(root: &str) -> Option<u32> {
        use windows_sys::Win32::Storage::FileSystem::GetVolumeInformationW;
        let w: Vec<u16> = root.encode_utf16().chain(Some(0)).collect();
        let mut n = 0u32;
        let ok = unsafe { GetVolumeInformationW(w.as_ptr(), null_mut(), 0, &mut n, null_mut(), null_mut(), null_mut(), 0) };
        (ok != 0 && n != 0).then_some(n)
    }

    /// The restore points of this drive, the newest first.
    fn copies(root: &str) -> Vec<PathBuf> {
        let Some(mine) = serial(root) else { return vec![] };
        // (they are numbered; asking for one that is not there takes no time)
        let mut v: Vec<PathBuf> = (1..=2000).map(|n| format!(r"\\?\GLOBALROOT\Device\HarddiskVolumeShadowCopy{n}\")).filter(|p| serial(p) == Some(mine)).map(PathBuf::from).collect();
        v.reverse();
        v
    }

    /// Look in the restore points: for files that are known by name but whose contents are
    /// gone, and for files that people had in their folders then and do not have now.
    pub fn points(st: &Shared, ctl: &Ctl, root: &str, src: u16) {
        let copies = if root.is_empty() { vec![] } else { copies(root) };
        let Some(newest) = copies.first() else { return };
        ctl.step("points");
        let until = Instant::now() + Duration::from_secs(120);
        let late = || ctl.stopped() || Instant::now() > until;

        let wanted: Vec<(usize, PathBuf, u64)> = {
            let g = st.lock().unwrap();
            let mine = g.found.iter().enumerate().filter(|(_, f)| f.src == src && f.how == How::Table && f.chance <= Chance::Poor && !f.junk && !f.folder.starts_with('?'));
            mine.map(|(i, f)| (i, Path::new(&*f.folder).join(&*f.name), f.size)).collect()
        };
        for (i, rel, size) in wanted {
            if late() {
                return;
            }
            // (the same size: it is the file as it was when it was deleted, not an older version)
            let Some(p) = copies.iter().map(|c| c.join(&rel)).find(|p| fs::metadata(p).is_ok_and(|m| m.is_file() && m.len() == size)) else { continue };
            let mut g = st.lock().unwrap();
            if let Some(f) = g.found.get_mut(i) {
                (f.data, f.chance, f.how, f.checked) = (Data::File(p), Chance::Full, How::Point, true);
            }
        }

        let users: Arc<str> = "Users".into();
        let known: std::collections::HashSet<PathBuf> = {
            let g = st.lock().unwrap();
            let mine = g.found.iter().filter(|f| f.src == src && f.chance >= Chance::Good);
            mine.map(|f| Path::new(&*f.folder).join(&*f.name)).collect()
        };
        let mut new = Vec::new();
        let now = Path::new(root);
        // (programs change their own files all the time: only what people made)
        let mut keep = |_: &Path, folder: &str, name: &str, dir: bool| !late() && !(dir && (name.eq_ignore_ascii_case("AppData") || (folder == "Users" && name.eq_ignore_ascii_case("Default"))));
        walk::files(&newest.join("Users"), &users, &mut keep, &mut |p, name, folder, md| {
            let rel = Path::new(&**folder).join(name);
            if md.len() > 0 && !known.contains(&rel) && fs::symlink_metadata(now.join(&rel)).is_err() {
                new.push(walk::found(p, name, folder, md, 0, src, How::Point));
            }
        });
        crate::recover::push(st, new);
    }
}

#[cfg(test)]
mod tests {
    use super::walk;
    use crate::recover::{Chance, Data, Found, How};
    use std::fs;

    #[test]
    fn reads_the_recycle_bin() {
        let dir = std::env::temp_dir().join(format!("rattib_bin_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("$RTRIP01").join("day 1")).unwrap();
        fs::write(dir.join("$RTRIP01").join("day 1").join("a.jpg"), b"a").unwrap();
        fs::write(dir.join("$RNOTE01.txt"), b"hello").unwrap();
        fs::write(dir.join("$RLOST01.txt"), b"no note about this one").unwrap();
        fs::write(dir.join("desktop.ini"), b"x").unwrap();
        let note = |path: &str, when: i64| {
            let w: Vec<u16> = path.encode_utf16().chain(Some(0)).collect();
            let mut v = [2u64, 5, ((when + 11_644_473_600) * 10_000_000) as u64].iter().flat_map(|n| n.to_le_bytes()).collect::<Vec<u8>>();
            v.extend_from_slice(&(w.len() as u32).to_le_bytes());
            v.extend(w.iter().flat_map(|c| c.to_le_bytes()));
            v
        };
        fs::write(dir.join("$INOTE01.txt"), note(r"C:\Users\me\Desktop\ملاحظات.txt", 1_715_509_800)).unwrap();
        fs::write(dir.join("$ITRIP01"), note(r"C:\Users\me\Trip", 1_715_509_900)).unwrap();
        // its file is gone already
        fs::write(dir.join("$IGONE01.txt"), note(r"C:\x.txt", 1)).unwrap();

        let mut v: Vec<Found> = Vec::new();
        walk::bin(&dir, 4, &mut v);
        v.sort_by(|a, b| a.name.cmp(&b.name));
        let sep = std::path::MAIN_SEPARATOR.to_string();
        let got: Vec<(String, String, i64, u64)> = v.iter().map(|f| (f.name.to_string(), f.folder.replace(&sep, "/"), f.deleted, f.size)).collect();
        let row = |name: &str, folder: &str, deleted: i64, size: u64| (name.to_string(), folder.to_string(), deleted, size);
        assert_eq!(got, [row("a.jpg", "Users/me/Trip/day 1", 1_715_509_900, 1), row("ملاحظات.txt", "Users/me/Desktop", 1_715_509_800, 5)]);
        assert!(v.iter().all(|f| f.how == How::Bin && f.chance == Chance::Full && f.src == 4 && !f.junk));
        assert_eq!(v[1].data, Data::File(dir.join("$RNOTE01.txt")));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn walks_a_folder_and_leaves_out_what_it_should() {
        let dir = std::env::temp_dir().join(format!("rattib_walk_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        for d in ["me/Pictures", "me/AppData"] {
            fs::create_dir_all(dir.join(d)).unwrap();
        }
        for f in ["me/Pictures/a.jpg", "me/AppData/b.jpg", "c.txt"] {
            fs::write(dir.join(f), b"x").unwrap();
        }
        let mut got = Vec::new();
        walk::files(&dir, &"Users".into(), &mut |_, _, name, dir| !(dir && name == "AppData"), &mut |_, name, folder, _| got.push(format!("{}/{name}", folder.replace('\\', "/"))));
        got.sort();
        assert_eq!(got, ["Users/c.txt", "Users/me/Pictures/a.jpg"]);
        let _ = fs::remove_dir_all(&dir);
    }
}
