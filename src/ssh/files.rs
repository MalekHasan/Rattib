//! SFTP: the server's files, next to this computer's, over the same SSH connection.
//! Copies never replace a file that is already there: the copy gets " (2)".

use super::conn::Client;
use russh::client::Handle;
use russh_sftp::client::fs::Metadata;
use russh_sftp::client::SftpSession;
use russh_sftp::protocol::OpenFlags;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

#[derive(Clone, Debug, PartialEq)]
pub struct Entry {
    pub name: String,
    pub dir: bool,
    pub size: u64,
    /// seconds since 1970 (0 = unknown)
    pub mtime: i64,
}

fn sort(v: &mut [Entry]) {
    v.sort_by(|a, b| b.dir.cmp(&a.dir).then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase())));
}

pub struct Remote {
    sftp: SftpSession,
    /// (the connection must outlive the SFTP channel; none in tests)
    _conn: Option<Arc<Handle<Client>>>,
}

/// The biggest file that opens as text (the box that shows it draws all of it each time).
pub const MAX_TEXT: u64 = 256 * 1024;

/// Size and time of a file when it was read: did anyone change it since?
pub type Stamp = (u64, i64);

fn stamp(m: &Metadata) -> Stamp {
    (m.size.unwrap_or(0), m.mtime.unwrap_or(0) as i64)
}

pub enum Opened {
    /// a link that leads to a folder
    Dir,
    Text(String, Stamp),
    /// not text, too big, or no ordinary file
    Other,
}

fn err(e: impl std::fmt::Display) -> String {
    e.to_string()
}

pub async fn open(conn: Arc<Handle<Client>>) -> Result<Remote, String> {
    let ch = conn.channel_open_session().await.map_err(err)?;
    ch.request_subsystem(true, "sftp").await.map_err(err)?;
    let sftp = SftpSession::new(ch.into_stream()).await.map_err(err)?;
    Ok(Remote { sftp, _conn: Some(conn) })
}

pub fn join(dir: &str, name: &str) -> String {
    if dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}/{name}")
    }
}

pub fn parent(dir: &str) -> String {
    let t = dir.trim_end_matches('/');
    match t.rfind('/') {
        Some(0) | None => "/".into(),
        Some(i) => t[..i].to_string(),
    }
}

/// "name (2).ext", "name (3).ext"… the first that `taken` says is free.
pub fn free_name(name: &str, taken: impl Fn(&str) -> bool) -> String {
    if !taken(name) {
        return name.to_string();
    }
    let (stem, ext) = match name.rfind('.') {
        Some(i) if i > 0 => (&name[..i], &name[i..]),
        _ => (name, ""),
    };
    (2..10_000).map(|n| format!("{stem} ({n}){ext}")).find(|c| !taken(c)).unwrap_or_else(|| format!("{stem} (copy){ext}"))
}

pub type Progress<'a> = &'a (dyn Fn(u64, &str) + Send + Sync);

impl Remote {
    pub async fn home(&self) -> String {
        self.sftp.canonicalize(".").await.unwrap_or_else(|_| "/".into())
    }

    pub async fn list(&self, dir: &str) -> Result<Vec<Entry>, String> {
        let rd = self.sftp.read_dir(dir).await.map_err(err)?;
        let mut v: Vec<Entry> = rd
            .map(|e| {
                let m = e.metadata();
                Entry { name: e.file_name(), dir: e.file_type().is_dir(), size: m.size.unwrap_or(0), mtime: m.mtime.unwrap_or(0) as i64 }
            })
            .filter(|e| e.name != "." && e.name != "..")
            .collect();
        sort(&mut v);
        Ok(v)
    }

    async fn exists(&self, path: &str) -> bool {
        self.sftp.try_exists(path).await.unwrap_or(false)
    }

    pub async fn mkdir(&self, path: &str) -> Result<(), String> {
        self.sftp.create_dir(path).await.map_err(err)
    }

    /// An empty file. Never touches one that is there.
    pub async fn new_file(&self, path: &str) -> Result<(), String> {
        if self.exists(path).await {
            return Err(crate::i18n::tx("في شي بهالاسم هناك.").into());
        }
        let mut f = self.sftp.open_with_flags(path, OpenFlags::CREATE | OpenFlags::EXCLUDE | OpenFlags::WRITE).await.map_err(err)?;
        f.shutdown().await.map_err(err)
    }

    /// Reads a text file.
    pub async fn open_text(&self, path: &str) -> Result<Opened, String> {
        let m = self.sftp.metadata(path).await.map_err(err)?;
        let kind = m.file_type();
        if kind.is_dir() {
            return Ok(Opened::Dir);
        }
        // (a pipe or a device could keep us waiting forever)
        if (m.permissions.is_some() && !kind.is_file()) || m.size.unwrap_or(0) > MAX_TEXT {
            return Ok(Opened::Other);
        }
        let mut bytes = Vec::new();
        // (it may have grown since, or not know its size, as in /proc)
        self.sftp.open(path).await.map_err(err)?.take(MAX_TEXT + 1).read_to_end(&mut bytes).await.map_err(err)?;
        Ok(match String::from_utf8(bytes) {
            Ok(t) if t.len() as u64 <= MAX_TEXT && !t.contains('\0') => Opened::Text(t, stamp(&m)),
            _ => Opened::Other,
        })
    }

    /// Writes a text file that was read when it was `was`. If it is not like that any more
    /// nothing is written, and how it is now comes back.
    pub async fn save_text(&self, path: &str, text: &str, was: Stamp) -> Result<Option<Stamp>, String> {
        let now = stamp(&self.sftp.metadata(path).await.map_err(err)?);
        if now != was {
            return Ok(Some(now));
        }
        // in place: the file keeps its owner and permissions, and a link stays a link
        let mut f = self.sftp.open_with_flags(path, OpenFlags::WRITE | OpenFlags::TRUNCATE).await.map_err(err)?;
        f.write_all(text.as_bytes()).await.map_err(err)?;
        f.shutdown().await.map_err(err)?;
        Ok(None)
    }

    /// Writes a file from memory; `sent` hears how many bytes are there.
    pub async fn put(&self, path: &str, bytes: &[u8], sent: &(dyn Fn(usize) + Send + Sync), cancel: &AtomicBool) -> Result<(), String> {
        let mut f = self.sftp.create(path).await.map_err(err)?;
        let mut n = 0;
        for part in bytes.chunks(128 * 1024) {
            if cancel.load(Relaxed) {
                let _ = f.shutdown().await;
                return Err("cancelled".into());
            }
            f.write_all(part).await.map_err(err)?;
            n += part.len();
            sent(n);
        }
        f.shutdown().await.map_err(err)
    }

    /// A file's contents, at most `max` bytes of them.
    pub async fn read(&self, path: &str, max: u64) -> Result<Vec<u8>, String> {
        let mut v = Vec::new();
        self.sftp.open(path).await.map_err(err)?.take(max).read_to_end(&mut v).await.map_err(err)?;
        Ok(v)
    }

    pub async fn rename(&self, from: &str, to: &str) -> Result<(), String> {
        if self.exists(to).await {
            return Err(crate::i18n::tx("في شي بهالاسم هناك.").into());
        }
        self.sftp.rename(from, to).await.map_err(err)
    }

    /// A file, or a folder with everything in it.
    pub fn remove<'a>(&'a self, path: &'a str, dir: bool) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            if !dir {
                return self.sftp.remove_file(path).await.map_err(err);
            }
            for e in self.list(path).await? {
                self.remove(&join(path, &e.name), e.dir).await?;
            }
            self.sftp.remove_dir(path).await.map_err(err)
        })
    }

    /// Copies a local file or folder into the remote folder `to`.
    pub fn upload<'a>(&'a self, from: &'a Path, to: &'a str, progress: Progress<'a>, cancel: &'a AtomicBool) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let name = from.file_name().map(|n| n.to_string_lossy().into_owned()).ok_or("bad name")?;
            let mut taken = Vec::new();
            for e in self.list(to).await.unwrap_or_default() {
                taken.push(e.name);
            }
            let name = free_name(&name, |n| taken.iter().any(|t| t == n));
            let target = join(to, &name);
            if from.is_dir() {
                self.mkdir(&target).await?;
                let mut items: Vec<PathBuf> = std::fs::read_dir(from).map_err(err)?.flatten().map(|e| e.path()).collect();
                items.sort();
                for p in items {
                    if cancel.load(Relaxed) {
                        return Err("cancelled".into());
                    }
                    self.upload(&p, &target, progress, cancel).await?;
                }
                return Ok(());
            }
            let mut src = tokio::fs::File::open(from).await.map_err(err)?;
            let mut dst = self.sftp.create(&target).await.map_err(err)?;
            let mut buf = vec![0u8; 128 * 1024];
            loop {
                if cancel.load(Relaxed) {
                    let _ = dst.shutdown().await;
                    let _ = self.sftp.remove_file(&target).await;
                    return Err("cancelled".into());
                }
                let n = src.read(&mut buf).await.map_err(err)?;
                if n == 0 {
                    break;
                }
                dst.write_all(&buf[..n]).await.map_err(err)?;
                progress(n as u64, &name);
            }
            dst.shutdown().await.map_err(err)?;
            Ok(())
        })
    }

    /// Copies a remote file or folder into the local folder `to`.
    pub fn download<'a>(&'a self, from: &'a str, dir: bool, to: &'a Path, progress: Progress<'a>, cancel: &'a AtomicBool) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            let name = from.trim_end_matches('/').rsplit('/').next().unwrap_or("file").to_string();
            let name = free_name(&name, |n| to.join(n).exists());
            let target = to.join(&name);
            if dir {
                std::fs::create_dir(&target).map_err(err)?;
                for e in self.list(from).await? {
                    if cancel.load(Relaxed) {
                        return Err("cancelled".into());
                    }
                    self.download(&join(from, &e.name), e.dir, &target, progress, cancel).await?;
                }
                return Ok(());
            }
            let mut src = self.sftp.open(from).await.map_err(err)?;
            let part = to.join(format!(".{name}.part"));
            let mut dst = tokio::fs::File::create(&part).await.map_err(err)?;
            let mut buf = vec![0u8; 128 * 1024];
            loop {
                if cancel.load(Relaxed) {
                    drop(dst);
                    let _ = std::fs::remove_file(&part);
                    return Err("cancelled".into());
                }
                let n = src.read(&mut buf).await.map_err(err)?;
                if n == 0 {
                    break;
                }
                dst.write_all(&buf[..n]).await.map_err(err)?;
                progress(n as u64, &name);
            }
            dst.flush().await.map_err(err)?;
            drop(dst);
            std::fs::rename(&part, &target).map_err(err)?;
            Ok(())
        })
    }

    /// Bytes in a remote file or folder (for the progress bar).
    pub fn size<'a>(&'a self, path: &'a str, dir: bool) -> std::pin::Pin<Box<dyn std::future::Future<Output = u64> + Send + 'a>> {
        Box::pin(async move {
            if !dir {
                return self.sftp.metadata(path).await.map(|m| m.size.unwrap_or(0)).unwrap_or(0);
            }
            let mut n = 0;
            for e in self.list(path).await.unwrap_or_default() {
                n += if e.dir { self.size(&join(path, &e.name), true).await } else { e.size };
            }
            n
        })
    }
}

/// This computer's side.
pub fn local_list(dir: &Path) -> Result<Vec<Entry>, String> {
    let mut v: Vec<Entry> = std::fs::read_dir(dir)
        .map_err(err)?
        .flatten()
        .filter_map(|e| {
            let m = e.metadata().ok()?;
            let name = e.file_name().to_string_lossy().into_owned();
            Some(Entry {
                dir: m.is_dir(),
                size: if m.is_dir() { 0 } else { m.len() },
                mtime: m.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs() as i64).unwrap_or(0),
                name,
            })
        })
        .collect();
    sort(&mut v);
    Ok(v)
}

pub fn local_size(p: &Path) -> u64 {
    match std::fs::symlink_metadata(p) {
        Ok(m) if m.is_dir() => std::fs::read_dir(p).map(|rd| rd.flatten().map(|e| local_size(&e.path())).sum()).unwrap_or(0),
        Ok(m) => m.len(),
        Err(_) => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_paths() {
        assert_eq!(join("/home/u", "a.txt"), "/home/u/a.txt");
        assert_eq!(join("/", "etc"), "/etc");
        assert_eq!(parent("/home/u/"), "/home");
        assert_eq!(parent("/home"), "/");
        assert_eq!(parent("/"), "/");
        let taken = ["a.txt", "a (2).txt", "b"];
        assert_eq!(free_name("a.txt", |n| taken.contains(&n)), "a (3).txt");
        assert_eq!(free_name("b", |n| taken.contains(&n)), "b (2)");
        assert_eq!(free_name("c", |n| taken.contains(&n)), "c");
        assert_eq!(free_name(".bashrc", |n| n == ".bashrc"), ".bashrc (2)");
    }

    /// OpenSSH's own SFTP server, talking to us without a network (skipped where it is not installed).
    #[cfg(unix)]
    #[tokio::test]
    async fn text_files_on_a_real_sftp_server() {
        use std::os::unix::fs::PermissionsExt;
        use std::os::unix::net::UnixStream;
        use std::process::{Command, Stdio};

        let places = ["/usr/lib/openssh/sftp-server", "/usr/libexec/sftp-server", "/usr/libexec/openssh/sftp-server", "/usr/lib/ssh/sftp-server"];
        let Some(server) = places.iter().find(|p| Path::new(p).exists()) else { return };
        let (here, there) = UnixStream::pair().unwrap();
        let io = |s: UnixStream| Stdio::from(std::os::fd::OwnedFd::from(s));
        let mut child = Command::new(server).stdin(io(there.try_clone().unwrap())).stdout(io(there)).spawn().unwrap();
        here.set_nonblocking(true).unwrap();
        let r = Remote { sftp: SftpSession::new(tokio::net::UnixStream::from_std(here).unwrap()).await.unwrap(), _conn: None };

        let d = std::env::temp_dir().join(format!("rattib-sftp-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("folder")).unwrap();
        let at = |n: &str| d.join(n).to_string_lossy().into_owned();

        // a new file is empty, and never replaces one
        r.new_file(&at("new.txt")).await.unwrap();
        assert_eq!(std::fs::read(d.join("new.txt")).unwrap(), b"");
        std::fs::write(d.join("new.txt"), "mine").unwrap();
        assert!(r.new_file(&at("new.txt")).await.is_err());
        assert_eq!(std::fs::read(d.join("new.txt")).unwrap(), b"mine");

        // read and written through a link: still a link, and the file keeps its permissions
        std::fs::write(d.join("app.conf"), "port = 1\nاسم\n").unwrap();
        std::fs::set_permissions(d.join("app.conf"), std::fs::Permissions::from_mode(0o640)).unwrap();
        std::os::unix::fs::symlink(d.join("app.conf"), d.join("link")).unwrap();
        let Opened::Text(text, was) = r.open_text(&at("link")).await.unwrap() else { panic!("not text") };
        assert_eq!(text, "port = 1\nاسم\n");
        assert_eq!(r.save_text(&at("link"), "port = 2\n", was).await.unwrap(), None);
        assert_eq!(std::fs::read_to_string(d.join("app.conf")).unwrap(), "port = 2\n");
        assert_eq!(std::fs::metadata(d.join("app.conf")).unwrap().permissions().mode() & 0o777, 0o640);
        assert!(std::fs::symlink_metadata(d.join("link")).unwrap().file_type().is_symlink());

        // someone else changed it in the meantime: not written over until told so again
        let Opened::Text(_, was) = r.open_text(&at("app.conf")).await.unwrap() else { panic!("not text") };
        std::fs::write(d.join("app.conf"), "changed by someone else").unwrap();
        let now = r.save_text(&at("app.conf"), "x", was).await.unwrap().expect("must notice the change");
        assert_eq!(std::fs::read_to_string(d.join("app.conf")).unwrap(), "changed by someone else");
        assert_eq!(r.save_text(&at("app.conf"), "x", now).await.unwrap(), None);
        assert_eq!(std::fs::read_to_string(d.join("app.conf")).unwrap(), "x");

        // what is not text
        std::fs::write(d.join("bin"), [0x7f, b'E', b'L', b'F', 0, 1]).unwrap();
        std::fs::write(d.join("big"), vec![b'a'; MAX_TEXT as usize + 1]).unwrap();
        assert!(Command::new("mkfifo").arg(d.join("pipe")).status().unwrap().success());
        for n in ["bin", "big", "pipe"] {
            assert!(matches!(r.open_text(&at(n)).await.unwrap(), Opened::Other), "{n}");
        }
        assert!(matches!(r.open_text(&at("folder")).await.unwrap(), Opened::Dir));
        assert!(r.open_text(&at("nothing")).await.is_err());

        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&d);
    }
}
