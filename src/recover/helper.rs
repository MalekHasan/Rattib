//! Linux and macOS: only root may read a drive directly.
//!
//! The window itself never runs as root. The first time a drive has to be read, the
//! system asks for the administrator's password and starts a second, tiny Rattib
//! (`rattib --read-disk <socket>`) as root. All that one can do is open a drive for
//! reading and pass on what is in it; working out what it means stays with us.

use super::disk::open_device;
use crate::i18n::tx;
use crate::platform;
use std::fs::File;
use std::io::{Error, ErrorKind, Read, Result as Io, Write};
use std::os::unix::fs::{FileExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const OPEN: u8 = 1;
const READ: u8 = 2;
/// the most that is passed on in one go
const MAX: usize = 4 << 20;
/// how long the password window may stay open
const PATIENCE: Duration = Duration::from_secs(180);

pub struct Helper {
    s: Mutex<UnixStream>,
}

static HELPER: Mutex<Option<Arc<Helper>>> = Mutex::new(None);

/// The helper; on first use it is started, which asks for the administrator's password.
pub fn get() -> Result<Arc<Helper>, String> {
    let mut g = HELPER.lock().unwrap();
    if let Some(h) = g.as_ref() {
        return Ok(h.clone());
    }
    let h = Arc::new(Helper { s: Mutex::new(start()?) });
    *g = Some(h.clone());
    Ok(h)
}

impl Helper {
    /// Open a drive: (its number for `read`, size, sector size).
    pub fn open(&self, path: &str) -> Result<(u32, u64, u64), String> {
        self.ask_open(path).unwrap_or_else(|e| {
            // it is gone: the next try starts a new one
            *HELPER.lock().unwrap() = None;
            Err(e.to_string())
        })
    }

    fn ask_open(&self, path: &str) -> Io<Result<(u32, u64, u64), String>> {
        let mut s = self.s.lock().unwrap();
        s.write_all(&[OPEN])?;
        s.write_all(&(path.len() as u16).to_le_bytes())?;
        s.write_all(path.as_bytes())?;
        let mut a = [0u8; 21];
        s.read_exact(&mut a)?;
        let id = u32::from_le_bytes(a[1..5].try_into().unwrap());
        if a[0] == 0 {
            // (here the number is the length of what went wrong)
            let mut text = vec![0u8; id as usize];
            s.read_exact(&mut text)?;
            return Ok(Err(format!("{path}: {}", String::from_utf8_lossy(&text))));
        }
        Ok(Ok((id, u64::from_le_bytes(a[5..13].try_into().unwrap()), u64::from_le_bytes(a[13..21].try_into().unwrap()))))
    }

    pub fn read(&self, id: u32, pos: u64, buf: &mut [u8]) -> Io<usize> {
        let n = buf.len().min(MAX);
        let mut q = [0u8; 17];
        q[0] = READ;
        q[1..5].copy_from_slice(&id.to_le_bytes());
        q[5..13].copy_from_slice(&pos.to_le_bytes());
        q[13..17].copy_from_slice(&(n as u32).to_le_bytes());
        let mut s = self.s.lock().unwrap();
        s.write_all(&q)?;
        let mut a = [0u8; 5];
        s.read_exact(&mut a)?;
        let got = u32::from_le_bytes(a[1..5].try_into().unwrap()) as usize;
        if a[0] == 0 || got > n {
            return Err(Error::from(ErrorKind::Other));
        }
        s.read_exact(&mut buf[..got])?;
        Ok(got)
    }
}

/// Start the helper as root and wait until it calls back.
fn start() -> Result<UnixStream, String> {
    let exe = platform::self_exe()?;
    let dir = platform::data_dir();
    let e = |e: Error| e.to_string();
    std::fs::create_dir_all(&dir).map_err(e)?;
    let _ = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700));
    let sock = dir.join(format!("disk-{}.sock", std::process::id()));
    let _ = std::fs::remove_file(&sock);
    let l = UnixListener::bind(&sock).map_err(e)?;
    let _ = std::fs::set_permissions(&sock, std::fs::Permissions::from_mode(0o600));
    l.set_nonblocking(true).map_err(e)?;
    let r = launch(&exe, &sock).and_then(|child| wait(&l, child));
    let _ = std::fs::remove_file(&sock);
    r
}

fn wait(l: &UnixListener, mut child: Child) -> Result<UnixStream, String> {
    let t0 = Instant::now();
    let mut left: Option<Instant> = None;
    loop {
        match l.accept() {
            Ok((s, _)) => {
                s.set_nonblocking(false).map_err(|e| e.to_string())?;
                // (it ends when we close our side)
                std::thread::spawn(move || child.wait());
                return Ok(s);
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(e) => return Err(e.to_string()),
        }
        if left.is_none() {
            if let Ok(Some(st)) = child.try_wait() {
                match st.code() {
                    // macOS: the program that asked is done, the helper is on its way
                    Some(0) => left = Some(Instant::now()),
                    // the person closed the password window
                    Some(126) => return Err("cancelled".into()),
                    _ if cfg!(target_os = "macos") => return Err("cancelled".into()),
                    _ => return Err(tx("ما قدرنا ناخد صلاحية المسؤول لقراءة القرص.").into()),
                }
            }
        }
        if t0.elapsed() > PATIENCE || left.is_some_and(|t| t.elapsed() > Duration::from_secs(20)) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(tx("ما قدرنا ناخد صلاحية المسؤول لقراءة القرص.").into());
        }
        std::thread::sleep(Duration::from_millis(80));
    }
}

fn quiet(c: &mut Command) -> Result<Child, String> {
    c.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).spawn().map_err(|e| e.to_string())
}

#[cfg(not(target_os = "macos"))]
fn launch(exe: &Path, sock: &Path) -> Result<Child, String> {
    if !platform::has("pkexec") {
        return Err(tx("عشان نقرأ القرص لازم pkexec (من polkit) يكون مركّب، أو شغّل «رتّب» كـ root.").into());
    }
    quiet(Command::new("pkexec").arg(exe).arg("--read-disk").arg(sock))
}

#[cfg(target_os = "macos")]
fn launch(exe: &Path, sock: &Path) -> Result<Child, String> {
    let sh = |p: &Path| format!("'{}'", p.to_string_lossy().replace('\'', r"'\''"));
    let line = format!("{} --read-disk {} > /dev/null 2>&1 &", sh(exe), sh(sock));
    let script = format!("do shell script \"{}\" with administrator privileges", line.replace('\\', "\\\\").replace('"', "\\\""));
    quiet(Command::new("osascript").args(["-e", &script]))
}

// ------------------------------------------------------------------ the helper's side (root)

/// `rattib --read-disk <socket>`
pub fn main(sock: &str) -> i32 {
    match UnixStream::connect(sock) {
        // drives and nothing else, whoever asks
        Ok(s) => serve(s, |p| if p.starts_with("/dev/") && !p.contains("..") { open_device(p) } else { Err(Error::from(ErrorKind::PermissionDenied)) }).map_or(1, |_| 0),
        Err(_) => 1,
    }
}

/// Answer until the other side hangs up.
fn serve(mut s: UnixStream, open: impl Fn(&str) -> Io<(File, u64, u64)>) -> Io<()> {
    let mut files: Vec<File> = Vec::new();
    let mut buf: Vec<u8> = Vec::new();
    loop {
        let mut op = [0u8; 1];
        if s.read_exact(&mut op).is_err() {
            return Ok(());
        }
        if op[0] == OPEN {
            let mut n = [0u8; 2];
            s.read_exact(&mut n)?;
            let mut path = vec![0u8; u16::from_le_bytes(n) as usize];
            s.read_exact(&mut path)?;
            let mut a = [0u8; 21];
            match open(&String::from_utf8_lossy(&path)) {
                Ok((f, len, align)) => {
                    a[0] = 1;
                    a[1..5].copy_from_slice(&(files.len() as u32).to_le_bytes());
                    a[5..13].copy_from_slice(&len.to_le_bytes());
                    a[13..21].copy_from_slice(&align.to_le_bytes());
                    files.push(f);
                    s.write_all(&a)?;
                }
                Err(e) => {
                    let text = e.to_string();
                    a[1..5].copy_from_slice(&(text.len() as u32).to_le_bytes());
                    s.write_all(&a)?;
                    s.write_all(text.as_bytes())?;
                }
            }
        } else {
            let mut q = [0u8; 16];
            s.read_exact(&mut q)?;
            let id = u32::from_le_bytes(q[..4].try_into().unwrap()) as usize;
            let pos = u64::from_le_bytes(q[4..12].try_into().unwrap());
            let n = (u32::from_le_bytes(q[12..].try_into().unwrap()) as usize).min(MAX);
            buf.resize(n.max(buf.len()), 0);
            match files.get(id).map(|f| f.read_at(&mut buf[..n], pos)) {
                Some(Ok(got)) => {
                    s.write_all(&[1])?;
                    s.write_all(&(got as u32).to_le_bytes())?;
                    s.write_all(&buf[..got])?;
                }
                _ => s.write_all(&[0u8; 5])?,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_for_us() {
        let p = std::env::temp_dir().join(format!("rattib_helper_{}.img", std::process::id()));
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 253) as u8).collect();
        std::fs::write(&p, &data).unwrap();
        let (ours, theirs) = UnixStream::pair().unwrap();
        let t = std::thread::spawn(move || {
            serve(theirs, |p| {
                let f = File::open(p)?;
                let n = f.metadata()?.len();
                Ok((f, n, 512))
            })
        });
        let h = Helper { s: Mutex::new(ours) };
        let (id, len, align) = h.open(&p.to_string_lossy()).unwrap();
        assert_eq!((id, len, align), (0, 200_000, 512));
        let mut b = vec![0u8; 1000];
        assert_eq!(h.read(id, 150_000, &mut b).unwrap(), 1000);
        assert_eq!(b, data[150_000..151_000]);
        // the end, a drive that was never opened, a file that is not there
        assert_eq!(h.read(id, 199_990, &mut b).unwrap(), 10);
        assert!(h.read(7, 0, &mut b).is_err());
        assert!(h.open("/nowhere/at/all").unwrap_err().starts_with("/nowhere/at/all: "));
        // it still answers after that, and ends when we hang up
        assert_eq!(h.read(id, 0, &mut b).unwrap(), 1000);
        drop(h);
        t.join().unwrap().unwrap();
        let _ = std::fs::remove_file(p);
    }
}
