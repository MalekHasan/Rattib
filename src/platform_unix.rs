//! Linux and macOS versions of the OS-specific bits.
//!
//! Desktop helpers go through the tools every desktop ships (`xdg-open`,
//! `zenity`/`kdialog`, `gio`, `open`, `osascript`) instead of linking GUI
//! toolkits, so one binary runs on any distribution.

use super::*;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::process::{Command, Stdio};
use std::sync::{Mutex, OnceLock};

const MAC: bool = cfg!(target_os = "macos");

fn space(p: &Path) -> (u64, u64) {
    use std::os::unix::ffi::OsStrExt;
    let Ok(c) = std::ffi::CString::new(p.as_os_str().as_bytes()) else { return (0, 0) };
    unsafe {
        let mut s: libc::statvfs = std::mem::zeroed();
        if libc::statvfs(c.as_ptr(), &mut s) == 0 {
            let f = s.f_frsize as u64;
            return (s.f_blocks as u64 * f, s.f_bavail as u64 * f);
        }
    }
    (0, 0)
}

/// How much more fits where this folder is (None: that cannot be told).
pub fn free_at(dir: &Path) -> Option<u64> {
    let (total, free) = space(dir);
    (total > 0).then_some(free)
}

/// Is there a program with this name on the PATH?
pub fn has(cmd: &str) -> bool {
    std::env::var_os("PATH").is_some_and(|p| std::env::split_paths(&p).any(|d| d.join(cmd).is_file()))
}

/// What a command printed, if it ran and succeeded.
fn out(cmd: &str, args: &[&str]) -> Option<String> {
    let o = Command::new(cmd).args(args).stdin(Stdio::null()).stderr(Stdio::null()).output().ok()?;
    o.status.success().then(|| String::from_utf8_lossy(&o.stdout).into_owned())
}

/// Start a program and let it live on its own.
fn spawn(cmd: &str, args: &[&std::ffi::OsStr]) -> Result<(), String> {
    Command::new(cmd)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|e| format!("{cmd}: {e}"))
}

fn xdg(var: &str, fallback: &str) -> PathBuf {
    env_path(var).filter(|p| p.is_absolute()).unwrap_or_else(|| home().join(fallback))
}

// ------------------------------------------------------------- drives

/// `\040` and friends in /proc/mounts
#[cfg(target_os = "linux")]
fn unescape_mount(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 3 < b.len() {
            if let Ok(n) = u8::from_str_radix(&s[i + 1..i + 4], 8) {
                out.push(n);
                i += 4;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(target_os = "linux")]
fn mounts() -> Vec<Drive> {
    const REAL: [&str; 20] = [
        "ext2", "ext3", "ext4", "btrfs", "xfs", "f2fs", "zfs", "bcachefs", "jfs", "reiserfs", "ntfs", "ntfs3", "fuseblk", "vfat", "exfat",
        "hfsplus", "apfs", "udf", "iso9660", "overlay",
    ];
    let mut v: Vec<Drive> = Vec::new();
    let text = std::fs::read_to_string("/proc/self/mounts").unwrap_or_default();
    for line in text.lines() {
        let mut f = line.split(' ');
        let (Some(_dev), Some(mp), Some(fs)) = (f.next(), f.next(), f.next()) else { continue };
        let mp = unescape_mount(mp);
        if !REAL.contains(&fs) || (fs == "overlay" && mp != "/") {
            continue;
        }
        let hidden = ["/boot", "/snap", "/var/lib", "/var/snap", "/sys", "/proc", "/dev", "/efi", "/nix/store", "/run/"];
        if mp != "/" && hidden.iter().any(|h| mp.starts_with(h)) && !mp.starts_with("/run/media/") {
            continue;
        }
        if v.iter().any(|d| d.root == mp) {
            continue;
        }
        let (total, free) = space(Path::new(&mp));
        // tiny volumes (EFI and the like) aren't where the space went
        if total == 0 || (mp != "/" && total < 512 << 20) {
            continue;
        }
        let label = if mp == "/" { "System".to_string() } else { Path::new(&mp).file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default() };
        let removable = mp.starts_with("/media/") || mp.starts_with("/run/media/") || matches!(fs, "vfat" | "exfat" | "udf" | "iso9660");
        v.push(Drive { root: mp, label, fs: fs.to_string(), total, free, kind: if removable { "removable" } else { "fixed" } });
    }
    v.sort_by_key(|d| (d.root != "/", d.root.clone()));
    v
}

#[cfg(target_os = "macos")]
fn mounts() -> Vec<Drive> {
    let mut v = Vec::new();
    let (total, free) = space(Path::new("/"));
    // the startup disk shows up in /Volumes as a link to "/"
    let mut name = "Macintosh HD".to_string();
    let mut others = Vec::new();
    for e in std::fs::read_dir("/Volumes").into_iter().flatten().flatten() {
        let n = e.file_name().to_string_lossy().into_owned();
        if n.starts_with('.') {
            continue;
        }
        match e.file_type() {
            Ok(t) if t.is_symlink() => name = n,
            Ok(t) if t.is_dir() => others.push((n, e.path())),
            _ => {}
        }
    }
    v.push(Drive { root: "/".into(), label: name, fs: "apfs".into(), total, free, kind: "fixed" });
    for (n, p) in others {
        let (total, free) = space(&p);
        if total > 0 {
            v.push(Drive { root: p.to_string_lossy().into_owned(), label: n, fs: String::new(), total, free, kind: "removable" });
        }
    }
    v
}

/// What is in use: (device, where, file system).
#[cfg(target_os = "linux")]
pub fn volumes() -> Vec<(String, String, String)> {
    let text = std::fs::read_to_string("/proc/self/mounts").unwrap_or_default();
    let mut v: Vec<(String, String, String)> = Vec::new();
    for line in text.lines() {
        let mut f = line.split(' ');
        let (Some(dev), Some(mp), Some(fs)) = (f.next(), f.next(), f.next()) else { continue };
        let dev = unescape_mount(dev);
        // (the first place is the real one, further ones are views of it)
        if dev.starts_with("/dev/") && !dev.starts_with("/dev/loop") && !v.iter().any(|x| x.0 == dev) {
            v.push((dev, unescape_mount(mp), fs.to_string()));
        }
    }
    v
}

#[cfg(target_os = "macos")]
pub fn volumes() -> Vec<(String, String, String)> {
    let text = |b: &[libc::c_char]| unsafe { std::ffi::CStr::from_ptr(b.as_ptr()) }.to_string_lossy().into_owned();
    let mut v = Vec::new();
    for d in mounts() {
        let Ok(c) = std::ffi::CString::new(d.root.as_bytes()) else { continue };
        let mut s: libc::statfs = unsafe { std::mem::zeroed() };
        if unsafe { libc::statfs(c.as_ptr(), &mut s) } == 0 {
            v.push((text(&s.f_mntfromname), d.root, text(&s.f_fstypename)));
        }
    }
    v
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
fn mounts() -> Vec<Drive> {
    let (total, free) = space(Path::new("/"));
    vec![Drive { root: "/".into(), label: "System".into(), fs: String::new(), total, free, kind: "fixed" }]
}

pub fn drives() -> Vec<Drive> {
    let mut v = mounts();
    if v.is_empty() {
        let (total, free) = space(Path::new("/"));
        v.push(Drive { root: "/".into(), label: "System".into(), fs: String::new(), total, free, kind: "fixed" });
    }
    // a quick scan of just the personal files
    let h = home();
    let hs = h.to_string_lossy().into_owned();
    if !v.iter().any(|d| d.root == hs) {
        let (total, free) = space(&h);
        v.push(Drive { root: hs, label: "Home".into(), fs: String::new(), total, free, kind: "folder" });
    }
    v
}

pub fn is_admin() -> bool {
    unsafe { libc::geteuid() == 0 }
}

// ------------------------------------------------------------- opening things

#[allow(dead_code)]
pub fn open_url(url: &str) -> Result<(), String> {
    spawn(if MAC { "open" } else { "xdg-open" }, &[url.as_ref()])
}

pub fn open_path(p: &Path) -> Result<(), String> {
    spawn(if MAC { "open" } else { "xdg-open" }, &[p.as_os_str()])
}

/// Show the file selected in the file manager.
pub fn reveal(p: &Path) -> Result<(), String> {
    if MAC {
        return spawn("open", &["-R".as_ref(), p.as_os_str()]);
    }
    // the freedesktop file-manager interface (Files, Dolphin, Nemo, Thunar… implement it)
    let uri = format!("file://{}", url_path(p));
    let ok = has("dbus-send")
        && Command::new("dbus-send")
            .args(["--session", "--print-reply", "--dest=org.freedesktop.FileManager1", "--type=method_call", "/org/freedesktop/FileManager1", "org.freedesktop.FileManager1.ShowItems"])
            .arg(format!("array:string:{uri}"))
            .arg("string:")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
    if ok {
        Ok(())
    } else {
        open_path(p.parent().unwrap_or(p))
    }
}

fn url_path(p: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    let mut s = String::new();
    for &b in p.as_os_str().as_bytes() {
        if b.is_ascii_alphanumeric() || b"/-_.~".contains(&b) {
            s.push(b as char);
        } else {
            s.push_str(&format!("%{b:02X}"));
        }
    }
    s
}

// ------------------------------------------------------------- trash

pub fn trash(paths: &[PathBuf]) -> Result<(), String> {
    trash::delete_all(paths).map_err(|e| e.to_string())
}

/// The trash takes everything here: what cannot go there is an error, and stays.
pub fn bin_takes(_p: &Path, _size: u64) -> bool {
    true
}

fn trash_dir() -> PathBuf {
    if MAC {
        home().join(".Trash")
    } else {
        xdg("XDG_DATA_HOME", ".local/share").join("Trash")
    }
}

/// (bytes, items) waiting in the trash. On macOS the folder is private
/// unless Rattib has "Full Disk Access": then this reads as empty.
pub fn recycle_bin_info() -> (u64, u64) {
    let files = if MAC { trash_dir() } else { trash_dir().join("files") };
    let items = std::fs::read_dir(&files).map(|r| r.flatten().filter(|e| !MAC || e.file_name() != ".DS_Store").count() as u64).unwrap_or(0);
    if items == 0 {
        return (0, 0);
    }
    (crate::junk::tree_size(&files).0, items)
}

pub fn empty_recycle_bin() -> Result<(), String> {
    if MAC {
        // Finder owns the trash (asks once for permission to control Finder)
        let ok = Command::new("osascript").args(["-e", "tell application \"Finder\" to empty trash"]).stdin(Stdio::null()).output().map_err(|e| e.to_string())?;
        return if ok.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&ok.stderr).trim().to_string()) };
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        let items = trash::os_limited::list().map_err(|e| e.to_string())?;
        trash::os_limited::purge_all(items).map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub fn elevate(_page: &str) -> Result<(), String> {
    Err("not supported".into())
}

pub fn tool(_name: &str) -> Result<String, String> {
    Err("Windows only".into())
}

// ------------------------------------------------------------- dialogs

/// Run a dialog program and return what it printed (None: cancelled or missing).
#[cfg(not(target_os = "macos"))]
fn dialog(zenity: &[&str], kdialog: &[&str]) -> Option<String> {
    let run = |cmd: &str, args: &[&str]| -> Option<String> {
        let o = Command::new(cmd).args(args).stdin(Stdio::null()).stderr(Stdio::null()).output().ok()?;
        o.status.success().then(|| String::from_utf8_lossy(&o.stdout).trim_end_matches('\n').to_string()).filter(|s| !s.is_empty())
    };
    if has("zenity") {
        run("zenity", zenity)
    } else if has("kdialog") {
        run("kdialog", kdialog)
    } else {
        None
    }
}

/// Can we show a "choose a folder / files" window here?
pub fn can_pick() -> bool {
    MAC || has("zenity") || has("kdialog")
}

pub fn pick_folder() -> Option<PathBuf> {
    pick_folder_for("Rattib")
}

pub fn pick_folder_for(title: &str) -> Option<PathBuf> {
    #[cfg(target_os = "macos")]
    {
        rfd::FileDialog::new().set_title(title).pick_folder()
    }
    #[cfg(not(target_os = "macos"))]
    {
        let h = home().to_string_lossy().into_owned();
        dialog(&["--file-selection", "--directory", "--title", title], &["--title", title, "--getexistingdirectory", &h]).map(PathBuf::from)
    }
}

pub fn pick_files(title: &str) -> Vec<PathBuf> {
    // tests and the screenshot tool choose a file this way
    if let Some(p) = std::env::var_os("RATTIB_PICK") {
        return vec![PathBuf::from(p)];
    }
    #[cfg(target_os = "macos")]
    {
        rfd::FileDialog::new().set_title(title).pick_files().unwrap_or_default()
    }
    #[cfg(not(target_os = "macos"))]
    {
        let h = home().to_string_lossy().into_owned();
        dialog(&["--file-selection", "--multiple", "--separator=\n", "--title", title], &["--title", title, "--getopenfilename", &h, "--multiple", "--separate-output"])
            .map(|s| s.lines().filter(|l| !l.is_empty()).map(PathBuf::from).collect())
            .unwrap_or_default()
    }
}

pub fn message_box(title: &str, text: &str) {
    eprintln!("{title}: {text}");
    if std::env::var_os("RATTIB_SHOTS").is_some() {
        return;
    }
    if MAC {
        let script = format!("display dialog {} with title {} buttons {{\"OK\"}} default button 1 with icon caution", apple_str(text), apple_str(title));
        let _ = Command::new("osascript").args(["-e", &script]).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).status();
    } else if has("zenity") {
        let _ = Command::new("zenity").args(["--error", "--no-markup", "--title", title, "--text", text]).stdin(Stdio::null()).stderr(Stdio::null()).status();
    } else if has("kdialog") {
        let _ = Command::new("kdialog").args(["--title", title, "--error", text]).stdin(Stdio::null()).stderr(Stdio::null()).status();
    }
}

/// A desktop notification (best effort).
pub fn notify(title: &str, text: &str) {
    if MAC {
        let script = format!("display notification {} with title {}", apple_str(text), apple_str(title));
        let _ = spawn("osascript", &["-e".as_ref(), script.as_ref()]);
    } else if has("notify-send") {
        let _ = spawn("notify-send", &["-a".as_ref(), "Rattib".as_ref(), "-i".as_ref(), "rattib".as_ref(), title.as_ref(), text.as_ref()]);
    }
}

/// A string literal for AppleScript.
fn apple_str(s: &str) -> String {
    format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\""))
}

// ------------------------------------------------------------- clipboard

/// The system clipboard; kept alive because on X11 the copied text lives in
/// the process that copied it.
static CLIPBOARD: Mutex<Option<arboard::Clipboard>> = Mutex::new(None);
/// Used when there is no display (tests, screenshots): (change counter, text).
static MEMORY: Mutex<(u32, String)> = Mutex::new((0, String::new()));
/// No change counter on these systems: (counter, hash of the text last seen).
static SEEN: Mutex<(u32, u64)> = Mutex::new((0, 0));

fn with_clipboard<R>(f: impl FnOnce(&mut arboard::Clipboard) -> Option<R>) -> Option<R> {
    if std::env::var_os("RATTIB_SHOTS").is_some() || cfg!(test) {
        return None;
    }
    let mut g = CLIPBOARD.lock().unwrap();
    if g.is_none() {
        *g = arboard::Clipboard::new().ok();
    }
    f(g.as_mut()?)
}

pub fn set_clipboard(text: &str) -> Result<(), String> {
    if with_clipboard(|c| c.set_text(text.to_string()).ok()).is_some() {
        return Ok(());
    }
    let mut m = MEMORY.lock().unwrap();
    m.0 += 1;
    m.1 = text.to_string();
    Ok(())
}

pub fn get_clipboard() -> Option<String> {
    with_clipboard(|c| Some(c.get_text().unwrap_or_default())).or_else(|| Some(MEMORY.lock().unwrap().1.clone())).filter(|s| !s.is_empty())
}

/// Goes up whenever the clipboard's text changes.
pub fn clipboard_seq() -> u32 {
    match with_clipboard(|c| Some(c.get_text().unwrap_or_default())) {
        Some(t) => {
            let h = xxhash_rust::xxh3::xxh3_64(t.as_bytes());
            let mut s = SEEN.lock().unwrap();
            if s.1 != h {
                s.1 = h;
                s.0 += 1;
            }
            s.0
        }
        None => MEMORY.lock().unwrap().0,
    }
}

// ------------------------------------------------------------- one running copy

static WAKE: OnceLock<fn()> = OnceLock::new();

/// What to do when Rattib is started again while it already runs.
pub fn on_wake(f: fn()) {
    let _ = WAKE.set(f);
}

fn sock_path() -> PathBuf {
    data_dir().join("app.sock")
}

/// Returns false if another copy is already running (and asks it to show its window).
pub fn single_instance(_titles: &[&str], force: bool) -> bool {
    if std::env::var_os("RATTIB_SHOTS").is_some() {
        return true;
    }
    let path = sock_path();
    if !force {
        if let Ok(mut s) = UnixStream::connect(&path) {
            let _ = s.write_all(b"show\n");
            return false;
        }
    }
    let _ = std::fs::create_dir_all(data_dir());
    let _ = std::fs::remove_file(&path);
    if let Ok(l) = UnixListener::bind(&path) {
        std::thread::spawn(move || {
            for c in l.incoming().flatten() {
                let mut line = String::new();
                let _ = BufReader::new(c).read_line(&mut line);
                if line.trim() == "show" {
                    if let Some(f) = WAKE.get() {
                        f();
                    }
                }
            }
        });
    }
    true
}

#[allow(dead_code)]
pub fn set_parent_hwnd(_h: isize) {}
pub fn set_dark_titlebar(_dark: bool) {}
pub fn attention() {}

// ------------------------------------------------------------- "install" (Linux: applications menu)

fn desktop_file() -> PathBuf {
    xdg("XDG_DATA_HOME", ".local/share").join("applications").join("rattib.desktop")
}

fn installed_bin() -> PathBuf {
    home().join(".local").join("bin").join("rattib")
}

/// Is Rattib in the applications menu? (On macOS the app bundle is the installation.)
pub fn is_installed() -> bool {
    MAC || desktop_file().is_file()
}

pub fn can_install() -> bool {
    !MAC
}

/// (Windows only so far: the desktop without its wallpaper while it is being shared.)
pub struct CalmDesktop;

pub fn calm_desktop() -> Option<CalmDesktop> {
    None
}

pub fn restore_desktop() {}

/// The installed copy, if there is one (its path stays put; a download may be moved or deleted).
/// (Windows only: unix replaces a running program by renaming over it.)
pub fn tidy_install() {}

pub fn installed_exe() -> Option<PathBuf> {
    Some(installed_bin()).filter(|p| !MAC && p.is_file())
}

/// The program's own file (the AppImage itself when packaged as one).
pub fn self_exe() -> Result<PathBuf, String> {
    env_path("APPIMAGE").filter(|p| p.is_file()).map(Ok).unwrap_or_else(|| std::env::current_exe().map_err(|e| e.to_string()))
}

/// Copy Rattib to ~/.local/bin and add it to the applications menu.
pub fn install() -> Result<String, String> {
    if MAC {
        return Err("Drag Rattib into the Applications folder".into());
    }
    let src = self_exe()?;
    let dest = installed_bin();
    let e = |e: std::io::Error| e.to_string();
    if src != dest {
        std::fs::create_dir_all(dest.parent().unwrap()).map_err(e)?;
        // replace a running copy safely: write next to it, then rename over it
        let tmp = dest.with_extension("new");
        std::fs::copy(&src, &tmp).map_err(e)?;
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755)).map_err(e)?;
        std::fs::rename(&tmp, &dest).map_err(e)?;
    }
    let icons = xdg("XDG_DATA_HOME", ".local/share").join("icons/hicolor/256x256/apps");
    std::fs::create_dir_all(&icons).map_err(e)?;
    std::fs::write(icons.join("rattib.png"), include_bytes!("../res/rattib.png")).map_err(e)?;
    let df = desktop_file();
    std::fs::create_dir_all(df.parent().unwrap()).map_err(e)?;
    std::fs::write(&df, desktop_entry(&dest, false)).map_err(e)?;
    let _ = Command::new("update-desktop-database").arg(df.parent().unwrap()).stdin(Stdio::null()).stderr(Stdio::null()).status();
    Ok(dest.to_string_lossy().into_owned())
}

pub fn desktop_entry(exe: &Path, background: bool) -> String {
    format!(
        "[Desktop Entry]\nType=Application\nName=Rattib\nName[ar]=رتّب\nGenericName=Disk cleaner and remote control\nComment=Find files instantly, free up disk space, remote control\nComment[ar]=دوّر على ملفاتك بلحظة، نظّف الديسك، وتحكّم عن بعد\nExec=\"{}\"{}\nIcon=rattib\nTerminal=false\nCategories=Utility;System;FileTools;\nStartupWMClass=rattib\n",
        exe.display(),
        if background { " --background" } else { "" }
    )
}

// ------------------------------------------------------------- installed programs

fn date(unix: i64) -> String {
    if unix <= 0 {
        return String::new();
    }
    // days since 1970 -> civil date
    let z = unix.div_euclid(86400) + 719468;
    let era = z.div_euclid(146097);
    let doe = z.rem_euclid(146097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if m <= 2 { 1 } else { 0 };
    format!("{y:04}{m:02}{d:02}")
}

fn mtime(p: &Path) -> i64 {
    std::fs::metadata(p).map(|m| m.mtime()).unwrap_or(0)
}

/// `Name=` of a .desktop file (the plain one, not a translation).
#[cfg(not(target_os = "macos"))]
fn desktop_name(p: &Path) -> Option<String> {
    let text = std::fs::read_to_string(p).ok()?;
    let mut main = false;
    let mut name = None;
    for l in text.lines() {
        if l.starts_with('[') {
            main = l.trim() == "[Desktop Entry]";
        } else if main {
            if let Some(v) = l.strip_prefix("Name=") {
                name = Some(v.trim().to_string());
            } else if l.trim() == "NoDisplay=true" || l.trim() == "Type=Link" {
                return None;
            }
        }
    }
    name.filter(|n| !n.is_empty())
}

/// Menu entries in /usr/share/applications: (file, name shown in the menu).
#[cfg(not(target_os = "macos"))]
fn menu_entries() -> Vec<(String, String)> {
    let mut v = Vec::new();
    for e in std::fs::read_dir("/usr/share/applications").into_iter().flatten().flatten() {
        let p = e.path();
        if p.extension().is_some_and(|x| x == "desktop") {
            if let Some(n) = desktop_name(&p) {
                v.push((p.to_string_lossy().into_owned(), n));
            }
        }
    }
    v
}

#[allow(dead_code)]
fn person(s: &str) -> String {
    s.split('<').next().unwrap_or("").trim().to_string()
}

/// "1.2 GB", "340,5 MB", "12 kB" -> KiB
#[cfg(not(target_os = "macos"))]
fn parse_size_kb(s: &str) -> u64 {
    let s = s.trim().replace(',', ".").replace('\u{a0}', " ");
    let (num, unit) = match s.find(|c: char| c.is_alphabetic()) {
        Some(i) => (s[..i].trim(), s[i..].trim().to_ascii_lowercase()),
        None => (s.as_str(), String::new()),
    };
    let n: f64 = num.parse().unwrap_or(0.0);
    let mul = match unit.chars().next() {
        Some('g') => 1024.0 * 1024.0,
        Some('m') => 1024.0,
        Some('k') => 1.0,
        Some('b') => 1.0 / 1024.0,
        _ => 1.0,
    };
    (n * mul) as u64
}

#[cfg(not(target_os = "macos"))]
fn apps_dpkg(v: &mut Vec<AppInfo>, menu: &[(String, String)]) {
    if !has("dpkg-query") || menu.is_empty() {
        return;
    }
    // which package put each menu entry there ("pkg: /usr/share/applications/x.desktop")
    let Some(owners) = out("dpkg-query", &["-S", "/usr/share/applications/*.desktop"]) else { return };
    let mut names: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    for l in owners.lines() {
        let Some((pkgs, file)) = l.split_once(": ") else { continue };
        let Some((_, label)) = menu.iter().find(|(f, _)| f == file.trim()) else { continue };
        for p in pkgs.split(", ") {
            let p = p.split(':').next().unwrap_or(p).trim();
            names.entry(p.to_string()).or_insert_with(|| label.clone());
        }
    }
    let Some(all) = out("dpkg-query", &["-W", "-f=${Package}\\t${Version}\\t${Installed-Size}\\t${Maintainer}\\t${db:Status-Abbrev}\\t${Essential}\\t${Priority}\\n"]) else { return };
    for l in all.lines() {
        let f: Vec<&str> = l.split('\t').collect();
        if f.len() < 7 || !f[4].starts_with("ii") {
            continue;
        }
        let Some(label) = names.get(f[0]) else { continue };
        // never offer to remove what the system needs
        let core = f[5].trim() == "yes" || matches!(f[6].trim(), "required" | "important");
        let list = ["", ":amd64", ":arm64", ":all"].iter().map(|a| PathBuf::from(format!("/var/lib/dpkg/info/{}{a}.list", f[0]))).find(|p| p.exists());
        v.push(AppInfo {
            key: format!("apt:{}", f[0]),
            name: label.clone(),
            publisher: person(f[3]),
            version: f[1].to_string(),
            size_kb: f[2].trim().parse().unwrap_or(0),
            install_date: list.map(|p| date(mtime(&p))).unwrap_or_default(),
            location: String::new(),
            can_uninstall: !core && has("pkexec"),
        });
    }
}

#[cfg(not(target_os = "macos"))]
fn apps_rpm(v: &mut Vec<AppInfo>, menu: &[(String, String)]) {
    if has("dpkg-query") || !has("rpm") || menu.is_empty() {
        return;
    }
    let files: Vec<&str> = menu.iter().map(|(f, _)| f.as_str()).collect();
    let mut args = vec!["-qf", "--qf", "%{NAME}\\t%{VERSION}\\t%{SIZE}\\t%{VENDOR}\\t%{INSTALLTIME}\\n"];
    args.extend(files.iter());
    // rpm answers in the order of the files given
    let Some(o) = Command::new("rpm").args(&args).stdin(Stdio::null()).stderr(Stdio::null()).output().ok().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()) else {
        return;
    };
    let remover = ["dnf", "zypper", "yum"].iter().any(|c| has(c)) && has("pkexec");
    let mut seen = std::collections::HashSet::new();
    for (l, (_, label)) in o.lines().zip(menu) {
        let f: Vec<&str> = l.split('\t').collect();
        if f.len() < 5 || !seen.insert(f[0].to_string()) {
            continue;
        }
        v.push(AppInfo {
            key: format!("rpm:{}", f[0]),
            name: label.clone(),
            publisher: f[3].replace("(none)", ""),
            version: f[1].to_string(),
            size_kb: f[2].parse::<u64>().unwrap_or(0) / 1024,
            install_date: date(f[4].parse().unwrap_or(0)),
            location: String::new(),
            can_uninstall: remover,
        });
    }
}

#[cfg(not(target_os = "macos"))]
fn apps_pacman(v: &mut Vec<AppInfo>, menu: &[(String, String)]) {
    if !has("pacman") || has("dpkg-query") || has("rpm") || menu.is_empty() {
        return;
    }
    let mut seen = std::collections::HashSet::new();
    for (file, label) in menu {
        let Some(pkg) = out("pacman", &["-Qqo", file]).map(|s| s.trim().to_string()).filter(|s| !s.is_empty()) else { continue };
        if !seen.insert(pkg.clone()) {
            continue;
        }
        let info = out("pacman", &["-Qi", &pkg]).unwrap_or_default();
        let field = |k: &str| info.lines().find(|l| l.starts_with(k)).and_then(|l| l.split_once(':')).map(|x| x.1.trim().to_string()).unwrap_or_default();
        v.push(AppInfo {
            key: format!("pacman:{pkg}"),
            name: label.clone(),
            publisher: person(&field("Packager")),
            version: field("Version"),
            size_kb: parse_size_kb(&field("Installed Size")),
            install_date: String::new(),
            location: String::new(),
            can_uninstall: has("pkexec"),
        });
    }
}

#[cfg(not(target_os = "macos"))]
fn apps_flatpak(v: &mut Vec<AppInfo>) {
    let Some(o) = has("flatpak").then(|| out("flatpak", &["list", "--app", "--columns=name,application,version,size,installation"])).flatten() else { return };
    for l in o.lines() {
        let f: Vec<&str> = l.split('\t').collect();
        if f.len() < 5 || f[1].is_empty() {
            continue;
        }
        v.push(AppInfo {
            key: format!("flatpak:{}:{}", f[4].trim(), f[1].trim()),
            name: f[0].trim().to_string(),
            publisher: "Flatpak".into(),
            version: f[2].trim().to_string(),
            size_kb: parse_size_kb(f[3]),
            install_date: String::new(),
            location: String::new(),
            can_uninstall: true,
        });
    }
}

#[cfg(not(target_os = "macos"))]
fn apps_snap(v: &mut Vec<AppInfo>) {
    let Some(o) = has("snap").then(|| out("snap", &["list"])).flatten() else { return };
    for l in o.lines().skip(1) {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() < 5 {
            continue;
        }
        let notes = f.get(5).copied().unwrap_or("");
        // the plumbing every snap needs isn't an "app"
        if ["base", "core", "snapd", "os", "kernel", "gadget"].iter().any(|n| notes.split(',').any(|x| x == *n)) || f[0].starts_with("gnome-") || f[0].starts_with("gtk-common") || f[0] == "bare" {
            continue;
        }
        let file = PathBuf::from(format!("/var/lib/snapd/snaps/{}_{}.snap", f[0], f[2]));
        v.push(AppInfo {
            key: format!("snap:{}", f[0]),
            name: f[0].to_string(),
            publisher: format!("Snap · {}", f[4].trim_end_matches(['*', '✓'])),
            version: f[1].to_string(),
            size_kb: std::fs::metadata(&file).map(|m| m.len() / 1024).unwrap_or(0),
            install_date: date(mtime(&file)),
            location: String::new(),
            can_uninstall: true,
        });
    }
}

/// `<key>…</key><string>value</string>` in an XML Info.plist.
#[cfg(target_os = "macos")]
fn plist_value(text: &str, key: &str) -> Option<String> {
    let i = text.find(&format!("<key>{key}</key>"))?;
    let rest = &text[i..];
    let a = rest.find("<string>")? + 8;
    let b = rest[a..].find("</string>")? + a;
    Some(rest[a..b].trim().to_string())
}

#[cfg(target_os = "macos")]
fn apps_mac(v: &mut Vec<AppInfo>) {
    for dir in [PathBuf::from("/Applications"), home().join("Applications")] {
        for e in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            let p = e.path();
            if p.extension().is_none_or(|x| x != "app") {
                continue;
            }
            let name = p.file_stem().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            // binary plists are left to `defaults`, which reads both kinds
            let info = p.join("Contents/Info.plist");
            let text = std::fs::read_to_string(&info).unwrap_or_default();
            let get = |k: &str| {
                plist_value(&text, k).or_else(|| out("defaults", &["read", &p.join("Contents/Info").to_string_lossy(), k]).map(|s| s.trim().to_string())).unwrap_or_default()
            };
            let id = get("CFBundleIdentifier");
            v.push(AppInfo {
                key: format!("app:{}", p.display()),
                name,
                publisher: if id.starts_with("com.apple.") { "Apple".into() } else { id.split('.').nth(1).unwrap_or("").to_string() },
                version: get("CFBundleShortVersionString"),
                size_kb: 0,
                install_date: date(mtime(&p)),
                location: p.to_string_lossy().into_owned(),
                // Apple's own apps are part of the system
                can_uninstall: !id.starts_with("com.apple."),
            });
        }
    }
    // sizes: measured here (the index may not cover /Applications)
    use rayon::prelude::*;
    v.par_iter_mut().for_each(|a| a.size_kb = crate::junk::tree_size(Path::new(&a.location)).0 / 1024);
}

pub fn installed_apps() -> Vec<AppInfo> {
    let mut v = Vec::new();
    #[cfg(target_os = "macos")]
    apps_mac(&mut v);
    #[cfg(not(target_os = "macos"))]
    {
        let menu = menu_entries();
        apps_dpkg(&mut v, &menu);
        apps_rpm(&mut v, &menu);
        apps_pacman(&mut v, &menu);
        apps_flatpak(&mut v);
        apps_snap(&mut v);
    }
    v
}

/// Run a command to the end; its error text if it failed.
fn run(cmd: &str, args: &[&str]) -> Result<(), String> {
    let o = Command::new(cmd).args(args).stdin(Stdio::null()).output().map_err(|e| format!("{cmd}: {e}"))?;
    if o.status.success() {
        return Ok(());
    }
    // pkexec: 126 = the person closed the password window
    if o.status.code() == Some(126) {
        return Err("cancelled".into());
    }
    let err = String::from_utf8_lossy(&o.stderr);
    Err(err.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("failed").trim().to_string())
}

/// Remove a program. Waits until it is gone (system packages ask for the
/// administrator password through the desktop's own prompt).
pub fn uninstall(key: &str) -> Result<(), String> {
    let (kind, id) = key.split_once(':').ok_or("bad key")?;
    // package names only: nothing here may be read as an option
    if id.is_empty() || id.starts_with('-') {
        return Err("bad key".into());
    }
    match kind {
        "apt" => run("pkexec", &["apt-get", "remove", "-y", "--", id]),
        "rpm" => {
            let tool = ["dnf", "zypper", "yum"].into_iter().find(|c| has(c)).ok_or("no package manager")?;
            let args: &[&str] = if tool == "zypper" { &["zypper", "--non-interactive", "remove", "--", id] } else { &[tool, "remove", "-y", "--", id] };
            run("pkexec", args)
        }
        "pacman" => run("pkexec", &["pacman", "-R", "--noconfirm", "--", id]),
        "flatpak" => {
            let (inst, app) = id.split_once(':').ok_or("bad key")?;
            let scope = if inst == "user" { "--user" } else { "--system" };
            run("flatpak", &["uninstall", "-y", "--noninteractive", scope, app])
        }
        "snap" => run("snap", &["remove", id]),
        // macOS: an app is removed by putting it in the Trash
        "app" if MAC && id.ends_with(".app") => trash(&[PathBuf::from(id)]),
        _ => Err("bad key".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn helpers() {
        assert_eq!(date(0), "");
        assert_eq!(date(1_700_000_000), "20231114");
        assert_eq!(date(951_782_400), "20000229");
        assert_eq!(url_path(Path::new("/home/a b/ملف.txt")), "/home/a%20b/%D9%85%D9%84%D9%81.txt");
        assert_eq!(apple_str("a \"b\" \\"), "\"a \\\"b\\\" \\\\\"");
        assert_eq!(person("Jane Doe <jane@example.org>"), "Jane Doe");
        assert!(desktop_entry(Path::new("/x/rattib"), true).contains("Exec=\"/x/rattib\" --background\n"));
        #[cfg(target_os = "linux")]
        {
            assert_eq!(unescape_mount("/media/My\\040Disk"), "/media/My Disk");
            assert_eq!(parse_size_kb("1.5 GB"), 1572864);
            assert_eq!(parse_size_kb("340,5 MB"), 348672);
            assert_eq!(parse_size_kb("12 kB"), 12);
            let d = drives();
            assert!(d.iter().any(|x| x.root == "/" && x.total > 0));
        }
        assert!(uninstall("apt:--purge").is_err() && uninstall("nope").is_err());
    }

    /// What this machine reports (prints; nothing is changed): `cargo test probe -- --ignored --nocapture`
    #[test]
    #[ignore]
    fn probe() {
        for d in drives() {
            println!("drive {:<24} {:<10} {:>6} GB total {:>6} GB free  {} {}", d.root, d.label, d.total >> 30, d.free >> 30, d.fs, d.kind);
        }
        let apps = installed_apps();
        println!("{} programs", apps.len());
        for a in apps.iter().take(8) {
            println!("  {:<28} {:<22} {:>8} KB  {}  {}  can remove: {}", a.name, a.key, a.size_kb, a.version, a.install_date, a.can_uninstall);
        }
        for c in crate::junk::categories() {
            let (bytes, files) = c.targets.iter().map(crate::junk::target_size).fold((0, 0), |a, b| (a.0 + b.0, a.1 + b.1));
            println!("clean {:<8} admin={} {} places, {} files, {} MB", c.id, c.admin, c.targets.len(), files, bytes >> 20);
        }
        println!("trash: {:?}   downloads: {}   data: {}", recycle_bin_info(), downloads_dir().display(), data_dir().display());
        println!("can pick: {}  zenity: {}  notify-send: {}", can_pick(), has("zenity"), has("notify-send"));
    }

    /// Moves a file to the real trash and empties the trash again.
    /// Only for a throw-away machine: `cargo test trash_roundtrip -- --ignored`
    #[test]
    #[ignore]
    fn trash_roundtrip() {
        let f = home().join("rattib-trash-test.txt");
        std::fs::write(&f, vec![7u8; 5000]).unwrap();
        let before = recycle_bin_info();
        trash(&[f.clone()]).unwrap();
        assert!(!f.exists());
        let after = recycle_bin_info();
        assert_eq!((after.0 - before.0, after.1 - before.1), (5000, 1));
        empty_recycle_bin().unwrap();
        assert_eq!(recycle_bin_info(), (0, 0));
    }
}
