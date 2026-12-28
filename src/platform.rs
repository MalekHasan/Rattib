//! OS specific bits: drives, recycle bin, shell actions, installed apps.

use std::path::{Path, PathBuf};
#[allow(unused_imports)]
use crate::i18n::tx;

pub struct Drive {
    pub root: String,
    pub label: String,
    pub fs: String,
    pub total: u64,
    pub free: u64,
    pub kind: &'static str,
}

pub struct AppInfo {
    pub key: String,
    pub name: String,
    pub publisher: String,
    pub version: String,
    pub size_kb: u64,
    pub install_date: String,
    pub location: String,
    pub can_uninstall: bool,
}

pub fn env_path(var: &str) -> Option<PathBuf> {
    std::env::var_os(var).filter(|v| !v.is_empty()).map(PathBuf::from)
}

pub fn home() -> PathBuf {
    #[cfg(windows)]
    let v = env_path("USERPROFILE");
    #[cfg(not(windows))]
    let v = env_path("HOME");
    v.unwrap_or_else(|| PathBuf::from("."))
}

/// The user's Downloads folder (its name is translated on some Linux desktops).
pub fn downloads_dir() -> PathBuf {
    #[cfg(target_os = "linux")]
    {
        let cfg = env_path("XDG_CONFIG_HOME").unwrap_or_else(|| home().join(".config")).join("user-dirs.dirs");
        if let Ok(text) = std::fs::read_to_string(cfg) {
            for l in text.lines() {
                if let Some(v) = l.trim().strip_prefix("XDG_DOWNLOAD_DIR=") {
                    let v = v.trim().trim_matches('"').replace("$HOME", &home().to_string_lossy());
                    let p = PathBuf::from(v);
                    if p.is_absolute() && p != home() {
                        return p;
                    }
                }
            }
        }
    }
    home().join("Downloads")
}

/// Where files received in a remote session are saved.
pub fn inbox_dir() -> PathBuf {
    if let Some(p) = env_path("RATTIB_INBOX") {
        return p;
    }
    downloads_dir().join("Rattib")
}

/// Write a file only this user may read: the remote-control key, and the settings
/// (they hold the server's token and the hash of the permanent password).
/// On Windows the profile folder already is private to the user.
pub fn write_private(path: &std::path::Path, data: &[u8]) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        if let Some(dir) = path.parent() {
            // (our own folder only: never touch the permissions of a folder we merely live in)
            if dir == data_dir() {
                let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
            }
        }
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path)?;
        // (an older version may have left it readable by others)
        let _ = f.set_permissions(std::fs::Permissions::from_mode(0o600));
        f.write_all(data)
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, data)
    }
}

/// Settings, the saved index and this computer's remote-control key.
pub fn data_dir() -> PathBuf {
    if let Some(p) = env_path("RATTIB_DATA") {
        return p;
    }
    #[cfg(windows)]
    {
        env_path("LOCALAPPDATA").unwrap_or_else(home).join("Rattib")
    }
    #[cfg(target_os = "macos")]
    {
        home().join("Library").join("Application Support").join("Rattib")
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        env_path("XDG_DATA_HOME").filter(|p| p.is_absolute()).unwrap_or_else(|| home().join(".local").join("share")).join("rattib")
    }
}

// =================================================================== Windows
#[cfg(windows)]
#[allow(dead_code)]
mod imp {
    use super::*;
    use std::os::windows::ffi::OsStrExt;
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Storage::FileSystem::*;
    use windows_sys::Win32::System::Console::SetConsoleOutputCP;
    use windows_sys::Win32::UI::Shell::*;
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

    const CREATE_NO_WINDOW: u32 = 0x0800_0000;
    const CREATE_NEW_CONSOLE: u32 = 0x0000_0010;

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }
    fn from_w(b: &[u16]) -> String {
        let n = b.iter().position(|&c| c == 0).unwrap_or(b.len());
        String::from_utf16_lossy(&b[..n])
    }

    pub fn init_console() {
        unsafe {
            SetConsoleOutputCP(65001);
        }
    }

    pub fn drives() -> Vec<Drive> {
        let mut out = Vec::new();
        let mask = unsafe { GetLogicalDrives() };
        for i in 0..26u32 {
            if mask & (1 << i) == 0 {
                continue;
            }
            let root = format!("{}:\\", (b'A' + i as u8) as char);
            let rw = w(&root);
            let t = unsafe { GetDriveTypeW(rw.as_ptr()) };
            let kind = match t {
                2 => "removable",
                3 => "fixed",
                4 => "network",
                6 => "ram",
                _ => continue, // cdrom / unknown / no root
            };
            let (mut avail, mut total, mut free) = (0u64, 0u64, 0u64);
            let ok = unsafe { GetDiskFreeSpaceExW(rw.as_ptr(), &mut avail, &mut total, &mut free) };
            if ok == 0 {
                continue;
            }
            let mut name = [0u16; 261];
            let mut fsn = [0u16; 261];
            unsafe {
                GetVolumeInformationW(rw.as_ptr(), name.as_mut_ptr(), 261, null_mut(), null_mut(), null_mut(), fsn.as_mut_ptr(), 261);
            }
            out.push(Drive { root, label: from_w(&name), fs: from_w(&fsn), total, free, kind });
        }
        out
    }

    /// How much more fits where this folder is (None: that cannot be told).
    pub fn free_at(dir: &Path) -> Option<u64> {
        let d = w(&dir.to_string_lossy());
        let (mut avail, mut total, mut free) = (0u64, 0u64, 0u64);
        let ok = unsafe { GetDiskFreeSpaceExW(d.as_ptr(), &mut avail, &mut total, &mut free) };
        (ok != 0).then_some(avail)
    }

    pub fn is_admin() -> bool {
        unsafe { IsUserAnAdmin() != 0 }
    }

    fn shell(verb: &str, file: &str, params: Option<&str>) -> Result<(), String> {
        let (v, f) = (w(verb), w(file));
        let p = params.map(w);
        let r = unsafe {
            ShellExecuteW(null_mut(), v.as_ptr(), f.as_ptr(), p.as_ref().map_or(null(), |x| x.as_ptr()), null(), SW_SHOWNORMAL)
        };
        if r as isize > 32 {
            Ok(())
        } else {
            Err(format!("ShellExecute failed ({})", r as isize))
        }
    }

    pub fn open_url(url: &str) -> Result<(), String> {
        shell("open", url, None)
    }

    pub fn open_path(p: &Path) -> Result<(), String> {
        shell("open", &p.to_string_lossy(), None)
    }

    pub fn reveal(p: &Path) -> Result<(), String> {
        // (its own streams: when a model started us, ours are the pipe it talks through)
        Command::new("explorer.exe")
            .raw_arg(format!("/select,\"{}\"", p.display()))
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    pub fn trash(paths: &[PathBuf]) -> Result<(), String> {
        if paths.is_empty() {
            return Ok(());
        }
        let mut buf: Vec<u16> = Vec::new();
        for p in paths {
            buf.extend(p.as_os_str().encode_wide());
            buf.push(0);
        }
        buf.push(0);
        let mut op = SHFILEOPSTRUCTW {
            hwnd: null_mut(),
            wFunc: FO_DELETE,
            pFrom: buf.as_ptr(),
            pTo: null(),
            fFlags: (FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_WANTNUKEWARNING) as u16,
            fAnyOperationsAborted: 0,
            hNameMappings: null_mut(),
            lpszProgressTitle: null(),
        };
        let r = unsafe { SHFileOperationW(&mut op) };
        if r != 0 {
            Err(format!("SHFileOperation error 0x{r:x}"))
        } else if op.fAnyOperationsAborted != 0 {
            Err("cancelled".into())
        } else {
            Ok(())
        }
    }

    /// Would the Recycle Bin take this? If not, Windows deletes it for good even when
    /// asked to recycle it: USB sticks and network folders have no bin, the person can
    /// switch it off for a drive, and what is bigger than the bin does not fit.
    pub fn bin_takes(p: &Path, size: u64) -> bool {
        use std::path::{Component, Prefix};
        let letter = match p.components().next() {
            Some(Component::Prefix(x)) => match x.kind() {
                Prefix::Disk(d) | Prefix::VerbatimDisk(d) => d as char,
                _ => return false, // \\server\share
            },
            _ => return true,
        };
        let root = w(&format!("{letter}:\\"));
        const DRIVE_FIXED: u32 = 3;
        if unsafe { GetDriveTypeW(root.as_ptr()) } != DRIVE_FIXED {
            return false;
        }
        let user = RegKey::predef(HKEY_CURRENT_USER);
        let number = |key: &str, name: &str| user.open_subkey_with_flags(key, KEY_READ).and_then(|k| k.get_value::<u32, _>(name)).ok();
        if number(r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer", "NoRecycleFiles").unwrap_or(0) != 0 {
            return false;
        }
        // the settings of each drive's bin are kept under the volume's own name: \\?\Volume{...}\
        let mut name = [0u16; 64];
        if unsafe { GetVolumeNameForVolumeMountPointW(root.as_ptr(), name.as_mut_ptr(), name.len() as u32) } == 0 {
            return true;
        }
        let name = from_w(&name);
        let (Some(a), Some(b)) = (name.find('{'), name.rfind('}')) else { return true };
        let bin = format!(r"Software\Microsoft\Windows\CurrentVersion\Explorer\BitBucket\Volume\{}", &name[a..=b]);
        // (no settings yet: Windows' own defaults, and it still asks before it destroys anything)
        number(&bin, "NukeOnDelete").unwrap_or(0) == 0 && number(&bin, "MaxCapacity").is_none_or(|mb| size <= (mb as u64) << 20)
    }

    pub fn recycle_bin_info() -> (u64, u64) {
        let mut info = SHQUERYRBINFO { cbSize: std::mem::size_of::<SHQUERYRBINFO>() as u32, i64Size: 0, i64NumItems: 0 };
        let hr = unsafe { SHQueryRecycleBinW(null(), &mut info) };
        if hr == 0 {
            (info.i64Size.max(0) as u64, info.i64NumItems.max(0) as u64)
        } else {
            (0, 0)
        }
    }

    pub fn empty_recycle_bin() -> Result<(), String> {
        let hr = unsafe { SHEmptyRecycleBinW(null_mut(), null(), SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND) };
        // E_UNEXPECTED is returned when the bin is already empty.
        if hr == 0 || hr as u32 == 0x8000_FFFF {
            Ok(())
        } else {
            Err(format!("0x{:x}", hr as u32))
        }
    }

    /// Start again as administrator, on the page of the window that needs it ("" = the first one).
    pub fn elevate(page: &str) -> Result<(), String> {
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let plain = !page.is_empty() && page.bytes().all(|b| b.is_ascii_lowercase());
        let args = if plain { format!("--elevated --page {page}") } else { "--elevated".to_string() };
        shell("runas", &exe.to_string_lossy(), Some(&args))
    }

    // ------------------------------------------------------------- desktop helpers
    use std::sync::atomic::{AtomicIsize, Ordering};
    use windows_sys::Win32::Foundation::GetLastError;
    use windows_sys::Win32::System::Threading::CreateMutexW;
    use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowW, MessageBoxW, SetForegroundWindow, ShowWindow, SW_RESTORE};

    static PARENT: AtomicIsize = AtomicIsize::new(0);

    pub fn set_parent_hwnd(h: isize) {
        PARENT.store(h, Ordering::Relaxed);
    }

    /// Returns false if another copy is already running (and brings it to the front).
    pub fn single_instance(titles: &[&str], force: bool) -> bool {
        let name = w("Local\\RattibDesktopApp");
        let h = unsafe { CreateMutexW(null(), 0, name.as_ptr()) };
        let err = unsafe { GetLastError() };
        if force {
            return true;
        }
        if h.is_null() || err == 183 {
            // running hidden next to the clock: ask it to show itself
            if crate::tray::wake_other() {
                return false;
            }
            // the window title depends on the language the other instance runs in
            let win = titles.iter().map(|t| unsafe { FindWindowW(null(), w(t).as_ptr()) }).find(|h| !h.is_null()).unwrap_or(null_mut());
            if !win.is_null() {
                unsafe {
                    ShowWindow(win, SW_RESTORE);
                    SetForegroundWindow(win);
                }
            }
            return false;
        }
        true // the mutex handle is intentionally kept for the life of the process
    }

    pub fn message_box(title: &str, text: &str) {
        let (t, m) = (w(title), w(text));
        // MB_ICONERROR, plus MB_RIGHT | MB_RTLREADING for right-to-left languages
        let rtl = if crate::i18n::rtl() { 0x80000 | 0x2000 } else { 0 };
        unsafe {
            MessageBoxW(null_mut(), m.as_ptr(), t.as_ptr(), 0x10 | rtl);
        }
    }

    /// Bring our window forward and flash it (an incoming remote request).
    pub fn attention() {
        use windows_sys::Win32::UI::WindowsAndMessaging::{FlashWindowEx, IsIconic, SetForegroundWindow, ShowWindow, FLASHWINFO, FLASHW_ALL, FLASHW_TIMERNOFG, SW_RESTORE};
        let h = PARENT.load(Ordering::Relaxed);
        if h == 0 {
            return;
        }
        unsafe {
            if IsIconic(h as _) != 0 {
                ShowWindow(h as _, SW_RESTORE);
            }
            SetForegroundWindow(h as _);
            let fi = FLASHWINFO { cbSize: std::mem::size_of::<FLASHWINFO>() as u32, hwnd: h as _, dwFlags: FLASHW_ALL | FLASHW_TIMERNOFG, uCount: 5, dwTimeout: 0 };
            FlashWindowEx(&fi);
        }
    }

    /// Dark or light window title bar (Windows 10 2004+ / 11).
    pub fn set_dark_titlebar(dark: bool) {
        use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;
        let h = PARENT.load(Ordering::Relaxed);
        if h == 0 {
            return;
        }
        let v: i32 = dark as i32;
        unsafe {
            // DWMWA_USE_IMMERSIVE_DARK_MODE = 20 (19 on Windows 10 before version 2004)
            if DwmSetWindowAttribute(h as _, 20, &v as *const i32 as _, 4) != 0 {
                DwmSetWindowAttribute(h as _, 19, &v as *const i32 as _, 4);
            }
        }
    }

    struct Parent(isize);
    impl raw_window_handle::HasWindowHandle for Parent {
        fn window_handle(&self) -> Result<raw_window_handle::WindowHandle<'_>, raw_window_handle::HandleError> {
            let nz = std::num::NonZeroIsize::new(self.0).ok_or(raw_window_handle::HandleError::Unavailable)?;
            let raw = raw_window_handle::RawWindowHandle::Win32(raw_window_handle::Win32WindowHandle::new(nz));
            Ok(unsafe { raw_window_handle::WindowHandle::borrow_raw(raw) })
        }
    }
    impl raw_window_handle::HasDisplayHandle for Parent {
        fn display_handle(&self) -> Result<raw_window_handle::DisplayHandle<'_>, raw_window_handle::HandleError> {
            Ok(raw_window_handle::DisplayHandle::windows())
        }
    }

    pub fn pick_folder() -> Option<PathBuf> {
        pick_folder_for(tx("اختار المجلد اللي بدك تفحصه"))
    }

    pub fn pick_folder_for(title: &str) -> Option<PathBuf> {
        let mut d = rfd::FileDialog::new().set_title(title);
        let h = PARENT.load(Ordering::Relaxed);
        if h != 0 {
            d = d.set_parent(&Parent(h));
        }
        d.pick_folder()
    }

    /// Choose files (to send to the other computer, to import).
    pub fn pick_files(title: &str) -> Vec<PathBuf> {
        let mut d = rfd::FileDialog::new().set_title(title);
        let h = PARENT.load(Ordering::Relaxed);
        if h != 0 {
            d = d.set_parent(&Parent(h));
        }
        d.pick_files().unwrap_or_default()
    }

    /// Changes every time anything is copied (cheap to poll).
    pub fn clipboard_seq() -> u32 {
        unsafe { windows_sys::Win32::System::DataExchange::GetClipboardSequenceNumber() }
    }

    /// Unicode text on the clipboard, if any.
    pub fn get_clipboard() -> Option<String> {
        use windows_sys::Win32::System::DataExchange::{CloseClipboard, GetClipboardData, IsClipboardFormatAvailable, OpenClipboard};
        use windows_sys::Win32::System::Memory::{GlobalLock, GlobalSize, GlobalUnlock};
        const CF_UNICODETEXT: u32 = 13;
        unsafe {
            if IsClipboardFormatAvailable(CF_UNICODETEXT) == 0 {
                return None;
            }
            if OpenClipboard(PARENT.load(Ordering::Relaxed) as _) == 0 {
                return None;
            }
            let mut out = None;
            let h = GetClipboardData(CF_UNICODETEXT);
            if !h.is_null() {
                let p = GlobalLock(h as _) as *const u16;
                if !p.is_null() {
                    let max = GlobalSize(h as _) / 2;
                    let mut n = 0;
                    while n < max && *p.add(n) != 0 {
                        n += 1;
                    }
                    out = Some(String::from_utf16_lossy(std::slice::from_raw_parts(p, n)));
                    GlobalUnlock(h as _);
                }
            }
            CloseClipboard();
            out
        }
    }

    /// Put Unicode text on the Windows clipboard.
    pub fn set_clipboard(text: &str) -> Result<(), String> {
        use windows_sys::Win32::System::DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData};
        use windows_sys::Win32::System::Memory::{GlobalAlloc, GlobalLock, GlobalUnlock, GMEM_MOVEABLE};
        const CF_UNICODETEXT: u32 = 13;
        let w: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
        unsafe {
            // the clipboard needs an owner window: ours, or the tray's while hidden
            let owner = match PARENT.load(Ordering::Relaxed) {
                0 => crate::tray::hwnd(),
                h => h,
            };
            if OpenClipboard(owner as _) == 0 {
                return Err("clipboard busy".into());
            }
            EmptyClipboard();
            let h = GlobalAlloc(GMEM_MOVEABLE, w.len() * 2);
            if h.is_null() {
                CloseClipboard();
                return Err("out of memory".into());
            }
            let p = GlobalLock(h) as *mut u16;
            std::ptr::copy_nonoverlapping(w.as_ptr(), p, w.len());
            GlobalUnlock(h);
            let ok = !SetClipboardData(CF_UNICODETEXT, h as _).is_null();
            CloseClipboard();
            if ok {
                Ok(())
            } else {
                Err("clipboard".into())
            }
        }
    }

    pub fn can_pick() -> bool {
        true
    }
    /// The desktop without its wallpaper, for as long as this lives.
    ///
    /// A photo behind the windows costs a remote session dearly: every time a window
    /// moves or closes, the uncovered part of the photo has to be sent as picture data
    /// (measured: 30-45 % more to send in everyday use). A plain black desktop costs nothing.
    ///
    /// Nothing is written to the user's settings: the wallpaper is only taken off the
    /// screen, so signing out brings it back even if we never get to.
    pub struct CalmDesktop {
        /// the desktop colour as it was (it shows where the wallpaper was)
        color: u32,
    }

    pub fn calm_desktop() -> Option<CalmDesktop> {
        use windows_sys::Win32::Graphics::Gdi::{GetSysColor, SetSysColors, COLOR_DESKTOP};
        use windows_sys::Win32::UI::WindowsAndMessaging::{SystemParametersInfoW, SPIF_SENDCHANGE, SPI_SETDESKWALLPAPER};
        unsafe {
            let color = GetSysColor(COLOR_DESKTOP);
            // an empty name = no wallpaper; without SPIF_UPDATEINIFILE it is not saved
            let none = [0u16; 1];
            if SystemParametersInfoW(SPI_SETDESKWALLPAPER, 0, none.as_ptr() as *mut core::ffi::c_void, SPIF_SENDCHANGE) == 0 {
                return None;
            }
            let (what, black) = ([COLOR_DESKTOP as i32], [0u32]);
            SetSysColors(1, what.as_ptr(), black.as_ptr());
            Some(CalmDesktop { color })
        }
    }

    impl Drop for CalmDesktop {
        fn drop(&mut self) {
            use windows_sys::Win32::Graphics::Gdi::{SetSysColors, COLOR_DESKTOP};
            unsafe {
                let (what, color) = ([COLOR_DESKTOP as i32], [self.color]);
                SetSysColors(1, what.as_ptr(), color.as_ptr());
            }
            restore_wallpaper();
        }
    }

    /// Show the wallpaper the user has chosen again (as saved in their settings).
    fn restore_wallpaper() {
        use windows_sys::Win32::UI::WindowsAndMessaging::{SystemParametersInfoW, SPIF_SENDCHANGE, SPI_SETDESKWALLPAPER};
        unsafe {
            // no name at all = "the one in the user's settings"
            SystemParametersInfoW(SPI_SETDESKWALLPAPER, 0, std::ptr::null_mut(), SPIF_SENDCHANGE);
        }
    }

    /// After a session that ended without us (crash, power cut): wallpaper and desktop colour back.
    pub fn restore_desktop() {
        use windows_sys::Win32::Graphics::Gdi::{SetSysColors, COLOR_DESKTOP};
        restore_wallpaper();
        // the user's desktop colour: "R G B" in their settings
        let saved: String = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER)
            .open_subkey(r"Control Panel\Colors")
            .and_then(|k| k.get_value("Background"))
            .unwrap_or_default();
        let rgb: Vec<u32> = saved.split_whitespace().filter_map(|v| v.parse().ok()).collect();
        if let [r, g, b] = rgb[..] {
            if r < 256 && g < 256 && b < 256 {
                unsafe {
                    let (what, color) = ([COLOR_DESKTOP as i32], [r | (g << 8) | (b << 16)]);
                    SetSysColors(1, what.as_ptr(), color.as_ptr());
                }
            }
        }
    }

    pub fn can_install() -> bool {
        true
    }
    /// (Windows wakes a running copy through its windows, see `single_instance`.)
    pub fn on_wake(_f: fn()) {}
    pub fn notify(title: &str, text: &str) {
        crate::tray::notify(title, text);
    }

    pub fn install_dir() -> PathBuf {
        env_path("LOCALAPPDATA").unwrap_or_else(home).join("Programs").join("Rattib")
    }

    pub fn is_installed() -> bool {
        let cur = std::env::current_exe().ok().and_then(|p| p.parent().map(|p| p.to_string_lossy().to_lowercase()));
        cur == Some(install_dir().to_string_lossy().to_lowercase())
    }

    /// The installed copy, if there is one (its path stays put; a download may be moved or deleted).
    pub fn installed_exe() -> Option<PathBuf> {
        Some(install_dir().join("rattib.exe")).filter(|p| p.is_file())
    }

    /// Put `from` at `to`, even while `to` is running. Windows refuses to overwrite
    /// an exe that runs (an AI client keeps `rattib.exe --mcp` open for hours), but
    /// it lets it be renamed: the old one carries on under a new name and is
    /// removed once nothing uses it any more (`tidy_install`).
    pub fn replace_exe(from: &Path, to: &Path) -> Result<(), String> {
        let dir = to.parent().ok_or("bad path")?;
        tidy(dir);
        if same_bytes(from, to) {
            return Ok(());
        }
        let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis()).unwrap_or(0);
        let fresh = dir.join(format!("rattib.new-{stamp}.exe"));
        let copied = std::fs::copy(from, &fresh);
        if let Err(e) = copied {
            let _ = std::fs::remove_file(&fresh);
            return Err(tr!("ما قدرنا ننسخ البرنامج: {}", e));
        }
        // nothing runs from there: simply over it
        if std::fs::rename(&fresh, to).is_ok() {
            return Ok(());
        }
        let old = dir.join(format!("rattib.old-{stamp}.exe"));
        if let Err(e) = std::fs::rename(to, &old) {
            let _ = std::fs::remove_file(&fresh);
            return Err(tr!("ما قدرنا نحطّ النسخة الجديدة مكان القديمة ({}). سكّر أي برنامج عم يستخدم «رتّب» (متل Claude) وجرّب كمان مرة.", e));
        }
        if let Err(e) = std::fs::rename(&fresh, to) {
            let _ = std::fs::rename(&old, to);
            let _ = std::fs::remove_file(&fresh);
            return Err(tr!("ما قدرنا ننسخ البرنامج: {}", e));
        }
        let _ = std::fs::remove_file(&old); // (gone at once if it was not running after all)
        Ok(())
    }

    fn same_bytes(a: &Path, b: &Path) -> bool {
        use std::io::Read;
        let (Ok(ma), Ok(mb)) = (std::fs::metadata(a), std::fs::metadata(b)) else { return false };
        if ma.len() != mb.len() {
            return false;
        }
        let (Ok(mut fa), Ok(mut fb)) = (std::fs::File::open(a), std::fs::File::open(b)) else { return false };
        let (mut ba, mut bb) = (vec![0u8; 1 << 20], vec![0u8; 1 << 20]);
        loop {
            let (Ok(na), Ok(nb)) = (fa.read(&mut ba), fb.read(&mut bb)) else { return false };
            if na != nb || ba[..na] != bb[..nb] {
                return false;
            }
            if na == 0 {
                return true;
            }
        }
    }

    /// Copies left over from earlier updates (see `replace_exe`), once nothing runs them.
    fn tidy(dir: &Path) {
        let Ok(rd) = std::fs::read_dir(dir) else { return };
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_lowercase();
            if (n.starts_with("rattib.old-") || n.starts_with("rattib.new-")) && n.ends_with(".exe") {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }

    pub fn tidy_install() {
        tidy(&install_dir());
    }

    /// Copy the exe to %LOCALAPPDATA%\\Programs\\Rattib and add Desktop + Start-menu shortcuts
    /// through the Windows shell (COM IShellLinkW) — no PowerShell involved.
    pub fn install() -> Result<String, String> {
        use windows::core::{Interface, HSTRING};
        use windows::Win32::System::Com::{CoCreateInstance, CoInitializeEx, CoTaskMemFree, IPersistFile, CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED};
        use windows::Win32::UI::Shell::{IShellLinkW, SHGetKnownFolderPath, ShellLink, FOLDERID_Desktop, FOLDERID_Programs, KF_FLAG_DEFAULT};

        let cur = std::env::current_exe().map_err(|e| e.to_string())?;
        let dir = install_dir();
        let target = dir.join("rattib.exe");
        if !is_installed() {
            std::fs::create_dir_all(&dir).map_err(|e| tr!("ما قدرنا نعمل المجلد {}: {}", dir.display(), e))?;
            replace_exe(&cur, &target)?;
        }
        let exe = HSTRING::from(target.to_string_lossy().as_ref());
        let wd = HSTRING::from(dir.to_string_lossy().as_ref());
        let desc = HSTRING::from(tx("رتّب - منظّف ومستكشف الديسك"));
        let mut made = 0;
        let mut last_err = String::new();
        unsafe {
            let _ = CoInitializeEx(None, COINIT_APARTMENTTHREADED);
            for fid in [FOLDERID_Desktop, FOLDERID_Programs] {
                let folder = match SHGetKnownFolderPath(&fid, KF_FLAG_DEFAULT, None) {
                    Ok(p) => {
                        let s = p.to_string().unwrap_or_default();
                        CoTaskMemFree(Some(p.0 as *const core::ffi::c_void));
                        PathBuf::from(s)
                    }
                    Err(e) => {
                        last_err = e.message();
                        continue;
                    }
                };
                let lnk = HSTRING::from(folder.join("رتّب.lnk").to_string_lossy().as_ref());
                let r: windows::core::Result<()> = (|| {
                    let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
                    link.SetPath(&exe)?;
                    link.SetWorkingDirectory(&wd)?;
                    link.SetIconLocation(&exe, 0)?;
                    link.SetDescription(&desc)?;
                    let pf: IPersistFile = link.cast()?;
                    pf.Save(&lnk, true)
                })();
                match r {
                    Ok(()) => made += 1,
                    Err(e) => last_err = e.message(),
                }
            }
        }
        if made > 0 {
            Ok(target.to_string_lossy().into_owned())
        } else {
            Err(tr!("ما قدرنا نعمل الاختصار: {}", last_err))
        }
    }

    pub fn tool(name: &str) -> Result<String, String> {
        match name {
            "storage" => shell("open", "ms-settings:storagesense", None).map(|_| String::new()),
            "apps" => shell("open", "ms-settings:appsfeatures", None).map(|_| String::new()),
            "cleanmgr" => shell("open", "cleanmgr.exe", None).map(|_| String::new()),
            "restore" => shell("open", "SystemPropertiesProtection.exe", None).map(|_| String::new()),
            "hibernate_off" => {
                let o = Command::new("powercfg")
                    .args(["/hibernate", "off"])
                    .creation_flags(CREATE_NO_WINDOW)
                    .output()
                    .map_err(|e| e.to_string())?;
                if o.status.success() {
                    Ok("ok".into())
                } else {
                    Err(String::from_utf8_lossy(&o.stdout).trim().to_string())
                }
            }
            "dism" => Command::new("cmd.exe")
                .raw_arg("/k Dism.exe /Online /Cleanup-Image /StartComponentCleanup")
                .creation_flags(CREATE_NEW_CONSOLE)
                .spawn()
                .map(|_| String::new())
                .map_err(|e| e.to_string()),
            _ => Err("unknown tool".into()),
        }
    }

    // ------------------------------------------------------------- apps
    use winreg::enums::*;
    use winreg::RegKey;

    const UNINSTALL_PATHS: [(&str, &str); 3] = [
        ("HKLM", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
        ("HKLM", r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall"),
        ("HKCU", r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"),
    ];

    fn hive(h: &str) -> RegKey {
        RegKey::predef(if h == "HKCU" { HKEY_CURRENT_USER } else { HKEY_LOCAL_MACHINE })
    }

    pub fn installed_apps() -> Vec<AppInfo> {
        let mut out: Vec<AppInfo> = Vec::new();
        let mut seen = std::collections::HashSet::new();
        for (pi, (h, path)) in UNINSTALL_PATHS.iter().enumerate() {
            let Ok(k) = hive(h).open_subkey_with_flags(path, KEY_READ) else { continue };
            for name in k.enum_keys().flatten() {
                let Ok(sk) = k.open_subkey_with_flags(&name, KEY_READ) else { continue };
                let get = |v: &str| sk.get_value::<String, _>(v).unwrap_or_default();
                let dn = get("DisplayName");
                if dn.trim().is_empty() {
                    continue;
                }
                if sk.get_value::<u32, _>("SystemComponent").unwrap_or(0) == 1 {
                    continue;
                }
                if !get("ParentKeyName").is_empty() {
                    continue;
                }
                let rt = get("ReleaseType");
                if rt.contains("Update") || rt.contains("Hotfix") {
                    continue;
                }
                let ver = get("DisplayVersion");
                if !seen.insert(format!("{}|{}", dn.to_lowercase(), ver)) {
                    continue;
                }
                let un = get("UninstallString");
                out.push(AppInfo {
                    key: format!("{pi}|{name}"),
                    name: dn.trim().to_string(),
                    publisher: get("Publisher"),
                    version: ver,
                    size_kb: sk.get_value::<u32, _>("EstimatedSize").unwrap_or(0) as u64,
                    install_date: get("InstallDate"),
                    location: get("InstallLocation").trim().trim_matches('"').to_string(),
                    can_uninstall: !un.trim().is_empty(),
                });
            }
        }
        out
    }

    fn split_cmd(s: &str) -> (String, String) {
        let s = s.trim();
        if let Some(rest) = s.strip_prefix('"') {
            if let Some(end) = rest.find('"') {
                return (rest[..end].to_string(), rest[end + 1..].trim().to_string());
            }
        }
        let low = s.to_ascii_lowercase();
        if let Some(p) = low.find(".exe") {
            let e = p + 4;
            return (s[..e].to_string(), s[e..].trim().to_string());
        }
        match s.find(' ') {
            Some(p) => (s[..p].to_string(), s[p + 1..].trim().to_string()),
            None => (s.to_string(), String::new()),
        }
    }

    pub fn uninstall(key: &str) -> Result<(), String> {
        let (pi, name) = key.split_once('|').ok_or("bad key")?;
        let pi: usize = pi.parse().map_err(|_| "bad key")?;
        let (h, path) = UNINSTALL_PATHS.get(pi).ok_or("bad key")?;
        let k = hive(h).open_subkey_with_flags(format!("{path}\\{name}"), KEY_READ).map_err(|e| e.to_string())?;
        let un: String = k.get_value("UninstallString").map_err(|e| e.to_string())?;
        let (file, params) = split_cmd(&un);
        shell("open", &file, if params.is_empty() { None } else { Some(&params) })
    }
}

// =================================================================== Linux, macOS
#[cfg(unix)]
#[path = "platform_unix.rs"]
mod imp;

pub use imp::*;
