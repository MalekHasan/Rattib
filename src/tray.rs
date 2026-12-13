//! Running in the background: the icon next to the clock, starting with
//! Windows, and waking the hidden window when Rattib is opened again.

#[allow(unused_imports)]
use std::path::PathBuf;

/// What the tray icon asks the app to do (called on the tray's own thread).
#[derive(Clone, Copy, Debug, PartialEq)]
#[allow(dead_code)] // built by the Windows tray
pub enum Action {
    Open,
    Quit,
}

pub type Handler = fn(Action);

#[cfg(windows)]
mod imp {
    use super::*;
    use std::sync::atomic::{AtomicIsize, Ordering};
    use std::sync::{Mutex, OnceLock};
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Shell::{
        Shell_NotifyIconW, NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::*;

    const WM_TRAY: u32 = WM_APP + 1;
    /// sent by a second copy of Rattib: show the window
    const WM_SHOW: u32 = WM_APP + 2;
    const CLASS: &str = "RattibTray";

    static HWND_: AtomicIsize = AtomicIsize::new(0);
    static HANDLER: OnceLock<Handler> = OnceLock::new();
    static LABELS: Mutex<(String, String, String)> = Mutex::new((String::new(), String::new(), String::new()));
    static TASKBAR_CREATED: OnceLock<u32> = OnceLock::new();

    fn w(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn copy_into(dst: &mut [u16], s: &str) {
        let v: Vec<u16> = s.encode_utf16().take(dst.len() - 1).collect();
        dst[..v.len()].copy_from_slice(&v);
        dst[v.len()] = 0;
    }

    fn icon_data(hwnd: HWND) -> NOTIFYICONDATAW {
        let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = 1;
        nid
    }

    fn add_icon(hwnd: HWND) {
        let mut nid = icon_data(hwnd);
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        nid.uCallbackMessage = WM_TRAY;
        unsafe {
            let inst = GetModuleHandleW(std::ptr::null());
            // icon 1 of the exe's resources (res/rattib.rc)
            nid.hIcon = LoadIconW(inst, 1 as _);
            if nid.hIcon.is_null() {
                nid.hIcon = LoadIconW(std::ptr::null_mut(), IDI_APPLICATION);
            }
        }
        copy_into(&mut nid.szTip, &LABELS.lock().unwrap().0);
        unsafe {
            Shell_NotifyIconW(NIM_ADD, &nid);
        }
    }

    fn menu(hwnd: HWND) {
        let (_, open, quit) = LABELS.lock().unwrap().clone();
        unsafe {
            let m = CreatePopupMenu();
            AppendMenuW(m, MF_STRING, 1, w(&open).as_ptr());
            AppendMenuW(m, MF_SEPARATOR, 0, std::ptr::null());
            AppendMenuW(m, MF_STRING, 2, w(&quit).as_ptr());
            let mut pt = POINT { x: 0, y: 0 };
            GetCursorPos(&mut pt);
            // needed so the menu closes when clicking elsewhere
            SetForegroundWindow(hwnd);
            let cmd = TrackPopupMenu(m, TPM_RETURNCMD | TPM_RIGHTBUTTON | TPM_NONOTIFY, pt.x, pt.y, 0, hwnd, std::ptr::null());
            PostMessageW(hwnd, WM_NULL, 0, 0);
            DestroyMenu(m);
            match cmd {
                1 => fire(Action::Open),
                2 => fire(Action::Quit),
                _ => {}
            }
        }
    }

    fn fire(a: Action) {
        if let Some(h) = HANDLER.get() {
            h(a);
        }
    }

    unsafe extern "system" fn proc_(hwnd: HWND, msg: u32, wp: WPARAM, lp: LPARAM) -> LRESULT {
        match msg {
            WM_TRAY => {
                match (lp & 0xffff) as u32 {
                    WM_LBUTTONUP | WM_LBUTTONDBLCLK => fire(Action::Open),
                    WM_RBUTTONUP | WM_CONTEXTMENU => menu(hwnd),
                    _ => {}
                }
                0
            }
            WM_SHOW => {
                fire(Action::Open);
                0
            }
            WM_DESTROY => {
                let nid = icon_data(hwnd);
                Shell_NotifyIconW(NIM_DELETE, &nid);
                PostQuitMessage(0);
                0
            }
            m if Some(&m) == TASKBAR_CREATED.get() => {
                // Explorer restarted: put the icon back
                add_icon(hwnd);
                0
            }
            _ => DefWindowProcW(hwnd, msg, wp, lp),
        }
    }

    /// Show the icon (once). `tip` is the tooltip; `open`/`quit` the menu items.
    pub fn start(tip: &str, open: &str, quit: &str, handler: Handler) {
        *LABELS.lock().unwrap() = (tip.to_string(), open.to_string(), quit.to_string());
        if HANDLER.set(handler).is_err() {
            // already running: just refresh the labels (language change)
            let h = HWND_.load(Ordering::Relaxed);
            if h != 0 {
                let mut nid = icon_data(h as _);
                nid.uFlags = NIF_TIP;
                copy_into(&mut nid.szTip, tip);
                unsafe {
                    Shell_NotifyIconW(NIM_MODIFY, &nid);
                }
            }
            return;
        }
        std::thread::spawn(|| unsafe {
            let inst = GetModuleHandleW(std::ptr::null());
            let class = w(CLASS);
            let wc = WNDCLASSW {
                style: 0,
                lpfnWndProc: Some(proc_),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: inst,
                hIcon: std::ptr::null_mut(),
                hCursor: std::ptr::null_mut(),
                hbrBackground: std::ptr::null_mut(),
                lpszMenuName: std::ptr::null(),
                lpszClassName: class.as_ptr(),
            };
            RegisterClassW(&wc);
            let _ = TASKBAR_CREATED.set(RegisterWindowMessageW(w("TaskbarCreated").as_ptr()));
            // a hidden top-level window (message-only ones miss TaskbarCreated)
            let hwnd = CreateWindowExW(0, class.as_ptr(), w("Rattib").as_ptr(), 0, 0, 0, 0, 0, std::ptr::null_mut(), std::ptr::null_mut(), inst, std::ptr::null());
            if hwnd.is_null() {
                return;
            }
            HWND_.store(hwnd as isize, Ordering::Relaxed);
            add_icon(hwnd);
            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        });
    }

    /// A window that can own the clipboard while the main window is hidden.
    pub fn hwnd() -> isize {
        HWND_.load(Ordering::Relaxed)
    }

    /// A balloon next to the icon.
    pub fn notify(title: &str, text: &str) {
        let h = HWND_.load(Ordering::Relaxed);
        if h == 0 {
            return;
        }
        let mut nid = icon_data(h as _);
        nid.uFlags = NIF_INFO;
        nid.dwInfoFlags = NIIF_INFO;
        copy_into(&mut nid.szInfoTitle, title);
        copy_into(&mut nid.szInfo, text);
        unsafe {
            Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }

    pub fn stop() {
        let h = HWND_.swap(0, Ordering::Relaxed);
        if h != 0 {
            unsafe {
                PostMessageW(h as _, WM_CLOSE, 0, 0);
            }
        }
    }

    /// Another copy runs in the background: ask it to show its window.
    pub fn wake_other() -> bool {
        unsafe {
            let h = FindWindowW(w(CLASS).as_ptr(), std::ptr::null());
            if h.is_null() {
                return false;
            }
            // let it take the foreground
            windows_sys::Win32::UI::WindowsAndMessaging::AllowSetForegroundWindow(u32::MAX);
            PostMessageW(h, WM_SHOW, 0, 0) != 0
        }
    }

    // ------------------------------------------------------------- start with Windows

    const RUN: &str = r"Software\Microsoft\Windows\CurrentVersion\Run";

    pub fn autostart() -> bool {
        let k = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
        k.open_subkey(RUN).and_then(|r| r.get_value::<String, _>("Rattib")).is_ok()
    }

    pub fn set_autostart(on: bool) -> Result<(), String> {
        let k = winreg::RegKey::predef(winreg::enums::HKEY_CURRENT_USER);
        let (run, _) = k.create_subkey(RUN).map_err(|e| e.to_string())?;
        if on {
            let exe = std::env::current_exe().map_err(|e| e.to_string())?;
            run.set_value("Rattib", &format!("\"{}\" --background", exe.display())).map_err(|e| e.to_string())
        } else {
            match run.delete_value("Rattib") {
                Ok(()) => Ok(()),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
                Err(e) => Err(e.to_string()),
            }
        }
    }
}

#[cfg(not(windows))]
#[allow(dead_code)]
mod imp {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    static RUNNING: AtomicBool = AtomicBool::new(false);
    /// tests and screenshots don't touch the real login items
    static AUTOSTART: Mutex<bool> = Mutex::new(false);

    fn fake() -> bool {
        cfg!(test) || std::env::var_os("RATTIB_SHOTS").is_some()
    }

    /// Linux: an entry in ~/.config/autostart. macOS: a launch agent.
    fn login_item() -> PathBuf {
        let home = crate::platform::home();
        if cfg!(target_os = "macos") {
            home.join("Library/LaunchAgents/app.rattib.plist")
        } else {
            crate::platform::env_path("XDG_CONFIG_HOME").filter(|p| p.is_absolute()).unwrap_or_else(|| home.join(".config")).join("autostart/rattib.desktop")
        }
    }

    pub fn start(_tip: &str, _open: &str, _quit: &str, _handler: Handler) {
        RUNNING.store(true, Ordering::Relaxed);
    }
    pub fn hwnd() -> isize {
        0
    }
    pub fn notify(title: &str, text: &str) {
        crate::platform::notify(title, text);
    }
    pub fn stop() {
        RUNNING.store(false, Ordering::Relaxed);
    }
    pub fn wake_other() -> bool {
        false
    }
    pub fn autostart() -> bool {
        if fake() {
            return *AUTOSTART.lock().unwrap();
        }
        login_item().is_file()
    }
    pub fn set_autostart(on: bool) -> Result<(), String> {
        if fake() {
            *AUTOSTART.lock().unwrap() = on;
            return Ok(());
        }
        let file = login_item();
        if !on {
            return match std::fs::remove_file(&file) {
                Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e.to_string()),
                _ => Ok(()),
            };
        }
        let exe = crate::platform::self_exe()?;
        let text = if cfg!(target_os = "macos") {
            format!(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n<plist version=\"1.0\"><dict>\n<key>Label</key><string>app.rattib</string>\n<key>ProgramArguments</key><array><string>{}</string><string>--background</string></array>\n<key>RunAtLoad</key><true/>\n<key>ProcessType</key><string>Interactive</string>\n</dict></plist>\n",
                exe.display().to_string().replace('&', "&amp;").replace('<', "&lt;")
            )
        } else {
            crate::platform::desktop_entry(&exe, true) + "X-GNOME-Autostart-enabled=true\n"
        };
        std::fs::create_dir_all(file.parent().unwrap()).map_err(|e| e.to_string())?;
        std::fs::write(&file, text).map_err(|e| e.to_string())
    }
}

pub use imp::*;
