//! The Rattib service: access that also works on the UAC prompt, the lock
//! screen and the sign-in screen, even before anyone opens Rattib.
//!
//! * `rattib.exe --service` runs as LocalSystem (started by Windows). It keeps
//!   one *agent* running in the session at the console.
//! * `rattib.exe --agent` is that agent: a SYSTEM process in the user's
//!   session. It shares the screen (following it onto the secure desktop),
//!   keeps its settings in %ProgramData%\Rattib and talks to the Rattib window
//!   over a pipe (`remote::agent`). With no window open it asks "allow?" with
//!   a plain Windows message box.
//! * `--install-service` / `--uninstall-service` run elevated (UAC) from the
//!   window's settings.

use crate::remote::agent::{self, AgentConfig, AgentInfo};
use crate::remote::{self, Event, Ui};
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

#[cfg(windows)]
pub const NAME: &str = "RattibRemote";

// ================================================================== agent

struct St {
    info: AgentInfo,
    cfg: AgentConfig,
    host_on: bool,
}

pub struct AgentHost {
    data: PathBuf,
    st: Mutex<St>,
    me: Mutex<Weak<AgentHost>>,
}

fn read_json(p: &Path) -> Value {
    std::fs::read_to_string(p).ok().and_then(|s| serde_json::from_str(&s).ok()).unwrap_or_else(|| json!({}))
}

impl AgentHost {
    pub fn new(data: PathBuf) -> Arc<AgentHost> {
        let v = read_json(&data.join("agent.json"));
        let s = |k: &str| v[k].as_str().filter(|s| !s.is_empty()).map(String::from);
        let cfg = AgentConfig { server: s("server"), unattended: s("unattended"), lang: s("lang").unwrap_or_else(|| "ar".into()) };
        let host_on = v["host_on"].as_bool().unwrap_or(true);
        let h = Arc::new(AgentHost { data, st: Mutex::new(St { info: AgentInfo { host_on, ..Default::default() }, cfg, host_on }), me: Mutex::new(Weak::new()) });
        *h.me.lock().unwrap() = Arc::downgrade(&h);
        h.apply();
        h
    }

    fn save(&self) {
        let st = self.st.lock().unwrap();
        let v = json!({ "server": st.cfg.server, "unattended": st.cfg.unattended, "lang": st.cfg.lang, "host_on": st.host_on });
        let _ = std::fs::create_dir_all(&self.data);
        let _ = std::fs::write(self.data.join("agent.json"), v.to_string());
    }

    fn apply(&self) {
        let cfg = self.st.lock().unwrap().cfg.clone();
        crate::i18n::set(&cfg.lang);
        remote::set_server(cfg.server.as_deref().and_then(remote::dirproto::ServerCode::parse));
        remote::set_unattended(cfg.unattended.clone());
    }

    fn ui(&self) -> Ui {
        let me = self.me.lock().unwrap().clone();
        Arc::new(move |ev| {
            if let Some(me) = me.upgrade() {
                me.on_event(ev);
            }
        })
    }

    pub fn start(&self) {
        if remote::host_running() {
            return;
        }
        let pass = remote::new_password();
        let id = remote::host_start(self.data.clone(), pass.clone(), self.ui());
        {
            let mut st = self.st.lock().unwrap();
            st.info.id = id;
            st.info.pass = pass;
            st.info.status = 1;
            st.info.short = None;
        }
        self.publish();
    }

    fn stop(&self) {
        remote::host_kick();
        remote::host_stop();
        let mut st = self.st.lock().unwrap();
        st.info.status = 0;
        st.info.short = None;
        drop(st);
        self.publish();
    }

    fn publish(&self) {
        let i = self.st.lock().unwrap().info.clone();
        agent::publish(&i);
    }

    fn on_event(&self, ev: Event) {
        agent::forward(&ev);
        let mut changed = true;
        {
            let mut st = self.st.lock().unwrap();
            match &ev {
                Event::HostStatus { online } => {
                    st.info.status = match online {
                        None => 1,
                        Some(true) => 2,
                        Some(false) => 3,
                    }
                }
                Event::HostError(_) => st.info.status = 3,
                Event::ShortId(n) => st.info.short = *n,
                Event::Password(p) => st.info.pass = p.clone(),
                Event::HostSession { active, .. } => st.info.session = *active,
                _ => changed = false,
            }
        }
        if changed {
            self.publish();
        }
        match ev {
            Event::Incoming { sid, peer, name } if !agent::has_window() => prompt(sid, &name, &peer),
            Event::IncomingGone { sid } => close_prompt(sid),
            Event::ClipSet(t) => clip_set(&t),
            _ => {}
        }
    }
}

impl agent::Host for AgentHost {
    fn info(&self) -> AgentInfo {
        self.st.lock().unwrap().info.clone()
    }

    fn new_pass(&self) {
        let p = remote::new_password();
        remote::set_password(&p);
        self.st.lock().unwrap().info.pass = p;
        self.publish();
    }

    fn decide(&self, sid: u64, allow: bool) {
        close_prompt(sid);
        remote::decide(sid, allow);
    }

    fn kick(&self) {
        remote::host_kick();
    }

    fn send_files(&self, paths: Vec<PathBuf>) {
        remote::host_send_files(paths, self.ui());
    }

    fn host_on(&self, on: bool) {
        {
            let mut st = self.st.lock().unwrap();
            st.host_on = on;
            st.info.host_on = on;
        }
        self.save();
        if on {
            self.start();
        } else {
            self.stop();
        }
    }

    fn config(&self, c: AgentConfig) {
        let server_changed = {
            let mut st = self.st.lock().unwrap();
            let changed = st.cfg.server != c.server;
            st.cfg = c;
            changed
        };
        self.save();
        self.apply();
        if server_changed && remote::host_running() {
            self.stop();
            if self.st.lock().unwrap().host_on {
                self.start();
            }
        }
    }
}

// ------------------------------------------------------------------ clipboard (agent side)

static CLIP: Mutex<(u32, String)> = Mutex::new((0, String::new()));

fn clip_set(t: &str) {
    let mut c = CLIP.lock().unwrap();
    c.1 = t.to_string();
    if crate::platform::set_clipboard(t).is_ok() {
        c.0 = crate::platform::clipboard_seq();
    }
}

/// While someone is connected, pass text copied here to them.
fn clip_watch() {
    std::thread::spawn(|| loop {
        std::thread::sleep(Duration::from_millis(500));
        if !remote::host_session_active() {
            CLIP.lock().unwrap().0 = crate::platform::clipboard_seq();
            continue;
        }
        let seq = crate::platform::clipboard_seq();
        let mut c = CLIP.lock().unwrap();
        if c.0 == seq {
            continue;
        }
        c.0 = seq;
        if let Some(t) = crate::platform::get_clipboard() {
            if t != c.1 {
                c.1 = t.clone();
                drop(c);
                remote::clip_out(&t);
            }
        }
    });
}

// ------------------------------------------------------------------ asking without a window

#[cfg(windows)]
fn prompt_title(sid: u64) -> String {
    format!("{} · {}", crate::i18n::tx("رتّب"), sid)
}

/// No Rattib window is open: ask with a plain message box.
#[cfg(windows)]
fn prompt(sid: u64, name: &str, peer: &str) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{MessageBoxW, IDYES, MB_ICONWARNING, MB_SETFOREGROUND, MB_TOPMOST, MB_YESNO};
    let who = if name.is_empty() { crate::i18n::tx("جهاز ما بنعرف اسمه").to_string() } else { name.to_string() };
    let text = tr!(
        "«{}» (الجهاز {}…) بدو يشوف شاشتك ويتحكم بالماوس والكيبورد.\n\nلا توافق إلا إذا بتعرف هالشخص وإنت اللي طلبت منه المساعدة.\n\nبتسمح؟",
        who,
        &peer[..8.min(peer.len())]
    );
    let title = prompt_title(sid);
    std::thread::spawn(move || {
        let (t, m) = (wide(&title), wide(&text));
        let rtl = if crate::i18n::rtl() { 0x80000 | 0x2000 } else { 0 };
        let r = unsafe { MessageBoxW(std::ptr::null_mut(), m.as_ptr(), t.as_ptr(), MB_YESNO | MB_ICONWARNING | MB_TOPMOST | MB_SETFOREGROUND | rtl) };
        remote::decide(sid, r == IDYES);
    });
}

#[cfg(windows)]
fn close_prompt(sid: u64) {
    use windows_sys::Win32::UI::WindowsAndMessaging::{FindWindowW, PostMessageW, WM_CLOSE};
    let (class, title) = (wide("#32770"), wide(&prompt_title(sid)));
    unsafe {
        let h = FindWindowW(class.as_ptr(), title.as_ptr());
        if !h.is_null() {
            PostMessageW(h, WM_CLOSE, 0, 0);
        }
    }
}

#[cfg(not(windows))]
fn prompt(sid: u64, _name: &str, _peer: &str) {
    // nobody to ask
    remote::decide(sid, false);
}

#[cfg(not(windows))]
fn close_prompt(_sid: u64) {}

#[cfg(windows)]
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

/// %ProgramData%\Rattib: the agent's key and settings (SYSTEM and admins only).
pub fn agent_data_dir() -> PathBuf {
    if let Some(p) = crate::platform::env_path("RATTIB_AGENT_DATA") {
        return p;
    }
    #[cfg(windows)]
    {
        crate::platform::env_path("ProgramData").unwrap_or_else(|| PathBuf::from(r"C:\ProgramData")).join("Rattib")
    }
    #[cfg(not(windows))]
    {
        crate::platform::data_dir().join("agent")
    }
}

/// `rattib.exe --agent`
pub fn agent_main() {
    let data = agent_data_dir();
    let _ = std::fs::create_dir_all(&data);
    #[cfg(windows)]
    {
        std::env::set_var("RATTIB_INBOX", win::user_inbox(&data));
        win::clipboard_window();
    }
    let host = AgentHost::new(data);
    if host.st.lock().unwrap().host_on {
        host.start();
    }
    agent::listen(host.clone());
    clip_watch();
    // the service ends us when it stops
    loop {
        std::thread::sleep(Duration::from_secs(20));
        // someone may have signed in since: their Downloads\Rattib from now on
        #[cfg(windows)]
        std::env::set_var("RATTIB_INBOX", win::user_inbox(&agent_data_dir()));
    }
}

// ================================================================== service (Windows)

#[cfg(windows)]
pub use win::{install_cli, run_elevated, service_main, status, uninstall_cli};

/// -1: not available here, 0: not installed, 1: running, 2: installed but stopped
#[cfg(not(windows))]
pub fn status() -> i32 {
    -1
}
#[cfg(not(windows))]
pub fn service_main() {}
#[cfg(not(windows))]
pub fn install_cli() -> i32 {
    1
}
#[cfg(not(windows))]
pub fn uninstall_cli() -> i32 {
    1
}
#[cfg(not(windows))]
pub fn run_elevated(_args: &str) -> Result<u32, String> {
    Err("Windows only".into())
}

#[cfg(windows)]
mod win {
    use super::*;
    use std::sync::atomic::{AtomicIsize, Ordering};
    use std::time::Instant;
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows_sys::Win32::Security::{DuplicateTokenEx, SecurityImpersonation, SetTokenInformation, TokenPrimary, TokenSessionId, TOKEN_ALL_ACCESS};
    use windows_sys::Win32::System::RemoteDesktop::{WTSGetActiveConsoleSessionId, WTSQueryUserToken};
    use windows_sys::Win32::System::Services::*;
    use windows_sys::Win32::System::Threading::{
        CreateEventW, CreateProcessAsUserW, GetCurrentProcess, OpenProcessToken, SetEvent, TerminateProcess, WaitForMultipleObjects,
        WaitForSingleObject, CREATE_NO_WINDOW, NORMAL_PRIORITY_CLASS, PROCESS_INFORMATION, STARTUPINFOW,
    };

    static STATUS: AtomicIsize = AtomicIsize::new(0);
    static STOP: AtomicIsize = AtomicIsize::new(0);
    static WAKE: AtomicIsize = AtomicIsize::new(0);

    fn report(state: u32, accept: u32) {
        let st = SERVICE_STATUS {
            dwServiceType: SERVICE_WIN32_OWN_PROCESS,
            dwCurrentState: state,
            dwControlsAccepted: accept,
            dwWin32ExitCode: 0,
            dwServiceSpecificExitCode: 0,
            dwCheckPoint: 0,
            dwWaitHint: if state == SERVICE_RUNNING || state == SERVICE_STOPPED { 0 } else { 5000 },
        };
        unsafe {
            SetServiceStatus(STATUS.load(Ordering::Relaxed) as _, &st);
        }
    }

    unsafe extern "system" fn handler(ctrl: u32, _et: u32, _data: *mut core::ffi::c_void, _ctx: *mut core::ffi::c_void) -> u32 {
        match ctrl {
            SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => {
                report(SERVICE_STOP_PENDING, 0);
                SetEvent(STOP.load(Ordering::Relaxed) as _);
                0
            }
            SERVICE_CONTROL_SESSIONCHANGE => {
                SetEvent(WAKE.load(Ordering::Relaxed) as _);
                0
            }
            SERVICE_CONTROL_INTERROGATE => 0,
            _ => 120, // ERROR_CALL_NOT_IMPLEMENTED
        }
    }

    unsafe extern "system" fn svc_main(_argc: u32, _argv: *mut windows_sys::core::PWSTR) {
        let name = wide(NAME);
        let h = RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(handler), std::ptr::null());
        if h.is_null() {
            return;
        }
        STATUS.store(h as isize, Ordering::Relaxed);
        STOP.store(CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) as isize, Ordering::Relaxed);
        WAKE.store(CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) as isize, Ordering::Relaxed);
        report(SERVICE_RUNNING, SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_SESSIONCHANGE);
        supervise();
        report(SERVICE_STOPPED, 0);
    }

    /// `rattib.exe --service` (only Windows' service manager starts it this way).
    pub fn service_main() {
        let mut name = wide(NAME);
        let table = [
            SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(svc_main) },
            SERVICE_TABLE_ENTRYW { lpServiceName: std::ptr::null_mut(), lpServiceProc: None },
        ];
        unsafe {
            StartServiceCtrlDispatcherW(table.as_ptr());
        }
    }

    /// Keep one agent running in the console session (the one with the screen).
    fn supervise() {
        let mut agent: Option<(HANDLE, u32, Instant)> = None;
        let mut fails = 0u32;
        let mut next_try = Instant::now();
        loop {
            let session = unsafe { WTSGetActiveConsoleSessionId() };
            if let Some((h, s, started)) = agent {
                let alive = unsafe { WaitForSingleObject(h, 0) } == WAIT_TIMEOUT;
                if !alive || s != session {
                    unsafe {
                        if alive {
                            TerminateProcess(h, 0);
                        }
                        CloseHandle(h);
                    }
                    agent = None;
                    if !alive && started.elapsed() < Duration::from_secs(30) {
                        fails += 1;
                    }
                } else if started.elapsed() > Duration::from_secs(60) {
                    fails = 0;
                }
            }
            if agent.is_none() && session != u32::MAX && Instant::now() >= next_try {
                match unsafe { launch(session) } {
                    Some(h) => agent = Some((h, session, Instant::now())),
                    None => fails += 1,
                }
                // crashing over and over: wait longer between tries
                next_try = Instant::now() + Duration::from_secs((1u64 << fails.min(6)).min(60));
            }
            let handles = [STOP.load(Ordering::Relaxed) as HANDLE, WAKE.load(Ordering::Relaxed) as HANDLE];
            let r = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, 2000) };
            if r == WAIT_OBJECT_0 {
                break;
            }
        }
        if let Some((h, _, _)) = agent {
            unsafe {
                TerminateProcess(h, 0);
                CloseHandle(h);
            }
        }
    }

    /// Start `rattib.exe --agent` as SYSTEM inside `session`.
    unsafe fn launch(session: u32) -> Option<HANDLE> {
        let mut tok: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &mut tok) == 0 {
            return None;
        }
        let mut dup: HANDLE = std::ptr::null_mut();
        let ok = DuplicateTokenEx(tok, TOKEN_ALL_ACCESS, std::ptr::null(), SecurityImpersonation, TokenPrimary, &mut dup);
        CloseHandle(tok);
        if ok == 0 {
            return None;
        }
        if SetTokenInformation(dup, TokenSessionId, &session as *const u32 as _, 4) == 0 {
            CloseHandle(dup);
            return None;
        }
        let exe = std::env::current_exe().ok()?;
        let mut cmd = wide(&format!("\"{}\" --agent", exe.display()));
        let mut desk = wide("winsta0\\default");
        let mut si: STARTUPINFOW = std::mem::zeroed();
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        si.lpDesktop = desk.as_mut_ptr();
        let mut pi: PROCESS_INFORMATION = std::mem::zeroed();
        let ok = CreateProcessAsUserW(
            dup,
            std::ptr::null(),
            cmd.as_mut_ptr(),
            std::ptr::null(),
            std::ptr::null(),
            0,
            CREATE_NO_WINDOW | NORMAL_PRIORITY_CLASS,
            std::ptr::null(),
            std::ptr::null(),
            &si,
            &mut pi,
        );
        CloseHandle(dup);
        if ok == 0 {
            return None;
        }
        CloseHandle(pi.hThread);
        Some(pi.hProcess)
    }

    // ------------------------------------------------------------- agent helpers

    /// Files received by the agent go to the signed-in user's Downloads\Rattib.
    pub fn user_inbox(data: &Path) -> PathBuf {
        use windows_sys::Win32::System::Com::CoTaskMemFree;
        use windows_sys::Win32::UI::Shell::{SHGetKnownFolderPath, FOLDERID_Downloads};
        unsafe {
            let session = WTSGetActiveConsoleSessionId();
            let mut tok: HANDLE = std::ptr::null_mut();
            if WTSQueryUserToken(session, &mut tok) != 0 {
                let mut p: windows_sys::core::PWSTR = std::ptr::null_mut();
                let hr = SHGetKnownFolderPath(&FOLDERID_Downloads, 0, tok, &mut p);
                CloseHandle(tok);
                if hr == 0 && !p.is_null() {
                    let len = (0..).take_while(|i| *p.add(*i) != 0).count();
                    let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, len));
                    CoTaskMemFree(p as _);
                    return PathBuf::from(s).join("Rattib");
                }
            }
        }
        // nobody signed in yet
        data.join("Inbox")
    }

    /// A hidden window that owns the clipboard for the agent (it has no other window).
    pub fn clipboard_window() {
        use windows_sys::Win32::UI::WindowsAndMessaging::{CreateWindowExW, DispatchMessageW, GetMessageW, TranslateMessage, HWND_MESSAGE, MSG};
        std::thread::spawn(|| unsafe {
            let class = wide("STATIC");
            let h = CreateWindowExW(0, class.as_ptr(), std::ptr::null(), 0, 0, 0, 0, 0, HWND_MESSAGE, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null());
            if h.is_null() {
                return;
            }
            crate::platform::set_parent_hwnd(h as isize);
            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        });
    }

    // ------------------------------------------------------------- install / status

    struct Sc(SC_HANDLE);
    impl Drop for Sc {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    CloseServiceHandle(self.0);
                }
            }
        }
    }

    fn manager(access: u32) -> Option<Sc> {
        let h = unsafe { OpenSCManagerW(std::ptr::null(), std::ptr::null(), access) };
        (!h.is_null()).then_some(Sc(h))
    }

    fn open(m: &Sc, access: u32) -> Option<Sc> {
        let name = wide(NAME);
        let h = unsafe { OpenServiceW(m.0, name.as_ptr(), access) };
        (!h.is_null()).then_some(Sc(h))
    }

    pub fn status() -> i32 {
        let Some(m) = manager(SC_MANAGER_CONNECT) else { return 0 };
        let Some(s) = open(&m, SERVICE_QUERY_STATUS) else { return 0 };
        let mut st: SERVICE_STATUS = unsafe { std::mem::zeroed() };
        if unsafe { QueryServiceStatus(s.0, &mut st) } == 0 {
            return 2;
        }
        if st.dwCurrentState == SERVICE_RUNNING || st.dwCurrentState == SERVICE_START_PENDING {
            1
        } else {
            2
        }
    }

    fn stop_and_wait(s: &Sc) {
        let mut st: SERVICE_STATUS = unsafe { std::mem::zeroed() };
        unsafe {
            ControlService(s.0, SERVICE_CONTROL_STOP, &mut st);
        }
        for _ in 0..50 {
            if unsafe { QueryServiceStatus(s.0, &mut st) } == 0 || st.dwCurrentState == SERVICE_STOPPED {
                break;
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        // the agent's exe may take a moment to be released
        std::thread::sleep(Duration::from_millis(500));
    }

    fn program_dir() -> PathBuf {
        crate::platform::env_path("ProgramW6432")
            .or_else(|| crate::platform::env_path("ProgramFiles"))
            .unwrap_or_else(|| PathBuf::from(r"C:\Program Files"))
            .join("Rattib")
    }

    /// Only SYSTEM and administrators may read the agent's key and settings.
    fn make_private_dir(dir: &Path) {
        use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
        use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
        use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
        if dir.exists() {
            return;
        }
        let sddl = wide("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
        let path = wide(&dir.to_string_lossy());
        unsafe {
            let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
            if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut sd as *mut _ as _, std::ptr::null_mut()) != 0 {
                let sa = SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 };
                CreateDirectoryW(path.as_ptr(), &sa);
                windows_sys::Win32::Foundation::LocalFree(sd as _);
            }
        }
        let _ = std::fs::create_dir_all(dir);
    }

    fn arg_after(flag: &str) -> Option<String> {
        let a: Vec<String> = std::env::args().collect();
        a.iter().position(|x| x == flag).and_then(|i| a.get(i + 1).cloned())
    }

    fn firewall(exe: &Path, add: bool) {
        use std::os::windows::process::CommandExt;
        let mut c = std::process::Command::new("netsh");
        c.args(["advfirewall", "firewall", "delete", "rule", "name=Rattib Remote Control"]).creation_flags(0x0800_0000);
        let _ = c.status();
        if add {
            let mut c = std::process::Command::new("netsh");
            c.args(["advfirewall", "firewall", "add", "rule", "name=Rattib Remote Control", "dir=in", "action=allow", "enable=yes"])
                .arg(format!("program={}", exe.display()))
                .creation_flags(0x0800_0000);
            let _ = c.status();
        }
    }

    /// `rattib.exe --install-service --from <the window's data folder>` (elevated).
    pub fn install_cli() -> i32 {
        match install() {
            Ok(()) => 0,
            Err(e) => {
                crate::platform::message_box(crate::i18n::tx("رتّب"), &tr!("ما قدرنا نركّب خدمة رتّب: {}", e));
                1
            }
        }
    }

    fn install() -> Result<(), String> {
        let from = arg_after("--from").map(PathBuf::from);
        if let Some(lang) = arg_after("--lang") {
            crate::i18n::set(&lang);
        }
        let m = manager(SC_MANAGER_ALL_ACCESS).ok_or_else(|| crate::i18n::tx("لازم صلاحية المسؤول").to_string())?;
        // updating: stop the old one so its exe can be replaced
        if let Some(s) = open(&m, SERVICE_ALL_ACCESS) {
            stop_and_wait(&s);
        }
        let dir = program_dir();
        std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
        let target = dir.join("rattib.exe");
        let me = std::env::current_exe().map_err(|e| e.to_string())?;
        if !me.to_string_lossy().eq_ignore_ascii_case(&target.to_string_lossy()) {
            // (the agent in the user's session may still be running from there)
            crate::platform::replace_exe(&me, &target).map_err(|e| format!("{}: {e}", target.display()))?;
        }
        // same number as the window's: take its key and settings along
        let data = agent_data_dir();
        make_private_dir(&data);
        if let Some(from) = &from {
            if let Ok(k) = std::fs::read(from.join("remote.key")) {
                let _ = std::fs::write(data.join("remote.key"), k);
            }
            let s = read_json(&from.join("settings.json"));
            let mut a = read_json(&data.join("agent.json"));
            a["server"] = s["rc_server"].clone();
            a["unattended"] = s["rc_unattended"].clone();
            a["lang"] = s["lang"].clone();
            if a["host_on"].is_null() {
                a["host_on"] = json!(true);
            }
            let _ = std::fs::write(data.join("agent.json"), a.to_string());
        }
        // direct connections may come in: let the service's exe through the firewall
        firewall(&target, true);
        let bin = wide(&format!("\"{}\" --service", target.display()));
        let (name, display) = (wide(NAME), wide("Rattib Remote Control"));
        let svc = match open(&m, SERVICE_ALL_ACCESS) {
            Some(s) => {
                unsafe {
                    ChangeServiceConfigW(
                        s.0,
                        SERVICE_NO_CHANGE,
                        SERVICE_AUTO_START,
                        SERVICE_NO_CHANGE,
                        bin.as_ptr(),
                        std::ptr::null(),
                        std::ptr::null_mut(),
                        std::ptr::null(),
                        std::ptr::null(),
                        std::ptr::null(),
                        display.as_ptr(),
                    );
                }
                s
            }
            None => {
                let h = unsafe {
                    CreateServiceW(
                        m.0,
                        name.as_ptr(),
                        display.as_ptr(),
                        SERVICE_ALL_ACCESS,
                        SERVICE_WIN32_OWN_PROCESS,
                        SERVICE_AUTO_START,
                        SERVICE_ERROR_NORMAL,
                        bin.as_ptr(),
                        std::ptr::null(),
                        std::ptr::null_mut(),
                        std::ptr::null(),
                        std::ptr::null(),
                        std::ptr::null(),
                    )
                };
                if h.is_null() {
                    return Err(std::io::Error::last_os_error().to_string());
                }
                Sc(h)
            }
        };
        unsafe {
            let mut desc = wide("Lets you reach this computer with Rattib, including the UAC prompt and the lock screen.");
            let d = SERVICE_DESCRIPTIONW { lpDescription: desc.as_mut_ptr() };
            ChangeServiceConfig2W(svc.0, SERVICE_CONFIG_DESCRIPTION, &d as *const _ as _);
            // start again if it ever stops unexpectedly
            let mut actions = [SC_ACTION { Type: SC_ACTION_RESTART, Delay: 5000 }, SC_ACTION { Type: SC_ACTION_RESTART, Delay: 5000 }, SC_ACTION { Type: SC_ACTION_RESTART, Delay: 30000 }];
            let fa = SERVICE_FAILURE_ACTIONSW { dwResetPeriod: 86400, lpRebootMsg: std::ptr::null_mut(), lpCommand: std::ptr::null_mut(), cActions: 3, lpsaActions: actions.as_mut_ptr() };
            ChangeServiceConfig2W(svc.0, SERVICE_CONFIG_FAILURE_ACTIONS, &fa as *const _ as _);
            if StartServiceW(svc.0, 0, std::ptr::null()) == 0 {
                let e = std::io::Error::last_os_error();
                // 1056: already running
                if e.raw_os_error() != Some(1056) {
                    return Err(e.to_string());
                }
            }
        }
        Ok(())
    }

    /// `rattib.exe --uninstall-service` (elevated).
    pub fn uninstall_cli() -> i32 {
        let Some(m) = manager(SC_MANAGER_ALL_ACCESS) else { return 1 };
        if let Some(s) = open(&m, SERVICE_ALL_ACCESS) {
            stop_and_wait(&s);
            unsafe {
                DeleteService(s.0);
            }
        }
        firewall(&program_dir().join("rattib.exe"), false);
        // the permanent password goes; the key stays so a reinstall keeps the number
        let _ = std::fs::remove_file(agent_data_dir().join("agent.json"));
        let dir = program_dir();
        let me = std::env::current_exe().ok();
        if me.as_deref().and_then(|p| p.parent()) != Some(dir.as_path()) {
            let _ = std::fs::remove_file(dir.join("rattib.exe"));
            let _ = std::fs::remove_dir(&dir);
        }
        0
    }

    /// Run this exe elevated (UAC) with `args` and wait for it. Returns its exit code.
    pub fn run_elevated(args: &str) -> Result<u32, String> {
        use windows_sys::Win32::System::Threading::GetExitCodeProcess;
        use windows_sys::Win32::UI::Shell::{ShellExecuteExW, SEE_MASK_NOCLOSEPROCESS, SHELLEXECUTEINFOW};
        let exe = std::env::current_exe().map_err(|e| e.to_string())?;
        let (verb, file, params) = (wide("runas"), wide(&exe.to_string_lossy()), wide(args));
        unsafe {
            let mut sei: SHELLEXECUTEINFOW = std::mem::zeroed();
            sei.cbSize = std::mem::size_of::<SHELLEXECUTEINFOW>() as u32;
            sei.fMask = SEE_MASK_NOCLOSEPROCESS;
            sei.lpVerb = verb.as_ptr();
            sei.lpFile = file.as_ptr();
            sei.lpParameters = params.as_ptr();
            sei.nShow = 0; // SW_HIDE
            if ShellExecuteExW(&mut sei) == 0 {
                let e = std::io::Error::last_os_error();
                // 1223: the person said no to UAC
                return Err(if e.raw_os_error() == Some(1223) { "cancelled".into() } else { e.to_string() });
            }
            if sei.hProcess.is_null() {
                return Ok(0);
            }
            WaitForSingleObject(sei.hProcess, u32::MAX);
            let mut code = 1u32;
            GetExitCodeProcess(sei.hProcess, &mut code);
            CloseHandle(sei.hProcess);
            Ok(code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::remote::ClientEvent;
    use std::sync::mpsc;
    use std::time::Instant;

    fn wait(rx: &mpsc::Receiver<String>, what: &str) -> String {
        let t0 = Instant::now();
        loop {
            let s = rx.recv_timeout(Duration::from_secs(15)).unwrap_or_else(|_| panic!("timed out waiting for {what}"));
            if s.starts_with(what) {
                return s;
            }
            assert!(t0.elapsed() < Duration::from_secs(20), "waiting for {what}");
        }
    }

    /// The window talks to an agent over the pipe (a Unix socket here): it
    /// shows the agent's ID and password, answers its "allow?" and pushes the
    /// permanent password. Own process: `cargo test agent_pipe -- --ignored`
    #[test]
    #[ignore]
    fn agent_pipe() {
        std::env::set_var("RATTIB_RC_LOCAL", "1");
        let dir = std::env::temp_dir().join(format!("rattib-agent-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::env::set_var("RATTIB_AGENT_SOCK", dir.join("agent.sock"));
        std::env::set_var("RATTIB_INBOX", dir.join("inbox"));

        let host = AgentHost::new(dir.join("agent"));
        host.start();
        agent::listen(host.clone());
        std::thread::sleep(Duration::from_millis(300));

        // the window
        let (tx, rx) = mpsc::channel::<String>();
        let win_ui: Ui = Arc::new(move |e| {
            let s = match e {
                Event::Agent(i) => format!("agent {} {} {}", i.status, i.pass, i.id.len()),
                Event::Incoming { sid, .. } => {
                    agent::decide(sid, true);
                    "incoming".into()
                }
                Event::HostSession { active, unattended, .. } => format!("session {active} {unattended}"),
                Event::AgentLost => "lost".into(),
                _ => return,
            };
            let _ = tx.send(s);
        });
        assert!(agent::attach(win_ui));
        let first = wait(&rx, "agent");
        assert!(first.ends_with(" 52"), "{first}");
        let info = loop {
            let i = agent::info().unwrap();
            if i.status == 2 {
                break i;
            }
            wait(&rx, "agent");
        };
        assert_eq!(info.pass.len(), 6);

        // a viewer comes in with the one-time password: the window says yes
        let (vtx, vrx) = mpsc::channel::<String>();
        let viewer: Ui = Arc::new(move |e| {
            let s = match e {
                Event::Client(ClientEvent::Connected { w, h, .. }) => format!("connected {w}x{h}"),
                Event::Client(ClientEvent::Failed(f)) => format!("failed {f:?}"),
                Event::Client(ClientEvent::Closed { by_me }) => format!("closed {by_me}"),
                _ => return,
            };
            let _ = vtx.send(s);
        });
        remote::connect(&info.id, &info.pass, viewer.clone()).unwrap();
        assert_eq!(wait(&rx, "incoming"), "incoming");
        assert_eq!(wait(&vrx, "connected"), "connected 1280x720");
        assert_eq!(wait(&rx, "session"), "session true false");
        remote::disconnect();
        assert_eq!(wait(&vrx, "closed"), "closed true");
        assert_eq!(wait(&rx, "session"), "session false false");

        // a new password from the window
        agent::new_pass();
        let t0 = Instant::now();
        while agent::info().unwrap().pass == info.pass {
            assert!(t0.elapsed() < Duration::from_secs(5));
            std::thread::sleep(Duration::from_millis(50));
        }

        // the permanent password set in the window reaches the agent
        let hash = remote::hash_password("مفتاح البيت 99");
        agent::config(&AgentConfig { server: None, unattended: Some(hash), lang: "ar".into() });
        std::thread::sleep(Duration::from_millis(300));
        remote::connect(&info.id, "مفتاح البيت 99", viewer.clone()).unwrap();
        assert_eq!(wait(&vrx, "connected"), "connected 1280x720");
        assert_eq!(wait(&rx, "session"), "session true true");
        remote::disconnect();
        assert_eq!(wait(&vrx, "closed"), "closed true");
        // and the agent kept it
        let saved = read_json(&dir.join("agent").join("agent.json"));
        assert!(saved["unattended"].as_str().unwrap().starts_with("pbkdf2-"));

        remote::host_stop();
        let _ = std::fs::remove_dir_all(dir);
    }
}
