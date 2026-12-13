//! The agent and the window talk over a local pipe.
//!
//! With the Rattib service installed (Windows), the computer is shared by the
//! *agent*: a SYSTEM process in the signed-in session that can also see and
//! use the UAC prompt and the lock screen. The Rattib window then only shows
//! the agent's number and password and answers its "allow?" questions.
//!
//! Windows: named pipe `\\.\pipe\rattib-agent`, only for interactive users of
//! the agent's own session. Elsewhere (tests): a Unix socket.

use super::proto::{R, W};
use super::{rt, Event, Ui, XState, Xfer};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::mpsc;

pub const VERSION: u16 = 1;

// window -> agent
const U_HELLO: u8 = 1;
const U_NEW_PASS: u8 = 2;
const U_DECIDE: u8 = 3;
const U_KICK: u8 = 4;
const U_FILES: u8 = 5;
const U_HOST_ON: u8 = 6;
const U_CONFIG: u8 = 7;
// agent -> window
const A_STATE: u8 = 0x81;
const A_INCOMING: u8 = 0x82;
const A_GONE: u8 = 0x83;
const A_SESSION: u8 = 0x84;
const A_BLOCKED: u8 = 0x85;
const A_FILE: u8 = 0x86;
const A_ERROR: u8 = 0x87;

/// What the agent tells the window about itself.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AgentInfo {
    pub id: String,
    pub short: Option<u32>,
    pub pass: String,
    /// 0 off, 1 starting, 2 ready, 3 problem (like the page's status dot)
    pub status: u8,
    pub host_on: bool,
    pub session: bool,
}

/// The settings the agent keeps (agent.json in its data folder).
#[derive(Clone, Debug, Default, PartialEq)]
pub struct AgentConfig {
    pub server: Option<String>,
    pub unattended: Option<String>,
    pub lang: String,
}

async fn read_msg<T: AsyncRead + Unpin>(r: &mut T) -> Option<(u8, Vec<u8>)> {
    let mut len = [0u8; 4];
    r.read_exact(&mut len).await.ok()?;
    let n = u32::from_le_bytes(len) as usize;
    if n == 0 || n > 1 << 20 {
        return None;
    }
    let mut b = vec![0u8; n];
    r.read_exact(&mut b).await.ok()?;
    let kind = b[0];
    b.remove(0);
    Some((kind, b))
}

fn info_msg(i: &AgentInfo) -> Vec<u8> {
    let mut w = W::msg(A_STATE);
    w.str(&i.id).u32(i.short.unwrap_or(0)).str(&i.pass).u8(i.status).u8(i.host_on as u8).u8(i.session as u8);
    w.done()
}

fn parse_info(p: &[u8]) -> Option<AgentInfo> {
    let mut r = R::new(p);
    Some(AgentInfo {
        id: r.str()?,
        short: Some(r.u32()?).filter(|n| *n != 0),
        pass: r.str()?,
        status: r.u8()?,
        host_on: r.u8()? != 0,
        session: r.u8()? != 0,
    })
}

fn file_msg(x: &Xfer) -> Vec<u8> {
    let (state, path) = match &x.state {
        XState::Running => (0, String::new()),
        XState::Done(p) => (1, p.as_ref().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default()),
        XState::Failed => (2, String::new()),
    };
    let mut w = W::msg(A_FILE);
    w.u64(x.id).str(&x.name).u64(x.done).u64(x.total).u8(x.incoming as u8).u8(state).str(&path);
    w.done()
}

fn parse_file(p: &[u8]) -> Option<Xfer> {
    let mut r = R::new(p);
    let (id, name, done, total, incoming, state, path) = (r.u64()?, r.str()?, r.u64()?, r.u64()?, r.u8()? != 0, r.u8()?, r.str()?);
    let state = match state {
        0 => XState::Running,
        1 => XState::Done((!path.is_empty()).then(|| PathBuf::from(path))),
        _ => XState::Failed,
    };
    Some(Xfer { id, name, done, total, incoming, state })
}

fn config_msg(c: &AgentConfig) -> Vec<u8> {
    let mut w = W::msg(U_CONFIG);
    w.str(c.server.as_deref().unwrap_or("")).str(c.unattended.as_deref().unwrap_or("")).str(&c.lang);
    w.done()
}

fn parse_config(p: &[u8]) -> Option<AgentConfig> {
    let mut r = R::new(p);
    let (server, unattended, lang) = (r.str()?, r.str()?, r.str()?);
    Some(AgentConfig { server: (!server.is_empty()).then_some(server), unattended: (!unattended.is_empty()).then_some(unattended), lang })
}

// ================================================================== transport

#[cfg(windows)]
const PIPE: &str = r"\\.\pipe\rattib-agent";

#[cfg(unix)]
fn sock_path() -> PathBuf {
    crate::platform::env_path("RATTIB_AGENT_SOCK").unwrap_or_else(|| crate::platform::data_dir().join("agent.sock"))
}

type Rd = Box<dyn AsyncRead + Unpin + Send>;
type Wr = Box<dyn AsyncWrite + Unpin + Send>;

#[cfg(windows)]
async fn dial() -> Option<(Rd, Wr)> {
    let c = tokio::net::windows::named_pipe::ClientOptions::new().open(PIPE).ok()?;
    let (r, w) = tokio::io::split(c);
    Some((Box::new(r), Box::new(w)))
}

#[cfg(unix)]
async fn dial() -> Option<(Rd, Wr)> {
    let c = tokio::net::UnixStream::connect(sock_path()).await.ok()?;
    let (r, w) = c.into_split();
    Some((Box::new(r), Box::new(w)))
}

// ================================================================== window side

struct Link {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    info: AgentInfo,
}

static LINK: Mutex<Option<Link>> = Mutex::new(None);

pub fn attached() -> bool {
    LINK.lock().unwrap().is_some()
}

pub fn info() -> Option<AgentInfo> {
    LINK.lock().unwrap().as_ref().map(|l| l.info.clone())
}

fn send(m: Vec<u8>) {
    if let Some(l) = LINK.lock().unwrap().as_ref() {
        let _ = l.tx.send(m);
    }
}

/// Connect to the agent, if one runs. Events arrive through `ui`
/// (`Event::Agent` with its state, `Event::AgentLost` when it goes away).
pub fn attach(ui: Ui) -> bool {
    if attached() {
        return true;
    }
    let Some((mut rd, mut wr)) = rt().block_on(async { tokio::time::timeout(std::time::Duration::from_secs(2), dial()).await.ok().flatten() }) else {
        return false;
    };
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    *LINK.lock().unwrap() = Some(Link { tx: tx.clone(), info: AgentInfo::default() });
    let mut hello = W::msg(U_HELLO);
    hello.u16(VERSION);
    let _ = tx.send(hello.done());
    rt().spawn(async move {
        while let Some(m) = rx.recv().await {
            if wr.write_all(&m).await.is_err() {
                break;
            }
        }
    });
    rt().spawn(async move {
        while let Some((k, p)) = read_msg(&mut rd).await {
            match k {
                A_STATE => {
                    if let Some(i) = parse_info(&p) {
                        if let Some(l) = LINK.lock().unwrap().as_mut() {
                            l.info = i.clone();
                        }
                        ui(Event::Agent(i));
                    }
                }
                A_INCOMING => {
                    let mut r = R::new(&p);
                    if let (Some(sid), Some(peer), Some(name)) = (r.u64(), r.str(), r.str()) {
                        ui(Event::Incoming { sid, peer, name });
                    }
                }
                A_GONE => {
                    if let Some(sid) = R::new(&p).u64() {
                        ui(Event::IncomingGone { sid });
                    }
                }
                A_SESSION => {
                    let mut r = R::new(&p);
                    if let (Some(a), Some(name), Some(u)) = (r.u8(), r.str(), r.u8()) {
                        ui(Event::HostSession { active: a != 0, name, unattended: u != 0 });
                    }
                }
                A_BLOCKED => ui(Event::Blocked),
                A_FILE => {
                    if let Some(x) = parse_file(&p) {
                        ui(Event::File(x));
                    }
                }
                A_ERROR => ui(Event::HostError(R::new(&p).str().unwrap_or_default())),
                _ => {}
            }
        }
        *LINK.lock().unwrap() = None;
        ui(Event::AgentLost);
    });
    true
}

pub fn new_pass() {
    send(W::msg(U_NEW_PASS).done());
}

pub fn decide(sid: u64, allow: bool) {
    let mut w = W::msg(U_DECIDE);
    w.u64(sid).u8(allow as u8);
    send(w.done());
}

pub fn kick() {
    send(W::msg(U_KICK).done());
}

pub fn send_files(paths: &[PathBuf]) {
    let mut w = W::msg(U_FILES);
    w.u32(paths.len() as u32);
    for p in paths {
        w.str(&p.to_string_lossy());
    }
    send(w.done());
}

pub fn host_on(on: bool) {
    let mut w = W::msg(U_HOST_ON);
    w.u8(on as u8);
    send(w.done());
}

pub fn config(c: &AgentConfig) {
    send(config_msg(c));
}

// ================================================================== agent side

/// How the agent's host part is driven; the agent process provides it.
pub trait Host: Send + Sync + 'static {
    fn info(&self) -> AgentInfo;
    fn new_pass(&self);
    fn decide(&self, sid: u64, allow: bool);
    fn kick(&self);
    fn send_files(&self, paths: Vec<PathBuf>);
    fn host_on(&self, on: bool);
    fn config(&self, c: AgentConfig);
}

static CLIENTS: Mutex<Vec<mpsc::UnboundedSender<Vec<u8>>>> = Mutex::new(Vec::new());

/// Is a window listening (someone who can answer "allow?")?
pub fn has_window() -> bool {
    let mut c = CLIENTS.lock().unwrap();
    c.retain(|t| !t.is_closed());
    !c.is_empty()
}

fn broadcast(m: Vec<u8>) {
    let mut c = CLIENTS.lock().unwrap();
    c.retain(|t| t.send(m.clone()).is_ok());
}

/// Pass a host event on to the window(s). Returns false for events the
/// agent handles itself.
pub fn forward(ev: &Event) {
    let m = match ev {
        Event::Incoming { sid, peer, name } => {
            let mut w = W::msg(A_INCOMING);
            w.u64(*sid).str(peer).str(name);
            w.done()
        }
        Event::IncomingGone { sid } => {
            let mut w = W::msg(A_GONE);
            w.u64(*sid);
            w.done()
        }
        Event::HostSession { active, name, unattended } => {
            let mut w = W::msg(A_SESSION);
            w.u8(*active as u8).str(name).u8(*unattended as u8);
            w.done()
        }
        Event::Blocked => W::msg(A_BLOCKED).done(),
        Event::File(x) => file_msg(x),
        Event::HostError(e) => {
            let mut w = W::msg(A_ERROR);
            w.str(e);
            w.done()
        }
        _ => return,
    };
    broadcast(m);
}

/// The agent's state changed: tell the window(s).
pub fn publish(i: &AgentInfo) {
    broadcast(info_msg(i));
}

async fn serve_window(mut rd: Rd, mut wr: Wr, host: Arc<dyn Host>) {
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let _ = tx.send(info_msg(&host.info()));
    CLIENTS.lock().unwrap().push(tx);
    let writer = tokio::spawn(async move {
        while let Some(m) = rx.recv().await {
            if wr.write_all(&m).await.is_err() {
                break;
            }
        }
    });
    while let Some((k, p)) = read_msg(&mut rd).await {
        let h = host.clone();
        // the host calls may block briefly (starting the endpoint, hashing)
        let _ = tokio::task::spawn_blocking(move || match k {
            U_NEW_PASS => h.new_pass(),
            U_DECIDE => {
                let mut r = R::new(&p);
                if let (Some(sid), Some(a)) = (r.u64(), r.u8()) {
                    h.decide(sid, a != 0);
                }
            }
            U_KICK => h.kick(),
            U_FILES => {
                let mut r = R::new(&p);
                let n = r.u32().unwrap_or(0).min(1000);
                let paths: Vec<PathBuf> = (0..n).filter_map(|_| r.str()).map(PathBuf::from).collect();
                h.send_files(paths);
            }
            U_HOST_ON => h.host_on(p.first().copied().unwrap_or(1) != 0),
            U_CONFIG => {
                if let Some(c) = parse_config(&p) {
                    h.config(c);
                }
            }
            _ => {}
        })
        .await;
    }
    writer.abort();
}

/// Accept windows until the process ends (runs on the agent's runtime).
pub fn listen(host: Arc<dyn Host>) {
    rt().spawn(async move {
        if let Err(e) = listen_loop(host).await {
            eprintln!("agent pipe: {e}");
        }
    });
}

#[cfg(unix)]
async fn listen_loop(host: Arc<dyn Host>) -> std::io::Result<()> {
    let path = sock_path();
    let _ = std::fs::remove_file(&path);
    let l = tokio::net::UnixListener::bind(&path)?;
    loop {
        let (c, _) = l.accept().await?;
        let (r, w) = c.into_split();
        tokio::spawn(serve_window(Box::new(r), Box::new(w), host.clone()));
    }
}

#[cfg(windows)]
async fn listen_loop(host: Arc<dyn Host>) -> std::io::Result<()> {
    use std::os::windows::io::AsRawHandle;
    use tokio::net::windows::named_pipe::ServerOptions;
    let sa = pipe_security();
    let make = |first: bool| unsafe {
        let mut o = ServerOptions::new();
        o.first_pipe_instance(first).reject_remote_clients(true);
        match sa {
            Some(p) => o.create_with_security_attributes_raw(PIPE, p as *mut core::ffi::c_void),
            None => o.create(PIPE),
        }
    };
    let mut server = make(true)?;
    let mine = my_session();
    loop {
        server.connect().await?;
        let client = std::mem::replace(&mut server, make(false)?);
        // only the window of the session this agent serves
        let mut sid = u32::MAX;
        unsafe {
            windows_sys::Win32::System::Pipes::GetNamedPipeClientSessionId(client.as_raw_handle() as _, &mut sid);
        }
        if sid != mine {
            continue;
        }
        let (r, w) = tokio::io::split(client);
        tokio::spawn(serve_window(Box::new(r), Box::new(w), host.clone()));
    }
}

#[cfg(windows)]
fn my_session() -> u32 {
    let mut s = 0u32;
    unsafe {
        windows_sys::Win32::System::RemoteDesktop::ProcessIdToSessionId(windows_sys::Win32::System::Threading::GetCurrentProcessId(), &mut s);
    }
    s
}

/// SYSTEM and administrators: full access; signed-in (interactive) users: read and write.
#[cfg(windows)]
fn pipe_security() -> Option<usize> {
    use windows_sys::Win32::Security::Authorization::ConvertStringSecurityDescriptorToSecurityDescriptorW;
    use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
    let sddl: Vec<u16> = "D:(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;IU)".encode_utf16().chain(Some(0)).collect();
    let mut sd: *mut core::ffi::c_void = std::ptr::null_mut();
    unsafe {
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), 1, &mut sd as *mut _ as _, std::ptr::null_mut()) == 0 {
            return None;
        }
        // kept for the life of the process
        let sa = Box::new(SECURITY_ATTRIBUTES { nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32, lpSecurityDescriptor: sd, bInheritHandle: 0 });
        Some(Box::into_raw(sa) as usize)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn messages() {
        let i = AgentInfo { id: "abc".into(), short: Some(123456789), pass: "111222".into(), status: 2, host_on: true, session: false };
        assert_eq!(parse_info(&info_msg(&i)[5..]), Some(i));
        let x = Xfer { id: 3, name: "ملف.txt".into(), done: 10, total: 10, incoming: true, state: XState::Done(Some(PathBuf::from("/tmp/ملف.txt"))) };
        let y = parse_file(&file_msg(&x)[5..]).unwrap();
        assert_eq!((y.id, y.name, y.state), (3, x.name.clone(), x.state.clone()));
        let c = AgentConfig { server: Some("rattib://x".into()), unattended: None, lang: "en".into() };
        assert_eq!(parse_config(&config_msg(&c)[5..]), Some(c));
    }
}
