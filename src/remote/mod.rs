//! Remote control between two computers running Rattib.
//!
//! Connectivity is iroh: each computer has a stable key pair whose public
//! key is its device ID. iroh finds a direct path (hole punching) and falls
//! back to a relay; everything is end-to-end encrypted with the device keys
//! (QUIC with TLS 1.3), so the ID can't be impersonated and a relay only ever
//! carries ciphertext. On top of that the host requires the one-time password
//! *and* an explicit "allow" from the person at the screen, or the owner's
//! permanent password (unattended access). The password is proven, never
//! sent (`auth.rs`), so not even the server that looked a number up can
//! stand in for either side.
//!
//! By default the public iroh servers find computers by their long ID. With
//! a Rattib server (`set_server`) everything goes through that server instead
//! and computers get short 9-digit numbers (see `dirproto`).
//!
//! Runs on its own tokio runtime; results reach the UI through `Ui` callbacks.

pub mod agent;
mod auth;
pub mod codec;
mod link;
pub mod dirproto;
pub mod proto;
mod capture;
mod desktop;
mod input;
#[cfg(target_os = "macos")]
mod mac;
#[cfg(target_os = "linux")]
mod x11;

use dirproto::{Query, ServerCode};
use iroh::endpoint::{presets, Connection, SendStream};
use iroh::{Endpoint, EndpointAddr, PublicKey, RelayMap, RelayMode, RelayUrl, SecretKey};
use proto::{Input, Reason};
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{mpsc, oneshot, Notify};

pub use input::{map_key, KeyMap};

pub enum Event {
    /// whether the relay/lookup service is reachable (None = still checking)
    HostStatus { online: Option<bool> },
    HostError(String),
    /// someone with the right password asks to take control
    Incoming { sid: u64, peer: String, name: String },
    /// the request above expired or the caller gave up
    IncomingGone { sid: u64 },
    /// `unattended`: they came in with the permanent password (no one was asked)
    HostSession { active: bool, name: String, unattended: bool },
    /// our short number on the Rattib server (None: not registered right now)
    ShortId(Option<u32>),
    /// the Rattib service's agent shares this computer: its state
    Agent(agent::AgentInfo),
    /// the agent went away (service stopped, session switched)
    AgentLost,
    /// the one-time password changed (after a session)
    Password(String),
    /// too many wrong passwords: incoming connections are paused
    Blocked,
    /// the other side copied text: put it on our clipboard
    ClipSet(String),
    File(Xfer),
    Client(ClientEvent),
}

#[derive(Clone, Debug, PartialEq)]
pub enum XState {
    Running,
    /// finished; for received files, where it was saved
    Done(Option<PathBuf>),
    Failed,
}

/// Progress of a file transfer.
#[derive(Clone, Debug)]
pub struct Xfer {
    pub id: u64,
    pub name: String,
    pub done: u64,
    pub total: u64,
    pub incoming: bool,
    pub state: XState,
}

pub enum ClientEvent {
    Connecting,
    Waiting,
    Connected { w: u16, h: u16, name: String, h264: bool },
    Monitors { list: Vec<proto::Monitor>, cur: usize },
    /// a new picture of the remote screen is ready (see `take_frame`)
    Frame,
    Link { direct: bool, rtt_ms: u32 },
    Failed(Fail),
    Closed { by_me: bool },
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Fail {
    BadId,
    SelfId,
    Unreachable,
    Refused(Reason),
    /// a 9-digit number, but no Rattib server is set up here
    NeedServer,
    /// the server doesn't know this number
    UnknownNumber,
    /// the server knows it, but that computer isn't online
    Offline,
    /// the Rattib server can't be reached
    ServerDown,
    /// the Rattib server refused us (old server code)
    ServerDenied,
}

pub type Ui = Arc<dyn Fn(Event) + Send + Sync>;

fn rt() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("rattib-net")
            .enable_all()
            .build()
            .expect("tokio runtime")
    })
}

/// For tests and screenshots: no relays or lookup, loopback only.
fn local_mode() -> bool {
    std::env::var_os("RATTIB_RC_LOCAL").is_some()
}

// ------------------------------------------------------------------ can this computer be shared?

/// Why others can't see or control this computer (viewing others still works).
#[derive(Clone, Copy, Debug, PartialEq)]
#[allow(dead_code)] // each system builds its own cases
pub enum HostBlock {
    /// Linux with a Wayland session: its screen can't be captured this way
    Wayland,
    /// Linux without a graphical session we can reach
    NoDisplay,
    /// macOS: "Screen Recording" isn't allowed for Rattib yet
    ScreenPermission,
    /// macOS: "Accessibility" isn't allowed for Rattib yet
    InputPermission,
    /// nothing we know how to capture
    Unsupported,
}

pub fn host_supported() -> Result<(), HostBlock> {
    #[cfg(not(windows))]
    if capture::pretend() {
        return Ok(());
    }
    #[cfg(target_os = "linux")]
    return x11::usable().map_err(|e| match e {
        x11::Unusable::Wayland => HostBlock::Wayland,
        x11::Unusable::NoDisplay => HostBlock::NoDisplay,
        x11::Unusable::NoXtest => HostBlock::Unsupported,
    });
    #[cfg(target_os = "macos")]
    return mac::usable().map_err(|e| match e {
        mac::Unusable::NoScreenPermission => HostBlock::ScreenPermission,
        mac::Unusable::NoInputPermission => HostBlock::InputPermission,
        mac::Unusable::NoCapture => HostBlock::Unsupported,
    });
    #[cfg(windows)]
    return Ok(());
    #[allow(unreachable_code)]
    Err(HostBlock::Unsupported)
}

// ------------------------------------------------------------------ Rattib server

static SERVER: Mutex<Option<ServerCode>> = Mutex::new(None);
static MY_SHORT: Mutex<Option<u32>> = Mutex::new(None);

/// Use this Rattib server (None: the public iroh servers). Restart the host after changing it.
pub fn set_server(code: Option<ServerCode>) {
    *SERVER.lock().unwrap() = code;
    *MY_SHORT.lock().unwrap() = None;
}

pub fn server() -> Option<ServerCode> {
    SERVER.lock().unwrap().clone()
}

pub fn my_short() -> Option<u32> {
    *MY_SHORT.lock().unwrap()
}

fn relay_map(sc: &ServerCode) -> Option<RelayMap> {
    let url: RelayUrl = sc.relay.parse().ok()?;
    let rc = iroh::RelayConfig::new(url, sc.quic.map(iroh_relay::RelayQuicConfig::new)).with_auth_token(sc.token.clone());
    Some(RelayMap::from(rc))
}

/// How to reach the server's directory: its key, address and relay.
async fn dir_addr(sc: &ServerCode) -> Option<EndpointAddr> {
    let key: PublicKey = sc.id.parse().ok()?;
    let mut a = EndpointAddr::new(key);
    if let Ok(url) = sc.relay.parse::<RelayUrl>() {
        a = a.with_relay_url(url);
    }
    if let Ok(Ok(addrs)) = tokio::time::timeout(Duration::from_secs(10), tokio::net::lookup_host((sc.host.as_str(), sc.port))).await {
        for s in addrs {
            a = a.with_ip_addr(s);
        }
    }
    Some(a)
}

fn my_addr(ep: &Endpoint) -> dirproto::Addr {
    let a = ep.addr();
    let relay = a.relay_urls().next().map(|u| u.to_string());
    let ips = a.ip_addrs().cloned().collect();
    dirproto::Addr { relay, ips }
}

enum Lookup {
    Found(dirproto::Found),
    NotFound,
    Denied,
    Down,
}

async fn lookup(ep: &Endpoint, sc: &ServerCode, q: Query) -> Lookup {
    let Some(addr) = dir_addr(sc).await else { return Lookup::Down };
    let Ok(Ok(conn)) = tokio::time::timeout(Duration::from_secs(15), ep.connect(addr, dirproto::ALPN)).await else {
        return Lookup::Down;
    };
    let Ok((mut send, mut recv)) = conn.open_bi().await else { return Lookup::Down };
    if send.write_all(&dirproto::find(&sc.token, &q)).await.is_err() {
        return Lookup::Down;
    }
    let _ = send.finish();
    let r = match tokio::time::timeout(Duration::from_secs(15), proto::read(&mut recv)).await {
        Ok(Some((dirproto::FOUND, p))) => dirproto::parse_found(&p).map(Lookup::Found).unwrap_or(Lookup::Down),
        Ok(Some((dirproto::NOT_FOUND, _))) => Lookup::NotFound,
        Ok(Some((dirproto::DENIED, _))) => Lookup::Denied,
        _ => Lookup::Down,
    };
    conn.close(0u32.into(), b"thanks");
    r
}

/// One question to the directory of the user's own server, one answer (SSH sync).
pub async fn dir_call(sc: &ServerCode, msg: Vec<u8>) -> Result<(u8, Vec<u8>), String> {
    let ep = bind(None, false, Some(sc)).await?;
    let addr = dir_addr(sc).await.ok_or_else(|| String::from("bad server code"))?;
    let conn = match tokio::time::timeout(Duration::from_secs(15), ep.connect(addr, dirproto::ALPN)).await {
        Ok(Ok(c)) => c,
        _ => {
            ep.close().await;
            return Err(crate::i18n::tx("ما قدرنا نوصل لسيرفرك.").into());
        }
    };
    let r = async {
        let (mut send, mut recv) = conn.open_bi().await.map_err(|e| e.to_string())?;
        send.write_all(&msg).await.map_err(|e| e.to_string())?;
        let _ = send.finish();
        match tokio::time::timeout(Duration::from_secs(30), proto::read(&mut recv)).await {
            Ok(Some(m)) => Ok(m),
            // (an older server says nothing to messages it does not know)
            _ => Err(crate::i18n::tx("سيرفرك ما ردّ. ممكن يكون نسخة قديمة من rattib-server: حدّثه.").to_string()),
        }
    }
    .await;
    conn.close(0u32.into(), b"thanks");
    ep.close().await;
    r
}

fn endpoint_addr(f: &dirproto::Found) -> Option<EndpointAddr> {
    let mut a = EndpointAddr::new(PublicKey::from_bytes(&f.key).ok()?);
    if let Some(url) = f.addr.relay.as_deref().and_then(|u| u.parse::<RelayUrl>().ok()) {
        a = a.with_relay_url(url);
    }
    for ip in &f.addr.ips {
        a = a.with_ip_addr(*ip);
    }
    Some(a)
}

enum RegEnd {
    /// lost the connection (or never got one)
    Net,
    /// the server doesn't accept our token or version
    Denied,
}

/// Keep this computer listed on the Rattib server while the host runs.
async fn register(ep: Endpoint, sc: ServerCode, st: Arc<HostState>) {
    let mut wait = 2u64;
    while !st.stopped.load(Relaxed) {
        let end = register_once(&ep, &sc, &st).await;
        if st.stopped.load(Relaxed) {
            break;
        }
        *MY_SHORT.lock().unwrap() = None;
        (st.ui)(Event::ShortId(None));
        match end {
            RegEnd::Denied => {
                (st.ui)(Event::HostError(String::from("server-denied")));
                wait = 60;
            }
            RegEnd::Net => (st.ui)(Event::HostStatus { online: Some(false) }),
        }
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(wait)) => {}
            _ = st.stop.notified() => break,
        }
        wait = (wait * 2).min(30);
    }
}

async fn register_once(ep: &Endpoint, sc: &ServerCode, st: &HostState) -> RegEnd {
    let Some(addr) = dir_addr(sc).await else { return RegEnd::Net };
    // our relay connection first, so the server learns where to send viewers
    let _ = tokio::time::timeout(Duration::from_secs(10), ep.online()).await;
    let Ok(Ok(conn)) = tokio::time::timeout(Duration::from_secs(15), ep.connect(addr, dirproto::ALPN)).await else {
        return RegEnd::Net;
    };
    let Ok((mut send, mut recv)) = conn.open_bi().await else { return RegEnd::Net };
    let mut last = my_addr(ep);
    if send.write_all(&dirproto::reg(&sc.token, &last)).await.is_err() {
        return RegEnd::Net;
    }
    let short = match tokio::time::timeout(Duration::from_secs(15), proto::read(&mut recv)).await {
        Ok(Some((dirproto::REG_OK, p))) => match proto::R::new(&p).u32() {
            Some(n) => n,
            None => return RegEnd::Net,
        },
        Ok(Some((dirproto::DENIED, _))) => return RegEnd::Denied,
        _ => return RegEnd::Net,
    };
    *MY_SHORT.lock().unwrap() = Some(short);
    (st.ui)(Event::ShortId(Some(short)));
    (st.ui)(Event::HostStatus { online: Some(true) });
    let mut tick = 0u32;
    loop {
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs(5)) => {
                tick += 1;
                let now = my_addr(ep);
                // changed addresses right away, and a heartbeat every 20 s
                if now != last || tick % 4 == 0 {
                    if send.write_all(&dirproto::addr_msg(&now)).await.is_err() {
                        break;
                    }
                    last = now;
                }
            }
            m = proto::read(&mut recv) => if m.is_none() { break },
            _ = st.stop.notified() => {
                conn.close(0u32.into(), b"bye");
                break;
            }
        }
    }
    RegEnd::Net
}

// ------------------------------------------------------------------ unattended access

static UNATTENDED: Mutex<Option<String>> = Mutex::new(None);

/// The permanent password as stored (see `hash_password`), or None to switch it off.
pub fn set_unattended(hash: Option<String>) {
    *UNATTENDED.lock().unwrap() = hash;
}

pub fn unattended_on() -> bool {
    UNATTENDED.lock().unwrap().is_some()
}

/// Spaces only separate digit groups ("123 456"); other passwords are kept as typed.
pub fn normalize_password(p: &str) -> String {
    let p = p.trim();
    let compact: String = p.chars().filter(|c| *c != ' ').collect();
    if !compact.is_empty() && compact.chars().all(|c| c.is_ascii_digit()) {
        compact
    } else {
        p.to_string()
    }
}

const PBKDF2_ROUNDS: u32 = 200_000;

/// `pbkdf2-sha256$ROUNDS$SALT$HASH` (hex), for keeping the permanent password on disk.
pub fn hash_password(p: &str) -> String {
    let salt = &random32()[..16];
    let mut out = [0u8; 32];
    let rounds = std::num::NonZeroU32::new(PBKDF2_ROUNDS).unwrap();
    ring::pbkdf2::derive(ring::pbkdf2::PBKDF2_HMAC_SHA256, rounds, salt, normalize_password(p).as_bytes(), &mut out);
    format!("pbkdf2-sha256${PBKDF2_ROUNDS}${}${}", hex(salt), hex(&out))
}

/// (rounds, salt, hash) of a stored permanent password.
pub fn stored_parts(stored: &str) -> Option<(u32, Vec<u8>, Vec<u8>)> {
    let parts: Vec<&str> = stored.split('$').collect();
    let [kind, rounds, salt, hash] = parts[..] else { return None };
    let (rounds, salt, hash) = (rounds.parse::<u32>().ok().filter(|r| *r > 0)?, unhex(salt)?, unhex(hash)?);
    (kind == "pbkdf2-sha256" && salt.len() == auth::SALT && hash.len() == 32).then_some((rounds, salt, hash))
}



fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    (s.len() % 2 == 0).then(|| (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()).flatten()
}

// ------------------------------------------------------------------ endpoint

async fn bind(secret: Option<SecretKey>, accept: bool, server: Option<&ServerCode>) -> Result<Endpoint, String> {
    let alpns = if accept { vec![proto::ALPN.to_vec()] } else { vec![] };
    let b = if let Some(sc) = server {
        let map = relay_map(sc).ok_or_else(|| String::from("bad server code"))?;
        Endpoint::builder(presets::Minimal).relay_mode(RelayMode::Custom(map))
    } else if local_mode() {
        Endpoint::builder(presets::Minimal)
            .relay_mode(RelayMode::Disabled)
            .bind_addr("127.0.0.1:0")
            .map_err(|e| e.to_string())?
    } else {
        Endpoint::builder(presets::N0)
    };
    let b = b.alpns(alpns);
    let b = match secret {
        Some(s) => b.secret_key(s),
        None => b,
    };
    b.bind().await.map_err(|e| e.to_string())
}

/// 32 random bytes from the OS (through the key generator).
fn random32() -> [u8; 32] {
    SecretKey::generate().to_bytes()
}

pub fn new_password() -> String {
    let b = random32();
    let n = u32::from_le_bytes([b[0], b[1], b[2], b[3]]) % 1_000_000;
    format!("{n:06}")
}

fn device_key(dir: &std::path::Path) -> SecretKey {
    let p = dir.join("remote.key");
    if let Ok(b) = std::fs::read(&p) {
        if let Ok(a) = <[u8; 32]>::try_from(b.as_slice()) {
            return SecretKey::from_bytes(&a);
        }
    }
    let k = SecretKey::generate();
    let _ = std::fs::create_dir_all(dir);
    let _ = crate::platform::write_private(&p, &k.to_bytes());
    k
}

pub fn device_id(key: &PublicKey) -> String {
    proto::base32(key.as_bytes())
}

/// "abcd efgh …" for reading the ID out loud.
pub fn pretty_id(id: &str) -> String {
    id.as_bytes().chunks(4).map(|c| std::str::from_utf8(c).unwrap_or("")).collect::<Vec<_>>().join(" ")
}

fn computer_name() -> String {
    std::env::var("COMPUTERNAME").or_else(|_| std::env::var("HOSTNAME")).unwrap_or_else(|_| "PC".into())
}

// ================================================================== host

struct HostState {
    /// this device's own key (the exchange is tied to both ends of the connection)
    me: [u8; 32],
    /// what we tell viewers when there is no permanent password (so they cannot tell)
    fake_salt: [u8; auth::SALT],
    pass: Mutex<String>,
    busy: AtomicBool,
    fails: Mutex<VecDeque<Instant>>,
    pending: Mutex<HashMap<u64, oneshot::Sender<bool>>>,
    next: AtomicU64,
    kill: Notify,
    /// the host is shutting down (stops the server registration)
    stopped: AtomicBool,
    stop: Notify,
    ui: Ui,
}

struct HostCtl {
    st: Arc<HostState>,
    ep: Endpoint,
}

static HOST: Mutex<Option<HostCtl>> = Mutex::new(None);
static HOST_ADDR: Mutex<Option<EndpointAddr>> = Mutex::new(None);
static MY_ID: Mutex<String> = Mutex::new(String::new());

const MAX_FAILS: usize = 5;
const FAIL_WINDOW: Duration = Duration::from_secs(300);

/// Start accepting connections. Returns our device ID right away.
pub fn host_start(data_dir: PathBuf, password: String, ui: Ui) -> String {
    let key = device_key(&data_dir);
    let id = device_id(&key.public());
    *MY_ID.lock().unwrap() = id.clone();
    if HOST.lock().unwrap().is_some() {
        return id;
    }
    let fake_salt = {
        let tag = ring::hmac::sign(&ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &key.to_bytes()), b"rattib: no permanent password");
        let mut s = [0u8; auth::SALT];
        s.copy_from_slice(&tag.as_ref()[..auth::SALT]);
        s
    };
    let st = Arc::new(HostState {
        me: *key.public().as_bytes(),
        fake_salt,
        pass: Mutex::new(password),
        busy: AtomicBool::new(false),
        fails: Mutex::new(VecDeque::new()),
        pending: Mutex::new(HashMap::new()),
        next: AtomicU64::new(1),
        kill: Notify::new(),
        stopped: AtomicBool::new(false),
        stop: Notify::new(),
        ui: ui.clone(),
    });
    let server = server();
    rt().spawn(async move {
        (st.ui)(Event::HostStatus { online: None });
        let ep = match bind(Some(key), true, server.as_ref()).await {
            Ok(ep) => ep,
            Err(e) => {
                (st.ui)(Event::HostError(e));
                return;
            }
        };
        if local_mode() && server.is_none() {
            let a = ep.bound_sockets().into_iter().find(|a| a.ip().is_loopback());
            *HOST_ADDR.lock().unwrap() = a.map(|a| EndpointAddr::new(ep.id()).with_ip_addr(a));
        }
        *HOST.lock().unwrap() = Some(HostCtl { st: st.clone(), ep: ep.clone() });
        if let Some(sc) = server {
            // online = listed on our own server
            tokio::spawn(register(ep.clone(), sc, st.clone()));
        } else {
            let (ep, st) = (ep.clone(), st.clone());
            tokio::spawn(async move {
                let online = local_mode() || tokio::time::timeout(Duration::from_secs(15), ep.online()).await.is_ok();
                (st.ui)(Event::HostStatus { online: Some(online) });
            });
        }
        while let Some(inc) = ep.accept().await {
            let st = st.clone();
            tokio::spawn(async move {
                if let Ok(conn) = inc.await {
                    serve(conn, st).await;
                }
            });
        }
    });
    id
}

pub fn host_stop() {
    let h = HOST.lock().unwrap().take();
    if let Some(h) = h {
        h.st.stopped.store(true, Relaxed);
        h.st.stop.notify_waiters();
        h.st.kill.notify_waiters();
        rt().spawn(async move { h.ep.close().await });
    }
    *MY_SHORT.lock().unwrap() = None;
}

pub fn host_running() -> bool {
    HOST.lock().unwrap().is_some()
}

pub fn set_password(p: &str) {
    if let Some(h) = HOST.lock().unwrap().as_ref() {
        *h.st.pass.lock().unwrap() = p.to_string();
    }
}

/// The person at the host screen answered the "allow?" question.
pub fn decide(sid: u64, allow: bool) {
    if let Some(h) = HOST.lock().unwrap().as_ref() {
        if let Some(tx) = h.st.pending.lock().unwrap().remove(&sid) {
            let _ = tx.send(allow);
        }
    }
}

/// End the session someone has with this computer.
pub fn host_kick() {
    if let Some(h) = HOST.lock().unwrap().as_ref() {
        h.st.kill.notify_waiters();
    }
}

fn blocked(st: &HostState) -> bool {
    let mut f = st.fails.lock().unwrap();
    while f.front().is_some_and(|t| t.elapsed() > FAIL_WINDOW) {
        f.pop_front();
    }
    f.len() >= MAX_FAILS
}

async fn refuse(send: &mut SendStream, conn: &Connection, r: Reason) {
    let _ = send.write_all(&proto::fail(r)).await;
    let _ = send.finish();
    tokio::time::sleep(Duration::from_millis(300)).await;
    conn.close(1u32.into(), b"refused");
}

/// Messages the host sends on the control stream during a session.
static HOST_TX: Mutex<Option<mpsc::UnboundedSender<Vec<u8>>>> = Mutex::new(None);
static HOST_CONN: Mutex<Option<Connection>> = Mutex::new(None);

async fn serve(conn: Connection, st: Arc<HostState>) {
    let peer = device_id(&conn.remote_id());
    let Ok(Ok((mut send, mut recv))) = tokio::time::timeout(Duration::from_secs(15), conn.accept_bi()).await else {
        conn.close(1u32.into(), b"timeout");
        return;
    };
    let Ok(Some((proto::HELLO, p))) = tokio::time::timeout(Duration::from_secs(10), proto::read(&mut recv)).await else {
        conn.close(1u32.into(), b"hello");
        return;
    };
    let mut r = proto::R::new(&p);
    let (ver, name) = (r.u16().unwrap_or(0), r.str().unwrap_or_default());
    let codecs = r.u8().unwrap_or(proto::CODEC_JPEG);
    let view0 = (r.u16().unwrap_or(0) as u32, r.u16().unwrap_or(0) as u32);
    let name: String = name.chars().filter(|c| !c.is_control()).take(64).collect();
    if ver != proto::VERSION {
        return refuse(&mut send, &conn, Reason::Version).await;
    }
    if blocked(&st) {
        return refuse(&mut send, &conn, Reason::Blocked).await;
    }
    // Every try counts as a wrong guess until it has proven the password, so tries
    // made side by side get no more guesses than tries made one after another.
    let ticket = Instant::now();
    st.fails.lock().unwrap().push_back(ticket);
    // The password is proven, not sent (auth.rs). Two secrets are accepted: the one-time
    // password on this screen, and the owner's permanent one (kept only as a hash).
    let viewer_id = *conn.remote_id().as_bytes();
    let stored = UNATTENDED.lock().unwrap().as_deref().and_then(stored_parts);
    let has_permanent = stored.is_some();
    let (rounds, salt, perm_secret) = stored.unwrap_or_else(|| (PBKDF2_ROUNDS, st.fake_salt.to_vec(), random32().to_vec()));
    let pass = st.pass.lock().unwrap().clone();
    let one = auth::start(false, auth::Slot::OneTime, pass.as_bytes(), &viewer_id, &st.me);
    let perm = auth::start(false, auth::Slot::Permanent, &perm_secret, &viewer_id, &st.me);
    if send.write_all(&proto::auth(&salt, rounds, &one.msg, &perm.msg)).await.is_err() {
        return;
    }
    // (the viewer stretches the password first: give it time)
    let Ok(Some((proto::PROOF, p))) = tokio::time::timeout(Duration::from_secs(30), proto::read(&mut recv)).await else {
        conn.close(1u32.into(), b"proof");
        return;
    };
    let mut r = proto::R::new(&p);
    let (a1, t1, a2, t2) = (r.bytes().unwrap_or(&[]), r.bytes().unwrap_or(&[]), r.bytes().unwrap_or(&[]), r.bytes().unwrap_or(&[]));
    let k1 = one.finish(false, a1).filter(|k| k.check(true, t1));
    let k2 = perm.finish(false, a2).filter(|k| has_permanent && k.check(true, t2));
    let one_time = k1.is_some();
    // the owner's permanent password: no one at the screen has to say yes
    let unattended = !one_time && k2.is_some();
    let Some(shared) = k1.or(k2) else {
        if blocked(&st) {
            (st.ui)(Event::Blocked);
        }
        // slow down guessing
        tokio::time::sleep(Duration::from_secs(1)).await;
        return refuse(&mut send, &conn, Reason::BadPassword).await;
    };
    {
        let mut f = st.fails.lock().unwrap();
        if let Some(i) = f.iter().position(|t| *t == ticket) {
            f.remove(i);
        }
    }
    if st.busy.swap(true, Relaxed) {
        return refuse(&mut send, &conn, Reason::Busy).await;
    }
    struct Busy<'a>(&'a AtomicBool);
    impl Drop for Busy<'_> {
        fn drop(&mut self) {
            self.0.store(false, Relaxed);
            *HOST_TX.lock().unwrap() = None;
            *HOST_CONN.lock().unwrap() = None;
        }
    }
    let _busy = Busy(&st.busy);

    if !unattended {
        // ask the person at this computer
        let _ = send.write_all(&proto::simple(proto::PENDING)).await;
        let sid = st.next.fetch_add(1, Relaxed);
        let (tx, rx) = oneshot::channel();
        st.pending.lock().unwrap().insert(sid, tx);
        (st.ui)(Event::Incoming { sid, peer: peer.clone(), name: name.clone() });
        let answer = tokio::select! {
            a = rx => a.unwrap_or(false),
            _ = tokio::time::sleep(Duration::from_secs(60)) => false,
            _ = conn.closed() => false,
        };
        if st.pending.lock().unwrap().remove(&sid).is_some() {
            (st.ui)(Event::IncomingGone { sid });
        }
        if !answer {
            return refuse(&mut send, &conn, Reason::Rejected).await;
        }
    }

    let mons = capture::monitors();
    let mon0 = mons.first().cloned().unwrap_or_default();
    let Ok(cap) = tokio::task::spawn_blocking({
        let m = mon0.clone();
        move || capture::Capturer::new(&m)
    })
    .await
    else {
        return;
    };
    let Some(mut cap) = cap else {
        return refuse(&mut send, &conn, Reason::Closed).await;
    };
    let (w, h) = cap.size();
    // what the viewer has room for (it says so again whenever its window changes)
    let view = Arc::new((AtomicU32::new(view0.0), AtomicU32::new(view0.1)));
    let h264 = codecs & proto::CODEC_H264 != 0;
    let make = move |sw: usize, sh: usize, v: (u32, u32)| -> codec::Video {
        let enc = if h264 { codec::H264::new(sw, sh, v.0 as usize, v.1 as usize).map(codec::Video::H264) } else { None };
        enc.unwrap_or_else(|| codec::Video::Jpeg(codec::Encoder::new()))
    };
    let mut video_enc = make(w, h, view0);
    let codec = if matches!(video_enc, codec::Video::H264(_)) { proto::CODEC_H264 } else { proto::CODEC_JPEG };
    if send.write_all(&proto::ok(w as u16, h as u16, &computer_name(), codec, &shared.proof(false))).await.is_err() {
        return;
    }
    let _ = send.write_all(&proto::monitors(&mons, 0)).await;
    let Ok(mut video) = conn.open_uni().await else { return };

    // control messages to the viewer (monitor list, clipboard) go through one writer
    let (htx, mut hrx) = mpsc::unbounded_channel::<Vec<u8>>();
    *HOST_TX.lock().unwrap() = Some(htx.clone());
    *HOST_CONN.lock().unwrap() = Some(conn.clone());
    let writer = tokio::spawn(async move {
        while let Some(m) = hrx.recv().await {
            if send.write_all(&m).await.is_err() {
                break;
            }
        }
    });
    let files_in = tokio::spawn(recv_files(conn.clone(), st.ui.clone(), false));
    let name = if name.is_empty() { peer[..8].to_string() } else { name };
    (st.ui)(Event::HostSession { active: true, name: name.clone(), unattended });

    let cur = Arc::new(Mutex::new(mon0));
    let switch_to = Arc::new(Mutex::new(None::<proto::Monitor>));
    let acked = Arc::new(AtomicU32::new(0));
    let stop = Arc::new(AtomicBool::new(false));
    let handle = tokio::runtime::Handle::current();
    // how far away the viewer is (the network's own round trip), for pacing
    let rtt_ms = Arc::new(AtomicU32::new(0));
    let rtt_task = {
        let (conn, rtt_ms) = (conn.clone(), rtt_ms.clone());
        tokio::spawn(async move {
            loop {
                if let Some(p) = conn.paths().iter().find(|p| p.is_selected()) {
                    rtt_ms.store(p.rtt().as_millis() as u32, Relaxed);
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        })
    };
    let vt = {
        let (acked, stop, switch_to, view) = (acked.clone(), stop.clone(), switch_to.clone(), view.clone());
        tokio::task::spawn_blocking(move || {
            const TICK: Duration = Duration::from_millis(33);
            let mut id = 0u32;
            // frames on their way: (id, sent at)
            let mut flight: VecDeque<(u32, Instant)> = VecDeque::new();
            let limits = |e: &codec::Video| match e.size() {
                Some((w, h)) => (codec::LOW_BITRATE, codec::top_bitrate(w, h)),
                None => (codec::LOW_BITRATE, 30_000_000),
            };
            let (low, top) = limits(&video_enc);
            let mut link = link::Link::new(video_enc.bitrate().max(low), low, top, Instant::now());
            let mut shown = view0;
            let mut screen = (w, h);
            let mut next = Instant::now();
            // the encoder has to be made anew, for another size or screen (remembered until that
            // is done: a turn that waits for the link does not get that far)
            let mut rebuild = false;
            while !stop.load(Relaxed) {
                if let Some(m) = switch_to.lock().unwrap().take() {
                    if let Some(c) = capture::Capturer::new(&m) {
                        cap = c;
                        screen = cap.size();
                        rebuild = true;
                    }
                }
                // the viewer's window changed: send the size that fits it
                let v = (view.0.load(Relaxed), view.1.load(Relaxed));
                if v != shown {
                    shown = v;
                    rebuild |= video_enc.size().is_some_and(|now| now != codec::encode_size(screen.0, screen.1, v.0 as usize, v.1 as usize));
                }
                // what came back, and what that says about the link
                let a = acked.load(Relaxed);
                let now = Instant::now();
                while let Some(&(fid, at)) = flight.front() {
                    if a.wrapping_sub(fid) > u32::MAX / 2 {
                        break; // not yet
                    }
                    flight.pop_front();
                    link.acked(now.duration_since(at), now);
                }
                video_enc.set_bitrate(link.rate());
                // only so many frames on their way: a slow link gets fewer, fresher pictures
                if flight.len() >= link::Link::window(Duration::from_millis(rtt_ms.load(Relaxed) as u64)) {
                    std::thread::sleep(Duration::from_millis(2));
                    continue;
                }
                let f = cap.grab();
                // the screen itself changed size (another resolution)
                if let Some(fr) = &f {
                    if (fr.w, fr.h) != screen {
                        screen = (fr.w, fr.h);
                        rebuild = true;
                    }
                }
                if std::mem::take(&mut rebuild) {
                    video_enc = make(screen.0, screen.1, shown);
                    let (low, top) = limits(&video_enc);
                    link.limits(low, top);
                    video_enc.set_bitrate(link.rate());
                }
                // (None = nothing new on the screen; the encoder may still have sharpening to send)
                if let Some(msg) = video_enc.push(f, id.wrapping_add(1)) {
                    id = id.wrapping_add(1);
                    let now = Instant::now();
                    flight.push_back((id, now));
                    link.sent(msg.len(), now);
                    if handle.block_on(video.write_all(&msg)).is_err() {
                        break;
                    }
                }
                next += TICK;
                let now = Instant::now();
                if next > now {
                    std::thread::sleep(next - now);
                } else {
                    next = now;
                }
            }
            let _ = video.finish();
        })
    };
    // input goes through its own thread: it may have to follow the input
    // desktop (UAC prompt, lock screen) and SendInput can block
    let (itx, irx) = std::sync::mpsc::channel::<(Input, proto::Monitor)>();
    let input_thread = std::thread::spawn(move || {
        let mut checked = Instant::now() - Duration::from_secs(1);
        while let Ok((ev, m)) = irx.recv() {
            if checked.elapsed() > Duration::from_millis(250) {
                checked = Instant::now();
                desktop::follow();
            }
            input::apply(&ev, &m);
        }
    });
    let mut keys_down: Vec<u16> = Vec::new();
    loop {
        tokio::select! {
            m = proto::read(&mut recv) => match m {
                None | Some((proto::BYE, _)) => break,
                Some((proto::ACK, p)) => {
                    if let Some(a) = proto::R::new(&p).u32() {
                        acked.store(a, Relaxed);
                    }
                }
                Some((proto::MONITOR, p)) => {
                    let i = p.first().copied().unwrap_or(0) as usize;
                    if let Some(m) = mons.get(i) {
                        *cur.lock().unwrap() = m.clone();
                        *switch_to.lock().unwrap() = Some(m.clone());
                        let _ = htx.send(proto::monitors(&mons, i));
                    }
                }
                Some((proto::CLIP, p)) => {
                    if let Some(t) = proto::R::new(&p).str_long() {
                        (st.ui)(Event::ClipSet(t));
                    }
                }
                Some((proto::VIEW, p)) => {
                    let mut r = proto::R::new(&p);
                    if let (Some(w), Some(h)) = (r.u16(), r.u16()) {
                        view.0.store(w as u32, Relaxed);
                        view.1.store(h as u32, Relaxed);
                    }
                }
                Some((k, p)) => {
                    if let Some(ev) = proto::parse_input(k, &p) {
                        if let Input::Key { vk, down } = ev {
                            keys_down.retain(|x| *x != vk);
                            if down {
                                keys_down.push(vk);
                            }
                        }
                        let m = cur.lock().unwrap().clone();
                        let _ = itx.send((ev, m));
                    }
                }
            },
            _ = st.kill.notified() => break,
            _ = conn.closed() => break,
        }
    }
    // never leave a key stuck down on this computer
    let m = cur.lock().unwrap().clone();
    for vk in keys_down {
        let _ = itx.send((Input::Key { vk, down: false }, m.clone()));
    }
    drop(itx);
    let _ = tokio::task::spawn_blocking(move || input_thread.join()).await;
    stop.store(true, Relaxed);
    let _ = vt.await;
    writer.abort();
    files_in.abort();
    rtt_task.abort();
    conn.close(0u32.into(), b"bye");
    // a fresh password after every session
    let p = new_password();
    *st.pass.lock().unwrap() = p.clone();
    (st.ui)(Event::Password(p));
    (st.ui)(Event::HostSession { active: false, name, unattended });
}

/// Clipboard text copied on this computer: give it to whoever we're connected with.
pub fn clip_out(text: &str) {
    if let Some(tx) = HOST_TX.lock().unwrap().as_ref() {
        let _ = tx.send(proto::clip(proto::CLIP, text));
    }
    if let Some(c) = CLIENT.lock().unwrap().as_ref() {
        let _ = c.tx.send(proto::clip(proto::CLIP, text));
    }
}

pub fn host_session_active() -> bool {
    HOST_TX.lock().unwrap().is_some()
}

// ------------------------------------------------------------------ files (both directions)

static XFER: AtomicU64 = AtomicU64::new(1);

/// Send files over new streams of `conn` (one stream per file).
fn send_files(conn: Connection, paths: Vec<PathBuf>, ui: Ui) {
    rt().spawn(async move {
        for path in paths {
            let id = XFER.fetch_add(1, Relaxed);
            let name = path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
            let res: Result<(), ()> = async {
                let mut f = tokio::fs::File::open(&path).await.map_err(|_| ())?;
                let total = f.metadata().await.map_err(|_| ())?.len();
                let mut s = conn.open_uni().await.map_err(|_| ())?;
                s.write_all(&proto::file_header(&name, total)).await.map_err(|_| ())?;
                let mut buf = vec![0u8; 256 * 1024];
                let (mut done, mut last) = (0u64, Instant::now());
                loop {
                    use tokio::io::AsyncReadExt;
                    let n = f.read(&mut buf).await.map_err(|_| ())?;
                    if n == 0 {
                        break;
                    }
                    s.write_all(&buf[..n]).await.map_err(|_| ())?;
                    done += n as u64;
                    if last.elapsed() > Duration::from_millis(250) {
                        last = Instant::now();
                        ui(Event::File(Xfer { id, name: name.clone(), done, total, incoming: false, state: XState::Running }));
                    }
                }
                s.finish().map_err(|_| ())?;
                let _ = s.stopped().await;
                ui(Event::File(Xfer { id, name: name.clone(), done, total, incoming: false, state: XState::Done(None) }));
                Ok(())
            }
            .await;
            if res.is_err() {
                ui(Event::File(Xfer { id, name, done: 0, total: 0, incoming: false, state: XState::Failed }));
            }
        }
    });
}

/// Accept file streams. The viewer skips the first stream (that's the video).
async fn recv_files(conn: Connection, ui: Ui, skip_first: bool) {
    let mut skip = skip_first;
    while let Ok(mut s) = conn.accept_uni().await {
        if skip {
            skip = false;
            continue;
        }
        let ui = ui.clone();
        tokio::spawn(async move {
            let Some((proto::FILE, p)) = proto::read(&mut s).await else { return };
            let mut r = proto::R::new(&p);
            let (total, name) = (r.u64().unwrap_or(0), proto::safe_name(&r.str().unwrap_or_default()));
            let id = XFER.fetch_add(1, Relaxed);
            let dir = crate::platform::inbox_dir();
            let _ = tokio::fs::create_dir_all(&dir).await;
            let path = unique_path(&dir, &name);
            let part = path.with_extension(format!("{}.part", path.extension().map(|e| e.to_string_lossy().into_owned()).unwrap_or_default()));
            let res: Result<u64, ()> = async {
                use tokio::io::AsyncWriteExt;
                let mut f = tokio::fs::File::create(&part).await.map_err(|_| ())?;
                let mut buf = vec![0u8; 256 * 1024];
                let (mut done, mut last) = (0u64, Instant::now());
                while let Ok(Some(n)) = s.read(&mut buf).await {
                    f.write_all(&buf[..n]).await.map_err(|_| ())?;
                    done += n as u64;
                    if last.elapsed() > Duration::from_millis(250) {
                        last = Instant::now();
                        ui(Event::File(Xfer { id, name: name.clone(), done, total, incoming: true, state: XState::Running }));
                    }
                }
                f.flush().await.map_err(|_| ())?;
                Ok(done)
            }
            .await;
            match res {
                Ok(done) if done == total => {
                    let _ = tokio::fs::rename(&part, &path).await;
                    ui(Event::File(Xfer { id, name, done, total, incoming: true, state: XState::Done(Some(path)) }));
                }
                _ => {
                    let _ = tokio::fs::remove_file(&part).await;
                    ui(Event::File(Xfer { id, name, done: 0, total, incoming: true, state: XState::Failed }));
                }
            }
        });
    }
}

fn unique_path(dir: &std::path::Path, name: &str) -> PathBuf {
    let p = dir.join(name);
    if !p.exists() {
        return p;
    }
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s.to_string(), format!(".{e}")),
        _ => (name.to_string(), String::new()),
    };
    for i in 2..10_000 {
        let q = dir.join(format!("{stem} ({i}){ext}"));
        if !q.exists() {
            return q;
        }
    }
    p
}

/// The person at the host sends files to the viewer.
pub fn host_send_files(paths: Vec<PathBuf>, ui: Ui) {
    if let Some(c) = HOST_CONN.lock().unwrap().clone() {
        send_files(c, paths, ui);
    }
}

/// The viewer sends files to the host.
pub fn client_send_files(paths: Vec<PathBuf>, ui: Ui) {
    let c = CLIENT.lock().unwrap().as_ref().and_then(|c| c.conn.clone());
    if let Some(c) = c {
        send_files(c, paths, ui);
    }
}

// ================================================================== viewer

struct ClientCtl {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    conn: Option<Connection>,
    by_me: Arc<AtomicBool>,
    gen: u64,
}

static CLIENT: Mutex<Option<ClientCtl>> = Mutex::new(None);
static CLIENT_GEN: AtomicU64 = AtomicU64::new(0);

/// The remote screen as the viewer shows it.
pub struct Picture {
    /// exactly as many pixels as the view has room for (so nothing is rescaled on screen)
    pub w: usize,
    pub h: usize,
    pub rgba: Vec<u8>,
    /// the size of the host's own screen (what pointer positions refer to)
    pub screen: (usize, usize),
}

/// The latest picture. Taken by the UI.
static FRAME: Mutex<Option<Picture>> = Mutex::new(None);
/// The screen as it arrived, to redo the picture when only our window changes.
static CANVAS: Mutex<Option<codec::Canvas>> = Mutex::new(None);
/// How many device pixels the view has for the picture (0 = not known yet).
static VIEW: (AtomicU32, AtomicU32) = (AtomicU32::new(0), AtomicU32::new(0));
static VIEW_GEN: AtomicU64 = AtomicU64::new(0);
static REFIT: AtomicBool = AtomicBool::new(false);

pub fn take_frame() -> Option<Picture> {
    FRAME.lock().unwrap().take()
}

/// Make the picture for the current view from the last screen received.
fn publish(ui: &Ui) {
    let pic = {
        let g = CANVAS.lock().unwrap();
        let Some(c) = g.as_ref().filter(|c| c.w > 0) else { return };
        let mut rgba = Vec::new();
        let (w, h) = c.view(VIEW.0.load(Relaxed) as usize, VIEW.1.load(Relaxed) as usize, &mut rgba);
        Picture { w, h, rgba, screen: c.screen }
    };
    if FRAME.lock().unwrap().replace(pic).is_none() {
        ui(Event::Client(ClientEvent::Frame));
    }
}

/// The view has this many device pixels for the picture now.
pub fn set_view(w: u32, h: u32, ui: Ui) {
    let (w, h) = (w.min(8192), h.min(8192));
    if (VIEW.0.swap(w, Relaxed), VIEW.1.swap(h, Relaxed)) == (w, h) || w == 0 || h == 0 {
        return;
    }
    // show what we have at the new size right away...
    if !REFIT.swap(true, Relaxed) {
        rt().spawn_blocking(move || {
            REFIT.store(false, Relaxed);
            publish(&ui);
        });
    }
    // ...and once the window stops moving, ask the host for a picture of exactly that size
    let gen = VIEW_GEN.fetch_add(1, Relaxed) + 1;
    rt().spawn(async move {
        tokio::time::sleep(Duration::from_millis(350)).await;
        if VIEW_GEN.load(Relaxed) == gen {
            if let Some(c) = CLIENT.lock().unwrap().as_ref() {
                let _ = c.tx.send(proto::view(w as u16, h as u16));
            }
        }
    });
}

enum Target {
    Key(PublicKey),
    Short(u32),
}

/// Connect to another computer. `target` may be the ID or number alone, or a
/// pasted message (which can also carry the server code and the password).
pub fn connect(target: &str, password: &str, ui: Ui) -> Result<(), Fail> {
    let server = ServerCode::parse(target).or_else(server);
    let (id, _) = proto::parse_shared(&ServerCode::strip(target));
    let id = id.ok_or(Fail::BadId)?;
    let t = match dirproto::parse_short(&id) {
        Some(n) => Target::Short(n),
        None => Target::Key(id.parse().map_err(|_| Fail::BadId)?),
    };
    match &t {
        Target::Short(_) if server.is_none() => return Err(Fail::NeedServer),
        Target::Short(n) if !local_mode() && my_short() == Some(*n) => return Err(Fail::SelfId),
        Target::Key(k) if !local_mode() && device_id(k) == *MY_ID.lock().unwrap() => return Err(Fail::SelfId),
        _ => {}
    }
    disconnect_quiet();
    let (tx, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let by_me = Arc::new(AtomicBool::new(false));
    let gen = CLIENT_GEN.fetch_add(1, Relaxed) + 1;
    *CLIENT.lock().unwrap() = Some(ClientCtl { tx: tx.clone(), conn: None, by_me: by_me.clone(), gen });
    let password = normalize_password(password);
    rt().spawn(async move {
        let done = |ui: &Ui, ev: ClientEvent| {
            let mut c = CLIENT.lock().unwrap();
            if c.as_ref().is_some_and(|c| c.gen == gen) {
                *c = None;
            }
            drop(c);
            ui(Event::Client(ev));
        };
        ui(Event::Client(ClientEvent::Connecting));
        let ep = match bind(None, false, server.as_ref()).await {
            Ok(e) => e,
            Err(_) => return done(&ui, ClientEvent::Failed(Fail::Unreachable)),
        };
        let addr = match (&server, &t) {
            // ask our Rattib server where that computer is
            (Some(sc), t) => {
                let q = match t {
                    Target::Short(n) => Query::Short(*n),
                    Target::Key(k) => Query::Key(*k.as_bytes()),
                };
                match lookup(&ep, sc, q).await {
                    Lookup::Found(f) if f.online => match endpoint_addr(&f) {
                        Some(a) => a,
                        None => {
                            ep.close().await;
                            return done(&ui, ClientEvent::Failed(Fail::Unreachable));
                        }
                    },
                    Lookup::Found(_) => {
                        ep.close().await;
                        return done(&ui, ClientEvent::Failed(Fail::Offline));
                    }
                    // a long ID the server doesn't list: maybe it still sits on the same relay
                    Lookup::NotFound if matches!(t, Target::Key(_)) => {
                        let Target::Key(k) = t else { unreachable!() };
                        let mut a = EndpointAddr::new(*k);
                        if let Ok(u) = sc.relay.parse::<RelayUrl>() {
                            a = a.with_relay_url(u);
                        }
                        a
                    }
                    r => {
                        ep.close().await;
                        let f = match r {
                            Lookup::NotFound => Fail::UnknownNumber,
                            Lookup::Denied => Fail::ServerDenied,
                            _ => Fail::ServerDown,
                        };
                        return done(&ui, ClientEvent::Failed(f));
                    }
                }
            }
            (None, Target::Key(k)) => match HOST_ADDR.lock().unwrap().clone() {
                Some(a) if local_mode() => a,
                _ => EndpointAddr::new(*k),
            },
            (None, Target::Short(_)) => unreachable!(),
        };
        let conn = match tokio::time::timeout(Duration::from_secs(30), ep.connect(addr, proto::ALPN)).await {
            Ok(Ok(c)) => c,
            _ => {
                ep.close().await;
                return done(&ui, ClientEvent::Failed(Fail::Unreachable));
            }
        };
        if let Some(c) = CLIENT.lock().unwrap().as_mut().filter(|c| c.gen == gen) {
            c.conn = Some(conn.clone());
        }
        let Ok((mut send, mut recv)) = conn.open_bi().await else {
            ep.close().await;
            return done(&ui, ClientEvent::Failed(Fail::Unreachable));
        };
        let view = (VIEW.0.load(Relaxed) as u16, VIEW.1.load(Relaxed) as u16);
        if send.write_all(&proto::hello(&computer_name(), proto::CODEC_JPEG | proto::CODEC_H264, view)).await.is_err() {
            ep.close().await;
            return done(&ui, ClientEvent::Failed(Fail::Unreachable));
        }
        // prove the password without sending it, and have the host prove it too (auth.rs)
        let (me, host) = (*ep.id().as_bytes(), *conn.remote_id().as_bytes());
        let mut keys: Vec<auth::Shared> = Vec::new();
        let (w, h, name, codec) = loop {
            match proto::read(&mut recv).await {
                Some((proto::AUTH, p)) if keys.is_empty() => {
                    let mut r = proto::R::new(&p);
                    let (salt, rounds) = (r.bytes().unwrap_or(&[]).to_vec(), r.u32().unwrap_or(0));
                    let (b1, b2) = (r.bytes().unwrap_or(&[]).to_vec(), r.bytes().unwrap_or(&[]).to_vec());
                    let pw = password.clone();
                    let stretched = tokio::task::spawn_blocking(move || auth::stretch(&pw, &salt, rounds)).await.unwrap_or([0; 32]);
                    let one = auth::start(true, auth::Slot::OneTime, password.as_bytes(), &me, &host);
                    let perm = auth::start(true, auth::Slot::Permanent, &stretched, &me, &host);
                    let (a1, a2) = (one.msg.clone(), perm.msg.clone());
                    let (Some(k1), Some(k2)) = (one.finish(true, &b1), perm.finish(true, &b2)) else {
                        ep.close().await;
                        return done(&ui, ClientEvent::Failed(Fail::Refused(Reason::Impostor)));
                    };
                    let sent = send.write_all(&proto::proof((&a1, &k1.proof(true)), (&a2, &k2.proof(true)))).await;
                    keys = vec![k1, k2];
                    if sent.is_err() {
                        ep.close().await;
                        return done(&ui, ClientEvent::Failed(Fail::Unreachable));
                    }
                }
                Some((proto::PENDING, _)) => ui(Event::Client(ClientEvent::Waiting)),
                Some((proto::OK, p)) => {
                    let mut r = proto::R::new(&p);
                    let out = (r.u16().unwrap_or(0), r.u16().unwrap_or(0), r.str().unwrap_or_default(), r.u8().unwrap_or(proto::CODEC_JPEG));
                    // whoever answered must know the password as well: otherwise it is not the computer we meant
                    let theirs = r.bytes().unwrap_or(&[]);
                    if !keys.iter().any(|k| k.check(false, theirs)) {
                        conn.close(1u32.into(), b"not you");
                        ep.close().await;
                        return done(&ui, ClientEvent::Failed(Fail::Refused(Reason::Impostor)));
                    }
                    break out;
                }
                Some((proto::FAIL, p)) => {
                    let why = Reason::from_u8(p.first().copied().unwrap_or(0));
                    ep.close().await;
                    return done(&ui, ClientEvent::Failed(Fail::Refused(why)));
                }
                _ => {
                    ep.close().await;
                    let ev = if by_me.load(Relaxed) { ClientEvent::Closed { by_me: true } } else { ClientEvent::Failed(Fail::Refused(Reason::Closed)) };
                    return done(&ui, ev);
                }
            }
        };
        ui(Event::Client(ClientEvent::Connected { w, h, name, h264: codec == proto::CODEC_H264 }));
        // input, acks, clipboard
        let writer = tokio::spawn(async move {
            while let Some(m) = rx.recv().await {
                if send.write_all(&m).await.is_err() {
                    break;
                }
            }
            let _ = send.write_all(&proto::simple(proto::BYE)).await;
            let _ = send.finish();
        });
        // monitor list and clipboard from the host
        let reader = {
            let ui = ui.clone();
            tokio::spawn(async move {
                while let Some((k, p)) = proto::read(&mut recv).await {
                    match k {
                        proto::MONITORS => {
                            if let Some((list, cur)) = proto::parse_monitors(&p) {
                                ui(Event::Client(ClientEvent::Monitors { list, cur }));
                            }
                        }
                        proto::CLIP => {
                            if let Some(t) = proto::R::new(&p).str_long() {
                                ui(Event::ClipSet(t));
                            }
                        }
                        _ => {}
                    }
                }
            })
        };
        // how the link goes (direct or through a relay)
        let link = {
            let (conn, ui) = (conn.clone(), ui.clone());
            tokio::spawn(async move {
                loop {
                    if let Some(p) = conn.paths().iter().find(|p| p.is_selected()) {
                        ui(Event::Client(ClientEvent::Link { direct: !p.is_relay(), rtt_ms: p.rtt().as_millis() as u32 }));
                    }
                    tokio::time::sleep(Duration::from_secs(2)).await;
                }
            })
        };
        let Ok(mut video) = conn.accept_uni().await else {
            link.abort();
            reader.abort();
            ep.close().await;
            return done(&ui, ClientEvent::Closed { by_me: by_me.load(Relaxed) });
        };
        // later streams are files from the host
        let files_in = tokio::spawn(recv_files(conn.clone(), ui.clone(), false));
        let handle = tokio::runtime::Handle::current();
        let ui2 = ui.clone();
        *CANVAS.lock().unwrap() = Some(codec::Canvas::new());
        *FRAME.lock().unwrap() = None;
        let _ = tokio::task::spawn_blocking(move || {
            while let Some((kind, p)) = handle.block_on(proto::read(&mut video)) {
                if kind != proto::FRAME && kind != proto::FRAME_H264 {
                    continue;
                }
                let id = CANVAS.lock().unwrap().as_mut().and_then(|c| c.apply_any(kind, &p));
                let Some(id) = id else { continue };
                #[cfg(test)]
                tests::slow_link();
                // (acknowledge first: the host times this to learn what the link carries)
                let _ = tx.send(proto::ack(id));
                publish(&ui2);
            }
        })
        .await;
        *CANVAS.lock().unwrap() = None;
        link.abort();
        reader.abort();
        files_in.abort();
        writer.abort();
        conn.close(0u32.into(), b"bye");
        ep.close().await;
        done(&ui, ClientEvent::Closed { by_me: by_me.load(Relaxed) });
    });
    Ok(())
}

pub fn send_input(ev: Input) {
    if let Some(c) = CLIENT.lock().unwrap().as_ref() {
        let _ = c.tx.send(proto::input(&ev));
    }
}

/// Show another monitor of the host.
pub fn pick_monitor(i: usize) {
    if let Some(c) = CLIENT.lock().unwrap().as_ref() {
        let _ = c.tx.send(proto::monitor_pick(i));
    }
}

pub fn client_connected() -> bool {
    CLIENT.lock().unwrap().as_ref().is_some_and(|c| c.conn.is_some())
}

fn disconnect_quiet() {
    if let Some(c) = CLIENT.lock().unwrap().take() {
        c.by_me.store(true, Relaxed);
        if let Some(conn) = c.conn {
            conn.close(0u32.into(), b"bye");
        }
    }
}

/// Leave the remote session (or stop trying to connect).
pub fn disconnect() {
    let c = CLIENT.lock().unwrap().as_ref().map(|c| (c.by_me.clone(), c.conn.clone()));
    if let Some((by_me, conn)) = c {
        by_me.store(true, Relaxed);
        if let Some(conn) = conn {
            conn.close(0u32.into(), b"bye");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc as smpsc;

    /// The link is slow: what the viewer got is not acknowledged while this is set.
    static SLOW: AtomicBool = AtomicBool::new(false);
    pub(super) fn slow_link() {
        while SLOW.load(Relaxed) {
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn wait(rx: &smpsc::Receiver<String>, what: &str) -> String {
        let t0 = Instant::now();
        loop {
            let s = rx.recv_timeout(Duration::from_secs(15)).unwrap_or_else(|_| panic!("timed out waiting for {what}"));
            if s.starts_with(what) {
                return s;
            }
            assert!(t0.elapsed() < Duration::from_secs(20), "waiting for {what}");
        }
    }

    /// The next picture. The viewer announces a picture only once until it is taken,
    /// and `wait` drops what it passes over: a "frame" that came before the message
    /// waited for is gone. So look for a picture first, and only then wait for news of one.
    #[cfg(not(windows))]
    fn next_frame(rx: &smpsc::Receiver<String>) -> Picture {
        loop {
            if let Some(pic) = take_frame() {
                return pic;
            }
            wait(rx, "frame");
        }
    }

    /// Host and viewer in one process over loopback: password check, approval,
    /// H.264 frames, monitor switch, input, clipboard and files both ways.
    /// (Not on Windows: it needs the made-up screen and the recorded input of the
    /// other systems, and `input::test_log` exists only there.)
    #[cfg(not(windows))]
    #[test]
    fn end_to_end_local() {
        std::env::set_var("RATTIB_RC_LOCAL", "1");
        let dir = std::env::temp_dir().join(format!("rattib-rc-test-{}", std::process::id()));
        let inbox = dir.join("inbox");
        std::env::set_var("RATTIB_INBOX", &inbox);
        let (htx, hrx) = smpsc::channel::<String>();
        let host_ui: Ui = Arc::new(move |e| {
            let s = match e {
                Event::Incoming { sid, .. } => {
                    decide(sid, true);
                    "incoming".to_string()
                }
                Event::HostSession { active, .. } => format!("session {active}"),
                Event::HostStatus { online: Some(o), .. } => format!("online {o}"),
                Event::ClipSet(t) => format!("clip {t}"),
                Event::File(x) if x.state != XState::Running => format!("file {} {:?} {}", x.name, x.state, x.incoming),
                _ => return,
            };
            let _ = htx.send(s);
        });
        let id = host_start(dir.clone(), "123456".into(), host_ui.clone());
        assert_eq!(wait(&hrx, "online"), "online true");

        let (ctx, crx) = smpsc::channel::<String>();
        let ui: Ui = Arc::new(move |e| {
            let s = match e {
                Event::Client(c) => match c {
                    ClientEvent::Failed(f) => format!("failed {f:?}"),
                    ClientEvent::Connected { w, h, h264, .. } => format!("connected {w}x{h} h264={h264}"),
                    ClientEvent::Frame => "frame".into(),
                    ClientEvent::Monitors { list, cur } => format!("monitors {} {cur}", list.len()),
                    ClientEvent::Closed { by_me } => format!("closed {by_me}"),
                    _ => return,
                },
                Event::ClipSet(t) => format!("clip {t}"),
                Event::File(x) if x.state != XState::Running => format!("file {} {:?} {}", x.name, x.state, x.incoming),
                _ => return,
            };
            let _ = ctx.send(s);
        });
        // wrong password first
        connect(&id, "000000", ui.clone()).unwrap();
        assert_eq!(wait(&crx, "failed"), "failed Refused(BadPassword)");

        connect(&format!("ID: {}\nكلمة السر: 123 456", pretty_id(&id)), "123456", ui.clone()).unwrap();
        assert_eq!(wait(&hrx, "incoming"), "incoming");
        assert_eq!(wait(&crx, "connected"), "connected 1280x720 h264=true");
        assert_eq!(wait(&crx, "monitors"), "monitors 2 0");
        assert_eq!(wait(&hrx, "session"), "session true");
        let pic = next_frame(&crx);
        assert_eq!((pic.w, pic.h, pic.rgba.len(), pic.screen), (1280, 720, 1280 * 720 * 4, (1280, 720)));
        // the synthetic wallpaper is blue-ish on the first monitor
        let p = &pic.rgba[(100 * pic.w + 1000) * 4..][..3];
        assert!(p[2] > p[0], "{p:?}");

        // a smaller window: the picture fits it at once, and soon the host sends that size itself
        // (the pointer still refers to the real 1280x720 screen). The wish reaches the host while
        // it waits for the link and sends nothing: it must not forget it over that.
        SLOW.store(true, Relaxed);
        set_view(640, 360, ui.clone());
        std::thread::sleep(Duration::from_millis(800));
        SLOW.store(false, Relaxed);
        let t0 = Instant::now();
        loop {
            let pic = next_frame(&crx);
            let sent = CANVAS.lock().unwrap().as_ref().map(|c| (c.w, c.h));
            if (pic.w, pic.h) == (640, 360) && sent == Some((640, 360)) {
                assert_eq!(pic.screen, (1280, 720));
                let p = &pic.rgba[(50 * pic.w + 500) * 4..][..3];
                assert!(p[2] > p[0], "{p:?}");
                break;
            }
            assert!(t0.elapsed() < Duration::from_secs(10), "the host never sent the smaller picture");
        }

        // second monitor, in a view that has exactly its size
        set_view(1024, 768, ui.clone());
        pick_monitor(1);
        assert_eq!(wait(&crx, "monitors"), "monitors 2 1");
        let t0 = Instant::now();
        loop {
            let pic = next_frame(&crx);
            if (pic.w, pic.h, pic.screen) == (1024, 768, (1024, 768)) {
                let p = &pic.rgba[(100 * pic.w + 800) * 4..][..3];
                assert!(p[0] > p[2], "{p:?}");
                break;
            }
            assert!(t0.elapsed() < Duration::from_secs(10));
        }

        send_input(Input::Mouse { x: 640, y: 360 });
        send_input(Input::Key { vk: 0x41, down: true });

        // clipboard both ways
        clip_out("من المساعد");
        // (the same process is host and viewer: the message goes to the other side only)
        assert_eq!(wait(&hrx, "clip"), "clip من المساعد");
        if let Some(tx) = HOST_TX.lock().unwrap().as_ref() {
            let _ = tx.send(proto::clip(proto::CLIP, "من الجهاز"));
        }
        // (clip_out above also reached the viewer through the host, as both live here)
        assert_eq!(wait(&crx, "clip من الجهاز"), "clip من الجهاز");

        // files both ways
        std::fs::create_dir_all(&dir).unwrap();
        let src = dir.join("تقرير.pdf");
        let data: Vec<u8> = (0..700_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&src, &data).unwrap();
        client_send_files(vec![src.clone()], ui.clone());
        let got = wait(&hrx, "file");
        assert!(got.contains("Done(Some(") && got.ends_with("true"), "{got}");
        assert_eq!(wait(&crx, "file"), "file تقرير.pdf Done(None) false");
        assert_eq!(std::fs::read(inbox.join("تقرير.pdf")).unwrap(), data);
        host_send_files(vec![src.clone()], host_ui.clone());
        let got = wait(&crx, "file");
        assert!(got.contains("تقرير (2).pdf") && got.ends_with("true"), "{got}");
        assert_eq!(std::fs::read(inbox.join("تقرير (2).pdf")).unwrap(), data);

        std::thread::sleep(Duration::from_millis(200));
        assert!(input::test_log().iter().any(|e| *e == Input::Mouse { x: 640, y: 360 }));
        disconnect();
        assert_eq!(wait(&crx, "closed"), "closed true");
        assert_eq!(wait(&hrx, "session"), "session false");
        // the key pressed during the session was released
        std::thread::sleep(Duration::from_millis(200));
        assert!(input::test_log().iter().any(|e| *e == Input::Key { vk: 0x41, down: false }));
        host_stop();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// A real screen and real input, host and viewer in one process:
    /// `Xvfb :99 -screen 0 1366x768x24 & DISPLAY=:99 RATTIB_RC_REAL=1 cargo test live_session -- --ignored --nocapture`.
    /// The picture fits the view, the pointer lands where the viewer points, and it
    /// prints how long a change on the screen takes to show up and how many pictures a second arrive.
    #[cfg(all(unix, not(target_os = "macos")))]
    #[test]
    #[ignore]
    fn live_session() {
        use x11rb::connection::Connection;
        use x11rb::protocol::xproto::{ChangeWindowAttributesAux, ConnectionExt, CreateGCAux, CreateWindowAux, Rectangle, WindowClass};
        if std::env::var_os("RATTIB_RC_REAL").is_none() {
            return;
        }
        std::env::set_var("RATTIB_RC_LOCAL", "1");
        let dir = std::env::temp_dir().join(format!("rattib-rc-live-{}", std::process::id()));
        std::env::set_var("RATTIB_INBOX", dir.join("inbox"));

        // something to look at: a window whose colour we change
        let (conn, screen) = x11rb::connect(None).unwrap();
        let s = &conn.setup().roots[screen];
        let (sw, sh) = (s.width_in_pixels as usize, s.height_in_pixels as usize);
        let win = conn.generate_id().unwrap();
        conn.create_window(0, win, s.root, 100, 80, 800, 500, 0, WindowClass::INPUT_OUTPUT, 0, &CreateWindowAux::new().background_pixel(0x00ff_ffff)).unwrap();
        conn.map_window(win).unwrap();
        let gc = conn.generate_id().unwrap();
        conn.create_gc(gc, win, &CreateGCAux::new().foreground(0x0020_20d0)).unwrap();
        conn.flush().unwrap();

        let (htx, hrx) = smpsc::channel::<String>();
        let host_ui: Ui = Arc::new(move |e| {
            let s = match e {
                Event::Incoming { sid, .. } => {
                    decide(sid, true);
                    "incoming".to_string()
                }
                Event::HostStatus { online: Some(o), .. } => format!("online {o}"),
                _ => return,
            };
            let _ = htx.send(s);
        });
        let id = host_start(dir.clone(), "123456".into(), host_ui.clone());
        assert_eq!(wait(&hrx, "online"), "online true");
        let (ctx, crx) = smpsc::channel::<String>();
        let ui: Ui = Arc::new(move |e| {
            let s = match e {
                Event::Client(ClientEvent::Failed(f)) => format!("failed {f:?}"),
                Event::Client(ClientEvent::Connected { w, h, h264, .. }) => format!("connected {w}x{h} h264={h264}"),
                Event::Client(ClientEvent::Frame) => "frame".into(),
                _ => return,
            };
            let _ = ctx.send(s);
        });
        connect(&id, "123456", ui.clone()).unwrap();
        assert_eq!(wait(&crx, "connected"), format!("connected {sw}x{sh} h264=true"));

        // a window smaller than the screen: the host sends exactly the size that fits
        let (vw, vh) = codec::fit(sw, sh, 992, 636, false);
        let sends = codec::encode_size(sw, sh, 992, 636);
        set_view(992, 636, ui.clone());
        let t0 = Instant::now();
        loop {
            wait(&crx, "frame");
            let sent = CANVAS.lock().unwrap().as_ref().map(|c| (c.w, c.h));
            if take_frame().is_some_and(|p| (p.w, p.h) == (vw, vh) && p.screen == (sw, sh)) && sent == Some(sends) {
                break;
            }
            assert!(t0.elapsed() < Duration::from_secs(10), "the host never sent {sends:?} (it sends {sent:?})");
        }
        println!("screen {sw}x{sh}, sent as {sends:?}, shown as {vw}x{vh}");

        // the pointer: the viewer speaks in the host's own pixels
        send_input(Input::Mouse { x: 1000, y: 500 });
        std::thread::sleep(Duration::from_millis(300));
        let p = conn.query_pointer(s.root).unwrap().reply().unwrap();
        assert_eq!((p.root_x, p.root_y), (1000, 500));

        // how long from a change on the screen to the picture that shows it
        let at = |pic: &Picture| {
            let (x, y) = (500 * pic.w / sw, 330 * pic.h / sh);
            let p = &pic.rgba[(y * pic.w + x) * 4..][..3];
            [p[0], p[1], p[2]]
        };
        let mut took: Vec<u128> = Vec::new();
        for (i, rgb) in [[0x20u8, 0xa0, 0x40], [0x30, 0x50, 0xd0], [0xe0, 0x80, 0x10], [0xf0, 0xf0, 0xf0], [0x20, 0x20, 0x20], [0xc0, 0x30, 0x90]].into_iter().enumerate() {
            std::thread::sleep(Duration::from_millis(350 + 37 * i as u64));
            let pixel = (rgb[0] as u32) << 16 | (rgb[1] as u32) << 8 | rgb[2] as u32;
            conn.change_window_attributes(win, &ChangeWindowAttributesAux::new().background_pixel(pixel)).unwrap();
            conn.clear_area(false, win, 0, 0, 0, 0).unwrap();
            conn.flush().unwrap();
            let t0 = Instant::now();
            loop {
                wait(&crx, "frame");
                if take_frame().is_some_and(|p| at(&p).iter().zip(&rgb).all(|(a, b)| a.abs_diff(*b) < 40)) {
                    took.push(t0.elapsed().as_millis());
                    break;
                }
                assert!(t0.elapsed() < Duration::from_secs(5), "the new colour never arrived");
            }
        }
        println!("screen change -> picture ready, ms: {took:?}");
        assert!(*took.iter().max().unwrap() < 400, "{took:?}");

        // something moving for four seconds: how many pictures a second get through
        while crx.try_recv().is_ok() {}
        let _ = take_frame();
        let t0 = Instant::now();
        let (mut frames, mut worst, mut last) = (0u32, Duration::ZERO, Instant::now());
        let mut step = 0i16;
        while t0.elapsed() < Duration::from_secs(4) {
            conn.clear_area(false, win, 0, 0, 0, 0).unwrap();
            conn.poly_fill_rectangle(win, gc, &[Rectangle { x: 20 + (step * 7) % 560, y: 60 + (step * 3) % 220, width: 220, height: 200 }]).unwrap();
            conn.flush().unwrap();
            step += 1;
            std::thread::sleep(Duration::from_millis(16));
            while crx.try_recv().is_ok() {
                // (a new picture is only announced once the last one was taken, as the window does)
                if take_frame().is_some() {
                    frames += 1;
                    worst = worst.max(last.elapsed());
                    last = Instant::now();
                }
            }
        }
        println!("moving block: {:.1} pictures a second, longest gap {} ms", frames as f64 / 4.0, worst.as_millis());
        assert!(frames >= 60, "only {frames} pictures in 4 s");

        disconnect();
        host_stop();
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Against a real `rattib-server` (path in RATTIB_TEST_SERVER): short
    /// numbers, the server code in a pasted message, and unattended access.
    /// `cargo build -p rattib-server --release && RATTIB_TEST_SERVER=target/release/rattib-server cargo test own_server -- --ignored`
    #[test]
    #[ignore]
    fn own_server() {
        let Some(bin) = std::env::var_os("RATTIB_TEST_SERVER") else { return };
        std::env::set_var("RATTIB_RC_LOCAL", "1");
        let dir = std::env::temp_dir().join(format!("rattib-own-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::env::set_var("RATTIB_INBOX", dir.join("inbox"));
        let port = 31000 + (std::process::id() % 500) as u16 * 2;
        let mut srv = std::process::Command::new(bin)
            .args(["--public", "127.0.0.1", "--dir-port", &port.to_string(), "--relay-port", &(port + 1).to_string(), "--data"])
            .arg(dir.join("srv"))
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("server");
        let code_file = dir.join("srv").join("server-code.txt");
        let t0 = Instant::now();
        while !code_file.exists() {
            assert!(t0.elapsed() < Duration::from_secs(20), "server didn't start");
            std::thread::sleep(Duration::from_millis(100));
        }
        let code = ServerCode::parse(&std::fs::read_to_string(&code_file).unwrap()).expect("server code");
        set_server(Some(code.clone()));

        let (htx, hrx) = smpsc::channel::<String>();
        let host_ui: Ui = Arc::new(move |e| {
            let s = match e {
                Event::Incoming { sid, .. } => {
                    decide(sid, true);
                    "incoming".to_string()
                }
                Event::HostSession { active, unattended, .. } => format!("session {active} {unattended}"),
                Event::HostStatus { online: Some(o), .. } => format!("online {o}"),
                Event::ShortId(Some(n)) => format!("short {n}"),
                Event::HostError(e) => format!("error {e}"),
                _ => return,
            };
            let _ = htx.send(s);
        });
        host_start(dir.join("host"), "123456".into(), host_ui);
        let short: u32 = wait(&hrx, "short").trim_start_matches("short ").parse().unwrap();
        assert_eq!(wait(&hrx, "online"), "online true");
        assert_eq!(my_short(), Some(short));
        set_unattended(Some(hash_password("سر طويل 2026")));

        let (ctx, crx) = smpsc::channel::<String>();
        let ui: Ui = Arc::new(move |e| {
            let s = match e {
                Event::Client(ClientEvent::Failed(f)) => format!("failed {f:?}"),
                Event::Client(ClientEvent::Connected { w, h, .. }) => format!("connected {w}x{h}"),
                Event::Client(ClientEvent::Closed { by_me }) => format!("closed {by_me}"),
                _ => return,
            };
            let _ = ctx.send(s);
        });
        let pretty = dirproto::pretty_short(short);
        connect(&pretty, "000000", ui.clone()).unwrap();
        assert_eq!(wait(&crx, "failed"), "failed Refused(BadPassword)");
        // unknown number
        let other = if short == 999_999_999 { 100_000_000 } else { short + 1 };
        connect(&other.to_string(), "123456", ui.clone()).unwrap();
        assert_eq!(wait(&crx, "failed"), "failed UnknownNumber");

        // the permanent password: in without anyone saying yes
        connect(&pretty, "  سر طويل 2026 ", ui.clone()).unwrap();
        assert_eq!(wait(&crx, "connected"), "connected 1280x720");
        assert_eq!(wait(&hrx, "session"), "session true true");
        disconnect();
        assert_eq!(wait(&crx, "closed"), "closed true");
        assert_eq!(wait(&hrx, "session"), "session false true");

        // a pasted message carries the server code: works without one set up here
        set_server(None);
        let pass = HOST.lock().unwrap().as_ref().unwrap().st.pass.lock().unwrap().clone();
        let msg = format!("رتّب — رقم جهازي: {pretty}\nكلمة السر: {pass}\nالسيرفر: {code}");
        assert_eq!(connect(&pretty, &pass, ui.clone()).err(), Some(Fail::NeedServer));
        connect(&msg, &pass, ui.clone()).unwrap();
        assert_eq!(wait(&hrx, "incoming"), "incoming");
        assert_eq!(wait(&crx, "connected"), "connected 1280x720");
        assert_eq!(wait(&hrx, "session"), "session true false");
        disconnect();
        assert_eq!(wait(&crx, "closed"), "closed true");

        host_stop();
        let _ = srv.kill();
        let _ = srv.wait();
        let _ = std::fs::remove_dir_all(dir);
    }
}
