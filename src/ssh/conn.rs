//! One SSH connection: connect, make sure the server is the one trusted before
//! (or ask), sign in, and carry a shell between the server and a Screen.

use super::term::{Proxy, Screen};
use super::vault::{self, Host};
use crate::i18n::tx;
use russh::client::{self, Handle};
use russh::keys::{HashAlg, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate};
use russh::{ChannelMsg, Disconnect, MethodKind};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::{mpsc, oneshot};

pub type Ui = Arc<dyn Fn(Ev) + Send + Sync>;

/// What a connection needs from the person, or tells them.
pub enum Ev {
    /// the picture or the state of this session changed
    Changed(u64),
    /// a server not seen before (`old` None), or one whose key changed (`old` = the trusted fingerprint)
    HostKey { name: String, kind: String, fingerprint: String, old: Option<String>, reply: oneshot::Sender<bool> },
    /// a password, passphrase or code; `save`: offer to remember it
    Secret { title: String, prompt: String, echo: bool, save: bool, reply: oneshot::Sender<Option<(String, bool)>> },
}

#[derive(Clone, Debug, PartialEq)]
pub enum Status {
    Connecting,
    Connected,
    Closed(String),
}

enum Cmd {
    Data(Vec<u8>),
    Resize(u32, u32, u32, u32),
    Close,
}

pub struct Session {
    pub id: u64,
    pub host: Host,
    pub screen: Mutex<Screen>,
    pub status: Mutex<Status>,
    /// the connection, for SFTP and forwarding (once signed in)
    pub handle: Mutex<Option<Arc<Handle<Client>>>>,
    /// a redraw is already on its way to the window
    pub dirty: AtomicBool,
    tx: mpsc::UnboundedSender<Cmd>,
    px: Mutex<(u32, u32)>,
}

pub fn rt() -> &'static tokio::runtime::Runtime {
    static RT: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
    RT.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
        tokio::runtime::Builder::new_multi_thread().worker_threads(2).thread_name("rattib-ssh").enable_all().build().expect("tokio runtime")
    })
}

static NEXT: AtomicU64 = AtomicU64::new(1);

/// A new tab number (terminals and file tabs share them, so tabs keep the order they were opened in).
pub fn next_id() -> u64 {
    NEXT.fetch_add(1, Relaxed)
}

/// Starts connecting; the session shows its progress on its own screen.
pub fn open(host: Host, cols: usize, rows: usize, ui: Ui) -> Arc<Session> {
    let (tx, rx) = mpsc::unbounded_channel();
    let (atx, arx) = mpsc::unbounded_channel();
    let s = Arc::new(Session {
        id: next_id(),
        host,
        screen: Mutex::new(Screen::new(cols, rows, Proxy::new(atx))),
        status: Mutex::new(Status::Connecting),
        handle: Mutex::new(None),
        dirty: AtomicBool::new(false),
        tx,
        px: Mutex::new((0, 0)),
    });
    rt().spawn(run(s.clone(), rx, arx, ui));
    s
}

impl Session {
    pub fn send(&self, bytes: impl Into<Vec<u8>>) {
        let _ = self.tx.send(Cmd::Data(bytes.into()));
    }
    /// The window's room for the terminal, in cells and device pixels.
    pub fn resize(&self, cols: usize, rows: usize, cw: usize, ch: usize) {
        let changed = self.screen.lock().unwrap().resize(cols, rows, cw, ch);
        *self.px.lock().unwrap() = ((cols * cw) as u32, (rows * ch) as u32);
        if changed {
            let (cols, rows) = self.screen.lock().unwrap().size();
            let (pw, ph) = *self.px.lock().unwrap();
            let _ = self.tx.send(Cmd::Resize(cols as u32, rows as u32, pw, ph));
        }
    }
    pub fn close(&self) {
        let _ = self.tx.send(Cmd::Close);
    }
    pub fn status(&self) -> Status {
        self.status.lock().unwrap().clone()
    }
    fn say(&self, text: &str) {
        self.screen.lock().unwrap().feed(text.replace('\n', "\r\n").as_bytes());
    }
}

fn changed(s: &Session, ui: &Ui) {
    if !s.dirty.swap(true, Relaxed) {
        ui(Ev::Changed(s.id));
    }
}

async fn run(s: Arc<Session>, rx: mpsc::UnboundedReceiver<Cmd>, answers: mpsc::UnboundedReceiver<Vec<u8>>, ui: Ui) {
    let why = match session(&s, rx, answers, &ui).await {
        Ok(()) => tx("انقطع الاتصال").to_string(),
        Err(e) => e,
    };
    *s.handle.lock().unwrap() = None;
    // (inside the terminal only plain English: terminals lay text out left to right,
    // so Arabic would come out reversed; the toolbar says it properly)
    s.say("\n\x1b[0;33m● Disconnected\x1b[0m\n");
    *s.status.lock().unwrap() = Status::Closed(why);
    changed(&s, &ui);
}

/// Words a person understands for the usual failures.
fn plain(e: &russh::Error) -> String {
    let s = e.to_string();
    let l = s.to_lowercase();
    if l.contains("refused") {
        tx("السيرفر رفض الاتصال: تأكد من العنوان والمنفذ وإنه SSH شغّال عليه.").into()
    } else if l.contains("failed to lookup") || l.contains("no such host") || l.contains("name or service not known") || l.contains("nodename nor servname") {
        tx("ما لقينا هالعنوان: تأكد من اسم السيرفر.").into()
    } else if l.contains("unreachable") {
        tx("ما في طريق للسيرفر من هون (الشبكة؟).").into()
    } else if l.contains("unknownkey") || l.contains("unknown key") {
        tx("ما وثقنا بمفتاح السيرفر، فما كمّلنا.").into()
    } else {
        s
    }
}

pub type Say<'a> = &'a (dyn Fn(&str) + Send + Sync);
/// Where connections the server opens back to us (remote forwarding) should go: port there → place here.
pub type Remote = Arc<Mutex<std::collections::HashMap<u32, (String, u16)>>>;

/// Connects and signs in; the server is checked against the trusted fingerprints first.
pub async fn connect(h: &Host, ui: &Ui, say: Say<'_>) -> Result<(Handle<Client>, Remote), String> {
    let config = Arc::new(client::Config {
        keepalive_interval: Some(Duration::from_secs(30)),
        keepalive_max: 4,
        inactivity_timeout: None,
        nodelay: true,
        ..Default::default()
    });
    let remote: Remote = Arc::default();
    let client = Client { name: h.known_name(), ui: ui.clone(), remote: remote.clone() };
    let port = if h.port == 0 { 22 } else { h.port };
    let mut handle = match tokio::time::timeout(Duration::from_secs(20), client::connect(config, (h.addr.as_str(), port), client)).await {
        Err(_) => return Err(tx("ما ردّ السيرفر خلال 20 ثانية.").into()),
        Ok(Err(e)) => return Err(plain(&e)),
        Ok(Ok(h)) => h,
    };
    sign_in(&mut handle, h, ui, say).await?;
    Ok((handle, remote))
}

async fn session(s: &Arc<Session>, mut rx: mpsc::UnboundedReceiver<Cmd>, mut answers: mpsc::UnboundedReceiver<Vec<u8>>, ui: &Ui) -> Result<(), String> {
    let h = &s.host;
    s.say(&format!("\x1b[2mConnecting to {}…\x1b[0m\n", h.target()));
    changed(s, ui);
    let say = |t: &str| s.say(t);
    let (handle, _) = connect(h, ui, &say).await?;
    let handle = Arc::new(handle);
    *s.handle.lock().unwrap() = Some(handle.clone());
    let ch = handle.channel_open_session().await.map_err(|e| plain(&e))?;
    let (cols, rows) = s.screen.lock().unwrap().size();
    let (pw, ph) = *s.px.lock().unwrap();
    ch.request_pty(false, "xterm-256color", cols as u32, rows as u32, pw, ph, &[]).await.map_err(|e| plain(&e))?;
    ch.request_shell(false).await.map_err(|e| plain(&e))?;
    *s.status.lock().unwrap() = Status::Connected;
    changed(s, ui);
    let (mut rd, wr) = ch.split();
    // a snippet to run on arrival
    if let Some(cmd) = startup(h) {
        wr.data_bytes(cmd.into_bytes()).await.map_err(|e| plain(&e))?;
    }
    loop {
        tokio::select! {
            m = rd.wait() => match m {
                Some(ChannelMsg::Data { data }) | Some(ChannelMsg::ExtendedData { data, .. }) => {
                    s.screen.lock().unwrap().feed(&data);
                    changed(s, ui);
                }
                Some(ChannelMsg::Eof) | Some(ChannelMsg::Close) | None => break,
                _ => {}
            },
            c = rx.recv() => match c {
                Some(Cmd::Data(b)) => wr.data_bytes(b).await.map_err(|e| plain(&e))?,
                Some(Cmd::Resize(c, r, pw, ph)) => wr.window_change(c, r, pw, ph).await.map_err(|e| plain(&e))?,
                Some(Cmd::Close) | None => {
                    let _ = wr.close().await;
                    break;
                }
            },
            Some(a) = answers.recv() => wr.data_bytes(a).await.map_err(|e| plain(&e))?,
        }
    }
    let _ = handle.disconnect(Disconnect::ByApplication, "", "en").await;
    Ok(())
}

fn startup(h: &Host) -> Option<String> {
    let v = vault::get();
    let sn = v.snippets.iter().find(|x| x.id == h.startup && !x.deleted)?;
    let mut cmd = sn.script.replace("\r\n", "\n").replace('\n', "\r");
    if !cmd.ends_with('\r') {
        cmd.push('\r');
    }
    Some(cmd)
}

/// Asks the person for one line (None: they would rather not).
pub async fn ask(ui: &Ui, title: String, prompt: String, echo: bool, save: bool) -> Option<(String, bool)> {
    let (reply, wait) = oneshot::channel();
    ui(Ev::Secret { title, prompt, echo, save, reply });
    wait.await.ok().flatten()
}

fn cancelled() -> String {
    tx("ما كمّلنا الدخول.").into()
}

async fn sign_in(handle: &mut Handle<Client>, h: &Host, ui: &Ui, say: Say<'_>) -> Result<(), String> {
    let mut user = h.user.trim().to_string();
    if user.is_empty() {
        let title = tr!("الدخول على {}", h.addr);
        user = ask(ui, title, tx("اسم المستخدم").into(), true, false).await.ok_or_else(cancelled)?.0;
    }
    let failed = |methods: &russh::MethodSet, k: MethodKind| methods.is_empty() || methods.contains(&k);
    let methods = match handle.authenticate_none(&user).await.map_err(|e| plain(&e))? {
        client::AuthResult::Success => return Ok(()),
        client::AuthResult::Failure { remaining_methods, .. } => remaining_methods,
    };
    // 1. keys: the one chosen for this server, else the usual ~/.ssh ones
    if failed(&methods, MethodKind::PublicKey) {
        for key in keys(h, ui).await {
            let hash = handle.best_supported_rsa_hash().await.ok().flatten().flatten();
            let r = handle.authenticate_publickey(&user, PrivateKeyWithHashAlg::new(Arc::new(key), hash)).await.map_err(|e| plain(&e))?;
            if matches!(r, client::AuthResult::Success) {
                return Ok(());
            }
        }
    }
    // 2. the password: the remembered one, else ask (three tries)
    if failed(&methods, MethodKind::Password) {
        let saved = vault::get().host(&h.id).and_then(|x| vault::unseal(&x.secret));
        if let Some(p) = saved {
            if matches!(handle.authenticate_password(&user, p).await.map_err(|e| plain(&e))?, client::AuthResult::Success) {
                return Ok(());
            }
            say("\x1b[0;33mThe saved password was not accepted.\x1b[0m\n");
        }
        for i in 0..3 {
            let prompt = if i == 0 { tx("كلمة السر") } else { tx("كلمة السر غلط، جرّب كمان مرة") };
            let title = tr!("كلمة سر {}@{}", user, h.addr);
            let (p, keep) = ask(ui, title, prompt.into(), false, !h.id.is_empty()).await.ok_or_else(cancelled)?;
            if matches!(handle.authenticate_password(&user, p.clone()).await.map_err(|e| plain(&e))?, client::AuthResult::Success) {
                if keep {
                    let mut v = vault::get();
                    if let Some(mut x) = v.host(&h.id).cloned() {
                        x.secret = vault::seal(&p);
                        v.put_host(x);
                        vault::save(&v);
                    }
                }
                return Ok(());
            }
        }
    }
    // 3. questions from the server (one-time codes and the like)
    if failed(&methods, MethodKind::KeyboardInteractive) {
        let mut r = handle.authenticate_keyboard_interactive_start(&user, None).await.map_err(|e| plain(&e))?;
        for _ in 0..6 {
            match r {
                client::KeyboardInteractiveAuthResponse::Success => return Ok(()),
                client::KeyboardInteractiveAuthResponse::Failure { .. } => break,
                client::KeyboardInteractiveAuthResponse::InfoRequest { name, instructions, prompts } => {
                    let title = [name.trim(), instructions.trim()].iter().filter(|x| !x.is_empty()).cloned().collect::<Vec<_>>().join(" — ");
                    let title = if title.is_empty() { tr!("الدخول على {}", h.addr) } else { title };
                    let mut answers = Vec::new();
                    for p in prompts {
                        answers.push(ask(ui, title.clone(), p.prompt.trim().to_string(), p.echo, false).await.ok_or_else(cancelled)?.0);
                    }
                    r = handle.authenticate_keyboard_interactive_respond(answers).await.map_err(|e| plain(&e))?;
                }
            }
        }
    }
    Err(tx("السيرفر رفض الدخول: تأكد من اسم المستخدم وكلمة السر أو المفتاح.").into())
}

/// Keys to try for this server.
async fn keys(h: &Host, ui: &Ui) -> Vec<PrivateKey> {
    let mut out = Vec::new();
    let chosen = vault::get().key(&h.key).cloned();
    if let Some(k) = chosen {
        if let Some(pem) = vault::unseal(&k.secret) {
            match russh::keys::decode_secret_key(&pem, None) {
                Ok(key) => out.push(key),
                Err(_) if is_encrypted(&pem) => {
                    for _ in 0..3 {
                        let title = tr!("المفتاح «{}»", k.label);
                        let Some((p, _)) = ask(ui, title, tx("كلمة سر المفتاح").into(), false, false).await else { break };
                        if let Ok(key) = russh::keys::decode_secret_key(&pem, Some(&p)) {
                            out.push(key);
                            break;
                        }
                    }
                }
                Err(_) => {}
            }
        }
        return out;
    }
    // like OpenSSH: the usual files, when they need no passphrase
    if let Some(home) = vault::home() {
        for name in ["id_ed25519", "id_ecdsa", "id_rsa"] {
            if let Ok(k) = russh::keys::load_secret_key(home.join(".ssh").join(name), None) {
                out.push(k);
            }
        }
    }
    out
}

pub fn is_encrypted(pem: &str) -> bool {
    russh::keys::PrivateKey::from_openssh(pem).map(|k| k.is_encrypted()).unwrap_or(pem.contains("ENCRYPTED"))
}

/// The other end of russh: decides whether the server is trusted.
pub struct Client {
    name: String,
    ui: Ui,
    remote: Remote,
}

impl client::Handler for Client {
    type Error = russh::Error;

    async fn check_server_key(&mut self, key: &PublicKeyOrCertificate) -> Result<bool, Self::Error> {
        let pk = match key {
            PublicKeyOrCertificate::PublicKey { key, .. } => key.clone(),
            PublicKeyOrCertificate::Certificate(c) => russh::keys::PublicKey::from(c.public_key().clone()),
        };
        let line = pk.to_openssh().unwrap_or_default();
        let line = line.split_whitespace().take(2).collect::<Vec<_>>().join(" ");
        let fingerprint = pk.fingerprint(HashAlg::Sha256).to_string();
        let known = vault::get().known(&self.name).cloned();
        if known.as_ref().is_some_and(|k| k.key == line) {
            return Ok(true);
        }
        let (reply, wait) = oneshot::channel();
        (self.ui)(Ev::HostKey {
            name: self.name.clone(),
            kind: pk.algorithm().to_string(),
            fingerprint: fingerprint.clone(),
            old: known.map(|k| k.fingerprint),
            reply,
        });
        let yes = wait.await.unwrap_or(false);
        if yes {
            let mut v = vault::get();
            v.trust(&self.name, &line, &fingerprint);
            vault::save(&v);
        }
        Ok(yes)
    }

    /// The server passes on a connection made to a port we asked it to forward (remote forwarding).
    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: russh::Channel<client::Msg>,
        _connected_address: &str,
        connected_port: u32,
        _originator_address: &str,
        _originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let target = self.remote.lock().unwrap().get(&connected_port).cloned();
        match target {
            Some((host, port)) => {
                reply.accept().await;
                tokio::spawn(async move {
                    if let Ok(mut sock) = tokio::net::TcpStream::connect((host.as_str(), port)).await {
                        let mut st = channel.into_stream();
                        let _ = tokio::io::copy_bidirectional(&mut sock, &mut st).await;
                    }
                });
            }
            None => reply.reject(russh::ChannelOpenFailure::AdministrativelyProhibited).await,
        }
        Ok(())
    }
}
