//! rattib-server — your own server for Rattib remote control.
//!
//! * a relay (iroh-relay) for when two computers can't reach each other
//!   directly; it only ever sees end-to-end encrypted traffic, and only
//!   clients that know the server's token may use it;
//! * a directory that gives every computer a short 9-digit number and tells
//!   viewers where that computer can be reached.
//!
//! Run it on any machine with a public address, then paste the printed
//! server code into Rattib on every computer.

#![allow(dead_code)]

#[path = "../../src/remote/proto.rs"]
mod proto;
#[path = "../../src/remote/dirproto.rs"]
mod dirproto;

use dirproto::{Addr, Query, ServerCode};
use iroh::endpoint::{presets, Connection};
use iroh::{Endpoint, RelayMap, RelayMode, SecretKey};
use iroh_relay::server::{
    Access, AccessControl, AcmeConfig, CertConfig, ClientRequest, QuicConfig, RelayConfig, Server, ServerConfig, TlsConfig,
};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const USAGE: &str = "\
rattib-server — your own server for Rattib remote control

USAGE:
  rattib-server --public <IP or host name> [options]
  rattib-server --domain <host name> --email <address> [options]

  --public <host>      address computers use to reach this server
  --domain <host>      serve the relay over HTTPS with a free Let's Encrypt
                       certificate for <host> (needs TCP 443 and UDP 7842 open)
  --email <address>    contact address for Let's Encrypt (with --domain)
  --dir-port <port>    UDP port of the directory      (default 21116)
  --relay-port <port>  TCP port of the relay (HTTP)   (default 21117)
  --data <folder>      where keys and numbers are kept (default ./rattib-data)
  --new-token          make a new token: old server codes stop working

Open these ports in the firewall: UDP <dir-port> and TCP <relay-port>
(with --domain also TCP 443 and UDP 7842).
Environment variables RATTIB_PUBLIC, RATTIB_DOMAIN, RATTIB_EMAIL and
RATTIB_DATA work too (handy with Docker).
";

struct Opts {
    public: Option<String>,
    domain: Option<String>,
    email: Option<String>,
    dir_port: u16,
    relay_port: u16,
    data: PathBuf,
    new_token: bool,
    staging: bool,
}

fn opts() -> Result<Opts, String> {
    let env = |k: &str| std::env::var(k).ok().filter(|v| !v.trim().is_empty());
    let mut o = Opts {
        public: env("RATTIB_PUBLIC"),
        domain: env("RATTIB_DOMAIN"),
        email: env("RATTIB_EMAIL"),
        dir_port: dirproto::DIR_PORT,
        relay_port: dirproto::RELAY_PORT,
        data: env("RATTIB_DATA").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("rattib-data")),
        new_token: false,
        staging: env("RATTIB_ACME_STAGING").is_some(),
    };
    let mut args = std::env::args().skip(1);
    while let Some(a) = args.next() {
        let mut val = || args.next().ok_or_else(|| format!("{a} needs a value"));
        match a.as_str() {
            "--public" => o.public = Some(val()?),
            "--domain" => o.domain = Some(val()?),
            "--email" => o.email = Some(val()?),
            "--dir-port" => o.dir_port = val()?.parse().map_err(|_| "bad --dir-port")?,
            "--relay-port" => o.relay_port = val()?.parse().map_err(|_| "bad --relay-port")?,
            "--data" => o.data = PathBuf::from(val()?),
            "--new-token" => o.new_token = true,
            "--staging" => o.staging = true,
            "-h" | "--help" => return Err(String::new()),
            _ => return Err(format!("unknown option {a}")),
        }
    }
    if o.public.is_none() && o.domain.is_none() {
        return Err("tell me how computers reach this server: --public <IP or host> or --domain <host>".into());
    }
    if o.domain.is_some() && o.email.is_none() {
        return Err("--domain needs --email (Let's Encrypt asks for a contact address)".into());
    }
    Ok(o)
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

fn log(msg: impl AsRef<str>) {
    let t = now();
    let (h, m, s) = ((t / 3600) % 24, (t / 60) % 60, t % 60);
    eprintln!("[{h:02}:{m:02}:{s:02} UTC] {}", msg.as_ref());
}

fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    (s.len() % 2 == 0).then(|| (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).ok()).collect()).flatten()
}

fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    std::fs::write(&tmp, data)?;
    std::fs::rename(tmp, path)
}

fn load_key(path: &Path) -> SecretKey {
    if let Ok(b) = std::fs::read(path) {
        if let Ok(a) = <[u8; 32]>::try_from(b.as_slice()) {
            return SecretKey::from_bytes(&a);
        }
    }
    let k = SecretKey::generate();
    if let Err(e) = write_atomic(path, &k.to_bytes()) {
        log(format!("can't save {}: {e}", path.display()));
    }
    k
}

fn load_token(path: &Path, fresh: bool) -> String {
    if !fresh {
        if let Ok(t) = std::fs::read_to_string(path) {
            let t = t.trim().to_string();
            if t.len() >= 16 {
                return t;
            }
        }
    }
    let t = proto::base32(&SecretKey::generate().to_bytes()[..15]);
    if let Err(e) = write_atomic(path, t.as_bytes()) {
        log(format!("can't save {}: {e}", path.display()));
    }
    t
}

// ------------------------------------------------------------------ relay access

#[derive(Debug)]
struct TokenAccess(String);

impl AccessControl for TokenAccess {
    async fn on_connect(&self, req: &ClientRequest) -> Access {
        if req.auth_token().is_some_and(|t| ct_eq(&t, &self.0)) {
            Access::Allow
        } else {
            Access::Deny { reason: Some("this relay is private".into()) }
        }
    }
}

// ------------------------------------------------------------------ directory

/// The short number of a device key: stable, so a computer keeps its number
/// even if the server's list is lost. `n` only moves on after a collision.
fn short_id(key: &[u8; 32], n: u32) -> u32 {
    let mut h = blake3::Hasher::new();
    h.update(b"rattib short id v1");
    h.update(key);
    h.update(&n.to_le_bytes());
    let v = u64::from_le_bytes(h.finalize().as_bytes()[..8].try_into().unwrap());
    100_000_000 + (v % 900_000_000) as u32
}

#[derive(Default)]
struct DbIn {
    by_key: HashMap<[u8; 32], u32>,
    by_id: HashMap<u32, [u8; 32]>,
    /// number -> where it is now, and which registration put it there
    online: HashMap<u32, (Addr, u64)>,
    gen: u64,
}

struct Db {
    inner: Mutex<DbIn>,
    path: PathBuf,
}

impl Db {
    fn load(path: PathBuf) -> Db {
        let mut d = DbIn::default();
        if let Ok(s) = std::fs::read_to_string(&path) {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&s) {
                if let Some(m) = v["ids"].as_object() {
                    for (k, id) in m {
                        let (Some(k), Some(id)) = (unhex(k).and_then(|b| <[u8; 32]>::try_from(b).ok()), id.as_u64()) else { continue };
                        d.by_key.insert(k, id as u32);
                        d.by_id.insert(id as u32, k);
                    }
                }
            }
        }
        Db { inner: Mutex::new(d), path }
    }

    fn save(&self, d: &DbIn) {
        let ids: serde_json::Map<String, serde_json::Value> = d.by_key.iter().map(|(k, id)| (hex(k), (*id).into())).collect();
        let v = serde_json::json!({ "version": 1, "ids": ids });
        if let Err(e) = write_atomic(&self.path, v.to_string().as_bytes()) {
            log(format!("can't save {}: {e}", self.path.display()));
        }
    }

    /// Mark a computer online; returns its number and this registration's tag.
    fn online(&self, key: [u8; 32], addr: Addr) -> (u32, u64) {
        let mut d = self.inner.lock().unwrap();
        let id = match d.by_key.get(&key) {
            Some(id) => *id,
            None => {
                let id = (0..).map(|n| short_id(&key, n)).find(|id| !d.by_id.contains_key(id)).unwrap();
                d.by_key.insert(key, id);
                d.by_id.insert(id, key);
                self.save(&d);
                id
            }
        };
        d.gen += 1;
        let gen = d.gen;
        d.online.insert(id, (addr, gen));
        (id, gen)
    }

    fn update(&self, id: u32, gen: u64, addr: Addr) {
        let mut d = self.inner.lock().unwrap();
        if let Some(e) = d.online.get_mut(&id).filter(|e| e.1 == gen) {
            e.0 = addr;
        }
    }

    fn offline(&self, id: u32, gen: u64) -> bool {
        let mut d = self.inner.lock().unwrap();
        if d.online.get(&id).is_some_and(|e| e.1 == gen) {
            d.online.remove(&id);
            return true;
        }
        false
    }

    fn find(&self, q: &Query) -> Option<([u8; 32], u32, Option<Addr>)> {
        let d = self.inner.lock().unwrap();
        let (key, id) = match q {
            Query::Short(id) => (*d.by_id.get(id)?, *id),
            Query::Key(k) => (*k, *d.by_key.get(k)?),
        };
        Some((key, id, d.online.get(&id).map(|e| e.0.clone())))
    }

    fn counts(&self) -> (usize, usize) {
        let d = self.inner.lock().unwrap();
        (d.by_key.len(), d.online.len())
    }
}

async fn reply(conn: &Connection, mut send: iroh::endpoint::SendStream, msg: Vec<u8>) {
    let _ = send.write_all(&msg).await;
    let _ = send.finish();
    // let the client read it and hang up
    let _ = tokio::time::timeout(Duration::from_secs(10), conn.closed()).await;
}

async fn handle(conn: Connection, db: Arc<Db>, token: Arc<String>) {
    let Ok(Ok((send, mut recv))) = tokio::time::timeout(Duration::from_secs(10), conn.accept_bi()).await else {
        return;
    };
    let Ok(Some((kind, p))) = tokio::time::timeout(Duration::from_secs(10), proto::read(&mut recv)).await else {
        return;
    };
    let key = *conn.remote_id().as_bytes();
    match kind {
        dirproto::REG => {
            let mut r = proto::R::new(&p);
            let (ver, tok, addr) = (r.u16(), r.str().unwrap_or_default(), Addr::get(&mut r));
            if ver != Some(dirproto::VERSION) {
                return reply(&conn, send, dirproto::denied(dirproto::DENY_VERSION)).await;
            }
            if !ct_eq(&tok, &token) {
                tokio::time::sleep(Duration::from_secs(1)).await;
                return reply(&conn, send, dirproto::denied(dirproto::DENY_TOKEN)).await;
            }
            let (id, gen) = db.online(key, addr.unwrap_or_default());
            let mut send = send;
            if send.write_all(&dirproto::reg_ok(id)).await.is_err() {
                db.offline(id, gen);
                return;
            }
            let (all, on) = db.counts();
            log(format!("{} online ({} of {} computers online)", dirproto::pretty_short(id), on, all));
            // stays open while the computer is online; ADDR doubles as a heartbeat
            loop {
                match tokio::time::timeout(Duration::from_secs(70), proto::read(&mut recv)).await {
                    Ok(Some((dirproto::ADDR, p))) => {
                        if let Some(a) = Addr::get(&mut proto::R::new(&p)) {
                            db.update(id, gen, a);
                        }
                    }
                    Ok(Some(_)) => {}
                    _ => break,
                }
            }
            if db.offline(id, gen) {
                log(format!("{} offline", dirproto::pretty_short(id)));
            }
            conn.close(0u32.into(), b"bye");
        }
        dirproto::FIND => {
            let Some((ver, tok, q)) = dirproto::parse_find(&p) else { return };
            if ver != dirproto::VERSION {
                return reply(&conn, send, dirproto::denied(dirproto::DENY_VERSION)).await;
            }
            if !ct_eq(&tok, &token) {
                tokio::time::sleep(Duration::from_secs(1)).await;
                return reply(&conn, send, dirproto::denied(dirproto::DENY_TOKEN)).await;
            }
            // numbers are short: don't let anyone walk through them quickly
            tokio::time::sleep(Duration::from_millis(250)).await;
            let msg = match db.find(&q) {
                Some((k, id, addr)) => dirproto::found(&k, id, addr.is_some(), &addr.unwrap_or_default()),
                None => dirproto::not_found(),
            };
            reply(&conn, send, msg).await;
        }
        dirproto::VAULT_GET | dirproto::VAULT_PUT => {
            let Some(q) = dirproto::parse_vault_req(kind, &p) else { return };
            if q.version != dirproto::VERSION {
                return reply(&conn, send, dirproto::denied(dirproto::DENY_VERSION)).await;
            }
            if !ct_eq(&q.token, &token) {
                tokio::time::sleep(Duration::from_secs(1)).await;
                return reply(&conn, send, dirproto::denied(dirproto::DENY_TOKEN)).await;
            }
            let msg = vaults(&db.path, &q);
            reply(&conn, send, msg).await;
        }
        _ => {}
    }
}

/// One encrypted blob per account, with a version number so that two computers
/// saving at once cannot overwrite each other unseen.
fn vaults(db: &Path, q: &dirproto::VaultReq) -> Vec<u8> {
    static LOCK: Mutex<()> = Mutex::new(());
    let _g = LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = db.parent().unwrap_or(Path::new(".")).join("vaults");
    let file = dir.join(hex(&q.account));
    let current = std::fs::read(&file).ok().filter(|b| b.len() >= 8).map(|b| (u64::from_le_bytes(b[..8].try_into().unwrap()), b[8..].to_vec()));
    let have = current.as_ref().map(|c| c.0).unwrap_or(0);
    match &q.put {
        None => match current {
            Some((v, blob)) => dirproto::vault(v, &blob),
            None => dirproto::vault_none(),
        },
        Some((expect, blob)) => {
            if *expect != have {
                return dirproto::vault_stale(have);
            }
            if blob.len() > dirproto::VAULT_MAX {
                return dirproto::denied(dirproto::DENY_VERSION);
            }
            let mut data = (have + 1).to_le_bytes().to_vec();
            data.extend_from_slice(blob);
            let _ = std::fs::create_dir_all(&dir);
            match write_atomic(&file, &data) {
                Ok(()) => {
                    log(format!("vault {}… saved (version {}, {} bytes)", &hex(&q.account)[..8], have + 1, blob.len()));
                    dirproto::vault(have + 1, &[])
                }
                Err(_) => dirproto::vault_stale(have),
            }
        }
    }
}

// ------------------------------------------------------------------ main

#[tokio::main]
async fn main() {
    let o = match opts() {
        Ok(o) => o,
        Err(e) => {
            if !e.is_empty() {
                eprintln!("error: {e}\n");
            }
            eprint!("{USAGE}");
            std::process::exit(if e.is_empty() { 0 } else { 2 });
        }
    };
    if let Err(e) = std::fs::create_dir_all(&o.data) {
        eprintln!("error: can't create {}: {e}", o.data.display());
        std::process::exit(1);
    }
    let key = load_key(&o.data.join("server.key"));
    let token = load_token(&o.data.join("token.txt"), o.new_token);

    // ---- relay
    let mut relay = RelayConfig::new(SocketAddr::from(([0, 0, 0, 0], o.relay_port)));
    relay.access = Arc::new(TokenAccess(token.clone()));
    let mut cfg = ServerConfig::default();
    let (relay_url, quic_port) = match &o.domain {
        Some(domain) => {
            let acme = AcmeConfig::letsencrypt(!o.staging)
                .domains(vec![domain.clone()])
                .contact(vec![format!("mailto:{}", o.email.clone().unwrap_or_default())])
                .cache_path(o.data.join("acme"));
            let builder = match rustls::ServerConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
                .with_safe_default_protocol_versions()
            {
                Ok(b) => b.with_no_client_auth(),
                Err(e) => {
                    eprintln!("error: TLS: {e}");
                    std::process::exit(1);
                }
            };
            relay.tls = Some(TlsConfig::new(
                SocketAddr::from(([0, 0, 0, 0], 443)),
                CertConfig::LetsEncrypt { acme_config: acme, server_config_builder: builder },
            ));
            cfg.quic = Some(QuicConfig::new(SocketAddr::from(([0, 0, 0, 0], 7842))));
            (format!("https://{domain}"), Some(7842u16))
        }
        None => (format!("http://{}:{}", host_for_url(o.public.as_deref().unwrap_or_default()), o.relay_port), None),
    };
    cfg.relay = Some(relay);
    let mut relay_server = match Server::spawn(cfg).await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("error: can't start the relay: {e}");
            std::process::exit(1);
        }
    };

    // ---- directory
    let url = match relay_url.parse::<iroh::RelayUrl>() {
        Ok(u) => u,
        Err(e) => {
            eprintln!("error: bad relay address {relay_url}: {e}");
            std::process::exit(1);
        }
    };
    let rc = iroh::RelayConfig::new(url, quic_port.map(iroh_relay::RelayQuicConfig::new)).with_auth_token(token.clone());
    let ep = match Endpoint::builder(presets::Minimal)
        .secret_key(key)
        .alpns(vec![dirproto::ALPN.to_vec()])
        .relay_mode(RelayMode::Custom(RelayMap::from(rc)))
        .bind_addr(SocketAddr::from(([0, 0, 0, 0], o.dir_port)))
    {
        Ok(b) => match b.bind().await {
            Ok(ep) => ep,
            Err(e) => {
                eprintln!("error: can't open UDP port {}: {e}", o.dir_port);
                std::process::exit(1);
            }
        },
        Err(e) => {
            eprintln!("error: {e}");
            std::process::exit(1);
        }
    };

    let host = o.domain.clone().or(o.public.clone()).unwrap_or_default();
    let code = ServerCode {
        host,
        port: o.dir_port,
        id: proto::base32(ep.id().as_bytes()),
        relay: relay_url.clone(),
        token: token.clone(),
        quic: quic_port,
    };
    let _ = std::fs::write(o.data.join("server-code.txt"), format!("{code}\n"));
    let db = Arc::new(Db::load(o.data.join("ids.json")));
    let (all, _) = db.counts();
    println!();
    println!("  Rattib server is running ({all} computers known).");
    println!("  Relay: {relay_url}   Directory: UDP {}", o.dir_port);
    println!();
    println!("  Server code — paste it in Rattib on every computer");
    println!("  (Remote control → Settings → Your own server):");
    println!();
    println!("  {code}");
    println!();
    println!("  (also saved in {})", o.data.join("server-code.txt").display());
    println!();

    let token = Arc::new(token);
    let accept = {
        let ep = ep.clone();
        tokio::spawn(async move {
            while let Some(inc) = ep.accept().await {
                let (db, token) = (db.clone(), token.clone());
                tokio::spawn(async move {
                    if let Ok(conn) = inc.await {
                        handle(conn, db, token).await;
                    }
                });
            }
        })
    };
    tokio::select! {
        _ = tokio::signal::ctrl_c() => log("stopping"),
        r = relay_server.join() => log(format!("relay stopped: {r:?}")),
        _ = accept => log("directory stopped"),
    }
    ep.close().await;
    let _ = relay_server.shutdown().await;
}

fn host_for_url(h: &str) -> String {
    if h.contains(':') && !h.starts_with('[') {
        format!("[{h}]")
    } else {
        h.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn numbers_are_stable_and_unique() {
        let k = [9u8; 32];
        assert_eq!(short_id(&k, 0), short_id(&k, 0));
        assert_ne!(short_id(&k, 0), short_id(&k, 1));
        let id = short_id(&k, 0);
        assert!((100_000_000..1_000_000_000).contains(&id));
        let dir = std::env::temp_dir().join(format!("rattib-srv-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let db = Db::load(dir.join("ids.json"));
        let (a, g) = db.online(k, Addr::default());
        assert_eq!(a, id);
        assert!(db.offline(a, g));
        // after a restart the number comes back from the file
        let db = Db::load(dir.join("ids.json"));
        assert!(matches!(db.find(&Query::Short(id)), Some((kk, i, None)) if kk == k && i == id));
        let _ = std::fs::remove_dir_all(dir);
    }
}
