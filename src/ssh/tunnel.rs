//! Port forwarding over SSH, each rule on a connection of its own:
//! L — a port here reaches a place as seen from the server (a database behind it);
//! R — a port on the server reaches a place here (show the server a local app);
//! D — a SOCKS proxy here whose traffic leaves from the server.

use super::conn::{self, rt, Client, Ui};
use super::vault::{Forward, Host};
use crate::i18n::tx;
use russh::client::Handle;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;

#[derive(Clone, Debug, PartialEq)]
pub enum State {
    Starting,
    Running,
    Failed(String),
    Stopped,
}

pub struct Tunnel {
    pub rule: Forward,
    pub state: Mutex<State>,
    /// connections going through it right now
    pub open: AtomicU32,
    stop: Mutex<Option<oneshot::Sender<()>>>,
}

pub type Changed = Arc<dyn Fn() + Send + Sync>;

pub fn start(rule: Forward, host: Host, ui: Ui, changed: Changed) -> Arc<Tunnel> {
    let (tx, rx) = oneshot::channel();
    let t = Arc::new(Tunnel { rule, state: Mutex::new(State::Starting), open: AtomicU32::new(0), stop: Mutex::new(Some(tx)) });
    let t2 = t.clone();
    rt().spawn(async move {
        let r = run(&t2, &host, &ui, rx, &changed).await;
        *t2.state.lock().unwrap() = match r {
            Ok(()) => State::Stopped,
            Err(e) => State::Failed(e),
        };
        changed();
    });
    t
}

impl Tunnel {
    pub fn stop(&self) {
        if let Some(tx) = self.stop.lock().unwrap().take() {
            let _ = tx.send(());
        }
    }
    pub fn state(&self) -> State {
        self.state.lock().unwrap().clone()
    }
}

/// "L 127.0.0.1:8080 → db.internal:5432", for lists.
pub fn describe(r: &Forward) -> String {
    let bind = if r.bind.trim().is_empty() { "127.0.0.1" } else { r.bind.trim() };
    match r.kind.as_str() {
        // read left to right like the others, with the Arabic word kept whole
        "R" => format!("\u{2066}\u{2068}{}\u{2069}:{} → {}:{}\u{2069}", tx("السيرفر"), r.port, r.to_host, r.to_port),
        "D" => format!("SOCKS5 {bind}:{}", r.port),
        _ => format!("{bind}:{} → {}:{}", r.port, r.to_host, r.to_port),
    }
}

async fn run(t: &Arc<Tunnel>, host: &Host, ui: &Ui, mut stop: oneshot::Receiver<()>, changed: &Changed) -> Result<(), String> {
    let r = t.rule.clone();
    let bind = if r.bind.trim().is_empty() { "127.0.0.1".to_string() } else { r.bind.trim().to_string() };
    let (handle, remote) = conn::connect(host, ui, &|_| {}).await?;
    let handle = Arc::new(handle);
    let running = || {
        *t.state.lock().unwrap() = State::Running;
        changed();
    };
    let lost = || -> String { tx("انقطع الاتصال بالسيرفر.").into() };
    if r.kind == "R" {
        remote.lock().unwrap().insert(r.port as u32, (r.to_host.clone(), r.to_port));
        handle.tcpip_forward(bind.clone(), r.port as u32).await.map_err(|e| tr!("السيرفر ما قبل يفتح المنفذ {}: {}", r.port, e))?;
        running();
        loop {
            tokio::select! {
                _ = &mut stop => break,
                _ = tokio::time::sleep(Duration::from_secs(1)) => if handle.is_closed() { return Err(lost()) },
            }
        }
        let _ = handle.cancel_tcpip_forward(bind, r.port as u32).await;
    } else {
        let l = TcpListener::bind((bind.as_str(), r.port)).await.map_err(|e| tr!("ما قدرنا نفتح المنفذ {} هون: {}", r.port, e))?;
        running();
        loop {
            tokio::select! {
                _ = &mut stop => break,
                _ = tokio::time::sleep(Duration::from_secs(1)) => if handle.is_closed() { return Err(lost()) },
                a = l.accept() => {
                    let Ok((sock, peer)) = a else { continue };
                    let (h, t, r, changed) = (handle.clone(), t.clone(), r.clone(), changed.clone());
                    tokio::spawn(async move {
                        t.open.fetch_add(1, Relaxed);
                        changed();
                        let _ = if r.kind == "D" { socks(&h, sock, peer).await } else { pipe(&h, sock, peer, &r.to_host, r.to_port).await };
                        t.open.fetch_sub(1, Relaxed);
                        changed();
                    });
                }
            }
        }
    }
    let _ = handle.disconnect(russh::Disconnect::ByApplication, "", "en").await;
    Ok(())
}

async fn pipe(h: &Handle<Client>, mut sock: TcpStream, peer: SocketAddr, host: &str, port: u16) -> Result<(), String> {
    let ch = h.channel_open_direct_tcpip(host, port as u32, peer.ip().to_string(), peer.port() as u32).await.map_err(|e| e.to_string())?;
    let mut st = ch.into_stream();
    let _ = tokio::io::copy_bidirectional(&mut sock, &mut st).await;
    Ok(())
}

/// A SOCKS5 server without a password (RFC 1928), CONNECT only: browsers and
/// most tools can use it. It listens on 127.0.0.1 unless told otherwise.
async fn socks(h: &Handle<Client>, mut sock: TcpStream, peer: SocketAddr) -> Result<(), String> {
    let e = |e: std::io::Error| e.to_string();
    let mut head = [0u8; 2];
    sock.read_exact(&mut head).await.map_err(e)?;
    if head[0] != 5 {
        return Err("not SOCKS5".into());
    }
    let mut methods = vec![0u8; head[1] as usize];
    sock.read_exact(&mut methods).await.map_err(e)?;
    if !methods.contains(&0) {
        let _ = sock.write_all(&[5, 0xff]).await;
        return Err("no acceptable method".into());
    }
    sock.write_all(&[5, 0]).await.map_err(e)?;
    let mut req = [0u8; 4];
    sock.read_exact(&mut req).await.map_err(e)?;
    let reply = |code: u8| [5, code, 0, 1, 0, 0, 0, 0, 0, 0];
    if req[1] != 1 {
        let _ = sock.write_all(&reply(7)).await;
        return Err("only CONNECT".into());
    }
    let host = match req[3] {
        1 => {
            let mut a = [0u8; 4];
            sock.read_exact(&mut a).await.map_err(e)?;
            std::net::Ipv4Addr::from(a).to_string()
        }
        3 => {
            let mut n = [0u8; 1];
            sock.read_exact(&mut n).await.map_err(e)?;
            let mut name = vec![0u8; n[0] as usize];
            sock.read_exact(&mut name).await.map_err(e)?;
            String::from_utf8_lossy(&name).into_owned()
        }
        4 => {
            let mut a = [0u8; 16];
            sock.read_exact(&mut a).await.map_err(e)?;
            std::net::Ipv6Addr::from(a).to_string()
        }
        _ => {
            let _ = sock.write_all(&reply(8)).await;
            return Err("address type".into());
        }
    };
    let mut p = [0u8; 2];
    sock.read_exact(&mut p).await.map_err(e)?;
    let port = u16::from_be_bytes(p);
    match h.channel_open_direct_tcpip(host, port as u32, peer.ip().to_string(), peer.port() as u32).await {
        Ok(ch) => {
            sock.write_all(&reply(0)).await.map_err(e)?;
            let mut st = ch.into_stream();
            let _ = tokio::io::copy_bidirectional(&mut sock, &mut st).await;
            Ok(())
        }
        Err(err) => {
            let _ = sock.write_all(&reply(5)).await;
            Err(err.to_string())
        }
    }
}
