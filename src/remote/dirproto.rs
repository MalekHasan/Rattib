//! Directory protocol of a Rattib server (shared by the app and `rattib-server`).
//!
//! A Rattib server gives every computer a short 9-digit number and relays
//! traffic when the two computers can't reach each other directly. Clients
//! talk to its directory over iroh (ALPN `rattib/dir/1`), so the server is
//! authenticated by its key and the client by its device key.
//!
//! * host:   `REG` (then `ADDR` whenever its addresses change, and as a
//!   heartbeat) on one bidirectional stream that stays open while it's online;
//!   the server answers `REG_OK` with the number.
//! * viewer: `FIND` by number or by device key, answered with `FOUND` or `NOT_FOUND`.
//!
//! Messages use the framing of `proto` (`[u32 len][u8 type][payload]`).

#![allow(dead_code)] // the server uses the other half

use super::proto::{R, W};
use std::net::SocketAddr;

pub const ALPN: &[u8] = b"rattib/dir/1";
pub const VERSION: u16 = 1;

pub const REG: u8 = 0x50;
pub const REG_OK: u8 = 0x51;
pub const ADDR: u8 = 0x52;
pub const FIND: u8 = 0x53;
pub const FOUND: u8 = 0x54;
pub const NOT_FOUND: u8 = 0x55;
pub const DENIED: u8 = 0x56;

pub const DENY_TOKEN: u8 = 1;
pub const DENY_VERSION: u8 = 2;

/// Default ports of `rattib-server`.
pub const DIR_PORT: u16 = 21116;
pub const RELAY_PORT: u16 = 21117;

/// Where a computer can be reached: its home relay and direct addresses.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Addr {
    pub relay: Option<String>,
    pub ips: Vec<SocketAddr>,
}

impl Addr {
    pub fn put(&self, w: &mut W) {
        w.str(self.relay.as_deref().unwrap_or(""));
        let ips: Vec<&SocketAddr> = self.ips.iter().take(16).collect();
        w.u8(ips.len() as u8);
        for a in ips {
            w.str(&a.to_string());
        }
    }

    pub fn get(r: &mut R) -> Option<Addr> {
        let relay = r.str()?;
        let n = r.u8()?;
        let mut ips = Vec::new();
        for _ in 0..n {
            if let Ok(a) = r.str()?.parse() {
                ips.push(a);
            }
        }
        Some(Addr { relay: (!relay.is_empty()).then_some(relay), ips })
    }
}

pub fn reg(token: &str, addr: &Addr) -> Vec<u8> {
    let mut w = W::msg(REG);
    w.u16(VERSION).str(token);
    addr.put(&mut w);
    w.done()
}

pub fn addr_msg(addr: &Addr) -> Vec<u8> {
    let mut w = W::msg(ADDR);
    addr.put(&mut w);
    w.done()
}

pub fn reg_ok(id: u32) -> Vec<u8> {
    let mut w = W::msg(REG_OK);
    w.u32(id);
    w.done()
}

pub fn denied(why: u8) -> Vec<u8> {
    let mut w = W::msg(DENIED);
    w.u8(why);
    w.done()
}

// ------------------------------------------------------------------ SSH vaults
// Sync of the SSH section between one person's computers: the server keeps one
// opaque blob per account id, encrypted end to end by the computers; it never sees
// inside, and cannot tell whose it is beyond the token holder.

pub const VAULT_GET: u8 = 0x57;
pub const VAULT_PUT: u8 = 0x58;
/// version u64, blob (empty after a PUT)
pub const VAULT: u8 = 0x59;
/// nothing kept for this account yet
pub const VAULT_NONE: u8 = 0x5a;
/// a PUT based on an older version: the current version, u64
pub const VAULT_STALE: u8 = 0x5b;
pub const VAULT_MAX: usize = 4 << 20;

pub fn vault_get(token: &str, account: &[u8; 32]) -> Vec<u8> {
    let mut w = W::msg(VAULT_GET);
    w.u16(VERSION).str(token).bytes(account);
    w.done()
}

/// `expect`: the version this blob was made from (0 = none yet).
pub fn vault_put(token: &str, account: &[u8; 32], expect: u64, blob: &[u8]) -> Vec<u8> {
    let mut w = W::msg(VAULT_PUT);
    w.u16(VERSION).str(token).bytes(account).u64(expect).bytes(blob);
    w.done()
}

pub struct VaultReq {
    pub version: u16,
    pub token: String,
    pub account: [u8; 32],
    /// (expected version, blob) for a PUT
    pub put: Option<(u64, Vec<u8>)>,
}

pub fn parse_vault_req(kind: u8, p: &[u8]) -> Option<VaultReq> {
    let mut r = R::new(p);
    let version = r.u16()?;
    let token = r.str()?;
    let account: [u8; 32] = r.bytes()?.try_into().ok()?;
    let put = if kind == VAULT_PUT { Some((r.u64()?, r.bytes()?.to_vec())) } else { None };
    Some(VaultReq { version, token, account, put })
}

pub fn vault(version: u64, blob: &[u8]) -> Vec<u8> {
    let mut w = W::msg(VAULT);
    w.u64(version).bytes(blob);
    w.done()
}

pub fn vault_none() -> Vec<u8> {
    W::msg(VAULT_NONE).done()
}

pub fn vault_stale(version: u64) -> Vec<u8> {
    let mut w = W::msg(VAULT_STALE);
    w.u64(version);
    w.done()
}

pub fn not_found() -> Vec<u8> {
    W::msg(NOT_FOUND).done()
}

pub enum Query {
    Short(u32),
    Key([u8; 32]),
}

pub fn find(token: &str, q: &Query) -> Vec<u8> {
    let mut w = W::msg(FIND);
    w.u16(VERSION).str(token);
    match q {
        Query::Short(n) => {
            w.u8(0).u32(*n);
        }
        Query::Key(k) => {
            w.u8(1);
            w.0.extend_from_slice(k);
        }
    }
    w.done()
}

pub fn parse_find(p: &[u8]) -> Option<(u16, String, Query)> {
    let mut r = R::new(p);
    let (ver, token) = (r.u16()?, r.str()?);
    let q = match r.u8()? {
        0 => Query::Short(r.u32()?),
        _ => Query::Key(r.rest().get(..32)?.try_into().ok()?),
    };
    Some((ver, token, q))
}

pub fn found(key: &[u8; 32], short: u32, online: bool, addr: &Addr) -> Vec<u8> {
    let mut w = W::msg(FOUND);
    w.0.extend_from_slice(key);
    w.u32(short).u8(online as u8);
    addr.put(&mut w);
    w.done()
}

pub struct Found {
    pub key: [u8; 32],
    pub short: u32,
    pub online: bool,
    pub addr: Addr,
}

pub fn parse_found(p: &[u8]) -> Option<Found> {
    let key: [u8; 32] = p.get(..32)?.try_into().ok()?;
    let mut r = R::new(&p[32..]);
    let short = r.u32()?;
    let online = r.u8()? != 0;
    let addr = Addr::get(&mut r)?;
    Some(Found { key, short, online, addr })
}

/// "482 913 557"
pub fn pretty_short(n: u32) -> String {
    let s = format!("{n:09}");
    format!("{} {} {}", &s[..3], &s[3..6], &s[6..])
}

/// Nine digits, spaces and dashes allowed in between.
pub fn parse_short(s: &str) -> Option<u32> {
    let s = s.trim();
    if s.is_empty() || !s.chars().all(|c| c.is_ascii_digit() || c == ' ' || c == '-') {
        return None;
    }
    let d: String = s.chars().filter(|c| c.is_ascii_digit()).collect();
    (d.len() == 9 && !d.starts_with('0')).then(|| d.parse().ok()).flatten()
}

/// Everything a client needs to use a Rattib server, as one line of text:
/// `rattib://HOST:PORT?id=SERVER_KEY&relay=RELAY_URL&token=TOKEN[&quic=PORT]`
#[derive(Clone, Debug, PartialEq)]
pub struct ServerCode {
    pub host: String,
    pub port: u16,
    /// the directory's iroh key (base32)
    pub id: String,
    pub relay: String,
    pub token: String,
    /// QUIC address discovery port of the relay (only with HTTPS)
    pub quic: Option<u16>,
}

impl ServerCode {
    pub fn parse(text: &str) -> Option<ServerCode> {
        let start = text.find("rattib://")?;
        let s = &text[start + 9..];
        let s = s.split(|c: char| c.is_whitespace() || c == '"' || c == '<' || c == '>').next()?;
        let (hostport, query) = s.split_once('?')?;
        let (host, port) = split_host_port(hostport)?;
        let mut code = ServerCode { host, port, id: String::new(), relay: String::new(), token: String::new(), quic: None };
        for kv in query.split('&') {
            let (k, v) = kv.split_once('=')?;
            match k {
                "id" => code.id = v.to_ascii_lowercase(),
                "relay" => code.relay = v.to_string(),
                "token" => code.token = v.to_string(),
                "quic" => code.quic = v.parse().ok(),
                _ => {}
            }
        }
        let relay_ok = code.relay.starts_with("http://") || code.relay.starts_with("https://");
        (code.id.len() == 52 && relay_ok && !code.token.is_empty() && !code.host.is_empty()).then_some(code)
    }

    /// The text with the server code taken out (so its digits aren't read as an ID or password).
    pub fn strip(text: &str) -> String {
        match text.find("rattib://") {
            None => text.to_string(),
            Some(i) => {
                let rest = &text[i..];
                let end = rest.find(|c: char| c.is_whitespace()).unwrap_or(rest.len());
                format!("{}{}", &text[..i], Self::strip(&rest[end..]))
            }
        }
    }
}

impl std::fmt::Display for ServerCode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let host = if self.host.contains(':') { format!("[{}]", self.host) } else { self.host.clone() };
        write!(f, "rattib://{}:{}?id={}&relay={}&token={}", host, self.port, self.id, self.relay, self.token)?;
        if let Some(q) = self.quic {
            write!(f, "&quic={q}")?;
        }
        Ok(())
    }
}

fn split_host_port(s: &str) -> Option<(String, u16)> {
    if let Some(rest) = s.strip_prefix('[') {
        let (h, p) = rest.split_once("]:")?;
        return Some((h.to_string(), p.parse().ok()?));
    }
    match s.rsplit_once(':') {
        Some((h, p)) => Some((h.to_string(), p.parse().ok()?)),
        None => Some((s.to_string(), DIR_PORT)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_roundtrip() {
        let c = ServerCode {
            host: "203.0.113.7".into(),
            port: 21116,
            id: "a".repeat(52),
            relay: "http://203.0.113.7:21117".into(),
            token: "k3jd8s2l".into(),
            quic: None,
        };
        let s = c.to_string();
        assert_eq!(ServerCode::parse(&s), Some(c.clone()));
        let msg = format!("رتّب — رقم جهازي: 482 913 557\nكلمة السر: 123 456\nالسيرفر: {s}\n");
        assert_eq!(ServerCode::parse(&msg), Some(c));
        let stripped = ServerCode::strip(&msg);
        assert!(!stripped.contains("rattib://") && stripped.contains("123 456"), "{stripped}");
        let v6 = ServerCode::parse("rattib://[2001:db8::1]:9000?id=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb&relay=https://r.example.com&token=t&quic=7842").unwrap();
        assert_eq!((v6.host.as_str(), v6.port, v6.quic), ("2001:db8::1", 9000, Some(7842)));
        assert!(v6.to_string().starts_with("rattib://[2001:db8::1]:9000?"));
        assert!(ServerCode::parse("rattib://host:1?id=short&relay=http://x&token=t").is_none());
    }

    #[test]
    fn short_ids() {
        assert_eq!(pretty_short(482913557), "482 913 557");
        assert_eq!(parse_short("482 913 557"), Some(482913557));
        assert_eq!(parse_short("482-913-557"), Some(482913557));
        assert_eq!(parse_short("082913557"), None);
        assert_eq!(parse_short("48291355"), None);
        assert_eq!(parse_short("abcd 482913557"), None);
    }

    #[test]
    fn messages() {
        let a = Addr { relay: Some("http://r:1".into()), ips: vec!["10.0.0.2:5000".parse().unwrap(), "[::1]:7".parse().unwrap()] };
        let m = reg("tok", &a);
        let mut r = R::new(&m[5..]);
        assert_eq!((r.u16(), r.str().as_deref()), (Some(VERSION), Some("tok")));
        assert_eq!(Addr::get(&mut r), Some(a.clone()));
        let k = [7u8; 32];
        let f = found(&k, 123456789, true, &a);
        let got = parse_found(&f[5..]).unwrap();
        assert_eq!((got.key, got.short, got.online, got.addr), (k, 123456789, true, a));
        let (v, t, q) = parse_find(&find("tok", &Query::Key(k))[5..]).unwrap();
        assert!(v == VERSION && t == "tok" && matches!(q, Query::Key(x) if x == k));
    }
}
