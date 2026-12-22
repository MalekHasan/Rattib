//! What the SSH section remembers: servers (hosts) in groups, keys, snippets,
//! port-forwarding rules, and the fingerprints of servers already trusted.
//!
//! Kept in ssh.json in Rattib's own folder, readable by this account only.
//! Passwords and private keys inside it are sealed on top of that: with the
//! Windows account's data protection (DPAPI) on Windows; elsewhere the private file
//! is the protection, as with ~/.ssh. Every item carries an id, the time it last
//! changed and a "deleted" mark instead of vanishing, so copies on several
//! computers can be merged (sync.rs).

use serde::{Deserialize, Serialize};
use std::sync::{Mutex, MutexGuard, OnceLock};

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Host {
    pub id: String,
    pub label: String,
    pub addr: String,
    pub port: u16,
    pub user: String,
    pub group: String,
    pub tags: Vec<String>,
    /// id of a key in the keychain ("" = none: ~/.ssh keys, then password)
    pub key: String,
    /// sealed password ("" = ask)
    pub secret: String,
    /// a snippet to run once connected
    pub startup: String,
    pub updated: i64,
    pub deleted: bool,
}

impl Host {
    pub fn title(&self) -> String {
        if self.label.trim().is_empty() {
            self.addr.clone()
        } else {
            self.label.clone()
        }
    }
    pub fn target(&self) -> String {
        let port = if self.port == 22 || self.port == 0 { String::new() } else { format!(":{}", self.port) };
        if self.user.is_empty() {
            format!("{}{port}", self.addr)
        } else {
            format!("{}@{}{port}", self.user, self.addr)
        }
    }
    /// Known-hosts entry name, as OpenSSH writes it.
    pub fn known_name(&self) -> String {
        if self.port == 22 || self.port == 0 {
            self.addr.to_lowercase()
        } else {
            format!("[{}]:{}", self.addr.to_lowercase(), self.port)
        }
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Key {
    pub id: String,
    pub label: String,
    /// "ssh-ed25519 AAAA… comment"
    pub public: String,
    /// sealed OpenSSH private key (itself maybe passphrase-protected)
    pub secret: String,
    pub updated: i64,
    pub deleted: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Snippet {
    pub id: String,
    pub label: String,
    pub script: String,
    pub updated: i64,
    pub deleted: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Forward {
    pub id: String,
    pub label: String,
    /// the host whose connection carries it
    pub host: String,
    /// "L": a port here reaches a place there; "R": a port there reaches a place
    /// here; "D": a SOCKS proxy here that goes out from there
    pub kind: String,
    pub bind: String,
    pub port: u16,
    pub to_host: String,
    pub to_port: u16,
    pub updated: i64,
    pub deleted: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Known {
    /// "host" or "[host]:port"
    pub name: String,
    /// "ssh-ed25519 AAAA…"
    pub key: String,
    pub fingerprint: String,
    pub added: i64,
    pub updated: i64,
    pub deleted: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Vault {
    pub hosts: Vec<Host>,
    pub keys: Vec<Key>,
    pub snippets: Vec<Snippet>,
    pub forwards: Vec<Forward>,
    pub known: Vec<Known>,
    /// encrypted sync with the user's own Rattib server (sync.rs)
    pub sync: serde_json::Value,
}

fn path() -> std::path::PathBuf {
    crate::platform::data_dir().join("ssh.json")
}

static VAULT: OnceLock<Mutex<Vault>> = OnceLock::new();

pub fn get() -> MutexGuard<'static, Vault> {
    VAULT
        .get_or_init(|| {
            let v = std::fs::read_to_string(path()).ok().and_then(|s| serde_json::from_str::<Vault>(&s).ok()).unwrap_or_default();
            Mutex::new(v)
        })
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

pub fn save(v: &Vault) {
    if let Ok(s) = serde_json::to_string_pretty(v) {
        let _ = crate::platform::write_private(&path(), s.as_bytes());
    }
}

pub fn now() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_millis() as i64).unwrap_or(0)
}

pub fn new_id() -> String {
    use ring::rand::SecureRandom;
    let mut b = [0u8; 8];
    let _ = ring::rand::SystemRandom::new().fill(&mut b);
    b.iter().map(|x| format!("{x:02x}")).collect()
}

impl Vault {
    pub fn host(&self, id: &str) -> Option<&Host> {
        self.hosts.iter().find(|h| h.id == id && !h.deleted)
    }
    pub fn key(&self, id: &str) -> Option<&Key> {
        self.keys.iter().find(|k| k.id == id && !k.deleted)
    }
    pub fn known(&self, name: &str) -> Option<&Known> {
        self.known.iter().find(|k| k.name == name && !k.deleted)
    }
    /// Is this server (address, port and user) saved already?
    pub fn has_server(&self, h: &Host) -> bool {
        self.hosts.iter().any(|x| !x.deleted && x.addr.eq_ignore_ascii_case(&h.addr) && x.user == h.user && x.port == h.port)
    }

    /// Adds or replaces (by id); a new item gets an id.
    pub fn put_host(&mut self, mut h: Host) -> String {
        if h.id.is_empty() {
            h.id = new_id();
        }
        h.updated = now();
        let id = h.id.clone();
        match self.hosts.iter_mut().find(|x| x.id == id) {
            Some(x) => *x = h,
            None => self.hosts.push(h),
        }
        id
    }
    pub fn put_key(&mut self, mut k: Key) -> String {
        if k.id.is_empty() {
            k.id = new_id();
        }
        k.updated = now();
        let id = k.id.clone();
        match self.keys.iter_mut().find(|x| x.id == id) {
            Some(x) => *x = k,
            None => self.keys.push(k),
        }
        id
    }
    pub fn put_snippet(&mut self, mut s: Snippet) -> String {
        if s.id.is_empty() {
            s.id = new_id();
        }
        s.updated = now();
        let id = s.id.clone();
        match self.snippets.iter_mut().find(|x| x.id == id) {
            Some(x) => *x = s,
            None => self.snippets.push(s),
        }
        id
    }
    pub fn put_forward(&mut self, mut f: Forward) -> String {
        if f.id.is_empty() {
            f.id = new_id();
        }
        f.updated = now();
        let id = f.id.clone();
        match self.forwards.iter_mut().find(|x| x.id == id) {
            Some(x) => *x = f,
            None => self.forwards.push(f),
        }
        id
    }
    pub fn trust(&mut self, name: &str, key: &str, fingerprint: &str) {
        let t = now();
        for k in self.known.iter_mut().filter(|k| k.name == name) {
            k.deleted = true;
            k.updated = t;
        }
        self.known.push(Known { name: name.into(), key: key.into(), fingerprint: fingerprint.into(), added: t, updated: t, deleted: false });
    }

    /// The groups in use, in a stable order.
    pub fn groups(&self) -> Vec<String> {
        let mut g: Vec<String> = self.hosts.iter().filter(|h| !h.deleted).map(|h| h.group.trim().to_string()).collect();
        g.sort_by_key(|s| (s.is_empty(), s.to_lowercase()));
        g.dedup();
        g
    }
}

/// Marks an item deleted (kept as a tombstone so other computers learn of it).
macro_rules! forget {
    ($list:expr, $id:expr) => {{
        use $crate::ssh::vault::Secrets as _;
        let t = $crate::ssh::vault::now();
        for x in $list.iter_mut().filter(|x| x.id == $id) {
            x.deleted = true;
            x.updated = t;
            // (secrets go at once; only the mark stays)
            x.clear_secrets();
        }
    }};
}
pub(crate) use forget;

pub trait Secrets {
    fn clear_secrets(&mut self) {}
}
impl Secrets for Host {
    fn clear_secrets(&mut self) {
        self.secret.clear();
    }
}
impl Secrets for Key {
    fn clear_secrets(&mut self) {
        self.secret.clear();
        self.public.clear();
    }
}
impl Secrets for Snippet {}
impl Secrets for Forward {}

// ------------------------------------------------------------------ sealing secrets

pub fn seal(plain: &str) -> String {
    if plain.is_empty() {
        return String::new();
    }
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    #[cfg(windows)]
    if let Some(b) = dpapi(plain.as_bytes(), true) {
        return format!("dp:{}", b64.encode(b));
    }
    format!("pl:{}", b64.encode(plain.as_bytes()))
}

pub fn unseal(sealed: &str) -> Option<String> {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    if let Some(rest) = sealed.strip_prefix("pl:") {
        return String::from_utf8(b64.decode(rest).ok()?).ok();
    }
    #[cfg(windows)]
    if let Some(rest) = sealed.strip_prefix("dp:") {
        return String::from_utf8(dpapi(&b64.decode(rest).ok()?, false)?).ok();
    }
    None
}

#[cfg(windows)]
fn dpapi(data: &[u8], protect: bool) -> Option<Vec<u8>> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Cryptography::{CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB};
    unsafe {
        let input = CRYPT_INTEGER_BLOB { cbData: data.len() as u32, pbData: data.as_ptr() as *mut u8 };
        let mut out = CRYPT_INTEGER_BLOB { cbData: 0, pbData: std::ptr::null_mut() };
        let ok = if protect {
            CryptProtectData(&input, std::ptr::null(), std::ptr::null(), std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        } else {
            CryptUnprotectData(&input, std::ptr::null_mut(), std::ptr::null(), std::ptr::null(), std::ptr::null(), CRYPTPROTECT_UI_FORBIDDEN, &mut out)
        };
        if ok == 0 || out.pbData.is_null() {
            return None;
        }
        let v = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        LocalFree(out.pbData as _);
        Some(v)
    }
}

// ------------------------------------------------------------------ ~/.ssh/config

/// One line of an ssh_config file: the keyword in small letters, and its value.
pub fn directive(line: &str) -> Option<(String, String)> {
    let (k, v) = line.split_once(|c: char| c.is_whitespace() || c == '=')?;
    Some((k.to_lowercase(), v.trim().trim_start_matches('=').trim().trim_matches('"').to_string()))
}

/// Hosts written in ~/.ssh/config (Host, HostName, User, Port), for importing.
pub fn from_ssh_config(text: &str) -> Vec<Host> {
    let mut out: Vec<Host> = Vec::new();
    let mut cur: Option<Host> = None;
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((k, v)) = directive(line) else { continue };
        match k.as_str() {
            "host" => {
                out.extend(cur.take());
                // patterns (*, ?) and several names on one line are not single servers
                let name = v.split_whitespace().next().unwrap_or("").to_string();
                if !name.is_empty() && !name.contains(['*', '?', '!']) {
                    cur = Some(Host { label: name.clone(), addr: name, port: 22, ..Default::default() });
                }
            }
            "match" => out.extend(cur.take()),
            "hostname" => {
                if let Some(h) = cur.as_mut() {
                    h.addr = v;
                }
            }
            "user" => {
                if let Some(h) = cur.as_mut() {
                    h.user = v;
                }
            }
            "port" => {
                if let Some(h) = cur.as_mut() {
                    h.port = v.parse().unwrap_or(22);
                }
            }
            _ => {}
        }
    }
    out.extend(cur);
    out
}

pub fn home() -> Option<std::path::PathBuf> {
    #[cfg(windows)]
    let h = std::env::var_os("USERPROFILE");
    #[cfg(not(windows))]
    let h = std::env::var_os("HOME");
    h.map(std::path::PathBuf::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealing_round_trip() {
        for s in ["", "p@ss wörd ✓", "-----BEGIN OPENSSH PRIVATE KEY-----\nabc\n"] {
            let sealed = seal(s);
            if s.is_empty() {
                assert_eq!(sealed, "");
            } else {
                assert_ne!(sealed, s);
                assert_eq!(unseal(&sealed).as_deref(), Some(s));
            }
        }
        assert_eq!(unseal("xx:junk"), None);
    }

    #[test]
    fn ssh_config_import() {
        let cfg = "Host *\n  ServerAliveInterval 30\n\nHost web\n  HostName 10.0.0.5\n  User deploy\n  Port 2200\n\nHost db db2\n User=admin\nHost gw?\n";
        let h = from_ssh_config(cfg);
        assert_eq!(h.len(), 2);
        assert_eq!((h[0].label.as_str(), h[0].addr.as_str(), h[0].user.as_str(), h[0].port), ("web", "10.0.0.5", "deploy", 2200));
        assert_eq!((h[1].addr.as_str(), h[1].user.as_str(), h[1].port), ("db", "admin", 22));
        assert_eq!(h[0].target(), "deploy@10.0.0.5:2200");
        assert_eq!(h[0].known_name(), "[10.0.0.5]:2200");
    }

    #[test]
    fn items_and_tombstones() {
        let mut v = Vault::default();
        let id = v.put_host(Host { label: "a".into(), addr: "a.example".into(), port: 22, secret: seal("pw"), group: "Prod".into(), ..Default::default() });
        v.put_host(Host { addr: "b".into(), port: 22, ..Default::default() });
        assert_eq!(v.groups(), vec!["Prod".to_string(), String::new()]);
        forget!(v.hosts, id);
        assert!(v.host(&id).is_none());
        let gone = v.hosts.iter().find(|h| h.id == id).unwrap();
        assert!(gone.deleted && gone.secret.is_empty());
        v.trust("a.example", "ssh-ed25519 AAA", "SHA256:x");
        v.trust("a.example", "ssh-ed25519 BBB", "SHA256:y");
        assert_eq!(v.known("a.example").unwrap().key, "ssh-ed25519 BBB");
    }
}
