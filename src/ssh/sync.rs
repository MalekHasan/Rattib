//! Sync of the SSH section between one person's computers, through their own
//! Rattib server, encrypted end to end.
//!
//! The first computer makes a random sync code; the others are given it. From the
//! code come two unrelated values: an account id (what the server files the blob
//! under) and a key (ChaCha20-Poly1305) that only the computers have. The server
//! only ever holds ciphertext. Items are merged one by one: the most recent change
//! wins, deletions included. Passwords and private keys travel inside the
//! encrypted blob and are sealed again on each computer.

use super::vault::{self, Forward, Host, Key, Known, Snippet, Vault};
use crate::i18n::tx;
use crate::remote::dirproto::{self, ServerCode};
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use ring::digest::{digest, SHA256};
use serde::de::DeserializeOwned;
use serde::Serialize;
use serde_json::{json, Value};

const CODE_PREFIX: &str = "rattib-sync:";

fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
}

/// The text a person copies to their other computers.
pub fn code(secret: &[u8; 32]) -> String {
    use base64::Engine;
    format!("{CODE_PREFIX}{}", b64().encode(secret))
}

pub fn parse_code(text: &str) -> Option<[u8; 32]> {
    use base64::Engine;
    let t = text.trim();
    let t = t.strip_prefix(CODE_PREFIX).unwrap_or(t);
    b64().decode(t.trim()).ok()?.try_into().ok()
}

fn derive(secret: &[u8; 32], label: &str) -> [u8; 32] {
    let mut m = label.as_bytes().to_vec();
    m.extend_from_slice(secret);
    digest(&SHA256, &m).as_ref().try_into().unwrap()
}

fn account(secret: &[u8; 32]) -> [u8; 32] {
    derive(secret, "rattib ssh vault id v1\0")
}

fn key(secret: &[u8; 32]) -> LessSafeKey {
    LessSafeKey::new(UnboundKey::new(&aead::CHACHA20_POLY1305, &derive(secret, "rattib ssh vault key v1\0")).unwrap())
}

fn seal_blob(secret: &[u8; 32], plain: &[u8]) -> Vec<u8> {
    use ring::rand::SecureRandom;
    let mut n = [0u8; 12];
    let _ = ring::rand::SystemRandom::new().fill(&mut n);
    let mut data = plain.to_vec();
    key(secret).seal_in_place_append_tag(Nonce::assume_unique_for_key(n), Aad::from(b"rattib-vault"), &mut data).expect("seal");
    let mut out = n.to_vec();
    out.extend_from_slice(&data);
    out
}

fn open_blob(secret: &[u8; 32], blob: &[u8]) -> Option<Vec<u8>> {
    if blob.len() < 12 + 16 {
        return None;
    }
    let n: [u8; 12] = blob[..12].try_into().ok()?;
    let mut data = blob[12..].to_vec();
    let plain = key(secret).open_in_place(Nonce::assume_unique_for_key(n), Aad::from(b"rattib-vault"), &mut data).ok()?;
    Some(plain.to_vec())
}

/// A fresh sync code (the first computer).
pub fn new_secret() -> [u8; 32] {
    use ring::rand::SecureRandom;
    let mut s = [0u8; 32];
    let _ = ring::rand::SystemRandom::new().fill(&mut s);
    s
}

pub fn secret(v: &Vault) -> Option<[u8; 32]> {
    let sealed = v.sync["secret"].as_str()?;
    parse_code(&vault::unseal(sealed)?)
}

pub fn set_secret(v: &mut Vault, s: Option<[u8; 32]>) {
    v.sync = match s {
        Some(s) => json!({"secret": vault::seal(&code(&s)), "version": 0, "last": 0}),
        None => Value::Null,
    };
}

// ------------------------------------------------------------------ the shared form

/// What travels: every item, with secrets in plain text (inside the encryption).
pub fn export(v: &Vault) -> Value {
    let open = |s: &str| vault::unseal(s).unwrap_or_default();
    let hosts: Vec<Value> = v.hosts.iter().map(|h| with(h, "secret", open(&h.secret))).collect();
    let keys: Vec<Value> = v.keys.iter().map(|k| with(k, "secret", open(&k.secret))).collect();
    json!({
        "hosts": hosts,
        "keys": keys,
        "snippets": v.snippets,
        "forwards": v.forwards,
        "known": v.known,
    })
}

fn with<T: Serialize>(x: &T, field: &str, plain: String) -> Value {
    let mut j = serde_json::to_value(x).unwrap_or(Value::Null);
    j[field] = json!(plain);
    j
}

/// Merges what came from the server into this computer's vault. True if anything changed here.
pub fn merge(v: &mut Vault, remote: &Value) -> bool {
    let mut changed = false;
    changed |= merge_list::<Host>(&mut v.hosts, &remote["hosts"], |h| h.id.clone(), |h| h.updated, Some(&|h: &mut Host| h.secret = vault::seal(&h.secret)));
    changed |= merge_list::<Key>(&mut v.keys, &remote["keys"], |k| k.id.clone(), |k| k.updated, Some(&|k: &mut Key| k.secret = vault::seal(&k.secret)));
    changed |= merge_list::<Snippet>(&mut v.snippets, &remote["snippets"], |s| s.id.clone(), |s| s.updated, None);
    changed |= merge_list::<Forward>(&mut v.forwards, &remote["forwards"], |f| f.id.clone(), |f| f.updated, None);
    changed |= merge_list::<Known>(&mut v.known, &remote["known"], |k| format!("{} {}", k.name, k.key), |k| k.updated, None);
    changed
}

#[allow(clippy::type_complexity)]
fn merge_list<T: DeserializeOwned + Clone>(
    local: &mut Vec<T>,
    remote: &Value,
    id: impl Fn(&T) -> String,
    updated: impl Fn(&T) -> i64,
    reseal: Option<&dyn Fn(&mut T)>,
) -> bool {
    let Some(items) = remote.as_array() else { return false };
    let mut changed = false;
    for r in items {
        let Ok(mut r) = serde_json::from_value::<T>(r.clone()) else { continue };
        let rid = id(&r);
        if rid.trim().is_empty() {
            continue;
        }
        match local.iter_mut().find(|l| id(l) == rid) {
            Some(l) if updated(l) >= updated(&r) => {}
            Some(l) => {
                if let Some(f) = reseal {
                    f(&mut r);
                }
                *l = r;
                changed = true;
            }
            None => {
                if let Some(f) = reseal {
                    f(&mut r);
                }
                local.push(r);
                changed = true;
            }
        }
    }
    changed
}

// ------------------------------------------------------------------ talking to the server

pub fn server() -> Option<ServerCode> {
    crate::gui::settings()["rc_server"].as_str().and_then(ServerCode::parse)
}

/// One round: fetch, merge, and send back what this computer adds.
/// Returns a line saying what happened.
pub async fn run() -> Result<String, String> {
    let sc = server().ok_or_else(|| tx("المزامنة بتحتاج سيرفرك الخاص: ضيفه من التحكم عن بعد ← إعدادات الوصول.").to_string())?;
    let secret = secret(&vault::get()).ok_or_else(|| tx("المزامنة مش مشغّلة على هالجهاز.").to_string())?;
    let acc = account(&secret);
    for _ in 0..4 {
        let (kind, p) = crate::remote::dir_call(&sc, dirproto::vault_get(&sc.token, &acc)).await?;
        let (version, remote) = match kind {
            dirproto::VAULT_NONE => (0, Value::Null),
            dirproto::VAULT => {
                let mut r = crate::remote::proto::R::new(&p);
                let v = r.u64().ok_or("bad answer")?;
                let blob = r.bytes().ok_or("bad answer")?;
                let plain = open_blob(&secret, blob).ok_or_else(|| tx("ما قدرنا نفك تشفير المزامنة: الرمز مش نفسه اللي على أجهزتك الثانية.").to_string())?;
                (v, serde_json::from_slice(&plain).map_err(|_| "bad vault")?)
            }
            dirproto::DENIED => return Err(tx("سيرفرك رفض الطلب (الرمز أو النسخة).").into()),
            _ => return Err(tx("سيرفرك ردّ بشي ما فهمناه. حدّث rattib-server.").into()),
        };
        // merge in what the others did, then see whether we have anything they don't
        let (mine, got) = {
            let mut v = vault::get();
            let got = if remote.is_null() { false } else { merge(&mut v, &remote) };
            if got {
                vault::save(&v);
            }
            (export(&v), got)
        };
        if mine == remote {
            note(version);
            return Ok(if got { tx("جبنا التغييرات من أجهزتك الثانية.").into() } else { tx("كل شي متزامن.").into() });
        }
        let blob = seal_blob(&secret, &serde_json::to_vec(&mine).unwrap_or_default());
        if blob.len() > dirproto::VAULT_MAX {
            return Err(tx("بيانات المزامنة أكبر من الحد (4 ميغا).").into());
        }
        let (kind, p) = crate::remote::dir_call(&sc, dirproto::vault_put(&sc.token, &acc, version, &blob)).await?;
        match kind {
            dirproto::VAULT => {
                let v = crate::remote::proto::R::new(&p).u64().unwrap_or(version + 1);
                note(v);
                return Ok(if got { tx("تزامن بالاتجاهين.").into() } else { tx("بعتنا تغييراتك لأجهزتك الثانية.").into() });
            }
            // someone else saved in between: start over with theirs
            dirproto::VAULT_STALE => continue,
            dirproto::DENIED => return Err(tx("سيرفرك رفض الطلب (الرمز أو النسخة).").into()),
            _ => return Err(tx("سيرفرك ردّ بشي ما فهمناه. حدّث rattib-server.").into()),
        }
    }
    Err(tx("أجهزة ثانية عم تغيّر بنفس الوقت، جرّب كمان شوي.").into())
}

fn note(version: u64) {
    let mut v = vault::get();
    if v.sync.is_object() {
        v.sync["version"] = json!(version);
        v.sync["last"] = json!(vault::now());
        vault::save(&v);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes_and_blobs() {
        let s = new_secret();
        let c = code(&s);
        assert!(c.starts_with(CODE_PREFIX));
        assert_eq!(parse_code(&c), Some(s));
        assert_eq!(parse_code(&format!("  {c}\n")), Some(s));
        assert_eq!(parse_code("nonsense"), None);
        // the id and the key have nothing to do with each other, or with the code
        assert_ne!(account(&s), derive(&s, "rattib ssh vault key v1\0"));
        let blob = seal_blob(&s, b"hello");
        assert_eq!(open_blob(&s, &blob).as_deref(), Some(&b"hello"[..]));
        assert!(open_blob(&new_secret(), &blob).is_none());
        let mut bad = blob.clone();
        *bad.last_mut().unwrap() ^= 1;
        assert!(open_blob(&s, &bad).is_none());
    }

    #[test]
    fn merging_two_computers() {
        let mut a = Vault::default();
        let mut b = Vault::default();
        let id = a.put_host(Host { label: "web".into(), addr: "w.example".into(), port: 22, secret: vault::seal("pw1"), ..Default::default() });
        a.put_snippet(Snippet { label: "up".into(), script: "uptime".into(), ..Default::default() });
        // b gets everything from a, with the password sealed again
        assert!(merge(&mut b, &export(&a)));
        assert_eq!(vault::unseal(&b.host(&id).unwrap().secret).as_deref(), Some("pw1"));
        assert_eq!(b.snippets.len(), 1);
        // nothing new the second time
        assert!(!merge(&mut b, &export(&a)));
        // b renames the host later; a deletes the snippet later still
        std::thread::sleep(std::time::Duration::from_millis(3));
        let mut h = b.host(&id).unwrap().clone();
        h.label = "web-prod".into();
        b.put_host(h);
        std::thread::sleep(std::time::Duration::from_millis(3));
        let sid = a.snippets[0].id.clone();
        vault::forget!(a.snippets, sid);
        assert!(merge(&mut a, &export(&b)));
        assert!(merge(&mut b, &export(&a)));
        assert_eq!(a.host(&id).unwrap().label, "web-prod");
        assert_eq!(b.host(&id).unwrap().label, "web-prod");
        assert!(b.snippets[0].deleted);
        assert_eq!(export(&a), export(&b));
    }
}
