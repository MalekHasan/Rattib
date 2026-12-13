//! Proving the password without sending it.
//!
//! The connection itself is already encrypted end to end (QUIC/TLS 1.3 between
//! the two device keys). What that cannot know is whether the device we were
//! *pointed at* is the right one: a number is looked up on a server, and a
//! server can be wrong or taken over. If the viewer simply sent the password,
//! whoever answered would have it.
//!
//! So the password is never sent. Both sides run SPAKE2, a password-authenticated
//! key exchange: each sends one message, and they arrive at the same key only if
//! they used the same password. Someone in the middle learns nothing to try
//! passwords against later; all they get is one guess per connection, and the
//! host counts those. The exchange is tied to the two device keys of *this*
//! connection, so its messages are useless on any other one.
//!
//! Each side then shows the other it has the key (an HMAC over everything
//! exchanged). The viewer checks the host's proof too: a stand-in that does not
//! know the password cannot get the viewer to send it keystrokes or files.
//!
//! A host can accept two secrets: the one-time password on its screen, and the
//! owner's permanent one. The permanent one is kept only as a salted, stretched
//! hash, so the host tells the viewer the salt, and both use the hash as the
//! shared secret. The viewer does not know which kind it typed, so it runs the
//! exchange for both.

use spake2::{Ed25519Group, Identity, Password, Spake2};

pub const SALT: usize = 16;

/// Which of the host's two secrets an exchange is for.
#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Slot {
    OneTime,
    Permanent,
}

impl Slot {
    fn tag(self) -> &'static [u8] {
        match self {
            Slot::OneTime => b"rattib/one-time/1",
            Slot::Permanent => b"rattib/permanent/1",
        }
    }
}

/// One side of one exchange.
pub struct Half {
    state: Spake2<Ed25519Group>,
    slot: Slot,
    ids: Vec<u8>,
    /// what to send to the other side
    pub msg: Vec<u8>,
}

/// The key both sides hold after a successful exchange, with what it covers.
pub struct Shared {
    key: [u8; 32],
    transcript: Vec<u8>,
}

/// Start an exchange. `viewer_id` / `host_id` are the device keys of this very connection.
pub fn start(viewer: bool, slot: Slot, secret: &[u8], viewer_id: &[u8; 32], host_id: &[u8; 32]) -> Half {
    // (the secret is bound to its purpose, so one kind can never stand in for the other)
    let mut pw = slot.tag().to_vec();
    pw.push(0);
    pw.extend_from_slice(secret);
    let (pw, a, b) = (Password::new(&pw), Identity::new(viewer_id), Identity::new(host_id));
    let (state, msg) = if viewer { Spake2::<Ed25519Group>::start_a(&pw, &a, &b) } else { Spake2::<Ed25519Group>::start_b(&pw, &a, &b) };
    let mut ids = viewer_id.to_vec();
    ids.extend_from_slice(host_id);
    Half { state, slot, ids, msg }
}

impl Half {
    /// Finish with the other side's message. (This always "works"; whether the
    /// two keys are the same shows in the proofs.)
    pub fn finish(self, viewer: bool, theirs: &[u8]) -> Option<Shared> {
        let key = self.state.finish(theirs).ok()?;
        let key: [u8; 32] = key.as_slice().try_into().ok()?;
        let (from_viewer, from_host) = if viewer { (&self.msg[..], theirs) } else { (theirs, &self.msg[..]) };
        let mut transcript = self.slot.tag().to_vec();
        transcript.extend_from_slice(&self.ids);
        for part in [from_viewer, from_host] {
            transcript.extend_from_slice(&(part.len() as u32).to_le_bytes());
            transcript.extend_from_slice(part);
        }
        Some(Shared { key, transcript })
    }
}

impl Shared {
    fn mac(&self, who: &[u8]) -> ring::hmac::Tag {
        let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &self.key);
        let mut c = ring::hmac::Context::with_key(&k);
        c.update(who);
        c.update(&self.transcript);
        c.sign()
    }

    /// What this side sends to show it holds the key.
    pub fn proof(&self, viewer: bool) -> Vec<u8> {
        self.mac(if viewer { b"viewer" } else { b"host" }).as_ref().to_vec()
    }

    /// Does the other side's proof match? (constant time)
    pub fn check(&self, from_viewer: bool, proof: &[u8]) -> bool {
        let k = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, &self.key);
        let mut msg = if from_viewer { b"viewer".to_vec() } else { b"host".to_vec() };
        msg.extend_from_slice(&self.transcript);
        ring::hmac::verify(&k, &msg, proof).is_ok()
    }
}

/// The permanent password stretched with the host's salt: the secret both sides use for it.
pub fn stretch(password: &str, salt: &[u8], rounds: u32) -> [u8; 32] {
    let mut out = [0u8; 32];
    // (a made-up host must not be able to keep a viewer busy for minutes)
    let rounds = std::num::NonZeroU32::new(rounds.clamp(10_000, 2_000_000)).unwrap();
    ring::pbkdf2::derive(ring::pbkdf2::PBKDF2_HMAC_SHA256, rounds, salt, password.as_bytes(), &mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(viewer_pw: &[u8], host_pw: &[u8], ids_differ: bool) -> (bool, bool) {
        let (v, h) = ([1u8; 32], [2u8; 32]);
        let seen_by_host = if ids_differ { [9u8; 32] } else { v };
        let a = start(true, Slot::OneTime, viewer_pw, &v, &h);
        let b = start(false, Slot::OneTime, host_pw, &seen_by_host, &h);
        let (ma, mb) = (a.msg.clone(), b.msg.clone());
        let (ka, kb) = (a.finish(true, &mb).unwrap(), b.finish(false, &ma).unwrap());
        (kb.check(true, &ka.proof(true)), ka.check(false, &kb.proof(false)))
    }

    #[test]
    fn only_the_same_password_agrees() {
        assert_eq!(run(b"493 021", b"493 021", false), (true, true));
        assert_eq!(run(b"493 021", b"493 022", false), (false, false));
        assert_eq!(run(b"", b"493 021", false), (false, false));
        // the right password over a connection that is not the one the host sees: someone sits in between
        assert_eq!(run(b"493 021", b"493 021", true), (false, false));
    }

    #[test]
    fn proofs_cannot_be_turned_around_or_reused() {
        let (v, h) = ([1u8; 32], [2u8; 32]);
        let (a, b) = (start(true, Slot::OneTime, b"pw", &v, &h), start(false, Slot::OneTime, b"pw", &v, &h));
        let (ma, mb) = (a.msg.clone(), b.msg.clone());
        assert_ne!(ma, mb);
        let (ka, kb) = (a.finish(true, &mb).unwrap(), b.finish(false, &ma).unwrap());
        let (pv, ph) = (ka.proof(true), kb.proof(false));
        assert_eq!(pv.len(), 32);
        assert_ne!(pv, ph);
        // the viewer's own proof sent back to it is not the host's proof
        assert!(!ka.check(false, &pv));
        assert!(!kb.check(true, &ph));
        // a second run has fresh messages and a fresh key: the old proof is worthless
        let (a2, b2) = (start(true, Slot::OneTime, b"pw", &v, &h), start(false, Slot::OneTime, b"pw", &v, &h));
        assert_ne!(a2.msg, ma);
        let m = a2.msg.clone();
        let kb2 = b2.finish(false, &m).unwrap();
        assert!(!kb2.check(true, &pv));
        // one kind of password cannot stand in for the other
        let (a3, b3) = (start(true, Slot::OneTime, b"pw", &v, &h), start(false, Slot::Permanent, b"pw", &v, &h));
        let (m3a, m3b) = (a3.msg.clone(), b3.msg.clone());
        let (k3a, k3b) = (a3.finish(true, &m3b).unwrap(), b3.finish(false, &m3a).unwrap());
        assert!(!k3b.check(true, &k3a.proof(true)));
        // garbage instead of a message is refused, not a crash
        assert!(start(true, Slot::OneTime, b"pw", &v, &h).finish(true, b"short").is_none());
    }

    #[test]
    fn the_permanent_password_is_stretched_the_same_on_both_sides() {
        let salt = [7u8; SALT];
        let k = stretch("correct horse", &salt, 10_000);
        assert_eq!(k, stretch("correct horse", &salt, 10_000));
        assert_ne!(k, stretch("correct horsf", &salt, 10_000));
        assert_ne!(k, stretch("correct horse", &[8u8; SALT], 10_000));
        // what the host keeps on disk is the same value
        let stored = crate::remote::hash_password("correct horse");
        let (rounds, salt, hash) = crate::remote::stored_parts(&stored).unwrap();
        assert_eq!(stretch("correct horse", &salt, rounds).to_vec(), hash);
    }
}
