//! SSH keys: made here (Ed25519) or brought in (OpenSSH or PEM text, or files
//! from ~/.ssh), kept sealed in the vault.

use super::vault::{seal, Key};
use crate::i18n::tx;
use russh::keys::ssh_key::{self, HashAlg, LineEnding, PublicKey};

/// A new Ed25519 key (the modern default; every current OpenSSH server takes it).
pub fn generate(label: &str) -> Result<Key, String> {
    use ring::rand::SecureRandom;
    let mut seed = [0u8; 32];
    ring::rand::SystemRandom::new().fill(&mut seed).map_err(|_| "no randomness")?;
    let pair = ssh_key::private::Ed25519Keypair::from_seed(&seed);
    seed.fill(0);
    let mut key = ssh_key::PrivateKey::from(pair);
    key.set_comment(comment(label));
    let private = key.to_openssh(LineEnding::LF).map_err(|e| e.to_string())?;
    let public = key.public_key().to_openssh().map_err(|e| e.to_string())?;
    Ok(Key { label: label.trim().to_string(), public, secret: seal(&private), ..Default::default() })
}

fn comment(label: &str) -> String {
    let l: String = label.trim().chars().filter(|c| c.is_ascii_graphic()).collect();
    if l.is_empty() {
        "rattib".into()
    } else {
        format!("rattib-{l}")
    }
}

/// A private key as text (what is inside id_ed25519 / id_rsa / a .pem file).
pub fn import(label: &str, text: &str) -> Result<Key, String> {
    let pem = text.trim().replace("\r\n", "\n") + "\n";
    let public = match russh::keys::decode_secret_key(&pem, None) {
        Ok(k) => k.public_key().to_openssh().map_err(|e| e.to_string())?,
        // protected by a passphrase: OpenSSH keeps the public half readable
        Err(_) => match ssh_key::PrivateKey::from_openssh(&pem) {
            Ok(k) => k.public_key().to_openssh().map_err(|e| e.to_string())?,
            Err(_) if pem.contains("ENCRYPTED") => {
                return Err(tx("هاد مفتاح محمي بكلمة سر بصيغة قديمة. حوّله أول بالأمر: ssh-keygen -p -f <الملف>").into());
            }
            Err(_) => return Err(tx("هاد مش مفتاح خاص مفهوم. الصق محتوى الملف كامل (بيبلّش بـ -----BEGIN).").into()),
        },
    };
    let label = if label.trim().is_empty() { public.split_whitespace().nth(2).unwrap_or("key").to_string() } else { label.trim().to_string() };
    Ok(Key { label, public, secret: seal(&pem), ..Default::default() })
}

pub fn fingerprint(public: &str) -> String {
    PublicKey::from_openssh(public.trim()).map(|k| k.fingerprint(HashAlg::Sha256).to_string()).unwrap_or_default()
}

/// "ed25519", "rsa", "ecdsa-sha2-nistp256"…
pub fn kind(public: &str) -> String {
    let a = public.split_whitespace().next().unwrap_or("");
    a.trim_start_matches("ssh-").to_string()
}

/// Private keys in ~/.ssh (files that start like one), with their names.
pub fn local() -> Vec<(String, std::path::PathBuf)> {
    let Some(dir) = super::vault::home().map(|h| h.join(".ssh")) else { return vec![] };
    let Ok(rd) = std::fs::read_dir(&dir) else { return vec![] };
    let mut out: Vec<(String, std::path::PathBuf)> = rd
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_file()))
        .filter(|e| e.metadata().is_ok_and(|m| m.len() < 64 * 1024))
        .filter(|e| {
            let n = e.file_name().to_string_lossy().to_string();
            !n.ends_with(".pub") && !n.starts_with("known_hosts") && n != "config" && n != "authorized_keys"
        })
        .filter(|e| std::fs::read_to_string(e.path()).is_ok_and(|t| t.trim_start().starts_with("-----BEGIN") && t.contains("PRIVATE KEY")))
        .map(|e| (e.file_name().to_string_lossy().to_string(), e.path()))
        .collect();
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::vault::unseal;

    #[test]
    fn make_and_bring_in() {
        let k = generate("laptop").unwrap();
        assert!(k.public.starts_with("ssh-ed25519 "), "{}", k.public);
        assert!(k.public.ends_with(" rattib-laptop"));
        assert!(fingerprint(&k.public).starts_with("SHA256:"));
        assert_eq!(kind(&k.public), "ed25519");
        let pem = unseal(&k.secret).unwrap();
        assert!(pem.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----"));
        // the same key brought back in: same public half
        let again = import("", &pem).unwrap();
        assert_eq!(again.public, k.public);
        assert_eq!(again.label, "rattib-laptop");
        // and it signs in (russh reads it)
        assert!(russh::keys::decode_secret_key(&pem, None).is_ok());
        assert!(import("x", "not a key").is_err());
    }
}
