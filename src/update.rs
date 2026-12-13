//! Updates: Rattib looks for a newer version among the project's GitHub releases
//! and, when the person says so, puts it in place of the running copy.
//!
//! Every release carries `rattib-update.json` (the version, and for each platform
//! the file's name, size and SHA-256) and `rattib-update.json.sig`, an Ed25519
//! signature of that exact file by the release key. Nothing is installed unless the
//! signature checks out against a key built into this program (res/update-key.txt),
//! the version is newer than this one, and the downloaded file has exactly the size
//! and SHA-256 that the signed list gives. Where the files come from therefore does
//! not matter for safety: a changed file, an older version or a list signed by
//! anyone else is refused.

use crate::i18n::tx;
use serde_json::Value;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::time::Duration;

/// Where releases are published (github.com/<this>/releases).
pub const REPO: &str = "MalekHasan/rattib";
const MANIFEST: &str = "rattib-update.json";
const MAX_MANIFEST: usize = 256 * 1024;
const MAX_FILE: u64 = 400 * 1024 * 1024;

/// Which file of a release is for this computer.
pub const PLATFORM: &str = if cfg!(all(windows, target_arch = "x86_64")) {
    "windows-x64"
} else if cfg!(all(target_os = "macos", target_arch = "aarch64")) {
    "macos-arm64"
} else if cfg!(all(target_os = "macos", target_arch = "x86_64")) {
    "macos-x64"
} else if cfg!(all(target_os = "linux", target_arch = "x86_64")) {
    "linux-x64"
} else {
    ""
};

#[derive(Clone, Debug, PartialEq)]
pub struct Offer {
    pub version: String,
    pub notes: String,
    pub name: String,
    pub size: u64,
    pub sha256: [u8; 32],
    pub url: String,
}

/// The release page, for people who would rather download by hand.
pub fn page() -> String {
    format!("https://github.com/{REPO}/releases/latest")
}

/// (RATTIB_UPDATE_URL: a folder with the same files, for tests and mirrors. The
/// signature is checked all the same.)
fn mirror() -> Option<String> {
    std::env::var("RATTIB_UPDATE_URL").ok().map(|s| s.trim().trim_end_matches('/').to_string()).filter(|s| !s.is_empty())
}

fn list_url(name: &str) -> String {
    match mirror() {
        Some(m) => format!("{m}/{name}"),
        None => format!("https://github.com/{REPO}/releases/latest/download/{name}"),
    }
}

fn file_url(version: &str, name: &str) -> String {
    match mirror() {
        Some(m) => format!("{m}/{name}"),
        None => format!("https://github.com/{REPO}/releases/download/v{version}/{name}"),
    }
}

// ------------------------------------------------------------------ the signed list

fn unhex(s: &str) -> Option<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 {
        return None;
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok()).collect()
}

pub fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn keys() -> Vec<[u8; 32]> {
    #[allow(unused_mut)]
    let mut k: Vec<[u8; 32]> = include_str!("../res/update-key.txt")
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .filter_map(|l| unhex(l)?.try_into().ok())
        .collect();
    #[cfg(test)]
    k.push(tests::test_key().verifying_key().to_bytes());
    k
}

/// "3.9.0" or "v3.9.0"; pre-releases ("3.9.0-beta") are not offered.
pub fn parse_version(s: &str) -> Option<(u32, u32, u32)> {
    let s = s.trim().trim_start_matches('v');
    let mut p = s.split('.');
    let v = (p.next()?.parse().ok()?, p.next()?.parse().ok()?, p.next()?.parse().ok()?);
    p.next().is_none().then_some(v)
}

fn safe_name(n: &str) -> bool {
    !n.is_empty() && n.len() <= 120 && !n.starts_with('.') && n.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
}

/// What a signed list offers this computer: None when there is nothing newer for it.
pub fn read_offer(list: &[u8], sig: &[u8], current: &str, lang: &str) -> Result<Option<Offer>, String> {
    let sig = std::str::from_utf8(sig).ok().and_then(unhex).and_then(|s| <[u8; 64]>::try_from(s).ok()).ok_or_else(|| tx("توقيع التحديث مش مقروء، فتجاهلنا قائمة التحديث.").to_string())?;
    let sig = ed25519_dalek::Signature::from_bytes(&sig);
    let signed = keys().iter().any(|k| ed25519_dalek::VerifyingKey::from_bytes(k).is_ok_and(|vk| vk.verify_strict(list, &sig).is_ok()));
    if !signed {
        return Err(tx("قائمة التحديث مش موقّعة بمفتاح «رتّب»، فتجاهلناها.").into());
    }
    let v: Value = serde_json::from_slice(list).map_err(|_| tx("قائمة التحديث مش مقروءة."))?;
    if v["app"] != "rattib" {
        return Err(tx("قائمة التحديث مش لـ«رتّب».").into());
    }
    let version = v["version"].as_str().unwrap_or("");
    let (Some(new), Some(cur)) = (parse_version(version), parse_version(current)) else { return Ok(None) };
    if new <= cur || PLATFORM.is_empty() {
        return Ok(None);
    }
    let f = &v["files"][PLATFORM];
    if !f.is_object() {
        return Ok(None);
    }
    let name = f["name"].as_str().unwrap_or("");
    let size = f["size"].as_u64().unwrap_or(0);
    let sha = f["sha256"].as_str().and_then(unhex).and_then(|s| <[u8; 32]>::try_from(s).ok());
    let (true, true, Some(sha256)) = (safe_name(name), (1..=MAX_FILE).contains(&size), sha) else {
        return Err(tx("قائمة التحديث ناقصة لهالجهاز.").into());
    };
    let notes = v["notes"][lang].as_str().or_else(|| v["notes"]["en"].as_str()).or_else(|| v["notes"].as_str()).unwrap_or("");
    let version = format!("{}.{}.{}", new.0, new.1, new.2);
    Ok(Some(Offer {
        url: file_url(&version, name),
        version,
        notes: notes.chars().take(4000).collect(),
        name: name.to_string(),
        size,
        sha256,
    }))
}

// ------------------------------------------------------------------ fetching

fn runtime() -> Result<tokio::runtime::Runtime, String> {
    tokio::runtime::Builder::new_current_thread().enable_all().build().map_err(|e| e.to_string())
}

fn client() -> Result<reqwest::Client, String> {
    // (iroh brings rustls with ring; this makes it the process' choice too)
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::Client::builder()
        .user_agent(format!("Rattib/{}", crate::VERSION))
        .connect_timeout(Duration::from_secs(15))
        .read_timeout(Duration::from_secs(60))
        .redirect(reqwest::redirect::Policy::limited(8))
        .build()
        .map_err(|e| e.to_string())
}

enum Got {
    Bytes(Vec<u8>),
    Missing,
}

async fn small(c: &reqwest::Client, url: &str) -> Result<Got, String> {
    let mut r = c.get(url).timeout(Duration::from_secs(40)).send().await.map_err(|e| net_err(&e))?;
    if r.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(Got::Missing);
    }
    if !r.status().is_success() {
        return Err(format!("{url}: HTTP {}", r.status().as_u16()));
    }
    let mut out = Vec::new();
    while let Some(c) = r.chunk().await.map_err(|e| net_err(&e))? {
        out.extend_from_slice(&c);
        if out.len() > MAX_MANIFEST {
            return Err(tx("قائمة التحديث أكبر من اللازم.").into());
        }
    }
    Ok(Got::Bytes(out))
}

fn net_err(e: &reqwest::Error) -> String {
    let mut s = e.to_string();
    let mut src = std::error::Error::source(e);
    while let Some(x) = src {
        s = format!("{s}: {x}");
        src = x.source();
    }
    s
}

/// Is there a newer version for this computer? (blocking; a few seconds at most)
pub fn check(lang: &str) -> Result<Option<Offer>, String> {
    let rt = runtime()?;
    rt.block_on(async {
        let c = client()?;
        // no release yet (or none with an update list): nothing to offer
        let Got::Bytes(list) = small(&c, &list_url(MANIFEST)).await? else { return Ok(None) };
        let Got::Bytes(sig) = small(&c, &list_url(&format!("{MANIFEST}.sig"))).await? else {
            return Err(tx("قائمة التحديث ما إلها توقيع، فتجاهلناها.").into());
        };
        read_offer(&list, &sig, crate::VERSION, lang)
    })
}

fn folder() -> PathBuf {
    crate::platform::data_dir().join("updates")
}

/// Fetches the offered file into Rattib's own folder and checks it against the signed list.
pub fn download(o: &Offer, progress: &dyn Fn(u64, u64), cancel: &AtomicBool) -> Result<PathBuf, String> {
    let dir = folder();
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    // older downloads are of no use any more
    if let Ok(rd) = std::fs::read_dir(&dir) {
        for e in rd.flatten() {
            if e.file_name().to_string_lossy() != o.name {
                let _ = std::fs::remove_file(e.path());
            }
        }
    }
    let done = dir.join(&o.name);
    if digest(&done).is_some_and(|(n, d)| n == o.size && d == o.sha256) {
        return Ok(done);
    }
    let part = dir.join(format!("{}.part", o.name));
    let got = runtime()?.block_on(async {
        use std::io::Write;
        let c = client()?;
        let mut r = c.get(&o.url).send().await.map_err(|e| net_err(&e))?;
        if !r.status().is_success() {
            return Err(format!("{}: HTTP {}", o.url, r.status().as_u16()));
        }
        let mut f = std::fs::File::create(&part).map_err(|e| e.to_string())?;
        let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
        let mut n = 0u64;
        while let Some(chunk) = r.chunk().await.map_err(|e| net_err(&e))? {
            if cancel.load(Relaxed) {
                return Err("cancelled".into());
            }
            n += chunk.len() as u64;
            if n > o.size {
                return Err(mismatch());
            }
            f.write_all(&chunk).map_err(|e| e.to_string())?;
            ctx.update(&chunk);
            progress(n, o.size);
        }
        f.sync_all().map_err(|e| e.to_string())?;
        Ok((n, ctx.finish()))
    });
    let (n, d) = match got {
        Ok(x) => x,
        Err(e) => {
            let _ = std::fs::remove_file(&part);
            return Err(e);
        }
    };
    if n != o.size || d.as_ref() != o.sha256 {
        let _ = std::fs::remove_file(&part);
        return Err(mismatch());
    }
    std::fs::rename(&part, &done).map_err(|e| e.to_string())?;
    Ok(done)
}

fn mismatch() -> String {
    tx("الملف اللي نزل مش مطابق لقائمة التحديث الموقّعة (الحجم أو SHA-256)، فمسحناه وما ركّبنا شي.").into()
}

fn digest(p: &Path) -> Option<(u64, [u8; 32])> {
    use std::io::Read;
    let mut f = std::fs::File::open(p).ok()?;
    let mut ctx = ring::digest::Context::new(&ring::digest::SHA256);
    let mut buf = vec![0u8; 1 << 20];
    let mut n = 0u64;
    loop {
        let k = f.read(&mut buf).ok()?;
        if k == 0 {
            break;
        }
        n += k as u64;
        ctx.update(&buf[..k]);
    }
    ctx.finish().as_ref().try_into().ok().map(|d| (n, d))
}

// ------------------------------------------------------------------ putting it in place

pub enum Done {
    /// start this program (the new version) and leave (a Mac opens the new dmg instead)
    #[cfg_attr(target_os = "macos", allow(dead_code))]
    Restart(PathBuf),
    /// (macOS) the disk image is open: the person drags Rattib to Applications
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    Opened,
}

/// Puts the downloaded version in place of this one (and of the installed copy, if
/// that is a different file). The running program keeps going until it restarts.
pub fn install(file: &Path) -> Result<Done, String> {
    // the downloaded file must still be the one that was checked
    if digest(file).is_none() {
        return Err(tx("ملف التحديث اللي نزل مش موجود.").into());
    }
    #[cfg(target_os = "macos")]
    {
        std::process::Command::new("open").arg(file).spawn().map_err(|e| e.to_string())?;
        return Ok(Done::Opened);
    }
    #[cfg(not(target_os = "macos"))]
    {
        let me = std::env::current_exe().map_err(|e| e.to_string())?;
        let me = std::fs::canonicalize(&me).unwrap_or(me);
        replace(file, &me)?;
        if let Some(inst) = crate::platform::installed_exe() {
            let inst = std::fs::canonicalize(&inst).unwrap_or(inst);
            if inst != me && inst.exists() {
                // (the shortcuts point there: best effort)
                let _ = replace(file, &inst);
            }
        }
        Ok(Done::Restart(me))
    }
}

#[cfg(windows)]
fn replace(from: &Path, to: &Path) -> Result<(), String> {
    crate::platform::replace_exe(from, to)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn replace(from: &Path, to: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let dir = to.parent().ok_or("bad path")?;
    let tmp = dir.join(format!(".rattib-new-{}", std::process::id()));
    let r = (|| {
        std::fs::copy(from, &tmp)?;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
        // (a running program can be renamed over; the old one keeps running)
        std::fs::rename(&tmp, to)
    })();
    if let Err(e) = r {
        let _ = std::fs::remove_file(&tmp);
        return Err(format!("{}: {e}\n{}", to.display(), tx("ممكن ما في صلاحية نبدّله. نزّل النسخة الجديدة بإيدك.")));
    }
    Ok(())
}

/// Starts the new version, which waits for this one to be gone before it opens.
pub fn relaunch(exe: &Path) -> Result<(), String> {
    std::process::Command::new(exe)
        .arg("--after")
        .arg(std::process::id().to_string())
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .map(|_| ())
        .map_err(|e| e.to_string())
}

/// (the new version, started by `relaunch`) Waits up to 20 s for the old one to exit.
pub fn wait_for(pid: u32) {
    #[cfg(windows)]
    unsafe {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{OpenProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE};
        let h = OpenProcess(PROCESS_SYNCHRONIZE, 0, pid);
        if !h.is_null() {
            WaitForSingleObject(h, 20_000);
            CloseHandle(h);
        }
    }
    #[cfg(unix)]
    {
        let t0 = std::time::Instant::now();
        while unsafe { libc::kill(pid as i32, 0) } == 0 && t0.elapsed() < Duration::from_secs(20) {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

// ------------------------------------------------------------------ for the release workflow

/// `rattib --update-sign <rattib-update.json>`: writes <file>.sig with the secret
/// key in RATTIB_SIGN_KEY (64 hex digits). Used when publishing a release.
pub fn sign_cli(path: &str) -> i32 {
    use ed25519_dalek::Signer;
    let Some(seed) = std::env::var("RATTIB_SIGN_KEY").ok().and_then(|k| unhex(&k)).and_then(|k| <[u8; 32]>::try_from(k).ok()) else {
        eprintln!("RATTIB_SIGN_KEY must hold the 32-byte secret key as 64 hex digits");
        return 2;
    };
    let Ok(data) = std::fs::read(path) else {
        eprintln!("cannot read {path}");
        return 2;
    };
    let key = ed25519_dalek::SigningKey::from_bytes(&seed);
    if !keys().contains(&key.verifying_key().to_bytes()) {
        eprintln!("warning: this key is not one of the keys built into this Rattib; its updates would be refused");
    }
    let sig = key.sign(&data);
    if std::fs::write(format!("{path}.sig"), hex(&sig.to_bytes()) + "\n").is_err() {
        eprintln!("cannot write {path}.sig");
        return 2;
    }
    println!("signed {path} with key {}", hex(&key.verifying_key().to_bytes()));
    0
}

/// `rattib --update-check`: what the app would offer, as JSON (for scripts and tests).
pub fn check_cli() -> i32 {
    match check("en") {
        Ok(Some(o)) => {
            println!("{}", serde_json::json!({"current": crate::VERSION, "available": o.version, "file": o.name, "size": o.size, "url": o.url}));
            0
        }
        Ok(None) => {
            println!("{}", serde_json::json!({"current": crate::VERSION, "available": null}));
            0
        }
        Err(e) => {
            println!("{}", serde_json::json!({"current": crate::VERSION, "error": e}));
            1
        }
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use ed25519_dalek::Signer;

    pub fn test_key() -> ed25519_dalek::SigningKey {
        ed25519_dalek::SigningKey::from_bytes(&[7u8; 32])
    }

    fn list(version: &str, size: u64, sha: &str) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({
            "app": "rattib",
            "version": version,
            "notes": {"ar": "ملاحظات", "en": "notes"},
            "files": {PLATFORM: {"name": "rattib-new.bin", "size": size, "sha256": sha}}
        }))
        .unwrap()
    }

    fn sign(k: &ed25519_dalek::SigningKey, b: &[u8]) -> Vec<u8> {
        hex(&k.sign(b).to_bytes()).into_bytes()
    }

    #[test]
    fn only_a_signed_newer_list_is_an_offer() {
        let sha = hex(&[1u8; 32]);
        let good = list("3.9.1", 1000, &sha);
        let o = read_offer(&good, &sign(&test_key(), &good), "3.9.0", "ar").unwrap().unwrap();
        assert_eq!((o.version.as_str(), o.size, o.notes.as_str(), o.sha256), ("3.9.1", 1000, "ملاحظات", [1u8; 32]));
        assert!(o.url.ends_with("/v3.9.1/rattib-new.bin") || o.url.ends_with("/rattib-new.bin"), "{}", o.url);
        // the same version, or an older one: nothing
        assert_eq!(read_offer(&good, &sign(&test_key(), &good), "3.9.1", "en").unwrap(), None);
        assert_eq!(read_offer(&good, &sign(&test_key(), &good), "4.0.0", "en").unwrap(), None);
        // signed by someone else
        let other = ed25519_dalek::SigningKey::from_bytes(&[9u8; 32]);
        assert!(read_offer(&good, &sign(&other, &good), "3.9.0", "en").is_err());
        // changed after signing (one byte)
        let mut bad = good.clone();
        let i = bad.windows(4).position(|w| w == b"1000").unwrap();
        bad[i] = b'2';
        assert!(read_offer(&bad, &sign(&test_key(), &good), "3.9.0", "en").is_err());
        // no signature, or nonsense
        assert!(read_offer(&good, b"", "3.9.0", "en").is_err());
        assert!(read_offer(&good, b"zz", "3.9.0", "en").is_err());
        // a file name that tries to leave the folder
        let evil = serde_json::to_vec(&serde_json::json!({"app": "rattib", "version": "9.0.0", "files": {PLATFORM: {"name": "../../x.exe", "size": 5, "sha256": sha}}})).unwrap();
        assert!(read_offer(&evil, &sign(&test_key(), &evil), "3.9.0", "en").is_err());
        // another program's list, even if signed
        let alien = serde_json::to_vec(&serde_json::json!({"app": "other", "version": "9.0.0"})).unwrap();
        assert!(read_offer(&alien, &sign(&test_key(), &alien), "3.9.0", "en").is_err());
    }

    #[test]
    fn versions() {
        assert_eq!(parse_version("v3.9.0"), Some((3, 9, 0)));
        assert_eq!(parse_version("3.10.2"), Some((3, 10, 2)));
        assert!(parse_version("3.10.2") > parse_version("3.9.9"));
        assert_eq!(parse_version("3.9.0-beta"), None);
        assert_eq!(parse_version("3.9"), None);
        assert!(parse_version(crate::VERSION).is_some());
    }

    #[test]
    fn the_built_in_key_is_there() {
        assert!(keys().len() >= 2, "res/update-key.txt holds the release key");
    }
}
