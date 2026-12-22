//! Servers and keys brought over from Termius.
//!
//! The Termius app has no "export everything" button and keeps its own data
//! encrypted, so this reads the files that can be had from it:
//!
//! - a CSV in Termius's own template (Groups, Label, Tags, Hostname/IP, Protocol,
//!   Port, Username, Password);
//! - `~/.termius/sshconfig`, written by its command line tool
//!   (`termius export-ssh-config`), with the keys it names in `~/.termius/ssh_keys`;
//! - private key files.

use super::keychain;
use super::vault::{self, seal, Host, Key, Vault};
use crate::i18n::tx;
use std::path::{Path, PathBuf};

/// The group of servers that had none in Termius.
const GROUP: &str = "Termius";
/// Nothing we read comes near this; a bigger file was chosen by mistake.
const MAX_FILE: u64 = 8 * 1024 * 1024;
const MAX_KEY: u64 = 64 * 1024;

#[derive(Debug, Default)]
pub struct Server {
    pub host: Host,
    /// the private key it signs in with, as the file wrote it ("" = none)
    pub key_file: String,
}

/// What the chosen files hold, before any of it goes into the vault.
#[derive(Debug, Default)]
pub struct Found {
    pub servers: Vec<Server>,
    /// file name → key
    pub keys: Vec<(String, Key)>,
    /// entries that are not SSH servers (Telnet), or have no usable address or port
    pub skipped: usize,
    /// a CSV had passwords in it, readable by anyone who opens it
    pub open_passwords: bool,
    /// what went wrong, for people ("file: why")
    pub errors: Vec<String>,
}

#[derive(Debug, Default, PartialEq)]
pub struct Added {
    pub servers: usize,
    pub keys: usize,
    /// servers that were here already (left as they are)
    pub known: usize,
    /// keys that added servers sign in with and that are nowhere to be found
    pub missing: Vec<String>,
}

pub fn read(paths: &[PathBuf]) -> Found {
    let mut f = Found::default();
    for p in paths {
        if let Err(e) = read_one(p, &mut f) {
            f.errors.push(format!("\u{2068}{}\u{2069}: {e}", file_name(&p.to_string_lossy())));
        }
    }
    f
}

fn read_one(path: &Path, f: &mut Found) -> Result<(), String> {
    let meta = std::fs::metadata(path).map_err(|e| e.to_string())?;
    if !meta.is_file() || meta.len() > MAX_FILE {
        return Err(tx("مش من ملفات Termius اللي بنعرفها").into());
    }
    let bytes = std::fs::read(path).map_err(|e| e.to_string())?;
    let text = decode(&bytes).ok_or_else(|| tx("ترميزه مش UTF-8. احفظه من Excel بصيغة CSV UTF-8 وجرّب كمان مرة").to_string())?;

    if is_private_key(&text) {
        let name = file_name(&path.to_string_lossy()).to_string();
        let key = keychain::import(&name, &text)?;
        f.keys.push((name, key));
        return Ok(());
    }
    if let Some((servers, skipped)) = from_csv(&text) {
        f.open_passwords |= servers.iter().any(|s| !s.host.secret.is_empty());
        f.servers.extend(servers);
        f.skipped += skipped;
        return Ok(());
    }
    let (servers, skipped) = from_sshconfig(&text);
    if servers.is_empty() && skipped == 0 {
        return Err(tx("مش من ملفات Termius اللي بنعرفها").into());
    }
    // the keys it names, when they are on this computer
    for s in servers.iter().filter(|s| !s.key_file.is_empty()) {
        let name = file_name(&s.key_file);
        if f.keys.iter().any(|(n, _)| n == name) {
            continue;
        }
        if let Some(text) = key_places(&s.key_file, path).iter().find_map(|p| read_key(p)) {
            match keychain::import(name, &text) {
                Ok(k) => f.keys.push((name.to_string(), k)),
                Err(e) => f.errors.push(format!("\u{2068}{name}\u{2069}: {e}")),
            }
        }
    }
    f.servers.extend(servers);
    f.skipped += skipped;
    Ok(())
}

/// Puts it all in the vault. Servers already here (same address, port and user)
/// and keys already here (same public half) are not touched.
pub fn add(v: &mut Vault, found: Found) -> Added {
    let mut done = Added::default();
    // file name → id in the vault
    let mut ids: Vec<(String, String)> = Vec::new();
    for (name, key) in found.keys {
        let have = v.keys.iter().find(|k| !k.deleted && same_key(&k.public, &key.public)).map(|k| k.id.clone());
        let id = have.unwrap_or_else(|| {
            done.keys += 1;
            v.put_key(key)
        });
        ids.push((name, id));
    }
    for Server { mut host, key_file } in found.servers {
        if v.has_server(&host) {
            done.known += 1;
            continue;
        }
        if !key_file.is_empty() {
            let name = file_name(&key_file);
            // chosen now, or brought in earlier under the same name
            host.key = ids
                .iter()
                .find(|(n, _)| n == name)
                .map(|(_, id)| id.clone())
                .or_else(|| v.keys.iter().find(|k| !k.deleted && k.label == name).map(|k| k.id.clone()))
                .unwrap_or_default();
            if host.key.is_empty() && !done.missing.iter().any(|m| m == name) {
                done.missing.push(name.to_string());
            }
        }
        if host.group.is_empty() {
            host.group = GROUP.into();
        }
        v.put_host(host);
        done.servers += 1;
    }
    done
}

// ------------------------------------------------------------------ the CSV template

/// Servers in Termius's CSV template, and how many rows were left out. None if this is
/// not that kind of file.
fn from_csv(text: &str) -> Option<(Vec<Server>, usize)> {
    // (Excel writes ; instead of , where the comma is the decimal mark)
    let (mut rows, cols) = [',', ';', '\t'].into_iter().find_map(|sep| {
        let rows = csv_rows(text, sep);
        let cols: Vec<String> = rows.first()?.iter().map(|c| c.trim().to_lowercase()).collect();
        cols.iter().any(|c| c == "hostname/ip").then_some((rows, cols))
    })?;
    let mut out = Vec::new();
    let mut skipped = 0;
    for row in rows.drain(1..) {
        let cell = |name: &str| cols.iter().position(|c| c == name).and_then(|i| row.get(i)).map(String::as_str).unwrap_or("");
        let list = |s: &str, sep: char| s.split(sep).map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect::<Vec<_>>();
        let addr = cell("hostname/ip").trim().trim_start_matches('[').trim_end_matches(']').to_string();
        // Mosh starts over SSH, so the same server works; Telnet is something else
        let ssh = matches!(cell("protocol").trim().to_lowercase().as_str(), "" | "ssh" | "mosh");
        let port = port(cell("port"));
        let (true, true, Some(port)) = (ssh, usable(&addr), port) else {
            skipped += 1;
            continue;
        };
        out.push(Server {
            host: Host {
                label: cell("label").trim().to_string(),
                addr,
                port,
                user: cell("username").trim().to_string(),
                // subgroups are written Project/Dev
                group: list(cell("groups"), '/').join("/"),
                tags: list(cell("tags"), ','),
                // (as written: spaces can be part of a password)
                secret: seal(cell("password")),
                ..Default::default()
            },
            key_file: String::new(),
        });
    }
    Some((out, skipped))
}

/// The rows of a CSV that are not blank (RFC 4180: "…" around a field that has the separator, line
/// breaks or quotes in it, and "" for a quote).
fn csv_rows(text: &str, sep: char) -> Vec<Vec<String>> {
    let mut rows: Vec<Vec<String>> = Vec::new();
    let mut row: Vec<String> = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut it = text.chars().peekable();
    while let Some(c) = it.next() {
        match c {
            '"' if quoted && it.peek() == Some(&'"') => {
                it.next();
                field.push('"');
            }
            '"' if quoted => quoted = false,
            _ if quoted => field.push(c),
            '"' if field.is_empty() => quoted = true,
            '\r' if it.peek() == Some(&'\n') => {}
            '\r' | '\n' => {
                row.push(std::mem::take(&mut field));
                rows.push(std::mem::take(&mut row));
            }
            _ if c == sep => row.push(std::mem::take(&mut field)),
            _ => field.push(c),
        }
    }
    row.push(field);
    rows.push(row);
    rows.retain(|r| r.iter().any(|f| !f.trim().is_empty()));
    rows
}

// ------------------------------------------------------------------ termius export-ssh-config

/// Servers in the file `termius export-ssh-config` writes, and how many were left out.
/// It looks like ~/.ssh/config, except that the whole line after "Host" is the label
/// (spaces and all, or nothing).
fn from_sshconfig(text: &str) -> (Vec<Server>, usize) {
    let mut all: Vec<Server> = Vec::new();
    let mut inside = false;
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')) {
        let (k, v) = vault::directive(line).unwrap_or_else(|| (line.to_lowercase(), String::new()));
        if k == "host" || k == "match" {
            inside = k == "host";
            if inside {
                all.push(Server { host: Host { label: v, port: 22, ..Default::default() }, ..Default::default() });
            }
            continue;
        }
        let Some(s) = all.last_mut().filter(|_| inside && !v.is_empty()) else { continue };
        match k.as_str() {
            "hostname" => s.host.addr = v,
            "user" => s.host.user = v,
            // (0 = not a port: left out below)
            "port" => s.host.port = port(&v).unwrap_or(0),
            "identityfile" if s.key_file.is_empty() => s.key_file = v,
            _ => {}
        }
    }
    for s in all.iter_mut().filter(|s| s.host.addr.is_empty()) {
        // no HostName: the name is the address, unless it is a pattern ("Host *")
        if !s.host.label.contains(['*', '?', '!']) {
            s.host.addr = s.host.label.clone();
        }
    }
    all.retain(|s| !s.host.addr.is_empty());
    let before = all.len();
    all.retain(|s| usable(&s.host.addr) && s.host.port != 0);
    let skipped = before - all.len();
    (all, skipped)
}

/// Where a key named in that file may be: where it says, or next to the file
/// (the .termius folder copied from another computer).
fn key_places(key_file: &str, config: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    match key_file.strip_prefix("~/").or_else(|| key_file.strip_prefix("~\\")) {
        Some(rest) => out.extend(vault::home().map(|h| h.join(rest))),
        None => out.push(PathBuf::from(key_file)),
    }
    if let Some(dir) = config.parent() {
        out.push(dir.join("ssh_keys").join(file_name(key_file)));
    }
    out
}

fn read_key(p: &Path) -> Option<String> {
    let small = std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.len() <= MAX_KEY);
    small.then(|| std::fs::read_to_string(p).ok()).flatten().filter(|t| is_private_key(t))
}

// ------------------------------------------------------------------ small things

fn is_private_key(text: &str) -> bool {
    text.trim_start().starts_with("-----BEGIN") && text.contains("PRIVATE KEY")
}

/// UTF-8 (with or without its mark), or the UTF-16 that Excel calls "Unicode text".
/// None for anything else: guessing would quietly spoil passwords.
fn decode(bytes: &[u8]) -> Option<String> {
    match bytes {
        [0xff, 0xfe, rest @ ..] if rest.len() % 2 == 0 => {
            String::from_utf16(&rest.chunks_exact(2).map(|b| u16::from_le_bytes([b[0], b[1]])).collect::<Vec<_>>()).ok()
        }
        [0xef, 0xbb, 0xbf, rest @ ..] => String::from_utf8(rest.to_vec()).ok(),
        _ => String::from_utf8(bytes.to_vec()).ok(),
    }
}

/// "" is the usual port; None if it is not a port at all.
fn port(s: &str) -> Option<u16> {
    match s.trim() {
        "" => Some(22),
        t => t.parse().ok().filter(|p| *p != 0),
    }
}

fn usable(addr: &str) -> bool {
    !addr.is_empty() && !addr.contains(char::is_whitespace)
}

/// The last part of a path from any system.
fn file_name(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// The same public key, whatever the comment after it.
fn same_key(a: &str, b: &str) -> bool {
    a.split_whitespace().take(2).eq(b.split_whitespace().take(2))
}

/// "Added 3 servers and 1 key…", and what else there is to say.
pub fn summary(done: &Added, found_skipped: usize, open_passwords: bool, errors: Vec<String>) -> (String, Vec<String>) {
    let title = match (done.servers, done.keys) {
        (0, 0) => tx("ما في شي جديد نضيفه من Termius").to_string(),
        (n, 0) => tr!("ضفنا من Termius: {} سيرفر", n),
        (0, k) => tr!("ضفنا من Termius: {} مفتاح", k),
        (n, k) => tr!("ضفنا من Termius: {} سيرفر و{} مفتاح", n, k),
    };
    let mut more = Vec::new();
    if done.known > 0 {
        more.push(tr!("{} سيرفر موجود عندك من قبل، وما غيّرناه", done.known));
    }
    if found_skipped > 0 {
        more.push(tr!("تركنا {}: Telnet، أو بدون عنوان أو منفذ صحيح", found_skipped));
    }
    if !done.missing.is_empty() {
        let names: Vec<String> = done.missing.iter().map(|m| format!("\u{2068}{m}\u{2069}")).collect();
        more.push(tr!("مفاتيح مذكورة بالملف وما لقيناها: {}. ضيفها من «المفاتيح»، وبعدها اختارها من «تعديل» السيرفر", names.join(", ")));
    }
    if open_passwords {
        more.push(tx("كلمات السر بملف CSV مكشوفة: امسحه إذا ما عاد بدك ياه").to_string());
    }
    more.extend(errors);
    (title, more)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ssh::vault::unseal;

    /// The template that Termius itself offers for download, word for word.
    const TEMPLATE: &str = "Groups,Label,Tags,Hostname/IP,Protocol,Port,Username,Password\nProject/Dev,Web Server,dev,192.168.1.1,ssh,2300,admin,password123\nProject/Prod,Web Server,prod,serverauditor.com,ssh,,root,\n,Database,\"db,mysql\",db.serverauditor.com,ssh,4567,dbuser,";

    fn folder(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rattib-termius-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("ssh_keys")).unwrap();
        d
    }

    fn write(p: PathBuf, text: impl AsRef<[u8]>) -> PathBuf {
        std::fs::write(&p, text).unwrap();
        p
    }

    #[test]
    fn the_csv_template() {
        let (s, skipped) = from_csv(TEMPLATE).unwrap();
        assert_eq!((s.len(), skipped), (3, 0));
        let h = &s[0].host;
        assert_eq!((h.label.as_str(), h.group.as_str(), h.target().as_str()), ("Web Server", "Project/Dev", "admin@192.168.1.1:2300"));
        assert_eq!(unseal(&h.secret).as_deref(), Some("password123"));
        assert_eq!((s[1].host.port, s[1].host.secret.as_str()), (22, ""));
        assert_eq!((s[2].host.tags.clone(), s[2].host.group.as_str()), (vec!["db".to_string(), "mysql".to_string()], ""));
    }

    #[test]
    fn csv_as_people_and_excel_write_it() {
        // ; and CRLF, columns moved, quotes and spaces in a password, rows we cannot use, a blank row
        let csv = "Label;Hostname/IP;Password;Port;Protocol;Username\r\n\
            a;10.0.0.1;\" p;\"\"w \";;SSH;root\r\n\
            old;10.0.0.2;;;telnet;\r\n\
            none;;;;ssh;\r\n\
            bad;10.0.0.3;;70000;ssh;\r\n\
            ;;;;;\r\n\
            six;[fe80::1];;2222;mosh;me\r\n";
        let (s, skipped) = from_csv(csv).unwrap();
        assert_eq!((s.len(), skipped), (2, 3));
        assert_eq!(unseal(&s[0].host.secret).as_deref(), Some(" p;\"w "));
        assert_eq!((s[1].host.addr.as_str(), s[1].host.port), ("fe80::1", 2222));
        // some other table
        assert!(from_csv("name,ip\nx,10.0.0.1\n").is_none());
        assert!(from_csv("").is_none());
    }

    #[test]
    fn encodings() {
        let le: Vec<u8> = [0xff, 0xfe].into_iter().chain("Hostname/IP\tLabel\nخ.example\tخادم\n".encode_utf16().flat_map(u16::to_le_bytes)).collect();
        assert_eq!(from_csv(&decode(&le).unwrap()).unwrap().0[0].host.label, "خادم");
        assert_eq!(decode(b"\xef\xbb\xbfGroups").as_deref(), Some("Groups"));
        assert_eq!(decode(b"p\xe4ss"), None);
    }

    #[test]
    fn the_command_line_tools_file() {
        // as termius-cli 1.2.15 writes it; the second host has no label
        let cfg = "\nHost My Web Server\n    hostname 10.0.0.5\n    user deploy\n    port 2200\n    identityfile ~/.termius/ssh_keys/work key\n\nHost \n    hostname db.example\n    port 22\n\nHost *\n    ServerAliveInterval 30\nHost plain\nHost x\n  HostName y\n  Port none\n";
        let (s, skipped) = from_sshconfig(cfg);
        assert_eq!((s.len(), skipped), (3, 1));
        assert_eq!((s[0].host.label.as_str(), s[0].host.target().as_str()), ("My Web Server", "deploy@10.0.0.5:2200"));
        assert_eq!(s[0].key_file, "~/.termius/ssh_keys/work key");
        assert_eq!((s[1].host.title().as_str(), s[1].host.user.as_str()), ("db.example", ""));
        assert_eq!(s[2].host.addr, "plain");
        assert_eq!(from_sshconfig("just some notes\nabout nothing\n").0.len(), 0);
    }

    #[test]
    fn files_to_vault_and_again() {
        let d = folder("vault");
        let pem = |label: &str| unseal(&keychain::generate(label).unwrap().secret).unwrap();
        write(d.join("ssh_keys").join("work key"), pem("work"));
        let paths = vec![
            // the key is found next to the file, as in a copied .termius folder
            write(d.join("sshconfig"), "Host web\n    hostname 10.0.0.5\n    user deploy\n    identityfile ~/.termius/ssh_keys/work key\nHost db\n    hostname 10.0.0.6\n    identityfile C:\\Users\\me\\.termius\\ssh_keys\\other\n"),
            write(d.join("hosts.csv"), format!("\u{feff}{TEMPLATE}\nX,same,,10.0.0.5,ssh,22,deploy,pw")),
            write(d.join("other"), pem("other")),
            write(d.join("notes.txt"), "hello"),
        ];
        let found = read(&paths);
        assert_eq!(found.errors.len(), 1, "{:?}", found.errors);
        assert!(found.open_passwords && found.errors[0].contains("notes.txt"));
        let mut v = Vault::default();
        assert_eq!(add(&mut v, found), Added { servers: 5, keys: 2, known: 1, missing: vec![] });

        let host = |addr: &str| v.hosts.iter().find(|h| h.addr == addr).unwrap();
        assert_eq!(v.key(&host("10.0.0.5").key).unwrap().label, "work key");
        assert_eq!(v.key(&host("10.0.0.6").key).unwrap().label, "other");
        assert_eq!((host("10.0.0.5").group.as_str(), host("192.168.1.1").group.as_str()), ("Termius", "Project/Dev"));
        // a second time changes nothing
        assert_eq!(add(&mut v, read(&paths)), Added { known: 6, ..Default::default() });
        assert_eq!((v.hosts.len(), v.keys.len()), (5, 2));
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_key_that_is_not_there() {
        let (servers, _) = from_sshconfig("Host a\n hostname 10.0.0.1\n identityfile /nowhere/gone\nHost b\n hostname 10.0.0.2\n identityfile /nowhere/gone\n");
        let mut v = Vault::default();
        let done = add(&mut v, Found { servers, ..Default::default() });
        assert_eq!(done, Added { servers: 2, missing: vec!["gone".into()], ..Default::default() });
        assert!(v.hosts.iter().all(|h| h.key.is_empty()));
        let (_, more) = summary(&done, 0, false, vec![]);
        assert!(more.len() == 1 && more[0].contains("gone"), "{more:?}");
    }
}
