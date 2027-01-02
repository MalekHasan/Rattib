//! The security check. ServerGuard (serverguard/, written in Go) looks at a server's
//! settings the way the known hardening standards do (CIS, STIG, NIST, PCI-DSS). It
//! travels inside Rattib; for a check it is copied to the server over the SSH connection
//! that is there already, runs for a moment, and what it found comes back.
//!
//! On the server it gets a folder of its own that only this user may enter. The folder
//! goes when the check ends, also when it is stopped and when the connection breaks. It
//! only reads: no setting is changed. Much of what matters can only be read by root, so it
//! runs as root where it may (sudo); the password goes into sudo's input, never on a
//! command line.

pub mod export;
pub mod text;

use super::conn::Client;
use super::files;
use crate::i18n::tx;
use russh::client::Handle;
use russh::ChannelMsg;
use serde::Deserialize;
use std::collections::HashMap;
use std::io::Read;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub type Conn = Arc<Handle<Client>>;

// ------------------------------------------------------------------ what comes back

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "UPPERCASE")]
pub enum Severity {
    #[default]
    Info,
    Low,
    Medium,
    High,
    Critical,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "UPPERCASE")]
pub enum Status {
    /// in place
    Pass,
    /// missing, or wrong
    Fail,
    /// partly in place, or for a person to judge
    Warn,
    /// does not apply here, or could not be read
    #[default]
    Skip,
    /// a list to look through, neither good nor bad
    Info,
    Error,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Report {
    pub version: String,
    pub host: HostInfo,
    /// RFC 3339, in the server's own time
    pub started_at: String,
    pub summary: Summary,
    pub findings: Vec<Finding>,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct HostInfo {
    pub hostname: String,
    pub os: OsInfo,
    pub kernel: String,
    /// (an administrator, on Windows)
    pub run_as_root: bool,
    pub platform: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct OsInfo {
    pub pretty_name: String,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Summary {
    pub passed: u32,
    pub failed: u32,
    pub warnings: u32,
    pub skipped: u32,
    pub info: u32,
    pub errors: u32,
    /// 0 to 100
    pub score: f64,
    pub grade: String,
    pub failed_by_severity: HashMap<String, u32>,
    /// nothing critical or high is missing, and the score is 85 or more
    #[serde(rename = "enterprise_baseline_met")]
    pub met: bool,
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
pub struct Finding {
    pub id: String,
    pub category: String,
    pub category_name: String,
    pub title: String,
    pub severity: Severity,
    pub status: Status,
    pub details: Vec<String>,
    pub rationale: String,
    pub remediation: String,
    pub references: Vec<String>,
}

impl Report {
    pub fn windows(&self) -> bool {
        self.host.platform == "windows"
    }

    /// What is missing or needs a look, most urgent first.
    pub fn plan(&self) -> Vec<&Finding> {
        let mut v: Vec<&Finding> = self.findings.iter().filter(|f| matches!(f.status, Status::Fail | Status::Warn)).collect();
        v.sort_by(|a, b| b.severity.cmp(&a.severity).then((a.status != Status::Fail).cmp(&(b.status != Status::Fail))).then_with(|| a.id.cmp(&b.id)));
        v
    }

    pub fn missing(&self, severity: Severity) -> u32 {
        self.findings.iter().filter(|f| f.status == Status::Fail && f.severity == severity).count() as u32
    }

    /// What a check of a small web server finds (shortened).
    #[cfg(any(test, feature = "shots"))]
    pub fn sample() -> Report {
        Report::read(include_bytes!("sample.json")).expect("the sample is a report")
    }

    /// Reads ServerGuard's JSON. It comes from the server, which may be anybody's by now:
    /// it is plain text, of a sensible length, and nothing in it can pass for something else.
    fn read(out: &[u8]) -> Option<Report> {
        // (a server can print a greeting of its own before every command)
        let tool = find(out, b"\"tool\"")?;
        let at = out[..tool].iter().rposition(|b| !b.is_ascii_whitespace()).filter(|i| out[*i] == b'{')?;
        let mut r: Report = serde_json::Deserializer::from_slice(&out[at..]).into_iter().next()?.ok()?;
        if r.findings.is_empty() {
            return None;
        }
        r.findings.truncate(1000);
        r.summary.score = r.summary.score.clamp(0.0, 100.0);
        for s in [&mut r.version, &mut r.started_at, &mut r.summary.grade, &mut r.host.hostname, &mut r.host.kernel, &mut r.host.platform, &mut r.host.os.pretty_name] {
            *s = plain(s, 200, false);
        }
        for f in &mut r.findings {
            for s in [&mut f.id, &mut f.category, &mut f.category_name, &mut f.title] {
                *s = plain(s, 300, false);
            }
            f.rationale = plain(&f.rationale, 2000, false);
            f.remediation = plain(&f.remediation, 20_000, true);
            f.details.truncate(80);
            f.details.iter_mut().for_each(|d| *d = plain(d, 1000, false));
            f.references.truncate(20);
            f.references.iter_mut().for_each(|d| *d = plain(d, 300, false));
        }
        Some(r)
    }
}

/// Text without control characters, and without the invisible ones that make a line read
/// differently from what it is. `lines`: line ends and tabs stay (for commands).
fn plain(s: &str, max: usize, lines: bool) -> String {
    let odd = |c: char| c.is_control() || matches!(c, '\u{200B}'..='\u{200F}' | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}');
    s.chars().filter(|c| *c != '\r').map(|c| if lines && matches!(c, '\n' | '\t') || !odd(c) { c } else { ' ' }).take(max).collect()
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

// ------------------------------------------------------------------ commands on the server

struct Ran {
    /// None: it ended some other way (the connection broke)
    code: Option<u32>,
    out: Vec<u8>,
    err: Vec<u8>,
}

impl Ran {
    fn ok(&self) -> bool {
        self.code == Some(0)
    }
    /// What the command complained about, in one line.
    fn why(&self) -> String {
        let said = String::from_utf8_lossy(&self.err);
        let line = said.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with(MARK)).next_back().unwrap_or("");
        plain(line, 300, false)
    }
}

/// How one command is run.
struct Job<'a> {
    cmd: &'a str,
    input: &'a [u8],
    /// its input stays open after that: it ends when we let go
    hold: bool,
    limit: Duration,
    cancel: &'a AtomicBool,
    /// bytes of the input that are on their way
    sent: &'a (dyn Fn(usize) + Send + Sync),
    /// every line of its error output
    line: &'a (dyn Fn(&str) + Send + Sync),
}

/// More than any report: a server that keeps talking is cut off.
const MAX_OUT: usize = 32 * 1024 * 1024;

fn lost() -> String {
    tx("انقطع الاتصال بالسيرفر.").into()
}

/// Runs a command in a channel of its own (the terminal does not see it, and it does not
/// land in the shell's history). Err: it could not run, took too long, or "cancelled".
async fn exec(conn: &Conn, job: Job<'_>) -> Result<Ran, String> {
    let ch = conn.channel_open_session().await.map_err(|e| tr!("السيرفر ما سمح بجلسة ثانية على نفس الاتصال: {}", e))?;
    ch.exec(true, job.cmd).await.map_err(|e| e.to_string())?;
    let (mut rd, wr) = ch.split();
    let send = async {
        let mut n = 0;
        for part in job.input.chunks(32 * 1024) {
            wr.data_bytes(part.to_vec()).await?;
            n += part.len();
            (job.sent)(n);
        }
        if !job.hold {
            wr.eof().await?;
        }
        Ok::<_, russh::Error>(())
    };
    tokio::pin!(send);
    let mut sending = true;
    let mut ran = Ran { code: None, out: Vec::new(), err: Vec::new() };
    let (mut started, mut ended) = (Instant::now(), None::<Instant>);
    let mut told = 0;
    let mut tick = tokio::time::interval(Duration::from_millis(150));
    loop {
        let stop = if job.cancel.load(Relaxed) {
            Some("cancelled".to_string())
        } else if started.elapsed() > job.limit {
            Some(tx("السيرفر طوّل كثير وما خلّص.").into())
        } else if ran.out.len() + ran.err.len() > MAX_OUT {
            Some(tx("السيرفر رجّع شي مش مفهوم.").into())
        } else {
            None
        };
        if let Some(why) = stop {
            // (this closes its input and output: ServerGuard stops then, and its folder goes)
            let _ = wr.close().await;
            return Err(why);
        }
        tokio::select! {
            // (a write that fails: the command is gone, and the reading end knows why)
            _ = &mut send, if sending => {
                sending = false;
                started = Instant::now();
            }
            m = rd.wait() => match m {
                Some(ChannelMsg::Data { data }) => ran.out.extend_from_slice(&data),
                Some(ChannelMsg::ExtendedData { data, .. }) => {
                    ran.err.extend_from_slice(&data);
                    while let Some(n) = ran.err[told..].iter().position(|b| *b == b'\n') {
                        (job.line)(String::from_utf8_lossy(&ran.err[told..told + n]).trim_end());
                        told += n + 1;
                    }
                }
                Some(ChannelMsg::ExitStatus { exit_status }) => {
                    ran.code = Some(exit_status);
                    ended = Some(Instant::now());
                }
                Some(ChannelMsg::Failure) => return Err(tx("السيرفر ما بيسمح بتشغيل أوامر على هالاتصال.").into()),
                Some(ChannelMsg::Close) | None => break,
                _ => {}
            },
            // (to look at the clock and at "stop" while nothing comes)
            _ = tick.tick() => {
                // it ended, but something it started still holds the channel
                if ended.is_some_and(|t| t.elapsed() > Duration::from_secs(3)) {
                    let _ = wr.close().await;
                    break;
                }
            }
        }
    }
    Ok(ran)
}

static NEVER: AtomicBool = AtomicBool::new(false);

/// A short command.
async fn quick(conn: &Conn, cmd: &str, input: &[u8]) -> Result<Ran, String> {
    exec(conn, Job { cmd, input, hold: false, limit: Duration::from_secs(40), cancel: &NEVER, sent: &|_| {}, line: &|_| {} }).await
}

/// One word for the server's shell, whatever shell that is.
fn quote(s: &str) -> String {
    format!("'{}'", s.replace('\'', r"'\''"))
}

/// A PowerShell script as one command that cmd.exe and PowerShell both read the same way.
fn powershell(script: &str) -> String {
    use base64::Engine;
    let script = format!("$ProgressPreference='SilentlyContinue'; {script}");
    let wide: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    // (-OutputFormat: or what it complains about comes as XML)
    format!("powershell -NoLogo -NoProfile -NonInteractive -OutputFormat Text -EncodedCommand {}", base64::engine::general_purpose::STANDARD.encode(wide))
}

/// Our scripts answer in lines like "rattib:arch=x86_64": anything else is the server's own chatter.
fn facts(out: &[u8]) -> HashMap<String, String> {
    String::from_utf8_lossy(out)
        .lines()
        .filter_map(|l| l.trim().strip_prefix("rattib:")?.split_once('='))
        .map(|(k, v)| (k.to_string(), plain(v.trim(), 300, false)))
        .collect()
}

// ------------------------------------------------------------------ the server

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Server {
    pub windows: bool,
    /// as it calls itself: x86_64, aarch64, AMD64…
    pub arch: String,
    /// "Ubuntu 24.04.1 LTS"
    pub name: String,
    /// who we are there
    pub user: String,
    /// signed in as root, or as an administrator on Windows
    pub root: bool,
    /// there is a sudo to ask
    pub sudo: bool,
    /// the port this connection comes in through, seen from there (a router in between may
    /// have another one for us; 0 = it does not say)
    pub port: u16,
    /// too old for ServerGuard (Windows Server 2012, and older)
    old: bool,
    gzip: bool,
    nice: bool,
}

const LOOK: &str = r#"LC_ALL=C; export LC_ALL
say() { printf 'rattib:%s=%s\n' "$1" "$2"; }
say os "$(uname -s)"
say arch "$(uname -m)"
say uid "$(id -u)"
say user "$(id -un)"
say port "${SSH_CONNECTION##* }"
for f in /etc/os-release /usr/lib/os-release; do
  [ -r "$f" ] && { say name "$(. "$f" 2>/dev/null; printf %s "$PRETTY_NAME")"; break; }
done
for c in sudo gzip nice; do
  command -v "$c" >/dev/null 2>&1 && say "$c" 1
done
exit 0
"#;

const LOOK_WINDOWS: &str = r#"$ErrorActionPreference='SilentlyContinue'
$me=New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
$v=Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
'rattib:os=Windows'
'rattib:arch='+$env:PROCESSOR_ARCHITECTURE
'rattib:admin='+[int]$me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
'rattib:user='+$env:USERNAME
'rattib:port='+"$env:SSH_CONNECTION".Split(' ')[-1]
'rattib:old='+[int]([Environment]::OSVersion.Version.Major -lt 10)
'rattib:name='+$v.ProductName"#;

/// What kind of server this is, and who we are on it. Nothing is changed or left there.
pub async fn look(conn: &Conn) -> Result<Server, String> {
    let r = quick(conn, "sh -s", LOOK.as_bytes()).await?;
    let mut f = facts(&r.out);
    let first = r.why();
    // (no "sh": Windows. Or one that came with Git, on Windows all the same)
    if f.get("os").is_none_or(|os| os.contains("_NT")) {
        let r = quick(conn, &powershell(LOOK_WINDOWS), b"").await?;
        f = facts(&r.out);
    }
    let has = |k: &str| f.get(k).is_some_and(|v| v == "1");
    let get = |k: &str| f.get(k).cloned().unwrap_or_default();
    let port = get("port").parse().unwrap_or(0);
    match get("os").as_str() {
        "Linux" => Ok(Server { windows: false, arch: get("arch"), name: get("name"), user: get("user"), root: get("uid") == "0", sudo: has("sudo"), port, old: false, gzip: has("gzip"), nice: has("nice") }),
        "Windows" => Ok(Server { windows: true, arch: get("arch"), name: get("name"), user: get("user"), root: has("admin"), port, old: has("old"), ..Default::default() }),
        "" => Err(tr!("ما قدرنا نشغّل أوامر على هالسيرفر، فما منقدر نفحصه. {}", first).trim().into()),
        os => Err(tr!("الفحص بيدعم سيرفرات Linux و Windows بس، وهاد \u{2066}{}\u{2069}.", os)),
    }
}

/// What sudo says to this user.
#[derive(Clone, Debug, PartialEq)]
pub enum Sudo {
    Yes,
    /// it wants a password, or the one given is wrong
    Password,
    /// not for this user
    No(String),
}

/// Asks sudo, with a password or without one. (-k: what was typed in another session does
/// not count, and this one is not remembered either.)
pub async fn sudo(conn: &Conn, password: Option<&str>) -> Result<Sudo, String> {
    let r = match password {
        None => quick(conn, "env LC_ALL=C sudo -n true", b"").await?,
        Some(p) => quick(conn, "env LC_ALL=C sudo -k -S -p '' true", format!("{p}\n").as_bytes()).await?,
    };
    if r.ok() {
        return Ok(Sudo::Yes);
    }
    if r.code.is_none() {
        return Err(lost());
    }
    Ok(refused(&String::from_utf8_lossy(&r.err)))
}

fn refused(said: &str) -> Sudo {
    let no = ["not in the sudoers", "not allowed", "may not run sudo", "must have a tty", "must be owned by", "account validation failure", "expired"];
    let lines: Vec<&str> = said.lines().map(str::trim).filter(|l| !l.is_empty()).collect();
    if let Some(l) = lines.iter().find(|l| no.iter().any(|n| l.contains(n))) {
        return Sudo::No(plain(l, 200, false));
    }
    if lines.iter().any(|l| ["password", "try again", "incorrect", "authentication"].iter().any(|n| l.contains(n))) {
        return Sudo::Password;
    }
    Sudo::No(plain(lines.last().unwrap_or(&""), 200, false))
}

// ------------------------------------------------------------------ the check

/// Who ServerGuard runs as.
#[derive(Clone, PartialEq)]
pub enum As {
    /// whoever signed in
    Me,
    /// root, through a sudo that asks for nothing
    Sudo,
    /// root, through sudo with this password
    Password(String),
}

pub struct How {
    pub who: As,
    /// Linux: also walk through all files (up to two minutes). Windows: also ask Windows
    /// Update what is missing (up to five).
    pub deep: bool,
}

/// How far it is.
#[derive(Clone, Debug, PartialEq)]
pub enum Step {
    /// ServerGuard is on its way to the server (0 to 1)
    Copying(f32),
    /// checks done, of how many, and the one it is at
    Checking(u32, u32, String),
}

pub type Progress<'a> = &'a (dyn Fn(Step) + Send + Sync);

const MARK: &str = "SGPROGRESS ";

fn step(line: &str) -> Option<Step> {
    // (Windows can wrap what a program says in words of its own)
    let rest = &line[line.find(MARK)? + MARK.len()..];
    let mut p = rest.splitn(3, ' ');
    let (done, total) = (p.next()?.parse().ok()?, p.next()?.parse().ok()?);
    Some(Step::Checking(done, total, plain(p.next().unwrap_or(""), 300, false)))
}

/// ServerGuard for this server, packed (gzip).
fn program(s: &Server) -> Result<&'static [u8], String> {
    if s.old {
        // (and that is the worst about this server: nothing else has to be looked at first)
        return Err(tr!("الفحص بيشتغل على Windows Server 2016 وأحدث، وهاد \u{2066}{}\u{2069}: مايكروسوفت ما عادت تبعتله تحديثات أمنية، فأهم خطوة لأمانه إنك ترقّيه.", s.name));
    }
    let packed: &[u8] = match (s.windows, s.arch.to_lowercase().as_str()) {
        (false, "x86_64" | "amd64") => include_bytes!(concat!(env!("OUT_DIR"), "/serverguard-linux-amd64.gz")),
        (false, "aarch64" | "arm64") => include_bytes!(concat!(env!("OUT_DIR"), "/serverguard-linux-arm64.gz")),
        (true, "amd64") => include_bytes!(concat!(env!("OUT_DIR"), "/serverguard-windows-amd64.gz")),
        _ => return Err(tr!("معالج هالسيرفر (\u{2066}{}\u{2069}) مش مدعوم: الفحص بيشتغل على \u{2066}x86-64\u{2069} و\u{2066}ARM64\u{2069}.", s.arch)),
    };
    if packed.is_empty() {
        return Err(tx("هالنسخة من «رتّب» انبنت بدون برنامج الفحص: بده Go وقت البناء.").into());
    }
    Ok(packed)
}

fn unpacked(packed: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    flate2::read::GzDecoder::new(packed).read_to_end(&mut v).expect("packed by our own build");
    v
}

/// Checks the server. Err("cancelled") when it was stopped.
pub async fn run(conn: &Conn, s: &Server, how: &How, progress: Progress<'_>, cancel: &AtomicBool) -> Result<Report, String> {
    let packed = program(s)?;
    progress(Step::Copying(0.0));
    let dir = place(conn, s).await?;
    let r = if s.windows { check_windows(conn, &dir, packed, how, progress, cancel).await } else { check_linux(conn, s, &dir, packed, how, progress, cancel).await };
    // (gone by itself on Linux by now; this is for the check that never started)
    if r.as_ref().err() != Some(&lost()) {
        let tidy = if s.windows { powershell(&TIDY_WINDOWS.replace("DIR", &dir)) } else { format!("rm -rf {}", quote(&dir)) };
        let _ = quick(conn, &tidy, b"").await;
    }
    r
}

/// A folder for ServerGuard, for this user only, somewhere programs may run (hardened
/// servers do not allow that in /tmp). What an earlier check had to leave behind goes first.
const PLACE: &str = r#"umask 077
for b in /var/tmp /tmp "$HOME" /dev/shm; do
  case $b in /*) ;; *) continue ;; esac
  [ -d "$b" ] && [ -w "$b" ] || continue
  find "$b" -maxdepth 1 -name '.rattib-check.*' -user "$(id -u)" -mmin +120 -exec rm -rf {} + 2>/dev/null
  d=$(mktemp -d "$b/.rattib-check.XXXXXX" 2>/dev/null) || continue
  printf '#!/bin/sh\nexit 0\n' >"$d/try" && chmod 700 "$d/try" && "$d/try" 2>/dev/null && rm -f "$d/try" && {
    printf 'rattib:dir=%s\n' "$d"
    exit 0
  }
  rm -rf "$d"
done
"#;

/// The same on Windows, in a folder whose name needs no quotes: the command that starts
/// ServerGuard has to mean the same to cmd.exe and to PowerShell. That can be a folder
/// where others may write too, so ours is made closed to them from its first moment, and
/// what is cleared away is only what we left there: a folder that somebody else named like
/// ours could lead anywhere.
const PLACE_WINDOWS: &str = r#"$ErrorActionPreference='Stop'
$me=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$t=[IO.Path]::GetTempPath()
if ($t -match '[^A-Za-z0-9_:\\.~-]') { $t=$env:SystemRoot+'\Temp\' }
Get-ChildItem -LiteralPath $t -Filter 'rattib-check-*' -Directory -ErrorAction SilentlyContinue | Where-Object {
  try { $_.LastWriteTime -lt (Get-Date).AddHours(-2) -and ($me,'S-1-5-32-544') -contains $_.GetAccessControl().GetOwner([Security.Principal.SecurityIdentifier]).Value } catch { $false }
} | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue
$d=$t+'rattib-check-'+[Guid]::NewGuid().ToString('N')
$a=New-Object Security.AccessControl.DirectorySecurity
$a.SetSecurityDescriptorSddlForm('D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FA;;;'+$me+')')
[void][IO.Directory]::CreateDirectory($d,$a)
'rattib:dir='+$d"#;

/// (a program that was told to stop is still there for a moment, and cannot be removed then)
const TIDY_WINDOWS: &str = r#"foreach ($i in 1..40) {
  Remove-Item -LiteralPath 'DIR' -Recurse -Force -ErrorAction SilentlyContinue
  if (-not (Test-Path -LiteralPath 'DIR')) { break }
  Start-Sleep -Milliseconds 250
}"#;

async fn place(conn: &Conn, s: &Server) -> Result<String, String> {
    let r = if s.windows { quick(conn, &powershell(PLACE_WINDOWS), b"").await? } else { quick(conn, "sh -s", PLACE.as_bytes()).await? };
    let dir = facts(&r.out).remove("dir").unwrap_or_default();
    // it goes into commands, one of which removes it
    let name = dir.rsplit(['/', '\\']).next().unwrap_or("");
    let ok = if s.windows { dir.as_bytes().get(1) == Some(&b':') && dir.chars().all(|c| c.is_ascii_alphanumeric() || "_:\\.~-".contains(c)) } else { dir.starts_with('/') };
    if !ok || !(name.starts_with(".rattib-check.") || name.starts_with("rattib-check-")) {
        return Err(tr!("ما لقينا مكان عالسيرفر بيسمح نشغّل منه برنامج الفحص. {}", r.why()).trim().into());
    }
    Ok(dir)
}

/// Why ServerGuard gave no report.
fn failed(r: &Ran) -> String {
    match r.code {
        None => lost(),
        Some(_) => tr!("برنامج الفحص ما اشتغل عالسيرفر. {}", r.why()).trim().into(),
    }
}

/// (the whole check: its own limits for single steps are far below this)
const LIMIT: Duration = Duration::from_secs(20 * 60);

async fn check_linux(conn: &Conn, s: &Server, dir: &str, packed: &[u8], how: &How, progress: Progress<'_>, cancel: &AtomicBool) -> Result<Report, String> {
    let raw;
    let (unpack, bytes) = if s.gzip {
        ("gzip -dc", packed)
    } else {
        raw = unpacked(packed);
        ("cat", raw.as_slice())
    };
    let to = quote(&format!("{dir}/serverguard"));
    let sent = |n: usize| progress(Step::Copying(n as f32 / bytes.len() as f32));
    let copy = format!("sh -c 'umask 077; {unpack} >\"$1\" && chmod 700 \"$1\"' sh {to}");
    let r = exec(conn, Job { cmd: &copy, input: bytes, hold: false, limit: Duration::from_secs(300), cancel, sent: &sent, line: &|_| {} }).await?;
    if !r.ok() {
        return Err(failed(&r));
    }
    let (sudo, input) = match &how.who {
        As::Me => ("", String::new()),
        As::Sudo => ("sudo -n ", String::new()),
        As::Password(p) => ("sudo -k -S -p \"\" ", format!("{p}\n")),
    };
    // politely: this server has work of its own to do
    let nice = if s.nice { "nice -n 10 " } else { "" };
    let walk = if how.deep { "" } else { " -no-fs-scan" };
    // (sudo forgets how we came in, and the firewall rules it suggests must not shut us out)
    let port = if s.port == 0 { String::new() } else { format!(" -ssh-port {}", s.port) };
    // the folder goes when ServerGuard ends, whatever ended it
    let cmd = format!(
        "sh -c 'LC_ALL=C; export LC_ALL; trap \"rm -rf \\\"$0\\\"\" EXIT; trap \"exit 143\" HUP INT TERM; {sudo}{nice}\"$0/serverguard\" \"$@\"' {} -json - -quiet -no-color -progress -stop-with-stdin{port}{walk}",
        quote(dir)
    );
    let line = |l: &str| {
        if let Some(s) = step(l) {
            progress(s);
        }
    };
    let r = exec(conn, Job { cmd: &cmd, input: input.as_bytes(), hold: true, limit: LIMIT, cancel, sent: &|_| {}, line: &line }).await?;
    Report::read(&r.out).ok_or_else(|| failed(&r))
}

async fn check_windows(conn: &Conn, dir: &str, packed: &[u8], how: &How, progress: Progress<'_>, cancel: &AtomicBool) -> Result<Report, String> {
    // (SFTP writes a drive's folder as /C:/Windows)
    let at = |name: &str| format!("/{}/{name}", dir.replace('\\', "/"));
    let program = unpacked(packed);
    let sftp = files::open(conn.clone()).await?;
    let sent = |n: usize| progress(Step::Copying(n as f32 / program.len() as f32));
    sftp.put(&at("serverguard.exe"), &program, &sent, cancel).await?;
    let wu = if how.deep { "" } else { " -no-wu" };
    // (what it writes on its way lands in the folder too. And when it did not get to its end, the
    // folder goes at once: there may be nobody left to ask for it)
    let cmd = format!("cmd /c \"set TMP={dir}&& {dir}\\serverguard.exe -json {dir}\\report.json -quiet -no-color -progress -stop-with-stdin{wu} || rd /s /q {dir}\"");
    let line = |l: &str| {
        if let Some(s) = step(l) {
            progress(s);
        }
    };
    let r = exec(conn, Job { cmd: &cmd, input: b"", hold: true, limit: LIMIT, cancel, sent: &|_| {}, line: &line }).await?;
    match sftp.read(&at("report.json"), MAX_OUT as u64).await {
        Ok(json) => Report::read(&json).ok_or_else(|| failed(&r)),
        Err(_) => Err(failed(&r)),
    }
}

#[cfg(test)]
mod live;

#[cfg(test)]
mod tests {
    use super::*;

    /// A real report, shortened: one check of each kind, and a file somebody named in bad faith.
    pub const SAMPLE: &str = r#"Welcome to web01!
{
  "tool": "ServerGuard",
  "version": "1.2.0",
  "host": {
    "hostname": "web01",
    "os": { "id": "ubuntu", "name": "Ubuntu", "pretty_name": "Ubuntu 24.04.1 LTS", "version_id": "24.04", "family": "debian" },
    "kernel": "6.8.0-45-generic",
    "run_as_root": true,
    "in_container": false,
    "audit_root": "/",
    "platform": "linux"
  },
  "started_at": "2027-01-02T08:22:33.123456789+02:00",
  "duration_ms": 1892,
  "summary": { "total": 7, "passed": 1, "failed": 3, "warnings": 1, "skipped": 1, "info": 1, "errors": 0, "score": 41.7, "grade": "F",
    "failed_by_severity": { "CRITICAL": 1, "HIGH": 1, "LOW": 1 }, "enterprise_baseline_met": false, "enterprise_baseline_reason": "1 critical control(s) failing" },
  "findings": [
    { "id": "SSH-06", "category": "ssh", "category_name": "SSH Server", "title": "SSH X11 forwarding is disabled", "severity": "LOW", "status": "FAIL", "details": ["x11forwarding yes (effective, sshd -T)"], "rationale": "X11", "remediation": "echo one\necho two", "references": ["CIS 5.2.x"], "duration_ms": 1 },
    { "id": "FW-06", "category": "firewall", "category_name": "Firewall", "title": "Outbound (egress) traffic is restricted", "severity": "HIGH", "status": "WARN", "rationale": "w", "duration_ms": 0 },
    { "id": "SSH-02", "category": "ssh", "category_name": "SSH Server", "title": "SSH password authentication is disabled (keys only)", "severity": "HIGH", "status": "FAIL", "details": ["passwordauthentication yes"], "rationale": "w", "remediation": "PasswordAuthentication no", "duration_ms": 0 },
    { "id": "FILE-07", "category": "files", "category_name": "File Permissions", "title": "No unexpected SUID/SGID executables", "severity": "CRITICAL", "status": "FAIL", "details": ["/tmp/<img src=x onerror=alert(1)>\u202egnp.exe", "/tmp/a\nrm -rf /\u001b[2J"], "rationale": "w", "remediation": "chmod u-s '/tmp/<b>'", "duration_ms": 0 },
    { "id": "KRN-01", "category": "kernel", "category_name": "Kernel Hardening", "title": "ASLR", "severity": "HIGH", "status": "PASS", "details": ["kernel.randomize_va_space = 2"], "duration_ms": 0 },
    { "id": "CTR-01", "category": "containers", "category_name": "Containers", "title": "Docker API is not exposed over TCP without TLS", "severity": "CRITICAL", "status": "SKIP", "details": ["Docker is not installed"], "duration_ms": 0 },
    { "id": "NET-10", "category": "network", "category_name": "Network Stack & Exposure", "title": "Inventory", "severity": "INFO", "status": "INFO", "details": ["tcp  0.0.0.0:80 (nginx)"], "duration_ms": 0 }
  ]
}
"#;

    #[test]
    fn reads_a_report() {
        let r = Report::read(SAMPLE.as_bytes()).unwrap();
        assert_eq!((r.host.hostname.as_str(), r.summary.score, r.summary.grade.as_str(), r.summary.met), ("web01", 41.7, "F", false));
        // most urgent first, and what is missing before what needs a look
        assert_eq!(r.plan().iter().map(|f| f.id.as_str()).collect::<Vec<_>>(), ["FILE-07", "SSH-02", "FW-06", "SSH-06"]);
        assert_eq!((r.missing(Severity::Critical), r.missing(Severity::High), r.missing(Severity::Medium)), (1, 1, 0));
        // the lines of a command stay lines; names cannot reorder, hide or add any
        let f = |id: &str| r.findings.iter().find(|f| f.id == id).unwrap();
        assert_eq!(f("SSH-06").remediation, "echo one\necho two");
        assert_eq!(f("FILE-07").details, ["/tmp/<img src=x onerror=alert(1)> gnp.exe", "/tmp/a rm -rf / [2J"]);

        assert!(Report::read(SAMPLE.replace('\n', "\r\n").as_bytes()).is_some());
        assert!(Report::read(b"").is_none());
        assert!(Report::read(b"bash: serverguard: cannot execute").is_none());
        assert!(Report::read(&SAMPLE.as_bytes()[..SAMPLE.len() / 2]).is_none(), "half a report is none");
    }

    #[test]
    fn progress_lines() {
        assert_eq!(step("SGPROGRESS 3 130 Firewall rules persist across reboots"), Some(Step::Checking(3, 130, "Firewall rules persist across reboots".into())));
        assert_eq!(step("serverguard.exe : SGPROGRESS 20 20 "), Some(Step::Checking(20, 20, String::new())));
        for other in ["", "SGPROGRESS", "SGPROGRESS x 130", "JSON report written to r.json"] {
            assert_eq!(step(other), None, "{other}");
        }
    }

    #[test]
    fn what_sudo_says() {
        // (as sudo 1.8 to 1.9.15 write it)
        for l in ["sudo: a password is required\n", "\nSorry, try again.\nsudo: no password was provided\nsudo: 1 incorrect password attempt\n", "sudo: a terminal is required to read the password; either use the -S option to read from standard input or configure an askpass helper\n"] {
            assert_eq!(refused(l), Sudo::Password, "{l}");
        }
        let lecture = "\nWe trust you have received the usual lecture from the local System\nAdministrator. It usually boils down to these three things:\n\nFor security reasons, the password you type will not be visible.\n\n";
        for l in ["eve is not in the sudoers file.  This incident will be reported.", "Sorry, user eve is not allowed to execute '/usr/bin/true' as root on web01.", "sudo: sorry, you must have a tty to run sudo", "sudo: account validation failure, is your account locked?"] {
            assert_eq!(refused(&format!("{lecture}{l}\n")), Sudo::No(l.into()));
        }
        assert_eq!(refused("env: 'sudo': No such file or directory\n"), Sudo::No("env: 'sudo': No such file or directory".into()));
    }

    #[test]
    fn commands_keep_their_words() {
        assert_eq!(quote("/tmp/a b"), "'/tmp/a b'");
        assert_eq!(quote("it's"), r"'it'\''s'");
        // nothing in it that cmd.exe or PowerShell would read as anything but text
        let p = powershell("'rattib:dir='+\"$env:TEMP\"");
        assert!(p.starts_with("powershell -NoLogo ") && p.chars().all(|c| c.is_ascii_alphanumeric() || " -+/=".contains(c)), "{p}");
        let f = facts(b"motd: rattib:os=no\n rattib:os=Linux\r\nrattib:name=A = B\nnoise\n");
        assert_eq!((f["os"].as_str(), f["name"].as_str(), f.len()), ("Linux", "A = B", 2));
    }

    /// What "cargo build" says in passing when Go is missing, said where it cannot be missed.
    #[test]
    fn serverguard_is_in_this_build() {
        for (windows, arch, magic) in [(false, "x86_64", &b"\x7fELF"[..]), (false, "aarch64", b"\x7fELF"), (true, "AMD64", b"MZ")] {
            let s = Server { windows, arch: arch.into(), ..Default::default() };
            let p = program(&s).expect("ServerGuard was not built: install Go (https://go.dev/dl), then `cargo clean -p rattib`");
            assert!(unpacked(p).starts_with(magic), "{arch}");
        }
        assert!(program(&Server { arch: "armv7l".into(), ..Default::default() }).unwrap_err().contains("armv7l"));
        let old = Server { windows: true, arch: "AMD64".into(), name: "Windows Server 2012 R2 Standard".into(), old: true, ..Default::default() };
        assert!(program(&old).unwrap_err().contains("2012 R2"));
    }
}
