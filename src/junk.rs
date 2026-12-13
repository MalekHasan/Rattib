//! Junk categories, safe deletion helpers and protected-path rules.

use crate::platform::{env_path, home};
use rayon::prelude::*;
use std::fs;
use std::path::{Path, PathBuf};

#[derive(Clone)]
pub enum Target {
    /// Delete everything inside this folder (keep the folder).
    Contents(PathBuf),
    /// Delete one file.
    File(PathBuf),
    /// Delete the whole folder.
    Dir(PathBuf),
}

impl Target {
    pub fn path(&self) -> &Path {
        match self {
            Target::Contents(p) | Target::File(p) | Target::Dir(p) => p,
        }
    }
}

pub struct Category {
    pub id: &'static str,
    pub admin: bool,
    pub targets: Vec<Target>,
}

#[derive(Default, Debug)]
pub struct DelStats {
    pub freed: u64,
    pub files: u64,
    pub failed: u64,
    pub first_error: Option<String>,
}

impl DelStats {
    fn fail(&mut self, p: &Path, e: std::io::Error) {
        self.failed += 1;
        if self.first_error.is_none() {
            self.first_error = Some(format!("{}: {}", p.display(), e));
        }
    }
    pub fn add(&mut self, o: DelStats) {
        self.freed += o.freed;
        self.files += o.files;
        self.failed += o.failed;
        if self.first_error.is_none() {
            self.first_error = o.first_error;
        }
    }
}

/// Expand 8.3 short names (C:\Users\AHMAD~1) so paths match the index and dedupe correctly.
#[cfg(windows)]
pub fn long_path(p: PathBuf) -> PathBuf {
    if let Ok(c) = fs::canonicalize(&p) {
        let s = c.to_string_lossy();
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            if rest.as_bytes().get(1) == Some(&b':') {
                return PathBuf::from(rest);
            }
        }
    }
    p
}
#[cfg(not(windows))]
pub fn long_path(p: PathBuf) -> PathBuf {
    p
}

pub fn push_contents(v: &mut Vec<Target>, p: Option<PathBuf>) {
    if let Some(p) = p.map(long_path) {
        if !v.iter().any(|t| t.path() == p) {
            v.push(Target::Contents(p));
        }
    }
}

/// Chromium-style browsers: every profile has the same cache folders.
#[cfg(windows)]
fn chromium_caches(v: &mut Vec<Target>, user_data: PathBuf) {
    let Ok(rd) = fs::read_dir(&user_data) else { return };
    for e in rd.flatten() {
        if !e.file_type().map(|t| t.is_dir()).unwrap_or(false) {
            continue;
        }
        let prof = e.path();
        for sub in ["Cache", "Code Cache", "GPUCache", "DawnCache", "DawnGraphiteCache", "DawnWebGPUCache"] {
            let p = prof.join(sub);
            if p.is_dir() {
                push_contents(v, Some(p));
            }
        }
    }
    for sub in ["GrShaderCache", "ShaderCache", "GraphiteDawnCache"] {
        let p = user_data.join(sub);
        if p.is_dir() {
            push_contents(v, Some(p));
        }
    }
}

#[cfg(windows)]
pub fn categories() -> Vec<Category> {
    let local = env_path("LOCALAPPDATA");
    let roaming = env_path("APPDATA");
    let sysroot = env_path("SystemRoot").or_else(|| env_path("windir")).unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let pdata = env_path("ProgramData").unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    let home = home();
    let l = |s: &str| local.as_ref().map(|p| p.join(s));
    let r = |s: &str| roaming.as_ref().map(|p| p.join(s));

    let mut temp = vec![];
    push_contents(&mut temp, env_path("TEMP"));
    push_contents(&mut temp, l("Temp"));
    push_contents(&mut temp, l(r"Microsoft\Windows\INetCache"));

    let mut wintemp = vec![];
    push_contents(&mut wintemp, Some(sysroot.join("Temp")));

    let mut browser = vec![];
    for b in [r"Google\Chrome\User Data", r"Microsoft\Edge\User Data", r"BraveSoftware\Brave-Browser\User Data", r"Vivaldi\User Data"] {
        if let Some(p) = l(b) {
            chromium_caches(&mut browser, p);
        }
    }
    for b in [r"Opera Software\Opera Stable", r"Opera Software\Opera GX Stable"] {
        for base in [l(b), r(b)].into_iter().flatten() {
            for sub in ["Cache", "Code Cache", "GPUCache"] {
                let p = base.join(sub);
                if p.is_dir() {
                    push_contents(&mut browser, Some(p));
                }
            }
        }
    }
    if let Some(ff) = l(r"Mozilla\Firefox\Profiles") {
        if let Ok(rd) = fs::read_dir(ff) {
            for e in rd.flatten() {
                let p = e.path().join("cache2");
                if p.is_dir() {
                    push_contents(&mut browser, Some(p));
                }
            }
        }
    }

    let mut update = vec![];
    push_contents(&mut update, Some(sysroot.join(r"SoftwareDistribution\Download")));

    let mut dumps = vec![];
    push_contents(&mut dumps, l("CrashDumps"));
    push_contents(&mut dumps, l(r"Microsoft\Windows\WER"));
    push_contents(&mut dumps, Some(pdata.join(r"Microsoft\Windows\WER\ReportArchive")));
    push_contents(&mut dumps, Some(pdata.join(r"Microsoft\Windows\WER\ReportQueue")));
    push_contents(&mut dumps, Some(sysroot.join("Minidump")));
    dumps.push(Target::File(sysroot.join("MEMORY.DMP")));

    let mut apps = vec![];
    push_contents(&mut apps, l(r"Spotify\Data"));
    for d in ["Cache", "Code Cache", "GPUCache"] {
        push_contents(&mut apps, r(&format!(r"discord\{d}")));
        push_contents(&mut apps, r(&format!(r"Microsoft\Teams\{d}")));
        push_contents(&mut apps, r(&format!(r"Slack\{d}")));
        push_contents(&mut apps, r(&format!(r"Code\{d}")));
    }
    push_contents(&mut apps, l(r"NVIDIA\DXCache"));
    push_contents(&mut apps, l(r"NVIDIA\GLCache"));
    push_contents(&mut apps, l(r"AMD\DxCache"));
    push_contents(&mut apps, l(r"AMD\DxcCache"));
    push_contents(&mut apps, l("D3DSCache"));

    let mut dev = vec![];
    push_contents(&mut dev, l("npm-cache"));
    push_contents(&mut dev, r("npm-cache"));
    push_contents(&mut dev, l(r"pip\cache"));
    push_contents(&mut dev, l(r"Yarn\Cache"));
    push_contents(&mut dev, l(r"NuGet\v3-cache"));
    push_contents(&mut dev, Some(home.join(r".gradle\caches")));
    push_contents(&mut dev, Some(home.join(r".cargo\registry\cache")));

    vec![
        Category { id: "temp", admin: false, targets: temp },
        Category { id: "wintemp", admin: true, targets: wintemp },
        Category { id: "browser", admin: false, targets: browser },
        Category { id: "update", admin: true, targets: update },
        Category { id: "dumps", admin: true, targets: dumps },
        Category { id: "apps", admin: false, targets: apps },
        Category { id: "dev", admin: false, targets: dev },
    ]
}

/// Every folder directly inside `dir` whose name passes `keep`.
#[cfg(unix)]
fn subdirs(dir: &Path, keep: impl Fn(&str) -> bool) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = fs::read_dir(dir)
        .into_iter()
        .flatten()
        .flatten()
        .filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false) && keep(&e.file_name().to_string_lossy()))
        .map(|e| e.path())
        .collect();
    v.sort();
    v
}

#[cfg(unix)]
fn push_if_dir(v: &mut Vec<Target>, p: PathBuf) {
    if p.is_dir() {
        push_contents(v, Some(p));
    }
}

/// Chromium-style browsers keep one cache folder per profile.
#[cfg(unix)]
fn chromium_profiles(v: &mut Vec<Target>, cache_root: PathBuf) {
    for prof in subdirs(&cache_root, |_| true) {
        for sub in ["Cache", "Code Cache", "GPUCache"] {
            push_if_dir(v, prof.join(sub));
        }
    }
}

#[cfg(unix)]
fn firefox_profiles(v: &mut Vec<Target>, profiles: PathBuf) {
    for prof in subdirs(&profiles, |_| true) {
        for sub in ["cache2", "startupCache", "thumbnails"] {
            push_if_dir(v, prof.join(sub));
        }
    }
}

/// Linux and macOS. Only caches: things the programs rebuild by themselves.
#[cfg(unix)]
pub fn categories() -> Vec<Category> {
    let mac = cfg!(target_os = "macos");
    let h = home();
    // where programs keep their caches
    let cache = if mac { h.join("Library/Caches") } else { env_path("XDG_CACHE_HOME").filter(|p| p.is_absolute()).unwrap_or_else(|| h.join(".cache")) };
    let config = if mac { h.join("Library/Application Support") } else { env_path("XDG_CONFIG_HOME").filter(|p| p.is_absolute()).unwrap_or_else(|| h.join(".config")) };

    let mut browser = vec![];
    if mac {
        for b in ["Google/Chrome", "Chromium", "BraveSoftware/Brave-Browser", "Microsoft Edge", "com.operasoftware.Opera", "Vivaldi", "Arc/User Data"] {
            chromium_profiles(&mut browser, cache.join(b));
        }
        firefox_profiles(&mut browser, cache.join("Firefox/Profiles"));
    } else {
        for b in ["google-chrome", "chromium", "BraveSoftware/Brave-Browser", "microsoft-edge", "opera", "vivaldi"] {
            chromium_profiles(&mut browser, cache.join(b));
        }
        firefox_profiles(&mut browser, cache.join("mozilla/firefox"));
        // Firefox and Chromium as snaps keep theirs elsewhere
        firefox_profiles(&mut browser, h.join("snap/firefox/common/.cache/mozilla/firefox"));
        chromium_profiles(&mut browser, h.join("snap/chromium/common/chromium"));
    }

    let mut apps = vec![];
    for a in ["Code", "Code - OSS", "VSCodium", "discord", "Slack", "Microsoft/Teams", "spotify", "Spotify", "obsidian", "Signal", "Element"] {
        for sub in ["Cache", "Code Cache", "GPUCache", "CachedData", "CachedExtensionVSIXs", "logs"] {
            push_if_dir(&mut apps, config.join(a).join(sub));
        }
    }
    if mac {
        for a in ["com.spotify.client", "com.microsoft.VSCode", "com.tinyspeck.slackmacgap", "com.hnc.Discord"] {
            push_if_dir(&mut apps, cache.join(a));
        }
    } else {
        for a in ["spotify", "mesa_shader_cache", "mesa_shader_cache_db", "nvidia/GLCache", "thumbnails"] {
            push_if_dir(&mut apps, cache.join(a));
        }
        // each Flatpak app has its own cache folder
        for app in subdirs(&h.join(".var/app"), |_| true) {
            push_if_dir(&mut apps, app.join("cache"));
        }
    }

    let mut dev = vec![];
    for d in [h.join(".npm/_cacache"), h.join(".gradle/caches"), h.join(".cargo/registry/cache"), h.join(".nuget/packages"), h.join(".m2/repository")] {
        push_if_dir(&mut dev, d);
    }
    for d in ["pip", "yarn", "pnpm", "go-build", "Homebrew", "CocoaPods", "typescript", "node-gyp", "electron", "ms-playwright"] {
        push_if_dir(&mut dev, cache.join(d));
    }
    if mac {
        push_if_dir(&mut dev, h.join("Library/Developer/Xcode/DerivedData"));
        push_if_dir(&mut dev, h.join("Library/Developer/CoreSimulator/Caches"));
    }

    // everything else in the cache folder (the system's own caches stay)
    let mut temp = vec![];
    // RATTIB_TEST_JUNK lets the test-suite point the cleaner at a sandbox.
    push_contents(&mut temp, env_path("RATTIB_TEST_JUNK"));
    let claimed: Vec<PathBuf> = browser.iter().chain(&apps).chain(&dev).map(|t| t.path().to_path_buf()).collect();
    let system = ["rattib", "ibus", "ibus-table", "dconf", "gnome-software", "flatpak", "snapd", "tracker3", "evolution", "gvfs", "doc", "fontconfig"];
    for d in subdirs(&cache, |n| !n.starts_with("com.apple.") && !n.starts_with("CloudKit") && !system.contains(&n)) {
        // a folder another category cleans in part stays out of this one
        if !claimed.iter().any(|c| c.starts_with(&d)) {
            push_contents(&mut temp, Some(d));
        }
    }

    let mut dumps = vec![];
    let mut update = vec![];
    if mac {
        push_if_dir(&mut dumps, h.join("Library/Logs/DiagnosticReports"));
        push_if_dir(&mut dumps, h.join("Library/Logs/CrashReporter"));
    } else {
        push_if_dir(&mut dumps, PathBuf::from("/var/crash"));
        push_if_dir(&mut dumps, PathBuf::from("/var/lib/systemd/coredump"));
        // packages the package manager downloaded and already installed
        for d in ["/var/cache/apt/archives", "/var/cache/dnf", "/var/cache/pacman/pkg", "/var/cache/zypp/packages"] {
            push_if_dir(&mut update, PathBuf::from(d));
        }
    }
    let mut v = vec![
        Category { id: "temp", admin: false, targets: temp },
        Category { id: "browser", admin: false, targets: browser },
        Category { id: "apps", admin: false, targets: apps },
        Category { id: "dev", admin: false, targets: dev },
        Category { id: "dumps", admin: !mac, targets: dumps },
    ];
    if !mac {
        v.push(Category { id: "update", admin: true, targets: update });
    }
    v
}

// ------------------------------------------------------------- sizing

pub fn tree_size(p: &Path) -> (u64, u64) {
    let md = match fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(_) => return (0, 0),
    };
    if md.file_type().is_symlink() {
        return (0, 0);
    }
    if !md.is_dir() {
        return (md.len(), 1);
    }
    let entries: Vec<PathBuf> = match fs::read_dir(p) {
        Ok(rd) => rd.flatten().map(|e| e.path()).collect(),
        Err(_) => return (0, 0),
    };
    entries.par_iter().map(|e| tree_size(e)).reduce(|| (0, 0), |a, b| (a.0 + b.0, a.1 + b.1))
}

pub fn target_size(t: &Target) -> (u64, u64) {
    match t {
        Target::Contents(p) => {
            if p.is_dir() {
                tree_size(p)
            } else {
                (0, 0)
            }
        }
        Target::File(p) => match fs::metadata(p) {
            Ok(m) if m.is_file() => (m.len(), 1),
            _ => (0, 0),
        },
        Target::Dir(p) => {
            if p.is_dir() {
                tree_size(p)
            } else {
                (0, 0)
            }
        }
    }
}

// ------------------------------------------------------------- deletion

fn remove_file_force(p: &Path) -> std::io::Result<()> {
    match fs::remove_file(p) {
        Ok(()) => Ok(()),
        Err(e) => {
            // Read-only files: clear the flag and retry once.
            if let Ok(md) = fs::symlink_metadata(p) {
                let mut perm = md.permissions();
                if perm.readonly() {
                    #[allow(clippy::permissions_set_readonly_false)]
                    perm.set_readonly(false);
                    if fs::set_permissions(p, perm).is_ok() {
                        return fs::remove_file(p);
                    }
                }
            }
            Err(e)
        }
    }
}

/// Permanently delete a file or folder tree, continuing past errors.
pub fn remove_tree(p: &Path, st: &mut DelStats) {
    let md = match fs::symlink_metadata(p) {
        Ok(m) => m,
        Err(e) => {
            if e.kind() != std::io::ErrorKind::NotFound {
                st.fail(p, e);
            }
            return;
        }
    };
    let ft = md.file_type();
    if ft.is_symlink() {
        // Remove the link itself, never what it points to.
        if fs::remove_file(p).is_err() {
            if let Err(e) = fs::remove_dir(p) {
                st.fail(p, e);
            }
        }
        return;
    }
    if md.is_dir() {
        if let Ok(rd) = fs::read_dir(p) {
            for e in rd.flatten() {
                remove_tree(&e.path(), st);
            }
        }
        if let Err(e) = fs::remove_dir(p) {
            st.fail(p, e);
        }
    } else {
        let sz = md.len();
        match remove_file_force(p) {
            Ok(()) => {
                st.freed += sz;
                st.files += 1;
            }
            Err(e) => st.fail(p, e),
        }
    }
}

pub fn clean_target(t: &Target) -> DelStats {
    let mut st = DelStats::default();
    match t {
        Target::Contents(p) => {
            if let Ok(rd) = fs::read_dir(p) {
                let entries: Vec<PathBuf> = rd.flatten().map(|e| e.path()).collect();
                let parts: Vec<DelStats> = entries
                    .par_iter()
                    .map(|e| {
                        let mut s = DelStats::default();
                        remove_tree(e, &mut s);
                        s
                    })
                    .collect();
                for s in parts {
                    st.add(s);
                }
            }
        }
        Target::File(p) => {
            if p.is_file() {
                remove_tree(p, &mut st)
            }
        }
        Target::Dir(p) => {
            if p.is_dir() {
                remove_tree(p, &mut st)
            }
        }
    }
    st
}

// ------------------------------------------------------------- protection

fn norm_path(p: &Path) -> String {
    let s = p.to_string_lossy().replace('/', "\\");
    let s = s.trim_end_matches('\\').to_string();
    if cfg!(windows) {
        s.to_lowercase()
    } else {
        s
    }
}

fn is_under(p: &str, base: &str) -> bool {
    p == base || (p.len() > base.len() && p.starts_with(base) && p.as_bytes()[base.len()] == b'\\')
}

/// Returns a reason key if the path must not be deleted by hand.
pub fn protected_reason(p: &Path) -> Option<&'static str> {
    let s = norm_path(p);
    if s.is_empty() {
        return Some("root");
    }
    let comps: Vec<&str> = s.split('\\').filter(|c| !c.is_empty()).collect();
    #[cfg(windows)]
    {
        if comps.len() <= 1 {
            return Some("root");
        }
        let sysroot = norm_path(&env_path("SystemRoot").unwrap_or_else(|| PathBuf::from(r"C:\Windows")));
        if is_under(&s, &sysroot) {
            return Some("windows");
        }
        for v in ["ProgramFiles", "ProgramFiles(x86)", "ProgramW6432"] {
            if let Some(pf) = env_path(v) {
                if is_under(&s, &norm_path(&pf)) {
                    return Some("programs");
                }
            }
        }
        if comps.len() == 2 {
            let n = comps[1];
            if matches!(
                n,
                "pagefile.sys" | "hiberfil.sys" | "swapfile.sys" | "dumpstack.log" | "bootmgr" | "boot" | "efi"
                    | "recovery" | "system volume information" | "$recycle.bin" | "users" | "programdata"
                    | "windows" | "program files" | "program files (x86)" | "$winreagent" | "config.msi"
            ) {
                return Some("system");
            }
        }
        if let Some(pd) = env_path("ProgramData") {
            let pd = norm_path(&pd);
            if s == pd || is_under(&s, &format!("{pd}\\microsoft")) {
                return Some("system");
            }
        }
        let h = norm_path(&home());
        let mut base = vec![h.clone()];
        for sub in ["appdata", "appdata\\local", "appdata\\roaming", "appdata\\locallow", "desktop", "documents", "downloads", "pictures", "videos", "music", "onedrive"] {
            base.push(format!("{h}\\{sub}"));
        }
        if base.iter().any(|b| *b == s) {
            return Some("userroot");
        }
        if is_under(&s, &format!("{h}\\appdata\\local\\microsoft\\windows")) && !s.contains("\\inetcache") {
            return Some("windows");
        }
        None
    }
    #[cfg(not(windows))]
    {
        if comps.is_empty() || s == "\\" {
            return Some("root");
        }
        let h = norm_path(&home());
        if s == h {
            return Some("userroot");
        }
        for b in ["\\usr", "\\bin", "\\sbin", "\\etc", "\\lib", "\\lib64", "\\boot", "\\var\\lib", "\\opt", "\\snap", "\\nix", "\\System", "\\Library", "\\Applications", "\\private\\etc", "\\private\\var\\db", "\\cores"] {
            if is_under(&s, b) {
                return Some("system");
            }
        }
        // the folders every home has, and where programs keep their settings
        for b in ["Library", ".config", ".local", ".ssh", ".gnupg", "Desktop", "Documents", "Downloads", "Pictures", "Music", "Movies", "Videos"] {
            if s == format!("{h}\\{b}") {
                return Some("userroot");
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn delete_and_protect() {
        let d = std::env::temp_dir().join("rattib_test_junk");
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(d.join("x/y")).unwrap();
        fs::write(d.join("x/y/a"), [0u8; 300]).unwrap();
        fs::write(d.join("b"), [0u8; 200]).unwrap();
        assert_eq!(tree_size(&d), (500, 2));
        let st = clean_target(&Target::Contents(d.clone()));
        assert_eq!(st.freed, 500);
        assert_eq!(st.failed, 0);
        assert!(d.exists());
        assert_eq!(fs::read_dir(&d).unwrap().count(), 0);
        assert!(protected_reason(Path::new("/")).is_some());
        assert!(protected_reason(&home()).is_some());
        assert!(protected_reason(&home().join("x")).is_none());
    }
}
