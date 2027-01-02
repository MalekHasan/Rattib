//! Main-screen data: treemap tiles (with a "kind" per tile) and cleanup
//! recommendations split into "safe to remove" and "review first".

use crate::i18n::tx;
use crate::index::*;
use crate::junk::{self, Target};
use crate::platform::{self, env_path, home};
use crate::util::*;
use rayon::prelude::*;
use serde_json::{json, Value};
use std::collections::HashSet;
use std::path::{Path, PathBuf};

// ------------------------------------------------------------------ tile kinds

pub const K_MEDIA: u8 = 0;
pub const K_CODE: u8 = 1;
pub const K_DEV: u8 = 2;
pub const K_AI: u8 = 3;
pub const K_CACHE: u8 = 4;
pub const K_GAMES: u8 = 5;
pub const K_APPS: u8 = 6;
pub const K_OTHER: u8 = 7;
pub const KIND_KEYS: [&str; 8] = ["media", "code", "dev", "ai", "cache", "games", "apps", "other"];

fn file_kind(name: &str) -> u8 {
    match category(name) {
        CAT_IMAGE | CAT_VIDEO | CAT_AUDIO | CAT_DOC => K_MEDIA,
        CAT_APP | CAT_ARCHIVE => K_APPS,
        _ => K_OTHER,
    }
}

const PROJECT_FILES: [&str; 9] =
    ["package.json", "cargo.toml", "pyproject.toml", "go.mod", "pom.xml", "build.gradle", "composer.json", "requirements.txt", "pubspec.yaml"];

/// A folder whose whole subtree belongs to one kind (by its name / contents).
fn forced_kind(ix: &Index, d: u32) -> Option<u8> {
    let n = ix.dirs[d as usize].name.to_lowercase();
    let n = n.as_str();
    if matches!(n, ".ollama" | "ollama" | "huggingface" | ".lmstudio" | "lm-studio" | "lmstudio" | "gpt4all" | ".cache\\huggingface") {
        return Some(K_AI);
    }
    if n == "node_modules" {
        return Some(K_CODE);
    }
    if n == "temp" || n == "tmp" || n.contains("cache") || matches!(n, ".npm" | ".gradle" | ".nuget" | ".m2" | ".pub-cache" | "crashdumps" | "__pycache__" | ".next" | ".turbo") {
        return Some(K_CACHE);
    }
    if matches!(
        n,
        "android" | ".android" | "sdk" | ".vscode" | ".cursor" | ".rustup" | ".cargo" | "jetbrains" | "docker" | ".docker"
            | ".dotnet" | "microsoft visual studio" | "windows kits" | "flutter" | "androidstudio" | ".vscode-server" | "avd"
    ) || n.starts_with("androidstudio")
    {
        return Some(K_DEV);
    }
    if matches!(
        n,
        "steam" | "steamapps" | "steamlibrary" | "epic games" | "riot games" | "ea games" | "xboxgames" | "battle.net"
            | "ubisoft" | "rockstar games" | "games"
    ) {
        return Some(K_GAMES);
    }
    // A code project: has .git, or a project manifest / solution file.
    if ix.children(d).any(|c| &*ix.dirs[c as usize].name == ".git") {
        return Some(K_CODE);
    }
    let dr = &ix.dirs[d as usize];
    for f in dr.file_start..dr.file_own_end {
        let fname = ix.files[f as usize].name.to_lowercase();
        if PROJECT_FILES.contains(&fname.as_str()) || fname.ends_with(".sln") || fname.ends_with(".csproj") {
            return Some(K_CODE);
        }
    }
    None
}

/// Bytes per kind inside the subtree of `d`.
fn breakdown(ix: &Index, d: u32) -> [u64; 8] {
    let mut b = [0u64; 8];
    let end = ix.dirs[d as usize].sub_end;
    let mut x = d;
    while x < end {
        let dr = &ix.dirs[x as usize];
        if !dr.live() {
            x = dr.sub_end;
            continue;
        }
        if let Some(k) = forced_kind(ix, x) {
            b[k as usize] += dr.size;
            x = dr.sub_end;
            continue;
        }
        for f in &ix.files[dr.file_start as usize..dr.file_own_end as usize] {
            if f.live() {
                b[file_kind(&f.name) as usize] += f.disk();
            }
        }
        x += 1;
    }
    b
}

fn dominant(b: &[u64; 8]) -> u8 {
    let (mut best, mut k) = (0u64, K_OTHER);
    for (i, v) in b.iter().enumerate() {
        if *v > best {
            best = *v;
            k = i as u8;
        }
    }
    k
}

fn tiles(ix: &Index, d: u32, max: usize, depth: u32, inherited: Option<u8>, only: Option<u8>) -> Vec<Value> {
    let dr = &ix.dirs[d as usize];
    // (is_dir, id, size)
    let mut items: Vec<(bool, u32, u64)> = ix
        .children(d)
        .filter(|c| ix.dirs[*c as usize].live() && ix.dirs[*c as usize].size > 0)
        .map(|c| (true, c, ix.dirs[c as usize].size))
        .collect();
    for f in dr.file_start..dr.file_own_end {
        let fr = &ix.files[f as usize];
        if fr.live() && fr.disk() > 0 {
            items.push((false, f, fr.disk()));
        }
    }
    if let Some(k) = only {
        // keep only the bytes of the chosen kind (before picking the biggest)
        items = items
            .into_par_iter()
            .filter_map(|(is_dir, id, size)| {
                let ks = if is_dir {
                    match inherited {
                        Some(f) => if f == k { size } else { 0 },
                        None => breakdown(ix, id)[k as usize],
                    }
                } else if inherited.unwrap_or_else(|| file_kind(&ix.files[id as usize].name)) == k {
                    size
                } else {
                    0
                };
                (ks > 0).then_some((is_dir, id, ks))
            })
            .collect();
    }
    items.sort_by(|a, b| b.2.cmp(&a.2));
    let mut out = Vec::new();
    let (mut rest, mut rest_n) = (0u64, 0u64);
    for (i, (is_dir, id, size)) in items.iter().enumerate() {
        if i >= max {
            rest += size;
            rest_n += 1;
            continue;
        }
        if *is_dir {
            let c = &ix.dirs[*id as usize];
            let forced = inherited.or_else(|| forced_kind(ix, *id));
            let kind = only.or(forced).unwrap_or_else(|| dominant(&breakdown(ix, *id)));
            let mut v = json!({"k": "d", "id": id, "name": &*c.name, "size": size, "n": c.nfiles, "kind": KIND_KEYS[kind as usize]});
            if depth > 1 {
                v["children"] = json!(tiles(ix, *id, 14, depth - 1, forced, only));
            }
            out.push(v);
        } else {
            let f = &ix.files[*id as usize];
            let kind = only.or(inherited).unwrap_or_else(|| file_kind(&f.name));
            out.push(json!({"k": "f", "id": id, "name": &*f.name, "size": size, "kind": KIND_KEYS[kind as usize]}));
        }
    }
    if rest > 0 {
        out.push(json!({"k": "rest", "id": d, "name": "", "size": rest, "n": rest_n, "kind": KIND_KEYS[only.or(inherited).unwrap_or(K_OTHER) as usize]}));
    }
    out
}

/// Kind forced by the folder itself or one of its ancestors (e.g. everything inside .ollama is AI).
fn inherited_kind(ix: &Index, d: u32) -> Option<u8> {
    let mut x = d;
    while x != 0 && x != NONE {
        if let Some(k) = forced_kind(ix, x) {
            return Some(k);
        }
        x = ix.dirs[x as usize].parent;
    }
    None
}

/// Treemap data for folder `id`. With `only` set, every tile is sized by the
/// bytes of that kind inside it, and tiles without any are left out.
pub fn tree(ix: &Index, id: u32, only: Option<&str>) -> Value {
    let id = if (id as usize) < ix.dirs.len() && ix.dirs[id as usize].live() { id } else { 0 };
    let dr = &ix.dirs[id as usize];
    let home_id = ix.find_dir(&home());
    let crumbs: Vec<Value> = ix.crumbs(id).into_iter().map(|(i, n)| json!({"id": i, "name": n})).collect();
    let only = only.and_then(|k| KIND_KEYS.iter().position(|x| *x == k)).map(|k| k as u8);
    let children = tiles(ix, id, 30, 2, inherited_kind(ix, id), only);
    let size = if only.is_some() { children.iter().map(|c| c["size"].as_u64().unwrap_or(0)).sum() } else { dr.size };
    json!({
        "gen": ix.gen, "id": id, "path": ix.dir_path(id).to_string_lossy(), "size": size, "n": dr.nfiles,
        "home": home_id, "crumbs": crumbs, "children": children,
        "only": only.map(|k| KIND_KEYS[k as usize]),
    })
}

// ------------------------------------------------------------------ recommendations

pub struct Rec {
    pub id: &'static str,
    pub group: &'static str, // "safe" | "review"
    pub title: String,
    pub sub: String,
    pub admin: bool,
    pub action: &'static str, // "clean" | "tool" | "settings" | "recycle"
    pub targets: Vec<Target>,
    pub size: u64,
    pub count: u64,
    pub dir_ids: Vec<u32>,
    pub file_ids: Vec<u32>,
    pub view: Value,
}

impl Rec {
    fn new(id: &'static str, group: &'static str, title: &str, sub: &str) -> Rec {
        Rec {
            id,
            group,
            title: title.into(),
            sub: sub.into(),
            admin: false,
            action: "clean",
            targets: vec![],
            size: 0,
            count: 0,
            dir_ids: vec![],
            file_ids: vec![],
            view: Value::Null,
        }
    }

    pub fn json(&self) -> Value {
        let targets: Vec<Value> = self
            .targets
            .iter()
            .take(2000)
            .map(|t| {
                let k = match t {
                    Target::Contents(_) => "contents",
                    Target::Dir(_) => "dir",
                    Target::File(_) => "file",
                };
                json!({"k": k, "p": t.path().to_string_lossy()})
            })
            .collect();
        json!({
            "id": self.id, "group": self.group, "title": self.title, "sub": self.sub, "admin": self.admin,
            "action": self.action, "size": self.size, "count": self.count, "targets": targets,
            "n_targets": self.targets.len(), "dirs": self.dir_ids,
            "files": self.file_ids.iter().take(5000).collect::<Vec<_>>(), "view": self.view,
        })
    }
}

fn tilde(p: &Path) -> String {
    let h = home().to_string_lossy().into_owned();
    let s = p.to_string_lossy().into_owned();
    if !h.is_empty() && s.len() >= h.len() && s[..h.len()].eq_ignore_ascii_case(&h) {
        format!("~{}", &s[h.len()..])
    } else {
        s
    }
}

fn contents(v: &[Option<PathBuf>]) -> Vec<Target> {
    let mut out = vec![];
    for p in v {
        junk::push_contents(&mut out, p.clone());
    }
    out
}

fn dirs(v: &[Option<PathBuf>]) -> Vec<Target> {
    let mut out: Vec<Target> = vec![];
    for p in v.iter().flatten() {
        let p = junk::long_path(p.clone());
        if !out.iter().any(|t| t.path() == p) {
            out.push(Target::Dir(p));
        }
    }
    out
}

/// Fill size / count / ids of a path-based recommendation from the index (or the disk).
fn measure(ix: &Index, r: &mut Rec) {
    let m: Vec<(u64, u64, Option<u32>)> = r
        .targets
        .par_iter()
        .map(|t| match t {
            Target::Contents(p) | Target::Dir(p) => match ix.find_dir(p) {
                Some(d) => (ix.dirs[d as usize].size, ix.dirs[d as usize].nfiles, Some(d)),
                None => {
                    let (s, n) = junk::target_size(t);
                    (s, n, None)
                }
            },
            Target::File(_) => {
                let (s, n) = junk::target_size(t);
                (s, n, None)
            }
        })
        .collect();
    let keep: Vec<bool> = m.iter().map(|x| x.0 > 0).collect();
    for (x, _) in m.iter().zip(&keep).filter(|(_, k)| **k) {
        r.size += x.0;
        r.count += x.1;
        if let Some(d) = x.2 {
            r.dir_ids.push(d);
        }
    }
    let mut i = 0;
    r.targets.retain(|_| {
        i += 1;
        keep[i - 1]
    });
    if r.view.is_null() {
        if let Some(d) = r.dir_ids.first() {
            r.view = json!({"tree": d});
        }
    }
    if r.sub.is_empty() {
        r.sub = r.targets.iter().take(2).map(|t| tilde(t.path())).collect::<Vec<_>>().join("  ·  ");
    }
}

/// Names whose subtree we never touch when hunting for project leftovers.
fn skip_tree(name: &str) -> bool {
    matches!(
        name.to_lowercase().as_str(),
        "appdata" | "windows" | "program files" | "program files (x86)" | "programdata" | "$recycle.bin"
            | "system volume information" | "library" | ".cache" | "proc" | "sys" | "usr"
    )
}

fn project_leftovers(ix: &Index) -> (Vec<u32>, Vec<(u32, u32)>) {
    const BUILD: [&str; 8] = [".next", ".turbo", ".nuxt", ".parcel-cache", ".svelte-kit", "__pycache__", ".angular", ".expo"];
    let mut build = Vec::new();
    let mut nms = Vec::new(); // (node_modules dir, project dir)
    let n = ix.dirs.len() as u32;
    let mut x = 1u32;
    while x < n {
        let dr = &ix.dirs[x as usize];
        if !dr.live() || skip_tree(&dr.name) {
            x = dr.sub_end;
            continue;
        }
        let name = dr.name.to_lowercase();
        if name == "node_modules" {
            nms.push((x, dr.parent));
            x = dr.sub_end;
            continue;
        }
        let is_build = BUILD.contains(&name.as_str())
            || (name == "target" && dr.parent != NONE && ix.find_file_in(dr.parent, "Cargo.toml").is_some());
        if is_build && dr.size > 0 {
            build.push(x);
            x = dr.sub_end;
            continue;
        }
        x += 1;
    }
    (build, nms)
}

pub fn compute(ix: &Index, dupes: Option<&[(u64, Vec<u32>)]>) -> Vec<Rec> {
    let local = env_path("LOCALAPPDATA");
    let roaming = env_path("APPDATA");
    let h = home();
    let l = |s: &str| local.as_ref().map(|p| p.join(s));
    let r = |s: &str| roaming.as_ref().map(|p| p.join(s));
    let hj = |s: &str| Some(h.join(s));
    let now = now_unix();
    let mut recs: Vec<Rec> = Vec::new();

    // ---- safe: well-known caches & temp folders
    let cats = junk::categories();
    let cat = |id: &str| cats.iter().find(|c| c.id == id).map(|c| (c.targets.clone(), c.admin)).unwrap_or_default();
    for (id, title, sub) in [
        ("temp", tx("الملفات المؤقتة"), ""),
        ("wintemp", tx("ملفات ويندوز المؤقتة"), ""),
        ("browser", tx("كاش المتصفحات"), tx("Chrome، Edge، Brave، Firefox، Opera")),
        ("update", tx("تحديثات ويندوز المنزّلة"), ""),
        ("dumps", tx("تقارير الأعطال"), tx("CrashDumps، WER، Minidump")),
        ("apps", tx("كاش التطبيقات"), tx("\u{2066}Spotify\u{2069}، \u{2066}Discord\u{2069}، \u{2066}Teams\u{2069}، \u{2066}Slack\u{2069}، كرت الشاشة")),
    ] {
        let (t, admin) = cat(id);
        let mut rec = Rec::new(id, "safe", title, sub);
        rec.targets = t;
        rec.admin = admin;
        rec.view = json!({"page": "clean"});
        recs.push(rec);
    }
    let safe_paths: [(&'static str, &str, Vec<Option<PathBuf>>); 6] = [
        ("npm", tx("كاش npm"), vec![l("npm-cache"), r("npm-cache"), hj(".npm")]),
        ("yarn", tx("كاش Yarn و pnpm"), vec![l(r"Yarn\Cache"), l("pnpm-cache"), hj(".cache/yarn")]),
        ("pip", tx("كاش pip و uv"), vec![l(r"pip\cache"), l(r"uv\cache"), hj(".cache/pip"), hj(".cache/uv")]),
        ("gradle", tx("كاش Gradle"), vec![hj(".gradle/caches")]),
        ("nuget", tx("كاش NuGet"), vec![l(r"NuGet\v3-cache"), l(r"NuGet\Cache")]),
        ("cargo", tx("كاش Cargo"), vec![hj(".cargo/registry/cache"), hj(".cargo/registry/src")]),
    ];
    for (id, title, paths) in safe_paths {
        let mut rec = Rec::new(id, "safe", title, "");
        rec.targets = contents(&paths);
        recs.push(rec);
    }
    recs.par_iter_mut().for_each(|r| measure(ix, r));

    let (build, nms) = project_leftovers(ix);
    {
        let mut rec = Rec::new("build", "safe", tx("مخرجات البناء بمشاريعك"), "");
        for d in &build {
            let p = ix.dir_path(*d);
            if junk::protected_reason(&p).is_none() {
                rec.size += ix.dirs[*d as usize].size;
                rec.count += ix.dirs[*d as usize].nfiles;
                rec.dir_ids.push(*d);
                rec.targets.push(Target::Dir(p));
            }
        }
        rec.sub = tr!("{} مجلد: ‎.next، .turbo، target، __pycache__…", rec.dir_ids.len());
        rec.view = json!({"search": ".next"});
        recs.push(rec);
    }
    #[cfg(windows)]
    {
        let (s, n) = platform::recycle_bin_info();
        let mut rec = Rec::new("recycle", "safe", tx("سلة المحذوفات"), "");
        rec.action = "recycle";
        rec.size = s;
        rec.count = n;
        rec.sub = tr!("{} عنصر حاذفهم ولسا حاجزين مساحة", n);
        recs.push(rec);
    }

    // ---- review first
    let downloads = h.join("Downloads");
    let mut installer_set: HashSet<u32> = HashSet::new();
    if let Some(dl) = ix.find_dir(&downloads) {
        let dr = &ix.dirs[dl as usize];
        let mut rec = Rec::new("installers", "review", tx("ملفات تثبيت ومضغوطات بالتنزيلات"), tx("\u{2066}~\\Downloads\u{2069} · أقدم من شهر"));
        for f in dr.file_start..dr.file_sub_end {
            let fr = &ix.files[f as usize];
            let c = category(&fr.name);
            if fr.live() && !fr.cloud() && (c == CAT_APP || c == CAT_ARCHIVE) && fr.mtime > 0 && fr.mtime < now - 30 * 86400 {
                rec.size += fr.size;
                rec.count += 1;
                rec.file_ids.push(f);
                rec.targets.push(Target::File(ix.file_path(f)));
                installer_set.insert(f);
            }
        }
        rec.view = json!({"tree": dl});
        recs.push(rec);
    }
    {
        let mut rec = Rec::new("old_big", "review", tx("ملفات كبيرة منسية"), tx("أكبر من 200 MB وما انعدّلت من سنتين"));
        for &f in &ix.by_size {
            let fr = &ix.files[f as usize];
            if fr.size < 200 << 20 || rec.file_ids.len() >= 300 {
                break;
            }
            if !fr.live() || fr.cloud() || fr.mtime <= 0 || fr.mtime > now - 2 * 365 * 86400 || installer_set.contains(&f) {
                continue;
            }
            let p = ix.file_path(f);
            let ps = p.to_string_lossy().to_lowercase();
            if junk::protected_reason(&p).is_some() || ps.contains("\\appdata\\") || ps.contains("/.") {
                continue;
            }
            rec.size += fr.size;
            rec.count += 1;
            rec.file_ids.push(f);
            rec.targets.push(Target::File(p));
        }
        rec.view = json!({"page": "old"});
        recs.push(rec);
    }
    {
        let mut rec = Rec::new("node_modules", "review", tx("\u{2066}node_modules\u{2069} بمشاريع نايمة"), tx("مشاريع ما انلمست من 3 شهور — بترجع بـ npm install"));
        for (nm, proj) in &nms {
            if *proj == NONE {
                continue;
            }
            let pd = &ix.dirs[*proj as usize];
            let nd = &ix.dirs[*nm as usize];
            let mut last = 0i64;
            for f in pd.file_start..pd.file_sub_end {
                if f >= nd.file_start && f < nd.file_sub_end {
                    continue;
                }
                last = last.max(ix.files[f as usize].mtime);
            }
            if last > 0 && last < now - 90 * 86400 && nd.size > 0 {
                let p = ix.dir_path(*nm);
                if junk::protected_reason(&p).is_none() {
                    rec.size += nd.size;
                    rec.count += nd.nfiles;
                    rec.dir_ids.push(*nm);
                    rec.targets.push(Target::Dir(p));
                }
            }
        }
        rec.view = json!({"search": "node_modules"});
        recs.push(rec);
    }
    let review_paths: [(&'static str, &str, &str, Vec<Target>); 4] = [
        (
            "android",
            tx("\u{2066}Android SDK\u{2069} والمحاكيات"),
            "",
            dirs(&[l(r"Android\Sdk"), hj(".android/avd"), hj("Android/Sdk")]),
        ),
        (
            "ai",
            tx("نماذج الذكاء الاصطناعي"),
            tx("Ollama، LM Studio، Hugging Face"),
            dirs(&[hj(".ollama/models"), hj(".cache/huggingface"), hj(".lmstudio/models"), hj(".cache/lm-studio/models")]),
        ),
        (
            "whatsapp",
            tx("وسائط واتساب"),
            tx("صور وفيديوهات وملفات المحادثات"),
            contents(&[l(r"Packages\5319275A.WhatsAppDesktop_cv1g1gvanyjgm\LocalState\shared\transfers")]),
        ),
        ("telegram", tx("تنزيلات تيليجرام"), "", contents(&[Some(downloads.join("Telegram Desktop"))])),
    ];
    let mut rv: Vec<Rec> = review_paths
        .into_iter()
        .map(|(id, title, sub, t)| {
            let mut rec = Rec::new(id, "review", title, sub);
            rec.targets = t;
            rec
        })
        .collect();
    rv.par_iter_mut().for_each(|r| measure(ix, r));
    recs.extend(rv);

    if let Some(groups) = dupes {
        let mut rec = Rec::new("dupes", "review", tx("نسخ مكررة"), "");
        for (_, ids) in groups {
            let mut live: Vec<u32> = ids.iter().copied().filter(|f| ix.files[*f as usize].live()).collect();
            if live.len() < 2 {
                continue;
            }
            live.sort_by_key(|f| ix.files[*f as usize].mtime);
            for f in &live[1..] {
                rec.size += ix.files[*f as usize].size;
                rec.count += 1;
                rec.file_ids.push(*f);
                rec.targets.push(Target::File(ix.file_path(*f)));
            }
        }
        rec.sub = tr!("{} نسخة زايدة (بنخلّي الأقدم من كل ملف)", rec.count);
        rec.view = json!({"page": "dupes"});
        recs.push(rec);
    }
    #[cfg(windows)]
    for root in ix.roots() {
        let rn = ix.dirs[root as usize].name.to_string();
        if !(rn.len() == 3 && rn.ends_with(":\\")) {
            continue;
        }
        if let Some(f) = ix.find_file_in(root, "hiberfil.sys") {
            let mut rec = Rec::new("hiberfil", "review", tx("ملف السبات (hiberfil.sys)"), tx("بيتوقف وضع السبات والتشغيل السريع"));
            rec.size = ix.files[f as usize].size;
            rec.count = 1;
            rec.file_ids.push(f);
            rec.admin = true;
            rec.action = "tool";
            recs.push(rec);
        }
        if let Some(d) = ix.find_child_dir(root, "Windows.old") {
            let mut rec = Rec::new("winold", "review", tx("نسخة ويندوز القديمة"), tx("\u{2066}Windows.old\u{2069} — بتنحذف من إعدادات التخزين"));
            rec.size = ix.dirs[d as usize].size;
            rec.count = ix.dirs[d as usize].nfiles;
            rec.dir_ids.push(d);
            rec.action = "settings";
            rec.view = json!({"tree": d});
            recs.push(rec);
        }
    }
    let _ = &platform::home; // keep import used on every OS

    recs.retain(|r| r.size > 0);
    recs.sort_by(|a, b| (a.group != "safe").cmp(&(b.group != "safe")).then(b.size.cmp(&a.size)));
    recs
}

/// Free / scanned / unscanned bytes on the drives that hold the scanned roots.
pub fn disk_stats(ix: &Index) -> Value {
    let drives = platform::drives();
    let norm = |s: &str| if cfg!(windows) { s.to_lowercase() } else { s.to_string() };
    let mut used: Vec<(usize, u64)> = Vec::new(); // drive index -> scanned bytes
    for r in ix.roots() {
        let rn = norm(&ix.dirs[r as usize].name);
        let best = drives
            .iter()
            .enumerate()
            .filter(|(_, d)| rn.starts_with(&norm(&d.root)))
            .max_by_key(|(_, d)| d.root.len())
            .map(|(i, _)| i);
        if let Some(i) = best {
            match used.iter_mut().find(|u| drives[u.0].total == drives[i].total && drives[u.0].free == drives[i].free) {
                Some(u) => u.1 += ix.dirs[r as usize].size,
                None => used.push((i, ix.dirs[r as usize].size)),
            }
        }
    }
    let (mut free, mut total, mut unscanned) = (0u64, 0u64, 0u64);
    for (i, scanned) in &used {
        let d = &drives[*i];
        free += d.free;
        total += d.total;
        unscanned += (d.total - d.free).saturating_sub(*scanned);
    }
    json!({"free": free, "total": total, "unscanned": unscanned})
}

/// Execute the selected recommendations. Returns (freed bytes, failed count, first error).
pub fn clean(selected: &[&Rec]) -> (u64, u64, Option<String>) {
    let mut st = junk::DelStats::default();
    let mut err = None;
    for r in selected {
        match r.action {
            "recycle" => {
                let (s, _) = platform::recycle_bin_info();
                match platform::empty_recycle_bin() {
                    Ok(()) => st.freed += s,
                    Err(e) => err = Some(e),
                }
            }
            "tool" if r.id == "hiberfil" => match platform::tool("hibernate_off") {
                Ok(_) => st.freed += r.size,
                Err(e) => err = Some(e),
            },
            "clean" => {
                let parts: Vec<junk::DelStats> = r.targets.par_iter().map(junk::clean_target).collect();
                for p in parts {
                    st.add(p);
                }
            }
            _ => {}
        }
    }
    (st.freed, st.failed, err.or(st.first_error))
}
