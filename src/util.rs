use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now_unix() -> i64 {
    to_unix(SystemTime::now())
}

pub fn to_unix(t: SystemTime) -> i64 {
    match t.duration_since(UNIX_EPOCH) {
        Ok(d) => d.as_secs() as i64,
        Err(e) => -(e.duration().as_secs() as i64),
    }
}

#[allow(dead_code)]
pub fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => out.push(b' '),
            b'%' if i + 2 < b.len() => {
                let h = std::str::from_utf8(&b[i + 1..i + 3]).ok().and_then(|h| u8::from_str_radix(h, 16).ok());
                match h {
                    Some(v) => {
                        out.push(v);
                        i += 2;
                    }
                    None => out.push(b'%'),
                }
            }
            c => out.push(c),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[allow(dead_code)]
pub fn parse_query(q: &str) -> HashMap<String, String> {
    let mut m = HashMap::new();
    for part in q.split('&') {
        if part.is_empty() {
            continue;
        }
        let (k, v) = match part.find('=') {
            Some(p) => (&part[..p], &part[p + 1..]),
            None => (part, ""),
        };
        m.insert(url_decode(k), url_decode(v));
    }
    m
}

/// File categories. Index into CAT_KEYS.
pub const CAT_OTHER: u8 = 0;
pub const CAT_IMAGE: u8 = 1;
pub const CAT_VIDEO: u8 = 2;
pub const CAT_AUDIO: u8 = 3;
pub const CAT_DOC: u8 = 4;
pub const CAT_ARCHIVE: u8 = 5;
pub const CAT_APP: u8 = 6;
pub const CAT_KEYS: [&str; 7] = ["other", "image", "video", "audio", "doc", "archive", "app"];

pub fn cat_from_key(k: &str) -> Option<u8> {
    CAT_KEYS.iter().position(|c| *c == k).map(|p| p as u8)
}

/// Lowercased extension (without dot) copied into a small buffer.
pub fn ext_lower(name: &str, buf: &mut [u8; 12]) -> usize {
    let b = name.as_bytes();
    let dot = match b.iter().rposition(|&c| c == b'.') {
        Some(p) if p > 0 && p + 1 < b.len() => p,
        _ => return 0,
    };
    let e = &b[dot + 1..];
    if e.len() > buf.len() {
        return 0;
    }
    for (i, c) in e.iter().enumerate() {
        buf[i] = c.to_ascii_lowercase();
    }
    e.len()
}

pub fn category(name: &str) -> u8 {
    let mut buf = [0u8; 12];
    let n = ext_lower(name, &mut buf);
    if n == 0 {
        return CAT_OTHER;
    }
    match &buf[..n] {
        b"jpg" | b"jpeg" | b"png" | b"gif" | b"bmp" | b"webp" | b"heic" | b"heif" | b"tif" | b"tiff"
        | b"raw" | b"cr2" | b"cr3" | b"nef" | b"arw" | b"dng" | b"svg" | b"ico" | b"psd" | b"jfif"
        | b"avif" => CAT_IMAGE,
        b"mp4" | b"mkv" | b"avi" | b"mov" | b"wmv" | b"flv" | b"webm" | b"m4v" | b"3gp" | b"mpg"
        | b"mpeg" | b"ts" | b"m2ts" | b"mts" | b"vob" => CAT_VIDEO,
        b"mp3" | b"wav" | b"flac" | b"aac" | b"ogg" | b"m4a" | b"wma" | b"opus" | b"amr" | b"aiff" => CAT_AUDIO,
        b"pdf" | b"doc" | b"docx" | b"xls" | b"xlsx" | b"ppt" | b"pptx" | b"txt" | b"rtf" | b"odt"
        | b"ods" | b"odp" | b"csv" | b"md" | b"epub" | b"pages" | b"key" | b"numbers" => CAT_DOC,
        b"zip" | b"rar" | b"7z" | b"tar" | b"gz" | b"bz2" | b"xz" | b"iso" | b"cab" | b"tgz" | b"zst"
        | b"img" | b"vhd" | b"vhdx" | b"wim" | b"esd" => CAT_ARCHIVE,
        b"exe" | b"msi" | b"msix" | b"msixbundle" | b"appx" | b"appxbundle" | b"apk" | b"dmg" | b"msp" => CAT_APP,
        _ => CAT_OTHER,
    }
}

/// Normalisation used by search: ASCII lowercase, Arabic letter unification,
/// removal of diacritics / tatweel, Unicode lowercase for everything else.
pub fn norm_into(s: &str, out: &mut String) {
    out.clear();
    for c in s.chars() {
        match c {
            'A'..='Z' => out.push(c.to_ascii_lowercase()),
            '\u{0623}' | '\u{0625}' | '\u{0622}' | '\u{0671}' => out.push('\u{0627}'), // أ إ آ ٱ -> ا
            '\u{0649}' | '\u{0626}' => out.push('\u{064A}'),                         // ى ئ -> ي
            '\u{0629}' => out.push('\u{0647}'),                                      // ة -> ه
            '\u{0624}' => out.push('\u{0648}'),                                      // ؤ -> و
            '\u{064B}'..='\u{0652}' | '\u{0640}' | '\u{0670}' => {}                  // tashkeel, tatweel
            c if c.is_ascii() => out.push(c),
            c => {
                for l in c.to_lowercase() {
                    out.push(l);
                }
            }
        }
    }
}

pub fn norm(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    norm_into(s, &mut o);
    o
}

/// Case-insensitive (ASCII) substring test. `needle` must already be normalised.
pub fn contains_ascii_ci(hay: &[u8], needle: &[u8]) -> bool {
    let n = needle.len();
    if n == 0 {
        return true;
    }
    if hay.len() < n {
        return false;
    }
    let first = needle[0];
    let last = hay.len() - n;
    let mut i = 0;
    while i <= last {
        if hay[i].to_ascii_lowercase() == first {
            let mut ok = true;
            for j in 1..n {
                if hay[i + j].to_ascii_lowercase() != needle[j] {
                    ok = false;
                    break;
                }
            }
            if ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

/// Simple wildcard match (* and ?) over normalised bytes.
pub fn glob_match(pat: &[u8], s: &[u8]) -> bool {
    let (mut p, mut i) = (0usize, 0usize);
    let (mut star, mut mark) = (usize::MAX, 0usize);
    while i < s.len() {
        if p < pat.len() && (pat[p] == b'?' || pat[p] == s[i]) {
            p += 1;
            i += 1;
        } else if p < pat.len() && pat[p] == b'*' {
            star = p;
            mark = i;
            p += 1;
        } else if star != usize::MAX {
            p = star + 1;
            mark += 1;
            i = mark;
        } else {
            return false;
        }
    }
    while p < pat.len() && pat[p] == b'*' {
        p += 1;
    }
    p == pat.len()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn t_url() {
        assert_eq!(url_decode("a+b%20c%D8%B5"), "a b cص");
        assert_eq!(url_decode("100%"), "100%");
        assert_eq!(url_decode("%4"), "%4");
    }
    #[test]
    fn t_glob() {
        assert!(glob_match(b"*.jpg", b"photo.jpg"));
        assert!(!glob_match(b"*.jpg", b"photo.jpeg"));
        assert!(glob_match(b"img_??.png", b"img_12.png"));
    }
    #[test]
    fn t_norm() {
        assert_eq!(norm("أحمد"), norm("احمد"));
        assert_eq!(norm("مكتبة"), "مكتبه");
        assert!(contains_ascii_ci(b"My Photo.JPG", b"photo.jpg"));
        assert_eq!(category("A.JPG"), CAT_IMAGE);
        assert_eq!(category("setup.exe"), CAT_APP);
        assert_eq!(category(".bashrc"), CAT_OTHER);
    }
}
