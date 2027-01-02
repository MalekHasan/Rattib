//! Languages. The source strings are Arabic; every other language is a
//! gettext catalogue in `lang/<code>/LC_MESSAGES/rattib.po`. The same files
//! are bundled into the Slint UI (`@tr(...)`) and read here for the strings
//! built in Rust (`tx("...")`, `tr!("... {} ...", x)`).
//!
//! Adding a language: copy `lang/en`, translate the `msgstr` lines, and add
//! an entry to `LANGS` below.

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

pub struct Lang {
    pub code: &'static str,
    /// the language's own name, shown on the switch button
    pub name: &'static str,
    pub rtl: bool,
    po: &'static str,
}

pub const LANGS: &[Lang] = &[
    Lang { code: "ar", name: "عربي", rtl: true, po: "" },
    Lang { code: "en", name: "English", rtl: false, po: include_str!("../lang/en/LC_MESSAGES/rattib.po") },
];

static CUR: AtomicUsize = AtomicUsize::new(0);
static CATALOGS: OnceLock<Vec<HashMap<&'static str, String>>> = OnceLock::new();

fn catalogs() -> &'static Vec<HashMap<&'static str, String>> {
    CATALOGS.get_or_init(|| LANGS.iter().map(|l| parse_po(l.po)).collect())
}

pub fn current() -> &'static Lang {
    &LANGS[CUR.load(Ordering::Relaxed).min(LANGS.len() - 1)]
}

pub fn rtl() -> bool {
    current().rtl
}

/// Select a language by code; unknown codes fall back to Arabic.
pub fn set(code: &str) -> &'static Lang {
    let i = LANGS.iter().position(|l| l.code == code).unwrap_or(0);
    CUR.store(i, Ordering::Relaxed);
    &LANGS[i]
}

/// Translate a fixed string.
pub fn tx(s: &'static str) -> &'static str {
    let i = CUR.load(Ordering::Relaxed);
    if i == 0 {
        return s;
    }
    match catalogs().get(i).and_then(|c| c.get(s)) {
        Some(v) if !v.is_empty() => v.as_str(),
        _ => s,
    }
}

/// The string in every language (e.g. to find our window by its title).
pub fn variants(s: &'static str) -> Vec<&'static str> {
    let mut v = vec![s];
    for c in catalogs().iter().skip(1) {
        if let Some(x) = c.get(s).filter(|x| !x.is_empty()) {
            v.push(x.as_str());
        }
    }
    v
}

/// A fixed string of ours that was made in another language (tool results for
/// a model are English), in the current one.
pub fn back(text: &str) -> Option<&'static str> {
    catalogs().iter().skip(1).find_map(|c| c.iter().find(|(_, v)| v.as_str() == text).map(|(k, _)| tx(k)))
}

/// Translate a template and fill its `{}` / `{0}` placeholders.
pub fn tf(s: &'static str, args: &[&dyn std::fmt::Display]) -> String {
    let tpl = tx(s);
    let mut out = String::with_capacity(tpl.len() + 16);
    let mut next = 0usize;
    let mut it = tpl.char_indices().peekable();
    while let Some((i, c)) = it.next() {
        if c == '{' {
            if let Some(&(_, '{')) = it.peek() {
                it.next();
                out.push('{');
                continue;
            }
            if let Some(end) = tpl[i..].find('}') {
                let inner = &tpl[i + 1..i + end];
                let idx = if inner.is_empty() {
                    next += 1;
                    Some(next - 1)
                } else {
                    inner.parse::<usize>().ok()
                };
                if let Some(a) = idx.and_then(|k| args.get(k)) {
                    out.push_str(&a.to_string());
                    while let Some(&(j, _)) = it.peek() {
                        if j > i + end {
                            break;
                        }
                        it.next();
                    }
                    continue;
                }
            }
        } else if c == '}' {
            if let Some(&(_, '}')) = it.peek() {
                it.next();
            }
        }
        out.push(c);
    }
    out
}

/// `tr!("... {} ...", a, b)`: like `format!`, through the translation catalogue.
#[macro_export]
macro_rules! tr {
    ($s:literal $(, $a:expr)* $(,)?) => {
        $crate::i18n::tf($s, &[$(&$a as &dyn std::fmt::Display),*])
    };
}

fn unquote(s: &str) -> String {
    let s = s.trim();
    let s = s.strip_prefix('"').and_then(|x| x.strip_suffix('"')).unwrap_or("");
    let mut out = String::with_capacity(s.len());
    let mut ch = s.chars();
    while let Some(c) = ch.next() {
        if c == '\\' {
            match ch.next() {
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some(o) => out.push(o),
                None => {}
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Minimal gettext .po reader: msgid / msgstr pairs, multi-line strings, no plurals.
pub(crate) fn parse_po(src: &'static str) -> HashMap<&'static str, String> {
    let mut map = HashMap::new();
    let (mut id, mut st, mut in_id) = (String::new(), String::new(), None::<bool>);
    let mut flush = |id: &mut String, st: &mut String| {
        if !id.is_empty() {
            // keys must be 'static: they are leaked once per catalogue entry
            let k: &'static str = Box::leak(std::mem::take(id).into_boxed_str());
            map.insert(k, std::mem::take(st));
        }
        id.clear();
        st.clear();
    };
    for line in src.lines() {
        let l = line.trim();
        if let Some(r) = l.strip_prefix("msgid ") {
            flush(&mut id, &mut st);
            id = unquote(r);
            in_id = Some(true);
        } else if let Some(r) = l.strip_prefix("msgstr ") {
            st = unquote(r);
            in_id = Some(false);
        } else if l.starts_with('"') {
            match in_id {
                Some(true) => id.push_str(&unquote(l)),
                Some(false) => st.push_str(&unquote(l)),
                None => {}
            }
        } else if l.is_empty() {
            in_id = None;
        }
    }
    flush(&mut id, &mut st);
    map
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn formats() {
        assert_eq!(tf("{} من {}", &[&1, &"x"]), "1 من x");
        assert_eq!(tf("{1}-{0}", &[&"a", &"b"]), "b-a");
        let m = parse_po("msgid \"\"\nmsgstr \"\"\n\nmsgid \"سلام\"\nmsgstr \"Hello \"\n\"world\"\n");
        assert_eq!(m.get("سلام").map(|s| s.as_str()), Some("Hello world"));
    }
}
