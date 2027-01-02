//! Build-time generator for left-to-right copies of Slint components.
//!
//! The UI is written right-to-left: in every `HorizontalLayout` the element
//! that should appear on the right comes last. For left-to-right languages we
//! generate `<Name>Ltr` copies of every component that (directly or through the
//! components it uses) contains a `HorizontalLayout`, with the children of each
//! `HorizontalLayout` in reverse order. Literal arrays used as the model of a
//! `for` directly inside a `HorizontalLayout` are reversed as well.
//!
//! Everything else (x positions, text alignment, paddings) switches at run time
//! on `Theme.rtl`, so both copies share all globals and state.

use std::collections::HashSet;

/// Components that lay their children out in a row (through `@children`): where they are
/// used, or inherited from, the children are reversed like in a `HorizontalLayout`.
const ROWS: [&str; 2] = ["HScroll", "SshRow"];
/// Where those children go: it changes sides with the elements around it.
const SLOT: &str = "@children";
pub const SUFFIX: &str = "Ltr";

struct Comp {
    name: String,
    base: Option<String>,
    exported: bool,
    /// byte offset of the `{` that opens the body
    open: usize,
    /// byte offset of the matching `}`
    close: usize,
}

fn is_ident(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'-' || c == b'_'
}

/// Skip whitespace and comments.
fn skip_ws(s: &[u8], mut i: usize) -> usize {
    loop {
        while i < s.len() && s[i].is_ascii_whitespace() {
            i += 1;
        }
        if s[i..].starts_with(b"//") {
            while i < s.len() && s[i] != b'\n' {
                i += 1;
            }
        } else if s[i..].starts_with(b"/*") {
            i += 2;
            while i + 1 < s.len() && !s[i..].starts_with(b"*/") {
                i += 1;
            }
            i = (i + 2).min(s.len());
        } else {
            return i;
        }
    }
}

/// If a string literal or comment starts at `i`, return the index just after it.
fn skip_literal(s: &[u8], i: usize) -> Option<usize> {
    if s[i] == b'"' {
        let mut j = i + 1;
        while j < s.len() {
            match s[j] {
                b'\\' => j += 2,
                b'"' => return Some(j + 1),
                _ => j += 1,
            }
        }
        return Some(s.len());
    }
    if s[i..].starts_with(b"//") || s[i..].starts_with(b"/*") {
        return Some(skip_ws(s, i));
    }
    None
}

/// Index of the bracket that closes the one at `open`.
fn match_close(s: &[u8], open: usize) -> usize {
    let mut depth = 0i32;
    let mut i = open;
    while i < s.len() {
        if let Some(j) = skip_literal(s, i) {
            i = j;
            continue;
        }
        match s[i] {
            b'{' | b'(' | b'[' => depth += 1,
            b'}' | b')' | b']' => {
                depth -= 1;
                if depth == 0 {
                    return i;
                }
            }
            _ => {}
        }
        i += 1;
    }
    panic!("mirror: unbalanced brackets");
}

fn ident_at(s: &[u8], i: usize) -> Option<(usize, usize)> {
    if i < s.len() && (s[i].is_ascii_alphabetic() || s[i] == b'_') {
        let mut j = i;
        while j < s.len() && is_ident(s[j]) {
            j += 1;
        }
        Some((i, j))
    } else {
        None
    }
}

fn word_at(s: &[u8], i: usize, w: &str) -> bool {
    s[i..].starts_with(w.as_bytes()) && s.get(i + w.len()).is_some_and(|c| !is_ident(*c))
}

/// `id :=` at `i`? returns the index after `:=`.
fn binding_id(s: &[u8], i: usize) -> Option<usize> {
    let (_, e) = ident_at(s, i)?;
    let j = skip_ws(s, e);
    if s[j..].starts_with(b":=") {
        Some(skip_ws(s, j + 2))
    } else {
        None
    }
}

/// An element type (capitalised identifier) followed by `{` at `i`?
/// Returns (type start, type end, brace index).
fn element_type(s: &[u8], i: usize) -> Option<(usize, usize, usize)> {
    let i = binding_id(s, i).unwrap_or(i);
    if !s.get(i).is_some_and(|c| c.is_ascii_uppercase()) {
        return None;
    }
    let (a, b) = ident_at(s, i)?;
    let j = skip_ws(s, b);
    (s.get(j) == Some(&b'{')).then_some((a, b, j))
}

struct Element {
    /// start of the model expression of a `for`, and its end
    model: Option<(usize, usize)>,
    ty: (usize, usize),
    open: usize,
    close: usize,
}

/// Parse an element statement starting at `i` (with optional `id :=`, `if cond:`, `for x in m:`).
fn element_at(s: &[u8], i: usize) -> Option<Element> {
    let i0 = binding_id(s, i).unwrap_or(i);
    let (is_if, is_for) = (word_at(s, i0, "if"), word_at(s, i0, "for"));
    if is_if || is_for {
        // find the ':' at depth 0 that is followed by an element
        let mut j = i0 + if is_if { 2 } else { 3 };
        let mut depth = 0i32;
        let mut model_start = None;
        while j < s.len() {
            if let Some(k) = skip_literal(s, j) {
                j = k;
                continue;
            }
            match s[j] {
                b'{' | b'(' | b'[' => depth += 1,
                b'}' | b')' | b']' => depth -= 1,
                b';' if depth == 0 => return None,
                _ => {}
            }
            if is_for && depth == 0 && model_start.is_none() && word_at(s, j, "in") && s[j - 1].is_ascii_whitespace() {
                model_start = Some(skip_ws(s, j + 2));
            }
            if depth == 0 && s[j] == b':' && s.get(j + 1) != Some(&b'=') {
                let k = skip_ws(s, j + 1);
                if let Some((a, b, open)) = element_type(s, k) {
                    return Some(Element { model: model_start.map(|m| (m, j)), ty: (a, b), open, close: match_close(s, open) });
                }
            }
            j += 1;
        }
        return None;
    }
    let (a, b, open) = element_type(s, i)?;
    Some(Element { model: None, ty: (a, b), open, close: match_close(s, open) })
}

/// End (exclusive) of a non-element statement starting at `i`.
fn statement_end(s: &[u8], i: usize, limit: usize) -> usize {
    let mut j = i;
    let mut depth = 0i32;
    while j < limit {
        if let Some(k) = skip_literal(s, j) {
            j = k;
            continue;
        }
        match s[j] {
            b';' if depth == 0 => return j + 1,
            b'{' | b'(' | b'[' => depth += 1,
            b'}' | b')' | b']' => {
                depth -= 1;
                if depth == 0 && (s[j] == b'}' || s[j] == b']') {
                    let k = skip_ws(s, j + 1);
                    return if s.get(k) == Some(&b';') { k + 1 } else { j + 1 };
                }
            }
            _ => {}
        }
        j += 1;
    }
    limit
}

fn reverse_array(src: &str) -> String {
    // src is "[ a, b, c ]"
    let s = src.as_bytes();
    let inner = &src[1..src.len() - 1];
    let b = inner.as_bytes();
    let mut items = Vec::new();
    let (mut depth, mut start, mut j) = (0i32, 0usize, 0usize);
    while j < b.len() {
        if let Some(k) = skip_literal(b, j) {
            j = k;
            continue;
        }
        match b[j] {
            b'{' | b'(' | b'[' => depth += 1,
            b'}' | b')' | b']' => depth -= 1,
            b',' if depth == 0 => {
                items.push(inner[start..j].trim().to_string());
                start = j + 1;
            }
            _ => {}
        }
        j += 1;
    }
    items.push(inner[start..].trim().to_string());
    items.retain(|x| !x.is_empty());
    items.reverse();
    let _ = s;
    format!("[{}]", items.join(", "))
}

/// Transform the body between `open` and `close` (exclusive of the braces).
fn body(src: &str, open: usize, close: usize, hbox: bool, needs: &HashSet<String>) -> String {
    let s = src.as_bytes();
    let mut others: Vec<String> = Vec::new();
    let mut elems: Vec<String> = Vec::new();
    let mut order: Vec<(bool, usize)> = Vec::new();
    let mut i = open + 1;
    loop {
        i = skip_ws(s, i);
        if i >= close {
            break;
        }
        if s[i..].starts_with(SLOT.as_bytes()) {
            order.push((true, elems.len()));
            elems.push(SLOT.into());
            i += SLOT.len();
        } else if let Some(e) = element_at(s, i) {
            let ty = &src[e.ty.0..e.ty.1];
            let mut out = String::new();
            out.push_str(&src[i..e.ty.0]);
            if let Some((ms, me)) = e.model {
                // reverse literal models inside a horizontal layout
                let model = src[ms..me].trim_end();
                if hbox && model.starts_with('[') && model.ends_with(']') {
                    out.truncate(out.len() - (e.ty.0 - ms));
                    out.push_str(&reverse_array(model));
                    out.push_str(&src[ms + model.len()..e.ty.0]);
                }
            }
            out.push_str(ty);
            if needs.contains(ty) {
                out.push_str(SUFFIX);
            }
            out.push_str(&src[e.ty.1..e.open]);
            out.push('{');
            out.push_str(&body(src, e.open, e.close, ty == "HorizontalLayout" || ROWS.contains(&ty), needs));
            out.push('}');
            order.push((true, elems.len()));
            elems.push(out);
            i = e.close + 1;
        } else {
            let end = statement_end(s, i, close);
            let mut st = src[i..end].to_string();
            if hbox {
                // packing towards the reading start flips sides too
                let t = st.replace(' ', "");
                if t == "alignment:end;" {
                    st = "alignment: start;".into();
                } else if t == "alignment:start;" {
                    st = "alignment: end;".into();
                }
            }
            order.push((false, others.len()));
            others.push(st);
            i = end;
        }
    }
    if hbox {
        elems.reverse();
    }
    let mut out = String::from("\n");
    // keep statements in place; elements fill the element slots (reversed in a row)
    let mut ei = 0;
    for (is_elem, idx) in order {
        if is_elem {
            out.push_str(&elems[ei]);
            ei += 1;
        } else {
            out.push_str(&others[idx]);
        }
        out.push('\n');
    }
    out
}

fn components(src: &str) -> Vec<Comp> {
    let s = src.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    let mut depth = 0i32;
    while i < s.len() {
        if let Some(k) = skip_literal(s, i) {
            i = k;
            continue;
        }
        match s[i] {
            b'{' | b'(' | b'[' => depth += 1,
            b'}' | b')' | b']' => depth -= 1,
            _ => {}
        }
        if depth == 0 && (i == 0 || !is_ident(s[i - 1])) {
            let exported = word_at(s, i, "export");
            let j = if exported { skip_ws(s, i + 6) } else { i };
            if word_at(s, j, "component") {
                let k = skip_ws(s, j + 9);
                let (a, b) = ident_at(s, k).expect("component name");
                let name = src[a..b].to_string();
                let mut m = skip_ws(s, b);
                let mut base = None;
                if word_at(s, m, "inherits") {
                    let n = skip_ws(s, m + 8);
                    let (c, d) = ident_at(s, n).expect("base name");
                    base = Some(src[c..d].to_string());
                    m = skip_ws(s, d);
                }
                assert_eq!(s[m], b'{', "mirror: expected '{{' after component {name}");
                let close = match_close(s, m);
                out.push(Comp { name, base, exported, open: m, close });
                i = close + 1;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// Element type names used inside a body.
fn used_types(src: &str, open: usize, close: usize, acc: &mut HashSet<String>) {
    let s = src.as_bytes();
    let mut i = open + 1;
    loop {
        i = skip_ws(s, i);
        if i >= close {
            break;
        }
        if s[i..].starts_with(SLOT.as_bytes()) {
            i += SLOT.len();
        } else if let Some(e) = element_at(s, i) {
            acc.insert(src[e.ty.0..e.ty.1].to_string());
            used_types(src, e.open, e.close, acc);
            i = e.close + 1;
        } else {
            i = statement_end(s, i, close);
        }
    }
}

/// Return `src` with the `...Ltr` copies inserted. `needs` holds the names (from
/// this and earlier files) that have a copy; it is extended with this file's.
pub fn generate(src: &str, needs: &mut HashSet<String>) -> String {
    let comps = components(src);
    let info: Vec<(String, Option<String>, HashSet<String>)> = comps
        .iter()
        .map(|c| {
            let mut used = HashSet::new();
            used_types(src, c.open, c.close, &mut used);
            (c.name.clone(), c.base.clone(), used)
        })
        .collect();
    // fixpoint: a component needs a copy if it is or uses a row, or a component that needs one
    loop {
        let mut changed = false;
        for (name, base, used) in &info {
            if needs.contains(name) || base.as_deref() == Some("Window") {
                continue;
            }
            let hit = base.as_deref() == Some("HorizontalLayout")
                || base.as_ref().is_some_and(|b| needs.contains(b))
                || used.contains("HorizontalLayout")
                || used.iter().any(|u| needs.contains(u));
            if hit {
                needs.insert(name.clone());
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    // each copy goes right after its original (Slint wants definitions before use)
    let mut out = String::new();
    let mut last = 0;
    for c in &comps {
        if !needs.contains(&c.name) {
            continue;
        }
        out.push_str(&src[last..=c.close]);
        out.push_str("\n\n// generated left-to-right copy (build/mirror.rs)\n");
        last = c.close + 1;
        let base = match &c.base {
            Some(b) if needs.contains(b) => format!(" inherits {b}{SUFFIX}"),
            Some(b) => format!(" inherits {b}"),
            None => String::new(),
        };
        let hbox = c.base.as_deref().is_some_and(|b| b == "HorizontalLayout" || ROWS.contains(&b));
        out.push_str(&format!(
            "{}component {}{SUFFIX}{base} {{{}}}\n\n",
            if c.exported { "export " } else { "" },
            c.name,
            body(src, c.open, c.close, hbox, needs)
        ));
    }
    out.push_str(&src[last..]);
    out
}

/// Add the `...Ltr` names to `import { A, B } from "file";` lists.
pub fn extend_imports(src: &str, needs: &HashSet<String>) -> String {
    let mut out = String::new();
    for line in src.split_inclusive('\n') {
        let t = line.trim_start();
        if t.starts_with("import {") {
            if let (Some(a), Some(b)) = (line.find('{'), line.find('}')) {
                let names: Vec<&str> = line[a + 1..b].split(',').map(|x| x.trim()).filter(|x| !x.is_empty()).collect();
                let mut all: Vec<String> = names.iter().map(|x| x.to_string()).collect();
                for n in &names {
                    if needs.contains(*n) {
                        all.push(format!("{n}{SUFFIX}"));
                    }
                }
                out.push_str(&line[..a + 1]);
                out.push(' ');
                out.push_str(&all.join(", "));
                out.push(' ');
                out.push_str(&line[b..]);
                continue;
            }
        }
        out.push_str(line);
    }
    out
}
