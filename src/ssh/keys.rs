//! Keys pressed in the terminal → the bytes a program on the server expects
//! (xterm conventions).

#[derive(Clone, Copy, Default, Debug)]
pub struct Mods {
    pub ctrl: bool,
    pub alt: bool,
    pub shift: bool,
}

impl Mods {
    /// xterm's modifier number: 1 + shift + 2·alt + 4·ctrl
    fn code(self) -> u8 {
        1 + self.shift as u8 + 2 * self.alt as u8 + 4 * self.ctrl as u8
    }
    fn any(self) -> bool {
        self.shift || self.alt || self.ctrl
    }
}

/// `text` is what Slint reports for the key (a character, or one of its
/// private-use codes for arrows, F-keys and so on). `app_cursor`: the program
/// asked for "application cursor keys" (vim, less, htop).
pub fn bytes(text: &str, m: Mods, app_cursor: bool) -> Option<Vec<u8>> {
    let mut chars = text.chars();
    let c = chars.next()?;
    if chars.next().is_some() {
        // (several characters at once: typed text, as is)
        return Some(text.as_bytes().to_vec());
    }
    let csi = |final_: char, m: Mods| -> Vec<u8> {
        if m.any() {
            format!("\x1b[1;{}{final_}", m.code()).into_bytes()
        } else if app_cursor {
            format!("\x1bO{final_}").into_bytes()
        } else {
            format!("\x1b[{final_}").into_bytes()
        }
    };
    let tilde = |n: u8, m: Mods| -> Vec<u8> {
        if m.any() {
            format!("\x1b[{n};{}~", m.code()).into_bytes()
        } else {
            format!("\x1b[{n}~").into_bytes()
        }
    };
    let out = match c {
        '\u{F700}' => csi('A', m),
        '\u{F701}' => csi('B', m),
        '\u{F703}' => csi('C', m),
        '\u{F702}' => csi('D', m),
        '\u{F729}' => csi('H', m),
        '\u{F72B}' => csi('F', m),
        '\u{F727}' => tilde(2, m),
        '\u{F72C}' => tilde(5, m),
        '\u{F72D}' => tilde(6, m),
        // F1–F4, then F5–F12
        '\u{F704}'..='\u{F707}' => {
            let f = (b'P' + (c as u32 - 0xF704) as u8) as char;
            if m.any() {
                format!("\x1b[1;{}{f}", m.code()).into_bytes()
            } else {
                format!("\x1bO{f}").into_bytes()
            }
        }
        '\u{F708}'..='\u{F70F}' => tilde([15, 17, 18, 19, 20, 21, 23, 24][(c as u32 - 0xF708) as usize], m),
        '\u{F710}'..='\u{F7FF}' => return None,
        // modifier keys alone, caps lock and the like say nothing
        '\u{0010}'..='\u{0018}' => return None,
        '\n' | '\r' => {
            if m.alt {
                b"\x1b\r".to_vec()
            } else {
                b"\r".to_vec()
            }
        }
        '\u{8}' => {
            if m.ctrl {
                vec![0x08]
            } else if m.alt {
                b"\x1b\x7f".to_vec()
            } else {
                vec![0x7f]
            }
        }
        '\u{7f}' => tilde(3, m),
        '\t' if m.shift => b"\x1b[Z".to_vec(),
        '\u{19}' => b"\x1b[Z".to_vec(),
        '\t' => b"\t".to_vec(),
        '\u{1b}' => vec![0x1b],
        c if m.ctrl && !m.alt => {
            let b = match c.to_ascii_lowercase() {
                ' ' | '@' | '2' => 0,
                l @ 'a'..='z' => l as u8 - b'a' + 1,
                '[' | '3' => 27,
                '\\' | '4' => 28,
                ']' | '5' => 29,
                '^' | '6' => 30,
                '_' | '-' | '/' | '7' => 31,
                '8' | '?' => 127,
                // anything else with Ctrl: the character itself
                _ => return Some(c.to_string().into_bytes()),
            };
            vec![b]
        }
        c => {
            let mut v = Vec::new();
            if m.alt && !m.ctrl {
                v.push(0x1b);
            }
            v.extend_from_slice(c.to_string().as_bytes());
            v
        }
    };
    Some(out)
}

/// Pasted text, wrapped for programs that asked for "bracketed paste" (so a
/// pasted line is not run before the person presses Enter).
pub fn paste(text: &str, bracketed: bool) -> Vec<u8> {
    let t = text.replace("\r\n", "\r").replace('\n', "\r");
    if bracketed {
        // (the end marker inside the text would end the paste early)
        let t = t.replace("\x1b[201~", "");
        format!("\x1b[200~{t}\x1b[201~").into_bytes()
    } else {
        t.into_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn k(s: &str) -> Vec<u8> {
        bytes(s, Mods::default(), false).unwrap()
    }

    #[test]
    fn keys() {
        assert_eq!(k("a"), b"a");
        assert_eq!(k("ع"), "ع".as_bytes());
        assert_eq!(k("\n"), b"\r");
        assert_eq!(k("\u{8}"), b"\x7f");
        assert_eq!(k("\u{F700}"), b"\x1b[A");
        assert_eq!(bytes("\u{F700}", Mods::default(), true).unwrap(), b"\x1bOA");
        let ctrl = Mods { ctrl: true, ..Default::default() };
        assert_eq!(bytes("c", ctrl, false).unwrap(), [3]);
        assert_eq!(bytes("C", ctrl, false).unwrap(), [3]);
        assert_eq!(bytes("\u{F703}", ctrl, false).unwrap(), b"\x1b[1;5C");
        let alt = Mods { alt: true, ..Default::default() };
        assert_eq!(bytes("x", alt, false).unwrap(), b"\x1bx");
        assert_eq!(k("\u{F704}"), b"\x1bOP");
        assert_eq!(k("\u{F708}"), b"\x1b[15~");
        assert_eq!(k("\u{F70F}"), b"\x1b[24~");
        assert_eq!(k("\u{F72C}"), b"\x1b[5~");
        assert_eq!(k("\u{7f}"), b"\x1b[3~");
        assert_eq!(bytes("\t", Mods { shift: true, ..Default::default() }, false).unwrap(), b"\x1b[Z");
        assert!(bytes("\u{0011}", ctrl, false).is_none());
        assert_eq!(paste("ls\nrm -rf /tmp/x\n", true), b"\x1b[200~ls\rrm -rf /tmp/x\r\x1b[201~");
        assert_eq!(paste("a\r\nb", false), b"a\rb");
    }
}
