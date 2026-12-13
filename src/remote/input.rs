//! Mouse and keyboard: mapping the viewer's key events, injecting on the host.

use super::proto::{Input, Monitor};

/// What to send for one key event coming from the Slint viewer.
#[derive(Debug, PartialEq)]
pub enum KeyMap {
    Vk(u16),
    Text(String),
    None,
}

/// Map Slint key text (special keys use private-use code points) to a Windows
/// virtual key, or to typed text. Letters and digits pressed with Ctrl/Alt/Win
/// become virtual keys so shortcuts like Ctrl+C work on the remote side;
/// otherwise characters are typed as text, which keeps the viewer's layout.
pub fn map_key(text: &str, ctrl: bool, alt: bool, meta: bool) -> KeyMap {
    let mut it = text.chars();
    let (Some(c), None) = (it.next(), it.next()) else {
        return if text.is_empty() { KeyMap::None } else { KeyMap::Text(text.to_string()) };
    };
    let vk: u16 = match c {
        '\u{8}' => 0x08,
        '\t' | '\u{19}' => 0x09,
        '\n' | '\r' => 0x0D,
        '\u{1b}' => 0x1B,
        '\u{7f}' => 0x2E,
        '\u{10}' => 0xA0,
        '\u{11}' => 0xA2,
        '\u{12}' => 0xA4,
        '\u{13}' => 0xA5,
        '\u{14}' => 0x14,
        '\u{15}' => 0xA1,
        '\u{16}' => 0xA3,
        '\u{17}' => 0x5B,
        '\u{18}' => 0x5C,
        ' ' => 0x20,
        '\u{F700}' => 0x26,
        '\u{F701}' => 0x28,
        '\u{F702}' => 0x25,
        '\u{F703}' => 0x27,
        '\u{F704}'..='\u{F71B}' => 0x70 + (c as u16 - 0xF704),
        '\u{F727}' => 0x2D,
        '\u{F729}' => 0x24,
        '\u{F72B}' => 0x23,
        '\u{F72C}' => 0x21,
        '\u{F72D}' => 0x22,
        '\u{F72F}' => 0x91,
        '\u{F730}' => 0x13,
        '\u{F731}' => 0x2C,
        '\u{F735}' => 0x5D,
        _ if (ctrl || alt || meta) && c.is_ascii_alphanumeric() => c.to_ascii_uppercase() as u16,
        _ if ctrl || alt || meta => match c {
            '-' | '_' => 0xBD,
            '=' | '+' => 0xBB,
            ',' | '<' => 0xBC,
            '.' | '>' => 0xBE,
            '/' | '?' => 0xBF,
            ';' | ':' => 0xBA,
            '\'' | '"' => 0xDE,
            '[' | '{' => 0xDB,
            ']' | '}' => 0xDD,
            '\\' | '|' => 0xDC,
            '`' | '~' => 0xC0,
            _ => return KeyMap::Text(c.to_string()),
        },
        c if (c as u32) < 0x20 || ('\u{F700}'..='\u{F8FF}').contains(&c) => return KeyMap::None,
        c => return KeyMap::Text(c.to_string()),
    };
    KeyMap::Vk(vk)
}

/// Inject one event; mouse positions are relative to `mon`.
#[cfg(windows)]
pub fn apply(ev: &Input, mon: &Monitor) {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::*;
    fn mouse(dx: i32, dy: i32, data: i32, flags: u32) -> INPUT {
        let mut i: INPUT = unsafe { std::mem::zeroed() };
        i.r#type = INPUT_MOUSE;
        i.Anonymous.mi = MOUSEINPUT { dx, dy, mouseData: data as _, dwFlags: flags, time: 0, dwExtraInfo: 0 };
        i
    }
    fn key(vk: u16, scan: u16, flags: u32) -> INPUT {
        let mut i: INPUT = unsafe { std::mem::zeroed() };
        i.r#type = INPUT_KEYBOARD;
        i.Anonymous.ki = KEYBDINPUT { wVk: vk, wScan: scan, dwFlags: flags, time: 0, dwExtraInfo: 0 };
        i
    }
    let send = |v: &[INPUT]| unsafe {
        SendInput(v.len() as u32, v.as_ptr(), std::mem::size_of::<INPUT>() as i32);
    };
    match ev {
        Input::Mouse { x, y } => {
            use windows_sys::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CXVIRTUALSCREEN, SM_CYVIRTUALSCREEN, SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN};
            // absolute coordinates are 0..65535 across the whole virtual desktop
            let (vx, vy, vw, vh) = unsafe {
                (
                    GetSystemMetrics(SM_XVIRTUALSCREEN) as i64,
                    GetSystemMetrics(SM_YVIRTUALSCREEN) as i64,
                    GetSystemMetrics(SM_CXVIRTUALSCREEN).max(2) as i64,
                    GetSystemMetrics(SM_CYVIRTUALSCREEN).max(2) as i64,
                )
            };
            let px = mon.x as i64 + (*x as i64).min(mon.w as i64 - 1);
            let py = mon.y as i64 + (*y as i64).min(mon.h as i64 - 1);
            let ax = ((px - vx) * 65535 / (vw - 1)) as i32;
            let ay = ((py - vy) * 65535 / (vh - 1)) as i32;
            send(&[mouse(ax, ay, 0, MOUSEEVENTF_MOVE | MOUSEEVENTF_ABSOLUTE | MOUSEEVENTF_VIRTUALDESK)]);
        }
        Input::Button { button, down } => {
            let f = match (button, down) {
                (0, true) => MOUSEEVENTF_LEFTDOWN,
                (0, false) => MOUSEEVENTF_LEFTUP,
                (1, true) => MOUSEEVENTF_RIGHTDOWN,
                (1, false) => MOUSEEVENTF_RIGHTUP,
                (2, true) => MOUSEEVENTF_MIDDLEDOWN,
                (2, false) => MOUSEEVENTF_MIDDLEUP,
                _ => return,
            };
            send(&[mouse(0, 0, 0, f)]);
        }
        Input::Wheel { dx, dy } => {
            if *dy != 0 {
                send(&[mouse(0, 0, *dy as i32, MOUSEEVENTF_WHEEL)]);
            }
            if *dx != 0 {
                send(&[mouse(0, 0, *dx as i32, MOUSEEVENTF_HWHEEL)]);
            }
        }
        Input::Key { vk, down } => {
            let ext = matches!(*vk, 0x21..=0x28 | 0x2C | 0x2D | 0x2E | 0x5B | 0x5C | 0x5D | 0x6F | 0x90 | 0xA3 | 0xA5);
            let scan = unsafe { MapVirtualKeyW(*vk as u32, MAPVK_VK_TO_VSC) } as u16;
            let mut f = if *down { 0 } else { KEYEVENTF_KEYUP };
            if ext {
                f |= KEYEVENTF_EXTENDEDKEY;
            }
            send(&[key(*vk, scan, f)]);
        }
        Input::Text(t) => {
            let mut v = Vec::new();
            for u in t.encode_utf16() {
                v.push(key(0, u, KEYEVENTF_UNICODE));
                v.push(key(0, u, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP));
            }
            if !v.is_empty() {
                send(&v);
            }
        }
    }
}

/// Linux: XTEST. macOS: CoreGraphics events. Tests only record the input.
#[cfg(not(windows))]
pub fn apply(ev: &Input, mon: &Monitor) {
    if super::capture::pretend() {
        LOG.lock().unwrap().push(ev.clone());
        return;
    }
    #[cfg(target_os = "linux")]
    {
        thread_local! {
            // one connection per session (this runs on the session's input thread)
            static X: std::cell::RefCell<Option<super::x11::Injector>> = const { std::cell::RefCell::new(None) };
        }
        X.with(|x| {
            let mut x = x.borrow_mut();
            if x.is_none() {
                *x = super::x11::Injector::new();
            }
            if let Some(i) = x.as_mut() {
                i.apply(ev, mon);
            }
        });
    }
    #[cfg(target_os = "macos")]
    super::mac::apply(ev, mon);
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let _ = mon;
}

#[cfg(not(windows))]
static LOG: std::sync::Mutex<Vec<Input>> = std::sync::Mutex::new(Vec::new());

#[cfg(all(test, not(windows)))]
pub fn test_log() -> Vec<Input> {
    LOG.lock().unwrap().clone()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn keys() {
        assert_eq!(map_key("a", false, false, false), KeyMap::Text("a".into()));
        assert_eq!(map_key("ش", false, false, false), KeyMap::Text("ش".into()));
        assert_eq!(map_key("c", true, false, false), KeyMap::Vk(0x43));
        assert_eq!(map_key("\n", false, false, false), KeyMap::Vk(0x0D));
        assert_eq!(map_key("\u{F702}", false, false, false), KeyMap::Vk(0x25));
        assert_eq!(map_key("\u{F70F}", false, false, false), KeyMap::Vk(0x7B));
        assert_eq!(map_key("\u{11}", true, false, false), KeyMap::Vk(0xA2));
        assert_eq!(map_key("-", true, false, false), KeyMap::Vk(0xBD));
        assert_eq!(map_key("", false, false, false), KeyMap::None);
        assert_eq!(map_key("\u{F748}", false, false, false), KeyMap::None);
    }
}
