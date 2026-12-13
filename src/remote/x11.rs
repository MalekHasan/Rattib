//! Linux (X11): looking at the screen and moving the mouse and keyboard.
//!
//! Talks to the X server directly (x11rb, no libX11): `GetImage` for the
//! picture, RandR for the monitors and the XTEST extension for input.
//! A Wayland session can't be captured this way (its windows don't live on
//! the X server), so there the host side is reported as unavailable.

use super::codec::Frame;
use super::proto::{Input, Monitor};
use std::time::{Duration, Instant};
use x11rb::connection::Connection;
use x11rb::protocol::randr::ConnectionExt as _;
use x11rb::protocol::xproto::{ConnectionExt as _, ImageFormat};
use x11rb::protocol::xtest::ConnectionExt as _;
use x11rb::rust_connection::RustConnection;

/// Why this computer's screen can't be shared.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Unusable {
    Wayland,
    NoDisplay,
    NoXtest,
}

pub fn usable() -> Result<(), Unusable> {
    let wayland = std::env::var_os("WAYLAND_DISPLAY").is_some_and(|v| !v.is_empty())
        || std::env::var("XDG_SESSION_TYPE").is_ok_and(|v| v.eq_ignore_ascii_case("wayland"));
    if wayland {
        return Err(Unusable::Wayland);
    }
    let (conn, _) = x11rb::connect(None).map_err(|_| Unusable::NoDisplay)?;
    let ok = conn.xtest_get_version(2, 2).ok().and_then(|c| c.reply().ok()).is_some();
    if ok {
        Ok(())
    } else {
        Err(Unusable::NoXtest)
    }
}

/// Every monitor (primary first), in pixels of the X screen.
pub fn monitors() -> Vec<Monitor> {
    let mut v = Vec::new();
    let Ok((conn, screen)) = x11rb::connect(None) else { return v };
    let s = &conn.setup().roots[screen];
    if let Some(r) = conn.randr_get_monitors(s.root, true).ok().and_then(|c| c.reply().ok()) {
        for m in r.monitors {
            if m.width > 0 && m.height > 0 {
                v.push(Monitor { x: m.x as i32, y: m.y as i32, w: m.width as u32, h: m.height as u32, primary: m.primary });
            }
        }
    }
    if v.is_empty() {
        v.push(Monitor { x: 0, y: 0, w: s.width_in_pixels as u32, h: s.height_in_pixels as u32, primary: true });
    }
    if !v.iter().any(|m| m.primary) {
        v[0].primary = true;
    }
    v.sort_by_key(|m| (!m.primary, m.x, m.y));
    v
}

pub struct Capture {
    conn: RustConnection,
    root: u32,
    mon: Monitor,
    /// bytes per pixel the server sends, and whether red comes first
    bpp: usize,
    rgb: bool,
    last: Instant,
}

impl Capture {
    pub fn new(mon: &Monitor) -> Option<Capture> {
        usable().ok()?;
        let (conn, screen) = x11rb::connect(None).ok()?;
        let setup = conn.setup();
        let s = &setup.roots[screen];
        let bpp = setup.pixmap_formats.iter().find(|f| f.depth == s.root_depth).map(|f| f.bits_per_pixel as usize / 8)?;
        let visual = s.allowed_depths.iter().flat_map(|d| d.visuals.iter()).find(|v| v.visual_id == s.root_visual)?;
        if bpp != 4 && bpp != 3 {
            return None;
        }
        let rgb = visual.red_mask == 0xff;
        let root = s.root;
        // the monitor may be gone or smaller by now: stay inside the screen
        let (sw, sh) = (s.width_in_pixels as i32, s.height_in_pixels as i32);
        let x = mon.x.clamp(0, sw - 1);
        let y = mon.y.clamp(0, sh - 1);
        let w = (mon.w as i32).min(sw - x).max(1) as u32;
        let h = (mon.h as i32).min(sh - y).max(1) as u32;
        Some(Capture { conn, root, mon: Monitor { x, y, w, h, primary: mon.primary }, bpp, rgb, last: Instant::now() - Duration::from_secs(1) })
    }

    pub fn size(&self) -> (usize, usize) {
        (self.mon.w as usize, self.mon.h as usize)
    }

    pub fn grab(&mut self) -> Option<Frame> {
        // the session asks about 30 times a second; this only stops a caller that asks faster
        let since = self.last.elapsed();
        if since < Duration::from_millis(25) {
            std::thread::sleep(Duration::from_millis(25) - since);
        }
        self.last = Instant::now();
        let (w, h) = self.size();
        let img = self
            .conn
            .get_image(ImageFormat::Z_PIXMAP, self.root, self.mon.x as i16, self.mon.y as i16, w as u16, h as u16, !0)
            .ok()?
            .reply()
            .ok()?;
        let mut data = img.data;
        if self.bpp == 3 {
            // rows are padded to 4 bytes
            let stride = (w * 3 + 3) & !3;
            let mut out = vec![255u8; w * h * 4];
            for y in 0..h {
                for x in 0..w {
                    let s = y * stride + x * 3;
                    out[(y * w + x) * 4..][..3].copy_from_slice(data.get(s..s + 3)?);
                }
            }
            data = out;
        }
        if data.len() < w * h * 4 {
            return None;
        }
        if self.rgb {
            for p in data.chunks_exact_mut(4) {
                p.swap(0, 2);
            }
        }
        Some(Frame { w, h, stride: w * 4, data })
    }
}

// ------------------------------------------------------------------ input

/// The X keysym for a Windows virtual-key code.
fn keysym_for_vk(vk: u16) -> Option<u32> {
    Some(match vk {
        0x08 => 0xff08,                         // BackSpace
        0x09 => 0xff09,                         // Tab
        0x0D => 0xff0d,                         // Return
        0x10 | 0xA0 => 0xffe1,                  // Shift_L
        0xA1 => 0xffe2,                         // Shift_R
        0x11 | 0xA2 => 0xffe3,                  // Control_L
        0xA3 => 0xffe4,                         // Control_R
        0x12 | 0xA4 => 0xffe9,                  // Alt_L
        0xA5 => 0xffea,                         // Alt_R
        0x13 => 0xff13,                         // Pause
        0x14 => 0xffe5,                         // Caps_Lock
        0x1B => 0xff1b,                         // Escape
        0x20 => 0x20,
        0x21 => 0xff55,                         // Page Up
        0x22 => 0xff56,                         // Page Down
        0x23 => 0xff57,                         // End
        0x24 => 0xff50,                         // Home
        0x25 => 0xff51,                         // Left
        0x26 => 0xff52,                         // Up
        0x27 => 0xff53,                         // Right
        0x28 => 0xff54,                         // Down
        0x2C => 0xff61,                         // Print
        0x2D => 0xff63,                         // Insert
        0x2E => 0xffff,                         // Delete
        0x30..=0x39 => vk as u32,               // digits
        0x41..=0x5A => vk as u32 + 0x20,        // letters (lower case keysyms)
        0x5B => 0xffeb,                         // Super_L
        0x5C => 0xffec,                         // Super_R
        0x5D => 0xff67,                         // Menu
        0x60..=0x69 => 0xffb0 + (vk as u32 - 0x60), // keypad digits
        0x6A => 0xffaa,
        0x6B => 0xffab,
        0x6D => 0xffad,
        0x6E => 0xffae,
        0x6F => 0xffaf,
        0x70..=0x7B => 0xffbe + (vk as u32 - 0x70), // F1..F12
        0x90 => 0xff7f,                         // Num_Lock
        0x91 => 0xff14,                         // Scroll_Lock
        0xBA => 0x3b,
        0xBB => 0x3d,
        0xBC => 0x2c,
        0xBD => 0x2d,
        0xBE => 0x2e,
        0xBF => 0x2f,
        0xC0 => 0x60,
        0xDB => 0x5b,
        0xDC => 0x5c,
        0xDD => 0x5d,
        0xDE => 0x27,
        _ => return None,
    })
}

/// The X keysym that types this character.
fn keysym_for_char(c: char) -> u32 {
    match c {
        '\n' | '\r' => 0xff0d,
        '\t' => 0xff09,
        '\u{8}' => 0xff08,
        ' '..='~' | '\u{a0}'..='\u{ff}' => c as u32,
        _ => 0x0100_0000 | c as u32,
    }
}

const KEY_PRESS: u8 = 2;
const KEY_RELEASE: u8 = 3;
const BUTTON_PRESS: u8 = 4;
const BUTTON_RELEASE: u8 = 5;
const MOTION: u8 = 6;

/// Keycodes nothing is on: typed characters are put there (like xdotool does),
/// so text arrives as typed whatever keyboard layout the host uses.
const SPARES: usize = 8;

pub struct Injector {
    conn: RustConnection,
    root: u32,
    min_keycode: u8,
    per: usize,
    keysyms: Vec<u32>,
    /// (keycode, keysym now on it, last used)
    spare: Vec<(u8, u32, u64)>,
    tick: u64,
    /// scroll that hasn't added up to a full notch yet
    wheel: (i32, i32),
}

impl Injector {
    pub fn new() -> Option<Injector> {
        usable().ok()?;
        let (conn, screen) = x11rb::connect(None).ok()?;
        let setup = conn.setup();
        let root = setup.roots[screen].root;
        let (min, max) = (setup.min_keycode, setup.max_keycode);
        let map = conn.get_keyboard_mapping(min, max - min + 1).ok()?.reply().ok()?;
        let per = map.keysyms_per_keycode as usize;
        // from the top: the low keycodes are the real keys even when unmapped here
        let mut spare = Vec::new();
        for code in (min..=max).rev() {
            let i = (code - min) as usize * per;
            if map.keysyms.get(i..i + per).is_some_and(|k| k.iter().all(|s| *s == 0)) {
                spare.push((code, 0u32, 0u64));
                if spare.len() == SPARES {
                    break;
                }
            }
        }
        Some(Injector { conn, root, min_keycode: min, per, keysyms: map.keysyms, spare, tick: 0, wheel: (0, 0) })
    }

    fn fake(&self, kind: u8, detail: u8, x: i16, y: i16) {
        let _ = self.conn.xtest_fake_input(kind, detail, 0, self.root, x, y, 0);
    }

    fn flush(&self) {
        let _ = self.conn.flush();
    }

    /// A key that carries this keysym without Shift in the host's layout.
    fn keycode(&self, keysym: u32) -> Option<u8> {
        if self.per == 0 {
            return None;
        }
        self.keysyms.chunks(self.per).position(|k| k[0] == keysym).map(|i| self.min_keycode + i as u8)
    }

    /// A spare key that types `keysym` (remapped if needed).
    fn spare_for(&mut self, keysym: u32) -> Option<u8> {
        self.tick += 1;
        let tick = self.tick;
        if let Some(s) = self.spare.iter_mut().find(|s| s.1 == keysym) {
            s.2 = tick;
            return Some(s.0);
        }
        let s = self.spare.iter_mut().min_by_key(|s| s.2)?;
        (s.1, s.2) = (keysym, tick);
        let code = s.0;
        // both columns: a lone letter would be read as "lower case, upper with Shift"
        let _ = self.conn.change_keyboard_mapping(1, code, 2, &[keysym, keysym]);
        // wait until the server has it, and give programs a moment to notice
        let _ = self.conn.get_input_focus().ok().map(|c| c.reply());
        std::thread::sleep(Duration::from_millis(12));
        Some(code)
    }

    pub fn apply(&mut self, ev: &Input, mon: &Monitor) {
        match ev {
            Input::Mouse { x, y } => {
                self.fake(MOTION, 0, (mon.x + *x as i32) as i16, (mon.y + *y as i32) as i16);
            }
            Input::Button { button, down } => {
                let b = match button {
                    0 => 1,
                    1 => 3,
                    _ => 2,
                };
                self.fake(if *down { BUTTON_PRESS } else { BUTTON_RELEASE }, b, 0, 0);
            }
            Input::Wheel { dx, dy } => {
                // X scrolls in whole notches: buttons 4/5 (up/down) and 6/7 (left/right)
                self.wheel.0 += *dx as i32;
                self.wheel.1 += *dy as i32;
                for (acc, pos, neg) in [(&mut self.wheel.1, 4u8, 5u8), (&mut self.wheel.0, 7u8, 6u8)] {
                    let n = *acc / 120;
                    *acc -= n * 120;
                    let b = if n > 0 { pos } else { neg };
                    for _ in 0..n.unsigned_abs().min(20) {
                        let _ = self.conn.xtest_fake_input(BUTTON_PRESS, b, 0, self.root, 0, 0, 0);
                        let _ = self.conn.xtest_fake_input(BUTTON_RELEASE, b, 0, self.root, 0, 0, 0);
                    }
                }
            }
            Input::Key { vk, down } => {
                let Some(sym) = keysym_for_vk(*vk) else { return };
                let Some(code) = self.keycode(sym).or_else(|| self.spare_for(sym)) else { return };
                self.fake(if *down { KEY_PRESS } else { KEY_RELEASE }, code, 0, 0);
            }
            Input::Text(t) => {
                for c in t.chars().take(4096) {
                    let sym = keysym_for_char(c);
                    // control characters keep their own keys; the rest goes through a spare key
                    let code = if sym >= 0xff00 && sym <= 0xffff { self.keycode(sym) } else { None };
                    let Some(code) = code.or_else(|| self.spare_for(sym)) else { continue };
                    self.fake(KEY_PRESS, code, 0, 0);
                    self.fake(KEY_RELEASE, code, 0, 0);
                }
            }
        }
        self.flush();
    }
}

impl Drop for Injector {
    fn drop(&mut self) {
        // give the spare keys back
        for s in &self.spare {
            if s.1 != 0 {
                let _ = self.conn.change_keyboard_mapping(1, s.0, 2, &[0, 0]);
            }
        }
        self.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keysyms() {
        assert_eq!(keysym_for_vk(0x41), Some(0x61));
        assert_eq!(keysym_for_vk(0x70), Some(0xffbe));
        assert_eq!(keysym_for_vk(0x7B), Some(0xffc9));
        assert_eq!(keysym_for_vk(0x69), Some(0xffb9));
        assert_eq!(keysym_for_vk(0x07), None);
        assert_eq!(keysym_for_char('a'), 0x61);
        assert_eq!(keysym_for_char('é'), 0xe9);
        assert_eq!(keysym_for_char('ش'), 0x0100_0634);
        assert_eq!(keysym_for_char('\n'), 0xff0d);
    }

    /// Against a real X server (e.g. `Xvfb :99 & DISPLAY=:99 cargo test x11_live -- --ignored`):
    /// the picture has the screen's size, the pointer goes where it is sent,
    /// and typed text (whatever the layout) arrives in a window as typed.
    #[test]
    #[ignore]
    fn x11_live() {
        use x11rb::protocol::xproto::*;
        use x11rb::protocol::Event;
        assert_eq!(usable(), Ok(()));
        let mons = monitors();
        assert!(!mons.is_empty() && mons[0].primary, "{mons:?}");
        let m = mons[0].clone();

        // a window that takes the keyboard and reports what it gets
        let (conn, screen) = x11rb::connect(None).unwrap();
        let s = &conn.setup().roots[screen];
        let win = conn.generate_id().unwrap();
        let aux = CreateWindowAux::new().background_pixel(0x00ff_8000).event_mask(EventMask::KEY_PRESS | EventMask::BUTTON_PRESS);
        conn.create_window(0, win, s.root, 40, 30, 300, 200, 0, WindowClass::INPUT_OUTPUT, 0, &aux).unwrap();
        conn.map_window(win).unwrap();
        conn.flush().unwrap();
        std::thread::sleep(Duration::from_millis(300));
        conn.set_input_focus(InputFocus::POINTER_ROOT, win, 0u32).unwrap();
        conn.flush().unwrap();

        // the picture: right size, and our orange window is in it
        let mut cap = Capture::new(&m).unwrap();
        assert_eq!(cap.size(), (m.w as usize, m.h as usize));
        let f = cap.grab().unwrap();
        assert_eq!(f.data.len(), f.w * f.h * 4);
        let px = &f.data[(100 * f.w + 100) * 4..][..3];
        assert_eq!(px, &[0x00, 0x80, 0xff], "BGR of the window's colour");

        let mut inj = Injector::new().unwrap();
        assert!(!inj.spare.is_empty());
        inj.apply(&Input::Mouse { x: 123, y: 145 }, &m);
        // (two connections: the server may answer our question before it has moved the pointer)
        let want = (m.x as i16 + 123, m.y as i16 + 145);
        let t0 = std::time::Instant::now();
        loop {
            let p = conn.query_pointer(s.root).unwrap().reply().unwrap();
            if (p.root_x, p.root_y) == want {
                break;
            }
            assert!(t0.elapsed() < Duration::from_secs(1), "the pointer is at {:?}, not {want:?}", (p.root_x, p.root_y));
            std::thread::sleep(Duration::from_millis(10));
        }
        inj.apply(&Input::Button { button: 0, down: true }, &m);
        inj.apply(&Input::Button { button: 0, down: false }, &m);

        let text = "Aa ش!é€";
        inj.apply(&Input::Text(text.into()), &m);
        inj.apply(&Input::Key { vk: 0x0D, down: true }, &m);
        inj.apply(&Input::Key { vk: 0x0D, down: false }, &m);
        std::thread::sleep(Duration::from_millis(300));

        // what arrived, read with the keyboard mapping as it is now
        let setup = conn.setup();
        let map = conn.get_keyboard_mapping(setup.min_keycode, setup.max_keycode - setup.min_keycode + 1).unwrap().reply().unwrap();
        let per = map.keysyms_per_keycode as usize;
        let (mut keys, mut clicks) = (Vec::new(), 0);
        while let Ok(Some(ev)) = conn.poll_for_event() {
            match ev {
                Event::KeyPress(k) => keys.push(map.keysyms[(k.detail - setup.min_keycode) as usize * per]),
                Event::ButtonPress(_) => clicks += 1,
                _ => {}
            }
        }
        assert_eq!(clicks, 1);
        // the mapping of a spare key may have moved on since: check the ones typed last
        let want: Vec<u32> = text.chars().map(keysym_for_char).chain([0xff0d]).collect();
        assert_eq!(keys.len(), want.len(), "{keys:x?}");
        assert_eq!(keys[keys.len() - 1], 0xff0d);
        // seven different characters fit in the eight spare keys, so none was remapped
        assert_eq!(keys, want, "{keys:x?}");
        drop(inj);
        conn.destroy_window(win).unwrap();
        conn.flush().unwrap();
    }
}
