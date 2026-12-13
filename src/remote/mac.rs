//! macOS: looking at the screen and moving the mouse and keyboard.
//!
//! Plain CoreGraphics calls. macOS asks the person once for two permissions
//! (System Settings → Privacy & Security): "Screen Recording" to see the
//! screen and "Accessibility" to control mouse and keyboard.
//!
//! NOTE: written without a Mac at hand: it type-checks for the Apple
//! targets but has not been run. Treat the host side on macOS as experimental.

use super::codec::Frame;
use super::proto::{Input, Monitor};
use std::ffi::c_void;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CGPoint {
    x: f64,
    y: f64,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CGSize {
    width: f64,
    height: f64,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CGRect {
    origin: CGPoint,
    size: CGSize,
}

type Ref = *mut c_void;

#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {
    fn CGGetActiveDisplayList(max: u32, displays: *mut u32, count: *mut u32) -> i32;
    fn CGMainDisplayID() -> u32;
    fn CGDisplayBounds(display: u32) -> CGRect;
    fn CGImageGetWidth(img: Ref) -> usize;
    fn CGImageGetHeight(img: Ref) -> usize;
    fn CGImageGetBytesPerRow(img: Ref) -> usize;
    fn CGImageGetBitsPerPixel(img: Ref) -> usize;
    fn CGImageGetDataProvider(img: Ref) -> Ref;
    fn CGDataProviderCopyData(provider: Ref) -> Ref;
    fn CGImageRelease(img: Ref);
    fn CGPreflightScreenCaptureAccess() -> bool;
    fn CGRequestScreenCaptureAccess() -> bool;
    fn CGEventCreateMouseEvent(source: Ref, kind: u32, pos: CGPoint, button: u32) -> Ref;
    fn CGEventCreateKeyboardEvent(source: Ref, keycode: u16, down: bool) -> Ref;
    fn CGEventCreateScrollWheelEvent2(source: Ref, units: u32, count: u32, wheel1: i32, wheel2: i32, wheel3: i32) -> Ref;
    fn CGEventKeyboardSetUnicodeString(event: Ref, len: usize, text: *const u16);
    fn CGEventSetIntegerValueField(event: Ref, field: u32, value: i64);
    fn CGEventSetFlags(event: Ref, flags: u64);
    fn CGEventPost(tap: u32, event: Ref);
}

#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    fn CFDataGetBytePtr(data: Ref) -> *const u8;
    fn CFDataGetLength(data: Ref) -> isize;
    fn CFRelease(obj: Ref);
}

#[link(name = "ApplicationServices", kind = "framework")]
extern "C" {
    fn AXIsProcessTrusted() -> bool;
}

/// `CGDisplayCreateImage`, looked up at run time: newer SDKs no longer
/// declare it, the system still has it.
fn create_image_fn() -> Option<unsafe extern "C" fn(u32) -> Ref> {
    let p = unsafe { libc::dlsym(libc::RTLD_DEFAULT, c"CGDisplayCreateImage".as_ptr()) };
    if p.is_null() {
        None
    } else {
        Some(unsafe { std::mem::transmute::<*mut c_void, unsafe extern "C" fn(u32) -> Ref>(p) })
    }
}

/// Why this computer's screen can't be shared.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Unusable {
    /// "Screen Recording" not allowed yet (macOS has just been asked to show its prompt)
    NoScreenPermission,
    /// "Accessibility" not allowed yet
    NoInputPermission,
    /// this macOS has no screen-capture call we know
    NoCapture,
}

pub fn usable() -> Result<(), Unusable> {
    if create_image_fn().is_none() {
        return Err(Unusable::NoCapture);
    }
    unsafe {
        if !CGPreflightScreenCaptureAccess() {
            // shows the system's own prompt (once); the answer counts after a restart of the app
            CGRequestScreenCaptureAccess();
            return Err(Unusable::NoScreenPermission);
        }
        if !AXIsProcessTrusted() {
            return Err(Unusable::NoInputPermission);
        }
    }
    Ok(())
}

fn displays() -> Vec<u32> {
    let mut ids = [0u32; 16];
    let mut n = 0u32;
    unsafe {
        if CGGetActiveDisplayList(16, ids.as_mut_ptr(), &mut n) != 0 {
            return vec![CGMainDisplayID()];
        }
    }
    ids[..n as usize].to_vec()
}

/// Every display (main first), in points of the global desktop.
pub fn monitors() -> Vec<Monitor> {
    let main = unsafe { CGMainDisplayID() };
    let mut v: Vec<Monitor> = displays()
        .into_iter()
        .map(|d| {
            let b = unsafe { CGDisplayBounds(d) };
            Monitor { x: b.origin.x as i32, y: b.origin.y as i32, w: b.size.width as u32, h: b.size.height as u32, primary: d == main }
        })
        .filter(|m| m.w > 0 && m.h > 0)
        .collect();
    v.sort_by_key(|m| (!m.primary, m.x, m.y));
    v
}

pub struct Capture {
    display: u32,
    mon: Monitor,
    grab: unsafe extern "C" fn(u32) -> Ref,
    last: Instant,
}

impl Capture {
    pub fn new(mon: &Monitor) -> Option<Capture> {
        usable().ok()?;
        let display = displays().into_iter().find(|d| {
            let b = unsafe { CGDisplayBounds(*d) };
            (b.origin.x as i32, b.origin.y as i32) == (mon.x, mon.y)
        })?;
        Some(Capture { display, mon: mon.clone(), grab: create_image_fn()?, last: Instant::now() - Duration::from_secs(1) })
    }

    /// Frames are sent in points (a Retina screen is sampled down), so the
    /// picture has the size of `Monitor` and mouse positions need no scaling.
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
        unsafe {
            let img = (self.grab)(self.display);
            if img.is_null() {
                return None;
            }
            let (iw, ih, stride, bpp) = (CGImageGetWidth(img), CGImageGetHeight(img), CGImageGetBytesPerRow(img), CGImageGetBitsPerPixel(img));
            let data = CGDataProviderCopyData(CGImageGetDataProvider(img));
            let mut out = None;
            if !data.is_null() {
                let (ptr, len) = (CFDataGetBytePtr(data), CFDataGetLength(data) as usize);
                if bpp == 32 && !ptr.is_null() && iw >= w && ih >= h && len >= stride * (ih - 1) + iw * 4 {
                    let src = std::slice::from_raw_parts(ptr, len);
                    // whole pixels per point: 1 on a normal screen, 2 on Retina
                    let (fx, fy) = ((iw / w).max(1), (ih / h).max(1));
                    let mut buf = vec![0u8; w * h * 4];
                    for y in 0..h {
                        let row = &src[y * fy * stride..];
                        let dst = &mut buf[y * w * 4..(y + 1) * w * 4];
                        if fx == 1 {
                            dst.copy_from_slice(&row[..w * 4]);
                        } else {
                            for x in 0..w {
                                dst[x * 4..x * 4 + 4].copy_from_slice(&row[x * fx * 4..x * fx * 4 + 4]);
                            }
                        }
                    }
                    // the screen's pixels are BGRA already
                    out = Some(Frame { w, h, stride: w * 4, data: buf });
                }
                CFRelease(data);
            }
            CGImageRelease(img);
            out
        }
    }
}

// ------------------------------------------------------------------ input

/// The Mac key (by position) for a Windows virtual-key code.
fn keycode_for_vk(vk: u16) -> Option<u16> {
    const LETTERS: [u16; 26] = [
        0x00, 0x0B, 0x08, 0x02, 0x0E, 0x03, 0x05, 0x04, 0x22, 0x26, 0x28, 0x25, 0x2E, 0x2D, 0x1F, 0x23, 0x0C, 0x0F, 0x01, 0x11, 0x20, 0x09, 0x0D, 0x07, 0x10,
        0x06,
    ];
    const DIGITS: [u16; 10] = [0x1D, 0x12, 0x13, 0x14, 0x15, 0x17, 0x16, 0x1A, 0x1C, 0x19];
    const KEYPAD: [u16; 10] = [0x52, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59, 0x5B, 0x5C];
    const F: [u16; 12] = [0x7A, 0x78, 0x63, 0x76, 0x60, 0x61, 0x62, 0x64, 0x65, 0x6D, 0x67, 0x6F];
    Some(match vk {
        0x08 => 0x33, // delete (backspace)
        0x09 => 0x30,
        0x0D => 0x24,
        0x10 | 0xA0 => 0x38, // shift
        0xA1 => 0x3C,
        // Ctrl is the shortcut key on Windows and Linux: here that is Command
        0x11 | 0xA2 => 0x37,
        0xA3 => 0x36,
        0x12 | 0xA4 => 0x3A, // option
        0xA5 => 0x3D,
        0x5B | 0x5C => 0x3B, // the Windows key: Control
        0x14 => 0x39,
        0x1B => 0x35,
        0x20 => 0x31,
        0x21 => 0x74,
        0x22 => 0x79,
        0x23 => 0x77,
        0x24 => 0x73,
        0x25 => 0x7B,
        0x26 => 0x7E,
        0x27 => 0x7C,
        0x28 => 0x7D,
        0x2E => 0x75, // forward delete
        0x30..=0x39 => DIGITS[(vk - 0x30) as usize],
        0x41..=0x5A => LETTERS[(vk - 0x41) as usize],
        0x60..=0x69 => KEYPAD[(vk - 0x60) as usize],
        0x6A => 0x43,
        0x6B => 0x45,
        0x6D => 0x4E,
        0x6E => 0x41,
        0x6F => 0x4B,
        0x70..=0x7B => F[(vk - 0x70) as usize],
        0xBA => 0x29,
        0xBB => 0x18,
        0xBC => 0x2B,
        0xBD => 0x1B,
        0xBE => 0x2F,
        0xBF => 0x2C,
        0xC0 => 0x32,
        0xDB => 0x21,
        0xDC => 0x2A,
        0xDD => 0x1E,
        0xDE => 0x27,
        _ => return None,
    })
}

/// The modifier flag a key holds down (CGEventFlags).
fn flag_for_keycode(code: u16) -> u64 {
    match code {
        0x38 | 0x3C => 0x0002_0000, // shift
        0x3B | 0x3E => 0x0004_0000, // control
        0x3A | 0x3D => 0x0008_0000, // option
        0x37 | 0x36 => 0x0010_0000, // command
        _ => 0,
    }
}

#[derive(Default)]
struct State {
    pos: CGPoint,
    /// buttons held (left, right, middle): moves become drags
    held: [bool; 3],
    flags: u64,
    /// for double clicks: (button, when, where, count)
    click: Option<(u8, Instant, CGPoint, i64)>,
}

static STATE: Mutex<Option<State>> = Mutex::new(None);

const TAP: u32 = 0; // kCGHIDEventTap

unsafe fn post(ev: Ref, flags: u64) {
    if ev.is_null() {
        return;
    }
    CGEventSetFlags(ev, flags);
    CGEventPost(TAP, ev);
    CFRelease(ev);
}

pub fn apply(ev: &Input, mon: &Monitor) {
    let mut g = STATE.lock().unwrap();
    let st = g.get_or_insert_with(State::default);
    unsafe {
        match ev {
            Input::Mouse { x, y } => {
                st.pos = CGPoint { x: mon.x as f64 + *x as f64, y: mon.y as f64 + *y as f64 };
                // moved = 5; dragged: left 6, right 7, other 27
                let (kind, button) = match st.held {
                    [true, _, _] => (6, 0),
                    [_, true, _] => (7, 1),
                    [_, _, true] => (27, 2),
                    _ => (5, 0),
                };
                post(CGEventCreateMouseEvent(std::ptr::null_mut(), kind, st.pos, button), st.flags);
            }
            Input::Button { button, down } => {
                let b = (*button).min(2);
                st.held[b as usize] = *down;
                // down/up: left 1/2, right 3/4, other 25/26
                let kind = match (b, *down) {
                    (0, true) => 1,
                    (0, false) => 2,
                    (1, true) => 3,
                    (1, false) => 4,
                    (_, true) => 25,
                    (_, false) => 26,
                };
                // macOS wants to be told which click of a double click this is
                let mut count = 1;
                if *down {
                    if let Some((pb, when, at, n)) = st.click {
                        let near = (at.x - st.pos.x).abs() < 5.0 && (at.y - st.pos.y).abs() < 5.0;
                        if pb == b && near && when.elapsed() < Duration::from_millis(450) {
                            count = (n + 1).min(3);
                        }
                    }
                    st.click = Some((b, Instant::now(), st.pos, count));
                } else if let Some((pb, _, _, n)) = st.click {
                    if pb == b {
                        count = n;
                    }
                }
                let e = CGEventCreateMouseEvent(std::ptr::null_mut(), kind, st.pos, b as u32);
                if !e.is_null() {
                    CGEventSetIntegerValueField(e, 1, count); // kCGMouseEventClickState
                }
                post(e, st.flags);
            }
            Input::Wheel { dx, dy } => {
                // 120 per notch on the wire; pixels here (units 0)
                let px = |v: i16| (v as i32 * 40) / 120;
                post(CGEventCreateScrollWheelEvent2(std::ptr::null_mut(), 0, 2, px(*dy), -px(*dx), 0), st.flags);
            }
            Input::Key { vk, down } => {
                let Some(code) = keycode_for_vk(*vk) else { return };
                let f = flag_for_keycode(code);
                if *down {
                    st.flags |= f;
                } else {
                    st.flags &= !f;
                }
                post(CGEventCreateKeyboardEvent(std::ptr::null_mut(), code, *down), st.flags);
            }
            Input::Text(t) => {
                for c in t.chars().take(4096) {
                    if c == '\n' || c == '\r' {
                        post(CGEventCreateKeyboardEvent(std::ptr::null_mut(), 0x24, true), 0);
                        post(CGEventCreateKeyboardEvent(std::ptr::null_mut(), 0x24, false), 0);
                        continue;
                    }
                    let mut buf = [0u16; 2];
                    let units = c.encode_utf16(&mut buf);
                    for down in [true, false] {
                        let e = CGEventCreateKeyboardEvent(std::ptr::null_mut(), 0, down);
                        if !e.is_null() {
                            CGEventKeyboardSetUnicodeString(e, units.len(), units.as_ptr());
                        }
                        post(e, 0);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keycodes() {
        assert_eq!(keycode_for_vk(0x41), Some(0x00)); // A
        assert_eq!(keycode_for_vk(0x5A), Some(0x06)); // Z
        assert_eq!(keycode_for_vk(0x30), Some(0x1D));
        assert_eq!(keycode_for_vk(0x70), Some(0x7A));
        assert_eq!(keycode_for_vk(0x11), Some(0x37)); // Ctrl -> Command
        assert_eq!(flag_for_keycode(0x37), 0x0010_0000);
        assert_eq!(keycode_for_vk(0x07), None);
    }
}
