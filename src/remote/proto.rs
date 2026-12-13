//! Wire format of a remote-control session.
//!
//! One QUIC connection (ALPN `rattib/remote/1`) carries:
//! * a bidirectional *control* stream opened by the viewer: hello, input
//!   events and frame acknowledgements go host-wards, the auth result back;
//! * a unidirectional *video* stream opened by the host.
//!
//! Every message is `[u32 length][u8 type][payload]`, little endian.

pub const ALPN: &[u8] = b"rattib/remote/1";
/// 2: H.264, several monitors, clipboard, files
/// 3: the password is proven, never sent (`auth.rs`); the picture is sized for the
///    viewer's window; pointer positions are in the host's own screen pixels
pub const VERSION: u16 = 3;
pub const MAX_MSG: usize = 64 << 20;

// viewer -> host
pub const HELLO: u8 = 1;
pub const ACK: u8 = 2;
pub const MOUSE: u8 = 3;
pub const BUTTON: u8 = 4;
pub const WHEEL: u8 = 5;
pub const KEY: u8 = 6;
pub const TEXT: u8 = 7;
pub const BYE: u8 = 8;
pub const MONITOR: u8 = 9;
/// clipboard text, both directions
pub const CLIP: u8 = 10;
/// the viewer's half of the password proof (answer to AUTH)
pub const PROOF: u8 = 11;
/// how many pixels the viewer has for the picture
pub const VIEW: u8 = 12;
// host -> viewer (control)
pub const PENDING: u8 = 0x81;
pub const OK: u8 = 0x82;
pub const FAIL: u8 = 0x83;
pub const MONITORS: u8 = 0x84;
/// the host's half of the password exchange (answer to HELLO)
pub const AUTH: u8 = 0x85;
// host -> viewer (video)
pub const FRAME: u8 = 0x90;
pub const FRAME_H264: u8 = 0x91;
// first message of a file stream (either direction)
pub const FILE: u8 = 0xA0;

// codecs offered in HELLO / chosen in OK
pub const CODEC_JPEG: u8 = 1;
pub const CODEC_H264: u8 = 2;

pub const MAX_CLIP: usize = 1 << 20;

/// Why a connection was refused or ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Reason {
    BadPassword = 1,
    Rejected = 2,
    Busy = 3,
    Blocked = 4,
    Version = 5,
    Timeout = 6,
    Closed = 7,
    /// (viewer side only) the host could not show that it knows the password
    Impostor = 8,
}

impl Reason {
    pub fn from_u8(v: u8) -> Reason {
        match v {
            1 => Reason::BadPassword,
            2 => Reason::Rejected,
            3 => Reason::Busy,
            4 => Reason::Blocked,
            5 => Reason::Version,
            6 => Reason::Timeout,
            _ => Reason::Closed,
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub enum Input {
    /// absolute position in remote screen pixels
    Mouse { x: u16, y: u16 },
    /// 0 left, 1 right, 2 middle
    Button { button: u8, down: bool },
    Wheel { dx: i16, dy: i16 },
    /// Windows virtual-key code
    Key { vk: u16, down: bool },
    /// characters typed on the viewer's keyboard layout
    Text(String),
}

#[derive(Default)]
pub struct W(pub Vec<u8>);

impl W {
    pub fn msg(kind: u8) -> W {
        let mut v = Vec::with_capacity(64);
        v.extend_from_slice(&[0, 0, 0, 0, kind]);
        W(v)
    }
    pub fn u8(&mut self, v: u8) -> &mut Self {
        self.0.push(v);
        self
    }
    pub fn u16(&mut self, v: u16) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub fn i16(&mut self, v: i16) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub fn u32(&mut self, v: u32) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub fn u64(&mut self, v: u64) -> &mut Self {
        self.0.extend_from_slice(&v.to_le_bytes());
        self
    }
    pub fn bytes(&mut self, b: &[u8]) -> &mut Self {
        self.u32(b.len() as u32);
        self.0.extend_from_slice(b);
        self
    }
    pub fn str(&mut self, s: &str) -> &mut Self {
        let s = &s.as_bytes()[..s.len().min(4096)];
        self.bytes(s)
    }
    /// A long string (clipboard text), cut at a character boundary.
    pub fn text(&mut self, s: &str, max: usize) -> &mut Self {
        let mut n = s.len().min(max);
        while !s.is_char_boundary(n) {
            n -= 1;
        }
        self.bytes(&s.as_bytes()[..n])
    }
    /// Patch in the length prefix and return the encoded message.
    pub fn done(mut self) -> Vec<u8> {
        let n = (self.0.len() - 4) as u32;
        self.0[..4].copy_from_slice(&n.to_le_bytes());
        self.0
    }
}

pub struct R<'a> {
    b: &'a [u8],
    i: usize,
}

impl<'a> R<'a> {
    pub fn new(b: &'a [u8]) -> R<'a> {
        R { b, i: 0 }
    }
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let s = self.b.get(self.i..self.i + n)?;
        self.i += n;
        Some(s)
    }
    pub fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    pub fn u16(&mut self) -> Option<u16> {
        Some(u16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }
    pub fn i16(&mut self) -> Option<i16> {
        Some(i16::from_le_bytes(self.take(2)?.try_into().ok()?))
    }
    pub fn u32(&mut self) -> Option<u32> {
        Some(u32::from_le_bytes(self.take(4)?.try_into().ok()?))
    }
    pub fn u64(&mut self) -> Option<u64> {
        Some(u64::from_le_bytes(self.take(8)?.try_into().ok()?))
    }
    pub fn rest(&mut self) -> &'a [u8] {
        let r = &self.b[self.i.min(self.b.len())..];
        self.i = self.b.len();
        r
    }
    pub fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        self.take(n)
    }
    pub fn str(&mut self) -> Option<String> {
        Some(String::from_utf8_lossy(self.bytes()?).into_owned())
    }
    /// Same as `str`, for long text such as the clipboard.
    pub fn str_long(&mut self) -> Option<String> {
        self.str()
    }
}

/// The first message. No password in it: see `auth.rs`.
pub fn hello(name: &str, codecs: u8, view: (u16, u16)) -> Vec<u8> {
    let mut w = W::msg(HELLO);
    w.u16(VERSION).str(name).u8(codecs).u16(view.0).u16(view.1);
    w.done()
}

/// Host -> viewer: the salt of the permanent password and the host's two exchange messages.
pub fn auth(salt: &[u8], rounds: u32, one_time: &[u8], permanent: &[u8]) -> Vec<u8> {
    let mut w = W::msg(AUTH);
    w.bytes(salt).u32(rounds).bytes(one_time).bytes(permanent);
    w.done()
}

/// Viewer -> host: its two exchange messages, and for each the proof that it holds the key.
pub fn proof(one_time: (&[u8], &[u8]), permanent: (&[u8], &[u8])) -> Vec<u8> {
    let mut w = W::msg(PROOF);
    w.bytes(one_time.0).bytes(one_time.1).bytes(permanent.0).bytes(permanent.1);
    w.done()
}

pub fn view(w: u16, h: u16) -> Vec<u8> {
    let mut m = W::msg(VIEW);
    m.u16(w).u16(h);
    m.done()
}

/// A monitor of the host, in virtual-desktop pixels.
#[derive(Clone, Debug, PartialEq, Default)]
pub struct Monitor {
    pub x: i32,
    pub y: i32,
    pub w: u32,
    pub h: u32,
    pub primary: bool,
}

pub fn monitors(list: &[Monitor], current: usize) -> Vec<u8> {
    let mut m = W::msg(MONITORS);
    m.u8(list.len().min(16) as u8).u8(current as u8);
    for x in list.iter().take(16) {
        m.u32(x.x as u32).u32(x.y as u32).u32(x.w).u32(x.h).u8(x.primary as u8);
    }
    m.done()
}

pub fn parse_monitors(p: &[u8]) -> Option<(Vec<Monitor>, usize)> {
    let mut r = R::new(p);
    let (n, cur) = (r.u8()?, r.u8()? as usize);
    let mut v = Vec::new();
    for _ in 0..n {
        v.push(Monitor { x: r.u32()? as i32, y: r.u32()? as i32, w: r.u32()?, h: r.u32()?, primary: r.u8()? != 0 });
    }
    Some((v, cur))
}

pub fn clip(kind: u8, text: &str) -> Vec<u8> {
    let mut m = W::msg(kind);
    m.text(text, MAX_CLIP);
    m.done()
}

pub fn monitor_pick(i: usize) -> Vec<u8> {
    let mut m = W::msg(MONITOR);
    m.u8(i as u8);
    m.done()
}

pub fn file_header(name: &str, size: u64) -> Vec<u8> {
    let mut m = W::msg(FILE);
    m.u64(size).str(name);
    m.done()
}

pub fn ack(frame: u32) -> Vec<u8> {
    let mut w = W::msg(ACK);
    w.u32(frame);
    w.done()
}

pub fn input(ev: &Input) -> Vec<u8> {
    match ev {
        Input::Mouse { x, y } => {
            let mut w = W::msg(MOUSE);
            w.u16(*x).u16(*y);
            w.done()
        }
        Input::Button { button, down } => {
            let mut w = W::msg(BUTTON);
            w.u8(*button).u8(*down as u8);
            w.done()
        }
        Input::Wheel { dx, dy } => {
            let mut w = W::msg(WHEEL);
            w.i16(*dx).i16(*dy);
            w.done()
        }
        Input::Key { vk, down } => {
            let mut w = W::msg(KEY);
            w.u16(*vk).u8(*down as u8);
            w.done()
        }
        Input::Text(t) => {
            let mut w = W::msg(TEXT);
            w.str(t);
            w.done()
        }
    }
}

pub fn parse_input(kind: u8, p: &[u8]) -> Option<Input> {
    let mut r = R::new(p);
    Some(match kind {
        MOUSE => Input::Mouse { x: r.u16()?, y: r.u16()? },
        BUTTON => Input::Button { button: r.u8()?, down: r.u8()? != 0 },
        WHEEL => Input::Wheel { dx: r.i16()?, dy: r.i16()? },
        KEY => Input::Key { vk: r.u16()?, down: r.u8()? != 0 },
        TEXT => Input::Text(r.str()?),
        _ => return None,
    })
}

/// Accepted. `proof` shows the viewer that this host knows the password too.
pub fn ok(w: u16, h: u16, name: &str, codec: u8, proof: &[u8]) -> Vec<u8> {
    let mut m = W::msg(OK);
    m.u16(w).u16(h).str(name).u8(codec).bytes(proof);
    m.done()
}

/// A file name that is safe to create: no folders, no reserved names.
pub fn safe_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or("");
    let mut s: String = base.chars().filter(|c| !c.is_control() && !matches!(c, '<' | '>' | ':' | '"' | '|' | '?' | '*')).take(120).collect();
    s = s.trim().trim_end_matches(['.', ' ']).to_string();
    let stem = s.split('.').next().unwrap_or("").to_ascii_uppercase();
    let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL") || ((stem.starts_with("COM") || stem.starts_with("LPT")) && stem.len() == 4);
    if s.is_empty() || reserved || s.starts_with('.') && s.len() == 1 {
        s = format!("file-{s}");
    }
    s
}

pub fn fail(r: Reason) -> Vec<u8> {
    let mut m = W::msg(FAIL);
    m.u8(r as u8);
    m.done()
}

pub fn simple(kind: u8) -> Vec<u8> {
    W::msg(kind).done()
}

/// Read one message: (type, payload).
pub async fn read(recv: &mut iroh::endpoint::RecvStream) -> Option<(u8, Vec<u8>)> {
    let mut len = [0u8; 4];
    recv.read_exact(&mut len).await.ok()?;
    let n = u32::from_le_bytes(len) as usize;
    if n == 0 || n > MAX_MSG {
        return None;
    }
    let mut buf = vec![0u8; n];
    recv.read_exact(&mut buf).await.ok()?;
    let kind = buf[0];
    buf.remove(0);
    Some((kind, buf))
}

/// RFC 4648 base32 (no padding, lowercase) — the form we show as a device ID.
pub fn base32(b: &[u8]) -> String {
    const A: &[u8; 32] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut out = String::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for &x in b {
        buf = (buf << 8) | x as u32;
        bits += 8;
        while bits >= 5 {
            out.push(A[((buf >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(A[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// Pull a device ID (52 base32 or 64 hex characters) and an optional
/// 6-digit password out of pasted text such as a shared message.
pub fn parse_shared(text: &str) -> (Option<String>, Option<String>) {
    let mut id = None;
    let compact: Vec<String> = text
        .split(|c: char| !c.is_ascii_alphanumeric() && c != ' ' && c != '-')
        .map(|s| s.chars().filter(|c| c.is_ascii_alphanumeric()).collect::<String>().to_ascii_lowercase())
        .collect();
    for s in &compact {
        let b32 = s.len() == 52 && s.chars().all(|c| c.is_ascii_lowercase() || ('2'..='7').contains(&c));
        let hex = s.len() == 64 && s.chars().all(|c| c.is_ascii_hexdigit());
        if b32 || hex {
            id = Some(s.clone());
            break;
        }
    }
    // runs of digits (ignoring spaces between groups): nine are a short number
    // from a Rattib server, six the one-time password
    let mut pass = None;
    let digits_only: Vec<String> = text
        .split(|c: char| !(c.is_ascii_digit() || c == ' ' || c == '-'))
        .map(|s| s.chars().filter(|c| c.is_ascii_digit()).collect())
        .collect();
    for d in digits_only {
        if d.len() == 6 {
            pass = Some(d);
        } else if d.len() == 9 && id.is_none() && !d.starts_with('0') {
            id = Some(d);
        }
    }
    (id, pass)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip() {
        for ev in [
            Input::Mouse { x: 10, y: 2000 },
            Input::Button { button: 1, down: true },
            Input::Wheel { dx: -3, dy: 120 },
            Input::Key { vk: 0x41, down: false },
            Input::Text("سلام".into()),
        ] {
            let m = input(&ev);
            assert_eq!(u32::from_le_bytes(m[..4].try_into().unwrap()) as usize, m.len() - 4);
            assert_eq!(parse_input(m[4], &m[5..]), Some(ev));
        }
        // the first message says who we are and what we can show, and nothing about the password
        let h = hello("PC", CODEC_H264 | CODEC_JPEG, (1600, 900));
        let mut r = R::new(&h[5..]);
        assert_eq!((r.u16(), r.str().as_deref(), r.u8(), r.u16(), r.u16()), (Some(VERSION), Some("PC"), Some(3), Some(1600), Some(900)));
        assert!(r.rest().is_empty());
        let a = auth(&[1; 16], 200_000, &[2; 33], &[3; 33]);
        let mut r = R::new(&a[5..]);
        assert_eq!((a[4], r.bytes().map(|b| b.len()), r.u32(), r.bytes().map(|b| b.len()), r.bytes().map(|b| b.len())), (AUTH, Some(16), Some(200_000), Some(33), Some(33)));
        let p = proof((&[4; 33], &[5; 32]), (&[6; 33], &[7; 32]));
        let mut r = R::new(&p[5..]);
        assert_eq!((p[4], r.bytes(), r.bytes(), r.bytes(), r.bytes()), (PROOF, Some(&[4u8; 33][..]), Some(&[5u8; 32][..]), Some(&[6u8; 33][..]), Some(&[7u8; 32][..])));
        let v = view(1366, 700);
        assert_eq!((v[4], R::new(&v[5..]).u16(), v.len()), (VIEW, Some(1366), 9));
        let mons = vec![Monitor { x: -1920, y: 0, w: 1920, h: 1080, primary: false }, Monitor { x: 0, y: 0, w: 2560, h: 1440, primary: true }];
        let m = monitors(&mons, 1);
        assert_eq!(parse_monitors(&m[5..]), Some((mons, 1)));
        assert_eq!(safe_name("..\\..\\Windows\\evil.exe"), "evil.exe");
        assert_eq!(safe_name("CON.txt"), "file-CON.txt");
        assert_eq!(safe_name("a<b>:c.pdf"), "abc.pdf");
        let c = clip(CLIP, "نص منسوخ");
        assert_eq!(R::new(&c[5..]).str().as_deref(), Some("نص منسوخ"));
        assert_eq!(base32(&[0xff; 5]), "77777777");
        assert_eq!(base32(&[0u8; 32]).len(), 52);
        let id = base32(&[7u8; 32]);
        let shared = format!("رتّب — رقم الجهاز: {}\nكلمة السر: 482 913", id);
        assert_eq!(parse_shared(&shared), (Some(id.clone()), Some("482913".into())));
        assert_eq!(parse_shared(&id.to_uppercase()).0, Some(id));
        let short = "رتّب — رقم جهازي: 482 913 557\nكلمة السر: 123 456";
        assert_eq!(parse_shared(short), (Some("482913557".into()), Some("123456".into())));
        assert_eq!(parse_shared("482-913-557").0, Some("482913557".into()));
    }
}
