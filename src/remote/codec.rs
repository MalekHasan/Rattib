//! The picture of a remote session: host-side encoders, the viewer's decoder
//! and the pixel work in between.
//!
//! Normally H.264 (OpenH264 in screen-content mode). The fallback is JPEG tiles:
//! the host keeps the previous frame, splits the screen into 64×64 tiles, merges
//! neighbouring changed tiles on a row into strips and JPEG-encodes each strip.

use super::proto::{W, FRAME, FRAME_H264, R};
use openh264_sys2 as sys;
use rayon::prelude::*;

pub const TILE: usize = 64;

/// A captured screen: BGRA, top-down, `stride` bytes per row.
pub struct Frame {
    pub w: usize,
    pub h: usize,
    pub stride: usize,
    pub data: Vec<u8>,
}

pub struct Encoder {
    prev: Option<Frame>,
    pub quality: u8,
    rgb: Vec<u8>,
}

impl Encoder {
    pub fn new() -> Encoder {
        Encoder { prev: None, quality: 70, rgb: Vec::new() }
    }

    fn tile_changed(&self, f: &Frame, tx: usize, ty: usize) -> bool {
        let Some(p) = &self.prev else { return true };
        if p.w != f.w || p.h != f.h {
            return true;
        }
        let (x0, y0) = (tx * TILE, ty * TILE);
        let (x1, y1) = ((x0 + TILE).min(f.w), (y0 + TILE).min(f.h));
        for y in y0..y1 {
            let a = &f.data[y * f.stride + x0 * 4..y * f.stride + x1 * 4];
            let b = &p.data[y * p.stride + x0 * 4..y * p.stride + x1 * 4];
            if a != b {
                return true;
            }
        }
        false
    }

    /// Encode the changes since the previous frame. Returns None when nothing changed.
    pub fn encode(&mut self, f: Frame, id: u32) -> Option<Vec<u8>> {
        let (tw, th) = (f.w.div_ceil(TILE), f.h.div_ceil(TILE));
        let changed: Vec<bool> = (0..tw * th).map(|i| self.tile_changed(&f, i % tw, i / tw)).collect();
        let mut rects: Vec<(usize, usize, usize, usize)> = Vec::new();
        for ty in 0..th {
            let mut tx = 0;
            while tx < tw {
                if changed[ty * tw + tx] {
                    let start = tx;
                    while tx < tw && changed[ty * tw + tx] {
                        tx += 1;
                    }
                    let x = start * TILE;
                    let y = ty * TILE;
                    rects.push((x, y, (tx * TILE).min(f.w) - x, (y + TILE).min(f.h) - y));
                } else {
                    tx += 1;
                }
            }
        }
        if rects.is_empty() {
            self.prev = Some(f);
            return None;
        }
        // merge identical strips stacked vertically (e.g. a full-width change)
        let mut merged: Vec<(usize, usize, usize, usize)> = Vec::new();
        for r in rects {
            if let Some(last) = merged.last_mut() {
                if last.0 == r.0 && last.2 == r.2 && last.1 + last.3 == r.1 && last.3 + r.3 <= 512 {
                    last.3 += r.3;
                    continue;
                }
            }
            merged.push(r);
        }
        let mut m = W::msg(FRAME);
        m.u32(id).u16(f.w as u16).u16(f.h as u16).u16(merged.len() as u16);
        for (x, y, w, h) in merged {
            self.rgb.clear();
            self.rgb.reserve(w * h * 3);
            for row in y..y + h {
                let line = &f.data[row * f.stride + x * 4..row * f.stride + (x + w) * 4];
                for px in line.chunks_exact(4) {
                    self.rgb.extend_from_slice(&[px[2], px[1], px[0]]);
                }
            }
            let mut jpg = Vec::with_capacity(w * h / 4);
            let enc = jpeg_encoder::Encoder::new(&mut jpg, self.quality);
            if enc.encode(&self.rgb, w as u16, h as u16, jpeg_encoder::ColorType::Rgb).is_err() {
                continue;
            }
            m.u16(x as u16).u16(y as u16).u16(w as u16).u16(h as u16).bytes(&jpg);
        }
        self.prev = Some(f);
        Some(m.done())
    }
}

// ------------------------------------------------------------------ pixels

/// Rows `y0..y1` (even bounds) of a BGRA picture into I420 planes, limited-range
/// BT.601: the same numbers the viewer turns back into colours.
fn bgra_to_i420(src: &[u8], stride: usize, w: usize, y0: usize, y1: usize, y: &mut [u8], u: &mut [u8], v: &mut [u8]) {
    #[inline(always)]
    fn luma(p: &[u8]) -> u8 {
        ((66 * p[2] as u32 + 129 * p[1] as u32 + 25 * p[0] as u32 + 128) >> 8) as u8 + 16
    }
    let cw = w / 2;
    y[y0 * w..y1 * w]
        .par_chunks_mut(2 * w)
        .zip(u[y0 / 2 * cw..y1 / 2 * cw].par_chunks_mut(cw))
        .zip(v[y0 / 2 * cw..y1 / 2 * cw].par_chunks_mut(cw))
        .enumerate()
        .for_each(|(i, ((yy, uu), vv))| {
            let r0 = y0 + 2 * i;
            let a = &src[r0 * stride..][..w * 4];
            let b = &src[(r0 + 1) * stride..][..w * 4];
            let (ya, yb) = yy.split_at_mut(w);
            for x in 0..cw {
                let (p0, p1) = (&a[x * 8..x * 8 + 4], &a[x * 8 + 4..x * 8 + 8]);
                let (q0, q1) = (&b[x * 8..x * 8 + 4], &b[x * 8 + 4..x * 8 + 8]);
                ya[2 * x] = luma(p0);
                ya[2 * x + 1] = luma(p1);
                yb[2 * x] = luma(q0);
                yb[2 * x + 1] = luma(q1);
                // colour at half resolution: the average of the four
                let sb = p0[0] as i32 + p1[0] as i32 + q0[0] as i32 + q1[0] as i32;
                let sg = p0[1] as i32 + p1[1] as i32 + q0[1] as i32 + q1[1] as i32;
                let sr = p0[2] as i32 + p1[2] as i32 + q0[2] as i32 + q1[2] as i32;
                uu[x] = (((-38 * sr - 74 * sg + 112 * sb + 512) >> 10) + 128) as u8;
                vv[x] = (((112 * sr - 94 * sg - 18 * sb + 512) >> 10) + 128) as u8;
            }
        });
}

/// I420 planes -> RGBA (any width; the library's own fast path needs a multiple of 8).
fn i420_to_rgba(y: &[u8], u: &[u8], v: &[u8], strides: (usize, usize, usize), w: usize, h: usize, out: &mut [u8]) {
    out[..w * h * 4].par_chunks_mut(w * 4).enumerate().for_each(|(row, o)| {
        let yr = &y[row * strides.0..][..w];
        let ur = &u[row / 2 * strides.1..][..w.div_ceil(2)];
        let vr = &v[row / 2 * strides.2..][..w.div_ceil(2)];
        for x in 0..w {
            let c = 298 * (yr[x] as i32 - 16) + 128;
            let d = ur[x / 2] as i32 - 128;
            let e = vr[x / 2] as i32 - 128;
            let px = &mut o[x * 4..x * 4 + 4];
            px[0] = ((c + 409 * e) >> 8).clamp(0, 255) as u8;
            px[1] = ((c - 100 * d - 208 * e) >> 8).clamp(0, 255) as u8;
            px[2] = ((c + 516 * d) >> 8).clamp(0, 255) as u8;
            px[3] = 255;
        }
    });
}

/// Which source pixels (and how much of each, in 1/256) end up in every target pixel.
struct Taps {
    /// (first source index, how many, weight of the first, weight of the last, 1 / total weight)
    at: Vec<(u32, u32, u32, u32, f32)>,
}

impl Taps {
    fn new(s: usize, d: usize) -> Taps {
        let at = (0..d)
            .map(|i| {
                let l = (i * s * 256 / d) as u32;
                let r = (((i + 1) * s * 256 / d) as u32).max(l + 1);
                let (i0, i1) = (l >> 8, (r - 1) >> 8);
                let first = ((i0 + 1) << 8).min(r) - l;
                let last = if i1 > i0 { r - (i1 << 8) } else { first };
                (i0, i1 - i0 + 1, first, last, 1.0 / (r - l) as f32)
            })
            .collect();
        Taps { at }
    }
}

/// Resample a picture of 4 bytes per pixel into `out` (dw x dh, tightly packed).
///
/// Shrinking averages every source pixel under a target pixel, so thin strokes
/// of text fade instead of breaking up (which is what skipping pixels does);
/// enlarging blends between neighbours.
pub fn resample(src: &[u8], sw: usize, sh: usize, stride: usize, dw: usize, dh: usize, out: &mut Vec<u8>) {
    out.clear();
    out.resize(dw * dh * 4, 255);
    if sw == 0 || sh == 0 || dw == 0 || dh == 0 {
        return;
    }
    if dw == sw && dh == sh {
        for (o, row) in out.chunks_exact_mut(dw * 4).zip(src.chunks(stride)) {
            o.copy_from_slice(&row[..dw * 4]);
        }
        return;
    }
    if dw <= sw && dh <= sh {
        let (tx, ty) = (Taps::new(sw, dw), Taps::new(sh, dh));
        out.par_chunks_mut(dw * 4).enumerate().for_each_init(
            || vec![0u32; dw * 4],
            |acc, (row, o)| {
                let (j0, n, wf, wl, inv_y) = ty.at[row];
                acc.fill(0);
                for j in 0..n {
                    let wy = if j == 0 { wf } else if j == n - 1 { wl } else { 256 };
                    let line = &src[(j0 + j) as usize * stride..][..sw * 4];
                    for (x, &(i0, m, xf, xl, _)) in tx.at.iter().enumerate() {
                        let p = &line[i0 as usize * 4..(i0 + m) as usize * 4];
                        let mut s = [0u32; 4];
                        for (k, px) in p.chunks_exact(4).enumerate() {
                            let wx = if k == 0 { xf } else if k as u32 == m - 1 { xl } else { 256 };
                            s[0] += wx * px[0] as u32;
                            s[1] += wx * px[1] as u32;
                            s[2] += wx * px[2] as u32;
                            s[3] += wx * px[3] as u32;
                        }
                        let a = &mut acc[x * 4..x * 4 + 4];
                        a[0] += s[0] * wy;
                        a[1] += s[1] * wy;
                        a[2] += s[2] * wy;
                        a[3] += s[3] * wy;
                    }
                }
                for (x, &(_, _, _, _, inv_x)) in tx.at.iter().enumerate() {
                    let k = inv_x * inv_y;
                    for c in 0..4 {
                        o[x * 4 + c] = (acc[x * 4 + c] as f32 * k + 0.5) as u8;
                    }
                }
            },
        );
        return;
    }
    // enlarging: blend the four nearest
    let (fx, fy) = ((sw << 16) / dw, (sh << 16) / dh);
    out.par_chunks_mut(dw * 4).enumerate().for_each(|(row, o)| {
        let sy = ((row * fy + fy / 2) as i64 - 32768).max(0) as usize;
        let (y0, wy) = ((sy >> 16).min(sh - 1), ((sy >> 8) & 255) as u32);
        let y1 = (y0 + 1).min(sh - 1);
        let (a, b) = (&src[y0 * stride..][..sw * 4], &src[y1 * stride..][..sw * 4]);
        for x in 0..dw {
            let sx = ((x * fx + fx / 2) as i64 - 32768).max(0) as usize;
            let (x0, wx) = ((sx >> 16).min(sw - 1), ((sx >> 8) & 255) as u32);
            let x1 = (x0 + 1).min(sw - 1);
            for c in 0..4 {
                let top = a[x0 * 4 + c] as u32 * (256 - wx) + a[x1 * 4 + c] as u32 * wx;
                let bot = b[x0 * 4 + c] as u32 * (256 - wx) + b[x1 * 4 + c] as u32 * wx;
                o[x * 4 + c] = ((top * (256 - wy) + bot * wy + 32768) >> 16) as u8;
            }
        }
    });
}

/// The largest size with the picture's shape that fits in `max_w` x `max_h`
/// (never larger than the picture itself unless `grow`).
pub fn fit(w: usize, h: usize, max_w: usize, max_h: usize, grow: bool) -> (usize, usize) {
    if w == 0 || h == 0 || max_w == 0 || max_h == 0 {
        return (w, h);
    }
    let mut k = (max_w as f64 / w as f64).min(max_h as f64 / h as f64);
    if !grow {
        k = k.min(1.0);
    }
    (((w as f64 * k).round() as usize).clamp(1, max_w.max(1)), ((h as f64 * k).round() as usize).clamp(1, max_h.max(1)))
}

// ------------------------------------------------------------------ H.264, host side

/// How the encoder is set up. One place, so measuring can try variations.
#[derive(Clone, Copy, Debug)]
pub struct Tune {
    /// what we aim to send while the screen keeps changing, bits per second
    pub bitrate: u32,
    /// quantiser range: `.0` is what a still picture is sharpened to, `.1` the roughest allowed
    /// (lower = sharper and more bits; about 6 steps double the size)
    pub qp: (i32, i32),
    /// the sharpest a moving picture is coded at
    pub qp_moving: i32,
    /// a change this large (share of the screen's rows) is first sent rough, then sharpened
    pub big: f32,
    pub qp_big: i32,
    /// how far each sharpening pass steps down
    pub step: i32,
    /// encoder threads (one slice each); 0 = decided from the number of cores
    pub threads: u16,
    /// search effort: 0 low, 1 medium, 2 high
    pub effort: i32,
    /// arithmetic coding (smaller, a little slower to decode)
    pub cabac: bool,
}

impl Tune {
    pub fn for_size(w: usize, h: usize) -> Tune {
        Tune { bitrate: start_bitrate(w, h), qp: (20, 40), qp_moving: 24, big: 0.3, qp_big: 30, step: 4, threads: 0, effort: 0, cabac: true }
    }
}

/// A sensible rate to start a session at; the link decides where it goes from there.
pub fn start_bitrate(w: usize, h: usize) -> u32 {
    (((w * h) as f64 * 2.0) as u32).clamp(1_500_000, 6_000_000)
}

/// The most a picture of this size can make use of.
pub fn top_bitrate(w: usize, h: usize) -> u32 {
    (((w * h) as f64 * 10.0) as u32).clamp(6_000_000, 30_000_000)
}

pub const LOW_BITRATE: u32 = 300_000;

fn encoder_threads(asked: u16) -> u16 {
    if asked != 0 {
        return asked;
    }
    let n = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2);
    (if n <= 2 { n } else { (n * 3 / 4).clamp(2, 6) }) as u16
}

/// OpenH264 through its own interface: the Rust wrapper hides slices (= threads)
/// and the quantiser, and those are exactly what a desktop needs control of.
///
/// The library's own rate control is off. For screens it never goes sharper than
/// QP 26 unless told, and it leaves a picture rough when it stops moving; `H264`
/// below chooses the quantiser of every picture itself.
struct Raw264 {
    api: openh264::OpenH264API,
    ptr: *mut sys::ISVCEncoder,
    info: Box<sys::SFrameBSInfo>,
    /// the settings as the encoder holds them (to change one without restarting it)
    params: Box<sys::SEncParamExt>,
    qp: i32,
}

// one thread at a time owns it
unsafe impl Send for Raw264 {}

struct Coded<'a> {
    info: &'a sys::SFrameBSInfo,
}

impl Coded<'_> {
    fn skipped(&self) -> bool {
        self.info.eFrameType == sys::videoFrameTypeSkip || self.info.eFrameType == sys::videoFrameTypeInvalid
    }
    fn write(&self, dst: &mut Vec<u8>) {
        for l in 0..(self.info.iLayerNum.max(0) as usize).min(self.info.sLayerInfo.len()) {
            let layer = &self.info.sLayerInfo[l];
            let mut off = 0usize;
            for n in 0..layer.iNalCount.max(0) as usize {
                // SAFETY: the encoder filled `iNalCount` lengths and that many bytes of `pBsBuf`
                unsafe {
                    let len = *layer.pNalLengthInByte.add(n) as usize;
                    dst.extend_from_slice(std::slice::from_raw_parts(layer.pBsBuf.add(off), len));
                    off += len;
                }
            }
        }
    }
}

impl Raw264 {
    fn new(w: usize, h: usize, t: &Tune) -> Option<Raw264> {
        use openh264_sys2::API;
        // SAFETY: plain calls into the library's C interface with structures it defines
        unsafe {
            let api = openh264::OpenH264API::from_source();
            let mut ptr: *mut sys::ISVCEncoder = std::ptr::null_mut();
            if api.WelsCreateSVCEncoder(&mut ptr) != 0 || ptr.is_null() {
                return None;
            }
            let mut me = Raw264 { api, ptr, info: Box::default(), params: Box::default(), qp: t.qp_big };
            let vt = &**ptr;
            let mut p = sys::SEncParamExt::default();
            (vt.GetDefaultParams?)(ptr, &mut p);
            p.iUsageType = sys::SCREEN_CONTENT_REAL_TIME;
            p.iPicWidth = w as i32;
            p.iPicHeight = h as i32;
            p.iRCMode = sys::RC_OFF_MODE;
            p.iTargetBitrate = t.bitrate.max(100_000) as i32;
            p.iMaxBitrate = sys::UNSPECIFIED_BIT_RATE as i32;
            p.fMaxFrameRate = 30.0;
            p.bEnableFrameSkip = false;
            p.iComplexityMode = t.effort;
            p.uiIntraPeriod = 0;
            p.iEntropyCodingModeFlag = t.cabac as i32;
            p.bEnableDenoise = false;
            p.bEnableAdaptiveQuant = false;
            p.bEnableBackgroundDetection = false;
            p.bEnableSceneChangeDetect = true;
            p.bEnableLongTermReference = false;
            p.iSpatialLayerNum = 1;
            p.iTemporalLayerNum = 1;
            let threads = encoder_threads(t.threads);
            p.iMultipleThreadIdc = threads;
            let l = &mut p.sSpatialLayers[0];
            l.iVideoWidth = w as i32;
            l.iVideoHeight = h as i32;
            l.fFrameRate = 30.0;
            l.iSpatialBitrate = t.bitrate.max(100_000) as i32;
            l.iMaxSpatialBitrate = sys::UNSPECIFIED_BIT_RATE as i32;
            l.iDLayerQp = me.qp;
            if t.cabac {
                l.uiProfileIdc = sys::PRO_MAIN;
            }
            // one slice per thread: that is how this encoder uses more than one core
            if threads > 1 {
                l.sSliceArgument.uiSliceMode = sys::SM_FIXEDSLCNUM_SLICE;
                l.sSliceArgument.uiSliceNum = threads as u32;
            } else {
                l.sSliceArgument.uiSliceMode = sys::SM_SINGLE_SLICE;
                l.sSliceArgument.uiSliceNum = 1;
            }
            if (vt.InitializeExt?)(ptr, &p) != 0 {
                return None; // (drop frees it)
            }
            let mut quiet: i32 = sys::WELS_LOG_QUIET as i32;
            (vt.SetOption?)(ptr, sys::ENCODER_OPTION_TRACE_LEVEL, (&mut quiet as *mut i32).cast());
            let mut fmt = sys::videoFormatI420;
            (vt.SetOption?)(ptr, sys::ENCODER_OPTION_DATAFORMAT, (&mut fmt as *mut sys::EVideoFormatType).cast());
            // what it settled on (threads resolved and so on): changing only the quantiser
            // in this exact set later does not restart the encoder
            *me.params = p;
            (vt.GetOption?)(ptr, sys::ENCODER_OPTION_SVC_ENCODE_PARAM_EXT, (&mut *me.params as *mut sys::SEncParamExt).cast());
            Some(me)
        }
    }

    /// The quantiser for the pictures from now on.
    fn set_qp(&mut self, qp: i32) {
        let qp = qp.clamp(10, 51);
        if qp == self.qp {
            return;
        }
        self.params.sSpatialLayers[0].iDLayerQp = qp;
        // SAFETY: the option takes exactly this structure (and copies it)
        unsafe {
            if let Some(set) = (**self.ptr).SetOption {
                if set(self.ptr, sys::ENCODER_OPTION_SVC_ENCODE_PARAM_EXT, (&mut *self.params as *mut sys::SEncParamExt).cast()) == 0 {
                    self.qp = qp;
                }
            }
        }
    }

    fn encode(&mut self, y: &[u8], u: &[u8], v: &[u8], w: usize, h: usize) -> Option<Coded<'_>> {
        debug_assert!(y.len() >= w * h && u.len() >= (w / 2) * (h / 2) && v.len() >= (w / 2) * (h / 2));
        let pic = sys::SSourcePicture {
            iColorFormat: sys::videoFormatI420 as i32,
            iStride: [w as i32, (w / 2) as i32, (w / 2) as i32, 0],
            pData: [y.as_ptr().cast_mut(), u.as_ptr().cast_mut(), v.as_ptr().cast_mut(), std::ptr::null_mut()],
            iPicWidth: w as i32,
            iPicHeight: h as i32,
            uiTimeStamp: 0,
            bPsnrY: false,
            bPsnrU: false,
            bPsnrV: false,
        };
        // SAFETY: the planes outlive the call and are only read
        unsafe {
            let vt = &**self.ptr;
            if (vt.EncodeFrame?)(self.ptr, &pic, &mut *self.info) != 0 {
                return None;
            }
        }
        Some(Coded { info: &self.info })
    }

}

impl Drop for Raw264 {
    fn drop(&mut self) {
        use openh264_sys2::API;
        // SAFETY: created by WelsCreateSVCEncoder, not used after this
        unsafe {
            if let Some(f) = (**self.ptr).Uninitialize {
                f(self.ptr);
            }
            self.api.WelsDestroySVCEncoder(self.ptr);
        }
    }
}

/// H.264 (OpenH264, screen-content mode).
///
/// What a desktop needs, and this does:
/// * work only on what changed (rows that differ are converted, the rest is skipped);
/// * answer a big change at once with a rough picture, then sharpen it in the next
///   few ticks, so nothing stays blurred once it stops moving;
/// * keep to the rate the link can carry: the quantiser follows a budget;
/// * send no more pixels than the other side shows.
pub struct H264 {
    enc: Raw264,
    tune: Tune,
    /// the screen as captured
    sw: usize,
    sh: usize,
    /// what is encoded (even, perhaps smaller)
    w: usize,
    h: usize,
    y: Vec<u8>,
    u: Vec<u8>,
    v: Vec<u8>,
    /// the last screen, to see what changed
    prev: Vec<u8>,
    prev_stride: usize,
    /// the screen at encode size, when that is smaller
    small: Vec<u8>,
    /// the viewer's picture is not yet as sharp as it can be
    owed: bool,
    /// a change was held back (over budget): it still has to go out
    held: f32,
    /// the quantiser of the last picture sent, and the one moving pictures are at
    last_qp: i32,
    qp_moving: i32,
    bitrate: u32,
    /// bits we may still send (goes negative after a big picture)
    budget: f64,
    clock: std::time::Duration,
    t0: std::time::Instant,
}

impl H264 {
    /// An encoder for a `sw` x `sh` screen, shown in at most `max_w` x `max_h`.
    pub fn new(sw: usize, sh: usize, max_w: usize, max_h: usize) -> Option<H264> {
        let (w, h) = encode_size(sw, sh, max_w, max_h);
        Self::with(sw, sh, w, h, Tune::for_size(w, h))
    }

    pub fn with(sw: usize, sh: usize, w: usize, h: usize, tune: Tune) -> Option<H264> {
        if w < 16 || h < 16 || w > 3840 || h > 2160 {
            return None;
        }
        let enc = Raw264::new(w, h, &tune)?;
        Some(H264 {
            enc,
            tune,
            sw,
            sh,
            w,
            h,
            y: vec![16; w * h],
            u: vec![128; (w / 2) * (h / 2)],
            v: vec![128; (w / 2) * (h / 2)],
            prev: Vec::new(),
            prev_stride: 0,
            small: Vec::new(),
            owed: false,
            held: 0.0,
            last_qp: tune.qp_big,
            qp_moving: tune.qp_moving + 2,
            bitrate: tune.bitrate,
            budget: tune.bitrate as f64 * 0.25,
            clock: std::time::Duration::ZERO,
            t0: std::time::Instant::now(),
        })
    }

    pub fn size(&self) -> (usize, usize) {
        (self.w, self.h)
    }

    pub fn bitrate(&self) -> u32 {
        self.bitrate
    }

    /// What the link can carry (bits per second).
    pub fn set_bitrate(&mut self, bps: u32) {
        self.bitrate = bps.clamp(LOW_BITRATE, top_bitrate(self.w, self.h));
    }

    /// How sharp a still picture gets: all the way on a good link, a little less on a thin one.
    fn floor(&self) -> i32 {
        let per_px = self.bitrate as f64 / (self.w * self.h) as f64;
        self.tune.qp.0 + if per_px >= 1.2 { 0 } else if per_px >= 0.6 { 2 } else { 4 }
    }

    /// The first and last row that differ from the previous screen.
    fn dirty(&self, f: &Frame) -> Option<(usize, usize)> {
        if self.prev.is_empty() || self.prev_stride != f.stride || self.prev.len() != f.data.len() {
            return Some((0, f.h - 1));
        }
        let row = |y: usize| y * f.stride..y * f.stride + f.w * 4;
        let top = (0..f.h).find(|&y| f.data[row(y)] != self.prev[row(y)])?;
        let bottom = (top..f.h).rev().find(|&y| f.data[row(y)] != self.prev[row(y)]).unwrap_or(top);
        Some((top, bottom))
    }

    /// One tick. `f` is the newly captured screen, or None when the capturer saw
    /// no change. Returns what to send, if anything.
    pub fn push(&mut self, f: Option<Frame>, id: u32) -> Option<Vec<u8>> {
        let now = self.t0.elapsed();
        self.push_at(f, id, now)
    }

    /// `push` with the time given (measuring plays sessions faster than real time).
    pub fn push_at(&mut self, f: Option<Frame>, id: u32, now: std::time::Duration) -> Option<Vec<u8>> {
        // the budget fills at the link's rate, up to half a second's worth
        let cap = self.bitrate as f64 * 0.5;
        self.budget = (self.budget + self.bitrate as f64 * now.saturating_sub(self.clock).as_secs_f64().min(1.0)).min(cap);
        self.clock = now;

        // how much of the screen changed (share of its rows); 0 = nothing
        let mut changed = std::mem::take(&mut self.held);
        if let Some(f) = f {
            if f.w != self.sw || f.h != self.sh || f.data.len() < f.stride * (f.h - 1) + f.w * 4 {
                return None; // (the caller starts a new encoder when the screen changes size)
            }
            if let Some((top, bottom)) = self.dirty(&f) {
                changed = changed.max((bottom - top + 1) as f32 / f.h as f32);
                if (self.w, self.h) == (self.sw & !1, self.sh & !1) {
                    let (y0, y1) = (top & !1, ((bottom + 2) & !1).min(self.h));
                    if y0 < y1 {
                        bgra_to_i420(&f.data, f.stride, self.w, y0, y1, &mut self.y, &mut self.u, &mut self.v);
                    }
                } else {
                    // (shrinking mixes rows: redo the whole picture; it is the smaller job anyway)
                    resample(&f.data, f.w, f.h, f.stride, self.w, self.h, &mut self.small);
                    bgra_to_i420(&self.small, self.w * 4, self.w, 0, self.h, &mut self.y, &mut self.u, &mut self.v);
                }
            }
            self.prev = f.data;
            self.prev_stride = f.stride;
        }

        let qp = if changed > 0.0 {
            if self.budget < -2.0 * cap {
                // far over what the link carries: let it drain, send the newest screen after
                self.held = changed;
                return None;
            }
            // the quantiser for moving pictures follows the budget
            self.qp_moving += if self.budget < -0.5 * cap { 2 } else if self.budget < 0.0 { 1 } else if self.budget > 0.6 * cap { -1 } else { 0 };
            self.qp_moving = self.qp_moving.clamp(self.tune.qp_moving.max(self.floor()), self.tune.qp.1);
            // a big change: rough first (it is on the screen at once), sharp right after
            if changed >= self.tune.big { self.qp_moving.max(self.tune.qp_big) } else { self.qp_moving }
        } else if self.owed {
            if self.budget < 0.0 {
                return None; // sharpen when the link has room
            }
            (self.last_qp - self.tune.step).max(self.floor())
        } else {
            return None;
        };

        self.enc.set_qp(qp);
        let coded = self.enc.encode(&self.y, &self.u, &self.v, self.w, self.h)?;
        if coded.skipped() {
            self.held = changed;
            return None;
        }
        let mut m = W::msg(FRAME_H264);
        m.u32(id).u16(self.sw as u16).u16(self.sh as u16);
        coded.write(&mut m.0);
        self.budget -= (m.0.len() * 8) as f64;
        self.last_qp = qp;
        self.owed = qp > self.floor();
        Some(m.done())
    }

    /// Still sharpening a picture that stopped changing.
    #[cfg(test)]
    pub fn settling(&self) -> bool {
        self.owed || self.held > 0.0
    }
}

/// The size to encode a `sw` x `sh` screen at for a viewer showing it in `max_w` x `max_h`.
/// Even numbers, never larger than the screen, and within what the encoder takes.
pub fn encode_size(sw: usize, sh: usize, max_w: usize, max_h: usize) -> (usize, usize) {
    let (mw, mh) = (if max_w == 0 { sw } else { max_w }.min(3840), if max_h == 0 { sh } else { max_h }.min(2160));
    let (w, h) = fit(sw, sh, mw, mh, false);
    // (a few pixels of difference are not worth a blurrier picture)
    if w * 100 >= sw * 94 && sw <= 3840 && sh <= 2160 {
        return (sw & !1, sh & !1);
    }
    ((w & !1).max(16), (h & !1).max(16))
}

/// Either kind of host-side encoder.
pub enum Video {
    Jpeg(Encoder),
    H264(H264),
}

impl Video {
    /// One tick: the newly captured screen, or None when the capturer saw no change.
    pub fn push(&mut self, f: Option<Frame>, id: u32) -> Option<Vec<u8>> {
        match self {
            Video::Jpeg(e) => e.encode(f?, id),
            Video::H264(e) => e.push(f, id),
        }
    }
    /// More passes are owed even if the screen stays as it is.
    #[cfg(test)]
    pub fn settling(&self) -> bool {
        matches!(self, Video::H264(e) if e.settling())
    }
    pub fn set_bitrate(&mut self, bps: u32) {
        if let Video::H264(e) = self {
            e.set_bitrate(bps);
        }
    }
    pub fn bitrate(&self) -> u32 {
        match self {
            Video::H264(e) => e.bitrate(),
            Video::Jpeg(_) => 0,
        }
    }
    /// The size of the picture being sent (None for JPEG tiles: always the screen itself).
    pub fn size(&self) -> Option<(usize, usize)> {
        match self {
            Video::H264(e) => Some(e.size()),
            Video::Jpeg(_) => None,
        }
    }
}

// ------------------------------------------------------------------ viewer side

/// The viewer's copy of the remote screen (RGBA, tightly packed).
pub struct Canvas {
    pub w: usize,
    pub h: usize,
    pub rgba: Vec<u8>,
    /// the size of the screen itself (the picture may be a smaller copy of it)
    pub screen: (usize, usize),
    h264: Option<openh264::decoder::Decoder>,
}

impl Canvas {
    pub fn new() -> Canvas {
        Canvas { w: 0, h: 0, rgba: Vec::new(), screen: (0, 0), h264: None }
    }

    fn resize(&mut self, w: usize, h: usize) {
        if w != self.w || h != self.h {
            self.w = w;
            self.h = h;
            self.rgba = vec![0; w * h * 4];
            for a in self.rgba.iter_mut().skip(3).step_by(4) {
                *a = 255;
            }
        }
    }

    /// Apply a FRAME or FRAME_H264 payload. Returns the frame id.
    pub fn apply_any(&mut self, kind: u8, payload: &[u8]) -> Option<u32> {
        if kind == FRAME_H264 {
            self.apply_h264(payload)
        } else {
            self.apply(payload)
        }
    }

    fn apply_h264(&mut self, payload: &[u8]) -> Option<u32> {
        use openh264::formats::YUVSource;
        let mut r = R::new(payload);
        let id = r.u32()?;
        let screen = (r.u16()? as usize, r.u16()? as usize);
        let bs = r.rest();
        if self.h264.is_none() {
            self.h264 = openh264::decoder::Decoder::new().ok();
        }
        let dec = self.h264.as_mut()?;
        if let Ok(Some(img)) = dec.decode(bs) {
            let (w, h) = img.dimensions();
            if w != self.w || h != self.h {
                self.w = w;
                self.h = h;
                self.rgba = vec![255; w * h * 4];
            }
            i420_to_rgba(img.y(), img.u(), img.v(), img.strides(), w, h, &mut self.rgba);
            self.screen = screen;
        }
        Some(id)
    }

    /// The picture for a view of `vw` x `vh` pixels: as large as fits, shape kept.
    /// Returns its size; `out` is exactly that many RGBA pixels.
    pub fn view(&self, vw: usize, vh: usize, out: &mut Vec<u8>) -> (usize, usize) {
        let (w, h) = if vw == 0 || vh == 0 { (self.w, self.h) } else { fit(self.w, self.h, vw, vh, true) };
        resample(&self.rgba, self.w, self.h, self.w * 4, w, h, out);
        (w, h)
    }

    /// Apply one FRAME payload. Returns the frame id.
    pub fn apply(&mut self, payload: &[u8]) -> Option<u32> {
        let mut r = R::new(payload);
        let id = r.u32()?;
        let (w, h) = (r.u16()? as usize, r.u16()? as usize);
        let n = r.u16()?;
        self.resize(w, h);
        self.screen = (w, h);
        for _ in 0..n {
            let (x, y, tw, th) = (r.u16()? as usize, r.u16()? as usize, r.u16()? as usize, r.u16()? as usize);
            let jpg = r.bytes()?;
            if x + tw > w || y + th > h {
                continue;
            }
            let opts = zune_jpeg::zune_core::options::DecoderOptions::default()
                .jpeg_set_out_colorspace(zune_jpeg::zune_core::colorspace::ColorSpace::RGBA);
            let mut dec = zune_jpeg::JpegDecoder::new_with_options(std::io::Cursor::new(jpg), opts);
            let Ok(px) = dec.decode() else { continue };
            if px.len() < tw * th * 4 {
                continue;
            }
            for row in 0..th {
                let dst = ((y + row) * w + x) * 4;
                self.rgba[dst..dst + tw * 4].copy_from_slice(&px[row * tw * 4..(row + 1) * tw * 4]);
            }
        }
        Some(id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn h264_roundtrip() {
        use openh264::encoder::{Encoder, EncoderConfig, UsageType, RateControlMode, BitRate, FrameRate};
        use openh264::formats::{BgraSliceU8, YUVBuffer, YUVSource};
        let (w, h) = (640usize, 360usize);
        let cfg = EncoderConfig::new()
            .usage_type(UsageType::ScreenContentRealTime)
            .rate_control_mode(RateControlMode::Bitrate)
            .bitrate(BitRate::from_bps(2_000_000))
            .max_frame_rate(FrameRate::from_hz(30.0));
        let mut enc = Encoder::with_api_config(openh264::OpenH264API::from_source(), cfg).unwrap();
        let mut dec = openh264::decoder::Decoder::new().unwrap();
        let t0 = std::time::Instant::now();
        let mut total = 0;
        for i in 0..30 {
            let f = frame(w, h, |x, y| if (i * 10..i * 10 + 80).contains(&x) && y > 100 && y < 200 { [16, 185, 129] } else { [(x % 256) as u8, (y % 256) as u8, 120] });
            let mut yuv = YUVBuffer::new(w, h);
            yuv.read_bgra8(BgraSliceU8::new(&f.data, (w, h)));
            let bs = enc.encode(&yuv).unwrap().to_vec();
            total += bs.len();
            if let Some(img) = dec.decode(&bs).unwrap() {
                assert_eq!(img.dimensions(), (w, h));
                let mut rgba = vec![0u8; w * h * 4];
                img.write_rgba8(&mut rgba);
                if i == 29 {
                    let p = &rgba[(150 * w + (290 + 40)) * 4..][..3];
                    assert!(p[1] > 140 && p[0] < 80, "{p:?}");
                }
            }
        }
        eprintln!("h264: 30 frames {}x{} -> {} KB in {:?}", w, h, total / 1024, t0.elapsed());

        // the same through our wrappers
        let mut v = Video::H264(H264::new(w, h, 0, 0).unwrap());
        let mut can = Canvas::new();
        let pic = |x: usize, y: usize| [(x % 256) as u8, (y % 200) as u8, 200];
        let m = v.push(Some(frame(w, h, pic)), 7).unwrap();
        assert_eq!(can.apply_any(m[4], &m[5..]), Some(7));
        assert_eq!((can.w, can.h), (w, h));
        assert_eq!(can.screen, (w, h));
        // the screen stays as it is: a few more passes sharpen it, then nothing more is sent
        let (mut passes, mut quiet) = (0, false);
        for i in 0..40 {
            let Video::H264(e) = &mut v else { unreachable!() };
            match e.push_at(if i % 2 == 0 { Some(frame(w, h, pic)) } else { None }, 8 + i, std::time::Duration::from_millis(33 * (i as u64 + 1))) {
                Some(m) => {
                    can.apply_any(m[4], &m[5..]);
                    passes += 1;
                }
                None if !v.settling() => {
                    quiet = true;
                    break;
                }
                None => {}
            }
        }
        assert!(quiet && (1..=6).contains(&passes), "{passes} passes, quiet: {quiet}");
        let px = &can.rgba[(100 * w + 300) * 4..][..4];
        let want = pic(300, 100);
        assert!(px.iter().zip(want).all(|(a, b)| (*a as i32 - b as i32).abs() <= 6) && px[3] == 255, "{px:?} vs {want:?}");
        // a small change only costs a little
        let dot = |x: usize, y: usize| if (300..308).contains(&x) && (100..108).contains(&y) { [255, 255, 255] } else { pic(x, y) };
        let small = v.push(Some(frame(w, h, dot)), 90).unwrap();
        assert!(small.len() < 1500, "{} bytes for an 8x8 change (the whole picture took {})", small.len(), m.len());
        // odd sizes are cropped to even
        let mut v2 = Video::H264(H264::new(101, 61, 0, 0).unwrap());
        let m2 = v2.push(Some(frame(101, 61, |_, _| [9, 9, 9])), 1).unwrap();
        let mut c2 = Canvas::new();
        c2.apply_any(m2[4], &m2[5..]);
        assert_eq!((c2.w, c2.h), (100, 60));
        assert_eq!(c2.screen, (101, 61));
        // a viewer with a small window gets a small picture, and still knows the real screen size
        let mut v3 = Video::H264(H264::new(1280, 720, 800, 600).unwrap());
        let m3 = v3.push(Some(frame(1280, 720, pic)), 1).unwrap();
        let mut c3 = Canvas::new();
        c3.apply_any(m3[4], &m3[5..]);
        assert_eq!((c3.w, c3.h, c3.screen), (800, 450, (1280, 720)));
    }

    #[test]
    fn sizes_and_resampling() {
        assert_eq!(fit(1920, 1080, 960, 960, false), (960, 540));
        assert_eq!(fit(800, 600, 1600, 1600, false), (800, 600));
        assert_eq!(fit(800, 600, 1600, 1600, true), (1600, 1200));
        assert_eq!(encode_size(1920, 1080, 0, 0), (1920, 1080));
        assert_eq!(encode_size(1367, 769, 0, 0), (1366, 768));
        assert_eq!(encode_size(2560, 1440, 1500, 900), (1500, 844));
        // nearly the same size: keep the screen's own pixels
        assert_eq!(encode_size(1920, 1080, 1880, 1060), (1920, 1080));
        assert_eq!(encode_size(5120, 2880, 0, 0), (3840, 2160));

        // shrinking averages: a 1-pixel checkerboard becomes even grey, not black or white
        let checker = frame(64, 64, |x, y| if (x + y) % 2 == 0 { [255, 255, 255] } else { [0, 0, 0] });
        let mut out = Vec::new();
        resample(&checker.data, 64, 64, checker.stride, 32, 32, &mut out);
        assert!(out.chunks_exact(4).all(|p| (126..=129).contains(&p[0]) && p[3] == 255), "{:?}", &out[..8]);
        // an uneven ratio keeps the average brightness too
        resample(&checker.data, 64, 64, checker.stride, 37, 23, &mut out);
        assert_eq!(out.len(), 37 * 23 * 4);
        assert!(out.chunks_exact(4).all(|p| (100..=156).contains(&p[1])), "uneven shrink");
        // a flat colour stays exactly that colour, whichever way it is resized
        let flat = frame(50, 30, |_, _| [10, 200, 90]);
        for (w, h) in [(50, 30), (25, 15), (33, 20), (100, 60), (77, 41)] {
            resample(&flat.data, 50, 30, flat.stride, w, h, &mut out);
            assert_eq!(out.len(), w * h * 4);
            assert!(out.chunks_exact(4).all(|p| p == [90, 200, 10, 255]), "{w}x{h}: {:?}", &out[..4]);
        }
        // enlarging blends: the midpoint between black and white columns is grey
        let two = frame(2, 2, |x, _| if x == 0 { [0, 0, 0] } else { [255, 255, 255] });
        resample(&two.data, 2, 2, two.stride, 8, 2, &mut out);
        assert!(out[0] < 10 && out[7 * 4] > 245 && (90..=165).contains(&out[3 * 4]), "{:?}", out.chunks_exact(4).map(|p| p[0]).collect::<Vec<_>>());

        // colours survive the trip to I420 and back (flat areas, so the half-resolution colour does not matter)
        let bars = frame(64, 16, |x, _| [[255, 255, 255], [0, 0, 0], [220, 30, 30], [30, 200, 60], [40, 60, 230], [128, 128, 128], [250, 200, 0], [0, 180, 200]][x / 8]);
        let (mut y, mut u, mut v) = (vec![0u8; 64 * 16], vec![0u8; 32 * 8], vec![0u8; 32 * 8]);
        bgra_to_i420(&bars.data, bars.stride, 64, 0, 16, &mut y, &mut u, &mut v);
        let mut back = vec![0u8; 64 * 16 * 4];
        i420_to_rgba(&y, &u, &v, (64, 32, 32), 64, 16, &mut back);
        for x in (2..64).step_by(8) {
            let (a, b) = (&bars.data[(4 * 64 + x) * 4..][..3], &back[(4 * 64 + x) * 4..][..3]);
            assert!((a[2] as i32 - b[0] as i32).abs() <= 3 && (a[1] as i32 - b[1] as i32).abs() <= 3 && (a[0] as i32 - b[2] as i32).abs() <= 3, "x={x}: {a:?} -> {b:?}");
        }
    }

    // ------------------------------------------------------------------ measuring
    //
    //   RATTIB_BENCH=/tmp/rcbench cargo test --profile fast --features shots -- --ignored bench_screen --nocapture
    //
    // Plays made-up desktop sessions (1920x1080, 30 ticks a second) through an encoder and
    // the viewer's decoder, and reports what each costs and how the picture looks.

    /// The encoder as it was before (v3.7), to measure against.
    pub struct Old264 {
        enc: openh264::encoder::Encoder,
        yuv: Option<openh264::formats::YUVBuffer>,
        prev: Vec<u8>,
        crop: Vec<u8>,
    }

    impl Old264 {
        pub fn new(w: usize, h: usize) -> Option<Old264> {
            use openh264::encoder::{BitRate, EncoderConfig, FrameRate, RateControlMode, UsageType};
            // about 0.08 bit per pixel per frame at 30 fps: ~5 Mbit/s at 1080p
            let bps = ((w * h) as f64 * 30.0 * 0.08).clamp(1_500_000.0, 10_000_000.0) as u32;
            let cfg = EncoderConfig::new()
                .usage_type(UsageType::ScreenContentRealTime)
                .rate_control_mode(RateControlMode::Bitrate)
                .bitrate(BitRate::from_bps(bps))
                .max_frame_rate(FrameRate::from_hz(30.0))
                .skip_frames(true)
                // not available for screen content (it would only log a warning)
                .adaptive_quantization(false)
                .background_detection(false);
            let enc = openh264::encoder::Encoder::with_api_config(openh264::OpenH264API::from_source(), cfg).ok()?;
            Some(Old264 { enc, yuv: None, prev: Vec::new(), crop: Vec::new() })
        }

        /// Encode a frame unless it is identical to the previous one.
        pub fn encode(&mut self, f: Frame, id: u32) -> Option<Vec<u8>> {
            use openh264::formats::{BgraSliceU8, YUVBuffer, YUVSource};
            if f.data == self.prev {
                return None;
            }
            // 4:2:0 needs even sizes
            let (w, h) = (f.w & !1, f.h & !1);
            if w < 16 || h < 16 {
                return None;
            }
            let tight = if w == f.w && h == f.h && f.stride == f.w * 4 {
                &f.data[..w * h * 4]
            } else {
                self.crop.clear();
                for y in 0..h {
                    self.crop.extend_from_slice(&f.data[y * f.stride..y * f.stride + w * 4]);
                }
                &self.crop[..]
            };
            if self.yuv.as_ref().map(|y| y.dimensions()) != Some((w, h)) {
                self.yuv = Some(YUVBuffer::new(w, h));
            }
            let yuv = self.yuv.as_mut()?;
            yuv.read_bgra8(BgraSliceU8::new(tight, (w, h)));
            let bs = self.enc.encode(yuv).ok()?.to_vec();
            self.prev = f.data;
            if bs.is_empty() {
                return None;
            }
            let mut m = W::msg(FRAME_H264);
            m.u32(id).u16(w as u16).u16(h as u16);
            m.0.extend_from_slice(&bs);
            Some(m.done())
        }
    }


    pub struct Raw {
        pub w: usize,
        pub h: usize,
        pub px: Vec<u8>,
    }

    fn load(dir: &str, prefix: &str) -> Raw {
        for e in std::fs::read_dir(dir).unwrap().flatten() {
            let n = e.file_name().to_string_lossy().into_owned();
            if let Some(rest) = n.strip_prefix(prefix).and_then(|r| r.strip_suffix(".bgra")) {
                let (w, h) = rest.trim_start_matches('_').split_once('x').unwrap();
                return Raw { w: w.parse().unwrap(), h: h.parse().unwrap(), px: std::fs::read(e.path()).unwrap() };
            }
        }
        panic!("no {prefix}*.bgra in {dir}");
    }

    fn blit(dst: &mut Frame, src: &Raw, sy: usize, sh: usize, x: usize, y: usize) {
        let w = src.w.min(dst.w.saturating_sub(x));
        for row in 0..sh.min(dst.h.saturating_sub(y)) {
            let s = &src.px[((sy + row) * src.w) * 4..][..w * 4];
            dst.data[((y + row) * dst.w + x) * 4..][..w * 4].copy_from_slice(s);
        }
    }

    /// How close the viewer's picture is to the real screen, in dB (whole picture, or one rectangle).
    fn psnr(src: &Frame, can: &Canvas, rect: Option<(usize, usize, usize, usize)>) -> f64 {
        if can.w != src.w || can.h != src.h {
            return 0.0;
        }
        let (x0, y0, x1, y1) = rect.unwrap_or((0, 0, src.w, src.h));
        let mut se = 0u64;
        let mut n = 0u64;
        for y in (y0..y1).step_by(2) {
            let a = &src.data[y * src.stride + x0 * 4..][..(x1 - x0) * 4];
            let b = &can.rgba[(y * can.w + x0) * 4..][..(x1 - x0) * 4];
            // brightness only: that is what makes text sharp (colour is sent at half resolution whatever the quality)
            for (p, q) in a.chunks_exact(4).zip(b.chunks_exact(4)).step_by(2) {
                let ys = 66 * p[2] as i64 + 129 * p[1] as i64 + 25 * p[0] as i64;
                let yd = 66 * q[0] as i64 + 129 * q[1] as i64 + 25 * q[2] as i64;
                let e = (ys - yd) / 256;
                se += (e * e) as u64;
                n += 1;
            }
        }
        if se == 0 {
            99.0
        } else {
            10.0 * (255.0f64 * 255.0 * n as f64 / se as f64).log10()
        }
    }

    /// One tick of a session: the screen as it is now (None = unchanged since the last tick).
    type Scene<'a> = Box<dyn FnMut(usize) -> Option<Frame> + 'a>;

    struct Stats {
        name: String,
        kb: f64,
        ticks_moving: usize,
        sent: usize,
        enc_ms: Vec<f64>,
        dec_ms: Vec<f64>,
        psnr_moving: Vec<f64>,
        text_moving: Vec<f64>,
        text_end: f64,
        psnr_end: f64,
        settle: Option<usize>,
        biggest: usize,
    }

    fn play(name: &str, enc: &mut dyn FnMut(Option<Frame>, u32) -> Option<Vec<u8>>, mut scene: Scene, moving: usize, tail: usize) -> Stats {
        let mut can = Canvas::new();
        let mut st = Stats { name: name.into(), kb: 0.0, ticks_moving: moving, sent: 0, enc_ms: vec![], dec_ms: vec![], psnr_moving: vec![], text_moving: vec![], text_end: 0.0, psnr_end: 0.0, settle: None, biggest: 0 };
        let mut shown: Option<Frame> = None;
        for t in 0..moving + tail {
            let f = scene(t);
            if let Some(f) = &f {
                shown = Some(Frame { w: f.w, h: f.h, stride: f.stride, data: f.data.clone() });
            }
            let changed = f.is_some();
            let t0 = std::time::Instant::now();
            let msg = enc(f, t as u32 + 1);
            let ms = t0.elapsed().as_secs_f64() * 1e3;
            if changed || msg.is_some() {
                st.enc_ms.push(ms);
            }
            if let Some(m) = msg {
                st.kb += m.len() as f64 / 1024.0;
                st.sent += 1;
                st.biggest = st.biggest.max(m.len());
                let t1 = std::time::Instant::now();
                can.apply_any(m[4], &m[5..]);
                st.dec_ms.push(t1.elapsed().as_secs_f64() * 1e3);
            }
            let q = shown.as_ref().map(|s| psnr(s, &can, None)).unwrap_or(0.0);
            // a part of the screen that is window (text) in every scene
            let text = shown.as_ref().map(|s| psnr(s, &can, Some((700, 260, 1400, 860)))).unwrap_or(0.0);
            if t < moving {
                st.psnr_moving.push(q);
                st.text_moving.push(text);
            } else if st.settle.is_none() && text >= 40.0 {
                st.settle = Some(t - moving);
            }
            st.psnr_end = q;
            st.text_end = text;
        }
        // RATTIB_BENCH_DUMP=dir: keep what the viewer ends up seeing, to look at
        if let Ok(dir) = std::env::var("RATTIB_BENCH_DUMP") {
            let file = format!("{dir}/{}_{}x{}.rgba", name.replace([' ', ','], "_"), can.w, can.h);
            let _ = std::fs::write(file, &can.rgba);
        }
        st
    }

    fn report(tag: &str, all: &[Stats]) {
        eprintln!("\n== {tag}");
        eprintln!("{:<22} {:>7} {:>7} {:>5} {:>7} {:>6} {:>7} {:>8} {:>8} {:>7} {:>8} {:>7} {:>7}", "scene", "KB", "kbit/s", "sent", "enc ms", "max", "dec ms", "all move", "text move", "all end", "text end", "sharp@", "big KB");
        for s in all {
            let avg = |v: &[f64]| if v.is_empty() { 0.0 } else { v.iter().sum::<f64>() / v.len() as f64 };
            let max = s.enc_ms.iter().cloned().fold(0.0, f64::max);
            let secs = (s.ticks_moving.max(1)) as f64 / 30.0;
            eprintln!(
                "{:<22} {:>7.0} {:>7.0} {:>5} {:>7.1} {:>6.1} {:>7.1} {:>8.1} {:>8.1} {:>7.1} {:>8.1} {:>7} {:>7.0}",
                s.name,
                s.kb,
                s.kb * 8.0 / secs,
                s.sent,
                avg(&s.enc_ms),
                max,
                avg(&s.dec_ms),
                avg(&s.psnr_moving),
                avg(&s.text_moving),
                s.psnr_end,
                s.text_end,
                s.settle.map(|t| format!("{t}")).unwrap_or_else(|| "never".into()),
                s.biggest as f64 / 1024.0,
            );
        }
    }

    /// The sessions: (name, moving ticks, still ticks afterwards, scene).
    fn scenes<'a>(wall: &'a Raw, a: &'a Raw, b: &'a Raw, long: &'a Raw) -> Vec<(&'static str, usize, usize, Scene<'a>)> {
        let desk = move |win: &Raw, x: usize, y: usize| {
            let mut f = Frame { w: wall.w, h: wall.h, stride: wall.w * 4, data: wall.px.clone() };
            blit(&mut f, win, 0, win.h, x, y);
            f
        };
        let mut v: Vec<(&'static str, usize, usize, Scene<'a>)> = Vec::new();
        v.push(("connect, then still", 1, 45, Box::new(move |t| (t == 0).then(|| desk(a, 200, 120)))));
        v.push(("typing", 45, 20, Box::new(move |t| {
            if t > 45 {
                return None;
            }
            let mut f = desk(a, 200, 120);
            // a line of "text" growing by one glyph-sized block a tick
            for i in 0..t.min(45) {
                for y in 0..14 {
                    for x in 0..(4 + (i * 7) % 5) {
                        let o = ((520 + y) * f.w + 460 + i * 10 + x) * 4;
                        f.data[o..o + 3].copy_from_slice(&[40, 40, 40]);
                    }
                }
            }
            Some(f)
        })));
        v.push(("drag a window", 45, 30, Box::new(move |t| (t <= 45).then(|| desk(a, 200 + t.min(45) * 10, 120 + t.min(45) * 3)))));
        v.push(("scroll a page", 45, 30, Box::new(move |t| {
            (t <= 45).then(|| {
                let mut f = desk(a, 200, 120);
                blit(&mut f, long, t.min(45) * 48, 800, 320, 140);
                f
            })
        })));
        v.push(("switch windows", 60, 45, Box::new(move |t| {
            if t > 60 || (t % 15 != 0 && t != 0) {
                return None;
            }
            Some(if (t / 15) % 2 == 0 { desk(a, 200, 120) } else { desk(b, 420, 200) })
        })));
        v
    }

    #[test]
    #[ignore]
    fn bench_screen() {
        let Ok(dir) = std::env::var("RATTIB_BENCH") else {
            eprintln!("set RATTIB_BENCH to a folder with wall_*, black_*, win_a_*, win_b_*, scroll_* .bgra files");
            return;
        };
        let (photo, black, a, b, long) = (load(&dir, "wall"), load(&dir, "black"), load(&dir, "win_a"), load(&dir, "win_b"), load(&dir, "scroll"));
        let which = std::env::var("RATTIB_BENCH_ONLY").unwrap_or_default();
        for (tag, wall) in [("photo wallpaper", &photo), ("black wallpaper", &black)] {
            if which.is_empty() || which.contains("old") {
                let mut all = Vec::new();
                for (name, moving, tail, scene) in scenes(wall, &a, &b, &long) {
                    let mut v = Old264::new(wall.w, wall.h).unwrap();
                    let mut enc = |f: Option<Frame>, id: u32| v.encode(f?, id);
                    all.push(play(&format!("{name} old"), &mut enc, scene, moving, tail));
                }
                report(&format!("{tag}, as before"), &all);
            }
            let mut tunes: Vec<(String, Tune)> = vec![("now".into(), Tune::for_size(wall.w, wall.h))];
            if which.contains("try") {
                let base = Tune::for_size(wall.w, wall.h);
                tunes.push(("1 thread".into(), Tune { threads: 1, ..base }));
                tunes.push(("no cabac".into(), Tune { cabac: false, ..base }));
                tunes.push(("medium effort".into(), Tune { effort: 1, ..base }));
                tunes.push(("sharpen to 18".into(), Tune { qp: (18, 40), ..base }));
                tunes.push(("12 Mbit".into(), Tune { bitrate: 12_000_000, ..base }));
                tunes.push(("1.5 Mbit".into(), Tune { bitrate: 1_500_000, ..base }));
            }
            for (what, tune) in tunes {
                if !(which.is_empty() || which.contains("new") || which.contains("try")) {
                    continue;
                }
                let mut all = Vec::new();
                for (name, moving, tail, scene) in scenes(wall, &a, &b, &long) {
                    let mut v = H264::with(wall.w, wall.h, wall.w, wall.h, tune).unwrap();
                    let mut enc = |f: Option<Frame>, id: u32| v.push_at(f, id, std::time::Duration::from_millis(id as u64 * 1000 / 30));
                    all.push(play(name, &mut enc, scene, moving, tail));
                }
                report(&format!("{tag}, {what} ({tune:?})"), &all);
            }
        }
    }

    /// What the pixel work costs on its own (1920x1080).
    #[test]
    #[ignore]
    fn bench_pixels() {
        let (w, h) = (1920usize, 1080usize);
        let f = frame(w, h, |x, y| [(x * 7 % 256) as u8, (y * 3 % 256) as u8, ((x + y) % 256) as u8]);
        let time = |what: &str, n: usize, mut f: Box<dyn FnMut() + '_>| {
            f();
            let t0 = std::time::Instant::now();
            for _ in 0..n {
                f();
            }
            eprintln!("{what:<34} {:>6.2} ms", t0.elapsed().as_secs_f64() * 1e3 / n as f64);
        };
        let (mut y, mut u, mut v) = (vec![0u8; w * h], vec![0u8; w * h / 4], vec![0u8; w * h / 4]);
        time("BGRA -> I420", 30, Box::new(|| bgra_to_i420(&f.data, f.stride, w, 0, h, &mut y, &mut u, &mut v)));
        let mut rgba = vec![0u8; w * h * 4];
        time("I420 -> RGBA", 30, Box::new(|| i420_to_rgba(&y, &u, &v, (w, w / 2, w / 2), w, h, &mut rgba)));
        let mut out = Vec::new();
        time("shrink to 1280x720", 30, Box::new(|| resample(&f.data, w, h, f.stride, 1280, 720, &mut out)));
        time("shrink to 1536x864", 30, Box::new(|| resample(&f.data, w, h, f.stride, 1536, 864, &mut out)));
        time("enlarge to 2560x1440", 10, Box::new(|| resample(&f.data, w, h, f.stride, 2560, 1440, &mut out)));
        let copy = f.data.clone();
        time("compare two equal screens", 30, Box::new(|| assert!(f.data == copy)));
    }

    fn frame(w: usize, h: usize, f: impl Fn(usize, usize) -> [u8; 3]) -> Frame {
        let mut data = vec![0u8; w * h * 4];
        for y in 0..h {
            for x in 0..w {
                let [r, g, b] = f(x, y);
                data[(y * w + x) * 4..][..4].copy_from_slice(&[b, g, r, 255]);
            }
        }
        Frame { w, h, stride: w * 4, data }
    }

    #[test]
    fn diff_and_decode() {
        let mut enc = Encoder::new();
        let mut can = Canvas::new();
        let a = frame(300, 200, |x, _| [(x % 256) as u8, 100, 50]);
        let m = enc.encode(a, 1).unwrap();
        assert_eq!(can.apply(&m[5..]), Some(1));
        assert_eq!((can.w, can.h), (300, 200));
        // nothing changed: no message
        let same = frame(300, 200, |x, _| [(x % 256) as u8, 100, 50]);
        assert!(enc.encode(same, 2).is_none());
        // a small change produces a small update covering only that tile
        let b = frame(300, 200, |x, y| if (130..140).contains(&x) && (70..80).contains(&y) { [255, 255, 255] } else { [(x % 256) as u8, 100, 50] });
        let m2 = enc.encode(b, 3).unwrap();
        assert!(m2.len() < m.len() / 3, "{} vs {}", m2.len(), m.len());
        let mut r = R::new(&m2[5..]);
        let (_, _, _, n) = (r.u32(), r.u16(), r.u16(), r.u16().unwrap());
        assert_eq!(n, 1);
        assert_eq!(can.apply(&m2[5..]), Some(3));
        let px = &can.rgba[(75 * 300 + 135) * 4..][..3];
        assert!(px.iter().all(|v| *v > 200), "{px:?}");
        let far = &can.rgba[(10 * 300 + 20) * 4..][..3];
        assert!((far[0] as i32 - 20).abs() < 12 && (far[1] as i32 - 100).abs() < 12, "{far:?}");
    }
}
