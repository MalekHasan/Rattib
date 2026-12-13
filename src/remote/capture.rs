//! Screen capture of one monitor.
//!
//! Windows: DXGI Desktop Duplication (fast, GPU copy) with a GDI BitBlt
//! fallback (works in VMs/RDP sessions and while duplication is unavailable).
//! Linux: X11 (`x11.rs`). macOS: CoreGraphics (`mac.rs`).
//! Tests and screenshots: an animated made-up screen.

use super::codec::Frame;
use super::proto::Monitor;

pub use imp::monitors;
#[cfg(not(windows))]
pub use imp::pretend;

pub struct Capturer {
    imp: imp::Source,
}

impl Capturer {
    pub fn new(mon: &Monitor) -> Option<Capturer> {
        imp::Source::new(mon).map(|imp| Capturer { imp })
    }
    pub fn size(&self) -> (usize, usize) {
        self.imp.size()
    }
    /// The current screen, or None if nothing changed since the last call.
    pub fn grab(&mut self) -> Option<Frame> {
        self.imp.grab()
    }
}

#[cfg(windows)]
mod imp {
    use super::{Frame, Monitor};
    use std::time::{Duration, Instant};
    use windows::core::Interface;
    use windows::Win32::Foundation::HMODULE;
    use windows::Win32::Graphics::Direct3D::D3D_DRIVER_TYPE_UNKNOWN;
    use windows::Win32::Graphics::Direct3D11::*;
    use windows::Win32::Graphics::Dxgi::*;

    struct Dxgi {
        ctx: ID3D11DeviceContext,
        device: ID3D11Device,
        dup: IDXGIOutputDuplication,
        staging: Option<ID3D11Texture2D>,
        w: usize,
        h: usize,
        got_one: bool,
    }

    impl Dxgi {
        fn new(mon: &Monitor) -> Option<Dxgi> {
            unsafe {
                let f: IDXGIFactory1 = CreateDXGIFactory1().ok()?;
                // the output whose desktop rectangle starts where the monitor does
                let mut pick: Option<(IDXGIAdapter1, IDXGIOutput1, usize, usize)> = None;
                let mut i = 0;
                'outer: while let Ok(a) = f.EnumAdapters1(i) {
                    i += 1;
                    let mut j = 0;
                    while let Ok(o) = a.EnumOutputs(j) {
                        j += 1;
                        let Ok(d) = o.GetDesc() else { continue };
                        if !d.AttachedToDesktop.as_bool() {
                            continue;
                        }
                        let r = d.DesktopCoordinates;
                        let (w, h) = ((r.right - r.left) as usize, (r.bottom - r.top) as usize);
                        let Ok(o1) = o.cast::<IDXGIOutput1>() else { continue };
                        if r.left == mon.x && r.top == mon.y {
                            pick = Some((a.clone(), o1, w, h));
                            break 'outer;
                        }
                    }
                }
                let (adapter, output, w, h) = pick?;
                let mut device = None;
                let mut ctx = None;
                D3D11CreateDevice(
                    &adapter,
                    D3D_DRIVER_TYPE_UNKNOWN,
                    HMODULE::default(),
                    D3D11_CREATE_DEVICE_BGRA_SUPPORT,
                    None,
                    D3D11_SDK_VERSION,
                    Some(&mut device),
                    None,
                    Some(&mut ctx),
                )
                .ok()?;
                let (device, ctx) = (device?, ctx?);
                let dup = output.DuplicateOutput(&device).ok()?;
                Some(Dxgi { ctx, device, dup, staging: None, w, h, got_one: false })
            }
        }

        /// Ok(None) = no change; Err = duplication lost (desktop switch, mode change…)
        fn grab(&mut self) -> Result<Option<Frame>, ()> {
            unsafe {
                let mut info = DXGI_OUTDUPL_FRAME_INFO::default();
                let mut res: Option<IDXGIResource> = None;
                if let Err(e) = self.dup.AcquireNextFrame(40, &mut info, &mut res) {
                    return if e.code() == DXGI_ERROR_WAIT_TIMEOUT { Ok(None) } else { Err(()) };
                }
                // only the pointer moved
                if info.LastPresentTime == 0 && self.got_one {
                    let _ = self.dup.ReleaseFrame();
                    return Ok(None);
                }
                let out = (|| -> Option<Frame> {
                    let tex: ID3D11Texture2D = res?.cast().ok()?;
                    let mut desc = D3D11_TEXTURE2D_DESC::default();
                    tex.GetDesc(&mut desc);
                    if self.staging.is_none() || desc.Width as usize != self.w || desc.Height as usize != self.h {
                        self.w = desc.Width as usize;
                        self.h = desc.Height as usize;
                        let sd = D3D11_TEXTURE2D_DESC {
                            Width: desc.Width,
                            Height: desc.Height,
                            MipLevels: 1,
                            ArraySize: 1,
                            Format: desc.Format,
                            SampleDesc: windows::Win32::Graphics::Dxgi::Common::DXGI_SAMPLE_DESC { Count: 1, Quality: 0 },
                            Usage: D3D11_USAGE_STAGING,
                            BindFlags: 0,
                            CPUAccessFlags: D3D11_CPU_ACCESS_READ.0 as u32,
                            MiscFlags: 0,
                        };
                        let mut st = None;
                        self.device.CreateTexture2D(&sd, None, Some(&mut st)).ok()?;
                        self.staging = st;
                    }
                    let staging = self.staging.as_ref()?;
                    self.ctx.CopyResource(staging, &tex);
                    let mut m = D3D11_MAPPED_SUBRESOURCE::default();
                    self.ctx.Map(staging, 0, D3D11_MAP_READ, 0, Some(&mut m)).ok()?;
                    let row = self.w * 4;
                    let mut data = vec![0u8; row * self.h];
                    for y in 0..self.h {
                        let src = (m.pData as *const u8).add(y * m.RowPitch as usize);
                        std::ptr::copy_nonoverlapping(src, data.as_mut_ptr().add(y * row), row);
                    }
                    self.ctx.Unmap(staging, 0);
                    Some(Frame { w: self.w, h: self.h, stride: row, data })
                })();
                let _ = self.dup.ReleaseFrame();
                if out.is_some() {
                    self.got_one = true;
                }
                Ok(out)
            }
        }
    }

    struct Gdi {
        x: i32,
        y: i32,
        w: usize,
        h: usize,
        last: Instant,
    }

    impl Gdi {
        fn new(mon: &Monitor) -> Gdi {
            Gdi { x: mon.x, y: mon.y, w: mon.w.max(1) as usize, h: mon.h.max(1) as usize, last: Instant::now() - Duration::from_secs(1) }
        }

        fn grab(&mut self) -> Option<Frame> {
            use windows_sys::Win32::Graphics::Gdi::*;
            // the session asks about 30 times a second; this only stops a caller that asks faster
            let since = self.last.elapsed();
            if since < Duration::from_millis(25) {
                std::thread::sleep(Duration::from_millis(25) - since);
            }
            self.last = Instant::now();
            unsafe {
                let screen = GetDC(std::ptr::null_mut());
                if screen.is_null() {
                    return None;
                }
                let mem = CreateCompatibleDC(screen);
                let mut bi: BITMAPINFO = std::mem::zeroed();
                bi.bmiHeader.biSize = std::mem::size_of::<BITMAPINFOHEADER>() as u32;
                bi.bmiHeader.biWidth = self.w as i32;
                bi.bmiHeader.biHeight = -(self.h as i32); // top-down
                bi.bmiHeader.biPlanes = 1;
                bi.bmiHeader.biBitCount = 32;
                bi.bmiHeader.biCompression = BI_RGB as u32;
                let mut bits: *mut core::ffi::c_void = std::ptr::null_mut();
                let bmp = CreateDIBSection(screen, &bi, DIB_RGB_COLORS, &mut bits, std::ptr::null_mut(), 0);
                let mut out = None;
                if !bmp.is_null() && !bits.is_null() {
                    let old = SelectObject(mem, bmp as _);
                    if BitBlt(mem, 0, 0, self.w as i32, self.h as i32, screen, self.x, self.y, SRCCOPY | CAPTUREBLT) != 0 {
                        GdiFlush();
                        let n = self.w * self.h * 4;
                        let data = std::slice::from_raw_parts(bits as *const u8, n).to_vec();
                        out = Some(Frame { w: self.w, h: self.h, stride: self.w * 4, data });
                    }
                    SelectObject(mem, old);
                    DeleteObject(bmp as _);
                }
                DeleteDC(mem);
                ReleaseDC(std::ptr::null_mut(), screen);
                out
            }
        }
    }

    /// Every monitor of the desktop (primary first), in virtual-desktop pixels.
    pub fn monitors() -> Vec<Monitor> {
        use windows_sys::Win32::Foundation::{LPARAM, RECT};
        use windows_sys::Win32::Graphics::Gdi::{EnumDisplayMonitors, GetMonitorInfoW, HDC, HMONITOR, MONITORINFO};
        unsafe extern "system" fn cb(h: HMONITOR, _: HDC, _: *mut RECT, data: LPARAM) -> windows_sys::core::BOOL {
            let v = &mut *(data as *mut Vec<Monitor>);
            let mut mi: MONITORINFO = std::mem::zeroed();
            mi.cbSize = std::mem::size_of::<MONITORINFO>() as u32;
            if GetMonitorInfoW(h, &mut mi) != 0 {
                let r = mi.rcMonitor;
                v.push(Monitor { x: r.left, y: r.top, w: (r.right - r.left) as u32, h: (r.bottom - r.top) as u32, primary: mi.dwFlags & 1 != 0 });
            }
            1
        }
        let mut v: Vec<Monitor> = Vec::new();
        unsafe {
            EnumDisplayMonitors(std::ptr::null_mut(), std::ptr::null(), Some(cb), &mut v as *mut _ as LPARAM);
        }
        v.sort_by_key(|m| (!m.primary, m.x, m.y));
        if v.is_empty() {
            use windows_sys::Win32::UI::WindowsAndMessaging::{GetSystemMetrics, SM_CXSCREEN, SM_CYSCREEN};
            let (w, h) = unsafe { (GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)) };
            v.push(Monitor { x: 0, y: 0, w: w.max(1) as u32, h: h.max(1) as u32, primary: true });
        }
        v
    }

    pub struct Source {
        mon: Monitor,
        dxgi: Option<Dxgi>,
        gdi: Gdi,
        retry: Instant,
        /// when we last checked which desktop has the input (UAC, lock screen)
        desk: Instant,
    }

    impl Source {
        pub fn new(mon: &Monitor) -> Option<Source> {
            super::super::desktop::follow();
            Some(Source { mon: mon.clone(), dxgi: Dxgi::new(mon), gdi: Gdi::new(mon), retry: Instant::now(), desk: Instant::now() })
        }

        pub fn size(&self) -> (usize, usize) {
            match &self.dxgi {
                Some(d) => (d.w, d.h),
                None => (self.gdi.w, self.gdi.h),
            }
        }

        pub fn grab(&mut self) -> Option<Frame> {
            // the UAC prompt / lock screen live on another desktop (SYSTEM agent only)
            if self.desk.elapsed() > Duration::from_millis(400) {
                self.desk = Instant::now();
                if super::super::desktop::follow() {
                    self.dxgi = None;
                    self.retry = Instant::now();
                }
            }
            if let Some(d) = self.dxgi.as_mut() {
                match d.grab() {
                    Ok(f) => return f,
                    Err(()) => {
                        // e.g. the UAC prompt or a resolution change: rebuild in a moment
                        self.dxgi = None;
                        self.retry = Instant::now() + Duration::from_millis(500);
                    }
                }
            }
            if Instant::now() >= self.retry {
                self.retry = Instant::now() + Duration::from_secs(2);
                if let Some(d) = Dxgi::new(&self.mon) {
                    self.dxgi = Some(d);
                    return None;
                }
            }
            self.gdi.grab()
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::{Frame, Monitor};
    use std::time::{Duration, Instant};

    /// Tests and the screenshot tool share a made-up desktop, not the real one
    /// (RATTIB_RC_REAL: the real one after all, for the tests that are about it).
    pub fn pretend() -> bool {
        std::env::var_os("RATTIB_RC_REAL").is_none() && (cfg!(test) || std::env::var_os("RATTIB_RC_LOCAL").is_some())
    }

    pub fn monitors() -> Vec<Monitor> {
        if pretend() {
            // two pretend monitors
            return vec![Monitor { x: 0, y: 0, w: 1280, h: 720, primary: true }, Monitor { x: 1280, y: 0, w: 1024, h: 768, primary: false }];
        }
        #[cfg(target_os = "linux")]
        return super::super::x11::monitors();
        #[cfg(target_os = "macos")]
        return super::super::mac::monitors();
        #[allow(unreachable_code)]
        Vec::new()
    }

    pub enum Source {
        Fake(Fake),
        #[cfg(target_os = "linux")]
        X11(super::super::x11::Capture),
        #[cfg(target_os = "macos")]
        Mac(super::super::mac::Capture),
    }

    impl Source {
        pub fn new(mon: &Monitor) -> Option<Source> {
            if pretend() {
                return Fake::new(mon).map(Source::Fake);
            }
            #[cfg(target_os = "linux")]
            return super::super::x11::Capture::new(mon).map(Source::X11);
            #[cfg(target_os = "macos")]
            return super::super::mac::Capture::new(mon).map(Source::Mac);
            #[allow(unreachable_code)]
            None
        }
        pub fn size(&self) -> (usize, usize) {
            match self {
                Source::Fake(s) => s.size(),
                #[cfg(target_os = "linux")]
                Source::X11(s) => s.size(),
                #[cfg(target_os = "macos")]
                Source::Mac(s) => s.size(),
            }
        }
        pub fn grab(&mut self) -> Option<Frame> {
            match self {
                Source::Fake(s) => s.grab(),
                #[cfg(target_os = "linux")]
                Source::X11(s) => s.grab(),
                #[cfg(target_os = "macos")]
                Source::Mac(s) => s.grab(),
            }
        }
    }

    /// An animated stand-in for a desktop.
    pub struct Fake {
        t0: Instant,
        mon: Monitor,
    }

    impl Fake {
        pub fn new(mon: &Monitor) -> Option<Fake> {
            Some(Fake { t0: Instant::now(), mon: mon.clone() })
        }
        pub fn size(&self) -> (usize, usize) {
            (self.mon.w as usize, self.mon.h as usize)
        }
        pub fn grab(&mut self) -> Option<Frame> {
            std::thread::sleep(Duration::from_millis(40));
            let (w, h) = self.size();
            let second = self.mon.x != 0;
            let t = self.t0.elapsed().as_secs_f32();
            let mut data = vec![0u8; w * h * 4];
            let bx = ((t * 120.0) as usize) % (w - 200);
            for y in 0..h {
                for x in 0..w {
                    let i = (y * w + x) * 4;
                    // wallpaper
                    let (mut r, mut g, mut b) = (30 + (x * 60 / w) as u8, 80 + (y * 90 / h) as u8, 150 + (x * 70 / w) as u8);
                    if second {
                        (r, g, b) = (150 + (x * 70 / w) as u8, 60 + (y * 60 / h) as u8, 90);
                    }
                    // taskbar
                    if y >= h - 44 {
                        (r, g, b) = (32, 34, 40);
                        if (w / 2 - 120..w / 2 + 120).contains(&x) && (h - 36..h - 8).contains(&y) && (x / 40) % 2 == 0 {
                            (r, g, b) = (90, 150, 230);
                        }
                    }
                    // a window
                    if (160..760).contains(&x) && (90..470).contains(&y) {
                        (r, g, b) = if y < 122 { (235, 236, 240) } else { (250, 250, 252) };
                        if y >= 140 && (y - 140) % 26 < 12 && x >= 190 && x < 190 + ((y * 37) % 420) {
                            (r, g, b) = (190, 196, 206);
                        }
                    }
                    // something moving
                    if (bx..bx + 180).contains(&x) && (520..620).contains(&y) {
                        (r, g, b) = (16, 185, 129);
                    }
                    data[i..i + 4].copy_from_slice(&[b, g, r, 255]);
                }
            }
            Some(Frame { w, h, stride: w * 4, data })
        }
    }
}
