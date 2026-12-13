//! Live performance counters + full hardware inventory + disk health.
//!
//! Windows: PDH performance counters (same source as Task Manager), SMBIOS
//! firmware tables, DXGI for graphics cards, storage IOCTLs for disks
//! (NVMe health log / ATA SMART). Other OSes: /proc (used for testing).

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};

pub const HIST: usize = 60;

#[derive(Clone, Default)]
pub struct Series(pub VecDeque<f32>);

impl Series {
    pub fn push(&mut self, v: f32) {
        if self.0.len() >= HIST {
            self.0.pop_front();
        }
        self.0.push_back(v);
    }
    pub fn last(&self) -> f32 {
        self.0.back().copied().unwrap_or(0.0)
    }
}

#[derive(Clone, Default)]
pub struct Health {
    /// 0..100, how much of the drive's life / integrity is left
    pub pct: u8,
    /// "good" | "warn" | "bad"
    pub status: &'static str,
    pub temp_c: Option<i64>,
    pub hours: Option<u64>,
    pub written: Option<u64>,
    pub read: Option<u64>,
    pub errors: Option<u64>,
    pub reallocated: Option<u64>,
    pub pending: Option<u64>,
    pub spare: Option<u8>,
    pub unsafe_shutdowns: Option<u64>,
    pub source: &'static str,
    pub estimated: bool,
}

#[derive(Clone, Default)]
pub struct RamModule {
    pub slot: String,
    pub size: u64,
    pub speed: u32,
    pub maker: String,
    pub part: String,
    pub kind: String,
}

#[derive(Clone, Default)]
pub struct GpuSpec {
    pub name: String,
    pub vendor: String,
    pub dedicated: u64,
    pub shared: u64,
    pub driver: String,
    pub driver_date: String,
    pub luid: String,
}

#[derive(Clone, Default)]
pub struct DiskSpec {
    pub index: u32,
    pub model: String,
    pub bus: String,
    pub kind: String,
    pub size: u64,
    pub letters: String,
    pub health: Option<Health>,
}

#[derive(Clone, Default)]
pub struct Specs {
    pub os: String,
    pub os_version: String,
    pub os_build: String,
    pub installed: i64,
    pub computer: String,
    pub user: String,
    pub maker: String,
    pub model: String,
    pub board: String,
    pub bios: String,
    pub cpu: String,
    pub cpu_mhz: u32,
    pub sockets: u32,
    pub cores: u32,
    pub logical: u32,
    pub l1: u64,
    pub l2: u64,
    pub l3: u64,
    pub virt: Option<bool>,
    pub ram_total: u64,
    pub ram_installed: u64,
    pub ram_speed: u32,
    pub ram_kind: String,
    pub ram_form: String,
    pub slots: u32,
    pub modules: Vec<RamModule>,
    pub gpus: Vec<GpuSpec>,
    pub display: String,
    pub disks: Vec<DiskSpec>,
}

#[derive(Clone, Default)]
pub struct DiskLive {
    pub index: u32,
    pub label: String,
    pub hist: Series,
    pub active: f32,
    pub read_bps: f64,
    pub write_bps: f64,
    pub resp_ms: f64,
}

#[derive(Clone, Default)]
pub struct NetLive {
    pub name: String,
    pub rx: Series,
    pub tx: Series,
    pub rx_bps: f64,
    pub tx_bps: f64,
    pub bandwidth: f64,
}

#[derive(Clone, Default)]
pub struct GpuLive {
    pub luid: String,
    pub hist: Series,
    pub util: f32,
    pub ded_used: u64,
    pub shared_used: u64,
}

#[derive(Clone, Default)]
pub struct Monitor {
    pub specs: Option<Specs>,
    pub cpu: Series,
    pub cpu_mhz: f64,
    pub procs: u32,
    pub threads: u32,
    pub handles: u32,
    pub uptime_s: u64,
    pub mem: Series,
    pub mem_total: u64,
    pub mem_avail: u64,
    pub commit: u64,
    pub commit_limit: u64,
    pub cached: u64,
    pub paged: u64,
    pub nonpaged: u64,
    pub disks: Vec<DiskLive>,
    pub nets: Vec<NetLive>,
    pub gpus: Vec<GpuLive>,
    pub samples: u64,
    pub specs_gen: u64,
}

pub type Shared = Arc<Mutex<Monitor>>;

static MON: std::sync::OnceLock<Shared> = std::sync::OnceLock::new();
static LAST_VIEW: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn now_s() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// Called by the UI while the page is visible. Sampling pauses two minutes
/// after the last call so an idle window costs nothing.
pub fn touch() {
    LAST_VIEW.store(now_s(), std::sync::atomic::Ordering::Relaxed);
}

#[allow(dead_code)] // not every system reads this
fn wanted() -> bool {
    now_s().saturating_sub(LAST_VIEW.load(std::sync::atomic::Ordering::Relaxed)) < 120
}

/// The process-wide monitor; sampling starts on first use.
pub fn shared() -> Shared {
    MON.get_or_init(start).clone()
}

/// Re-read the hardware inventory (e.g. after a drive was plugged in).
pub fn refresh_specs() {
    let m = shared();
    std::thread::spawn(move || {
        let s = imp::specs();
        let mut g = m.lock().unwrap();
        g.specs = Some(s);
        g.specs_gen += 1;
    });
}

fn start() -> Shared {
    let m: Shared = Arc::new(Mutex::new(Monitor::default()));
    {
        let m = m.clone();
        std::thread::spawn(move || {
            let s = imp::specs();
            let mut g = m.lock().unwrap();
            g.specs = Some(s);
            g.specs_gen += 1;
        });
    }
    {
        let m = m.clone();
        std::thread::spawn(move || imp::sample_loop(m));
    }
    m
}

#[allow(dead_code)] // not every system reads this
fn push_named<T: Default>(v: &mut Vec<T>, key: impl Fn(&T) -> bool) -> &mut T {
    if let Some(i) = v.iter().position(&key) {
        return &mut v[i];
    }
    v.push(T::default());
    v.last_mut().unwrap()
}

// ------------------------------------------------------------------ health from raw data

/// NVMe SMART / Health Information log page (512 bytes).
#[allow(dead_code)] // not every system reads this
pub fn health_from_nvme(d: &[u8]) -> Option<Health> {
    if d.len() < 192 {
        return None;
    }
    let u128le = |o: usize| u128::from_le_bytes(d[o..o + 16].try_into().unwrap());
    let crit = d[0];
    let temp_k = u16::from_le_bytes([d[1], d[2]]) as i64;
    let spare = d[3];
    let spare_thr = d[4];
    let used = d[5];
    let media = u128le(160) as u64;
    let pct = 100u8.saturating_sub(used.min(100));
    let status = if crit & 0b0000_1101 != 0 || (spare_thr > 0 && spare < spare_thr) || pct < 10 {
        "bad"
    } else if crit != 0 || used >= 80 || media > 0 {
        "warn"
    } else {
        "good"
    };
    Some(Health {
        pct,
        status,
        temp_c: if temp_k > 200 { Some(temp_k - 273) } else { None },
        hours: Some(u128le(128) as u64),
        written: Some((u128le(48) as u64).saturating_mul(512_000)),
        read: Some((u128le(32) as u64).saturating_mul(512_000)),
        errors: Some(media),
        spare: Some(spare),
        unsafe_shutdowns: Some(u128le(144) as u64),
        source: "NVMe",
        ..Default::default()
    })
}

/// ATA SMART attribute table (as returned in STORAGE_PREDICT_FAILURE.VendorSpecific).
#[allow(dead_code)] // not every system reads this
pub fn health_from_smart(vendor: &[u8], predict_failure: bool, ssd: bool) -> Option<Health> {
    if vendor.len() < 2 + 12 * 30 {
        return None;
    }
    let mut attrs: Vec<(u8, u8, u64)> = Vec::new(); // id, current, raw
    for i in 0..30 {
        let o = 2 + i * 12;
        let id = vendor[o];
        if id == 0 {
            continue;
        }
        let cur = vendor[o + 3];
        let mut raw = 0u64;
        for b in 0..6 {
            raw |= (vendor[o + 5 + b] as u64) << (8 * b);
        }
        attrs.push((id, cur, raw));
    }
    if attrs.is_empty() {
        return None;
    }
    let get = |id: u8| attrs.iter().find(|a| a.0 == id).copied();
    let realloc = get(5).map(|a| a.2);
    let pending = get(197).map(|a| a.2);
    let uncorr = get(198).map(|a| a.2);
    let temp = get(194).or(get(190)).map(|a| (a.2 & 0xff) as i64);
    let hours = get(9).map(|a| a.2 & 0xffff_ffff);
    let mut estimated = false;
    let mut pct = if ssd {
        [231u8, 169, 233, 177, 202].iter().find_map(|id| get(*id).filter(|a| a.1 > 0 && a.1 <= 100).map(|a| a.1)).unwrap_or_else(|| {
            estimated = true;
            100
        })
    } else {
        estimated = true;
        100
    };
    let bad_sectors = realloc.unwrap_or(0) + pending.unwrap_or(0) + uncorr.unwrap_or(0);
    if bad_sectors > 0 {
        estimated = true;
        let penalty = (realloc.unwrap_or(0) + 3 * pending.unwrap_or(0) + 3 * uncorr.unwrap_or(0)).min(95) as u8;
        pct = pct.min(100 - penalty).max(5);
    }
    if predict_failure {
        pct = pct.min(10);
    }
    let status = if predict_failure || pct < 40 {
        "bad"
    } else if bad_sectors > 0 || pct < 80 {
        "warn"
    } else {
        "good"
    };
    Some(Health {
        pct,
        status,
        temp_c: temp.filter(|t| *t > 0 && *t < 120),
        hours,
        errors: uncorr,
        reallocated: realloc,
        pending,
        source: "SMART",
        estimated,
        ..Default::default()
    })
}

// ================================================================== Windows
#[cfg(windows)]
mod imp {
    use super::*;
    use std::os::windows::ffi::OsStrExt;
    use std::ptr::{null, null_mut};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::Storage::FileSystem::{CreateFileW, GetDriveTypeW, GetLogicalDrives, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING};
    use windows_sys::Win32::System::Performance::*;
    use windows_sys::Win32::System::IO::DeviceIoControl;

    fn w(s: &str) -> Vec<u16> {
        std::ffi::OsStr::new(s).encode_wide().chain(Some(0)).collect()
    }

    fn from_w(p: *const u16) -> String {
        if p.is_null() {
            return String::new();
        }
        let mut n = 0;
        unsafe {
            while *p.add(n) != 0 {
                n += 1;
            }
            String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
        }
    }

    // -------------------------------------------------------------- PDH
    const NOCAP100: u32 = 0x8000;

    struct Pdh {
        q: PDH_HQUERY,
        c: Vec<(&'static str, PDH_HCOUNTER)>,
    }

    impl Pdh {
        fn new(paths: &[(&'static str, &str)]) -> Option<Pdh> {
            let mut q: PDH_HQUERY = null_mut();
            if unsafe { PdhOpenQueryW(null(), 0, &mut q) } != 0 {
                return None;
            }
            let mut c = Vec::new();
            for (k, p) in paths {
                let mut h: PDH_HCOUNTER = null_mut();
                if unsafe { PdhAddEnglishCounterW(q, w(p).as_ptr(), 0, &mut h) } == 0 {
                    c.push((*k, h));
                }
            }
            unsafe { PdhCollectQueryData(q) };
            Some(Pdh { q, c })
        }
        fn collect(&self) {
            unsafe { PdhCollectQueryData(self.q) };
        }
        fn h(&self, k: &str) -> Option<PDH_HCOUNTER> {
            self.c.iter().find(|c| c.0 == k).map(|c| c.1)
        }
        fn one(&self, k: &str) -> Option<f64> {
            let h = self.h(k)?;
            let mut v = PDH_FMT_COUNTERVALUE::default();
            let r = unsafe { PdhGetFormattedCounterValue(h, PDH_FMT_DOUBLE | NOCAP100, null_mut(), &mut v) };
            if r == 0 && v.CStatus <= 1 {
                Some(unsafe { v.Anonymous.doubleValue })
            } else {
                None
            }
        }
        fn many(&self, k: &str) -> Vec<(String, f64)> {
            let Some(h) = self.h(k) else { return vec![] };
            let (mut size, mut count) = (0u32, 0u32);
            let r = unsafe { PdhGetFormattedCounterArrayW(h, PDH_FMT_DOUBLE | NOCAP100, &mut size, &mut count, null_mut()) };
            if r != PDH_MORE_DATA || size == 0 {
                return vec![];
            }
            let mut buf = vec![0u8; size as usize + 64];
            let items = buf.as_mut_ptr() as *mut PDH_FMT_COUNTERVALUE_ITEM_W;
            let r = unsafe { PdhGetFormattedCounterArrayW(h, PDH_FMT_DOUBLE | NOCAP100, &mut size, &mut count, items) };
            if r != 0 {
                return vec![];
            }
            let mut out = Vec::with_capacity(count as usize);
            for i in 0..count as usize {
                let it = unsafe { &*items.add(i) };
                if it.FmtValue.CStatus <= 1 {
                    out.push((from_w(it.szName), unsafe { it.FmtValue.Anonymous.doubleValue }));
                }
            }
            out
        }
    }

    pub fn sample_loop(m: Shared) {
        use windows_sys::Win32::System::ProcessStatus::{GetPerformanceInfo, PERFORMANCE_INFORMATION};
        use windows_sys::Win32::System::SystemInformation::{GetTickCount64, GlobalMemoryStatusEx, MEMORYSTATUSEX};
        let pdh = Pdh::new(&[
            ("cpu", "\\Processor Information(_Total)\\% Processor Utility"),
            ("cpu2", "\\Processor(_Total)\\% Processor Time"),
            ("freq", "\\Processor Information(_Total)\\Processor Frequency"),
            ("perf", "\\Processor Information(_Total)\\% Processor Performance"),
            ("didle", "\\PhysicalDisk(*)\\% Idle Time"),
            ("dread", "\\PhysicalDisk(*)\\Disk Read Bytes/sec"),
            ("dwrite", "\\PhysicalDisk(*)\\Disk Write Bytes/sec"),
            ("dresp", "\\PhysicalDisk(*)\\Avg. Disk sec/Transfer"),
            ("nrx", "\\Network Interface(*)\\Bytes Received/sec"),
            ("ntx", "\\Network Interface(*)\\Bytes Sent/sec"),
            ("nbw", "\\Network Interface(*)\\Current Bandwidth"),
            ("gpu", "\\GPU Engine(*)\\Utilization Percentage"),
            ("gded", "\\GPU Adapter Memory(*)\\Dedicated Usage"),
            ("gsh", "\\GPU Adapter Memory(*)\\Shared Usage"),
        ]);
        let mut paused = false;
        loop {
            std::thread::sleep(std::time::Duration::from_millis(1000));
            let Some(p) = pdh.as_ref() else { continue };
            if !wanted() {
                paused = true;
                continue;
            }
            if std::mem::take(&mut paused) {
                // stale history would look like live data: start fresh
                let mut g = m.lock().unwrap();
                g.cpu.0.clear();
                g.mem.0.clear();
                g.disks.clear();
                g.nets.clear();
                g.gpus.clear();
            }
            p.collect();
            let mut ms = MEMORYSTATUSEX { dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32, ..Default::default() };
            unsafe { GlobalMemoryStatusEx(&mut ms) };
            let mut pi = PERFORMANCE_INFORMATION { cb: std::mem::size_of::<PERFORMANCE_INFORMATION>() as u32, ..Default::default() };
            unsafe { GetPerformanceInfo(&mut pi, pi.cb) };
            let page = pi.PageSize as u64;

            // GPU: per adapter (luid) take the busiest engine type, like Task Manager.
            let mut per: std::collections::HashMap<(String, String), f64> = std::collections::HashMap::new();
            for (name, v) in p.many("gpu") {
                let luid = name.split("luid_").nth(1).map(|s| s.split("_phys").next().unwrap_or("").to_string()).unwrap_or_default();
                let eng = name.split("engtype_").nth(1).unwrap_or("").to_string();
                *per.entry((luid, eng)).or_default() += v;
            }
            let ded = p.many("gded");
            let sh = p.many("gsh");

            let mut g = m.lock().unwrap();
            g.samples += 1;
            let cpu = p.one("cpu").or_else(|| p.one("cpu2")).unwrap_or(0.0).clamp(0.0, 100.0);
            g.cpu.push(cpu as f32);
            if let (Some(f), Some(pf)) = (p.one("freq"), p.one("perf")) {
                g.cpu_mhz = f * pf / 100.0;
            }
            g.procs = pi.ProcessCount;
            g.threads = pi.ThreadCount;
            g.handles = pi.HandleCount;
            g.uptime_s = unsafe { GetTickCount64() } / 1000;
            g.mem_total = ms.ullTotalPhys;
            g.mem_avail = ms.ullAvailPhys;
            g.mem.push(((ms.ullTotalPhys - ms.ullAvailPhys) as f64 / ms.ullTotalPhys.max(1) as f64 * 100.0) as f32);
            g.commit = pi.CommitTotal as u64 * page;
            g.commit_limit = pi.CommitLimit as u64 * page;
            g.cached = pi.SystemCache as u64 * page;
            g.paged = pi.KernelPaged as u64 * page;
            g.nonpaged = pi.KernelNonpaged as u64 * page;

            let reads = p.many("dread");
            let writes = p.many("dwrite");
            let resp = p.many("dresp");
            for (inst, idle) in p.many("didle") {
                if inst == "_Total" {
                    continue;
                }
                let idx: u32 = inst.split_whitespace().next().and_then(|n| n.parse().ok()).unwrap_or(0);
                let d = push_named(&mut g.disks, |d: &DiskLive| d.index == idx && !d.label.is_empty());
                d.index = idx;
                d.label = inst.split_once(' ').map(|x| x.1.to_string()).unwrap_or_default();
                if d.label.is_empty() {
                    d.label = format!("{idx}");
                }
                d.active = (100.0 - idle).clamp(0.0, 100.0) as f32;
                d.hist.push(d.active);
                d.read_bps = reads.iter().find(|r| r.0 == inst).map(|r| r.1).unwrap_or(0.0);
                d.write_bps = writes.iter().find(|r| r.0 == inst).map(|r| r.1).unwrap_or(0.0);
                d.resp_ms = resp.iter().find(|r| r.0 == inst).map(|r| r.1 * 1000.0).unwrap_or(0.0);
            }
            g.disks.sort_by_key(|d| d.index);

            let tx = p.many("ntx");
            let bw = p.many("nbw");
            for (inst, rx) in p.many("nrx") {
                let low = inst.to_lowercase();
                if low.contains("isatap") || low.contains("teredo") || low.contains("loopback") || low.contains("6to4") {
                    continue;
                }
                let bandwidth = bw.iter().find(|b| b.0 == inst).map(|b| b.1).unwrap_or(0.0);
                let name = inst.replace('[', "(").replace(']', ")");
                let n = push_named(&mut g.nets, |n: &NetLive| n.name == name);
                n.name = name;
                n.rx_bps = rx;
                n.tx_bps = tx.iter().find(|t| t.0 == inst).map(|t| t.1).unwrap_or(0.0);
                n.bandwidth = bandwidth;
                n.rx.push((rx * 8.0) as f32);
                n.tx.push((n.tx_bps * 8.0) as f32);
            }
            // keep adapters that are connected or have traffic
            g.nets.retain(|n| n.bandwidth > 0.0 || n.rx.0.iter().any(|v| *v > 0.0));

            let mut luids: Vec<String> = per.keys().map(|k| k.0.clone()).collect();
            luids.extend(ded.iter().filter_map(|d| d.0.split("luid_").nth(1).map(|s| s.split("_phys").next().unwrap_or("").to_string())));
            luids.sort();
            luids.dedup();
            for l in luids.iter().filter(|l| !l.is_empty()) {
                let util = per.iter().filter(|(k, _)| &k.0 == l).map(|(_, v)| *v).fold(0.0f64, f64::max).clamp(0.0, 100.0);
                let du = ded.iter().filter(|d| d.0.contains(l.as_str())).map(|d| d.1).sum::<f64>() as u64;
                let su = sh.iter().filter(|d| d.0.contains(l.as_str())).map(|d| d.1).sum::<f64>() as u64;
                let gl = push_named(&mut g.gpus, |x: &GpuLive| &x.luid == l);
                gl.luid = l.clone();
                gl.util = util as f32;
                gl.hist.push(util as f32);
                gl.ded_used = du;
                gl.shared_used = su;
            }
        }
    }

    // -------------------------------------------------------------- inventory
    fn reg_str(k: &winreg::RegKey, v: &str) -> String {
        k.get_value::<String, _>(v).unwrap_or_default().trim().to_string()
    }

    struct Smbios {
        data: Vec<u8>,
    }

    struct SmStruct<'a> {
        t: u8,
        f: &'a [u8],
        strings: Vec<&'a [u8]>,
    }

    impl<'a> SmStruct<'a> {
        fn b(&self, o: usize) -> Option<u8> {
            self.f.get(o).copied()
        }
        fn w(&self, o: usize) -> Option<u16> {
            Some(u16::from_le_bytes([*self.f.get(o)?, *self.f.get(o + 1)?]))
        }
        fn d(&self, o: usize) -> Option<u32> {
            Some(u32::from_le_bytes(self.f.get(o..o + 4)?.try_into().ok()?))
        }
        fn s(&self, o: usize) -> String {
            let i = self.b(o).unwrap_or(0) as usize;
            if i == 0 || i > self.strings.len() {
                return String::new();
            }
            String::from_utf8_lossy(self.strings[i - 1]).trim().to_string()
        }
    }

    impl Smbios {
        fn read() -> Option<Smbios> {
            use windows_sys::Win32::System::SystemInformation::{GetSystemFirmwareTable, RSMB};
            let n = unsafe { GetSystemFirmwareTable(RSMB, 0, null_mut(), 0) };
            if n == 0 {
                return None;
            }
            let mut buf = vec![0u8; n as usize];
            let r = unsafe { GetSystemFirmwareTable(RSMB, 0, buf.as_mut_ptr() as _, n) };
            if r == 0 || buf.len() < 8 {
                return None;
            }
            let len = u32::from_le_bytes(buf[4..8].try_into().unwrap()) as usize;
            let data = buf[8..(8 + len).min(buf.len())].to_vec();
            Some(Smbios { data })
        }
        fn structs(&self) -> Vec<SmStruct<'_>> {
            let d = &self.data;
            let mut out = Vec::new();
            let mut i = 0usize;
            while i + 4 <= d.len() {
                let t = d[i];
                let l = d[i + 1] as usize;
                if l < 4 || i + l > d.len() {
                    break;
                }
                let f = &d[i..i + l];
                let mut j = i + l;
                let mut strings = Vec::new();
                let mut start = j;
                while j + 1 < d.len() {
                    if d[j] == 0 {
                        if j > start {
                            strings.push(&d[start..j]);
                        }
                        if d[j + 1] == 0 {
                            j += 2;
                            break;
                        }
                        start = j + 1;
                    }
                    j += 1;
                }
                out.push(SmStruct { t, f, strings });
                if t == 127 {
                    break;
                }
                i = j;
            }
            out
        }
    }

    fn mem_type(t: u8) -> &'static str {
        match t {
            0x12 => "DDR",
            0x13 => "DDR2",
            0x18 => "DDR3",
            0x1A => "DDR4",
            0x1B => "LPDDR",
            0x1C => "LPDDR2",
            0x1D => "LPDDR3",
            0x1E => "LPDDR4",
            0x22 => "DDR5",
            0x23 => "LPDDR5",
            _ => "",
        }
    }

    fn open_dev(path: &str, access: u32) -> Option<HANDLE> {
        let h = unsafe { CreateFileW(w(path).as_ptr(), access, FILE_SHARE_READ | FILE_SHARE_WRITE, null(), OPEN_EXISTING, 0, null_mut()) };
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            None
        } else {
            Some(h)
        }
    }

    fn ioctl(h: HANDLE, code: u32, input: &[u8], out: &mut [u8]) -> Option<usize> {
        let mut ret = 0u32;
        let ok = unsafe {
            DeviceIoControl(h, code, input.as_ptr() as _, input.len() as u32, out.as_mut_ptr() as _, out.len() as u32, &mut ret, null_mut())
        };
        if ok != 0 {
            Some(ret as usize)
        } else {
            None
        }
    }

    const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D1400;
    const IOCTL_STORAGE_PREDICT_FAILURE: u32 = 0x002D1100;
    const IOCTL_DISK_GET_DRIVE_GEOMETRY_EX: u32 = 0x000700A0;
    const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x00560000;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;

    fn query_prop(h: HANDLE, id: u32, out: &mut [u8]) -> Option<usize> {
        let mut q = [0u8; 12];
        q[0..4].copy_from_slice(&id.to_le_bytes());
        ioctl(h, IOCTL_STORAGE_QUERY_PROPERTY, &q, out)
    }

    fn cstr_at(buf: &[u8], off: u32) -> String {
        let o = off as usize;
        if o == 0 || o >= buf.len() {
            return String::new();
        }
        let end = buf[o..].iter().position(|&c| c == 0).map(|p| o + p).unwrap_or(buf.len());
        String::from_utf8_lossy(&buf[o..end]).trim().to_string()
    }

    fn nvme_health(h: HANDLE) -> Option<Health> {
        let mut buf = vec![0u8; 8 + 40 + 512];
        buf[0..4].copy_from_slice(&50u32.to_le_bytes()); // StorageDeviceProtocolSpecificProperty
        let ps = 8;
        let put = |b: &mut Vec<u8>, o: usize, v: u32| b[ps + o..ps + o + 4].copy_from_slice(&v.to_le_bytes());
        put(&mut buf, 0, 3); // ProtocolTypeNvme
        put(&mut buf, 4, 2); // NVMeDataTypeLogPage
        put(&mut buf, 8, 2); // NVME_LOG_PAGE_HEALTH_INFO
        put(&mut buf, 16, 40); // ProtocolDataOffset
        put(&mut buf, 20, 512); // ProtocolDataLength
        let input = buf.clone();
        ioctl(h, IOCTL_STORAGE_QUERY_PROPERTY, &input, &mut buf)?;
        let off = u32::from_le_bytes(buf[8 + 16..8 + 20].try_into().ok()?) as usize;
        let start = 8 + off;
        health_from_nvme(buf.get(start..start + 512)?)
    }

    fn smart_health(h: HANDLE, ssd: bool) -> Option<Health> {
        let mut out = vec![0u8; 4 + 512];
        ioctl(h, IOCTL_STORAGE_PREDICT_FAILURE, &[], &mut out)?;
        let predict = u32::from_le_bytes(out[0..4].try_into().ok()?) != 0;
        health_from_smart(&out[4..], predict, ssd)
    }

    fn disks() -> Vec<DiskSpec> {
        // drive letters per physical disk
        let mut letters: std::collections::HashMap<u32, Vec<String>> = std::collections::HashMap::new();
        let mask = unsafe { GetLogicalDrives() };
        for i in 0..26u32 {
            if mask & (1 << i) == 0 {
                continue;
            }
            let l = (b'A' + i as u8) as char;
            // only local disks: opening a mapped network drive can hang
            let t = unsafe { GetDriveTypeW(w(&format!("{l}:\\")).as_ptr()) };
            if t != 2 && t != 3 {
                continue;
            }
            if let Some(h) = open_dev(&format!("\\\\.\\{l}:"), 0) {
                let mut out = vec![0u8; 8 + 24 * 8];
                if ioctl(h, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, &[], &mut out).is_some() {
                    let n = u32::from_le_bytes(out[0..4].try_into().unwrap()).min(8) as usize;
                    for e in 0..n {
                        let o = 8 + e * 24;
                        let dn = u32::from_le_bytes(out[o..o + 4].try_into().unwrap());
                        letters.entry(dn).or_default().push(format!("{l}:"));
                    }
                }
                unsafe { CloseHandle(h) };
            }
        }
        let mut out = Vec::new();
        let mut misses = 0;
        for n in 0..32u32 {
            let path = format!("\\\\.\\PhysicalDrive{n}");
            let Some(h) = open_dev(&path, 0) else {
                misses += 1;
                if misses > 4 {
                    break;
                }
                continue;
            };
            misses = 0;
            let mut d = DiskSpec { index: n, ..Default::default() };
            let mut buf = vec![0u8; 1024];
            let mut bus = 0u32;
            if query_prop(h, 0, &mut buf).is_some() {
                let rd = |o: usize| u32::from_le_bytes(buf[o..o + 4].try_into().unwrap());
                let vendor = cstr_at(&buf, rd(12));
                let product = cstr_at(&buf, rd(16));
                d.model = if vendor.is_empty() || product.starts_with(&vendor) { product } else { format!("{vendor} {product}") };
                bus = rd(28);
                d.bus = match bus {
                    17 => "NVMe",
                    11 => "SATA",
                    7 => "USB",
                    3 => "ATA",
                    10 => "SAS",
                    8 => "RAID",
                    1 => "SCSI",
                    12 | 13 => "SD/MMC",
                    14 | 15 => "Virtual",
                    16 => "Storage Spaces",
                    _ => "",
                }
                .into();
            }
            let mut sp = vec![0u8; 16];
            let seek = if query_prop(h, 7, &mut sp).is_some() { Some(sp[8] != 0) } else { None };
            d.kind = match (bus, seek) {
                (17, _) => "SSD".into(),
                (_, Some(false)) => "SSD".into(),
                (_, Some(true)) => "HDD".into(),
                _ => String::new(),
            };
            let mut geo = vec![0u8; 256];
            if ioctl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, &[], &mut geo).is_some() {
                d.size = i64::from_le_bytes(geo[24..32].try_into().unwrap()).max(0) as u64;
            }
            let ssd = d.kind == "SSD";
            d.health = if bus == 17 { nvme_health(h) } else { None }.or_else(|| smart_health(h, ssd));
            unsafe { CloseHandle(h) };
            if d.health.is_none() {
                // Some drivers only answer with read/write access (needs administrator).
                if let Some(h2) = open_dev(&path, GENERIC_READ | GENERIC_WRITE) {
                    d.health = if bus == 17 { nvme_health(h2) } else { None }.or_else(|| smart_health(h2, ssd));
                    unsafe { CloseHandle(h2) };
                }
            }
            if let Some(l) = letters.get(&n) {
                d.letters = l.join(" ");
            }
            if d.size > 0 || !d.model.is_empty() {
                out.push(d);
            }
        }
        out
    }

    fn gpus() -> Vec<GpuSpec> {
        use windows::Win32::Graphics::Dxgi::{CreateDXGIFactory1, IDXGIFactory1};
        let mut out = Vec::new();
        // driver details from the display class registry key
        let mut drivers: Vec<(String, String, String, u64)> = Vec::new();
        let hk = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE);
        if let Ok(cls) = hk.open_subkey(r"SYSTEM\CurrentControlSet\Control\Class\{4d36e968-e325-11ce-bfc1-08002be10318}") {
            for k in cls.enum_keys().flatten() {
                if let Ok(sk) = cls.open_subkey(&k) {
                    let desc = reg_str(&sk, "DriverDesc");
                    if desc.is_empty() {
                        continue;
                    }
                    let mem = sk
                        .get_value::<u64, _>("HardwareInformation.qwMemorySize")
                        .or_else(|_| sk.get_value::<u32, _>("HardwareInformation.MemorySize").map(|v| v as u64))
                        .unwrap_or(0);
                    drivers.push((desc, reg_str(&sk, "DriverVersion"), reg_str(&sk, "DriverDate"), mem));
                }
            }
        }
        unsafe {
            if let Ok(f) = CreateDXGIFactory1::<IDXGIFactory1>() {
                let mut i = 0;
                while let Ok(a) = f.EnumAdapters1(i) {
                    i += 1;
                    let Ok(d) = a.GetDesc1() else { continue };
                    if d.Flags & 2 != 0 {
                        continue; // software adapter
                    }
                    let n = d.Description.iter().position(|&c| c == 0).unwrap_or(128);
                    let name = String::from_utf16_lossy(&d.Description[..n]).trim().to_string();
                    let drv = drivers.iter().find(|x| x.0.eq_ignore_ascii_case(&name));
                    let vendor = match d.VendorId {
                        0x10DE => "NVIDIA",
                        0x1002 | 0x1022 => "AMD",
                        0x8086 => "Intel",
                        0x5143 => "Qualcomm",
                        _ => "",
                    };
                    let mut dedicated = d.DedicatedVideoMemory as u64;
                    if let Some(x) = drv {
                        if x.3 > dedicated {
                            dedicated = x.3;
                        }
                    }
                    out.push(GpuSpec {
                        name,
                        vendor: vendor.into(),
                        dedicated,
                        shared: d.SharedSystemMemory as u64,
                        driver: drv.map(|x| x.1.clone()).unwrap_or_default(),
                        driver_date: drv.map(|x| x.2.clone()).unwrap_or_default(),
                        luid: format!("0x{:08X}_0x{:08X}", d.AdapterLuid.HighPart as u32, d.AdapterLuid.LowPart),
                    });
                }
            }
        }
        out
    }

    #[allow(non_upper_case_globals)]
    pub fn specs() -> Specs {
        use windows_sys::Win32::Graphics::Gdi::{EnumDisplaySettingsW, DEVMODEW, ENUM_CURRENT_SETTINGS};
        use windows_sys::Win32::System::SystemInformation::*;
        use windows_sys::Win32::System::Threading::{IsProcessorFeaturePresent, PF_VIRT_FIRMWARE_ENABLED};
        let mut s = Specs::default();
        let hk = winreg::RegKey::predef(winreg::enums::HKEY_LOCAL_MACHINE);
        if let Ok(k) = hk.open_subkey(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") {
            let build: u32 = reg_str(&k, "CurrentBuild").parse().unwrap_or(0);
            let mut name = reg_str(&k, "ProductName");
            if build >= 22000 {
                name = name.replace("Windows 10", "Windows 11");
            }
            s.os = name;
            s.os_version = reg_str(&k, "DisplayVersion");
            let ubr = k.get_value::<u32, _>("UBR").unwrap_or(0);
            s.os_build = if ubr > 0 { format!("{build}.{ubr}") } else { build.to_string() };
            s.installed = k.get_value::<u32, _>("InstallDate").unwrap_or(0) as i64;
        }
        if let Ok(k) = hk.open_subkey(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0") {
            s.cpu = reg_str(&k, "ProcessorNameString").split_whitespace().collect::<Vec<_>>().join(" ");
            s.cpu_mhz = k.get_value::<u32, _>("~MHz").unwrap_or(0);
        }
        s.computer = std::env::var("COMPUTERNAME").unwrap_or_default();
        s.user = std::env::var("USERNAME").unwrap_or_default();

        // processor topology
        unsafe {
            let mut len = 0u32;
            GetLogicalProcessorInformation(null_mut(), &mut len);
            let n = len as usize / std::mem::size_of::<SYSTEM_LOGICAL_PROCESSOR_INFORMATION>();
            let mut v = vec![SYSTEM_LOGICAL_PROCESSOR_INFORMATION::default(); n.max(1)];
            if GetLogicalProcessorInformation(v.as_mut_ptr(), &mut len) != 0 {
                for it in &v[..n] {
                    match it.Relationship {
                        RelationProcessorCore => {
                            s.cores += 1;
                            s.logical += it.ProcessorMask.count_ones();
                        }
                        RelationProcessorPackage => s.sockets += 1,
                        RelationCache => {
                            let c = it.Anonymous.Cache;
                            match c.Level {
                                1 => s.l1 += c.Size as u64,
                                2 => s.l2 += c.Size as u64,
                                3 => s.l3 += c.Size as u64,
                                _ => {}
                            }
                        }
                        _ => {}
                    }
                }
            }
            s.virt = Some(IsProcessorFeaturePresent(PF_VIRT_FIRMWARE_ENABLED) != 0);
            let mut ms = MEMORYSTATUSEX { dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32, ..Default::default() };
            GlobalMemoryStatusEx(&mut ms);
            s.ram_total = ms.ullTotalPhys;
        }

        // SMBIOS: maker, board, BIOS, memory modules
        if let Some(sm) = Smbios::read() {
            for st in sm.structs() {
                match st.t {
                    0 => s.bios = [st.s(0x04), st.s(0x05), st.s(0x08)].iter().filter(|x| !x.is_empty()).cloned().collect::<Vec<_>>().join(" · "),
                    1 => {
                        s.maker = st.s(0x04);
                        s.model = st.s(0x05);
                    }
                    2 => s.board = [st.s(0x04), st.s(0x05)].iter().filter(|x| !x.is_empty()).cloned().collect::<Vec<_>>().join(" "),
                    // physical memory array used as system memory
                    16 if st.b(0x05) == Some(0x03) => s.slots += st.w(0x0D).unwrap_or(0) as u32,
                    17 => {
                        let raw = st.w(0x0C).unwrap_or(0);
                        let size: u64 = if raw == 0 || raw == 0xFFFF {
                            0
                        } else if raw == 0x7FFF {
                            st.d(0x1C).unwrap_or(0) as u64 * 1024 * 1024
                        } else if raw & 0x8000 != 0 {
                            (raw & 0x7FFF) as u64 * 1024
                        } else {
                            raw as u64 * 1024 * 1024
                        };
                        if size == 0 {
                            continue;
                        }
                        let speed = st.w(0x20).filter(|v| *v > 0 && *v != 0xFFFF).or(st.w(0x15)).unwrap_or(0) as u32;
                        let form = match st.b(0x0E).unwrap_or(0) {
                            0x09 => "DIMM",
                            0x0D => "SODIMM",
                            0x0B => "Row of chips",
                            _ => "",
                        };
                        let kind = mem_type(st.b(0x12).unwrap_or(0)).to_string();
                        if s.ram_form.is_empty() {
                            s.ram_form = form.into();
                        }
                        if s.ram_kind.is_empty() {
                            s.ram_kind = kind.clone();
                        }
                        s.ram_speed = s.ram_speed.max(speed);
                        s.ram_installed += size;
                        s.modules.push(RamModule { slot: st.s(0x10), size, speed, maker: st.s(0x17), part: st.s(0x1A), kind });
                    }
                    _ => {}
                }
            }
        }
        if s.maker.eq_ignore_ascii_case("System manufacturer") || s.maker.eq_ignore_ascii_case("To be filled by O.E.M.") {
            s.maker.clear();
        }
        s.gpus = gpus();
        unsafe {
            let mut dm: DEVMODEW = std::mem::zeroed();
            dm.dmSize = std::mem::size_of::<DEVMODEW>() as u16;
            if EnumDisplaySettingsW(null(), ENUM_CURRENT_SETTINGS, &mut dm) != 0 {
                s.display = format!("{} × {} · {} Hz", dm.dmPelsWidth, dm.dmPelsHeight, dm.dmDisplayFrequency);
            }
        }
        s.disks = disks();
        s
    }
}

// ================================================================== other OS (testing)
#[cfg(target_os = "macos")]
#[path = "sysmon_mac.rs"]
mod imp;

// Linux: /proc and /sys
#[cfg(all(not(windows), not(target_os = "macos")))]
mod imp {
    use super::*;
    use std::fs;

    fn fake() -> bool {
        std::env::var_os("RATTIB_FAKE_HW").is_some()
    }

    fn cpu_times() -> (u64, u64) {
        let s = fs::read_to_string("/proc/stat").unwrap_or_default();
        let v: Vec<u64> = s.lines().next().unwrap_or("").split_whitespace().skip(1).filter_map(|x| x.parse().ok()).collect();
        let idle = v.get(3).copied().unwrap_or(0) + v.get(4).copied().unwrap_or(0);
        (v.iter().sum(), idle)
    }

    fn meminfo(key: &str) -> u64 {
        let s = fs::read_to_string("/proc/meminfo").unwrap_or_default();
        s.lines()
            .find(|l| l.starts_with(key))
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|v| v.parse::<u64>().ok())
            .unwrap_or(0)
            * 1024
    }

    pub fn sample_loop(m: Shared) {
        let mut prev = cpu_times();
        let mut prev_disk: std::collections::HashMap<String, (u64, u64, u64)> = Default::default();
        let mut prev_net: std::collections::HashMap<String, (u64, u64)> = Default::default();
        let mut tick = 0f32;
        // test mode: pre-fill a minute of synthetic history
        let warm = if fake() { HIST as f32 } else { 0.0 };
        loop {
            if tick >= warm {
                std::thread::sleep(std::time::Duration::from_millis(1000));
            }
            tick += 1.0;
            let now = cpu_times();
            let (dt, di) = (now.0.saturating_sub(prev.0).max(1), now.1.saturating_sub(prev.1));
            prev = now;
            let mut g = m.lock().unwrap();
            g.samples += 1;
            g.cpu.push((100.0 * (1.0 - di as f64 / dt as f64)).clamp(0.0, 100.0) as f32);
            g.procs = fs::read_dir("/proc").map(|r| r.flatten().filter(|e| e.file_name().to_string_lossy().chars().all(|c| c.is_ascii_digit())).count() as u32).unwrap_or(0);
            g.uptime_s = fs::read_to_string("/proc/uptime").ok().and_then(|s| s.split('.').next().and_then(|x| x.parse().ok())).unwrap_or(0);
            g.mem_total = meminfo("MemTotal:");
            g.mem_avail = meminfo("MemAvailable:");
            g.cached = meminfo("Cached:");
            g.commit = meminfo("Committed_AS:");
            g.commit_limit = meminfo("CommitLimit:");
            g.nonpaged = meminfo("SUnreclaim:");
            g.paged = meminfo("SReclaimable:");
            if fake() {
                g.mem_total = 16_861_000_000;
                g.mem_avail = 6_300_000_000 + (300_000_000.0 * (tick / 7.0).sin()) as u64;
                g.cached = 4_900_000_000;
                g.commit = 15_200_000_000;
                g.commit_limit = 24_700_000_000;
                g.paged = 812_000_000;
                g.nonpaged = 640_000_000;
                g.threads = 3_412;
                g.handles = 141_870;
                g.procs = 268;
                g.cpu_mhz = 3_120.0;
                g.uptime_s = 2 * 86400 + 4 * 3600 + 31 * 60 + tick as u64;
                let v = 14.0 + 9.0 * (tick / 5.0).sin() + 6.0 * (tick / 1.7).cos().abs();
                g.cpu.0.pop_back();
                g.cpu.push(v);
            }
            let used = g.mem_total.saturating_sub(g.mem_avail);
            let pct = (used as f64 / g.mem_total.max(1) as f64 * 100.0) as f32;
            g.mem.push(pct);
            let ds = fs::read_to_string("/proc/diskstats").unwrap_or_default();
            let mut idx = 0u32;
            for l in ds.lines() {
                let f: Vec<&str> = l.split_whitespace().collect();
                if f.len() < 14 {
                    continue;
                }
                let name = f[2];
                let whole = (name.starts_with("sd") || name.starts_with("vd") || name.starts_with("xvd")) && !name.chars().last().unwrap().is_ascii_digit()
                    || (name.starts_with("nvme") && !name.contains('p'));
                if !whole {
                    continue;
                }
                let rs: u64 = f[5].parse().unwrap_or(0);
                let ws: u64 = f[9].parse().unwrap_or(0);
                let io: u64 = f[12].parse().unwrap_or(0);
                let p = prev_disk.insert(name.to_string(), (rs, ws, io)).unwrap_or((rs, ws, io));
                let d = push_named(&mut g.disks, |d: &DiskLive| d.label == name);
                d.index = idx;
                d.label = name.to_string();
                d.read_bps = (rs - p.0) as f64 * 512.0;
                d.write_bps = (ws - p.1) as f64 * 512.0;
                d.active = ((io - p.2) as f32 / 10.0).clamp(0.0, 100.0);
                if fake() {
                    d.active = (20.0 + 15.0 * (tick / 4.0).sin()).max(0.0);
                }
                d.hist.push(d.active);
                idx += 1;
            }
            let nd = fs::read_to_string("/proc/net/dev").unwrap_or_default();
            for l in nd.lines().skip(2) {
                let (name, rest) = match l.split_once(':') {
                    Some(x) => x,
                    None => continue,
                };
                let name = name.trim();
                if name == "lo" {
                    continue;
                }
                let f: Vec<u64> = rest.split_whitespace().filter_map(|x| x.parse().ok()).collect();
                let (rx, tx) = (f.first().copied().unwrap_or(0), f.get(8).copied().unwrap_or(0));
                let p = prev_net.insert(name.to_string(), (rx, tx)).unwrap_or((rx, tx));
                let name = if fake() { "Intel(R) Wi-Fi 6 AX201 160MHz" } else { name };
                let n = push_named(&mut g.nets, |n: &NetLive| n.name == name);
                n.name = name.to_string();
                n.rx_bps = (rx - p.0) as f64;
                n.tx_bps = (tx - p.1) as f64;
                if fake() {
                    n.rx_bps = 120_000.0 + 90_000.0 * (tick / 3.0).sin().abs() as f64;
                    n.tx_bps = 20_000.0 + 15_000.0 * (tick / 5.0).cos().abs() as f64;
                }
                n.bandwidth = 1e9;
                n.rx.push((n.rx_bps * 8.0) as f32);
                n.tx.push((n.tx_bps * 8.0) as f32);
            }
            if fake() {
                g.disks.truncate(1);
                if let Some(d) = g.disks.first_mut() {
                    d.read_bps = 2_400_000.0 * (tick / 3.0).sin().abs() as f64;
                    d.write_bps = 640_000.0 * (tick / 4.0).cos().abs() as f64;
                    d.resp_ms = 0.6;
                }
                g.nets.truncate(1);
                if let Some(n) = g.nets.first_mut() {
                    n.bandwidth = 866_700_000.0;
                }
                for (i, l) in ["0x00000000_0x0000A1B2", "0x00000000_0x0000C3D4"].iter().enumerate() {
                    let gl = push_named(&mut g.gpus, |x: &GpuLive| x.luid == *l);
                    gl.luid = l.to_string();
                    gl.util = if i == 0 { 7.0 + 5.0 * (tick / 2.0).sin().abs() } else { 1.0 + 30.0 * ((tick / 6.0).sin().max(0.0)) };
                    gl.hist.push(gl.util);
                    gl.ded_used = if i == 0 { 0 } else { 1_400_000_000 };
                    gl.shared_used = 600_000_000;
                }
            }
        }
    }

    pub fn specs() -> Specs {
        let cpuinfo = fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
        let field = |k: &str| cpuinfo.lines().find(|l| l.starts_with(k)).and_then(|l| l.split_once(':')).map(|x| x.1.trim().to_string()).unwrap_or_default();
        let os = fs::read_to_string("/etc/os-release")
            .ok()
            .and_then(|s| s.lines().find(|l| l.starts_with("PRETTY_NAME=")).map(|l| l[12..].trim_matches('"').to_string()))
            .unwrap_or_else(|| "Linux".into());
        let logical = std::thread::available_parallelism().map(|n| n.get() as u32).unwrap_or(1);
        let mut s = Specs {
            os,
            os_version: fs::read_to_string("/proc/sys/kernel/osrelease").unwrap_or_default().trim().to_string(),
            computer: fs::read_to_string("/etc/hostname").unwrap_or_default().trim().to_string(),
            user: std::env::var("USER").unwrap_or_default(),
            cpu: field("model name"),
            cpu_mhz: field("cpu MHz").split('.').next().and_then(|x| x.parse().ok()).unwrap_or(0),
            sockets: 1,
            cores: field("cpu cores").parse().unwrap_or(logical),
            logical,
            ram_total: meminfo("MemTotal:"),
            ..Default::default()
        };
        s.ram_installed = s.ram_total;
        for e in fs::read_dir("/sys/block").into_iter().flatten().flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            if n.starts_with("loop") || n.starts_with("ram") {
                continue;
            }
            let size = fs::read_to_string(e.path().join("size")).ok().and_then(|x| x.trim().parse::<u64>().ok()).unwrap_or(0) * 512;
            let model = fs::read_to_string(e.path().join("device/model")).unwrap_or_else(|_| n.clone()).trim().to_string();
            let rot = fs::read_to_string(e.path().join("queue/rotational")).map(|x| x.trim() == "1").unwrap_or(false);
            s.disks.push(DiskSpec { index: s.disks.len() as u32, model, bus: String::new(), kind: if rot { "HDD".into() } else { "SSD".into() }, size, letters: "/".into(), health: None });
        }
        if fake() {
            s.os = "Windows 11 Pro".into();
            s.os_version = "24H2".into();
            s.os_build = "26100.2314".into();
            s.installed = 1_735_000_000;
            s.computer = "DESKTOP-RATTIB".into();
            s.maker = "ASUSTeK COMPUTER INC.".into();
            s.model = "TUF Gaming F15 FX507ZC".into();
            s.board = "ASUSTeK FX507ZC".into();
            s.bios = "American Megatrends · FX507ZC.316 · 05/12/2023".into();
            s.cpu = "12th Gen Intel(R) Core(TM) i5-12500H".into();
            s.cpu_mhz = 2500;
            s.cores = 12;
            s.logical = 16;
            s.l1 = 1_114_112;
            s.l2 = 9_961_472;
            s.l3 = 18_874_368;
            s.virt = Some(true);
            s.ram_total = 16_861_000_000;
            s.ram_installed = 17_179_869_184;
            s.ram_speed = 3200;
            s.ram_kind = "DDR4".into();
            s.ram_form = "SODIMM".into();
            s.slots = 2;
            s.modules = vec![
                RamModule { slot: "DIMM A".into(), size: 8 << 30, speed: 3200, maker: "Samsung".into(), part: "M471A1K43EB1-CWE".into(), kind: "DDR4".into() },
                RamModule { slot: "DIMM B".into(), size: 8 << 30, speed: 3200, maker: "Samsung".into(), part: "M471A1K43EB1-CWE".into(), kind: "DDR4".into() },
            ];
            s.gpus = vec![
                GpuSpec { name: "Intel(R) UHD Graphics".into(), vendor: "Intel".into(), dedicated: 128 << 20, shared: 8_400_000_000, driver: "31.0.101.4502".into(), driver_date: "6-14-2023".into(), luid: "0x00000000_0x0000A1B2".into() },
                GpuSpec { name: "NVIDIA GeForce RTX 3050 Laptop GPU".into(), vendor: "NVIDIA".into(), dedicated: 4 << 30, shared: 8_400_000_000, driver: "32.0.15.6094".into(), driver_date: "8-14-2024".into(), luid: "0x00000000_0x0000C3D4".into() },
            ];
            s.display = "1920 × 1080 · 144 Hz".into();
            s.disks = vec![DiskSpec {
                index: 0,
                model: "WD PC SN560 SDDPNQE-512G-1002".into(),
                bus: "NVMe".into(),
                kind: "SSD".into(),
                size: 512_110_190_592,
                letters: "C:".into(),
                health: health_from_nvme(&{
                    let mut d = vec![0u8; 512];
                    d[1..3].copy_from_slice(&(273u16 + 41).to_le_bytes());
                    d[3] = 100;
                    d[4] = 10;
                    d[5] = 8;
                    d[48..56].copy_from_slice(&(38_000_000u64).to_le_bytes());
                    d[32..40].copy_from_slice(&(52_000_000u64).to_le_bytes());
                    d[128..136].copy_from_slice(&(3_210u64).to_le_bytes());
                    d[144..152].copy_from_slice(&(41u64).to_le_bytes());
                    d
                }),
            }];
        }
        s
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nvme_and_smart() {
        let mut d = vec![0u8; 512];
        d[1..3].copy_from_slice(&(273u16 + 40).to_le_bytes());
        d[3] = 100;
        d[4] = 10;
        d[5] = 12;
        d[128..136].copy_from_slice(&1000u64.to_le_bytes());
        let h = health_from_nvme(&d).unwrap();
        assert_eq!(h.pct, 88);
        assert_eq!(h.status, "good");
        assert_eq!(h.temp_c, Some(40));
        assert_eq!(h.hours, Some(1000));
        // SMART: HDD with 8 reallocated sectors
        let mut v = vec![0u8; 512];
        let put = |v: &mut Vec<u8>, i: usize, id: u8, cur: u8, raw: u64| {
            let o = 2 + i * 12;
            v[o] = id;
            v[o + 3] = cur;
            v[o + 5..o + 11].copy_from_slice(&raw.to_le_bytes()[..6]);
        };
        put(&mut v, 0, 5, 100, 8);
        put(&mut v, 1, 9, 90, 12345);
        put(&mut v, 2, 194, 100, 38);
        let h = health_from_smart(&v, false, false).unwrap();
        assert_eq!(h.pct, 92);
        assert_eq!(h.status, "warn");
        assert_eq!(h.hours, Some(12345));
        assert_eq!(h.temp_c, Some(38));
        // SATA SSD reporting 97% life left in attribute 231
        let mut v = vec![0u8; 512];
        put(&mut v, 0, 231, 97, 0);
        assert_eq!(health_from_smart(&v, false, true).unwrap().pct, 97);
    }
}
