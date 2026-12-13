//! macOS performance readings, through the `sysinfo` crate (CPU, memory,
//! volumes, network) plus `sysctl`/`system_profiler` for the model and the
//! graphics card. Disk health and per-GPU load aren't available this way.
//!
//! NOTE: type-checked but not run on a Mac from here.

use super::*;
use sysinfo::{Disks, Networks, ProcessesToUpdate, System};

fn cmd(program: &str, args: &[&str]) -> String {
    std::process::Command::new(program)
        .args(args)
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .unwrap_or_default()
}

/// The volumes a person thinks of as "disks": the startup disk and what is under /Volumes.
fn shown(mount: &std::path::Path) -> bool {
    mount == std::path::Path::new("/") || mount.starts_with("/Volumes")
}

fn find<T>(v: &mut Vec<T>, hit: impl Fn(&T) -> bool, make: impl FnOnce() -> T) -> &mut T {
    match v.iter().position(|x| hit(x)) {
        Some(i) => &mut v[i],
        None => {
            v.push(make());
            v.last_mut().unwrap()
        }
    }
}

pub fn sample_loop(m: Shared) {
    let mut sys = System::new();
    let mut disks = Disks::new_with_refreshed_list();
    let mut nets = Networks::new_with_refreshed_list();
    sys.refresh_cpu_usage();
    let mut tick = 0u64;
    loop {
        std::thread::sleep(std::time::Duration::from_millis(1000));
        tick += 1;
        if !wanted() {
            continue;
        }
        sys.refresh_cpu_usage();
        sys.refresh_memory();
        if tick % 3 == 1 {
            sys.refresh_processes(ProcessesToUpdate::All, true);
        }
        disks.refresh(true);
        nets.refresh(true);

        let mut g = m.lock().unwrap();
        g.samples += 1;
        g.cpu.push(sys.global_cpu_usage().clamp(0.0, 100.0));
        g.cpu_mhz = sys.cpus().first().map(|c| c.frequency() as f64).unwrap_or(0.0);
        g.procs = sys.processes().len() as u32;
        g.uptime_s = System::uptime();
        g.mem_total = sys.total_memory();
        g.mem_avail = sys.available_memory();
        g.cached = sys.total_memory().saturating_sub(sys.used_memory()).saturating_sub(sys.free_memory());
        g.commit = sys.used_memory() + sys.used_swap();
        g.commit_limit = sys.total_memory() + sys.total_swap();
        let used = g.mem_total.saturating_sub(g.mem_avail);
        let pct = (used as f64 / g.mem_total.max(1) as f64 * 100.0) as f32;
        g.mem.push(pct);

        let mut i = 0u32;
        for d in disks.list() {
            if !shown(d.mount_point()) {
                continue;
            }
            let label = if d.mount_point() == std::path::Path::new("/") { "Macintosh HD".to_string() } else { d.name().to_string_lossy().into_owned() };
            let u = d.usage();
            let index = i;
            let dl = find(&mut g.disks, |x: &DiskLive| x.index == index, || DiskLive { index, ..Default::default() });
            dl.label = label;
            dl.read_bps = u.read_bytes as f64;
            dl.write_bps = u.written_bytes as f64;
            // there is no "busy time" here: show throughput, 200 MB/s = full
            dl.active = (((u.read_bytes + u.written_bytes) as f64 / 2e8) * 100.0).min(100.0) as f32;
            let a = dl.active;
            dl.hist.push(a);
            i += 1;
        }
        g.disks.truncate(i.max(1) as usize);

        for (name, data) in nets.iter() {
            // skip the loopback and the tunnels that never carry traffic
            if name.starts_with("lo") || (data.total_received() == 0 && data.total_transmitted() == 0) {
                continue;
            }
            let n = find(&mut g.nets, |x: &NetLive| x.name == *name, || NetLive { name: name.clone(), ..Default::default() });
            n.rx_bps = data.received() as f64 * 8.0;
            n.tx_bps = data.transmitted() as f64 * 8.0;
            let (rx, tx) = (n.rx_bps as f32, n.tx_bps as f32);
            n.rx.push(rx);
            n.tx.push(tx);
        }
    }
}

pub fn specs() -> Specs {
    let mut sys = System::new();
    sys.refresh_cpu_all();
    sys.refresh_memory();
    let mut s = Specs {
        os: System::name().unwrap_or_else(|| "macOS".into()),
        os_version: System::os_version().unwrap_or_default(),
        os_build: System::kernel_version().unwrap_or_default(),
        computer: System::host_name().unwrap_or_default(),
        user: std::env::var("USER").unwrap_or_default(),
        maker: "Apple".into(),
        model: cmd("sysctl", &["-n", "hw.model"]),
        cpu: sys.cpus().first().map(|c| c.brand().trim().to_string()).unwrap_or_default(),
        cpu_mhz: sys.cpus().first().map(|c| c.frequency() as u32).unwrap_or(0),
        sockets: 1,
        cores: System::physical_core_count().unwrap_or(0) as u32,
        logical: sys.cpus().len() as u32,
        ram_total: sys.total_memory(),
        ram_installed: sys.total_memory(),
        ..Default::default()
    };
    // graphics: "Chipset Model: Apple M2", "VRAM (Total): 8 GB"
    let gfx = cmd("system_profiler", &["SPDisplaysDataType"]);
    let mut cur: Option<GpuSpec> = None;
    for l in gfx.lines() {
        let l = l.trim();
        if let Some(v) = l.strip_prefix("Chipset Model:") {
            if let Some(g) = cur.take() {
                s.gpus.push(g);
            }
            cur = Some(GpuSpec { name: v.trim().to_string(), luid: format!("gpu{}", s.gpus.len()), ..Default::default() });
        } else if let Some(g) = cur.as_mut() {
            if let Some(v) = l.strip_prefix("Vendor:") {
                g.vendor = v.split('(').next().unwrap_or("").trim().to_string();
            } else if let Some(v) = l.strip_prefix("VRAM (Total):").or_else(|| l.strip_prefix("VRAM (Dynamic, Max):")) {
                let mut it = v.split_whitespace();
                let n: f64 = it.next().and_then(|x| x.parse().ok()).unwrap_or(0.0);
                let mul = if it.next().is_some_and(|u| u.eq_ignore_ascii_case("GB")) { 1u64 << 30 } else { 1 << 20 };
                g.dedicated = (n * mul as f64) as u64;
            } else if l.starts_with("Resolution:") && s.display.is_empty() {
                s.display = l.trim_start_matches("Resolution:").trim().to_string();
            }
        }
    }
    s.gpus.extend(cur);
    let disks = Disks::new_with_refreshed_list();
    for d in disks.list() {
        if !shown(d.mount_point()) {
            continue;
        }
        s.disks.push(DiskSpec {
            index: s.disks.len() as u32,
            model: if d.mount_point() == std::path::Path::new("/") { "Macintosh HD".to_string() } else { d.name().to_string_lossy().into_owned() },
            bus: d.file_system().to_string_lossy().into_owned(),
            kind: match d.kind() {
                sysinfo::DiskKind::SSD => "SSD".into(),
                sysinfo::DiskKind::HDD => "HDD".into(),
                _ => String::new(),
            },
            size: d.total_space(),
            letters: d.mount_point().to_string_lossy().into_owned(),
            health: None,
        });
    }
    s
}
