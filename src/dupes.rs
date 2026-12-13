//! Duplicate finder: size -> first 64 KiB hash -> full hash.

use rayon::prelude::*;
use std::collections::HashMap;
use std::fs::File;
use std::io::Read;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::Mutex;
use xxhash_rust::xxh3::Xxh3;

const HEAD: u64 = 64 * 1024;

#[derive(Default)]
pub struct Ctl {
    pub cancel: AtomicBool,
    pub done: AtomicU64,
    pub total: AtomicU64,
    pub phase: Mutex<&'static str>,
}

#[derive(Default)]
pub struct State {
    pub running: bool,
    pub gen: u64,
    pub min_size: u64,
    pub groups: Vec<(u64, Vec<u32>)>,
    pub finished_at: i64,
    pub error: Option<String>,
}

fn hash_file(p: &PathBuf, limit: Option<u64>, ctl: &Ctl) -> Option<u128> {
    let mut f = File::open(p).ok()?;
    let mut h = Xxh3::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut left = limit.unwrap_or(u64::MAX);
    while left > 0 {
        if ctl.cancel.load(Relaxed) {
            return None;
        }
        let want = (buf.len() as u64).min(left) as usize;
        let n = f.read(&mut buf[..want]).ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
        ctl.done.fetch_add(n as u64, Relaxed);
        left -= n as u64;
    }
    Some(h.digest128())
}

/// `cands`: (file id, path, size). Returns groups of identical files, biggest waste first.
pub fn find(cands: Vec<(u32, PathBuf, u64)>, ctl: &Ctl) -> Vec<(u64, Vec<u32>)> {
    let pool = rayon::ThreadPoolBuilder::new().num_threads(4).build().expect("pool");
    pool.install(|| {
        // 1. same size
        let mut by_size: HashMap<u64, Vec<usize>> = HashMap::new();
        for (i, c) in cands.iter().enumerate() {
            by_size.entry(c.2).or_default().push(i);
        }
        let stage1: Vec<usize> = by_size.into_values().filter(|v| v.len() > 1).flatten().collect();

        // 2. same first 64 KiB
        *ctl.phase.lock().unwrap() = "head";
        ctl.done.store(0, Relaxed);
        ctl.total.store(stage1.iter().map(|&i| cands[i].2.min(HEAD)).sum(), Relaxed);
        let heads: Vec<(usize, Option<u128>)> =
            stage1.par_iter().map(|&i| (i, hash_file(&cands[i].1, Some(HEAD), ctl))).collect();
        if ctl.cancel.load(Relaxed) {
            return vec![];
        }
        let mut by_head: HashMap<(u64, u128), Vec<usize>> = HashMap::new();
        for (i, h) in heads {
            if let Some(h) = h {
                by_head.entry((cands[i].2, h)).or_default().push(i);
            }
        }
        let groups2: Vec<Vec<usize>> = by_head.into_values().filter(|v| v.len() > 1).collect();

        // 3. full content (only needed for files bigger than the head)
        *ctl.phase.lock().unwrap() = "full";
        ctl.done.store(0, Relaxed);
        ctl.total.store(
            groups2.iter().flatten().filter(|&&i| cands[i].2 > HEAD).map(|&i| cands[i].2).sum(),
            Relaxed,
        );
        let mut result: Vec<(u64, Vec<u32>)> = Vec::new();
        let full: Vec<Vec<Vec<usize>>> = groups2
            .par_iter()
            .map(|g| {
                if cands[g[0]].2 <= HEAD {
                    return vec![g.clone()];
                }
                let hs: Vec<(usize, Option<u128>)> = g.par_iter().map(|&i| (i, hash_file(&cands[i].1, None, ctl))).collect();
                let mut m: HashMap<u128, Vec<usize>> = HashMap::new();
                for (i, h) in hs {
                    if let Some(h) = h {
                        m.entry(h).or_default().push(i);
                    }
                }
                m.into_values().filter(|v| v.len() > 1).collect()
            })
            .collect();
        if ctl.cancel.load(Relaxed) {
            return vec![];
        }
        for gs in full {
            for g in gs {
                let size = cands[g[0]].2;
                result.push((size, g.into_iter().map(|i| cands[i].0).collect()));
            }
        }
        result.sort_by(|a, b| (b.0 * (b.1.len() as u64 - 1)).cmp(&(a.0 * (a.1.len() as u64 - 1))));
        *ctl.phase.lock().unwrap() = "done";
        result
    })
}
