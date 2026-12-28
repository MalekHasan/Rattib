//! Checks against real file systems. `tools/recover_check.sh` (Linux) and
//! `tools/recover_check.ps1` (Windows) make a drive for the occasion, fill it with the
//! files of `live_samples`, delete them, and then `live_recover` has to bring them back.
//! Run on their own they do nothing.

use super::places::{self, Place};
use super::{carve, save, start, Chance, Shared};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

fn var(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|v| !v.is_empty())
}

/// A photo with enough detail to be a few hundred KB.
fn photo(seed: u32) -> Vec<u8> {
    let (w, h) = (1200usize, 900usize);
    let mut x = seed;
    let rgb: Vec<u8> = (0..w * h * 3)
        .map(|i| {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            ((i / 3 % w) as u32 / 8 + (x >> 27)) as u8
        })
        .collect();
    let mut out = Vec::new();
    jpeg_encoder::Encoder::new(&mut out, 90).encode(&rgb, w as u16, h as u16, jpeg_encoder::ColorType::Rgb).unwrap();
    out
}

/// Every file below a folder.
fn files(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    for e in fs::read_dir(dir).unwrap().flatten() {
        if e.path().is_dir() {
            out.extend(files(&e.path()));
        } else {
            out.push(e.path());
        }
    }
    out
}

/// Writes the files to work with into the folder RATTIB_SAMPLES.
#[test]
#[ignore]
fn live_samples() {
    let Some(dir) = var("RATTIB_SAMPLES").map(PathBuf::from) else { return };
    let me = dir.join("Users").join("me");
    for d in ["Pictures/عرس أحمد", "Documents", "Videos"] {
        fs::create_dir_all(me.join(d)).unwrap();
    }
    for (name, data) in [
        ("Pictures/beach.jpg", photo(1)),
        ("Pictures/عرس أحمد/صورة العرس الجماعية قدام البيت.jpg", photo(2)),
        ("Pictures/drawing.png", carve::sample::png()),
        ("Documents/notes.txt", b"small enough to live inside its entry\n".to_vec()),
        ("Documents/plan.pdf", carve::sample::pdf(true)),
        ("Documents/Report 2026 (final).docx", carve::sample::zip(&["[Content_Types].xml", "_rels/.rels", "word/document.xml"])),
        ("Videos/clip.mp4", carve::sample::mp4(b"isom", b"vide")),
    ] {
        fs::write(me.join(name), data).unwrap();
    }
}

/// Searches RATTIB_LOOK (an image file, or a place such as `vol:R`) and wants every file of
/// the folder RATTIB_WANT back, byte for byte: with its name and folder, or with
/// RATTIB_NAMES=0 only what is in it. RATTIB_DEEP=1 searches the free space too.
#[test]
#[ignore]
fn live_recover() {
    let (Some(look), Some(want)) = (var("RATTIB_LOOK"), var("RATTIB_WANT").map(PathBuf::from)) else { return };
    let (names, deep) = (var("RATTIB_NAMES").as_deref() != Some("0"), var("RATTIB_DEEP").as_deref() == Some("1"));
    let place = if Path::new(&look).is_file() {
        Place::image(Path::new(&look))
    } else {
        let all = places::list();
        let ids: Vec<String> = all.iter().map(|p| p.id.clone()).collect();
        all.into_iter().find(|p| p.id == look).unwrap_or_else(|| panic!("{look} is not there, only {ids:?}"))
    };
    let st = Shared::default();
    let t0 = Instant::now();
    start(&st, vec![place], deep).unwrap();
    let wait = |done: &dyn Fn() -> bool| {
        while !done() {
            assert!(t0.elapsed() < Duration::from_secs(600), "this takes too long");
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    wait(&|| !st.lock().unwrap().running);

    // everything that is not lost, as the window would save it
    let ids: Vec<u32> = {
        let g = st.lock().unwrap();
        assert!(g.failed.is_empty(), "{:?}", g.failed);
        println!("{} files found in {:.1} s, {} bytes could not be read", g.found.len(), g.took.as_secs_f32(), g.ctl.bad.load(super::Relaxed));
        (0..g.found.len() as u32).filter(|i| !g.found[*i as usize].dup && g.found[*i as usize].chance != Chance::Gone).collect()
    };
    let out = std::env::temp_dir().join(format!("rattib_live_{}", std::process::id()));
    let _ = fs::remove_dir_all(&out);
    let gen = st.lock().unwrap().gen;
    save::start(&st, gen, ids, out.clone(), true).unwrap();
    wait(&|| st.lock().unwrap().saved.is_some());
    let r = st.lock().unwrap().saved.clone().unwrap();
    println!("saved {} files ({} bytes), {} damaged, {} empty", r.saved, r.bytes, r.partly, r.empty);
    assert!(r.failed.is_empty(), "{:?}", r.failed);

    // (the first folder is named after the drive)
    let saved: Vec<(PathBuf, PathBuf)> = files(&out).into_iter().map(|p| (p.strip_prefix(&out).unwrap().components().skip(1).collect(), p)).collect();
    let mut missing = 0;
    for f in files(&want) {
        let data = fs::read(&f).unwrap();
        let rel = f.strip_prefix(&want).unwrap();
        if !names && carve::spot(&data).is_none() {
            continue;
        }
        let back = saved.iter().any(|(was, now)| (!names || was == rel) && fs::metadata(now).unwrap().len() == data.len() as u64 && fs::read(now).unwrap() == data);
        println!("{} {}", if back { "back:   " } else { "MISSING:" }, rel.display());
        missing += !back as u32;
    }
    if missing > 0 {
        for (was, now) in saved.iter().take(60) {
            println!("  saved {} ({} bytes)", was.display(), fs::metadata(now).unwrap().len());
        }
    }
    let _ = fs::remove_dir_all(&out);
    assert_eq!(missing, 0, "files that did not come back");
}
