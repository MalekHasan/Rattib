//! Reading a drive itself, below its files: whole disks, partitions and disk images.
//!
//! Everything here opens for reading only. Nothing in `recover` ever writes to
//! the drive that is being searched: a single write could land on what the
//! person wants back.

use std::fs::File;
use std::path::Path;
use std::sync::Arc;

/// Something that can be read at any position.
pub trait Disk: Send + Sync {
    fn len(&self) -> u64;

    /// Fill `buf` from `pos`. What lies beyond the end or cannot be read comes back as
    /// zeros; the result is how many bytes of the disk could not be read.
    fn read(&self, pos: u64, buf: &mut [u8]) -> u64;

    /// The same, going in small steps around what is damaged: slow on a failing drive,
    /// but it brings back everything that can still be read.
    fn read_careful(&self, pos: u64, buf: &mut [u8]) -> u64 {
        if self.read(pos, buf) == 0 {
            return 0;
        }
        let mut bad = 0;
        for (i, piece) in buf.chunks_mut(STEP).enumerate() {
            bad += self.read(pos + (i * STEP) as u64, piece);
        }
        bad
    }

    /// `n` bytes from `pos` (zeros where there is nothing to read).
    fn bytes(&self, pos: u64, n: usize) -> Vec<u8> {
        let mut v = vec![0u8; n];
        self.read(pos, &mut v);
        v
    }
}

/// The smallest piece that is tried on its own when something cannot be read.
const STEP: usize = 4096;
/// The piece size while searching: one damaged spot must not hold up a whole scan.
const PIECE: usize = 64 * 1024;

// ------------------------------------------------------------------ aligned memory

/// Memory that starts on a 4 KB boundary, which reading a drive directly asks for.
pub struct Buf {
    mem: Vec<u8>,
    off: usize,
    len: usize,
}

impl Buf {
    pub fn new(len: usize) -> Buf {
        let mem = vec![0u8; len + STEP];
        let off = (STEP - mem.as_ptr() as usize % STEP) % STEP;
        Buf { mem, off, len }
    }
}

impl std::ops::Deref for Buf {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.mem[self.off..self.off + self.len]
    }
}

impl std::ops::DerefMut for Buf {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.mem[self.off..self.off + self.len]
    }
}

// ------------------------------------------------------------------ a drive or an image file

/// A drive, a partition or an image file, opened for reading.
pub struct Raw {
    via: Via,
    len: u64,
    /// reads start and end on a multiple of this (a drive's sector size)
    align: u64,
}

enum Via {
    File(File),
    /// read for us by a helper that runs as root (Linux, macOS)
    #[cfg(unix)]
    Helper(Arc<super::helper::Helper>, u32),
}

#[cfg(windows)]
fn read_at(f: &File, pos: u64, buf: &mut [u8]) -> std::io::Result<usize> {
    std::os::windows::fs::FileExt::seek_read(f, buf, pos)
}

#[cfg(unix)]
fn read_at(f: &File, pos: u64, buf: &mut [u8]) -> std::io::Result<usize> {
    std::os::unix::fs::FileExt::read_at(f, buf, pos)
}

impl Raw {
    /// An image file: every byte of a disk or a partition, one after the other (.img, .dd, .iso…).
    pub fn image(path: &Path) -> Result<Raw, String> {
        let f = File::open(path).map_err(|e| e.to_string())?;
        let len = f.metadata().map_err(|e| e.to_string())?.len();
        Ok(Raw { via: Via::File(f), len, align: 1 })
    }

    /// A drive or a partition by its system name: `\\.\C:`, `\\.\PhysicalDrive0`, `/dev/sdb1`.
    pub fn device(path: &str) -> Result<Raw, String> {
        match open_device(path) {
            Ok((f, len, align)) => Ok(Raw { via: Via::File(f), len, align: align.max(512) }),
            #[cfg(unix)]
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                let h = super::helper::get()?;
                let (id, len, align) = h.open(path)?;
                Ok(Raw { via: Via::Helper(h, id), len, align: align.max(512) })
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => Err("need_admin".into()),
            Err(e) => Err(format!("{path}: {e}")),
        }
    }

    /// One read; `pos`, the length and the memory are aligned already.
    fn once(&self, pos: u64, buf: &mut [u8]) -> std::io::Result<usize> {
        match &self.via {
            Via::File(f) => read_at(f, pos, buf),
            #[cfg(unix)]
            Via::Helper(h, id) => h.read(*id, pos, buf),
        }
    }

    /// Read all of `buf`, and where that fails, what can be read of it in smaller pieces.
    fn fill(&self, pos: u64, buf: &mut [u8]) -> u64 {
        let mut done = 0;
        while done < buf.len() {
            match self.once(pos + done as u64, &mut buf[done..]) {
                Ok(n) if n > 0 => done += n,
                _ => break,
            }
        }
        if done == buf.len() {
            return 0;
        }
        // (a short read leaves us in the middle of a sector: go on from its start)
        let done = done - done % self.align as usize;
        let rest = &mut buf[done..];
        if rest.len() <= PIECE {
            rest.fill(0);
            return rest.len() as u64;
        }
        let mut bad = 0;
        for (i, piece) in rest.chunks_mut(PIECE).enumerate() {
            bad += self.fill(pos + (done + i * PIECE) as u64, piece);
        }
        bad
    }
}

impl Disk for Raw {
    fn len(&self) -> u64 {
        self.len
    }

    fn read(&self, pos: u64, buf: &mut [u8]) -> u64 {
        // beyond the end there is nothing (and nothing is wrong with that)
        let here = self.len.saturating_sub(pos).min(buf.len() as u64) as usize;
        let (buf, rest) = buf.split_at_mut(here);
        rest.fill(0);
        if buf.is_empty() {
            return 0;
        }
        let a = self.align;
        let aligned = pos % a == 0 && buf.len() as u64 % a == 0 && (a == 1 || buf.as_ptr() as usize % a as usize == 0);
        if aligned {
            return self.fill(pos, buf);
        }
        // read whole sectors, and copy out what was asked for
        let mut bad = 0;
        let mut done = 0usize;
        let mut tmp = Buf::new(0);
        while done < buf.len() {
            let at = pos + done as u64;
            let from = at - at % a;
            let to = (pos + buf.len() as u64).div_ceil(a) * a;
            let n = (to - from).min(1 << 20) as usize;
            if tmp.len() < n {
                tmp = Buf::new(n);
            }
            bad += self.fill(from, &mut tmp[..n]);
            let skip = (at - from) as usize;
            let take = (n - skip).min(buf.len() - done);
            buf[done..done + take].copy_from_slice(&tmp[skip..skip + take]);
            done += take;
        }
        bad.min(buf.len() as u64)
    }
}

/// Opens a drive: (file, size, sector size).
#[cfg(windows)]
fn open_device(path: &str) -> std::io::Result<(File, u64, u64)> {
    use std::os::windows::io::AsRawHandle;
    // (std shares it with everybody else who has the drive open, Windows first of all)
    let f = File::open(path)?;
    let h = f.as_raw_handle() as windows_sys::Win32::Foundation::HANDLE;
    // let us read up to the very end of the partition, a little past the file system
    win::ioctl(h, win::FSCTL_ALLOW_EXTENDED_DASD_IO, &[], &mut []);
    let mut out = [0u8; 8];
    let len = match win::ioctl(h, win::IOCTL_DISK_GET_LENGTH_INFO, &[], &mut out) {
        Some(n) if n >= 8 => u64::from_le_bytes(out),
        _ => return Err(std::io::Error::last_os_error()),
    };
    let mut geo = [0u8; 256];
    let sector = match win::ioctl(h, win::IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, &[], &mut geo) {
        Some(n) if n >= 24 => u32::from_le_bytes([geo[20], geo[21], geo[22], geo[23]]) as u64,
        _ => STEP as u64,
    };
    Ok((f, len, if sector.is_power_of_two() && sector <= STEP as u64 { sector } else { STEP as u64 }))
}

#[cfg(target_os = "linux")]
pub fn open_device(path: &str) -> std::io::Result<(File, u64, u64)> {
    use std::io::{Seek, SeekFrom};
    let mut f = File::open(path)?;
    let len = f.seek(SeekFrom::End(0))?;
    Ok((f, len, 512))
}

#[cfg(all(unix, not(target_os = "linux")))]
pub fn open_device(path: &str) -> std::io::Result<(File, u64, u64)> {
    use std::os::fd::AsRawFd;
    // _IOR('d', 24, u32) and _IOR('d', 25, u64) of <sys/disk.h>
    const DKIOCGETBLOCKSIZE: libc::c_ulong = 0x4004_6418;
    const DKIOCGETBLOCKCOUNT: libc::c_ulong = 0x4008_6419;
    let f = File::open(path)?;
    let (mut size, mut count) = (0u32, 0u64);
    let ok = unsafe { libc::ioctl(f.as_raw_fd(), DKIOCGETBLOCKSIZE, &mut size) == 0 && libc::ioctl(f.as_raw_fd(), DKIOCGETBLOCKCOUNT, &mut count) == 0 };
    if !ok || size == 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok((f, count * size as u64, size as u64))
}

// ------------------------------------------------------------------ a part of a disk

/// A stretch of another disk, seen as a disk of its own: a partition, or one that was lost.
pub struct Part {
    pub disk: Arc<dyn Disk>,
    pub start: u64,
    pub len: u64,
}

impl Disk for Part {
    fn len(&self) -> u64 {
        self.len
    }

    fn read(&self, pos: u64, buf: &mut [u8]) -> u64 {
        let here = self.len.saturating_sub(pos).min(buf.len() as u64) as usize;
        let (buf, rest) = buf.split_at_mut(here);
        rest.fill(0);
        if buf.is_empty() {
            0
        } else {
            self.disk.read(self.start + pos, buf)
        }
    }
}

/// A disk in memory, for the tests.
#[cfg(test)]
impl Disk for Vec<u8> {
    fn len(&self) -> u64 {
        Vec::len(self) as u64
    }

    fn read(&self, pos: u64, buf: &mut [u8]) -> u64 {
        let from = (pos as usize).min(Vec::len(self));
        let n = buf.len().min(Vec::len(self) - from);
        buf[..n].copy_from_slice(&self[from..from + n]);
        buf[n..].fill(0);
        0
    }
}

// ------------------------------------------------------------------ Windows: asking a drive about itself

#[cfg(windows)]
pub mod win {
    use std::os::windows::fs::OpenOptionsExt;
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Foundation::HANDLE;
    use windows_sys::Win32::System::IO::DeviceIoControl;

    pub const FSCTL_ALLOW_EXTENDED_DASD_IO: u32 = 0x0009_0083;
    pub const IOCTL_DISK_GET_LENGTH_INFO: u32 = 0x0007_405C;
    pub const IOCTL_DISK_GET_DRIVE_GEOMETRY_EX: u32 = 0x0007_00A0;
    const IOCTL_DISK_GET_PARTITION_INFO_EX: u32 = 0x0007_0048;
    const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;
    const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;

    /// How many bytes came back (None: the drive does not answer that).
    pub fn ioctl(h: HANDLE, code: u32, input: &[u8], out: &mut [u8]) -> Option<usize> {
        let mut ret = 0u32;
        let ok = unsafe {
            DeviceIoControl(h, code, input.as_ptr() as _, input.len() as u32, out.as_mut_ptr() as _, out.len() as u32, &mut ret, std::ptr::null_mut())
        };
        (ok != 0).then_some(ret as usize)
    }

    /// The letters of this computer's own drives, and whether they can be taken out. (Not those
    /// on a network: there is no reading below their files, and just asking them may hang.)
    pub fn letters() -> Vec<(char, bool)> {
        use windows_sys::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives};
        let mask = unsafe { GetLogicalDrives() };
        let mut out = Vec::new();
        for i in (0..26u8).filter(|i| mask >> *i & 1 != 0) {
            let letter = (b'A' + i) as char;
            let root: Vec<u16> = format!("{letter}:\\").encode_utf16().chain(Some(0)).collect();
            match unsafe { GetDriveTypeW(root.as_ptr()) } {
                2 => out.push((letter, true)),
                3 => out.push((letter, false)),
                _ => {}
            }
        }
        out
    }

    /// Open a drive only to ask about it, which anybody may do.
    fn ask(path: &str) -> Option<std::fs::File> {
        std::fs::OpenOptions::new().access_mode(0).open(path).ok()
    }

    /// Where a drive letter lives: (disk number, start, length) of each of its pieces.
    pub fn extents(letter: char) -> Vec<(u32, u64, u64)> {
        let Some(f) = ask(&format!(r"\\.\{letter}:")) else { return vec![] };
        let mut out = [0u8; 8 + 24 * 16];
        if ioctl(f.as_raw_handle() as _, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, &[], &mut out).is_none() {
            return vec![];
        }
        let u32_at = |o: usize| u32::from_le_bytes([out[o], out[o + 1], out[o + 2], out[o + 3]]);
        let u64_at = |o: usize| u32_at(o) as u64 | (u32_at(o + 4) as u64) << 32;
        (0..u32_at(0).min(16) as usize).map(|i| (u32_at(8 + i * 24), u64_at(16 + i * 24), u64_at(24 + i * 24))).collect()
    }

    /// The size of a drive letter's partition, even if Windows cannot read what is on it.
    pub fn partition_len(letter: char) -> u64 {
        let Some(f) = ask(&format!(r"\\.\{letter}:")) else { return 0 };
        let mut out = [0u8; 256];
        match ioctl(f.as_raw_handle() as _, IOCTL_DISK_GET_PARTITION_INFO_EX, &[], &mut out) {
            Some(n) if n >= 24 => u64::from_le_bytes([out[16], out[17], out[18], out[19], out[20], out[21], out[22], out[23]]),
            _ => 0,
        }
    }

    /// One yes/no answer about a drive: 7 = "does it have to seek", 8 = "does it take TRIM".
    fn flag(f: &std::fs::File, property: u32) -> Option<bool> {
        let mut q = [0u8; 12];
        q[..4].copy_from_slice(&property.to_le_bytes());
        let mut out = [0u8; 16];
        ioctl(f.as_raw_handle() as _, IOCTL_STORAGE_QUERY_PROPERTY, &q, &mut out).filter(|n| *n >= 9).map(|_| out[8] != 0)
    }

    /// Is it an SSD that is told what was deleted, and so wipes it?
    pub fn wipes_deleted(path: &str) -> bool {
        let Some(f) = ask(path) else { return false };
        flag(&f, 7) == Some(false) && flag(&f, 8).unwrap_or(true)
    }

    /// A physical disk: (name, size), or None if there is no disk with that number.
    pub fn physical(n: u32) -> Option<(String, u64)> {
        let f = ask(&format!(r"\\.\PhysicalDrive{n}"))?;
        let h = f.as_raw_handle() as HANDLE;
        let mut geo = [0u8; 256];
        ioctl(h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, &[], &mut geo).filter(|n| *n >= 32)?;
        let size = u64::from_le_bytes([geo[24], geo[25], geo[26], geo[27], geo[28], geo[29], geo[30], geo[31]]);
        let mut d = [0u8; 1024];
        let mut name = String::new();
        if ioctl(h, IOCTL_STORAGE_QUERY_PROPERTY, &[0u8; 12], &mut d).is_some() {
            let text = |field: usize| {
                let o = u32::from_le_bytes([d[field], d[field + 1], d[field + 2], d[field + 3]]) as usize;
                if o == 0 || o >= d.len() {
                    return String::new();
                }
                let end = d[o..].iter().position(|c| *c == 0).map_or(d.len(), |p| o + p);
                String::from_utf8_lossy(&d[o..end]).trim().to_string()
            };
            let (vendor, product) = (text(12), text(16));
            name = if vendor.is_empty() || product.starts_with(&vendor) { product } else { format!("{vendor} {product}") };
        }
        Some((name, size))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A drive that only takes whole, aligned sectors and has a damaged spot.
    struct Picky {
        data: Vec<u8>,
        bad: std::ops::Range<u64>,
    }

    impl Disk for Picky {
        fn len(&self) -> u64 {
            self.data.len() as u64
        }
        fn read(&self, pos: u64, buf: &mut [u8]) -> u64 {
            self.data.read(pos, buf);
            let end = pos + buf.len() as u64;
            if pos < self.bad.end && end > self.bad.start {
                buf.fill(0);
                buf.len() as u64
            } else {
                0
            }
        }
    }

    #[test]
    fn reads_around_a_damaged_spot() {
        let data: Vec<u8> = (0..100_000u32).map(|i| (i % 251) as u8 + 1).collect();
        let d = Picky { data: data.clone(), bad: 20_000..20_100 };
        let mut buf = vec![0u8; 50_000];
        // in one go nothing comes back; step by step only the damaged spot is missing
        assert_eq!(d.read(0, &mut buf), 50_000);
        assert_eq!(d.read_careful(0, &mut buf), 4096);
        assert_eq!(buf[..16384], data[..16384]);
        assert!(buf[16384..20480].iter().all(|b| *b == 0));
        assert_eq!(buf[20480..], data[20480..50_000]);
    }

    #[test]
    fn image_files_and_parts() {
        let p = std::env::temp_dir().join(format!("rattib_disk_{}.img", std::process::id()));
        let data: Vec<u8> = (0..70_001u32).map(|i| (i * 7 % 256) as u8).collect();
        std::fs::write(&p, &data).unwrap();
        let mut raw = Raw::image(&p).unwrap();
        assert_eq!(raw.len(), 70_001);
        let mut b = [9u8; 10];
        assert_eq!(raw.read(69_996, &mut b), 0);
        assert_eq!((&b[..5], &b[5..]), (&data[69_996..], &[0u8; 5][..]));
        // as a drive with sectors of 512 bytes: any position still gives the right bytes
        raw.align = 512;
        raw.len = 69_632;
        for (pos, n) in [(0, 512), (1, 1), (511, 2), (513, 1300), (4096, 8192), (69_000, 632)] {
            let mut b = vec![0u8; n];
            assert_eq!(raw.read(pos, &mut b), 0);
            assert_eq!(b, data[pos as usize..pos as usize + n], "{n} bytes at {pos}");
        }
        let part = Part { disk: Arc::new(raw), start: 1000, len: 100 };
        let b = part.bytes(90, 20);
        assert_eq!((&b[..10], &b[10..]), (&data[1090..1100], &[0u8; 10][..]));
        let _ = std::fs::remove_file(p);
    }

    #[test]
    fn aligned_memory() {
        for n in [0, 1, 4096, 100_000] {
            let b = Buf::new(n);
            assert_eq!((b.as_ptr() as usize % STEP, b.len()), (0, n));
        }
    }
}
