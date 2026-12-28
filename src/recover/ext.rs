//! ext2, ext3 and ext4 (Linux). They wipe where a file was from its entry when it is
//! deleted, so no names can be got back. But they do say which blocks are free, and
//! that is where the contents of deleted files are to be looked for.

use super::disk::Disk;
use super::{le16, le32, Used};
use std::sync::Arc;

pub struct Volume {
    disk: Arc<dyn Disk>,
    block: u64,
    blocks: u64,
    /// the first block that counts (1 on volumes with blocks of 1 KB)
    first: u64,
    /// blocks in a group, and the size of a group's description
    group: u64,
    desc: usize,
    /// laid out in one of the ways that are not read here
    odd: bool,
}

impl Volume {
    pub fn open(disk: Arc<dyn Disk>) -> Option<Volume> {
        let s = disk.bytes(1024, 1024);
        if le16(&s, 56) != 0xEF53 {
            return None;
        }
        let (kinds, kinds_ro) = (le32(&s, 96), le32(&s, 100));
        let wide = kinds & 0x80 != 0;
        let says = le32(&s, 4) as u64 | if wide { (le32(&s, 336) as u64) << 32 } else { 0 };
        let (first, group) = (le32(&s, 20) as u64, le32(&s, 32) as u64);
        let desc = if wide { le16(&s, 254).max(32) as usize } else { 32 };
        if le32(&s, 24) > 6 || group == 0 || group % 8 != 0 || first > 1 {
            return None;
        }
        let block = 1024u64 << le32(&s, 24);
        // (never more than the drive has, whatever a damaged one says)
        let blocks = says.min(disk.len() / block);
        if blocks <= first {
            return None;
        }
        // (the descriptions of the groups spread over the volume; blocks given out in bunches)
        let odd = kinds & 0x10 != 0 || kinds_ro & 0x200 != 0 || group > block * 8 || blocks > 1 << 33;
        Some(Volume { disk, block, blocks, first, group, desc, odd })
    }

    pub fn used(&self) -> Option<Used> {
        if self.odd {
            return None;
        }
        let n = (self.blocks - self.first).div_ceil(self.group);
        if n * self.desc as u64 > 1 << 28 {
            return None;
        }
        let table = self.disk.bytes((self.first + 1) * self.block, n as usize * self.desc);
        let mut bits = vec![0u8; self.blocks.div_ceil(8) as usize];
        if self.first > 0 {
            bits[0] |= 1;
        }
        for (g, d) in table.chunks_exact(self.desc).enumerate() {
            // (a group that was never used has no map yet: all of it is free)
            if le16(d, 18) & 2 != 0 {
                continue;
            }
            let map = le32(d, 0) as u64 | if self.desc >= 64 { (le32(d, 32) as u64) << 32 } else { 0 };
            let map = self.disk.bytes(map.saturating_mul(self.block), self.group as usize / 8);
            let from = self.first + g as u64 * self.group;
            for i in 0..self.group.min(self.blocks - from) {
                if map[i as usize / 8] >> (i % 8) & 1 != 0 {
                    bits[((from + i) / 8) as usize] |= 1 << ((from + i) % 8);
                }
            }
        }
        Some(Used { bits, start: 0, cluster: self.block, count: self.blocks })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn free_blocks() {
        // 40 blocks of 1 KB in groups of 16: the first sector's block, then three groups
        let mut img = vec![0u8; 40 * 1024];
        let s = 1024;
        img[s + 4..s + 8].copy_from_slice(&40u32.to_le_bytes());
        img[s + 20..s + 24].copy_from_slice(&1u32.to_le_bytes());
        img[s + 32..s + 36].copy_from_slice(&16u32.to_le_bytes());
        img[s + 56..s + 58].copy_from_slice(&0xEF53u16.to_le_bytes());
        for (g, map) in [10u32, 11, 12].iter().enumerate() {
            let d = 2048 + g * 32;
            img[d..d + 4].copy_from_slice(&map.to_le_bytes());
        }
        // the second group was never used
        img[2048 + 32 + 18] = 2;
        img[11 * 1024] = 0xFF;
        img[10 * 1024..10 * 1024 + 2].copy_from_slice(&[0xFF, 0x0F]);
        img[12 * 1024] = 0b10;
        let v = Volume::open(Arc::new(img.clone())).unwrap();
        let u = v.used().unwrap();
        let k = 1024;
        // taken: 0, 1 to 12, and 34
        assert_eq!(u.free(), [(13 * k, 21 * k), (35 * k, 5 * k)]);

        // damaged: it says it is far bigger than the drive, in groups that are far too small
        let mut odd = img.clone();
        odd[s + 4..s + 8].fill(0xFF);
        assert_eq!(Volume::open(Arc::new(odd.clone())).unwrap().used().unwrap().count, 40);
        odd[s + 32..s + 36].copy_from_slice(&8u32.to_le_bytes());
        odd[s + 96] = 0x80;
        odd[s + 254..s + 256].fill(0xFF);
        assert!(Volume::open(Arc::new(odd)).unwrap().used().is_some());

        img[s + 96] = 0x10;
        assert!(Volume::open(Arc::new(img.clone())).unwrap().used().is_none());
        img[s + 56] = 0;
        assert!(Volume::open(Arc::new(img)).is_none());
    }
}
