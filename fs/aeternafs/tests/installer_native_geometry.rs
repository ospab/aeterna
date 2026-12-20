// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab

#[path = "../../../src/installer/native_geometry.rs"]
mod native_geometry;

use aeternafs::{BlockDevice, Fs, IoError, BLOCK_SIZE};
use native_geometry::{checked_native_area, GeometryError, NativeArea};
use std::ops::Range;

const SECTOR_SIZE: usize = 512;
const DISK_SECTORS: u64 = 20_000;
const PARTITION_FIRST: u64 = 35;
const PARTITION_LAST: u64 = 18_484;

// This adapter is deliberately test-only. It has no disk or file backend.
struct MemoryWindow<'a> {
    disk: &'a mut [u8],
    extent: Range<usize>,
    read_only: bool,
    writes: usize,
    flushes: usize,
}

fn sector_bytes(sectors: u64) -> Result<usize, IoError> {
    usize::try_from(sectors)
        .ok()
        .and_then(|n| n.checked_mul(SECTOR_SIZE))
        .ok_or(IoError)
}

impl<'a> MemoryWindow<'a> {
    fn new(disk: &'a mut [u8], area: NativeArea, read_only: bool) -> Result<Self, IoError> {
        let start = sector_bytes(area.native_first_lba())?;
        let len = sector_bytes(area.native_sectors())?;
        let end = start.checked_add(len).ok_or(IoError)?;
        if start % BLOCK_SIZE != 0 || len % BLOCK_SIZE != 0 || end > disk.len() {
            return Err(IoError);
        }
        Ok(Self {
            disk,
            extent: start..end,
            read_only,
            writes: 0,
            flushes: 0,
        })
    }

    fn position(&self, block: u64, len: usize) -> Result<Range<usize>, IoError> {
        if len % BLOCK_SIZE != 0 {
            return Err(IoError);
        }
        let offset = usize::try_from(block)
            .ok()
            .and_then(|n| n.checked_mul(BLOCK_SIZE))
            .ok_or(IoError)?;
        let start = self.extent.start.checked_add(offset).ok_or(IoError)?;
        let end = start.checked_add(len).ok_or(IoError)?;
        if end > self.extent.end {
            return Err(IoError);
        }
        Ok(start..end)
    }
}

impl BlockDevice for MemoryWindow<'_> {
    fn block_count(&self) -> u64 {
        (self.extent.len() / BLOCK_SIZE) as u64
    }

    fn read_blocks(&mut self, start: u64, buf: &mut [u8]) -> Result<(), IoError> {
        let position = self.position(start, buf.len())?;
        buf.copy_from_slice(&self.disk[position]);
        Ok(())
    }

    fn write_blocks(&mut self, start: u64, buf: &[u8]) -> Result<(), IoError> {
        if self.read_only {
            return Err(IoError);
        }
        let position = self.position(start, buf.len())?;
        self.disk[position].copy_from_slice(buf);
        self.writes += 1;
        Ok(())
    }

    fn flush(&mut self) -> Result<(), IoError> {
        self.flushes += 1;
        Ok(())
    }
}

#[test]
fn native_commit_and_read_only_reopen_leave_every_outside_byte_intact() {
    let area = checked_native_area(DISK_SECTORS, PARTITION_FIRST, PARTITION_LAST).unwrap();
    assert_eq!(
        (area.legacy_first_lba(), area.native_first_lba(), area.native_sectors()),
        (43, 16_432, 2_048)
    );
    let byte = |lba| sector_bytes(lba).unwrap();
    let native_start = byte(area.native_first_lba());
    let native_end = byte(area.native_first_lba() + area.native_sectors());
    let legacy_start = byte(area.legacy_first_lba());
    let legacy_end = byte(area.legacy_first_lba() + 16_384);
    let part_end = byte(PARTITION_LAST + 1);
    let mut disk = vec![0x31; byte(DISK_SECTORS)];
    disk[byte(PARTITION_FIRST)..legacy_start].fill(0x42);
    disk[legacy_start..legacy_end].fill(0x53);
    disk[legacy_end..native_start].fill(0x64);
    disk[native_start..native_end].fill(0x75);
    disk[native_end..part_end].fill(0x86);
    disk[part_end..byte(DISK_SECTORS - 33)].fill(0x97);
    disk[byte(DISK_SECTORS - 33)..].fill(0xa8);
    let original_prefix = disk[..native_start].to_vec();
    let original_suffix = disk[native_end..].to_vec();
    let payload: Vec<u8> = (0..2 * BLOCK_SIZE + 1).map(|i| (i % 251) as u8).collect();

    let mut dev = MemoryWindow::new(&mut disk, area, false).unwrap();
    let limit = dev.block_count();
    assert_eq!(limit, 256);
    let block = [0; BLOCK_SIZE];
    assert!(dev.write_blocks(limit, &block).is_err());
    assert!(dev.write_blocks(limit - 1, &payload[..2 * BLOCK_SIZE]).is_err());
    assert!(dev.write_blocks(0, &block[..1]).is_err());
    assert!(dev.read_blocks(u64::MAX, &mut [0; BLOCK_SIZE]).is_err());
    assert_eq!(dev.writes, 0);

    let dev = Fs::mkfs(dev, "NATIVE-FIXTURE", 5).unwrap();
    let mut fs = Fs::mount(dev).unwrap();
    fs.mkdir_path("/fixture", 0o755).unwrap();
    fs.write_file("/fixture/payload", &payload).unwrap();
    fs.commit().unwrap();
    assert!(fs.device().writes > 0);
    assert!(fs.device().flushes >= 4);
    drop(fs);

    {
        let read_only = MemoryWindow::new(&mut disk, area, true).unwrap();
        let mut verified = Fs::mount(read_only).unwrap();
        assert_eq!(verified.generation(), 2);
        assert_eq!(verified.read_file("/fixture/payload").unwrap(), payload);
        assert!(verified.fsck(true).unwrap().is_ok());
        assert_eq!(verified.device().writes, 0);
        assert_eq!(verified.device().flushes, 0);
    }

    assert_eq!(&disk[..native_start], original_prefix.as_slice());
    assert_eq!(&disk[native_end..], original_suffix.as_slice());
    // Locate the superblocks in the backing disk independently of the test adapter.
    for physical in [native_start, native_start + BLOCK_SIZE] {
        assert_eq!(&disk[physical + 4..physical + 12], b"AETERNA2");
    }
    println!(
        "Preserved {} outside bytes: root identity, legacy reservation, pads, adjacent sectors and GPT.",
        native_start + disk.len() - native_end
    );
}

#[test]
fn rejects_invalid_range_and_short_backing_without_writes() {
    assert_eq!(
        checked_native_area(DISK_SECTORS, PARTITION_FIRST, 18_478),
        Err(GeometryError::NativeAreaTooSmall)
    );
    let area = checked_native_area(DISK_SECTORS, PARTITION_FIRST, PARTITION_LAST).unwrap();
    let last = sector_bytes(area.native_first_lba() + area.native_sectors()).unwrap();
    let mut short = vec![0x46; last - 1];
    assert!(MemoryWindow::new(&mut short, area, false).is_err());
    assert!(short.iter().all(|&b| b == 0x46));
}
