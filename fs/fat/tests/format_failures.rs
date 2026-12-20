// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
// Independent ordinary formatter regression. All sectors are synthetic RAM.

use std::collections::BTreeMap;

use oos_fat::{format, Disk, Error, Fat, Kind, MakeKind};

const SECTOR_SIZE: usize = 512;
const SECTORS: u64 = 70_000;
const CLOCK: (u16, u16) = (0x5D89, 0x6000);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Io { Write(u64), Boot(u64), Flush }

#[derive(Default)]
struct MemDevice {
    data: BTreeMap<u64, [u8; SECTOR_SIZE]>,
    attempts: Vec<Io>,
    fail_at: Option<usize>,
}

impl MemDevice {
    fn attempt(&mut self, op: Io) -> bool {
        let accepted = self.fail_at != Some(self.attempts.len());
        self.attempts.push(op);
        accepted
    }

    fn boot_present(&self, sector: u64) -> bool {
        self.data.get(&sector).is_some_and(|data| data[510..] == [0x55, 0xAA])
    }

    fn valid(sector: u64, len: usize) -> bool {
        len % SECTOR_SIZE == 0 && sector.checked_add((len / SECTOR_SIZE) as u64)
            .is_some_and(|end| end <= SECTORS)
    }
}

impl Disk for MemDevice {
    fn sectors(&self) -> u64 { SECTORS }

    fn read(&mut self, sector: u64, data: &mut [u8]) -> bool {
        if !Self::valid(sector, data.len()) { return false; }
        for (i, dst) in data.chunks_exact_mut(SECTOR_SIZE).enumerate() {
            if let Some(src) = self.data.get(&(sector + i as u64)) { dst.copy_from_slice(src); }
            else { dst.fill(0); }
        }
        true
    }

    fn write(&mut self, sector: u64, data: &[u8]) -> bool {
        if !Self::valid(sector, data.len()) { return false; }
        let op = if matches!(sector, 0 | 6) && data.len() == SECTOR_SIZE
            && data[510..] == [0x55, 0xAA] { Io::Boot(sector) } else { Io::Write(sector) };
        if !self.attempt(op) { return false; }
        for (i, src) in data.chunks_exact(SECTOR_SIZE).enumerate() {
            let lba = sector + i as u64;
            if src.iter().all(|&b| b == 0) { self.data.remove(&lba); }
            else { self.data.insert(lba, src.try_into().unwrap()); }
        }
        true
    }

    fn flush(&mut self) -> bool { self.attempt(Io::Flush) }
}

fn make(kind: MakeKind, label: &str) -> MemDevice {
    let mut dev = MemDevice::default();
    format(&mut dev, kind, label, 0, 0x1234_5678, CLOCK).unwrap();
    dev
}

fn refusing(at: usize, old: Option<&MemDevice>) -> MemDevice {
    MemDevice { data: old.map_or_else(BTreeMap::new, |dev| dev.data.clone()),
        fail_at: Some(at), attempts: Vec::new() }
}

fn metadata_failure(kind: MakeKind) {
    let good = make(kind, "NEW");
    let old16 = make(MakeKind::Fat16, "OLD FAT16");
    let old32 = make(MakeKind::Fat32, "OLD FAT32");
    let barrier = good.attempts.iter().position(|op| *op == Io::Flush).unwrap();
    for (at, op) in good.attempts.iter().enumerate().take(barrier + 1).skip(1) {
        if matches!(op, Io::Boot(_)) { continue; }
        for old in [None, Some(&old16), Some(&old32)] {
            let mut dev = refusing(at, old);
            assert_eq!(format(&mut dev, kind, "NEW", 0, 0x1234_5678, CLOCK), Err(Error::Io));
            assert!(!dev.boot_present(0), "{kind:?}: {op:?} refusal wrote the primary boot marker");
            assert!(!dev.boot_present(6), "{kind:?}: {op:?} refusal wrote the backup boot marker");
            assert_eq!(dev.attempts, good.attempts[..=at], "{kind:?}: continued after {op:?} refusal");
        }
    }
}

#[test]
fn fat16_metadata_failure_publishes_no_primary_boot_sector() { metadata_failure(MakeKind::Fat16); }

#[test]
fn fat32_metadata_failure_publishes_neither_boot_sector() { metadata_failure(MakeKind::Fat32); }

#[test]
fn a_refused_first_clear_leaves_blank_or_old_sectors_unchanged() {
    let old16 = make(MakeKind::Fat16, "OLD FAT16");
    let old32 = make(MakeKind::Fat32, "OLD FAT32");
    for kind in [MakeKind::Fat16, MakeKind::Fat32] {
        for old in [None, Some(&old16), Some(&old32)] {
            let mut dev = refusing(0, old);
            let before = dev.data.clone();
            assert_eq!(format(&mut dev, kind, "NEW", 0, 0x1234_5678, CLOCK), Err(Error::Io));
            assert_eq!(dev.attempts, [Io::Write(0)]);
            assert_eq!(dev.data, before);
        }
    }
}

#[test]
fn successful_formats_commit_boot_sectors_after_all_metadata() {
    for (kind, expected_kind) in [(MakeKind::Fat16, Kind::Fat16), (MakeKind::Fat32, Kind::Fat32)] {
        let dev = make(kind, "NEW");
        let barrier = dev.attempts.iter().position(|op| *op == Io::Flush).unwrap();
        assert!(dev.attempts[..barrier].iter().all(|op| matches!(op, Io::Write(_))));
        let expected = if kind == MakeKind::Fat16 {
            assert!(!dev.boot_present(6));
            &[Io::Flush, Io::Boot(0), Io::Flush][..]
        } else {
            assert_eq!(dev.data.get(&0), dev.data.get(&6));
            assert!(dev.boot_present(6));
            &[Io::Flush, Io::Boot(6), Io::Boot(0), Io::Flush][..]
        };
        assert_eq!(&dev.attempts[barrier..], expected);
        assert!(dev.boot_present(0));
        let stat = Fat::mount(dev).unwrap().statfs().unwrap();
        assert_eq!(stat.kind, expected_kind);
        assert_eq!(stat.label, "NEW");
    }
}

#[test]
fn publication_failures_stop_without_rollback_or_false_success() {
    for kind in [MakeKind::Fat16, MakeKind::Fat32] {
        let good = make(kind, "NEW");
        let first = good.attempts.iter().position(|op| matches!(op, Io::Boot(_))).unwrap();
        for at in first..good.attempts.len() {
            let mut dev = refusing(at, None);
            assert_eq!(format(&mut dev, kind, "NEW", 0, 0x1234_5678, CLOCK), Err(Error::Io));
            assert_eq!(dev.attempts, good.attempts[..=at]);
            for sector in [0, 6] {
                // This RAM model rejects the requested operation completely; it says nothing
                // about torn writes or real media durability after a refused barrier.
                assert_eq!(dev.boot_present(sector), good.attempts[..at].contains(&Io::Boot(sector)));
            }
        }
    }
}
