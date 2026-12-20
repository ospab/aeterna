/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab

Partition tables (docs/en/disks.md): reads GPT and MBR, changes GPT.

Everything outside this file counts in 512-byte sectors, also for 4K-native NVMe disks. The
number of a GPT partition is its slot in the table, so removing one does not renumber the
others. A change is written to the backup copy first, then to the primary one: after a power
cut one of them is whole.
*/

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::drivers::{self, DiskKind};

pub const ESP: [u8; 16] = [0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9, 0x3B];
pub const LINUX: [u8; 16] = [0xAF, 0x3D, 0xC6, 0x0F, 0x83, 0x84, 0x72, 0x47, 0x8E, 0x79, 0x3D, 0x69, 0xD8, 0x47, 0x7D, 0xE4];
pub const MSDATA: [u8; 16] = [0xA2, 0xA0, 0xD0, 0xEB, 0xE5, 0xB9, 0x33, 0x44, 0x87, 0xC0, 0x68, 0xB6, 0xB7, 0x26, 0x99, 0xC7];
const MSRES: [u8; 16] = [0x16, 0xE3, 0xC9, 0xE3, 0x5C, 0x0B, 0xB8, 0x4D, 0x81, 0x7D, 0xF9, 0x2D, 0xF0, 0x02, 0x15, 0xAE];
const WINRE: [u8; 16] = [0xA4, 0xBB, 0x94, 0xDE, 0xD1, 0x06, 0x40, 0x4D, 0xA1, 0x6A, 0xBF, 0xD5, 0x01, 0x79, 0xD6, 0xAC];
const BIOS: [u8; 16] = *b"Hah!IdontNeedEFI";

/// 1 MiB in sectors: partitions begin and end on such a border.
pub const ALIGN: u64 = 2048;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Label { None, Gpt, Mbr }

#[derive(Clone)]
pub struct Part {
    pub num: u32,
    pub start: u64,
    pub sectors: u64,
    pub type_name: &'static str,
    pub name: String,
}

pub struct Table {
    pub label: Label,
    pub parts: Vec<Part>,
    /// Usable range: first sector and the one after the last.
    pub first: u64,
    pub end: u64,
    /// The primary copy is damaged; this is the backup.
    pub from_backup: bool,
}

struct Gpt {
    /// 512-byte sectors in a sector of the disk.
    mul: u64,
    hdr: Vec<u8>,
    ents: Vec<u8>,
    ent_sz: usize,
    from_backup: bool,
}

fn r32(b: &[u8], o: usize) -> u32 { u32::from_le_bytes(b[o..o + 4].try_into().unwrap()) }
fn r64(b: &[u8], o: usize) -> u64 { u64::from_le_bytes(b[o..o + 8].try_into().unwrap()) }
fn w32(b: &mut [u8], o: usize, v: u32) { b[o..o + 4].copy_from_slice(&v.to_le_bytes()) }
fn w64(b: &mut [u8], o: usize, v: u64) { b[o..o + 8].copy_from_slice(&v.to_le_bytes()) }

fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 { crc = if crc & 1 != 0 { crc >> 1 ^ 0xEDB8_8320 } else { crc >> 1 }; }
    }
    !crc
}

fn total(disk: usize) -> u64 { drivers::disk_info(disk).map_or(0, |d| d.sectors) }

fn mul(disk: usize) -> u64 {
    match drivers::disk_info(disk) {
        Some(d) if d.kind == DiskKind::Nvme => (drivers::nvme::sector_size() as u64 / 512).max(1),
        _ => 1,
    }
}

fn read(disk: usize, lba: u64, n: u64) -> Option<Vec<u8>> {
    let mut b = vec![0u8; n as usize * 512];
    if lba + n <= total(disk) && drivers::read(disk, lba, n as u32, &mut b) { Some(b) } else { None }
}

fn type_name(g: &[u8]) -> &'static str {
    match g {
        _ if g == ESP => "EFI system",
        _ if g == LINUX => "Linux / AeternaFS",
        _ if g == MSDATA => "Windows data",
        _ if g == MSRES => "Windows reserved",
        _ if g == WINRE => "Windows recovery",
        _ if g == BIOS => "BIOS boot",
        _ => "other",
    }
}

impl Gpt {
    /// The copy whose header is in sector `lba` of the disk, if it is whole.
    fn load(disk: usize, lba: u64) -> Option<Gpt> {
        let m = mul(disk);
        let hdr = read(disk, lba.checked_mul(m)?, m)?;
        if &hdr[..8] != b"EFI PART" { return None; }
        let len = r32(&hdr, 12) as usize;
        if !(92..=512).contains(&len) { return None; }
        let mut h = hdr[..len].to_vec();
        w32(&mut h, 16, 0);
        if crc32(&h) != r32(&hdr, 16) || r64(&hdr, 24) != lba { return None; }
        let (n, ent_sz) = (r32(&hdr, 80) as usize, r32(&hdr, 84) as usize);
        if n == 0 || n > 1024 || ent_sz < 128 || ent_sz > 1024 || ent_sz % 128 != 0 { return None; }
        let secs = ((n * ent_sz) as u64).div_ceil(m * 512) * m;
        let ents = read(disk, r64(&hdr, 72).checked_mul(m)?, secs)?;
        if crc32(&ents[..n * ent_sz]) != r32(&hdr, 88) { return None; }
        Some(Gpt { mul: m, hdr, ents, ent_sz, from_backup: lba != 1 })
    }

    fn read(disk: usize) -> Option<Gpt> {
        Gpt::load(disk, 1).or_else(|| Gpt::load(disk, (total(disk) / mul(disk)).checked_sub(1)?))
    }

    fn count(&self) -> usize { r32(&self.hdr, 80) as usize }
    fn slot(&mut self, i: usize) -> &mut [u8] { &mut self.ents[i * self.ent_sz..(i + 1) * self.ent_sz] }

    fn table(&self) -> Table {
        let mut parts = Vec::new();
        for (i, e) in self.ents.chunks_exact(self.ent_sz).take(self.count()).enumerate() {
            let (a, b) = (r64(e, 32), r64(e, 40));
            if e[..16] == [0; 16] || b < a || b > u64::MAX / 16 { continue; }
            let name: Vec<u16> = e[56..128].chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&u| u != 0).collect();
            parts.push(Part {
                num: i as u32 + 1, start: a * self.mul, sectors: (b - a + 1) * self.mul,
                type_name: type_name(&e[..16]), name: String::from_utf16_lossy(&name),
            });
        }
        Table {
            label: Label::Gpt, parts, from_backup: self.from_backup,
            first: r64(&self.hdr, 40).saturating_mul(self.mul), end: r64(&self.hdr, 48).saturating_add(1).saturating_mul(self.mul),
        }
    }

    /// Write both copies and read them again.
    fn write(&mut self, disk: usize) -> Result<(), &'static str> {
        let m = self.mul;
        let last = r64(&self.hdr, 32);
        let secs = self.ents.len() as u64 / 512 / m;
        let usable_end = r64(&self.hdr, 48);
        let prim_ents = r64(&self.hdr, 72);
        if last >= total(disk) / m || last < secs || usable_end >= last - secs { return Err("the partition table has no room for its backup copy"); }
        let crc = crc32(&self.ents[..self.count() * self.ent_sz]);
        w32(&mut self.hdr, 88, crc);
        let len = r32(&self.hdr, 12) as usize;
        let seal = |h: &mut Vec<u8>| { w32(h, 16, 0); let c = crc32(&h[..len]); w32(h, 16, c); };
        // Where an existing backup keeps its entries, else right in front of its header.
        let bak_ents = Gpt::load(disk, last).map_or(last - secs, |b| r64(&b.hdr, 72));
        let mut bak = self.hdr.clone();
        w64(&mut bak, 24, last);
        w64(&mut bak, 32, 1);
        w64(&mut bak, 72, bak_ents);
        seal(&mut bak);
        seal(&mut self.hdr);
        let w = |lba: u64, d: &[u8]| drivers::write(disk, lba * m, (d.len() / 512) as u32, d);
        if !(w(bak_ents, &self.ents) && w(last, &bak) && drivers::flush(disk)) {
            return Err("writing the backup table failed; the table in use was not changed");
        }
        if !(w(prim_ents, &self.ents) && w(1, &self.hdr) && drivers::flush(disk)) {
            return Err("writing the partition table failed; the backup copy at the end of the disk is whole");
        }
        match Gpt::load(disk, 1) {
            Some(g) if g.ents == self.ents => Ok(()),
            _ => Err("the disk returns something else than was written"),
        }
    }
}

/// The table of a disk. A disk that cannot be read has none.
pub fn table(disk: usize) -> Table {
    if let Some(g) = Gpt::read(disk) { return g.table(); }
    let mut t = Table { label: Label::None, parts: Vec::new(), first: 0, end: total(disk), from_backup: false };
    let Some(s) = read(disk, 0, 1) else { return t };
    if s[510] != 0x55 || s[511] != 0xAA || probe(disk, 0, total(disk)).is_some_and(|f| f != UNKNOWN) { return t; }
    let m = mul(disk);
    for i in 0..4 {
        let e = &s[446 + i * 16..462 + i * 16];
        let (start, n) = (r32(e, 8) as u64 * m, r32(e, 12) as u64 * m);
        if e[4] == 0 || e[4] == 0xEE || n == 0 || start == 0 || start + n > t.end { continue; }
        t.label = Label::Mbr;
        t.parts.push(Part {
            num: i as u32 + 1, start, sectors: n, name: String::new(),
            type_name: match e[4] {
                0x01 | 0x04 | 0x06 | 0x0B | 0x0C | 0x0E => "FAT",
                0x07 => "Windows data",
                0x05 | 0x0F => "extended",
                0x82 => "Linux swap",
                0x83 => "Linux / AeternaFS",
                0xEF => "EFI system",
                _ => "other",
            },
        });
    }
    t
}

impl Table {
    /// Free ranges on MiB borders: (start, sectors).
    pub fn free(&self) -> Vec<(u64, u64)> {
        let mut used: Vec<(u64, u64)> = self.parts.iter().map(|p| (p.start, p.start + p.sectors)).collect();
        used.push((self.end, self.end));
        used.sort();
        let mut at = self.first.max(1);
        let mut out = Vec::new();
        for (a, b) in used {
            let (lo, hi) = (at.div_ceil(ALIGN) * ALIGN, a.min(self.end) / ALIGN * ALIGN);
            if hi > lo { out.push((lo, hi - lo)); }
            at = at.max(b);
        }
        out
    }
}

/// A GPT that may be changed.
fn edit(disk: usize) -> Result<Gpt, &'static str> {
    match Gpt::read(disk) {
        Some(g) if !g.from_backup => Ok(g),
        Some(_) => Err("the primary partition table is damaged, only its backup is whole; it is not changed"),
        None if table(disk).label == Label::Mbr => Err("this disk has an MBR table; only GPT can be changed"),
        None => Err("the disk has no partition table; make one with `parted <disk> mklabel gpt`"),
    }
}

fn guid() -> [u8; 16] {
    let mut g = [0u8; 16];
    crate::userspace::plum::account::random_bytes(&mut g);
    g[7] = g[7] & 0x0F | 0x40;
    g[8] = g[8] & 0x3F | 0x80;
    g
}

/// Partition names that the system takes for its own at boot are refused: a partition called
/// AETERNA gets the saved files of `/`.
fn set_name(e: &mut [u8], name: &str) -> Result<(), &'static str> {
    if name.to_ascii_uppercase().starts_with("AETERNA") { return Err("the name AETERNA is kept for the system partition"); }
    let u: Vec<u16> = name.encode_utf16().collect();
    if u.len() > 36 { return Err("the name is longer than 36 characters"); }
    e[56..128].fill(0);
    for (i, c) in u.iter().enumerate() { e[56 + i * 2..58 + i * 2].copy_from_slice(&c.to_le_bytes()); }
    Ok(())
}

/// Write a new, empty GPT. Everything on the disk becomes unreachable.
pub fn make_gpt(disk: usize) -> Result<(), &'static str> {
    let m = mul(disk);
    let n = total(disk) / m;
    let secs = (128 * 128) as u64 / (512 * m);
    if n * m < 4 * ALIGN { return Err("the disk is too small"); }
    let mut hdr = vec![0u8; 512 * m as usize];
    hdr[..8].copy_from_slice(b"EFI PART");
    for (o, v) in [(8, 0x0001_0000), (12, 92), (80, 128), (84, 128)] { w32(&mut hdr, o, v); }
    for (o, v) in [(24, 1), (32, n - 1), (40, 2 + secs), (48, n - 2 - secs), (72, 2)] { w64(&mut hdr, o, v); }
    hdr[56..72].copy_from_slice(&guid());
    let mut mbr = vec![0u8; 512 * m as usize];
    mbr[446..454].copy_from_slice(&[0, 0, 2, 0, 0xEE, 0xFF, 0xFF, 0xFF]);
    w32(&mut mbr, 454, 1);
    w32(&mut mbr, 458, (n - 1).min(u32::MAX as u64) as u32);
    mbr[510] = 0x55;
    mbr[511] = 0xAA;
    if !drivers::write(disk, 0, m as u32, &mbr) { return Err("the disk does not take writes"); }
    Gpt { mul: m, hdr, ents: vec![0u8; 128 * 128], ent_sz: 128, from_backup: false }.write(disk)?;
    refresh_nodes(disk);
    Ok(())
}

/// Add a partition; the range must lie in a free one. Returns its number.
pub fn add(disk: usize, name: &str, start: u64, sectors: u64) -> Result<u32, &'static str> {
    let mut g = edit(disk)?;
    if sectors == 0 || !g.table().free().iter().any(|&(a, n)| start >= a && start + sectors <= a + n) {
        return Err("this range is not free");
    }
    let m = g.mul;
    let i = (0..g.count()).find(|&i| g.slot(i)[..16] == [0; 16]).ok_or("the table is full")?;
    let e = g.slot(i);
    e.fill(0);
    e[..16].copy_from_slice(&LINUX);
    e[16..32].copy_from_slice(&guid());
    w64(e, 32, start / m);
    w64(e, 40, (start + sectors) / m - 1);
    set_name(e, name)?;
    g.write(disk)?;
    refresh_nodes(disk);
    Ok(i as u32 + 1)
}

fn change(disk: usize, num: u32, f: impl FnOnce(&mut [u8]) -> Result<(), &'static str>) -> Result<(), &'static str> {
    let mut g = edit(disk)?;
    let i = num as usize;
    if i == 0 || i > g.count() || g.slot(i - 1)[..16] == [0; 16] { return Err("there is no partition with this number"); }
    f(g.slot(i - 1))?;
    g.write(disk)?;
    refresh_nodes(disk);
    Ok(())
}

pub fn remove(disk: usize, num: u32) -> Result<(), &'static str> {
    change(disk, num, |e| { e.fill(0); Ok(()) })
}

pub fn rename(disk: usize, num: u32, name: &str) -> Result<(), &'static str> {
    change(disk, num, |e| set_name(e, name))
}

/// Set the type after formatting, so that other systems know what is inside. The EFI system
/// partition keeps its type.
pub fn set_type(disk: usize, num: u32, t: &[u8; 16]) -> Result<(), &'static str> {
    if edit(disk)?.table().parts.iter().any(|p| p.num == num && p.type_name == "EFI system") { return Ok(()); }
    change(disk, num, |e| { e[..16].copy_from_slice(t); Ok(()) })
}

// ─── Names of devices ───────────────────────────────────────────────────────

pub fn disk_path(disk: usize) -> String { format!("/dev/{}", drivers::dev_name_for_index(disk)) }

pub fn part_path(disk: usize, num: u32) -> String {
    let d = disk_path(disk);
    if d.ends_with(|c: char| c.is_ascii_digit()) { format!("{}p{}", d, num) } else { format!("{}{}", d, num) }
}

/// `/dev/sda`, `sda2`, `/dev/nvme0n1p3` -> disk and number of the partition.
pub fn find(dev: &str) -> Option<(usize, Option<u32>)> {
    let name = dev.strip_prefix("/dev/").unwrap_or(dev);
    for i in 0..drivers::disk_count() {
        let d = drivers::dev_name_for_index(i);
        let Some(rest) = name.strip_prefix(d) else { continue };
        if rest.is_empty() { return Some((i, None)); }
        let num = if d.ends_with(|c: char| c.is_ascii_digit()) { rest.strip_prefix('p') } else { Some(rest) };
        match num.and_then(|n| n.parse().ok()) {
            Some(n) => return Some((i, Some(n))),
            None => continue,
        }
    }
    None
}

/// Make the nodes in /dev match the partitions of the disk.
pub fn refresh_nodes(disk: usize) {
    let parts = table(disk).parts;
    for n in 1..=128 {
        let p = part_path(disk, n);
        let there = crate::fs::exists(&p);
        match (parts.iter().any(|x| x.num == n), there) {
            (true, false) => { crate::fs::write_file(&p, b"block:partition"); }
            (false, true) => { crate::fs::remove(&p); }
            _ => {}
        }
    }
}

// ─── What is inside ─────────────────────────────────────────────────────────

pub const AETERNA: &str = "AeternaFS";
pub const SYSTEM: &str = "ospab.os system";
pub const UNKNOWN: &str = "unknown data";

/// What a range of the disk holds. None: its start is empty.
pub fn probe(disk: usize, start: u64, sectors: u64) -> Option<&'static str> {
    if sectors < 136 { return None; }
    let Some(b) = read(disk, start, 136) else { return Some(UNKNOWN) };
    let at = |o: usize, s: &[u8]| b[o..].starts_with(s);
    let boot = at(510, &[0x55, 0xAA]);
    Some(if at(4, b"AETERNA2") || at(4096 + 4, b"AETERNA2") { AETERNA }
    else if at(0, b"AETERNA ") { SYSTEM }
    else if at(3, b"NTFS    ") { "NTFS" }
    else if at(3, b"-FVE-FS-") { "BitLocker" }
    else if at(3, b"EXFAT   ") { "exFAT" }
    else if boot && at(82, b"FAT32") { "FAT32" }
    else if boot && at(54, b"FAT16") { "FAT16" }
    else if boot && (at(54, b"FAT12") || at(54, b"FAT  ")) { "FAT12" }
    else if at(0, b"XFSB") { "XFS" }
    else if at(0, b"LUKS\xBA\xBE") { "LUKS" }
    else if at(1024 + 56, &[0x53, 0xEF]) { "ext2/3/4" }
    else if at(65536 + 64, b"_BHRfS_M") { "Btrfs" }
    else if at(4086, b"SWAPSPACE2") { "swap" }
    else if b.iter().all(|&x| x == 0) { return None }
    else { UNKNOWN })
}
