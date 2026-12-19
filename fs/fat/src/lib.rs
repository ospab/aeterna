/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab

FAT12, FAT16 and FAT32 with long names (docs/en/disks.md).

`Fat` works on paths ("/dir/file") over any `Disk` of 512-byte sectors. Names are compared
without case, as Windows does. Every change is on the disk when the call returns, in an order
that loses at most free space when the power goes: data, then the table, then the directory
entry. `flush` writes the free-space hint and empties the write cache of the disk.

The table is read in pages on demand, so a volume of any size mounts at once.
*/
#![no_std]
extern crate alloc;

mod dir;
mod format;

use alloc::collections::BTreeMap;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use dir::Ent;
pub use format::{format, MakeKind};

pub trait Disk {
    /// Size in 512-byte sectors.
    fn sectors(&self) -> u64;
    fn read(&mut self, sector: u64, buf: &mut [u8]) -> bool;
    fn write(&mut self, sector: u64, data: &[u8]) -> bool;
    fn flush(&mut self) -> bool;
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Io,
    NotFat,
    Corrupt,
    NotFound,
    Exists,
    NotDir,
    IsDir,
    NotEmpty,
    NoSpace,
    BadName,
    TooBig,
    ReadOnly,
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        f.write_str(match self {
            Error::Io => "the disk reports an error",
            Error::NotFat => "not a FAT volume",
            Error::Corrupt => "the volume is damaged",
            Error::NotFound => "not found",
            Error::Exists => "already exists",
            Error::NotDir => "not a directory",
            Error::IsDir => "is a directory",
            Error::NotEmpty => "the directory is not empty",
            Error::NoSpace => "no space left",
            Error::BadName => "FAT does not allow this name",
            Error::TooBig => "FAT files end at 4 GiB",
            Error::ReadOnly => "the file is read-only",
        })
    }
}

pub type Result<T> = core::result::Result<T, Error>;

/// A nonempty write must end at a size the directory entry can store.
fn write_end(off: u64, len: usize) -> Result<Option<u32>> {
    if len == 0 { return Ok(None); }
    let len = u64::try_from(len).map_err(|_| Error::TooBig)?;
    let end = off.checked_add(len).ok_or(Error::TooBig)?;
    u32::try_from(end).map(Some).map_err(|_| Error::TooBig)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Fat12,
    Fat16,
    Fat32,
}

#[derive(Clone, Debug)]
pub struct Info {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    /// Last change (`civil_time`); the root directory has none: 0.
    pub date: u16,
    pub time: u16,
}

#[derive(Clone, Debug)]
pub struct Stat {
    pub kind: Kind,
    pub label: String,
    pub total: u64,
    pub free: u64,
}

const PAGE: u64 = 4096;
/// Pages of the table kept in memory (1 MiB).
const MAX_PAGES: usize = 256;
/// Directories kept in memory.
const MAX_DIRS: usize = 16;
/// 65536 entries: the limit of the format.
const MAX_DIR_BYTES: usize = 65536 * 32;
/// Largest single transfer.
const MAX_IO: usize = 64 * 1024;

struct Page {
    data: Vec<u8>,
    dirty: bool,
}

/// Position in a cluster chain, so that reading on does not start at the first cluster.
#[derive(Clone, Copy)]
struct Pos {
    first: u32,
    index: u32,
    cluster: u32,
}

pub struct Fat<D: Disk> {
    dev: D,
    kind: Kind,
    /// Bytes of a cluster.
    cb: u64,
    fat_off: u64,
    fat_bytes: u64,
    /// Copies of the table that are written; the first one is read.
    copies: Vec<u64>,
    root_off: u64,
    root_len: u64,
    /// First cluster of the root directory; 0 is the fixed root of FAT12/16.
    root: u32,
    data_off: u64,
    clusters: u32,
    fsinfo: Option<u64>,
    free: Option<u32>,
    fsinfo_stale: bool,
    hint: u32,
    label: String,
    pages: BTreeMap<u64, Page>,
    dirs: Vec<(u32, Vec<u8>)>,
    pos: Vec<Pos>,
    date: u16,
    time: u16,
}

pub(crate) fn le16(b: &[u8], o: usize) -> u16 {
    u16::from_le_bytes([b[o], b[o + 1]])
}
pub(crate) fn le32(b: &[u8], o: usize) -> u32 {
    u32::from_le_bytes([b[o], b[o + 1], b[o + 2], b[o + 3]])
}

/// Date and time of a directory entry.
pub fn dos_time(year: i64, month: u32, day: u32, hour: u32, minute: u32, second: u32) -> (u16, u16) {
    let y = (year.clamp(1980, 2107) - 1980) as u16;
    (y << 9 | (month as u16) << 5 | day as u16, (hour as u16) << 11 | (minute as u16) << 5 | (second / 2) as u16)
}

/// The reverse of `dos_time`: year, month, day, hour, minute, second.
pub fn civil_time(date: u16, time: u16) -> (i64, u32, u32, u32, u32, u32) {
    let (d, t) = (date as u32, time as u32);
    (1980 + (d >> 9) as i64, (d >> 5 & 15).clamp(1, 12), (d & 31).max(1), (t >> 11).min(23), (t >> 5 & 63).min(59), ((t & 31) * 2).min(59))
}

enum Node {
    Root,
    /// Directory that holds the entry, and the entry.
    Ent(u32, Ent),
}

fn parts(path: &str) -> impl Iterator<Item = &str> {
    path.split('/').filter(|c| !c.is_empty() && *c != ".")
}

/// Path of the parent and the last name. None for the root.
fn split(path: &str) -> Option<(&str, &str)> {
    let p = path.trim_end_matches('/');
    let (d, n) = p.rsplit_once('/').unwrap_or(("", p));
    if n.is_empty() || n == "." || n == ".." { None } else { Some((d, n)) }
}

impl<D: Disk> Fat<D> {
    pub fn mount(mut dev: D) -> Result<Fat<D>> {
        let mut b = [0u8; 512];
        if !dev.read(0, &mut b) { return Err(Error::Io); }
        if b[510] != 0x55 || b[511] != 0xAA || &b[3..11] == b"NTFS    " || &b[3..11] == b"EXFAT   " {
            return Err(Error::NotFat);
        }
        let bps = le16(&b, 11) as u64;
        let spc = b[13] as u64;
        let reserved = le16(&b, 14) as u64;
        let nfats = b[16] as u64;
        let root_entries = le16(&b, 17) as u64;
        let total = if le16(&b, 19) != 0 { le16(&b, 19) as u64 } else { le32(&b, 32) as u64 };
        let fat32 = le16(&b, 22) == 0;
        let fat_secs = if fat32 { le32(&b, 36) as u64 } else { le16(&b, 22) as u64 };
        if !(512..=4096).contains(&bps) || !bps.is_power_of_two() || !spc.is_power_of_two()
            || reserved == 0 || nfats == 0 || nfats > 4 || fat_secs == 0 || total == 0 {
            return Err(Error::NotFat);
        }
        if total * bps > dev.sectors() * 512 { return Err(Error::Corrupt); }
        let root_secs = (root_entries * 32).div_ceil(bps);
        let meta = reserved + nfats * fat_secs + root_secs;
        let mut clusters = total.checked_sub(meta).ok_or(Error::Corrupt)? / spc;
        let kind = if fat32 { Kind::Fat32 } else if clusters < 4085 { Kind::Fat12 } else { Kind::Fat16 };
        let fat_bytes = fat_secs * bps;
        let entries = match kind {
            Kind::Fat12 => fat_bytes * 2 / 3,
            Kind::Fat16 => fat_bytes / 2,
            Kind::Fat32 => fat_bytes / 4,
        };
        clusters = clusters.min(entries.saturating_sub(2)).min(0x0FFF_FFF0);
        if clusters == 0 { return Err(Error::NotFat); }
        let root = if fat32 { le32(&b, 44) } else { 0 };
        if fat32 && (root < 2 || root as u64 >= clusters + 2) { return Err(Error::Corrupt); }
        // Bit 7: only one copy of the table is in use.
        let flags = if fat32 { le16(&b, 40) } else { 0 };
        let copies: Vec<u64> = if flags & 0x80 != 0 { vec![(flags & 15) as u64] } else { (0..nfats).collect() };
        if copies[0] >= nfats { return Err(Error::Corrupt); }

        let (mut fsinfo, mut free, mut hint) = (None, None, 2);
        if fat32 {
            let at = le16(&b, 48) as u64;
            let mut s = [0u8; 512];
            if at != 0 && at < reserved && dev.read(at * bps / 512, &mut s)
                && le32(&s, 0) == 0x4161_5252 && le32(&s, 484) == 0x6141_7272 {
                fsinfo = Some(at * bps);
                free = Some(le32(&s, 488)).filter(|f| *f as u64 <= clusters);
                hint = le32(&s, 492);
                if hint < 2 || hint as u64 >= clusters + 2 { hint = 2; }
            }
        }
        let l = if fat32 { 71 } else { 43 };
        let label: String = b[l..l + 11].iter().map(|c| dir::oem(*c)).collect();
        let label = String::from(label.trim_end());
        Ok(Fat {
            dev, kind, cb: bps * spc,
            fat_off: reserved * bps, fat_bytes, copies,
            root_off: (reserved + nfats * fat_secs) * bps, root_len: root_secs * bps, root,
            data_off: meta * bps, clusters: clusters as u32,
            fsinfo, free, fsinfo_stale: false, hint,
            label: if label == "NO NAME" { String::new() } else { label },
            pages: BTreeMap::new(), dirs: Vec::new(), pos: Vec::new(),
            date: 0x21, time: 0,
        })
    }

    /// Date and time for the entries written from now on (`dos_time`).
    pub fn set_clock(&mut self, (date, time): (u16, u16)) {
        (self.date, self.time) = (date, time);
    }

    /// The device back, for tests.
    pub fn into_disk(self) -> D { self.dev }

    // ─── Bytes of the device ────────────────────────────────────────────────

    fn rd(&mut self, off: u64, buf: &mut [u8]) -> Result<()> {
        let mut done = 0;
        while done < buf.len() {
            let pos = off + done as u64;
            let (sec, skip, left) = (pos / 512, (pos % 512) as usize, buf.len() - done);
            if skip == 0 && left >= 512 {
                let n = (left & !511).min(MAX_IO);
                if !self.dev.read(sec, &mut buf[done..done + n]) { return Err(Error::Io); }
                done += n;
            } else {
                let mut s = [0u8; 512];
                if !self.dev.read(sec, &mut s) { return Err(Error::Io); }
                let n = left.min(512 - skip);
                buf[done..done + n].copy_from_slice(&s[skip..skip + n]);
                done += n;
            }
        }
        Ok(())
    }

    fn wr(&mut self, off: u64, data: &[u8]) -> Result<()> {
        let mut done = 0;
        while done < data.len() {
            let pos = off + done as u64;
            let (sec, skip, left) = (pos / 512, (pos % 512) as usize, data.len() - done);
            if skip == 0 && left >= 512 {
                let n = (left & !511).min(MAX_IO);
                if !self.dev.write(sec, &data[done..done + n]) { return Err(Error::Io); }
                done += n;
            } else {
                let mut s = [0u8; 512];
                if !self.dev.read(sec, &mut s) { return Err(Error::Io); }
                let n = left.min(512 - skip);
                s[skip..skip + n].copy_from_slice(&data[done..done + n]);
                if !self.dev.write(sec, &s) { return Err(Error::Io); }
                done += n;
            }
        }
        Ok(())
    }

    // ─── The table ──────────────────────────────────────────────────────────

    fn page(&mut self, n: u64) -> Result<&mut Page> {
        if !self.pages.contains_key(&n) {
            if self.pages.len() >= MAX_PAGES {
                self.write_table()?;
                self.pages.clear();
            }
            let mut data = vec![0u8; PAGE.min(self.fat_bytes - n * PAGE) as usize];
            self.rd(self.fat_off + self.copies[0] * self.fat_bytes + n * PAGE, &mut data)?;
            self.pages.insert(n, Page { data, dirty: false });
        }
        Ok(self.pages.get_mut(&n).unwrap())
    }

    fn byte(&mut self, o: u64) -> Result<u8> {
        Ok(self.page(o / PAGE)?.data[(o % PAGE) as usize])
    }

    fn set_byte(&mut self, o: u64, v: u8) -> Result<()> {
        let p = self.page(o / PAGE)?;
        p.data[(o % PAGE) as usize] = v;
        p.dirty = true;
        Ok(())
    }

    fn get(&mut self, c: u32) -> Result<u32> {
        let c = c as u64;
        Ok(match self.kind {
            Kind::Fat12 => {
                let o = c + c / 2;
                let v = self.byte(o)? as u32 | (self.byte(o + 1)? as u32) << 8;
                if c & 1 != 0 { v >> 4 } else { v & 0xFFF }
            }
            Kind::Fat16 => le16(&self.page(c * 2 / PAGE)?.data, (c * 2 % PAGE) as usize) as u32,
            Kind::Fat32 => le32(&self.page(c * 4 / PAGE)?.data, (c * 4 % PAGE) as usize) & 0x0FFF_FFFF,
        })
    }

    fn set(&mut self, c: u32, v: u32) -> Result<()> {
        let c = c as u64;
        match self.kind {
            Kind::Fat12 => {
                let o = c + c / 2;
                let (a, b) = (self.byte(o)?, self.byte(o + 1)?);
                if c & 1 != 0 {
                    self.set_byte(o, a & 0x0F | (v << 4) as u8)?;
                    self.set_byte(o + 1, (v >> 4) as u8)
                } else {
                    self.set_byte(o, v as u8)?;
                    self.set_byte(o + 1, b & 0xF0 | (v >> 8 & 0x0F) as u8)
                }
            }
            Kind::Fat16 => {
                let p = self.page(c * 2 / PAGE)?;
                let o = (c * 2 % PAGE) as usize;
                p.data[o..o + 2].copy_from_slice(&(v as u16).to_le_bytes());
                p.dirty = true;
                Ok(())
            }
            Kind::Fat32 => {
                let p = self.page(c * 4 / PAGE)?;
                let o = (c * 4 % PAGE) as usize;
                let keep = le32(&p.data, o) & 0xF000_0000;
                p.data[o..o + 4].copy_from_slice(&(keep | v & 0x0FFF_FFFF).to_le_bytes());
                p.dirty = true;
                Ok(())
            }
        }
    }

    /// Write the changed pages to every copy of the table.
    fn write_table(&mut self) -> Result<()> {
        let dirty: Vec<u64> = self.pages.iter().filter(|(_, p)| p.dirty).map(|(n, _)| *n).collect();
        for n in dirty {
            let data = core::mem::take(&mut self.pages.get_mut(&n).unwrap().data);
            let mut r = Ok(());
            for i in 0..self.copies.len() {
                let off = self.fat_off + self.copies[i] * self.fat_bytes + n * PAGE;
                r = r.and(self.wr(off, &data));
            }
            let p = self.pages.get_mut(&n).unwrap();
            p.data = data;
            p.dirty = r.is_err();
            r?;
        }
        Ok(())
    }

    /// Cluster after `c`, None at the end of the chain.
    fn next(&mut self, c: u32) -> Result<Option<u32>> {
        let v = self.get(c)?;
        let end = match self.kind { Kind::Fat12 => 0xFF8, Kind::Fat16 => 0xFFF8, Kind::Fat32 => 0x0FFF_FFF8 };
        if v >= end { return Ok(None); }
        if v < 2 || v >= self.clusters + 2 { return Err(Error::Corrupt); }
        Ok(Some(v))
    }

    /// Go to cluster number `want` of a chain, or to its last one. Returns (number, cluster).
    fn walk(&mut self, first: u32, want: u32) -> Result<(u32, u32)> {
        if first < 2 || first >= self.clusters + 2 { return Err(Error::Corrupt); }
        let near = self.pos.iter().filter(|p| p.first == first && p.index <= want).max_by_key(|p| p.index);
        let (mut i, mut c) = near.map_or((0, first), |p| (p.index, p.cluster));
        while i < want {
            match self.next(c)? {
                Some(n) => c = n,
                None => break,
            }
            i += 1;
            if i > self.clusters { return Err(Error::Corrupt); }
        }
        self.pos.retain(|p| p.first != first);
        if self.pos.len() >= 8 { self.pos.remove(0); }
        self.pos.push(Pos { first, index: i, cluster: c });
        Ok((i, c))
    }

    fn cluster_at(&mut self, first: u32, i: u32) -> Result<u32> {
        match self.walk(first, i)? {
            (n, c) if n == i => Ok(c),
            _ => Err(Error::Corrupt), // the chain is shorter than the file
        }
    }

    /// A new chain of `n` clusters, put after the cluster `tail` if there is one.
    fn alloc(&mut self, n: u32, tail: Option<u32>) -> Result<u32> {
        let mut found: Vec<u32> = Vec::new();
        let mut c = tail.map_or(self.hint, |t| t + 1);
        for _ in 0..self.clusters {
            if found.len() as u32 == n { break; }
            if c < 2 || c >= self.clusters + 2 { c = 2; }
            if self.get(c)? == 0 { found.push(c); }
            c += 1;
        }
        if (found.len() as u32) < n { return Err(Error::NoSpace); }
        for (i, &c) in found.iter().enumerate() {
            let v = found.get(i + 1).copied().unwrap_or(0x0FFF_FFFF);
            self.set(c, v)?;
        }
        if let Some(t) = tail { self.set(t, found[0])?; }
        self.hint = found[found.len() - 1] + 1;
        self.free = self.free.map(|f| f.saturating_sub(n));
        self.fsinfo_stale = true;
        Ok(found[0])
    }

    fn free_chain(&mut self, first: u32) -> Result<()> {
        self.pos.clear();
        let mut c = first;
        for _ in 0..self.clusters {
            let n = self.next(c)?;
            self.set(c, 0)?;
            self.free = self.free.map(|f| (f + 1).min(self.clusters));
            self.fsinfo_stale = true;
            match n { Some(n) => c = n, None => return Ok(()) }
        }
        Err(Error::Corrupt)
    }

    fn cluster_off(&self, c: u32) -> u64 {
        self.data_off + (c as u64 - 2) * self.cb
    }

    /// Run `io(position on the disk, range of the buffer)` over `len` bytes of a chain,
    /// neighbouring clusters in one piece.
    fn each_run(&mut self, first: u32, off: u64, len: usize,
                io: &mut dyn FnMut(&mut Self, u64, core::ops::Range<usize>) -> Result<()>) -> Result<()> {
        let mut done = 0;
        while done < len {
            let pos = off + done as u64;
            let (i, skip) = ((pos / self.cb) as u32, pos % self.cb);
            let c = self.cluster_at(first, i)?;
            let mut n = self.cb - skip;
            let (mut last, mut k) = (c, i);
            while n < (len - done) as u64 && n < MAX_IO as u64 {
                let next = self.cluster_at(first, k + 1)?;
                if next != last + 1 { break; }
                (last, k) = (next, k + 1);
                n += self.cb;
            }
            let n = n.min((len - done) as u64) as usize;
            io(self, self.cluster_off(c) + skip, done..done + n)?;
            done += n;
        }
        Ok(())
    }

    fn rd_chain(&mut self, first: u32, off: u64, buf: &mut [u8]) -> Result<()> {
        self.each_run(first, off, buf.len(), &mut |s, at, r| s.rd(at, &mut buf[r]))
    }

    fn wr_chain(&mut self, first: u32, off: u64, data: &[u8]) -> Result<()> {
        self.each_run(first, off, data.len(), &mut |s, at, r| s.wr(at, &data[r]))
    }

    fn zero_chain(&mut self, first: u32, off: u64, len: u64) -> Result<()> {
        let zero = vec![0u8; MAX_IO.min(len as usize)];
        let mut done = 0;
        while done < len {
            let n = (len - done).min(zero.len() as u64);
            self.wr_chain(first, off + done, &zero[..n as usize])?;
            done += n;
        }
        Ok(())
    }

    // ─── Paths ──────────────────────────────────────────────────────────────

    fn find(&mut self, path: &str) -> Result<Node> {
        let mut cur = Node::Root;
        for name in parts(path) {
            let d = self.dir_id(&cur)?;
            let e = self.lookup(d, name)?.ok_or(Error::NotFound)?;
            cur = Node::Ent(d, e);
        }
        Ok(cur)
    }

    fn dir_id(&self, n: &Node) -> Result<u32> {
        match n {
            Node::Root => Ok(self.root),
            Node::Ent(_, e) if !e.is_dir() => Err(Error::NotDir),
            Node::Ent(_, e) if e.cluster < 2 || e.cluster >= self.clusters + 2 => Err(Error::Corrupt),
            Node::Ent(_, e) => Ok(e.cluster),
        }
    }

    fn find_file(&mut self, path: &str) -> Result<(u32, Ent)> {
        match self.find(path)? {
            Node::Ent(d, e) if !e.is_dir() => Ok((d, e)),
            _ => Err(Error::IsDir),
        }
    }

    pub fn stat(&mut self, path: &str) -> Result<Info> {
        Ok(match self.find(path)? {
            Node::Root => Info { name: String::new(), is_dir: true, size: 0, date: 0, time: 0 },
            Node::Ent(_, e) => e.info(),
        })
    }

    pub fn list(&mut self, path: &str) -> Result<Vec<Info>> {
        let n = self.find(path)?;
        let d = self.dir_id(&n)?;
        Ok(self.entries(d)?.iter().map(|e| e.info()).collect())
    }

    /// Bytes read: fewer than asked for at the end of the file.
    pub fn read(&mut self, path: &str, off: u64, buf: &mut [u8]) -> Result<usize> {
        let (_, e) = self.find_file(path)?;
        let n = (e.size as u64).saturating_sub(off).min(buf.len() as u64) as usize;
        if n > 0 { self.rd_chain(e.cluster, off, &mut buf[..n])?; }
        Ok(n)
    }

    /// Create the directory and the missing ones above it. No error if it is there.
    pub fn mkdir(&mut self, path: &str) -> Result<()> {
        self.mkdir_id(path).map(|_| ())
    }

    fn mkdir_id(&mut self, path: &str) -> Result<u32> {
        let mut d = self.root;
        for name in parts(path) {
            if let Some(e) = self.lookup(d, name)? {
                d = self.dir_id(&Node::Ent(d, e))?;
                continue;
            }
            dir::check_name(name)?;
            let c = self.alloc(1, None)?;
            let mut data = vec![0u8; self.cb as usize];
            let up = if d == self.root { 0 } else { d };
            data[..32].copy_from_slice(&self.raw(b".          ", 0x10, c, 0));
            data[32..64].copy_from_slice(&self.raw(b"..         ", 0x10, up, 0));
            self.wr(self.cluster_off(c), &data)?;
            self.write_table()?;
            if let Err(e) = self.add(d, name, 0x10, c, 0) {
                self.free_chain(c)?;
                self.write_table()?;
                return Err(e);
            }
            d = c;
        }
        Ok(d)
    }

    /// The file, created empty (with the directories above it) when missing.
    pub fn create(&mut self, path: &str) -> Result<()> {
        self.file(path).map(|_| ())
    }

    fn file(&mut self, path: &str) -> Result<(u32, Ent)> {
        match self.find_file(path) {
            Err(Error::NotFound) => {
                let (dir, name) = split(path).ok_or(Error::BadName)?;
                dir::check_name(name)?;
                let d = self.mkdir_id(dir)?;
                self.add(d, name, 0x20, 0, 0)?;
                self.lookup(d, name)?.map(|e| (d, e)).ok_or(Error::Corrupt)
            }
            r => r,
        }
    }

    /// Write at `off`; the file is created when missing and grows, with zeros up to `off`.
    pub fn write(&mut self, path: &str, off: u64, data: &[u8]) -> Result<()> {
        let end = write_end(off, data.len())?;
        let (d, e) = self.file(path)?;
        self.write_ent(d, e, off, end, data)
    }

    pub fn append(&mut self, path: &str, data: &[u8]) -> Result<()> {
        // Check the minimum possible end before creating a missing file.
        write_end(0, data.len())?;
        let (d, e) = self.file(path)?;
        let off = e.size as u64;
        let end = write_end(off, data.len())?;
        self.write_ent(d, e, off, end, data)
    }

    fn write_ent(&mut self, d: u32, mut e: Ent, off: u64, end: Option<u32>, data: &[u8]) -> Result<()> {
        if e.read_only() { return Err(Error::ReadOnly); }
        let Some(end) = end else { return Ok(()) };
        if end > e.size {
            let old = u64::from(e.size);
            let need = u64::from(end).div_ceil(self.cb) as u32;
            if e.cluster == 0 {
                e.cluster = self.alloc(need, None)?;
            } else {
                let (last, tail) = self.walk(e.cluster, need - 1)?;
                if last + 1 < need { self.alloc(need - last - 1, Some(tail))?; }
            }
            if off > old { self.zero_chain(e.cluster, old, off - old)?; }
            e.size = end;
        }
        self.wr_chain(e.cluster, off, data)?;
        self.write_table()?;
        self.update(d, &e)
    }

    /// Cut the file to `size` bytes or extend it with zeros. The file must exist.
    pub fn truncate(&mut self, path: &str, size: u64) -> Result<()> {
        if size > u32::MAX as u64 { return Err(Error::TooBig); }
        let (d, mut e) = self.find_file(path)?;
        if e.read_only() { return Err(Error::ReadOnly); }
        let (old, need) = (e.size as u64, size.div_ceil(self.cb) as u32);
        let mut gone = None;
        if size > old {
            if e.cluster == 0 {
                e.cluster = self.alloc(need, None)?;
            } else {
                let (last, tail) = self.walk(e.cluster, need - 1)?;
                if last + 1 < need { self.alloc(need - last - 1, Some(tail))?; }
            }
            self.zero_chain(e.cluster, old, size - old)?;
            self.write_table()?;
        } else if need == 0 {
            gone = Some(e.cluster).filter(|&c| c != 0);
            e.cluster = 0;
        } else {
            let (last, tail) = self.walk(e.cluster, need - 1)?;
            if last + 1 == need { gone = self.next(tail)?; }
            if gone.is_some() { self.set(tail, 0x0FFF_FFFF)?; }
        }
        e.size = size as u32;
        self.update(d, &e)?;
        if let Some(c) = gone { self.free_chain(c)?; }
        self.write_table()
    }

    /// Set the time of the last change (`dos_time`).
    pub fn set_mtime(&mut self, path: &str, (date, time): (u16, u16)) -> Result<()> {
        let Node::Ent(d, e) = self.find(path)? else { return Err(Error::IsDir) };
        self.stamp(d, &e, date, time)
    }

    /// Give the file new contents. The old ones stay until the new ones are on the disk,
    /// unless there is no room for both.
    pub fn replace(&mut self, path: &str, data: &[u8]) -> Result<()> {
        if data.len() as u64 > u32::MAX as u64 { return Err(Error::TooBig); }
        let (d, mut e) = self.file(path)?;
        if e.read_only() { return Err(Error::ReadOnly); }
        let n = (data.len() as u64).div_ceil(self.cb) as u32;
        let mut old = e.cluster;
        let mut new = 0;
        if n > 0 {
            new = match self.alloc(n, None) {
                Err(Error::NoSpace) if old != 0 => {
                    (e.cluster, e.size) = (0, 0);
                    self.update(d, &e)?;
                    self.free_chain(old)?;
                    old = 0;
                    self.write_table()?;
                    self.alloc(n, None)?
                }
                r => r?,
            };
            self.wr_chain(new, 0, data)?;
            self.write_table()?;
        }
        (e.cluster, e.size) = (new, data.len() as u32);
        self.update(d, &e)?;
        if old != 0 {
            self.free_chain(old)?;
            self.write_table()?;
        }
        Ok(())
    }

    /// Remove a file or an empty directory.
    pub fn remove(&mut self, path: &str) -> Result<()> {
        let Node::Ent(d, e) = self.find(path)? else { return Err(Error::IsDir) };
        if e.read_only() && !e.is_dir() { return Err(Error::ReadOnly); }
        if e.is_dir() {
            let id = self.dir_id(&Node::Ent(d, e.clone()))?;
            if !self.entries(id)?.is_empty() { return Err(Error::NotEmpty); }
            self.forget_dir(id);
        }
        self.erase(d, &e)?;
        if e.cluster != 0 {
            self.free_chain(e.cluster)?;
            self.write_table()?;
        }
        Ok(())
    }

    /// Move or rename. A file at the new place is replaced.
    pub fn rename(&mut self, from: &str, to: &str) -> Result<()> {
        let Node::Ent(d, e) = self.find(from)? else { return Err(Error::IsDir) };
        let (dir, name) = split(to).ok_or(Error::BadName)?;
        dir::check_name(name)?;
        if e.is_dir() && self.inside(e.cluster, dir)? { return Err(Error::Exists); }
        let td = self.mkdir_id(dir)?;
        if let Some(t) = self.lookup(td, name)? {
            if td == d && t.slot == e.slot {
                // Only the case of the name changes.
                self.erase(d, &e)?;
                return self.add(d, name, e.attr, e.cluster, e.size);
            }
            if e.is_dir() || t.is_dir() { return Err(Error::Exists); }
            if t.read_only() { return Err(Error::ReadOnly); }
            let mut n = t.clone();
            (n.attr, n.cluster, n.size) = (e.attr, e.cluster, e.size);
            self.update(td, &n)?;
            self.erase(d, &e)?;
            if t.cluster != 0 {
                self.free_chain(t.cluster)?;
                self.write_table()?;
            }
            return Ok(());
        }
        self.add(td, name, e.attr, e.cluster, e.size)?;
        self.erase(d, &e)?;
        if e.is_dir() && td != d {
            let up = if td == self.root { 0 } else { td };
            self.set_parent(e.cluster, up)?;
        }
        Ok(())
    }

    /// Does the path of existing directories `path` go through the directory `id`?
    fn inside(&mut self, id: u32, path: &str) -> Result<bool> {
        let mut d = self.root;
        for name in parts(path) {
            match self.lookup(d, name)? {
                Some(e) => d = self.dir_id(&Node::Ent(d, e))?,
                None => break,
            }
            if d == id { return Ok(true); }
        }
        Ok(false)
    }

    pub fn statfs(&mut self) -> Result<Stat> {
        let free = match self.free {
            Some(f) => f,
            None => {
                let mut n = 0;
                for c in 2..self.clusters + 2 {
                    if self.get(c)? == 0 { n += 1; }
                }
                self.free = Some(n);
                self.fsinfo_stale = true;
                n
            }
        };
        Ok(Stat { kind: self.kind, label: self.label.clone(), total: self.clusters as u64 * self.cb, free: free as u64 * self.cb })
    }

    /// Everything on the disk and out of its write cache.
    pub fn flush(&mut self) -> Result<()> {
        self.write_table()?;
        if let (Some(off), true) = (self.fsinfo, self.fsinfo_stale) {
            let mut s = [0u8; 512];
            self.rd(off, &mut s)?;
            s[488..492].copy_from_slice(&self.free.unwrap_or(0xFFFF_FFFF).to_le_bytes());
            s[492..496].copy_from_slice(&self.hint.to_le_bytes());
            self.wr(off, &s)?;
            self.fsinfo_stale = false;
        }
        if self.dev.flush() { Ok(()) } else { Err(Error::Io) }
    }
}

#[cfg(test)]
mod tests {
    use super::{write_end, Error};

    #[test]
    fn write_end_accepts_ordinary_and_largest_fat_sizes() {
        assert_eq!(write_end(512, 16), Ok(Some(528)));
        assert_eq!(write_end(u64::from(u32::MAX) - 1, 1), Ok(Some(u32::MAX)));
    }

    #[test]
    fn write_end_rejects_sizes_outside_the_supported_range() {
        assert_eq!(write_end(u64::from(u32::MAX), 1), Err(Error::TooBig));
        assert_eq!(write_end(u64::MAX, 1), Err(Error::TooBig));
    }

    #[test]
    fn empty_write_has_no_end() {
        assert_eq!(write_end(0, 0), Ok(None));
        assert_eq!(write_end(u64::from(u32::MAX), 0), Ok(None));
    }
}
