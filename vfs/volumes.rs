/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab

Disks that the user mounts and unmounts (docs/en/disks.md): which device is where, and the
kernel side of the FAT driver (crate `fs/fat`).

One partition is never mounted twice, and nothing formats or removes a mounted one
(`in_use`). The persistent layer of `/` is not in this list, but `in_use` knows it.
*/

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use oos_fat::{Error, Fat, MakeKind};

use super::aeternafs::{self, AeFs};
use super::{DirEntry, FileSystem, NodeType, Times};
use crate::core::sync::Mutex;
use crate::drivers::{self, parttab};

// ─── FAT ────────────────────────────────────────────────────────────────────

struct Range {
    disk: usize,
    start: u64,
    sectors: u64,
}

impl oos_fat::Disk for Range {
    fn sectors(&self) -> u64 { self.sectors }
    fn read(&mut self, s: u64, b: &mut [u8]) -> bool {
        let n = b.len() as u64 / 512;
        s + n <= self.sectors && (0..2).any(|_| drivers::read(self.disk, self.start + s, n as u32, b))
    }
    fn write(&mut self, s: u64, b: &[u8]) -> bool {
        let n = b.len() as u64 / 512;
        s + n <= self.sectors && drivers::write(self.disk, self.start + s, n as u32, b)
    }
    fn flush(&mut self) -> bool { drivers::flush(self.disk) }
}

fn clock() -> (u16, u16) {
    let t = crate::time::to_civil(crate::time::now());
    oos_fat::dos_time(t.year, t.month, t.day, t.hour, t.minute, t.second)
}

pub struct FatFs {
    vol: Mutex<Option<Fat<Range>>>,
    /// Written since the last flush of the disk.
    dirty: AtomicBool,
}

impl FatFs {
    fn run<T>(&self, write: bool, f: impl FnOnce(&mut Fat<Range>) -> Result<T, Error>) -> Option<T> {
        let mut g = self.vol.lock();
        let v = g.as_mut()?;
        if write {
            v.set_clock(clock());
            self.dirty.store(true, Ordering::Release);
        }
        match f(v) {
            Ok(r) => Some(r),
            Err(e) => {
                if matches!(e, Error::Io | Error::Corrupt) {
                    crate::arch::x86_64::serial::write_str(&format!("[FAT] {}\r\n", e));
                }
                None
            }
        }
    }

    fn flush(&self, block: bool) -> bool {
        let mut g = if block { self.vol.lock() } else { match self.vol.try_lock() { Some(g) => g, None => return false } };
        let Some(v) = g.as_mut() else { return false };
        if !self.dirty.load(Ordering::Acquire) { return true; }
        let ok = v.flush().is_ok();
        if ok { self.dirty.store(false, Ordering::Release); }
        ok
    }
}

fn entry(i: oos_fat::Info) -> DirEntry {
    DirEntry { name: i.name, node_type: if i.is_dir { NodeType::Directory } else { NodeType::File }, size: i.size as usize }
}

impl FileSystem for FatFs {
    fn sync_path(&self, _path: &str) -> Option<Result<(), ()>> {
        Some(self.flush(true).then_some(()).ok_or(()))
    }

    fn name(&self) -> &str { "fat" }
    fn read_at(&self, path: &str, offset: usize, buf: &mut [u8]) -> Option<usize> {
        self.run(false, |v| v.read(path, offset as u64, buf))
    }
    fn read_file(&self, path: &str) -> Option<Vec<u8>> {
        self.run(false, |v| {
            let i = v.stat(path)?;
            if i.is_dir { return Err(Error::IsDir); }
            let mut b = Vec::new();
            // A file may be larger than the memory of the computer.
            b.try_reserve_exact(i.size as usize).map_err(|_| Error::TooBig)?;
            b.resize(i.size as usize, 0);
            v.read(path, 0, &mut b)?;
            Ok(b)
        })
    }
    fn write_at(&self, path: &str, offset: usize, data: &[u8]) -> bool {
        self.run(true, |v| v.write(path, offset as u64, data)).is_some()
    }
    fn write_file(&self, path: &str, data: &[u8]) -> bool { self.run(true, |v| v.replace(path, data)).is_some() }
    fn append_file(&self, path: &str, data: &[u8]) -> bool { self.run(true, |v| v.append(path, data)).is_some() }
    fn readdir(&self, path: &str) -> Option<Vec<DirEntry>> {
        let mut l: Vec<DirEntry> = self.run(false, |v| v.list(path))?.into_iter().map(entry).collect();
        l.sort_by(|a, b| (a.node_type == NodeType::File).cmp(&(b.node_type == NodeType::File)).then_with(|| a.name.cmp(&b.name)));
        Some(l)
    }
    fn mkdir(&self, path: &str) -> bool { self.run(true, |v| v.mkdir(path)).is_some() }
    fn touch(&self, path: &str) -> bool { self.run(true, |v| v.create(path)).is_some() }
    fn exists(&self, path: &str) -> bool { self.run(false, |v| v.stat(path)).is_some() }
    fn stat(&self, path: &str) -> Option<DirEntry> { self.run(false, |v| v.stat(path)).map(entry) }
    fn remove(&self, path: &str) -> bool { self.run(true, |v| v.remove(path)).is_some() }
    fn rename(&self, from: &str, to: &str) -> bool { self.run(true, |v| v.rename(from, to)).is_some() }
    fn truncate(&self, path: &str, size: usize) -> bool { self.run(true, |v| v.truncate(path, size as u64)).is_some() }
    fn times(&self, path: &str) -> Option<Times> {
        let i = self.run(false, |v| v.stat(path))?;
        // FAT12/16 has no entry for the root directory.
        if i.date == 0 { return None; }
        let (y, mo, d, h, mi, s) = oos_fat::civil_time(i.date, i.time);
        let t = crate::time::from_civil(y, mo, d, h, mi, s);
        Some(Times { atime: t, mtime: t, ctime: t })
    }
    /// FAT keeps one time with a step of two seconds.
    fn set_times(&self, path: &str, _atime: i64, mtime: i64) -> bool {
        let t = crate::time::to_civil(mtime);
        let when = oos_fat::dos_time(t.year, t.month, t.day, t.hour, t.minute, t.second);
        self.run(true, |v| v.set_mtime(path, when)).is_some()
    }
}

/// `mount -r`: nothing on the volume changes.
struct ReadOnly(&'static dyn FileSystem);

impl FileSystem for ReadOnly {
    fn name(&self) -> &str { self.0.name() }
    fn read_at(&self, path: &str, offset: usize, buf: &mut [u8]) -> Option<usize> { self.0.read_at(path, offset, buf) }
    fn read_file(&self, path: &str) -> Option<Vec<u8>> { self.0.read_file(path) }
    fn write_at(&self, _: &str, _: usize, _: &[u8]) -> bool { false }
    fn write_file(&self, _: &str, _: &[u8]) -> bool { false }
    fn append_file(&self, _: &str, _: &[u8]) -> bool { false }
    fn readdir(&self, path: &str) -> Option<Vec<DirEntry>> { self.0.readdir(path) }
    fn mkdir(&self, _: &str) -> bool { false }
    fn touch(&self, _: &str) -> bool { false }
    fn exists(&self, path: &str) -> bool { self.0.exists(path) }
    fn stat(&self, path: &str) -> Option<DirEntry> { self.0.stat(path) }
    fn remove(&self, _: &str) -> bool { false }
    fn truncate(&self, _: &str, _: usize) -> bool { false }
    fn times(&self, path: &str) -> Option<Times> { self.0.times(path) }
}

// ─── The list ───────────────────────────────────────────────────────────────

#[derive(Clone, Copy)]
enum Vol {
    Aeterna(&'static AeFs),
    Fat(&'static FatFs),
}

#[derive(Clone)]
pub struct Mounted {
    pub device: String,
    pub dir: String,
    pub disk: usize,
    pub read_only: bool,
    start: u64,
    sectors: u64,
    vol: Vol,
}

pub struct Usage {
    pub fs: String,
    pub label: String,
    pub total: u64,
    pub free: u64,
}

impl Mounted {
    pub fn usage(&self) -> Option<Usage> {
        match self.vol {
            Vol::Aeterna(v) => v.info().map(|i| Usage { fs: "aeternafs".into(), label: i.label, total: i.total_blocks * 4096, free: i.free_blocks * 4096 }),
            Vol::Fat(v) => v.run(false, |f| f.statfs()).map(|s| Usage { fs: format!("{:?}", s.kind).to_lowercase(), label: s.label, total: s.total, free: s.free }),
        }
    }
}

static MOUNTED: Mutex<Vec<Mounted>> = Mutex::new(Vec::new());

pub fn mounted() -> Vec<Mounted> { MOUNTED.lock().clone() }

/// The directory through which a range of a disk is in use; `/` for the system's own files.
pub fn in_use(disk: usize, start: u64, sectors: u64) -> Option<String> {
    in_use_by(&MOUNTED.lock(), disk, start, sectors)
}

fn in_use_by(list: &[Mounted], disk: usize, start: u64, sectors: u64) -> Option<String> {
    let hit = |a: u64, n: u64| start < a + n && a < start + sectors;
    if let Some(v) = aeternafs::root_volume() {
        if v.disk_index() == disk {
            match super::disk_sync::area(disk) {
                Some(a) if !hit(a.legacy_lba, a.v2_lba + a.v2_sectors - a.legacy_lba) => {}
                _ => return Some("/".into()),
            }
        }
    }
    list.iter().find(|m| m.disk == disk && hit(m.start, m.sectors)).map(|m| m.dir.clone())
}

/// Mount a partition. The directory is created when missing.
pub fn mount(device: &str, disk: usize, start: u64, sectors: u64, dir: &str, read_only: bool) -> Result<(), String> {
    let mut list = MOUNTED.lock();
    if let Some(d) = in_use_by(&list, disk, start, sectors) { return Err(format!("{} is already mounted on {}", device, d)); }
    if matches!(dir, "/" | "/dev" | "/proc" | "/sys" | "/etc" | "/bin" | "/usr" | "/home" | "/tmp") || super::mounts().iter().any(|m| m == dir) {
        return Err(format!("{} is in use by the system", dir));
    }
    match super::stat(dir) {
        Some(e) if e.node_type != NodeType::Directory => return Err(format!("{} is not a directory", dir)),
        Some(_) => {}
        None => if !super::mkdir(dir) { return Err(format!("cannot create the directory {}", dir)); },
    }
    let (vol, fs): (Vol, &'static dyn FileSystem) = match parttab::probe(disk, start, sectors) {
        Some(parttab::AETERNA) | Some(parttab::SYSTEM) => {
            // The partition of an installed system keeps its volume behind the old save area.
            let inner = (start + super::disk_sync::ROOT_SKIP + super::disk_sync::LEGACY_SECTORS + 7) & !7;
            let at = [start, inner].into_iter().find(|&a| a < start + sectors && aeternafs::has_v2_magic(disk, a))
                .ok_or_else(|| format!("{}: there is no AeternaFS volume", device))?;
            let v = aeternafs::mount_raw(disk, at, start + sectors - at).map_err(|e| format!("{}: {}", device, e))?;
            let v = AeFs::register(v, "aeternafs", disk, false);
            (Vol::Aeterna(v), v)
        }
        Some(k) if k.starts_with("FAT") => {
            let v = Fat::mount(Range { disk, start, sectors }).map_err(|e| format!("{}: {}", device, e))?;
            let v: &'static FatFs = alloc::boxed::Box::leak(alloc::boxed::Box::new(FatFs { vol: Mutex::new(Some(v)), dirty: AtomicBool::new(false) }));
            (Vol::Fat(v), v)
        }
        Some(parttab::UNKNOWN) => return Err(format!("{}: no file system that ospab.os knows", device)),
        Some(k) => return Err(format!("{} holds {}; ospab.os can mount AeternaFS and FAT", device, k)),
        None => return Err(format!("{} is empty; make a file system with `mkfs {}`", device, device)),
    };
    let top: &'static dyn FileSystem = if read_only { alloc::boxed::Box::leak(alloc::boxed::Box::new(ReadOnly(fs))) } else { fs };
    let m = Mounted { device: device.into(), dir: dir.into(), disk, read_only, start, sectors, vol };
    if !super::mount(dir, top) {
        close(&m);
        return Err("too many mounts".into());
    }
    list.push(m);
    Ok(())
}

fn close(m: &Mounted) -> bool {
    match m.vol {
        Vol::Aeterna(v) => v.close(),
        Vol::Fat(v) => {
            if !v.flush(true) { return false; }
            *v.vol.lock() = None;
            true
        }
    }
}

/// Write everything and let the device go. `what`: the directory or the device.
pub fn unmount(what: &str, cwd: &str) -> Result<String, String> {
    let mut list = MOUNTED.lock();
    let i = list.iter().position(|m| m.dir == what || m.device == what).ok_or_else(|| format!("{} is not mounted", what))?;
    let dir = list[i].dir.clone();
    let below = |p: &str| p.strip_prefix(dir.as_str()).is_some_and(|r| r.is_empty() || r.starts_with('/'));
    if let Some(m) = super::mounts().iter().find(|m| **m != dir && below(m)) {
        return Err(format!("{} is busy: {} is mounted inside", dir, m));
    }
    if below(cwd) { return Err(format!("{} is busy: you are in it, go elsewhere first (cd)", dir)); }
    if let Some(pid) = crate::core::scheduler::who_has_open(&below) {
        return Err(format!("{} is busy: process {} has a file open there (see `ps`)", dir, pid));
    }
    let fs = super::unmount(&dir).ok_or_else(|| format!("{} is not mounted", dir))?;
    if !close(&list[i]) {
        super::mount(&dir, fs);
        return Err(format!("{}: the last changes cannot be written; it stays mounted", dir));
    }
    Ok(list.remove(i).device)
}

/// Make an empty FAT volume. `None`: FAT32 if the partition is large enough, else FAT16.
pub fn make_fat(disk: usize, start: u64, sectors: u64, kind: Option<MakeKind>, label: &str) -> Result<MakeKind, String> {
    let mut r = Range { disk, start, sectors };
    let kind = kind.unwrap_or(if sectors >= 512 * 2048 { MakeKind::Fat32 } else { MakeKind::Fat16 });
    let mut id = [0u8; 4];
    crate::userspace::plum::account::random_bytes(&mut id);
    oos_fat::format(&mut r, kind, label, start, u32::from_le_bytes(id), clock()).map(|_| kind).map_err(|e| match e {
        Error::NoSpace => "the partition is too small for this kind of FAT (FAT32: 34 MiB, FAT16: 3 MiB)".into(),
        Error::TooBig => "the partition is too large for this kind of FAT".into(),
        e => format!("{}", e),
    })
}

// ─── Saving ─────────────────────────────────────────────────────────────────

fn fats() -> Vec<&'static FatFs> {
    MOUNTED.lock().iter().filter_map(|m| if let Vol::Fat(v) = m.vol { Some(v) } else { None }).collect()
}

pub fn any_dirty() -> bool { fats().iter().any(|v| v.dirty.load(Ordering::Acquire)) }

/// FAT volumes are written at once; this empties the write caches of the disks.
pub fn sync_all() -> bool { fats().iter().fold(true, |ok, v| v.flush(true) && ok) }

/// Every second and before power-off, perhaps from an interrupt: never waits.
pub fn tick() {
    let Some(l) = MOUNTED.try_lock() else { return };
    for m in l.iter() { if let Vol::Fat(v) = m.vol { v.flush(false); } }
}

pub fn flush_for_power() { tick(); }
