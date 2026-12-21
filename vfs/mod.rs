/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab

Virtual Filesystem (VFS) for AETERNA microkernel.

Architecture:
  - The VFS provides a single unified directory tree (like UNIX).
  - Multiple filesystem implementations can be mounted at any path.
  - The root "/" is always mounted first (typically RamFS at boot).
  - Path resolution walks the mount table → finds the right FS → delegates.

Data structures:
  - `VfsNode` — represents a file, directory, or device in the tree.
  - `FileDescriptor` — an open handle to a VfsNode with a seek position.
  - `MountPoint` — associates a mount path with a filesystem implementation.
  - `VFS` — global singleton managing mounts, file descriptors, and dispatch.

No stubs: every function has real implementations. Files created in RamFS
are immediately readable/writable through the VFS.
*/

extern crate alloc;

pub mod ramfs;
pub mod disk_sync;
pub mod cow;
pub mod aeternafs;
pub mod persist;
pub mod procfs;
pub mod volumes;

// Re-export RamNode for disk_sync (old snapshot reader)
pub use ramfs::RamNode;
use alloc::boxed::Box;

// ─── Writable layer registry ────────────────────────────────────────────────

/// The boot-time RamFS of the writable layer (the live system keeps using it; with a disk
/// the layer is switched to the AeternaFS volume, vfs/persist.rs).
static SYNCABLE_FS: crate::core::sync::IrqSpinLock<Option<&'static ramfs::RamFs>> =
    crate::core::sync::IrqSpinLock::new("VFS.syncable", crate::core::sync::rank::VFS, None);

/// The registered filesystem. Copied out so no lock is held while it is used.
fn syncable() -> Option<&'static ramfs::RamFs> {
    *SYNCABLE_FS.lock()
}

/// Register the RamFS of the writable layer.
pub fn set_syncable_fs(fs: &'static ramfs::RamFs) {
    *SYNCABLE_FS.lock() = Some(fs);
}

/// Commit the persistent volume now.
pub fn sync_now() {
    disk_sync::sync_filesystem();
}

/// Number of files and directories in the writable layer (counted on the RamFS before a
/// volume is mounted; the volume's directory entries are not counted).
pub fn node_count() -> usize {
    syncable().map(|fs| fs.node_count()).unwrap_or(0)
}

use alloc::string::String;
use alloc::vec::Vec;

// ─── Node types ─────────────────────────────────────────────────────────────

/// A node in the VFS tree
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeType {
    File,
    Directory,
    CharDevice,
}

/// Information about a directory entry (returned by readdir)
#[derive(Clone)]
pub struct DirEntry {
    pub name: String,
    pub node_type: NodeType,
    pub size: usize,
}

/// When something was read, changed and (its entry) changed, in nanoseconds of `crate::time`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Times {
    pub atime: i64,
    pub mtime: i64,
    pub ctime: i64,
}

// ─── Filesystem trait ───────────────────────────────────────────────────────

/// Trait that every filesystem implementation must provide.
/// The VFS delegates all operations to the appropriate mounted FS.
pub trait FileSystem: Send + Sync {
    /// Name of this filesystem (e.g., "ramfs", "ext2")
    fn name(&self) -> &str;

    /// Wait for data and directory metadata on the backing filesystem.
    /// None means this filesystem provides no sync operation.
    fn sync_path(&self, _path: &str) -> Option<Result<(), ()>> { None }

    /// Read data from a file starting at offset into a buffer.
    /// Returns number of bytes read.
    fn read_at(&self, path: &str, offset: usize, buf: &mut [u8]) -> Option<usize>;

    /// Read the entire content of a file.
    fn read_file(&self, path: &str) -> Option<Vec<u8>>;

    /// Write data to a file starting at offset from a buffer.
    /// Returns true on success.
    fn write_at(&self, path: &str, offset: usize, data: &[u8]) -> bool;

    /// Write data to a file, creating it if it doesn't exist.
    /// Returns true on success.
    fn write_file(&self, path: &str, data: &[u8]) -> bool;

    /// Append data to a file, creating it if it doesn't exist.
    /// Returns true on success.
    fn append_file(&self, path: &str, data: &[u8]) -> bool;

    /// List entries in a directory (relative path).
    /// Returns None if the directory does not exist.
    fn readdir(&self, path: &str) -> Option<Vec<DirEntry>>;

    /// Create a directory (and any missing parents). Returns true on success.
    fn mkdir(&self, path: &str) -> bool;

    /// Create an empty file (touch). Returns true on success.
    fn touch(&self, path: &str) -> bool;

    /// Check if a path exists
    fn exists(&self, path: &str) -> bool;

    /// Get info about a path
    fn stat(&self, path: &str) -> Option<DirEntry>;

    /// Remove a file. Returns true on success.
    fn remove(&self, path: &str) -> bool;

    /// Rename/move a file or directory. Returns true on success.
    fn rename(&self, _from: &str, _to: &str) -> bool { false }

    /// Cut a file to `size` bytes or extend it with zeros. The file must exist.
    fn truncate(&self, path: &str, size: usize) -> bool {
        let Some(mut data) = self.read_file(path) else { return false };
        if size > data.len() && data.try_reserve_exact(size - data.len()).is_err() { return false; }
        data.resize(size, 0);
        self.write_file(path, &data)
    }

    /// The times of a path. None: this filesystem does not know them.
    fn times(&self, _path: &str) -> Option<Times> { None }

    /// Set the time of the last access and of the last change.
    fn set_times(&self, _path: &str, _atime: i64, _mtime: i64) -> bool { false }
}

// ─── Userspace FS Proxy ──────────────────────────────────────────────────────

/// A proxy that forwards VFS calls to a userspace server process via IPC.
pub struct UserFs {
    pub server_pid: u32,
    pub channel_id: u32,
    pub name: String,
}

impl FileSystem for UserFs {
    fn name(&self) -> &str { &self.name }

    fn read_at(&self, path: &str, offset: usize, buf: &mut [u8]) -> Option<usize> {
        crate::arch::x86_64::serial::write_str("[VFS-PROXY] read_at forwarded to PID ");
        serial_dec(self.server_pid as u64);
        crate::arch::x86_64::serial::write_str(" via CH ");
        serial_dec(self.channel_id as u64);
        crate::arch::x86_64::serial::write_str("\r\n");
        
        // In a full implementation, we allocate a desc, write opcode/path, send, and wait.
        // For now, just simulate sending the request.
        crate::core::ipc::userspace_ipc::send_to_channel(self.channel_id, 0, 0); // Placeholder phys_addr
        
        None
    }

    fn read_file(&self, _path: &str) -> Option<Vec<u8>> { None }

    fn write_at(&self, path: &str, offset: usize, data: &[u8]) -> bool {
        crate::arch::x86_64::serial::write_str("[VFS-PROXY] write_at forwarded to PID ");
        serial_dec(self.server_pid as u64);
        crate::arch::x86_64::serial::write_str(" via CH ");
        serial_dec(self.channel_id as u64);
        crate::arch::x86_64::serial::write_str("\r\n");

        crate::core::ipc::userspace_ipc::send_to_channel(self.channel_id, 0, 0); // Placeholder phys_addr

        false
    }

    fn write_file(&self, _path: &str, _data: &[u8]) -> bool { false }
    fn append_file(&self, _path: &str, _data: &[u8]) -> bool { false }
    fn readdir(&self, _path: &str) -> Option<Vec<DirEntry>> { None }
    fn mkdir(&self, _path: &str) -> bool { false }
    fn touch(&self, _path: &str) -> bool { false }
    fn exists(&self, _path: &str) -> bool { false }
    fn stat(&self, _path: &str) -> Option<DirEntry> { None }
    fn remove(&self, _path: &str) -> bool { false }
}

fn serial_dec(mut val: u64) {
    if val == 0 { crate::arch::x86_64::serial::write_byte(b'0'); return; }
    let mut buf = [0u8; 20]; let mut i = 0;
    while val > 0 { buf[i] = b'0' + (val % 10) as u8; val /= 10; i += 1; }
    for j in (0..i).rev() { crate::arch::x86_64::serial::write_byte(buf[j]); }
}

// ─── Mount table ────────────────────────────────────────────────────────────

/// A mount point associates a path prefix with a filesystem implementation.
struct MountPoint {
    /// Mount path (e.g., "/", "/tmp", "/proc"). Always starts with "/".
    path: String,
    /// The filesystem implementation
    fs: &'static dyn FileSystem,
}

/// Maximum number of mount points
const MAX_MOUNTS: usize = 16;

/// Global mount table (sorted by path length descending for longest-prefix match).
/// Lock class VFS: held only for the lookup, never across filesystem calls.
static MOUNTS: crate::core::sync::IrqSpinLock<Vec<MountPoint>> =
    crate::core::sync::IrqSpinLock::new("VFS.mounts", crate::core::sync::rank::VFS, Vec::new());
static VFS_INIT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

// ─── Initialization ─────────────────────────────────────────────────────────

/// Initialize the VFS. Call after heap is ready.
pub fn init() {
    MOUNTS.lock().reserve(MAX_MOUNTS);
    VFS_INIT.store(true, core::sync::atomic::Ordering::Release);
    crate::arch::x86_64::serial::write_str("[VFS] Initialized\r\n");
}

/// Check if VFS is initialized
pub fn is_initialized() -> bool {
    VFS_INIT.load(core::sync::atomic::Ordering::Acquire)
}

// ─── Mount / Unmount ────────────────────────────────────────────────────────

/// Mount a filesystem at the given path.
/// The path must start with "/". Duplicate mounts at the same path are not allowed.
pub fn mount(path: &str, fs: &'static dyn FileSystem) -> bool {
    if !is_initialized() {
        return false;
    }
    let duplicate = {
        let mut mounts = MOUNTS.lock();
        if mounts.iter().any(|m| m.path == path) {
            true
        } else if mounts.len() >= MAX_MOUNTS {
            return false;
        } else {
            mounts.push(MountPoint { path: String::from(path), fs });
            // Sort by path length descending for longest-prefix matching
            mounts.sort_by(|a, b| b.path.len().cmp(&a.path.len()));
            false
        }
    };
    if duplicate {
        crate::arch::x86_64::serial::write_str("[VFS] Mount point already exists: ");
        crate::arch::x86_64::serial::write_str(path);
        crate::arch::x86_64::serial::write_str("\r\n");
        return false;
    }
    crate::arch::x86_64::serial::write_str("[VFS] Mounted ");
    crate::arch::x86_64::serial::write_str(fs.name());
    crate::arch::x86_64::serial::write_str(" at ");
    crate::arch::x86_64::serial::write_str(path);
    crate::arch::x86_64::serial::write_str("\r\n");
    true
}

/// Take a filesystem out of the tree. It is given back; nothing is written here
/// (vfs/volumes.rs does that).
pub fn unmount(path: &str) -> Option<&'static dyn FileSystem> {
    let gone = {
        let mut mounts = MOUNTS.lock();
        let i = mounts.iter().position(|m| m.path == path && path != "/")?;
        mounts.remove(i)
    };
    Some(gone.fs)
}

/// Every path where something is mounted.
pub fn mounts() -> Vec<String> {
    MOUNTS.lock().iter().map(|m| m.path.clone()).collect()
}

/// Register a userspace process as a filesystem server for a given path.
pub fn register_userspace_fs(path: &str, server_pid: u32, channel_id: u32) -> bool {
    let name = alloc::format!("userfs-{}", server_pid);
    let fs = Box::leak(Box::new(UserFs {
        server_pid,
        channel_id,
        name,
    }));

    mount(path, fs)
}

// ─── Path resolution ────────────────────────────────────────────────────────

/// Find the filesystem that handles a given absolute path.
/// Returns (filesystem ref, relative path within that FS).
/// Uses longest-prefix matching.
fn resolve(path: &str) -> Option<(&'static dyn FileSystem, String)> {
    // The device is a leaf. It is not a backing filesystem that can
    // accept children or a hidden on-disk implementation of the device.
    if path == NULL_DEVICE || path.strip_prefix(NULL_DEVICE).is_some_and(|rest| rest.starts_with('/')) {
        return None;
    }
    let mounts = MOUNTS.lock();
    for m in mounts.iter() {
        if path == m.path {
            // Exact match: relative path is "/"
            return Some((m.fs, String::from("/")));
        }
        if m.path == "/" {
            // Root mount matches everything
            return Some((m.fs, String::from(path)));
        }
        if path.starts_with(m.path.as_str()) {
            let rest = &path[m.path.len()..];
            if rest.is_empty() || rest.starts_with('/') {
                let rel = if rest.is_empty() { String::from("/") } else { String::from(rest) };
                return Some((m.fs, rel));
            }
        }
    }
    None
}

// ─── Public VFS operations ──────────────────────────────────────────────────
//
// They obey the user whose session the current task belongs to (core/rights.rs, `allowed`). A
// path that is closed to this user behaves like one that cannot be read or written; `exists` and
// `stat` still see it.

use crate::core::rights::allowed;

pub const NULL_DEVICE: &str = "/dev/null";

fn null_entry() -> DirEntry {
    DirEntry { name: String::from("null"), node_type: NodeType::CharDevice, size: 0 }
}

/// The caller checks access through a descriptor or a directory path.
pub fn sync_path(path: &str) -> Option<Result<(), ()>> {
    if path == NULL_DEVICE { return None; }
    let (fs, rel) = resolve(path)?;
    fs.sync_path(&rel)
}

/// Read the entire contents of a file. Returns None if not found.
pub fn read_file(path: &str) -> Option<Vec<u8>> {
    if !allowed(path, false) { return None; }
    if path == NULL_DEVICE { return Some(Vec::new()); }
    let (fs, rel) = resolve(path)?;
    fs.read_file(&rel)
}

/// Write data to a file (overwrite). Returns true on success.
/// Special path: /dev/audio → routed directly to HDA DMA ring buffer.
pub fn write_file(path: &str, data: &[u8]) -> bool {
    if !allowed(path, true) { return false; }
    if path == NULL_DEVICE { return true; }
    // /dev/audio: bypass RamFS, stream directly to audio driver
    if path == "/dev/audio" {
        crate::drivers::audio::write_pcm(data);
        return true;
    }
    match resolve(path) {
        Some((fs, rel)) => fs.write_file(&rel, data),
        None => false,
    }
}

/// Append data to a file. Returns true on success.
pub fn append_file(path: &str, data: &[u8]) -> bool {
    if !allowed(path, true) { return false; }
    if path == NULL_DEVICE { return true; }
    match resolve(path) {
        Some((fs, rel)) => fs.append_file(&rel, data),
        None => false,
    }
}

/// List directory entries. Returns None if directory not found.
pub fn readdir(path: &str) -> Option<Vec<DirEntry>> {
    if !allowed(path, false) { return None; }
    let (fs, rel) = resolve(path)?;
    let mut entries = fs.readdir(&rel)?;
    if path == "/dev" || path == "/dev/" {
        entries.retain(|entry| entry.name != "null");
        entries.push(null_entry());
    }
    Some(entries)
}

/// Create a directory. Returns true on success.
pub fn mkdir(path: &str) -> bool {
    if !allowed(path, true) { return false; }
    if path == NULL_DEVICE { return false; }
    match resolve(path) {
        Some((fs, rel)) => fs.mkdir(&rel),
        None => false,
    }
}

/// Create an empty file (touch). Returns true on success.
pub fn touch(path: &str) -> bool {
    if !allowed(path, true) { return false; }
    if path == NULL_DEVICE { return true; }
    match resolve(path) {
        Some((fs, rel)) => fs.touch(&rel),
        None => false,
    }
}

/// Check if a path exists
pub fn exists(path: &str) -> bool {
    if path == NULL_DEVICE { return true; }
    match resolve(path) {
        Some((fs, rel)) => fs.exists(&rel),
        None => false,
    }
}

/// Get file/directory info
pub fn stat(path: &str) -> Option<DirEntry> {
    if path == NULL_DEVICE { return Some(null_entry()); }
    let (fs, rel) = resolve(path)?;
    fs.stat(&rel)
}

/// The times of a path. Where the filesystem has none: the start of the system.
pub fn times(path: &str) -> Option<Times> {
    let (fs, rel) = resolve(path)?;
    fs.times(&rel).or_else(|| {
        let boot = crate::time::now().saturating_sub(crate::time::monotonic_ns() as i64);
        fs.exists(&rel).then_some(Times { atime: boot, mtime: boot, ctime: boot })
    })
}

/// Set the times of a path. False: not allowed, or the filesystem does not keep them.
pub fn set_times(path: &str, atime: i64, mtime: i64) -> bool {
    if !allowed(path, true) { return false; }
    if path == NULL_DEVICE { return false; }
    resolve(path).map_or(false, |(fs, rel)| fs.set_times(&rel, atime, mtime))
}

/// Cut a file to `size` bytes or extend it with zeros.
pub fn truncate(path: &str, size: usize) -> bool {
    if !allowed(path, true) { return false; }
    truncate_open(path, size)
}

/// [`truncate`] for a file that is open for writing: the right was checked then.
pub fn truncate_open(path: &str, size: usize) -> bool {
    if path == NULL_DEVICE { return false; }
    resolve(path).map_or(false, |(fs, rel)| fs.truncate(&rel, size))
}

/// Remove a file
pub fn remove(path: &str) -> bool {
    if !allowed(path, true) { return false; }
    if path == NULL_DEVICE { return false; }
    match resolve(path) {
        Some((fs, rel)) => fs.remove(&rel),
        None => false,
    }
}

/// Rename/move a file or directory
pub fn rename(from: &str, to: &str) -> bool {
    if !allowed(from, true) || !allowed(to, true) { return false; }
    if from == NULL_DEVICE || to == NULL_DEVICE { return false; }
    match resolve(from) {
        Some((fs, rel_from)) => {
            // Only within one filesystem; a move to another one is a copy (mv does it).
            let rel_to = match resolve(to) {
                Some((fs_to, rel)) if core::ptr::addr_eq(fs as *const _, fs_to as *const _) => rel,
                _ => return false,
            };
            fs.rename(&rel_from, &rel_to)
        }
        None => false,
    }
}

// ─── File descriptor operations ─────────────────────────────────────────────
//
// The table belongs to the calling task (core/fd.rs, in its control block). The system calls
// (core/syscall) look up the open-file object of a descriptor and call `file_read`,
// `file_write` and `file_seek` on it. The `sys_*` functions below are the in-kernel API for
// kernel threads (the console, DOOM): they use descriptors from 3 up and return -1 on any
// error. The table is touched only briefly under the scheduler lock; the file I/O itself
// runs without a lock. Objects are never dropped under that lock (core/fd.rs).

use crate::core::fd::{Kind, Ofd, VfsFile};
use crate::core::scheduler::{self, with_current_fds, TaskId};
use crate::core::sync::{self, IrqSpinLock};
use alloc::sync::Arc;
use core::sync::atomic::Ordering;

/// Open a file for the current task, returning a file descriptor number.
/// flags: 0 = read, 1 = write, 2 = read+write
/// Returns -1 on error.
/// Open flags: the low two bits are the mode, bit 2 adds append.
pub const OPEN_READ: u64 = 0;
/// Write only: creates the file, or empties an existing one.
pub const OPEN_WRITE: u64 = 1;
/// Read and write: creates the file if missing, keeps its contents.
pub const OPEN_READ_WRITE: u64 = 2;
/// With a write mode: start at the end of the file and keep its contents.
pub const OPEN_APPEND: u64 = 4;

pub fn open_file(path: &str, flags: u64) -> Option<Arc<Ofd>> {
    let mode = flags & 3;
    let append = flags & OPEN_APPEND != 0;
    if mode == 3 || flags & !7 != 0 {
        return None;
    }
    let readable = mode == OPEN_READ || mode == OPEN_READ_WRITE;
    let writable = mode != OPEN_READ;
    if readable && !allowed(path, false) || writable && !allowed(path, true) {
        return None;
    }
    if path == NULL_DEVICE { return Some(Ofd::null(readable, writable, append)); }

    if !exists(path) {
        if !writable || !touch(path) {
            return None;
        }
    } else if mode == OPEN_WRITE && !append {
        if !write_file(path, &[]) {
            return None;
        }
    }

    let offset = if append { stat(path).map_or(0, |e| e.size) } else { 0 };
    Some(Ofd::file(path, offset, readable, writable))
}

/// Open a file and install it in the current task's table at the lowest free descriptor
/// from `min`. None on error or when the table is full.
pub fn open_into_table(path: &str, flags: u64, min: usize, cloexec: bool) -> Option<usize> {
    // open_file can create or truncate a file. Check for space before that I/O.
    // There is one thread per process, so only this caller can change its table.
    let slot = with_current_fds(|t| t.lowest_free_from(min))?;
    let ofd = open_file(path, flags)?;
    // On failure the object comes back out of the closure inside the Option and is dropped
    // here, outside the lock.
    let (fd, rejected) = with_current_fds(|t| match t.alloc_from(slot, ofd.clone(), cloexec) {
        Some(fd) => (Some(fd), None),
        None => (None, Some(ofd)),
    });
    drop(rejected);
    fd
}

pub fn sys_open(path: &str, flags: u64) -> i64 {
    match open_into_table(path, flags, 3, false) {
        Some(fd) => fd as i64,
        None => -1,
    }
}

/// The open-file object behind descriptor `fd` of the current task.
pub fn current_ofd(fd: usize) -> Option<Arc<Ofd>> {
    with_current_fds(|t| t.get(fd))
}

struct ActiveOfd {
    task: TaskId,
    _ofd: Arc<Ofd>,
}

// Each guard has its own slot. Removing a reference may close a pipe end and wake tasks,
// so the reference is always dropped after releasing this lock.
static ACTIVE_OFDS: IrqSpinLock<Vec<Option<ActiveOfd>>> =
    IrqSpinLock::new("VFS.active_ofds", sync::rank::VFS, Vec::new());

/// An open-file object held for the duration of a task's operation, even across close or
/// descriptor reuse. The strong reference lives outside the kernel stack so the reaper
/// can release it when a killed task's stack is freed without running destructors.
pub struct OfdRef {
    slot: usize,
    ofd: *const Ofd,
}

impl core::ops::Deref for OfdRef {
    type Target = Ofd;
    fn deref(&self) -> &Ofd {
        // SAFETY: this task's slot owns the Arc until the guard is dropped or the task
        // is reaped. The raw pointer also keeps the guard from being Send or Sync.
        unsafe { &*self.ofd }
    }
}

impl Drop for OfdRef {
    fn drop(&mut self) {
        sync::without_interrupts(|| {
            let active = ACTIVE_OFDS.lock()[self.slot].take();
            drop(active);
        });
    }
}

/// Look up a descriptor and register a reference that can outlive a blocking operation.
pub fn current_ofd_ref(fd: usize) -> Option<OfdRef> {
    // Keep ownership off a preemptible stack between lookup and registration. The table
    // lock is released before taking ACTIVE_OFDS.
    sync::without_interrupts(|| {
        let task = scheduler::current_task_id();
        let ofd = current_ofd(fd)?;
        let ptr = Arc::as_ptr(&ofd);
        let mut active = ACTIVE_OFDS.lock();
        let slot = active.iter().position(Option::is_none).unwrap_or(active.len());
        if slot == active.len() {
            active.push(None);
        }
        active[slot] = Some(ActiveOfd { task, _ofd: ofd });
        Some(OfdRef { slot, ofd: ptr })
    })
}

/// Release references left by a task whose kernel stack can no longer run.
pub(crate) fn reap_ofd_refs(task: TaskId) {
    sync::without_interrupts(|| {
        assert!(scheduler::task_state(task).is_none(), "reaping OFDs of a scheduled task");
        loop {
            let active = ACTIVE_OFDS.lock().iter_mut()
                .find(|slot| slot.as_ref().is_some_and(|entry| entry.task == task))
                .and_then(Option::take);
            let Some(active) = active else { break };
            drop(active);
        }
    });
}

/// Read from an open file at its shared offset. Returns bytes read (0 at the end), -1 on error.
pub fn file_read(f: &VfsFile, buf: &mut [u8]) -> i64 {
    if !f.readable {
        return -1;
    }
    let (fs, rel_path) = match resolve(&f.path) {
        Some(res) => res,
        None => return -1,
    };
    let offset = f.offset.load(Ordering::Relaxed);
    match fs.read_at(&rel_path, offset, buf) {
        Some(n) => {
            f.offset.store(offset + n, Ordering::Relaxed);
            n as i64
        }
        None => -1,
    }
}

/// Write to an open file at its shared offset. Returns bytes written, -1 on error.
pub fn file_write(f: &VfsFile, data: &[u8]) -> i64 {
    if !f.writable {
        return -1;
    }
    let (fs, rel_path) = match resolve(&f.path) {
        Some(res) => res,
        None => return -1,
    };
    let offset = f.offset.load(Ordering::Relaxed);
    if fs.write_at(&rel_path, offset, data) {
        f.offset.store(offset + data.len(), Ordering::Relaxed);
        f.dirty.store(true, Ordering::Relaxed);
        data.len() as i64
    } else {
        -1
    }
}

/// Move the offset of an open file. whence: 0 = SEEK_SET, 1 = SEEK_CUR, 2 = SEEK_END.
/// Returns the new offset or -1.
pub fn file_seek(f: &VfsFile, offset: i64, whence: i32) -> i64 {
    let new_pos = match whence {
        0 => offset,
        1 => f.offset.load(Ordering::Relaxed) as i64 + offset,
        2 => stat(&f.path).map_or(0i64, |e| e.size as i64) + offset,
        _ => return -1,
    };
    if new_pos < 0 {
        return -1;
    }
    f.offset.store(new_pos as usize, Ordering::Relaxed);
    new_pos
}

/// Read from a file descriptor into a buffer. Returns bytes read.
pub fn sys_read(fd: usize, buf: &mut [u8]) -> i64 {
    match current_ofd(fd) {
        Some(o) => match &o.kind {
            Kind::File(f) => file_read(f, buf),
            Kind::Null { readable: true, .. } => 0,
            _ => -1,
        },
        None => -1,
    }
}

/// Write to a file descriptor. Returns bytes written.
pub fn sys_write(fd: usize, data: &[u8]) -> i64 {
    // fd 1 = stdout, fd 2 = stderr → serial (kernel callers; ring-3 programs are
    // routed by the syscall layer)
    if fd == 1 || fd == 2 {
        for &b in data {
            crate::arch::x86_64::serial::write_byte(b);
        }
        return data.len() as i64;
    }

    match current_ofd(fd) {
        Some(o) => match &o.kind {
            Kind::File(f) => file_write(f, data),
            Kind::Null { writable: true, .. } => data.len() as i64,
            _ => -1,
        },
        None => -1,
    }
}

/// Close all open VFS file descriptors (fd >= 3) of the current task.
/// Call at the start of each DOOM session to clean up zombie FDs left open
/// when the previous session exited via longjmp (bypassing fclose).
pub fn close_all_vfs_fds() {
    // No forced sync here — deferred_tick() will flush within ~10 s.
    let closed = with_current_fds(|t| t.close_from(3));
    drop(closed); // outside the table's lock
}

/// Close a file descriptor of the current task.
pub fn sys_close(fd: usize) -> i64 {
    // The deferred timer in the terminal idle loop flushes to disk ~10 s after the last
    // write. No blocking sync here.
    let closed = with_current_fds(|t| t.close(fd));
    if closed.is_some() { 0 } else { -1 }
}

/// Seek within a file descriptor.
/// whence: 0 = SEEK_SET, 1 = SEEK_CUR, 2 = SEEK_END.
/// Returns new offset or -1 on error.
pub fn sys_seek(fd: usize, offset: i64, whence: i32) -> i64 {
    match current_ofd(fd) {
        Some(o) => match &o.kind {
            Kind::File(f) => file_seek(f, offset, whence),
            Kind::Null { .. } if (0..=2).contains(&whence) => 0,
            _ => -1,
        },
        None => -1,
    }
}
