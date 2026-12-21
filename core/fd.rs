/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab

Per-process file descriptor table and open-file objects.

A descriptor is a slot in the table of one process. The slot points to an open-file object
(`Ofd`, shared and reference counted): duplicating a descriptor (dup, dup3, fcntl F_DUPFD) or
passing it to a child (spawn) makes a second slot point to the same object, so both share the
file offset and, for pipes, the same end. The object is freed, and a pipe end closed, when the
last descriptor that refers to it goes away (including when a process exits).

An open-file object is one of:
  Stdin, Stdout, Stderr   the console (keyboard line discipline, screen and serial port)
  File                    an open VFS file: path, shared offset, access mode
  PipeRead, PipeWrite     one end of a kernel pipe (core/pipe.rs)
  Tty                     the program's side of a terminal (core/tty.rs)
  Socket                  a UDP or TCP socket (core/syscall/sockfd.rs)
  Pair                    one end of a socketpair: two pipes, one for each direction

The close-on-exec flag belongs to the slot, not to the object.

Locking: the table lives in the task control block and is reached only through
`scheduler::with_current_fds` / `with_fds_of` (SCHED held, interrupts off). The closure may
only touch the table. It must not drop an `Arc<Ofd>`: closing the last reference to a pipe end
wakes tasks, which takes SCHED. `close`, `install` and friends therefore hand the replaced
object back, and the caller drops it after the closure has returned.
*/

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::core::pipe::Pipe;

/// Highest number of descriptors one process may hold.
pub const MAX_FDS: usize = 64;

/// A pipe end held by an open-file object. Dropping it closes that end of the pipe.
pub struct PipeEnd {
    pub pipe: Arc<Pipe>,
    writer: bool,
}

impl Drop for PipeEnd {
    fn drop(&mut self) {
        self.pipe.close_end(self.writer);
    }
}

/// An open VFS file.
pub struct VfsFile {
    /// Absolute VFS path.
    pub path: String,
    pub offset: AtomicUsize,
    pub readable: bool,
    pub writable: bool,
    /// Written through this object (the deferred disk sync picks it up).
    pub dirty: AtomicBool,
}

impl PipeEnd {
    /// A pipe end for an existing pipe. The pipe's count for that end must already include it
    /// (a new pipe starts with one reader and one writer).
    pub fn new(pipe: Arc<Pipe>, writer: bool) -> PipeEnd {
        PipeEnd { pipe, writer }
    }
}

/// Nonblocking event counter. Its lifetime and sharing are the normal OFD's.
pub struct EventCounter(AtomicU64);

impl EventCounter {
    const MAX: u64 = u64::MAX - 1;

    fn new(initial: u32) -> Self {
        Self(AtomicU64::new(initial as u64))
    }

    pub fn drain(&self) -> u64 {
        self.0.swap(0, Ordering::AcqRel)
    }

    /// False means the counter would overflow. An all-ones value is invalid
    /// and is rejected by the write syscall before entering this method.
    pub fn add(&self, n: u64) -> bool {
        self.0.fetch_update(Ordering::AcqRel, Ordering::Acquire, |old|
            old.checked_add(n).filter(|&value| value <= Self::MAX)
        ).is_ok()
    }

    pub fn readiness(&self) -> (bool, bool) {
        let value = self.0.load(Ordering::Acquire);
        (value != 0, value < Self::MAX)
    }
}

pub enum Kind {
    Stdin,
    Stdout,
    Stderr,
    File(VfsFile),
    /// /dev/null has no backing storage or file offset.
    Null { readable: bool, writable: bool, append: AtomicBool },
    PipeRead(PipeEnd),
    PipeWrite(PipeEnd),
    /// The slave side of a terminal served by a ring-3 console server (core/tty.rs).
    Tty(Arc<crate::core::tty::Tty>),
    Socket(SockEnd),
    /// A native anonymous shared-data descriptor; never names a filesystem node.
    MemoryData(crate::core::object::MemoryFd),
    EventCounter(EventCounter),
    Pair { read: PipeEnd, write: PipeEnd },
}

/// The socket of a descriptor (core/syscall/net.rs has the table). Dropping it closes the
/// socket; a TCP connection then ends in the background.
pub struct SockEnd {
    pub id: u64,
    /// Longest wait of a read and of a write in milliseconds (SO_RCVTIMEO, SO_SNDTIMEO).
    pub recv_ms: AtomicU64,
    pub send_ms: AtomicU64,
    /// `shutdown` ended the reading side.
    pub no_read: AtomicBool,
}

impl SockEnd {
    pub fn new(id: u64) -> SockEnd {
        SockEnd { id, recv_ms: AtomicU64::new(u64::MAX), send_ms: AtomicU64::new(u64::MAX), no_read: AtomicBool::new(false) }
    }
}

impl Drop for SockEnd {
    fn drop(&mut self) {
        crate::core::syscall::net::release_fd(self.id);
    }
}

/// Open-file object (the "open file description"). Shared through `Arc`.
pub struct Ofd {
    pub kind: Kind,
    nonblock: AtomicBool,
}

/// What `fcntl(fd, F_OOS_KIND)` reports.
pub const KIND_CONSOLE: i64 = 1;
pub const KIND_FILE: i64 = 2;
pub const KIND_PIPE_READ: i64 = 3;
pub const KIND_PIPE_WRITE: i64 = 4;
pub const KIND_TTY: i64 = 5;
pub const KIND_SOCKET: i64 = 6;
pub const KIND_PAIR: i64 = 7;
pub const KIND_NULL: i64 = 8;
pub const KIND_MEMORY_DATA: i64 = 9;
pub const KIND_EVENT_COUNTER: i64 = 10;

impl Ofd {
    pub fn new(kind: Kind) -> Arc<Ofd> {
        Arc::new(Ofd { kind, nonblock: AtomicBool::new(false) })
    }

    pub fn file(path: &str, offset: usize, readable: bool, writable: bool) -> Arc<Ofd> {
        Ofd::new(Kind::File(VfsFile {
            path: String::from(path),
            offset: AtomicUsize::new(offset),
            readable,
            writable,
            dirty: AtomicBool::new(false),
        }))
    }

    pub fn null(readable: bool, writable: bool, append: bool) -> Arc<Ofd> {
        Ofd::new(Kind::Null { readable, writable, append: AtomicBool::new(append) })
    }

    pub fn event_counter(initial: u32) -> Arc<Ofd> {
        Arc::new(Ofd {
            kind: Kind::EventCounter(EventCounter::new(initial)),
            nonblock: AtomicBool::new(true),
        })
    }

    pub fn null_append(&self) -> bool {
        matches!(&self.kind, Kind::Null { append, .. } if append.load(Ordering::Relaxed))
    }

    pub fn set_null_append(&self, on: bool) {
        if let Kind::Null { append, .. } = &self.kind { append.store(on, Ordering::Relaxed); }
    }

    pub fn nonblock(&self) -> bool {
        self.nonblock.load(Ordering::Relaxed)
    }

    pub fn set_nonblock(&self, on: bool) {
        self.nonblock.store(on, Ordering::Relaxed);
    }

    pub fn kind_code(&self) -> i64 {
        match self.kind {
            Kind::Stdin | Kind::Stdout | Kind::Stderr => KIND_CONSOLE,
            Kind::File(_) => KIND_FILE,
            Kind::Null { .. } => KIND_NULL,
            Kind::MemoryData(_) => KIND_MEMORY_DATA,
            Kind::EventCounter(_) => KIND_EVENT_COUNTER,
            Kind::PipeRead(_) => KIND_PIPE_READ,
            Kind::PipeWrite(_) => KIND_PIPE_WRITE,
            Kind::Tty(_) => KIND_TTY,
            Kind::Socket(_) => KIND_SOCKET,
            Kind::Pair { .. } => KIND_PAIR,
        }
    }

    /// Access mode as open flags: 0 read only, 1 write only, 2 read and write.
    pub fn access_mode(&self) -> i64 {
        match &self.kind {
            Kind::Stdin | Kind::PipeRead(_) => 0,
            Kind::Stdout | Kind::Stderr | Kind::PipeWrite(_) => 1,
            Kind::Tty(_) | Kind::Socket(_) | Kind::Pair { .. } => 2,
            Kind::EventCounter(_) => 2,
            Kind::MemoryData(mem) => if mem.writable() { 2 } else { 0 },
            Kind::Null { readable, writable, .. } => match (*readable, *writable) {
                (true, true) => 2,
                (false, true) => 1,
                _ => 0,
            },
            Kind::File(f) => match (f.readable, f.writable) {
                (true, true) => 2,
                (false, true) => 1,
                _ => 0,
            },
        }
    }
}

/// A new pipe: (read end, write end).
pub fn new_pipe() -> Option<(Arc<Ofd>, Arc<Ofd>)> {
    let pipe = Pipe::new()?;
    let r = Ofd::new(Kind::PipeRead(PipeEnd { pipe: pipe.clone(), writer: false }));
    let w = Ofd::new(Kind::PipeWrite(PipeEnd { pipe, writer: true }));
    Some((r, w))
}

/// Two ends that read what the other one writes.
pub fn new_pair() -> Option<(Arc<Ofd>, Arc<Ofd>)> {
    let (there, back) = (Pipe::new()?, Pipe::new()?);
    let a = Ofd::new(Kind::Pair { read: PipeEnd::new(back.clone(), false), write: PipeEnd::new(there.clone(), true) });
    let b = Ofd::new(Kind::Pair { read: PipeEnd::new(there, false), write: PipeEnd::new(back, true) });
    Some((a, b))
}

#[derive(Clone)]
pub struct Entry {
    pub ofd: Arc<Ofd>,
    pub cloexec: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FdError {
    /// Not an open descriptor.
    BadFd,
    /// Number out of range, or an argument combination that is not allowed.
    Invalid,
    /// The table is full.
    Full,
}

#[derive(Clone)]
pub struct FdTable {
    slots: Vec<Option<Entry>>,
}

impl core::fmt::Debug for FdTable {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "FdTable({} open)", self.open_count())
    }
}

impl FdTable {
    pub const fn new() -> FdTable {
        FdTable { slots: Vec::new() }
    }

    /// A table with the console on descriptors 0 (stdin), 1 (stdout) and 2 (stderr).
    pub fn with_console() -> FdTable {
        let mut t = FdTable::new();
        t.slots.push(Some(Entry { ofd: Ofd::new(Kind::Stdin), cloexec: false }));
        t.slots.push(Some(Entry { ofd: Ofd::new(Kind::Stdout), cloexec: false }));
        t.slots.push(Some(Entry { ofd: Ofd::new(Kind::Stderr), cloexec: false }));
        t
    }

    /// A table made of the given (descriptor, object) pairs; nothing else is open. A later
    /// pair for the same descriptor replaces an earlier one.
    pub fn from_pairs(pairs: Vec<(usize, Arc<Ofd>)>) -> FdTable {
        let mut t = FdTable::new();
        for (fd, ofd) in pairs {
            if fd >= MAX_FDS {
                continue;
            }
            while t.slots.len() <= fd {
                t.slots.push(None);
            }
            t.slots[fd] = Some(Entry { ofd, cloexec: false });
        }
        t
    }

    /// Find a free slot at or above `min` without changing the table.
    pub(crate) fn lowest_free_from(&self, min: usize) -> Option<usize> {
        (min..MAX_FDS).find(|&fd| !self.is_open(fd))
    }

    /// Install `ofd` in the lowest free slot at or above `min`. None when the table is full.
    pub fn alloc_from(&mut self, min: usize, ofd: Arc<Ofd>, cloexec: bool) -> Option<usize> {
        let fd = self.lowest_free_from(min)?;
        if fd >= self.slots.len() {
            self.slots.resize_with(fd + 1, || None);
        }
        self.slots[fd] = Some(Entry { ofd, cloexec });
        Some(fd)
    }

    pub fn alloc(&mut self, ofd: Arc<Ofd>, cloexec: bool) -> Option<usize> {
        self.alloc_from(0, ofd, cloexec)
    }

    /// The object behind `fd`.
    pub fn get(&self, fd: usize) -> Option<Arc<Ofd>> {
        self.slots.get(fd).and_then(|s| s.as_ref()).map(|e| e.ofd.clone())
    }

    pub fn is_open(&self, fd: usize) -> bool {
        matches!(self.slots.get(fd), Some(Some(_)))
    }

    /// Close `fd`. The removed entry is returned: drop it outside the table's lock.
    pub fn close(&mut self, fd: usize) -> Option<Entry> {
        self.slots.get_mut(fd).and_then(|s| s.take())
    }

    /// Make `new` refer to the object of `old` (replacing what `new` held; that entry is
    /// returned for the caller to drop). `old == new` is refused (`dup3` rule).
    pub fn dup_to(&mut self, old: usize, new: usize, cloexec: bool) -> Result<Option<Entry>, FdError> {
        if new >= MAX_FDS || old == new {
            return Err(FdError::Invalid);
        }
        let ofd = self.get(old).ok_or(FdError::BadFd)?;
        if new >= self.slots.len() {
            self.slots.resize_with(new + 1, || None);
        }
        Ok(self.slots[new].replace(Entry { ofd, cloexec }))
    }

    /// Duplicate `old` into the lowest free slot at or above `min`.
    pub fn dup_from(&mut self, old: usize, min: usize, cloexec: bool) -> Result<usize, FdError> {
        let ofd = self.get(old).ok_or(FdError::BadFd)?;
        if min >= MAX_FDS {
            return Err(FdError::Invalid);
        }
        self.alloc_from(min, ofd, cloexec).ok_or(FdError::Full)
    }

    pub fn cloexec(&self, fd: usize) -> Option<bool> {
        self.slots.get(fd).and_then(|s| s.as_ref()).map(|e| e.cloexec)
    }

    pub fn set_cloexec(&mut self, fd: usize, on: bool) -> bool {
        match self.slots.get_mut(fd).and_then(|s| s.as_mut()) {
            Some(e) => {
                e.cloexec = on;
                true
            }
            None => false,
        }
    }

    /// Descriptors without close-on-exec, as (number, object) pairs.
    pub fn inheritable(&self) -> Vec<(usize, Arc<Ofd>)> {
        self.slots
            .iter()
            .enumerate()
            .filter_map(|(i, s)| s.as_ref().filter(|e| !e.cloexec).map(|e| (i, e.ofd.clone())))
            .collect()
    }

    /// Close every descriptor from `min` up. The entries are returned for the caller to drop.
    pub fn close_from(&mut self, min: usize) -> Vec<Entry> {
        let mut out = Vec::new();
        for i in min..self.slots.len() {
            if let Some(e) = self.slots[i].take() {
                out.push(e);
            }
        }
        out
    }

    pub fn open_count(&self) -> usize {
        self.slots.iter().filter(|s| s.is_some()).count()
    }

    /// Is a file open whose path `f` accepts?
    pub fn any_path(&self, f: &dyn Fn(&str) -> bool) -> bool {
        self.slots.iter().flatten().any(|e| matches!(&e.ofd.kind, Kind::File(v) if f(&v.path)))
    }
}
