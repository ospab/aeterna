// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! High-level VFS file and directory operations for liboos.

extern crate alloc;
use alloc::string::String;
use alloc::vec::Vec;
use crate::sys::{self, nr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FileStat {
    pub size: u64,
    pub is_dir: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
}

/// Read an entire file into memory.
pub fn read_file(path: &str) -> Option<Vec<u8>> {
    let fd = crate::open(path, crate::O_READ);
    if fd < 0 {
        return None;
    }
    let fd = fd as u64;
    let size = crate::seek(fd, 0, 2); // end
    if size < 0 {
        crate::close(fd);
        return None;
    }
    crate::seek(fd, 0, 0); // start
    let mut data = alloc::vec![0u8; size as usize];
    let mut off = 0;
    while off < data.len() {
        let n = crate::read(fd, &mut data[off..]);
        if n <= 0 {
            break;
        }
        off += n as usize;
    }
    crate::close(fd);
    data.truncate(off);
    Some(data)
}

/// Errors reading a single procfs snapshot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProcReadError {
    /// The path is not a file name below /proc.
    InvalidPath,
    /// The snapshot buffer could not be allocated.
    NoMemory,
    /// The kernel rejected opening or reading the file.
    Io(i64),
    /// The snapshot exceeds the single-read limit.
    TooLarge,
}

/// Read a procfs file as one snapshot, up to 65,535 bytes.
///
/// Size queries and reads generate separate snapshots, so seeking to the end first can
/// truncate a file that grows before the read. Request one extra byte and reject a full
/// buffer to distinguish an oversized snapshot from a short successful read.
pub fn read_proc(path: &str) -> Result<Vec<u8>, ProcReadError> {
    let tail = path.strip_prefix("/proc/").ok_or(ProcReadError::InvalidPath)?;
    if tail.split('/').any(|p| matches!(p, "" | "." | "..")) {
        return Err(ProcReadError::InvalidPath);
    }

    // The kernel accepts at most 64 KiB in one read (core/syscall/mod.rs: MAX_IO_CHUNK).
    const READ_SIZE: usize = 64 * 1024;
    let mut data = Vec::new();
    data.try_reserve_exact(READ_SIZE).map_err(|_| ProcReadError::NoMemory)?;
    data.resize(READ_SIZE, 0);

    let fd = crate::open(path, crate::O_READ);
    if fd < 0 {
        return Err(ProcReadError::Io(fd));
    }
    let got = crate::read(fd as u64, &mut data);
    crate::close(fd as u64);

    if got < 0 {
        return Err(ProcReadError::Io(got));
    }
    let len = got as usize;
    if len >= data.len() {
        return Err(ProcReadError::TooLarge);
    }
    data.truncate(len);
    Ok(data)
}

/// Write bytes to a file (creates or replaces).
pub fn write_file(path: &str, data: &[u8]) -> bool {
    let fd = crate::open(path, crate::O_WRITE);
    if fd < 0 {
        return false;
    }
    let fd = fd as u64;
    let mut off = 0;
    while off < data.len() {
        let n = crate::write(fd, &data[off..]);
        if n <= 0 {
            crate::close(fd);
            return false;
        }
        off += n as usize;
    }
    crate::close(fd);
    true
}

/// Create a directory.
pub fn mkdir(path: &str) -> bool {
    unsafe { sys::syscall2(nr::MKDIR, path.as_ptr() as u64, path.len() as u64) == 0 }
}

/// Remove a file or empty directory.
pub fn remove(path: &str) -> bool {
    unsafe { sys::syscall2(nr::REMOVE, path.as_ptr() as u64, path.len() as u64) == 0 }
}

/// Rename or move a path.
pub fn rename(from: &str, to: &str) -> bool {
    unsafe {
        sys::syscall4(
            nr::RENAME,
            from.as_ptr() as u64,
            from.len() as u64,
            to.as_ptr() as u64,
            to.len() as u64,
        ) == 0
    }
}

/// Query size and directory flag for a path.
pub fn stat(path: &str) -> Option<FileStat> {
    let mut buf = [0u8; 16];
    let r = unsafe {
        sys::syscall3(nr::STAT, path.as_ptr() as u64, path.len() as u64, buf.as_mut_ptr() as u64)
    };
    if r != 0 {
        return None;
    }
    let mut sz = [0u8; 8];
    sz.copy_from_slice(&buf[0..8]);
    Some(FileStat {
        size: u64::from_le_bytes(sz),
        is_dir: buf[8] != 0,
    })
}

/// List entries in a directory.
pub fn read_dir(path: &str) -> Option<Vec<DirEntry>> {
    let mut buf = alloc::vec![0u8; 16 * 1024];
    let r = unsafe {
        sys::syscall4(
            nr::FS_READDIR,
            path.as_ptr() as u64,
            path.len() as u64,
            buf.as_mut_ptr() as u64,
            buf.len() as u64,
        )
    };
    if r < 0 {
        return None;
    }
    let bytes = &buf[..r as usize];
    let text = core::str::from_utf8(bytes).ok()?;
    let mut out = Vec::new();
    for line in text.split('\n') {
        let line = line.trim();
        if line.is_empty() || line == "." || line == ".." {
            continue;
        }
        let (name, is_dir) = if let Some(stripped) = line.strip_suffix('/') {
            (stripped, true)
        } else {
            (line, false)
        };
        let mut full_path = String::from(path.trim_end_matches('/'));
        full_path.push('/');
        full_path.push_str(name);
        let size = if is_dir {
            0
        } else {
            stat(&full_path).map(|s| s.size).unwrap_or(0)
        };
        out.push(DirEntry {
            name: String::from(name),
            is_dir,
            size,
        });
    }
    Some(out)
}
