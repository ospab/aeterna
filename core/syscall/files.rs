// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Size and times of files (docs/en/syscall-abi.md, "Files").
//!
//!   417 truncate(path, path_len, size)
//!   418 file_info(path, path_len, out)
//!   419 set_times(path, path_len, atime, mtime)
//!   421 sync(path, path_len)
//!
//! With `path` 0, `path_len` is a descriptor of an open file. Times are nanoseconds since 1970.

use alloc::string::String;

use super::SyscallError as E;
use crate::core::fd::Kind;
use crate::core::rights;
use crate::fs;
use crate::mm::usercopy;

/// `set_times`: leave this one as it is.
const KEEP: i64 = i64::MIN;

/// 421: flush the file's volume synchronously. Directory descriptors live in libc,
/// which passes their path so SQLite can flush rollback-journal directory changes.
pub fn sync(path: u64, len: u64) -> i64 {
    let (path, open) = match target(path, len) { Ok(t) => t, Err(e) => return e };
    if open.is_none() {
        if !super::can_fs_read() || !rights::read(&path) {
            return E::PermissionDenied as i64;
        }
        match fs::stat(&path) {
            Some(st) if st.node_type == fs::NodeType::Directory => {}
            Some(_) => return E::WrongType as i64,
            None => return E::NotFound as i64,
        }
    }
    match fs::sync_path(&path) {
        Some(Ok(())) => 0,
        Some(Err(())) => E::IoError as i64,
        None => E::NotSupported as i64,
    }
}

/// Path of an argument pair. For a descriptor also whether it is open for writing.
fn target(path: u64, len: u64) -> Result<(String, Option<bool>), i64> {
    if path != 0 {
        return super::user_path(path, len).map(|p| (p, None));
    }
    let ofd = super::current_ofd(len).ok_or(E::BadHandle as i64)?;
    match &ofd.kind {
        Kind::File(f) => Ok((f.path.clone(), Some(f.writable))),
        _ => Err(E::WrongType as i64),
    }
}

/// 417: cut a file to `size` bytes or extend it with zeros.
pub fn truncate(path: u64, len: u64, size: u64) -> i64 {
    if !super::can_fs_write() { return E::PermissionDenied as i64; }
    let (p, open) = match target(path, len) { Ok(t) => t, Err(e) => return e };
    if size > isize::MAX as u64 { return E::InvalidArgument as i64; }
    match open {
        Some(false) => return E::InvalidArgument as i64,
        Some(true) => {}
        None => match fs::stat(&p) {
            None => return E::NotFound as i64,
            Some(e) if e.node_type == fs::NodeType::Directory => return E::WrongType as i64,
            Some(_) if !rights::write(&p) => return E::PermissionDenied as i64,
            Some(_) => {}
        },
    }
    let ok = if open.is_some() { fs::truncate_open(&p, size as usize) } else { fs::truncate(&p, size as usize) };
    if ok { 0 } else { E::IoError as i64 }
}

const NS: i64 = 1_000_000_000;

fn to_unix(t: i64) -> i64 {
    crate::time::to_unix_secs(t).saturating_mul(NS).saturating_add(t.rem_euclid(NS))
}

fn from_unix(t: i64) -> i64 {
    crate::time::from_unix(t.div_euclid(NS), t.rem_euclid(NS) as u32)
}

/// 418: 48 bytes to `out`: size, kind (1 file, 2 directory, 3 null device), number of the file, time of the last
/// change, of the last access, of the last change of the entry (8 bytes each). The number is
/// made of the path: the same file has the same one until it is renamed.
pub fn info(path: u64, len: u64, out: u64) -> i64 {
    if !super::can_fs_read() { return E::PermissionDenied as i64; }
    let p = if path == 0 && super::current_ofd(len).is_some_and(|ofd| matches!(ofd.kind, Kind::Null { .. })) {
        String::from(fs::NULL_DEVICE)
    } else {
        match target(path, len) { Ok((p, _)) => p, Err(e) => return e }
    };
    let Some(st) = fs::stat(&p) else { return E::NotFound as i64 };
    let kind = match st.node_type {
        fs::NodeType::Directory => 2,
        fs::NodeType::CharDevice if p == fs::NULL_DEVICE => 3,
        _ => 1,
    };
    // An open file was allowed when it was opened.
    let (size, t) = if path == 0 || rights::details(&p) {
        (st.size as u64, fs::times(&p).map_or([0; 3], |t| [to_unix(t.mtime), to_unix(t.atime), to_unix(t.ctime)]))
    } else {
        (0, [0; 3])
    };
    let number = p.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100_0000_01b3)) >> 1 | 1;
    let mut rec = [0u8; 48];
    for (i, v) in [size, kind, number, t[0] as u64, t[1] as u64, t[2] as u64].into_iter().enumerate() {
        rec[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes());
    }
    usercopy::copy_to_user(out, &rec).map_or_else(|e| E::from(e) as i64, |_| 0)
}

/// 419: `KEEP` (the smallest i64) leaves a time as it is. NotSupported where the file system
/// keeps no times.
pub fn set_times(path: u64, len: u64, atime: u64, mtime: u64) -> i64 {
    if !super::can_fs_write() { return E::PermissionDenied as i64; }
    let p = match target(path, len) { Ok((p, _)) => p, Err(e) => return e };
    let Some(old) = fs::times(&p) else { return E::NotFound as i64 };
    if !rights::write(&p) { return E::PermissionDenied as i64; }
    let new = |v: u64, old: i64| if v as i64 == KEEP { old } else { from_unix(v as i64) };
    if fs::set_times(&p, new(atime, old.atime), new(mtime, old.mtime)) { 0 } else { E::NotSupported as i64 }
}
