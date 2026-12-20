// SPDX-License-Identifier: AGPL-3.0-only

//! Process-owned advisory byte-range locks for VFS descriptors.

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::Ordering;

use crate::core::fd::{Entry, Kind};
use crate::core::scheduler::{current_process_id, TaskId};
use crate::core::sync::{rank, IrqSpinLock};
use crate::mm::usercopy;

use super::SyscallError as E;

pub(super) const F_GETLK: u64 = 5;
pub(super) const F_SETLK: u64 = 6;
const READ: i16 = 0;
const WRITE: i16 = 1;
const UNLOCK: i16 = 2;
const EOF: u64 = i64::MAX as u64 + 1;

#[derive(Clone, Copy)]
struct Range {
    start: u64,
    end: u64,
}

impl Range {
    fn overlaps(self, other: Self) -> bool {
        self.start < other.end && other.start < self.end
    }

    fn new(base: i128, start: i64, len: i64) -> Result<Self, E> {
        let at = base + i128::from(start);
        let (start, end) = if len < 0 {
            (at + i128::from(len), at)
        } else {
            (at, at + i128::from(len))
        };
        if start < 0 || start > i128::from(i64::MAX) || end > i128::from(i64::MAX) + 1 {
            return Err(E::InvalidArgument);
        }
        Ok(Self {
            start: start as u64,
            end: if len == 0 { EOF } else { end as u64 },
        })
    }
}

#[derive(Clone)]
struct Lock {
    // The VFS uses normalized paths as open-file identities.
    path: String,
    owner: TaskId,
    kind: i16,
    range: Range,
}

static LOCKS: IrqSpinLock<Vec<Lock>> =
    IrqSpinLock::new("VFS.record_locks", rank::VFS, Vec::new());

pub(super) fn close(entry: &Entry) {
    if let Kind::File(f) = &entry.ofd.kind {
        let owner = current_process_id();
        LOCKS.lock().retain(|held| held.owner != owner || held.path != f.path);
    }
}

pub(crate) fn release_process(owner: TaskId) {
    LOCKS.lock().retain(|held| held.owner != owner);
}

pub(super) fn fcntl(fd: usize, cmd: u64, ptr: u64) -> i64 {
    operation(fd, cmd, ptr).map_or_else(|e| e as i64, |_| 0)
}

fn operation(fd: usize, cmd: u64, ptr: u64) -> Result<(), E> {
    let ofd = crate::fs::current_ofd_ref(fd).ok_or(E::BadHandle)?;
    let Kind::File(f) = &ofd.kind else { return Err(E::InvalidArgument) };

    // Native x86-64 musl struct flock: short type/whence, padding, two i64s, i32 pid.
    let mut raw = [0; 32];
    usercopy::copy_from_user(&mut raw, ptr).map_err(E::from)?;
    let kind = i16::from_le_bytes(raw[0..2].try_into().unwrap());
    if !matches!(kind, READ | WRITE | UNLOCK) || (kind == UNLOCK && cmd == F_GETLK) {
        return Err(E::InvalidArgument);
    }
    if cmd == F_SETLK && ((kind == READ && !f.readable) || (kind == WRITE && !f.writable)) {
        return Err(E::BadHandle);
    }
    let base = match i16::from_le_bytes(raw[2..4].try_into().unwrap()) {
        0 => 0,
        1 => f.offset.load(Ordering::Relaxed) as i128,
        2 => crate::fs::stat(&f.path).ok_or(E::NotFound)?.size as i128,
        _ => return Err(E::InvalidArgument),
    };
    let start = i64::from_le_bytes(raw[8..16].try_into().unwrap());
    let len = i64::from_le_bytes(raw[16..24].try_into().unwrap());
    let range = Range::new(base, start, len)?;
    let owner = current_process_id();
    let mut locks = LOCKS.lock();
    let conflict = locks.iter().find(|held| {
        kind != UNLOCK && held.path == f.path && held.owner != owner
            && (kind == WRITE || held.kind == WRITE) && range.overlaps(held.range)
    });

    if cmd == F_GETLK {
        if let Some(held) = conflict {
            let len = if held.range.end == EOF { 0 } else { (held.range.end - held.range.start) as i64 };
            raw[0..2].copy_from_slice(&held.kind.to_le_bytes());
            raw[2..4].copy_from_slice(&0i16.to_le_bytes());
            raw[8..16].copy_from_slice(&held.range.start.to_le_bytes());
            raw[16..24].copy_from_slice(&len.to_le_bytes());
            raw[24..28].copy_from_slice(&held.owner.to_le_bytes());
        } else {
            raw[0..2].copy_from_slice(&UNLOCK.to_le_bytes());
        }
        drop(locks);
        return usercopy::copy_to_user(ptr, &raw).map_err(E::from);
    }
    if conflict.is_some() {
        return Err(E::WouldBlock);
    }

    // Walk the original entries backwards, leaving newly split ranges alone.
    for i in (0..locks.len()).rev() {
        if locks[i].owner != owner || locks[i].path != f.path || !locks[i].range.overlaps(range) {
            continue;
        }
        let held = locks.swap_remove(i);
        if held.range.start < range.start {
            let mut left = held.clone();
            left.range.end = range.start;
            locks.push(left);
        }
        if held.range.end > range.end {
            let mut right = held;
            right.range.start = range.end;
            locks.push(right);
        }
    }
    if kind != UNLOCK {
        locks.push(Lock { path: f.path.clone(), owner, kind, range });
    }
    Ok(())
}
