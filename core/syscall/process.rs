/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab

System calls for pipes, descriptor duplication and processes (400..=406).
The logic is in core/fd.rs, core/pipe.rs and core/proc.rs; here are the user-memory copies and
the error mapping. ABI of each call: docs/en/syscall-abi.md, "Processes and descriptors".
*/

use alloc::string::String;
use alloc::vec::Vec;

use crate::core::fd::{self, FdError, MAX_FDS};
use crate::core::proc::{self, SpawnSpec};
use crate::core::scheduler::{self, with_current_fds, Capability};
use crate::mm::usercopy;

use super::SyscallError as E;

fn uerr(e: usercopy::UserCopyError) -> i64 {
    E::from(e) as i64
}

fn fd_err(e: FdError) -> i64 {
    match e {
        FdError::BadFd => E::BadHandle as i64,
        FdError::Invalid => E::InvalidArgument as i64,
        FdError::Full => E::TableFull as i64,
    }
}

/// Flag bit of `pipe` / `dup3`: close-on-exec.
const CLOEXEC: u64 = 1;
/// Flag bit of `pipe`: both ends non-blocking.
const NONBLOCK: u64 = 2;

// 424: event_counter(initial, flags) -> descriptor.
pub fn event_counter(initial: u64, flags: u64) -> i64 {
    const SEMAPHORE: u64 = 4;
    if initial > u32::MAX as u64 || flags & !(CLOEXEC | NONBLOCK | SEMAPHORE) != 0 {
        return E::InvalidArgument as i64;
    }
    if flags & NONBLOCK == 0 || flags & SEMAPHORE != 0 {
        return E::NotSupported as i64;
    }
    crate::core::sync::without_interrupts(|| {
        let ofd = fd::Ofd::event_counter(initial as u32);
        with_current_fds(|t| t.alloc(ofd.clone(), flags & CLOEXEC != 0))
            .map_or(E::TableFull as i64, |slot| slot as i64)
    })
}

// 400: pipe(fds_out*, flags) -> 0; writes the read end and the write end (u32 each) to fds_out
pub fn pipe(out_ptr: u64, flags: u64) -> i64 {
    if flags & !(CLOEXEC | NONBLOCK) != 0 {
        return E::InvalidArgument as i64;
    }
    if !usercopy::range_ok(out_ptr, 8) {
        return E::BadAddress as i64;
    }
    let (r, w) = match fd::new_pipe() {
        Some(p) => p,
        None => return E::OutOfMemory as i64,
    };
    let cloexec = flags & CLOEXEC != 0;
    if flags & NONBLOCK != 0 {
        r.set_nonblock(true);
        w.set_nonblock(true);
    }
    // The clones passed in are extra references: if a slot is not found they drop inside the
    // lock, which is harmless because `r` and `w` still hold the objects.
    let res = with_current_fds(|t| {
        let a = t.alloc_from(0, r.clone(), cloexec);
        let b = match a {
            Some(_) => t.alloc_from(0, w.clone(), cloexec),
            None => None,
        };
        match (a, b) {
            (Some(a), Some(b)) => Ok((a, b)),
            (Some(a), None) => Err(t.close(a)),
            _ => Err(None),
        }
    });
    let (a, b) = match res {
        Ok(p) => p,
        Err(closed) => {
            drop(closed);
            return E::TableFull as i64;
        }
    };
    let mut bytes = [0u8; 8];
    bytes[..4].copy_from_slice(&(a as u32).to_le_bytes());
    bytes[4..].copy_from_slice(&(b as u32).to_le_bytes());
    if let Err(e) = usercopy::copy_to_user(out_ptr, &bytes) {
        let ca = with_current_fds(|t| t.close(a));
        let cb = with_current_fds(|t| t.close(b));
        drop((ca, cb));
        return uerr(e);
    }
    0
}

// 401: dup(fd) -> lowest free descriptor, sharing the open file; close-on-exec is cleared
pub fn dup(old: u64) -> i64 {
    if old >= MAX_FDS as u64 {
        return E::BadHandle as i64;
    }
    match with_current_fds(|t| t.dup_from(old as usize, 0, false)) {
        Ok(n) => n as i64,
        Err(e) => fd_err(e),
    }
}

// 402: dup3(old, new, flags) -> new; `new` is closed first if open. flags: 1 close-on-exec.
// old == new is InvalidArgument (the C library's dup2 handles that case itself).
pub fn dup3(old: u64, new: u64, flags: u64) -> i64 {
    if flags & !CLOEXEC != 0 || new >= MAX_FDS as u64 {
        return E::InvalidArgument as i64;
    }
    if old >= MAX_FDS as u64 {
        return E::BadHandle as i64;
    }
    crate::core::sync::without_interrupts(|| {
        let r = with_current_fds(|t| t.dup_to(old as usize, new as usize, flags & CLOEXEC != 0));
        match r {
            Ok(replaced) => {
                if let Some(entry) = &replaced {
                    super::record_locks::close(entry);
                }
                drop(replaced); // closing the old object, outside the lock
                new as i64
            }
            Err(e) => fd_err(e),
        }
    })
}

/// fcntl commands (the numbers Linux and musl use) and an ospab.os extension.
const F_DUPFD: u64 = 0;
const F_GETFD: u64 = 1;
const F_SETFD: u64 = 2;
const F_GETFL: u64 = 3;
const F_SETFL: u64 = 4;
const F_DUPFD_CLOEXEC: u64 = 1030;
/// ospab.os: what the descriptor refers to: 1 console, 2 file, 3 pipe read end, 4 pipe write end.
const F_OOS_KIND: u64 = 1024;
const FD_CLOEXEC: u64 = 1;
const O_NONBLOCK: u64 = 0o4000;
const O_APPEND: u64 = 0o2000;

// 403: fcntl(fd, cmd, arg)
pub fn fcntl(fd: u64, cmd: u64, arg: u64) -> i64 {
    if fd >= MAX_FDS as u64 {
        return E::BadHandle as i64;
    }
    let fd = fd as usize;
    match cmd {
        super::record_locks::F_GETLK | super::record_locks::F_SETLK =>
            super::record_locks::fcntl(fd, cmd, arg),
        F_DUPFD | F_DUPFD_CLOEXEC => {
            match with_current_fds(|t| t.dup_from(fd, arg as usize, cmd == F_DUPFD_CLOEXEC)) {
                Ok(n) => n as i64,
                Err(e) => fd_err(e),
            }
        }
        F_GETFD => match with_current_fds(|t| t.cloexec(fd)) {
            Some(c) => c as i64 * FD_CLOEXEC as i64,
            None => E::BadHandle as i64,
        },
        F_SETFD => {
            if with_current_fds(|t| t.set_cloexec(fd, arg & FD_CLOEXEC != 0)) {
                0
            } else {
                E::BadHandle as i64
            }
        }
        F_GETFL | F_SETFL | F_OOS_KIND => {
            let ofd = match crate::fs::current_ofd_ref(fd) {
                Some(o) => o,
                None => return E::BadHandle as i64,
            };
            match cmd {
                F_GETFL => ofd.access_mode()
                    | if ofd.nonblock() { O_NONBLOCK as i64 } else { 0 }
                    | if ofd.null_append() { O_APPEND as i64 } else { 0 },
                F_SETFL => {
                    if matches!(&ofd.kind, fd::Kind::EventCounter(_)) && arg & O_NONBLOCK == 0 {
                        return E::NotSupported as i64;
                    }
                    ofd.set_nonblock(arg & O_NONBLOCK != 0);
                    ofd.set_null_append(arg & O_APPEND != 0);
                    0
                }
                _ => ofd.kind_code(),
            }
        }
        _ => E::InvalidArgument as i64,
    }
}

/// Layout of the request of `spawn` (404): twelve u64 fields.
#[repr(C)]
#[derive(Default)]
struct SpawnReq {
    path_ptr: u64,
    path_len: u64,
    /// `argc` strings, each ended by a NUL byte, one after the other
    argv_ptr: u64,
    argv_len: u64,
    argc: u64,
    /// the same for the environment ("NAME=value")
    envp_ptr: u64,
    envp_len: u64,
    envc: u64,
    /// `fdmap_count` pairs of i32: (descriptor in the child, descriptor in the caller)
    fdmap_ptr: u64,
    fdmap_count: u64,
    /// bit 0: pass inheritable descriptors; bit 1: service user; bit 2: explicit child cwd
    flags: u64,
    /// capability mask, 0 = inherit (see proc::child_caps)
    caps: u64,
}

const SPAWN_INHERIT: u64 = 1;
const SPAWN_AS_USER: u64 = 2;
const SPAWN_CWD: u64 = 4;
const MAX_ARGV_BYTES: usize = 16 * 1024;
const MAX_ENVP_BYTES: usize = 32 * 1024;
const MAX_STRINGS: u64 = 512;

fn read_strings(ptr: u64, len: u64, count: u64, max: usize) -> Result<Vec<String>, i64> {
    if count > MAX_STRINGS || len as usize > max {
        return Err(E::InvalidArgument as i64);
    }
    if count == 0 {
        return Ok(Vec::new());
    }
    let raw = usercopy::read_user_bytes(ptr, len as usize, max).map_err(uerr)?;
    if raw.last() != Some(&0) {
        return Err(E::InvalidArgument as i64);
    }
    let mut out = Vec::new();
    for piece in raw[..raw.len() - 1].split(|&b| b == 0) {
        out.push(String::from_utf8_lossy(piece).into_owned());
    }
    if out.len() as u64 != count {
        return Err(E::InvalidArgument as i64);
    }
    Ok(out)
}

// 404: spawn(req*, extra_ptr, extra_len) -> pid of the child
pub fn spawn(req_ptr: u64, extra_ptr: u64, extra_len: u64) -> i64 {
    if !scheduler::has_capability(Capability::Spawn) && !scheduler::has_capability(Capability::System) {
        return E::PermissionDenied as i64;
    }
    if !super::can_fs_read() {
        return E::PermissionDenied as i64;
    }
    let mut req = SpawnReq::default();
    // SAFETY: plain integers; any bytes are valid.
    let rb = unsafe {
        core::slice::from_raw_parts_mut(&mut req as *mut SpawnReq as *mut u8, core::mem::size_of::<SpawnReq>())
    };
    if let Err(e) = usercopy::copy_from_user(rb, req_ptr) {
        return uerr(e);
    }
    if req.flags & !(SPAWN_INHERIT | SPAWN_AS_USER | SPAWN_CWD) != 0
        || req.flags & (SPAWN_AS_USER | SPAWN_CWD) == (SPAWN_AS_USER | SPAWN_CWD)
        || req.fdmap_count > MAX_FDS as u64
    {
        return E::InvalidArgument as i64;
    }
    let child_cwd = if req.flags & SPAWN_CWD != 0 {
        match usercopy::read_user_str(extra_ptr, extra_len as usize, 255) {
            Ok(cwd) => Some(cwd),
            Err(e) => return uerr(e),
        }
    } else {
        None
    };
    let path = match usercopy::read_user_str(req.path_ptr, req.path_len as usize, 256) {
        Ok(p) => crate::core::rights::clean(&p),
        Err(e) => return uerr(e),
    };
    if !crate::core::rights::run(&path) {
        return E::PermissionDenied as i64;
    }
    let argv = match read_strings(req.argv_ptr, req.argv_len, req.argc, MAX_ARGV_BYTES) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let mut envp = match read_strings(req.envp_ptr, req.envp_len, req.envc, MAX_ENVP_BYTES) {
        Ok(v) => v,
        Err(e) => return e,
    };
    let service_user = if req.flags & SPAWN_AS_USER != 0 {
        if !scheduler::has_capability(Capability::ServiceLaunch)
            || req.flags & SPAWN_INHERIT != 0 || !path.starts_with("/usr/bin/")
        {
            return E::PermissionDenied as i64;
        }
        let name = match usercopy::read_user_str(extra_ptr, extra_len as usize, 32) {
            Ok(name) => name,
            Err(e) => return uerr(e),
        };
        let Some(user) = crate::userspace::plum::account::service_user(&name) else {
            return E::NotFound as i64;
        };
        envp.retain(|entry| !["HOME=", "PWD=", "USER=", "LOGNAME="].iter().any(|key| entry.starts_with(*key)));
        for key in ["HOME", "PWD"] {
            envp.push(alloc::format!("{key}=/home/{}", user.name));
        }
        for key in ["USER", "LOGNAME"] {
            envp.push(alloc::format!("{key}={}", user.name));
        }
        Some(user)
    } else {
        None
    };
    let mut fd_map = Vec::new();
    if req.fdmap_count > 0 {
        let raw = match usercopy::read_user_bytes(req.fdmap_ptr, req.fdmap_count as usize * 8, 8 * MAX_FDS) {
            Ok(r) => r,
            Err(e) => return uerr(e),
        };
        for pair in raw.chunks_exact(8) {
            let child = i32::from_le_bytes([pair[0], pair[1], pair[2], pair[3]]);
            let parent = i32::from_le_bytes([pair[4], pair[5], pair[6], pair[7]]);
            if child < 0 || child as usize >= MAX_FDS || parent < 0 || parent as usize >= MAX_FDS {
                return E::InvalidArgument as i64;
            }
            fd_map.push((child as usize, parent as usize));
        }
    }
    let spec = SpawnSpec {
        path,
        argv,
        envp,
        fd_map,
        inherit: req.flags & SPAWN_INHERIT != 0,
        caps: if service_user.is_some() {
            proc::child_caps(0).into_iter().filter(|cap| *cap != Capability::Framebuf).collect()
        } else {
            proc::child_caps(req.caps)
        },
        service_user,
        child_cwd,
    };
    match proc::spawn(spec) {
        Ok(pid) => pid as i64,
        Err(e) => e,
    }
}

const WNOHANG: u64 = 1;

/// 423: operation 0 copies the effective absolute directory (without NUL);
/// operation 1 validates and changes it. Applications still use access checks
/// on every absolute path they resolve against the directory.
pub fn working_directory(op: u64, ptr: u64, len: u64) -> i64 {
    match op {
        0 => {
            let cwd = scheduler::current_cwd();
            let path = cwd.as_deref().unwrap_or("/");
            if len < path.len() as u64 { return E::InvalidArgument as i64; }
            match usercopy::copy_to_user(ptr, path.as_bytes()) {
                Ok(()) => path.len() as i64,
                Err(e) => uerr(e),
            }
        }
        1 => {
            if !super::can_fs_read() { return E::PermissionDenied as i64; }
            let path = match usercopy::read_user_str(ptr, len as usize, 255) {
                Ok(path) => path,
                Err(e) => return uerr(e),
            };
            match proc::directory_path(&path) {
                Ok(cwd) => { scheduler::set_current_cwd(cwd); 0 }
                Err(e) => e,
            }
        }
        _ => E::InvalidArgument as i64,
    }
}

// 405: wait(pid, status*, flags) -> pid of the child collected. pid -1 (or 0): any child.
// flags: 1 = WNOHANG (0 if no child has finished). status* (0 = not wanted) gets an i32:
// (exit code & 0xFF) << 8, or the signal number (9) if the kernel killed the child.
// NoChild (-17) if the caller has no such child.
pub fn wait(pid: u64, status_ptr: u64, flags: u64) -> i64 {
    if flags & !WNOHANG != 0 {
        return E::InvalidArgument as i64;
    }
    let want = match pid as i64 {
        p if p > 0 && p <= u32::MAX as i64 => Some(p as u32),
        -1 | 0 => None,
        _ => return E::InvalidArgument as i64,
    };
    if status_ptr != 0 && !usercopy::range_ok(status_ptr, 4) {
        return E::BadAddress as i64;
    }
    match proc::wait(scheduler::current_process_id(), want, flags & WNOHANG != 0) {
        Ok(Some((child, status))) => {
            if status_ptr != 0 {
                if let Err(e) = usercopy::copy_to_user(status_ptr, &(status as i32).to_le_bytes()) {
                    return uerr(e);
                }
            }
            child as i64
        }
        Ok(None) => 0,
        Err(e) => e,
    }
}

// 406: getppid() -> parent pid, 0 if none
pub fn getppid() -> i64 {
    proc::parent_of(scheduler::current_process_id()) as i64
}
