// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Terminals and the kernel command bridge (syscalls 407, 408, 409).
//! See docs/en/syscall-abi.md, "Terminals".
use alloc::string::String;
use alloc::vec::Vec;

use crate::sys::{self, nr};

pub const MODE_RAW: u32 = 1;
pub const MODE_NOECHO: u32 = 2;

/// The three descriptors `create` returns.
pub struct Tty {
    /// Slave side: give it to clients as 0, 1 and 2.
    pub slave: i32,
    /// Master read end: what the clients wrote.
    pub from_clients: i32,
    /// Master write end: what the clients read.
    pub to_clients: i32,
}

/// Make a terminal. Needs the Framebuf or System capability.
pub fn create() -> Result<Tty, i64> {
    let mut out = [0u32; 3];
    let r = unsafe { sys::syscall1(nr::TTY_CREATE, out.as_mut_ptr() as u64) };
    if r < 0 {
        return Err(r);
    }
    Ok(Tty { slave: out[0] as i32, from_clients: out[1] as i32, to_clients: out[2] as i32 })
}

fn ctl(fd: i32, op: u64, a: u64, b: u64) -> i64 {
    unsafe { sys::syscall4(nr::TTY_CTL, fd as u64, op, a, b) }
}

/// Is `fd` a terminal?
pub fn isatty(fd: i32) -> bool {
    unsafe { sys::syscall3(nr::FCNTL, fd as u64, 1024, 0) == 5 }
}

pub fn mode(fd: i32) -> i64 {
    ctl(fd, 1, 0, 0)
}

pub fn set_mode(fd: i32, flags: u32) -> i64 {
    ctl(fd, 2, flags as u64, 0)
}

/// Set the foreground processes (the caller or its children; at most 8). Ctrl+C kills them.
pub fn set_foreground(fd: i32, pids: &[u32]) -> i64 {
    ctl(fd, 3, pids.as_ptr() as u64, pids.len() as u64)
}

/// Console server only: kill the foreground set. Returns how many were killed.
pub fn interrupt(fd: i32) -> i64 {
    ctl(fd, 4, 0, 0)
}

/// Console server only: make the next read on an empty input return 0.
pub fn send_eof(fd: i32) -> i64 {
    ctl(fd, 5, 0, 0)
}

/// (columns, rows)
pub fn size(fd: i32) -> (u32, u32) {
    let v = ctl(fd, 6, 0, 0);
    if v < 0 { (80, 25) } else { ((v as u32) >> 16, (v as u32) & 0xFFFF) }
}

pub fn set_size(fd: i32, cols: u32, rows: u32) -> i64 {
    ctl(fd, 7, cols as u64, rows as u64)
}

/// Console server only: tell the kernel the first client runs.
pub fn set_ready(fd: i32) -> i64 {
    ctl(fd, 8, 0, 0)
}

/// Number of processes in the foreground set.
pub fn foreground_count(fd: i32) -> i64 {
    ctl(fd, 9, 0, 0)
}

/// Run a command that still lives in the kernel and return (exit status, its output).
/// `cwd` is the working directory the command sees. At most `cap` bytes of output are kept.
pub fn kcmd(cwd: &str, argv: &[&str], cap: usize) -> Result<(i32, String), i64> {
    let mut out = alloc::vec![0u8; cap];
    let mut req: Vec<u8> = Vec::new();
    req.extend_from_slice(&(out.as_mut_ptr() as u64).to_le_bytes());
    req.extend_from_slice(&(cap as u64).to_le_bytes());
    req.extend_from_slice(&0u64.to_le_bytes());
    req.extend_from_slice(cwd.as_bytes());
    req.push(0);
    for a in argv {
        req.extend_from_slice(a.as_bytes());
        req.push(0);
    }
    let r = unsafe { sys::syscall2(nr::KCMD, req.as_ptr() as u64, req.len() as u64) };
    if r < 0 {
        return Err(r);
    }
    let mut n = [0u8; 8];
    n.copy_from_slice(&req[16..24]);
    let n = (u64::from_le_bytes(n) as usize).min(cap);
    out.truncate(n);
    Ok((r as i32, String::from_utf8_lossy(&out).into_owned()))
}
