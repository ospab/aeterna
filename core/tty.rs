/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab

Terminals for the ring-3 console server (`consoled`).

A terminal is two kernel pipes and a few flags:

  input   consoled writes the typed bytes, the clients (the slave side) read them
  output  the clients write, consoled reads and draws

`tty_create` (syscall 407) gives the caller three descriptors: the slave (a descriptor of kind
Tty, which `consoled` passes to its children as 0, 1 and 2) and the two master ends, which are
ordinary pipe ends. `read` on the slave sleeps in the pipe code, so a program waiting for input
does not spin. `isatty` is true for the slave (`fcntl` kind 5).

`tty_ctl` (syscall 408) reaches the flags:

  1 GET_MODE            -> flags
  2 SET_MODE(flags)     bit 0 RAW (consoled does no line editing and no echo and passes keys as
                        bytes, arrows as ESC [ A..D), bit 1 NOECHO (cooked mode without echo)
  3 SET_FG(ptr, n)      the foreground set: up to 8 pids, each the caller or a child of the
                        caller. Ctrl+C kills them. n = 0 clears the set.
  4 INTR                (consoled) kill the foreground set; returns how many were killed
  5 EOF                 (consoled) the next read on an empty input returns 0 once
  6 GET_SIZE            -> columns << 16 | rows
  7 SET_SIZE(cols,rows) (consoled)
  8 READY               (consoled) the first client has started: the kernel console stays off
  9 GET_FG              -> number of pids in the foreground set

The calls marked (consoled) need the Framebuf or System capability.
Syscall 422 creates a private terminal without becoming the console server.
Its creator can use INTR, EOF and SET_SIZE on it.
*/

use alloc::sync::Arc;
use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::core::fd::{Kind, Ofd, PipeEnd};
use crate::core::pipe::Pipe;
use crate::core::scheduler::{self, with_current_fds, Capability};
use crate::core::sync::IrqSpinLock;
use crate::mm::usercopy;

use super::syscall::SyscallError as E;

pub const MODE_RAW: u32 = 1;
pub const MODE_NOECHO: u32 = 2;
const MAX_FG: usize = 8;

pub struct Tty {
    /// consoled writes, clients read.
    pub input: Arc<Pipe>,
    /// clients write, consoled reads.
    pub output: Arc<Pipe>,
    private_owner: Option<u32>,
    mode: AtomicU32,
    size: AtomicU32,
    eof: AtomicBool,
    fg: IrqSpinLock<([u32; MAX_FG], usize)>,
}

impl Tty {
    /// Would a read return without waiting?
    pub fn readable(&self) -> bool {
        let (data, _, _, writer) = self.input.status();
        data > 0 || !writer || self.eof.load(Ordering::Acquire)
    }
}

impl Drop for Tty {
    fn drop(&mut self) {
        // The slave side holds the input reader and the output writer.
        self.input.close_end(false);
        self.output.close_end(true);
    }
}

/// pid of the process that created the console terminal (0 = none yet).
static CONSOLE_PID: AtomicU32 = AtomicU32::new(0);
/// The first client of the console terminal has started.
static READY: AtomicBool = AtomicBool::new(false);

pub fn console_pid() -> u32 {
    CONSOLE_PID.load(Ordering::Relaxed)
}

pub fn console_ready() -> bool {
    READY.load(Ordering::Relaxed)
}

/// Forget the console (the kernel console takes over again).
pub fn reset_console() {
    CONSOLE_PID.store(0, Ordering::Relaxed);
    READY.store(false, Ordering::Relaxed);
}

fn privileged() -> bool {
    scheduler::has_capability(Capability::Framebuf) || scheduler::has_capability(Capability::System)
}

fn new_tty(private_owner: Option<u32>) -> Option<(Arc<Tty>, Arc<Ofd>, Arc<Ofd>)> {
    let input = Pipe::new()?;
    let output = Pipe::new()?;
    let tty = Arc::new(Tty {
        input: input.clone(),
        output: output.clone(),
        private_owner,
        mode: AtomicU32::new(0),
        size: AtomicU32::new(80 << 16 | 25),
        eof: AtomicBool::new(false),
        fg: IrqSpinLock::new("TTYFG", 6, ([0; MAX_FG], 0)),
    });
    let master_out = Ofd::new(Kind::PipeRead(PipeEnd::new(output, false)));
    let master_in = Ofd::new(Kind::PipeWrite(PipeEnd::new(input, true)));
    Some((tty, master_out, master_in))
}

// 407: tty_create(fds_out*) -> 0; writes three u32: slave, master read (client output),
// master write (client input)
pub fn tty_create(out_ptr: u64) -> i64 {
    if !privileged() {
        return E::PermissionDenied as i64;
    }
    create(out_ptr, None)
}

pub fn pty_create(out_ptr: u64) -> i64 {
    create(out_ptr, Some(scheduler::current_pid()))
}

fn create(out_ptr: u64, private_owner: Option<u32>) -> i64 {
    if !usercopy::range_ok(out_ptr, 12) {
        return E::BadAddress as i64;
    }
    let (tty, mout, min) = match new_tty(private_owner) {
        Some(t) => t,
        None => return E::OutOfMemory as i64,
    };
    let slave = Ofd::new(Kind::Tty(tty));
    let res = with_current_fds(|t| {
        let a = t.alloc_from(0, slave.clone(), false);
        let b = t.alloc_from(0, mout.clone(), false);
        let c = t.alloc_from(0, min.clone(), false);
        match (a, b, c) {
            (Some(a), Some(b), Some(c)) => Ok((a, b, c)),
            _ => {
                let mut dropped = alloc::vec::Vec::new();
                for x in [a, b, c].into_iter().flatten() {
                    dropped.push(t.close(x));
                }
                Err(dropped)
            }
        }
    });
    let (a, b, c) = match res {
        Ok(v) => v,
        Err(d) => {
            drop(d);
            return E::TableFull as i64;
        }
    };
    let mut bytes = [0u8; 12];
    bytes[0..4].copy_from_slice(&(a as u32).to_le_bytes());
    bytes[4..8].copy_from_slice(&(b as u32).to_le_bytes());
    bytes[8..12].copy_from_slice(&(c as u32).to_le_bytes());
    if let Err(e) = usercopy::copy_to_user(out_ptr, &bytes) {
        let d = with_current_fds(|t| (t.close(a), t.close(b), t.close(c)));
        drop(d);
        return E::from(e) as i64;
    }
    // A terminal window of the desktop does not make the desktop the console server.
    let (me, console) = (scheduler::current_pid(), console_pid());
    if private_owner.is_none() && !crate::core::superprogram::is(me)
        && (console == 0 || console == me || !scheduler::task_alive(console))
    {
        CONSOLE_PID.store(me, Ordering::Relaxed);
        READY.store(false, Ordering::Relaxed);
    }
    0
}

/// read(2) on the slave: bytes typed for the clients. Sleeps until there are some; 0 at end of
/// input (Ctrl+D, or consoled is gone).
pub fn read(t: &Tty, buf_ptr: u64, len: usize, nonblock: bool) -> i64 {
    if len == 0 {
        return 0;
    }
    if !usercopy::range_ok(buf_ptr, len) {
        return E::BadAddress as i64;
    }
    loop {
        if t.input.buffered() == 0 && t.eof.swap(false, Ordering::AcqRel) {
            return 0;
        }
        match t.input.wait_readable_ex(nonblock, Some(&t.eof)) {
            Ok(false) => return 0,
            Ok(true) => {}
            Err(_) => return E::WouldBlock as i64,
        }
        if t.input.buffered() == 0 {
            continue; // woken for end of input: handled at the top
        }
        let mut buf = alloc::vec![0u8; len.min(4096)];
        let n = t.input.try_read(&mut buf);
        if n == 0 {
            continue;
        }
        return match usercopy::copy_to_user(buf_ptr, &buf[..n]) {
            Ok(()) => n as i64,
            Err(e) => E::from(e) as i64,
        };
    }
}

/// write(2) on the slave: text for the screen.
pub fn write(t: &Tty, buf_ptr: u64, len: usize, nonblock: bool) -> i64 {
    super::syscall::pipe_write(&t.output, buf_ptr, len, nonblock)
}

fn child_of_caller(pid: u32) -> bool {
    let me = scheduler::current_pid();
    pid == me || super::proc::parent_of(pid) == me
}

// 408: tty_ctl(fd, op, a, b)
pub fn tty_ctl(fd: u64, op: u64, a: u64, b: u64) -> i64 {
    if fd >= crate::core::fd::MAX_FDS as u64 {
        return E::BadHandle as i64;
    }
    let ofd = match crate::fs::current_ofd_ref(fd as usize) {
        Some(o) => o,
        None => return E::BadHandle as i64,
    };
    let t = match &ofd.kind {
        Kind::Tty(t) => t,
        _ => return E::WrongType as i64,
    };
    let controls_terminal = || privileged() || t.private_owner == Some(scheduler::current_pid());
    match op {
        1 => t.mode.load(Ordering::Relaxed) as i64,
        2 => {
            t.mode.store(a as u32 & 3, Ordering::Relaxed);
            0
        }
        3 => {
            if b as usize > MAX_FG {
                return E::InvalidArgument as i64;
            }
            let mut set = [0u32; MAX_FG];
            if b > 0 {
                let mut raw = [0u8; MAX_FG * 4];
                if let Err(e) = usercopy::copy_from_user(&mut raw[..b as usize * 4], a) {
                    return E::from(e) as i64;
                }
                for i in 0..b as usize {
                    let pid = u32::from_le_bytes([raw[i * 4], raw[i * 4 + 1], raw[i * 4 + 2], raw[i * 4 + 3]]);
                    if !child_of_caller(pid) {
                        return E::PermissionDenied as i64;
                    }
                    set[i] = pid;
                }
            }
            *t.fg.lock() = (set, b as usize);
            0
        }
        4 => {
            if !controls_terminal() {
                return E::PermissionDenied as i64;
            }
            let (set, n) = *t.fg.lock();
            let mut killed = 0;
            for &pid in &set[..n] {
                if pid > 1 && scheduler::task_alive(pid) && scheduler::signal_user_pid(pid, 9) == 0 {
                    killed += 1;
                }
            }
            *t.fg.lock() = ([0; MAX_FG], 0);
            killed
        }
        5 => {
            if !controls_terminal() {
                return E::PermissionDenied as i64;
            }
            t.eof.store(true, Ordering::Release);
            t.input.wake_readers();
            0
        }
        6 => t.size.load(Ordering::Relaxed) as i64,
        7 => {
            if !controls_terminal() {
                return E::PermissionDenied as i64;
            }
            t.size.store(((a as u32 & 0xFFFF) << 16) | (b as u32 & 0xFFFF), Ordering::Relaxed);
            0
        }
        8 => {
            if !privileged() || t.private_owner.is_some() {
                return E::PermissionDenied as i64;
            }
            READY.store(true, Ordering::Relaxed);
            0
        }
        9 => t.fg.lock().1 as i64,
        _ => E::InvalidArgument as i64,
    }
}
