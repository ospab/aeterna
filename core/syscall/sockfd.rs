// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Sockets as file descriptors, and waiting for descriptors of every kind. What the POSIX
//! calls of the C library are made of (docs/en/syscall-abi.md, "Sockets as descriptors").
//!
//!   412 socket(kind, flags)                  -> descriptor
//!   413 sock_ctl(fd, op, a, b)
//!   414 sock_write(fd, buf, len, flags, to)  -> bytes
//!   415 sock_read(fd, buf, len, flags, from) -> bytes
//!   416 poll(fds, count, timeout_ms)         -> entries with events
//!   420 socketpair(out, flags)               -> 0
//!
//! The sockets themselves are those of core/syscall/net.rs. A descriptor can be duplicated and
//! given to a child; the socket is closed with the last one. `read`, `write` and `close` work
//! on it.

use core::sync::atomic::Ordering;

use super::net::{self, FD_ID};
use super::SyscallError as E;
use crate::core::fd::{Kind, Ofd, SockEnd, MAX_FDS};
use crate::core::scheduler::with_current_fds;
use crate::fs::OfdRef;
use crate::mm::usercopy;
use crate::net::tcp::TcpError;

/// Flags of `socket`, `socketpair` and of the operation `accept`.
const CLOEXEC: u64 = 1;
const NONBLOCK: u64 = 2;

/// Flags of `sock_write` and `sock_read`.
const IO_NONBLOCK: u64 = 1;
const IO_PEEK: u64 = 2;

fn ofd_of(fd: u64) -> Result<OfdRef, i64> {
    super::current_ofd(fd).ok_or(E::BadHandle as i64)
}

/// Put an object into the caller's table.
fn install(ofd: alloc::sync::Arc<Ofd>, flags: u64) -> i64 {
    if flags & NONBLOCK != 0 { ofd.set_nonblock(true); }
    // The clone keeps the object alive when the table is full: it must not go under the lock.
    match with_current_fds(|t| t.alloc(ofd.clone(), flags & CLOEXEC != 0)) {
        Some(fd) => fd as i64,
        None => E::TableFull as i64,
    }
}

/// 412: kind 1 UDP, 2 TCP; flags 1 close-on-exec, 2 non-blocking.
pub fn socket(kind: u64, flags: u64) -> i64 {
    if flags & !(CLOEXEC | NONBLOCK) != 0 { return E::InvalidArgument as i64; }
    let id = net::open_fd(kind);
    if id < 0 { return id; }
    let fd = install(Ofd::new(Kind::Socket(SockEnd::new(id as u64))), flags);
    if fd < 0 { net::reap_orphans(); }
    fd
}

/// 420: two connected descriptors (u32 each) to `out`.
pub fn pair(out: u64, flags: u64) -> i64 {
    if flags & !(CLOEXEC | NONBLOCK) != 0 { return E::InvalidArgument as i64; }
    if !usercopy::range_ok(out, 8) { return E::BadAddress as i64; }
    let Some((a, b)) = crate::core::fd::new_pair() else { return E::OutOfMemory as i64 };
    let a = install(a, flags);
    if a < 0 { return a; }
    let b = install(b, flags);
    let mut rec = [0u8; 8];
    rec[..4].copy_from_slice(&(a as u32).to_le_bytes());
    rec[4..].copy_from_slice(&(b as u32).to_le_bytes());
    let r = if b < 0 { b } else { usercopy::copy_to_user(out, &rec).map_or_else(|e| E::from(e) as i64, |_| 0) };
    if r < 0 {
        super::syscall_close(a as u64);
        if b >= 0 { super::syscall_close(b as u64); }
    }
    r
}

/// Nothing came in time: for a descriptor that is the same as "would block".
fn late(r: i64) -> i64 {
    if r == E::Timeout as i64 { E::WouldBlock as i64 } else { r }
}

/// 413. Operations:
///   1 bind(ip, port)        2 connect(ip, port): WouldBlock on a non-blocking descriptor while
///   it connects             3 listen                4 accept(addr_out, flags) -> descriptor
///   5 shutdown(how: 0 read, 1 write, 2 both)        6 info(out): as `sock_info`
///   7 error: 0 none, 1 refused, 2 reset, 3 timed out
///   8 / 9 longest wait of reads / writes in ms, 0 = no limit
pub fn ctl(fd: u64, op: u64, a: u64, b: u64) -> i64 {
    let ofd = match ofd_of(fd) { Ok(o) => o, Err(e) => return e };
    let Kind::Socket(s) = &ofd.kind else { return E::WrongType as i64 };
    match op {
        1 => net::sock_bind(s.id, a, b),
        2 => net::connect_for(s.id, a, b, if ofd.nonblock() { 0 } else { s.send_ms.load(Ordering::Relaxed).min(30_000) }),
        3 => net::sock_listen(s.id),
        4 => {
            if b & !(CLOEXEC | NONBLOCK) != 0 { return E::InvalidArgument as i64; }
            let wait = if ofd.nonblock() { 0 } else { s.recv_ms.load(Ordering::Relaxed) };
            let (id, ip, port) = match net::accept_for(s.id, wait) { Ok(v) => v, Err(e) => return late(e) };
            let new = install(Ofd::new(Kind::Socket(SockEnd::new(id))), b);
            if new < 0 { return new; }
            if let Err(e) = net::write_addr(a, ip, port) {
                super::syscall_close(new as u64);
                return e;
            }
            new
        }
        5 => {
            if a > 2 { return E::InvalidArgument as i64; }
            if a != 1 { s.no_read.store(true, Ordering::Relaxed); }
            if a != 0 { net::shutdown_write(s.id) } else { 0 }
        }
        6 => net::sock_info(s.id, a),
        7 => match net::tcp_end(s.id).1 {
            None => 0,
            Some(TcpError::ConnectionRefused) => 1,
            Some(TcpError::TimedOut) => 3,
            Some(_) => 2,
        },
        8 | 9 => {
            let t = if op == 8 { &s.recv_ms } else { &s.send_ms };
            t.store(if a == 0 { u64::MAX } else { a }, Ordering::Relaxed);
            0
        }
        _ => E::InvalidArgument as i64,
    }
}

/// 414. flags 1: do not wait. `to`: address of the datagram (ip[4], port big-endian, 2 zero
/// bytes), 0 for the connected peer.
pub fn send(fd: u64, buf: u64, len: u64, flags: u64, to: u64) -> i64 {
    let ofd = match ofd_of(fd) { Ok(o) => o, Err(e) => return e };
    let nonblock = flags & IO_NONBLOCK != 0 || ofd.nonblock();
    match &ofd.kind {
        Kind::Socket(s) => write(s, buf, len, nonblock, to),
        Kind::Pair { write, .. } => super::pipe_write(&write.pipe, buf, (len as usize).min(super::MAX_IO_CHUNK), nonblock),
        _ => E::WrongType as i64,
    }
}

pub(super) fn write(s: &SockEnd, buf: u64, len: u64, nonblock: bool, to: u64) -> i64 {
    let (tcp, _) = net::tcp_end(s.id);
    if !tcp {
        // A datagram goes out whole or not at all.
        if len as usize > crate::net::udp::MAX_PAYLOAD { return E::InvalidArgument as i64; }
        if to == 0 { return net::sock_send(s.id, buf, len, 0); }
        let mut a = [0u8; 8];
        if let Err(e) = usercopy::copy_from_user(&mut a, to) { return E::from(e) as i64; }
        let ip = u32::from_be_bytes([a[0], a[1], a[2], a[3]]) as u64;
        return net::sock_sendto(s.id, buf, len, ip, u16::from_be_bytes([a[4], a[5]]) as u64);
    }
    let len = len.min(super::MAX_IO_CHUNK as u64);
    let wait = if nonblock { 0 } else { s.send_ms.load(Ordering::Relaxed) };
    let mut done = 0;
    loop {
        // Nothing is held while waiting: the program can be killed there.
        let ready = net::wait_for(wait, || net::can_send(s.id));
        let r = if ready || len == 0 { net::sock_send(s.id, buf + done, len - done, net::SEND_NONBLOCK) } else { E::Timeout as i64 };
        if r < 0 { return if done > 0 { done as i64 } else { late(r) }; }
        done += r as u64;
        if done >= len { return done as i64; }
    }
}

/// 415. flags 1: do not wait, 2: leave the data in the queue. `from`: 8 bytes for the sender's
/// address, 0 if not wanted.
pub fn recv(fd: u64, buf: u64, len: u64, flags: u64, from: u64) -> i64 {
    let ofd = match ofd_of(fd) { Ok(o) => o, Err(e) => return e };
    let nonblock = flags & IO_NONBLOCK != 0 || ofd.nonblock();
    match &ofd.kind {
        Kind::Socket(s) => read(s, buf, len, nonblock, flags & IO_PEEK != 0, from),
        Kind::Pair { read, .. } if flags & IO_PEEK == 0 => {
            super::pipe_read(&read.pipe, buf, (len as usize).min(super::MAX_IO_CHUNK), nonblock)
        }
        Kind::Pair { .. } => E::NotSupported as i64,
        _ => E::WrongType as i64,
    }
}

pub(super) fn read(s: &SockEnd, buf: u64, len: u64, nonblock: bool, peek: bool, from: u64) -> i64 {
    if s.no_read.load(Ordering::Relaxed) { return 0; }
    let wait = if nonblock { 0 } else { s.recv_ms.load(Ordering::Relaxed) };
    late(net::recv_common(s.id, buf, len, wait, from, peek))
}

// ─── poll ────────────────────────────────────────────────────────────────────

// The bits of POSIX poll() as the C library has them.
const IN: u16 = 0x001;
const OUT: u16 = 0x004;
const ERR: u16 = 0x008;
const HUP: u16 = 0x010;
const NVAL: u16 = 0x020;
/// POLLRDNORM and POLLWRNORM say the same as IN and OUT.
const RDNORM: u16 = 0x040;
const WRNORM: u16 = 0x100;

/// More entries than descriptors: the same one may be there twice.
const MAX_POLL: usize = 2 * MAX_FDS;

fn pipe_in(p: &crate::core::pipe::Pipe) -> u16 {
    let (data, _, _, writer) = p.status();
    (if data > 0 { IN } else { 0 }) | (if writer { 0 } else { HUP })
}

fn pipe_out(p: &crate::core::pipe::Pipe) -> u16 {
    let (_, room, reader, _) = p.status();
    if !reader { ERR } else if room > 0 { OUT } else { 0 }
}

/// What can be done with a descriptor right now.
fn state(fd: i32) -> u16 {
    let Ok(ofd) = ofd_of(fd as u64) else { return NVAL };
    match &ofd.kind {
        Kind::File(_) | Kind::Null { .. } => IN | OUT,
        Kind::MemoryData(_) => 0,
        Kind::EventCounter(counter) => {
            let (readable, writable) = counter.readiness();
            (if readable { IN } else { 0 }) | (if writable { OUT } else { 0 })
        }
        Kind::Stdin => if super::console_readable() { IN } else { 0 },
        Kind::Stdout | Kind::Stderr => OUT,
        Kind::PipeRead(p) => pipe_in(&p.pipe),
        Kind::PipeWrite(p) => pipe_out(&p.pipe),
        Kind::Tty(t) => (if t.readable() { IN } else { 0 }) | pipe_out(&t.output),
        Kind::Pair { read, write } => {
            let w = pipe_out(&write.pipe);
            // The other end is gone: reading gives the rest, then the end.
            pipe_in(&read.pipe) | if w == ERR { IN | OUT } else { w }
        }
        Kind::Socket(s) => {
            let r = net::revents_of(s.id, net::POLL_IN | net::POLL_OUT);
            if r & net::POLL_INVALID != 0 { return NVAL; }
            let mut out = 0;
            if r & net::POLL_IN != 0 || s.no_read.load(Ordering::Relaxed) { out |= IN; }
            if r & net::POLL_OUT != 0 { out |= OUT; }
            if r & net::POLL_HUP != 0 {
                out |= IN | OUT | HUP;
                if net::tcp_end(s.id).1.is_some() { out |= ERR; }
            }
            out
        }
    }
}

/// 416. `fds`: `count` entries of 8 bytes: descriptor (i32, negative: skipped), events, revents
/// (u16 each), with the bits of POSIX. Waits until one has an event, at most `timeout_ms`
/// (negative: no limit); revents are written back.
pub fn poll(fds: u64, count: u64, timeout_ms: u64) -> i64 {
    let count = count as usize;
    if count > MAX_POLL { return E::InvalidArgument as i64; }
    // On the stack: the program can be killed while it waits.
    let mut raw = [0u8; 8 * MAX_POLL];
    let raw = &mut raw[..count * 8];
    if count > 0 {
        if let Err(e) = usercopy::copy_from_user(raw, fds) { return E::from(e) as i64; }
    }
    net::reap_orphans();
    let mut hits = 0;
    net::wait_for(if (timeout_ms as i64) < 0 { u64::MAX } else { timeout_ms }, || {
        hits = 0;
        for e in raw.chunks_exact_mut(8) {
            let fd = i32::from_le_bytes([e[0], e[1], e[2], e[3]]);
            let want = u16::from_le_bytes([e[4], e[5]]);
            let mut now = if fd < 0 { 0 } else { state(fd) };
            if now & IN != 0 { now |= RDNORM; }
            if now & OUT != 0 { now |= WRNORM; }
            now &= want | ERR | HUP | NVAL;
            e[6..8].copy_from_slice(&now.to_le_bytes());
            hits += (now != 0) as i64;
        }
        hits > 0
    });
    if count > 0 {
        if let Err(e) = usercopy::copy_to_user(fds, raw) { return E::from(e) as i64; }
    }
    hits
}

const _: () = assert!(FD_ID > u32::MAX as u64);
