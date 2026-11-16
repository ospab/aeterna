// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! UDP and TCP sockets (syscalls 340..=351), the wall clock (352) and random bytes (353).
//!
//! ```ignore
//! use liboos::net::{Addr, Socket};
//! let s = Socket::udp()?;
//! s.connect(Addr::new([10, 0, 2, 3], 53))?;
//! s.send(&query)?;
//! let mut buf = [0u8; 512];
//! let n = s.recv(&mut buf, 2000)?;   // wait up to 2 s
//! ```
//!
//! Errors are the kernel's negative codes (`crate::sys::err`). `TIMEOUT` (-15) means
//! "nothing yet" for a non-blocking call or one whose timeout ran out; `PEER_CLOSED` (-13)
//! means the TCP connection was reset or refused.

use crate::sys::{self, nr};

/// An IPv4 address and port.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Addr {
    pub ip: [u8; 4],
    pub port: u16,
}

impl Addr {
    pub const fn new(ip: [u8; 4], port: u16) -> Addr {
        Addr { ip, port }
    }

    fn ip_arg(&self) -> u64 {
        u32::from_be_bytes(self.ip) as u64
    }

    fn from_record(r: &[u8; 8]) -> Addr {
        Addr { ip: [r[0], r[1], r[2], r[3]], port: u16::from_be_bytes([r[4], r[5]]) }
    }
}

impl core::fmt::Display for Addr {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "{}.{}.{}.{}:{}", self.ip[0], self.ip[1], self.ip[2], self.ip[3], self.port)
    }
}

/// `a.b.c.d` as four bytes.
pub fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut parts = s.split('.');
    for b in out.iter_mut() {
        let p = parts.next()?;
        if p.is_empty() || p.len() > 3 || !p.bytes().all(|c| c.is_ascii_digit()) {
            return None;
        }
        *b = p.parse().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(out)
}

pub const KIND_UDP: u64 = 1;
pub const KIND_TCP: u64 = 2;

/// Poll events.
pub const POLL_IN: u16 = 1;
pub const POLL_OUT: u16 = 2;
/// The connection was reset or refused (always reported).
pub const POLL_HUP: u16 = 4;
/// The id is not an open socket of this process (always reported).
pub const POLL_INVALID: u16 = 8;

/// Socket states reported by [`Socket::info`].
pub const STATE_OPEN: u8 = 1;
pub const STATE_LISTENING: u8 = 2;
pub const STATE_CONNECTED: u8 = 3;
pub const STATE_PEER_CLOSED: u8 = 4;
pub const STATE_CLOSED: u8 = 5;

/// What [`Socket::info`] reports.
#[derive(Clone, Copy, Debug)]
pub struct Info {
    pub udp: bool,
    pub state: u8,
    pub local: Addr,
    pub remote: Addr,
    /// TCP: bytes queued but not yet acknowledged by the peer. Wait for 0 before closing
    /// when the data must arrive: `sock_close` gives what is left only 3 s.
    pub unacked: u32,
}

/// One entry of a [`poll`] set.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct PollFd {
    pub id: u32,
    pub events: u16,
    pub revents: u16,
}

impl PollFd {
    pub fn new(s: &Socket, events: u16) -> PollFd {
        PollFd { id: s.0, events, revents: 0 }
    }
}

/// Wait up to `timeout_ms` (0 = check once) until one of `fds` has an event. Fills in
/// `revents` and returns how many entries have one (0 after a timeout).
pub fn poll(fds: &mut [PollFd], timeout_ms: u64) -> Result<usize, i64> {
    // SAFETY: fds is a valid, writable array of 8-byte PollFd records.
    let r = unsafe { sys::syscall3(nr::SOCK_POLL, fds.as_mut_ptr() as u64, fds.len() as u64, timeout_ms) };
    if r < 0 { Err(r) } else { Ok(r as usize) }
}

/// A socket of this process. Closed on drop.
#[derive(Debug)]
pub struct Socket(u32);

fn check(r: i64) -> Result<(), i64> {
    if r < 0 { Err(r) } else { Ok(()) }
}

impl Socket {
    fn open(kind: u64) -> Result<Socket, i64> {
        // SAFETY: value argument.
        let r = unsafe { sys::syscall1(nr::SOCK_OPEN, kind) };
        if r < 0 { Err(r) } else { Ok(Socket(r as u32)) }
    }

    pub fn udp() -> Result<Socket, i64> {
        Socket::open(KIND_UDP)
    }

    pub fn tcp() -> Result<Socket, i64> {
        Socket::open(KIND_TCP)
    }

    /// The kernel's id of this socket (what [`PollFd::id`] holds).
    pub fn id(&self) -> u32 {
        self.0
    }

    /// UDP: take `addr.port` (0 = any free port). TCP: the port for [`listen`](Self::listen).
    pub fn bind(&self, addr: Addr) -> Result<(), i64> {
        check(unsafe { sys::syscall3(nr::SOCK_BIND, self.0 as u64, addr.ip_arg(), addr.port as u64) })
    }

    /// UDP: fix the peer. TCP: connect (waits up to 10 s).
    pub fn connect(&self, addr: Addr) -> Result<(), i64> {
        check(unsafe { sys::syscall3(nr::SOCK_CONNECT, self.0 as u64, addr.ip_arg(), addr.port as u64) })
    }

    /// TCP: accept connections on the bound port.
    pub fn listen(&self) -> Result<(), i64> {
        check(unsafe { sys::syscall1(nr::SOCK_LISTEN, self.0 as u64) })
    }

    /// TCP: wait up to `timeout_ms` for a connection.
    pub fn accept(&self, timeout_ms: u64) -> Result<(Socket, Addr), i64> {
        let mut rec = [0u8; 8];
        let r = unsafe { sys::syscall3(nr::SOCK_ACCEPT, self.0 as u64, rec.as_mut_ptr() as u64, timeout_ms) };
        if r < 0 { Err(r) } else { Ok((Socket(r as u32), Addr::from_record(&rec))) }
    }

    /// UDP: one datagram to the peer. TCP: queue all of `data`, waiting for room.
    pub fn send(&self, data: &[u8]) -> Result<usize, i64> {
        let r = unsafe { sys::syscall4(nr::SOCK_SEND, self.0 as u64, data.as_ptr() as u64, data.len() as u64, 0) };
        if r < 0 { Err(r) } else { Ok(r as usize) }
    }

    /// TCP: queue what fits now; `Err(TIMEOUT)` if nothing does.
    pub fn send_nonblocking(&self, data: &[u8]) -> Result<usize, i64> {
        let r = unsafe { sys::syscall4(nr::SOCK_SEND, self.0 as u64, data.as_ptr() as u64, data.len() as u64, 1) };
        if r < 0 { Err(r) } else { Ok(r as usize) }
    }

    /// UDP: one datagram to `to`.
    pub fn send_to(&self, data: &[u8], to: Addr) -> Result<usize, i64> {
        let r = unsafe {
            sys::syscall5(nr::SOCK_SENDTO, self.0 as u64, data.as_ptr() as u64, data.len() as u64, to.ip_arg(), to.port as u64)
        };
        if r < 0 { Err(r) } else { Ok(r as usize) }
    }

    /// Wait up to `timeout_ms` (0 = do not wait). TCP: `Ok(0)` is the end of the stream.
    pub fn recv(&self, buf: &mut [u8], timeout_ms: u64) -> Result<usize, i64> {
        let r = unsafe { sys::syscall4(nr::SOCK_RECV, self.0 as u64, buf.as_mut_ptr() as u64, buf.len() as u64, timeout_ms) };
        if r < 0 { Err(r) } else { Ok(r as usize) }
    }

    /// As [`recv`](Self::recv), with the sender's address.
    pub fn recv_from(&self, buf: &mut [u8], timeout_ms: u64) -> Result<(usize, Addr), i64> {
        let mut rec = [0u8; 8];
        let r = unsafe {
            sys::syscall5(nr::SOCK_RECVFROM, self.0 as u64, buf.as_mut_ptr() as u64, buf.len() as u64, timeout_ms, rec.as_mut_ptr() as u64)
        };
        if r < 0 { Err(r) } else { Ok((r as usize, Addr::from_record(&rec))) }
    }

    pub fn info(&self) -> Result<Info, i64> {
        let mut rec = [0u8; 20];
        check(unsafe { sys::syscall2(nr::SOCK_INFO, self.0 as u64, rec.as_mut_ptr() as u64) })?;
        Ok(Info {
            udp: rec[0] == KIND_UDP as u8,
            state: rec[1],
            local: Addr::new([rec[4], rec[5], rec[6], rec[7]], u16::from_le_bytes([rec[8], rec[9]])),
            remote: Addr::new([rec[12], rec[13], rec[14], rec[15]], u16::from_le_bytes([rec[10], rec[11]])),
            unacked: u32::from_le_bytes([rec[16], rec[17], rec[18], rec[19]]),
        })
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        // SAFETY: value argument.
        unsafe { sys::syscall1(nr::SOCK_CLOSE, self.0 as u64) };
    }
}

/// The IPv4 address of `host` (a name or `a.b.c.d`): /etc/hosts, then DNS. Waits for the
/// DNS answer. `Err(NOT_FOUND)` if there is none.
pub fn resolve(host: &str) -> Result<[u8; 4], i64> {
    if let Some(ip) = parse_ipv4(host) {
        return Ok(ip);
    }
    let mut ip = [0u8; 4];
    check(unsafe { sys::syscall3(nr::NET_RESOLVE, host.as_ptr() as u64, host.len() as u64, ip.as_mut_ptr() as u64) })?;
    Ok(ip)
}

/// Seconds since 1970-01-01 UTC by the system clock.
pub fn unix_secs() -> u64 {
    // SAFETY: no arguments.
    unsafe { sys::syscall0(nr::CLOCK_UNIX) as u64 }
}

/// Fill `buf` from the CPU's random number generator (RDRAND). `Err(NOT_SUPPORTED)` on a
/// CPU without it.
pub fn getrandom(buf: &mut [u8]) -> Result<(), i64> {
    for chunk in buf.chunks_mut(4096) {
        check(unsafe { sys::syscall2(nr::GETRANDOM, chunk.as_mut_ptr() as u64, chunk.len() as u64) })?;
    }
    Ok(())
}
