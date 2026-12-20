// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Syscalls 340..=351: UDP and TCP sockets for ring 3, over the kernel stack in `net/`.
//!
//!   340 sock_open(kind)                               -> socket id
//!   341 sock_bind(id, ip, port)                       -> 0
//!   342 sock_connect(id, ip, port)                    -> 0
//!   343 sock_listen(id)                               -> 0
//!   344 sock_accept(id, addr_out, timeout_ms)         -> new socket id
//!   345 sock_send(id, buf, len, flags)                -> bytes sent or queued
//!   346 sock_sendto(id, buf, len, ip, port)           -> bytes sent
//!   347 sock_recv(id, buf, len, timeout_ms)           -> bytes (TCP: 0 = end of stream)
//!   348 sock_recvfrom(id, buf, len, timeout_ms, from) -> bytes
//!   349 sock_close(id)                                -> 0
//!   350 sock_poll(fds, count, timeout_ms)             -> number of entries with events
//!   351 sock_info(id, out)                            -> 0
//!   352 clock_unix()                                  -> seconds since 1970-01-01 UTC
//!   353 getrandom(buf, len)                           -> 0
//!   354 net_resolve(name, name_len, out_ip)           -> 0
//!
//! 352 and 353 are here because network protocols need them: timestamps that a server
//! checks for skew, and keys.
//!
//! Addresses are IPv4: `ip` is the address as a big-endian u32 (10.0.2.2 = 0x0A000202),
//! `port` a plain number. A socket belongs to the process that opened it; ids are small
//! integers, valid only in that process. Everything needs the Net (or System) capability.
//! The ABI is documented in docs/en/syscall-abi.md ("Sockets").
//!
//! Waiting (recv, accept, poll) parks the task for one timer tick at a time and polls the
//! NIC in between, so a waiting program does not take the CPU from the shell.

extern crate alloc;

use alloc::collections::VecDeque;
use alloc::vec::Vec;

use crate::core::rights;
use crate::core::scheduler::{self, Capability};
use crate::core::sync::{rank, IrqSpinLock};
use crate::mm::usercopy;
use super::SyscallError as E;

/// Socket kinds for `sock_open`.
pub const KIND_UDP: u64 = 1;
pub const KIND_TCP: u64 = 2;

/// `sock_send` flag: do not wait for room in the send buffer.
pub const SEND_NONBLOCK: u64 = 1;

/// `sock_poll` event bits.
pub const POLL_IN: u16 = 1;
pub const POLL_OUT: u16 = 2;
/// The peer closed or reset the connection (reported whether asked for or not).
pub const POLL_HUP: u16 = 4;
/// The id is not an open socket of this process.
pub const POLL_INVALID: u16 = 8;

/// `sock_info` states.
pub const STATE_OPEN: u8 = 1;
pub const STATE_LISTENING: u8 = 2;
pub const STATE_CONNECTED: u8 = 3;
pub const STATE_PEER_CLOSED: u8 = 4;
pub const STATE_CLOSED: u8 = 5;
pub const STATE_CONNECTING: u8 = 6;

/// Sockets behind descriptors (core/syscall/sockfd.rs) are in the same table. Their number
/// carries this bit, which a program cannot pass (`plain`), and their owner is this value.
pub(super) const FD_ID: u64 = 1 << 32;
const FD_OWNER: u32 = u32::MAX;

/// A socket number from a program: never one of a descriptor.
pub(super) fn plain(id: u64) -> u64 {
    if id < FD_ID { id } else { u32::MAX as u64 }
}

fn slot(id: u64) -> usize {
    (id & (FD_ID - 1)) as usize
}

/// The owner that socket `id` must have.
fn owner(id: u64) -> u32 {
    if id & FD_ID != 0 { FD_OWNER } else { scheduler::current_pid() }
}

const MAX_SOCKETS: usize = 64;
/// Datagrams queued per UDP socket; more are dropped, as by a full socket buffer.
const UDP_QUEUE: usize = 256;
/// Bytes queued per UDP socket.
const UDP_QUEUE_BYTES: usize = 512 * 1024;
/// Largest single read or write.
const MAX_IO: usize = 64 * 1024;
/// Largest `sock_poll` set.
const MAX_POLL: usize = 64;
/// Ephemeral UDP ports. The DNS resolver and the kernel's OSTP client use 49152 and up.
const EPHEMERAL_FIRST: u16 = 32768;
const EPHEMERAL_LAST: u16 = 49151;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Tcp {
    /// Opened, not yet connected or listening.
    Idle,
    Stream(usize),
    Listener(usize),
}

struct Datagram {
    ip: [u8; 4],
    port: u16,
    data: Vec<u8>,
}

struct Sock {
    /// Owning process; 0 = the owner exited and a TCP connection still has to be dropped.
    owner: u32,
    udp: bool,
    local_ip: [u8; 4],
    local_port: u16,
    remote: Option<([u8; 4], u16)>,
    tcp: Tcp,
    rxq: VecDeque<Datagram>,
    rx_bytes: usize,
    /// Owner 0: finish the connection in the background instead of resetting it.
    graceful: bool,
}

static SOCKS: IrqSpinLock<Vec<Option<Sock>>> = IrqSpinLock::new("net.socks", rank::DEV, Vec::new());
static NEXT_EPHEMERAL: core::sync::atomic::AtomicU16 = core::sync::atomic::AtomicU16::new(EPHEMERAL_FIRST);

fn can_net() -> bool {
    scheduler::has_capability(Capability::Net) || scheduler::has_capability(Capability::System)
}

fn ip_of(v: u64) -> [u8; 4] {
    (v as u32).to_be_bytes()
}

fn now_ticks() -> u64 {
    crate::arch::x86_64::idt::timer_ticks()
}

fn uerr(e: usercopy::UserCopyError) -> i64 {
    E::from(e) as i64
}

/// Run `f` on socket `id` of the calling process.
fn with_sock<T>(id: u64, f: impl FnOnce(&mut Sock) -> Result<T, E>) -> Result<T, E> {
    let me = owner(id);
    let mut t = SOCKS.lock();
    match t.get_mut(slot(id)).and_then(|s| s.as_mut()) {
        Some(s) if s.owner == me => f(s),
        _ => Err(E::BadHandle),
    }
}

fn udp_port_in_use(t: &[Option<Sock>], port: u16) -> bool {
    t.iter().flatten().any(|s| s.udp && s.local_port == port)
}

fn pick_ephemeral(t: &[Option<Sock>]) -> Option<u16> {
    use core::sync::atomic::Ordering;
    let span = (EPHEMERAL_LAST - EPHEMERAL_FIRST) as u32 + 1;
    for _ in 0..span {
        let p = NEXT_EPHEMERAL.fetch_add(1, Ordering::Relaxed);
        let p = if (EPHEMERAL_FIRST..=EPHEMERAL_LAST).contains(&p) {
            p
        } else {
            NEXT_EPHEMERAL.store(EPHEMERAL_FIRST + 1, Ordering::Relaxed);
            EPHEMERAL_FIRST
        };
        if !udp_port_in_use(t, p) {
            return Some(p);
        }
    }
    None
}

/// Drop TCP connections whose owner exited. Runs in task context at the start of
/// every socket call: `process_gone` runs where it must not block on the network.
pub(super) fn reap_orphans() {
    let mut dead: Vec<(Tcp, bool)> = Vec::new();
    {
        let mut t = SOCKS.lock();
        for slot in t.iter_mut() {
            if matches!(slot, Some(s) if s.owner == 0) {
                if let Some(s) = slot.take() {
                    dead.push((s.tcp, s.graceful));
                }
            }
        }
    }
    for (tcp, graceful) in dead {
        match tcp {
            Tcp::Stream(c) if graceful => crate::net::tcp::release(c),
            Tcp::Stream(c) | Tcp::Listener(c) => crate::net::tcp::abort(c),
            Tcp::Idle => {}
        }
    }
}

/// Once a second: what exited programs left, and retransmissions while no call waits for the
/// network.
extern "C" fn timer() -> ! {
    loop {
        // Interrupts stay off: the connection table must not change hands half way, as in a
        // system call. SAFETY: park returns with them off.
        unsafe { core::arch::asm!("cli", options(nostack)) };
        scheduler::park(now_ticks() + 100);
        reap_orphans();
        crate::net::poll_rx();
    }
}

/// Start the kernel thread with the timers of the network.
pub fn start_timer() -> bool {
    const STACK: usize = 64 * 1024;
    let stack: &'static mut [u8] = alloc::boxed::Box::leak(alloc::vec![0u8; STACK].into_boxed_slice());
    let top = (stack.as_ptr() as u64 + STACK as u64) & !0xF;
    scheduler::spawn_named("net-timer", scheduler::Priority::Normal, timer as usize as u64, top - 8, 0, &[]).is_some()
}

/// The last descriptor of a socket is closed. May run in an interrupt handler: the
/// connection itself is finished by `reap_orphans`.
pub fn release_fd(id: u64) {
    let gone = {
        let mut t = SOCKS.lock();
        let Some(entry) = t.get_mut(slot(id)) else { return };
        match entry {
            Some(s) if s.owner != FD_OWNER => return,
            Some(s) if !s.udp && s.tcp != Tcp::Idle => {
                s.owner = 0;
                s.graceful = true;
                None
            }
            _ => entry.take(),
        }
    };
    drop(gone);
}

/// A process is gone: free its UDP sockets now, leave its TCP connections to `reap_orphans`.
pub fn process_gone(pid: u32) {
    let mut t = SOCKS.lock();
    for slot in t.iter_mut() {
        let mine = matches!(slot, Some(s) if s.owner == pid);
        if !mine {
            continue;
        }
        let keep = matches!(slot, Some(s) if !s.udp && s.tcp != Tcp::Idle);
        if keep {
            if let Some(s) = slot.as_mut() {
                s.owner = 0;
                s.rxq.clear();
            }
        } else {
            *slot = None;
        }
    }
}

/// Called by `net::udp` for every datagram no kernel protocol claimed. Returns true if a
/// socket took it (or dropped it because its queue was full).
pub fn on_udp(src_ip: [u8; 4], src_port: u16, dst_port: u16, payload: &[u8]) -> bool {
    let mut t = SOCKS.lock();
    for s in t.iter_mut().flatten() {
        if !s.udp || s.owner == 0 || s.local_port != dst_port {
            continue;
        }
        if let Some((rip, rport)) = s.remote {
            if rip != src_ip || rport != src_port {
                continue;
            }
        }
        if s.rxq.len() < UDP_QUEUE && s.rx_bytes + payload.len() <= UDP_QUEUE_BYTES {
            s.rx_bytes += payload.len();
            s.rxq.push_back(Datagram { ip: src_ip, port: src_port, data: payload.to_vec() });
        }
        return true;
    }
    false
}

/// Wait until `ready()` or `timeout_ms` passed (0: check once). The NIC is polled before
/// each check; between checks the task sleeps one timer tick.
pub(super) fn wait_for(timeout_ms: u64, mut ready: impl FnMut() -> bool) -> bool {
    let ticks = if timeout_ms == 0 { 0 } else { (timeout_ms.min(u64::MAX - 9) + 9) / 10 };
    let deadline = now_ticks().saturating_add(ticks);
    loop {
        crate::net::poll_rx();
        if ready() {
            return true;
        }
        let now = now_ticks();
        if timeout_ms == 0 || now >= deadline {
            return false;
        }
        // SAFETY: park wants interrupts off on entry; it returns with them off.
        unsafe { core::arch::asm!("cli", options(nostack)) };
        scheduler::park(now + 1);
    }
}

// ─── Syscalls ────────────────────────────────────────────────────────────────

/// 340
pub fn sock_open(kind: u64) -> i64 {
    open_for(kind, scheduler::current_pid())
}

/// A socket for a descriptor: its number has `FD_ID`.
pub(super) fn open_fd(kind: u64) -> i64 {
    match open_for(kind, FD_OWNER) {
        i if i >= 0 => i | FD_ID as i64,
        e => e,
    }
}

fn insert(sock: Sock) -> Option<usize> {
    let mut t = SOCKS.lock();
    if let Some(i) = t.iter().position(|s| s.is_none()) {
        t[i] = Some(sock);
        return Some(i);
    }
    if t.len() >= MAX_SOCKETS {
        return None;
    }
    t.push(Some(sock));
    Some(t.len() - 1)
}

fn open_for(kind: u64, owner: u32) -> i64 {
    if !can_net() || !rights::net() {
        return E::PermissionDenied as i64;
    }
    reap_orphans();
    let udp = match kind {
        KIND_UDP => true,
        KIND_TCP => false,
        _ => return E::InvalidArgument as i64,
    };
    let sock = Sock {
        owner,
        udp,
        local_ip: [0; 4],
        local_port: 0,
        remote: None,
        tcp: Tcp::Idle,
        rxq: VecDeque::new(),
        rx_bytes: 0,
        graceful: false,
    };
    insert(sock).map_or(E::TableFull as i64, |i| i as i64)
}

/// 341. Port 0 picks a free ephemeral port. UDP: a port another socket has gives Busy.
/// TCP: remembers the port for `sock_listen` (connections pick their own source port).
pub fn sock_bind(id: u64, ip: u64, port: u64) -> i64 {
    if !can_net() {
        return E::PermissionDenied as i64;
    }
    if port > u16::MAX as u64 {
        return E::InvalidArgument as i64;
    }
    let me = owner(id);
    let tcp_port = if port == 0 { crate::net::tcp::free_port() } else { 0 };
    let mut t = SOCKS.lock();
    let udp = match t.get(slot(id)).and_then(|s| s.as_ref()) {
        Some(s) if s.owner == me => {
            if s.local_port != 0 || s.tcp != Tcp::Idle {
                return E::Busy as i64;
            }
            s.udp
        }
        _ => return E::BadHandle as i64,
    };
    let port = if port == 0 && !udp {
        tcp_port
    } else if port == 0 {
        match pick_ephemeral(&t) {
            Some(p) => p,
            None => return E::Busy as i64,
        }
    } else {
        if udp && udp_port_in_use(&t, port as u16) {
            return E::Busy as i64;
        }
        port as u16
    };
    if let Some(Some(s)) = t.get_mut(slot(id)) {
        s.local_ip = ip_of(ip);
        s.local_port = port;
    }
    0
}

/// 342. UDP: sets the peer (`sock_send` goes there, other senders are filtered out);
/// binds an ephemeral port first if needed. TCP: active open, waits up to 10 s.
pub fn sock_connect(id: u64, ip: u64, port: u64) -> i64 {
    connect_for(id, ip, port, 10_000)
}

/// `timeout_ms` 0: TCP only starts to connect, and the result is WouldBlock.
pub(super) fn connect_for(id: u64, ip: u64, port: u64, timeout_ms: u64) -> i64 {
    if !can_net() {
        return E::PermissionDenied as i64;
    }
    if port == 0 || port > u16::MAX as u64 {
        return E::InvalidArgument as i64;
    }
    reap_orphans();
    let addr = ip_of(ip);
    if !rights::connect(addr) {
        return E::PermissionDenied as i64;
    }
    let me = owner(id);
    {
        let mut t = SOCKS.lock();
        let (udp, unbound) = match t.get(slot(id)).and_then(|s| s.as_ref()) {
            Some(s) if s.owner == me => (s.udp, s.local_port == 0),
            _ => return E::BadHandle as i64,
        };
        if udp {
            let eph = if unbound {
                match pick_ephemeral(&t) {
                    Some(p) => Some(p),
                    None => return E::Busy as i64,
                }
            } else {
                None
            };
            if let Some(Some(s)) = t.get_mut(slot(id)) {
                if let Some(p) = eph {
                    s.local_port = p;
                }
                if s.local_ip == [0; 4] {
                    s.local_ip = source_for(addr);
                }
                s.remote = Some((addr, port as u16));
            }
            return 0;
        }
        match t.get(slot(id)).and_then(|s| s.as_ref()) {
            Some(s) if s.tcp == Tcp::Idle => {}
            _ => return E::Busy as i64,
        }
    }
    if !usable(addr) {
        return E::IoError as i64;
    }
    use crate::net::tcp::{self, TcpState};
    let conn = match tcp::connect_start(addr, port as u16) {
        Ok(c) => c,
        Err(_) => return E::TableFull as i64,
    };
    tcp::hold(conn);
    let local = tcp::conn_info(conn).map(|(_, lp, _, _)| lp).unwrap_or(0);
    let mut bound = 0;
    let r = with_sock(id, |s| {
        bound = s.local_port;
        s.tcp = Tcp::Stream(conn);
        s.local_port = local;
        s.local_ip = source_for(addr);
        s.remote = Some((addr, port as u16));
        Ok(())
    });
    if let Err(e) = r {
        tcp::abort(conn);
        return e as i64;
    }
    if timeout_ms == 0 {
        return E::WouldBlock as i64;
    }
    let done = wait_for(timeout_ms, || {
        tcp::service(conn);
        tcp::conn_state(conn) != TcpState::SynSent
    });
    if done && tcp::conn_state(conn) != TcpState::Closed {
        return 0;
    }
    let late = !done || tcp::error(conn) == Some(tcp::TcpError::TimedOut);
    // The socket can try again.
    let _ = with_sock(id, |s| {
        s.tcp = Tcp::Idle;
        s.local_port = bound;
        s.remote = None;
        Ok(())
    });
    tcp::abort(conn);
    if late { E::Timeout as i64 } else { E::PeerClosed as i64 }
}

/// Our address as the peer sees it (a loopback packet comes from where it goes, net/ipv4.rs).
fn source_for(peer: [u8; 4]) -> [u8; 4] {
    // SAFETY: four bytes that only the network setup writes.
    if peer[0] == 127 { peer } else { unsafe { crate::net::OUR_IP } }
}

/// This machine answers without a network card.
fn usable(ip: [u8; 4]) -> bool {
    ip[0] == 127 || crate::net::is_up()
}

/// 343. TCP socket bound to a port starts accepting connections.
pub fn sock_listen(id: u64) -> i64 {
    if !can_net() || !rights::serve() {
        return E::PermissionDenied as i64;
    }
    let port = match with_sock(id, |s| {
        if s.udp || s.tcp != Tcp::Idle {
            return Err(E::InvalidArgument);
        }
        if s.local_port == 0 {
            return Err(E::InvalidArgument);
        }
        Ok(s.local_port)
    }) {
        Ok(p) => p,
        Err(e) => return e as i64,
    };
    let lis = match crate::net::tcp::tcp_listen(port) {
        Ok(l) => l,
        Err(_) => return E::Busy as i64,
    };
    crate::net::tcp::hold(lis);
    match with_sock(id, |s| {
        s.tcp = Tcp::Listener(lis);
        Ok(())
    }) {
        Ok(()) => 0,
        Err(e) => {
            crate::net::tcp::abort(lis);
            e as i64
        }
    }
}

pub(super) fn write_addr(dst: u64, ip: [u8; 4], port: u16) -> Result<(), i64> {
    if dst == 0 {
        return Ok(());
    }
    let p = port.to_be_bytes();
    let rec = [ip[0], ip[1], ip[2], ip[3], p[0], p[1], 0, 0];
    usercopy::copy_to_user(dst, &rec).map_err(uerr)
}

/// 344. Waits up to `timeout_ms` for a connection; the peer's address goes to `addr_out`
/// (8 bytes: ip[4], port big-endian, 2 zero bytes; 0 = not wanted).
pub fn sock_accept(id: u64, addr_out: u64, timeout_ms: u64) -> i64 {
    let (new_id, ip, port) = match accept_for(id, timeout_ms) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if let Err(e) = write_addr(addr_out, ip, port) {
        sock_close(new_id);
        return e;
    }
    new_id as i64
}

/// The new socket belongs to whom `id` belongs: a descriptor, or the calling process.
pub(super) fn accept_for(id: u64, timeout_ms: u64) -> Result<(u64, [u8; 4], u16), i64> {
    if !can_net() {
        return Err(E::PermissionDenied as i64);
    }
    reap_orphans();
    let lis = match with_sock(id, |s| match s.tcp {
        Tcp::Listener(l) => Ok(l),
        _ => Err(E::InvalidArgument),
    }) {
        Ok(l) => l,
        Err(e) => return Err(e as i64),
    };
    if !wait_for(timeout_ms, || crate::net::tcp::accept_pending(lis)) {
        return Err(E::Timeout as i64);
    }
    let conn = match crate::net::tcp::tcp_accept(lis, 0) {
        Ok(c) => c,
        Err(crate::net::tcp::TcpError::TimedOut) => return Err(E::Timeout as i64),
        Err(_) => return Err(E::PeerClosed as i64),
    };
    crate::net::tcp::hold(conn);
    let (rip, rport, lport) = match crate::net::tcp::conn_info(conn) {
        Some((_, lp, ip, rp)) => (ip, rp, lp),
        None => {
            crate::net::tcp::abort(conn);
            return Err(E::PeerClosed as i64);
        }
    };
    let new_id = insert(Sock {
        owner: owner(id),
        udp: false,
        // A loopback connection uses the address of the peer (net/ipv4.rs).
        local_ip: source_for(rip),
        local_port: lport,
        remote: Some((rip, rport)),
        tcp: Tcp::Stream(conn),
        rxq: VecDeque::new(),
        rx_bytes: 0,
        graceful: false,
    });
    match new_id {
        Some(i) => Ok((i as u64 | id & FD_ID, rip, rport)),
        None => {
            crate::net::tcp::abort(conn);
            Err(E::TableFull as i64)
        }
    }
}

fn udp_send(id: u64, data: &[u8], to: Option<([u8; 4], u16)>) -> i64 {
    let (src_port, dst) = match with_sock(id, |s| {
        if !s.udp {
            return Err(E::InvalidArgument);
        }
        let dst = match (to, s.remote) {
            (Some(d), _) => d,
            (None, Some(r)) => r,
            (None, None) => return Err(E::InvalidArgument),
        };
        Ok((s.local_port, dst))
    }) {
        Ok(v) => v,
        Err(e) => return e as i64,
    };
    let src_port = if src_port == 0 {
        // First send on an unbound socket: bind an ephemeral port.
        let mut t = SOCKS.lock();
        let p = match pick_ephemeral(&t) {
            Some(p) => p,
            None => return E::Busy as i64,
        };
        match t.get_mut(slot(id)) {
            Some(Some(s)) => s.local_port = p,
            _ => return E::BadHandle as i64,
        }
        p
    } else {
        src_port
    };
    if !usable(dst.0) {
        return E::IoError as i64;
    }
    if !crate::net::udp::send_datagram(dst.0, src_port, dst.1, data) {
        return E::InvalidArgument as i64;
    }
    data.len() as i64
}

/// 345. UDP: one datagram to the connected peer (at most 1472 bytes). TCP: queues bytes;
/// waits for room unless `flags & SEND_NONBLOCK` (then returns what fit, or Timeout if none).
pub fn sock_send(id: u64, buf: u64, len: u64, flags: u64) -> i64 {
    if !can_net() {
        return E::PermissionDenied as i64;
    }
    let len = (len as usize).min(MAX_IO);
    let data = match usercopy::read_user_bytes(buf, len, MAX_IO) {
        Ok(d) => d,
        Err(e) => return uerr(e),
    };
    let tcp = match with_sock(id, |s| Ok(if s.udp { None } else { Some(s.tcp) })) {
        Ok(v) => v,
        Err(e) => return e as i64,
    };
    let conn = match tcp {
        None => return udp_send(id, &data, None),
        Some(Tcp::Stream(c)) => c,
        Some(_) => return E::InvalidArgument as i64,
    };
    if data.is_empty() {
        return 0;
    }
    let n = if flags & SEND_NONBLOCK != 0 {
        crate::net::tcp::service(conn);
        let room = crate::net::tcp::send_space(conn);
        if room == 0 {
            return match crate::net::tcp::conn_state(conn) {
                crate::net::tcp::TcpState::SynSent
                | crate::net::tcp::TcpState::Established
                | crate::net::tcp::TcpState::CloseWait => E::Timeout as i64,
                _ => E::PeerClosed as i64,
            };
        }
        room.min(data.len())
    } else {
        data.len()
    };
    match crate::net::tcp::tcp_send(conn, &data[..n]) {
        Ok(sent) => sent as i64,
        Err(crate::net::tcp::TcpError::TimedOut) => E::Timeout as i64,
        Err(_) => E::PeerClosed as i64,
    }
}

/// 346. UDP only: one datagram to `ip:port`.
pub fn sock_sendto(id: u64, buf: u64, len: u64, ip: u64, port: u64) -> i64 {
    if !can_net() || !rights::send_to(ip_of(ip)) {
        return E::PermissionDenied as i64;
    }
    if port == 0 || port > u16::MAX as u64 {
        return E::InvalidArgument as i64;
    }
    let len = (len as usize).min(MAX_IO);
    let data = match usercopy::read_user_bytes(buf, len, MAX_IO) {
        Ok(d) => d,
        Err(e) => return uerr(e),
    };
    udp_send(id, &data, Some((ip_of(ip), port as u16)))
}

/// `peek`: the data stays in the queue.
pub(super) fn recv_common(id: u64, buf: u64, len: u64, timeout_ms: u64, from: u64, peek: bool) -> i64 {
    if !can_net() {
        return E::PermissionDenied as i64;
    }
    let len = (len as usize).min(MAX_IO);
    let tcp = match with_sock(id, |s| Ok(if s.udp { None } else { Some(s.tcp) })) {
        Ok(v) => v,
        Err(e) => return e as i64,
    };
    match tcp {
        None => {
            let got = wait_for(timeout_ms, || {
                with_sock(id, |s| Ok(!s.rxq.is_empty())).unwrap_or(true)
            });
            if !got {
                return E::Timeout as i64;
            }
            let d = match with_sock(id, |s| {
                if peek {
                    let d = s.rxq.front().ok_or(E::Timeout)?;
                    return Ok(Datagram { ip: d.ip, port: d.port, data: d.data.clone() });
                }
                let d = s.rxq.pop_front().ok_or(E::Timeout)?;
                s.rx_bytes -= d.data.len();
                Ok(d)
            }) {
                Ok(d) => d,
                Err(e) => return e as i64,
            };
            let n = d.data.len().min(len);
            if let Err(e) = usercopy::copy_to_user(buf, &d.data[..n]) {
                return uerr(e);
            }
            if let Err(e) = write_addr(from, d.ip, d.port) {
                return e;
            }
            n as i64
        }
        Some(Tcp::Stream(conn)) => {
            use crate::net::tcp::{self, TcpState};
            if len == 0 {
                return 0;
            }
            let ready = wait_for(timeout_ms, || {
                tcp::service(conn);
                tcp::available(conn) > 0
                    || !matches!(tcp::conn_state(conn), TcpState::SynSent | TcpState::Established
                        | TcpState::SynReceived | TcpState::FinWait1 | TcpState::FinWait2)
            });
            if !ready {
                return E::Timeout as i64;
            }
            let mut kbuf = alloc::vec![0u8; len];
            let seen = if peek { tcp::peek(conn, &mut kbuf) } else { 0 };
            match if seen > 0 { Ok(seen) } else { tcp::tcp_recv_nb(conn, &mut kbuf) } {
                Ok(n) => {
                    if let Err(e) = usercopy::copy_to_user(buf, &kbuf[..n]) {
                        return uerr(e);
                    }
                    if n > 0 {
                        if let Some((rip, rport)) = with_sock(id, |s| Ok(s.remote)).ok().flatten() {
                            if let Err(e) = write_addr(from, rip, rport) {
                                return e;
                            }
                        }
                    }
                    n as i64
                }
                Err(tcp::TcpError::WouldBlock) => E::Timeout as i64,
                Err(_) => E::PeerClosed as i64,
            }
        }
        Some(_) => E::InvalidArgument as i64,
    }
}

/// 347. Waits up to `timeout_ms` (0 = do not wait). UDP: one datagram, cut to `len`.
/// TCP: what is there, 0 at the end of the stream, PeerClosed after a reset.
pub fn sock_recv(id: u64, buf: u64, len: u64, timeout_ms: u64) -> i64 {
    recv_common(id, buf, len, timeout_ms, 0, false)
}

/// 348. As `sock_recv`, and the sender's address goes to `from` (8 bytes, as for accept).
pub fn sock_recvfrom(id: u64, buf: u64, len: u64, timeout_ms: u64, from: u64) -> i64 {
    recv_common(id, buf, len, timeout_ms, from, false)
}

/// 349. TCP: sends what is queued and a FIN, waits up to 3 s for the peer's ACK.
pub fn sock_close(id: u64) -> i64 {
    if !can_net() {
        return E::PermissionDenied as i64;
    }
    let me = owner(id);
    let s = {
        let mut t = SOCKS.lock();
        let mine = matches!(t.get(slot(id)), Some(Some(s)) if s.owner == me);
        if !mine {
            return E::BadHandle as i64;
        }
        t[slot(id)].take()
    };
    if let Some(s) = s {
        match s.tcp {
            Tcp::Stream(c) => crate::net::tcp::tcp_close(c),
            Tcp::Listener(c) => crate::net::tcp::abort(c),
            Tcp::Idle => {}
        }
    }
    reap_orphans();
    0
}

/// `sock_poll` entry, 8 bytes: socket id, events wanted, events seen (written back).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct PollFd {
    pub id: u32,
    pub events: u16,
    pub revents: u16,
}

/// Whether a descriptor's socket is TCP, and how its connection ended, if it did.
pub(super) fn tcp_end(id: u64) -> (bool, Option<crate::net::tcp::TcpError>) {
    match with_sock(id, |s| Ok((!s.udp, s.tcp))) {
        Ok((tcp, Tcp::Stream(c))) => (tcp, crate::net::tcp::error(c)),
        Ok((tcp, _)) => (tcp, None),
        Err(_) => (false, None),
    }
}

/// End our side of a connection: the peer sees the end of the stream.
pub(super) fn shutdown_write(id: u64) -> i64 {
    match with_sock(id, |s| Ok(s.tcp)) {
        Ok(Tcp::Stream(c)) => {
            crate::net::tcp::shutdown_write(c);
            0
        }
        Ok(_) => E::InvalidArgument as i64,
        Err(e) => e as i64,
    }
}

/// Run the timers of a connection; true if it can take data or will never take any.
pub(super) fn can_send(id: u64) -> bool {
    use crate::net::tcp::{self, TcpState};
    match with_sock(id, |s| Ok(s.tcp)) {
        Ok(Tcp::Stream(c)) => {
            tcp::service(c);
            tcp::send_space(c) > 0
                || !matches!(tcp::conn_state(c), TcpState::SynSent | TcpState::Established | TcpState::CloseWait)
        }
        _ => true,
    }
}

pub(super) fn revents_of(id: u64, want: u16) -> u16 {
    use crate::net::tcp::{self, TcpState};
    let me = owner(id);
    let what = {
        let t = SOCKS.lock();
        match t.get(slot(id)).and_then(|s| s.as_ref()) {
            Some(s) if s.owner == me => Some((s.udp, s.tcp, !s.rxq.is_empty())),
            _ => None,
        }
    };
    let (udp, tcpk, has_dgram) = match what {
        Some(v) => v,
        None => return POLL_INVALID,
    };
    let mut r = 0u16;
    if udp {
        if has_dgram {
            r |= POLL_IN;
        }
        r |= POLL_OUT;
    } else {
        match tcpk {
            Tcp::Stream(c) => {
                tcp::service(c);
                let st = tcp::conn_state(c);
                if tcp::available(c) > 0 {
                    r |= POLL_IN;
                }
                match st {
                    TcpState::SynSent | TcpState::Established | TcpState::SynReceived
                    | TcpState::FinWait1 | TcpState::FinWait2 => {}
                    // End of stream: a read returns 0 (or the rest of the data).
                    TcpState::CloseWait | TcpState::LastAck | TcpState::TimeWait => r |= POLL_IN,
                    _ => r |= POLL_IN | POLL_HUP,
                }
                if tcp::send_space(c) > 0 {
                    r |= POLL_OUT;
                }
            }
            Tcp::Listener(l) => {
                if tcp::accept_pending(l) {
                    r |= POLL_IN;
                }
            }
            Tcp::Idle => {}
        }
    }
    r & (want | POLL_HUP | POLL_INVALID)
}

/// 350. `fds` points to `count` PollFd entries. Waits up to `timeout_ms` (0 = check once)
/// for any of them to have an event; writes `revents` back and returns how many have one.
pub fn sock_poll(fds: u64, count: u64, timeout_ms: u64) -> i64 {
    if !can_net() {
        return E::PermissionDenied as i64;
    }
    let count = count as usize;
    if count > MAX_POLL {
        return E::InvalidArgument as i64;
    }
    reap_orphans();
    let size = core::mem::size_of::<PollFd>();
    let raw = match usercopy::read_user_bytes(fds, count * size, MAX_POLL * size) {
        Ok(r) => r,
        Err(e) => return uerr(e),
    };
    let mut set: Vec<PollFd> = (0..count)
        .map(|i| {
            let b = &raw[i * size..(i + 1) * size];
            PollFd {
                id: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
                events: u16::from_le_bytes([b[4], b[5]]),
                revents: 0,
            }
        })
        .collect();
    let mut hits = 0usize;
    wait_for(timeout_ms, || {
        hits = 0;
        for p in set.iter_mut() {
            p.revents = revents_of(p.id as u64, p.events);
            if p.revents != 0 {
                hits += 1;
            }
        }
        hits > 0
    });
    let mut out = Vec::with_capacity(count * size);
    for p in &set {
        out.extend_from_slice(&p.id.to_le_bytes());
        out.extend_from_slice(&p.events.to_le_bytes());
        out.extend_from_slice(&p.revents.to_le_bytes());
    }
    if let Err(e) = usercopy::copy_to_user(fds, &out) {
        return uerr(e);
    }
    hits as i64
}

/// 351. 20 bytes to `out`: kind (1 UDP, 2 TCP), state (STATE_*), 2 zero bytes,
/// local ip[4], local port (u16 LE), remote port (u16 LE), remote ip[4], and for a TCP
/// connection the bytes queued but not yet acknowledged by the peer (u32 LE). A program
/// that must not lose data waits for that to reach 0 before `sock_close`, which gives
/// what is left only 3 s.
pub fn sock_info(id: u64, out: u64) -> i64 {
    if !can_net() {
        return E::PermissionDenied as i64;
    }
    let (udp, tcpk, lip, lport, remote) = match with_sock(id, |s| Ok((s.udp, s.tcp, s.local_ip, s.local_port, s.remote))) {
        Ok(v) => v,
        Err(e) => return e as i64,
    };
    use crate::net::tcp::{self, TcpState};
    let state = if udp {
        if remote.is_some() { STATE_CONNECTED } else { STATE_OPEN }
    } else {
        match tcpk {
            Tcp::Idle => STATE_OPEN,
            Tcp::Listener(_) => STATE_LISTENING,
            Tcp::Stream(c) => match tcp::conn_state(c) {
                TcpState::Established | TcpState::SynReceived | TcpState::FinWait1 | TcpState::FinWait2 => STATE_CONNECTED,
                TcpState::SynSent => STATE_CONNECTING,
                TcpState::CloseWait | TcpState::LastAck | TcpState::TimeWait => STATE_PEER_CLOSED,
                _ => STATE_CLOSED,
            },
        }
    };
    let (rip, rport) = remote.unwrap_or(([0; 4], 0));
    let mut rec = [0u8; 20];
    rec[0] = if udp { KIND_UDP as u8 } else { KIND_TCP as u8 };
    rec[1] = state;
    rec[4..8].copy_from_slice(&lip);
    rec[8..10].copy_from_slice(&lport.to_le_bytes());
    rec[10..12].copy_from_slice(&rport.to_le_bytes());
    rec[12..16].copy_from_slice(&rip);
    if let Tcp::Stream(c) = tcpk {
        rec[16..20].copy_from_slice(&(tcp::unacked(c) as u32).to_le_bytes());
    }
    match usercopy::copy_to_user(out, &rec) {
        Ok(()) => 0,
        Err(e) => uerr(e),
    }
}

/// 354. IPv4 address of a host name (or a dotted literal) as the kernel resolves it:
/// /etc/hosts, the DNS cache, then the DNS servers of /etc/resolv.conf and DHCP. Writes
/// 4 bytes to `out`. NotFound if no answer. Waits for DNS (a few seconds at most).
pub fn net_resolve(name: u64, len: u64, out: u64) -> i64 {
    if !can_net() {
        return E::PermissionDenied as i64;
    }
    let name = match usercopy::read_user_str(name, len as usize, 253) {
        Ok(n) => n,
        Err(e) => return uerr(e),
    };
    let name = name.trim().trim_end_matches('.');
    if name.is_empty() {
        return E::InvalidArgument as i64;
    }
    if !rights::host(name) {
        return E::PermissionDenied as i64;
    }
    if crate::net::resolver::parse_ipv4(name).is_none() && !crate::net::is_up() {
        return E::IoError as i64;
    }
    match crate::net::resolver::resolve_host(name) {
        Ok(ip) => {
            rights::resolved(ip);
            match usercopy::copy_to_user(out, &ip) {
                Ok(()) => 0,
                Err(e) => uerr(e),
            }
        }
        Err(_) => E::NotFound as i64,
    }
}

/// 352. Wall clock (RTC, or NTP when `ntpdate` set it), seconds since the Unix epoch.
/// Needs no capability.
pub fn clock_unix() -> i64 {
    crate::time::unix_secs().max(0)
}

fn has_rdrand() -> bool {
    // CPUID.01H:ECX bit 30.
    let r = unsafe { core::arch::x86_64::__cpuid(1) };
    r.ecx & (1 << 30) != 0
}

fn rdrand64() -> u64 {
    loop {
        let v: u64;
        let ok: u8;
        // SAFETY: only called after has_rdrand().
        unsafe { core::arch::asm!("rdrand {v}", "setc {ok}", v = out(reg) v, ok = out(reg_byte) ok) };
        if ok != 0 {
            return v;
        }
        // RDRAND that keeps failing is a hardware fault; never hand out predictable bytes.
        core::hint::spin_loop();
    }
}

/// 353. `len` (at most 4096) random bytes from RDRAND. NotSupported on a CPU without
/// RDRAND (QEMU: use `-cpu max`); there is no weaker fallback. Needs no capability.
pub fn getrandom(buf: u64, len: u64) -> i64 {
    let len = len as usize;
    if len > 4096 {
        return E::InvalidArgument as i64;
    }
    if !has_rdrand() {
        return E::NotSupported as i64;
    }
    let mut out = alloc::vec![0u8; len];
    for chunk in out.chunks_mut(8) {
        let v = rdrand64().to_ne_bytes();
        chunk.copy_from_slice(&v[..chunk.len()]);
    }
    match usercopy::copy_to_user(buf, &out) {
        Ok(()) => 0,
        Err(e) => uerr(e),
    }
}
