// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! `ostp connect`: one session, the local proxy (SOCKS5 and HTTP CONNECT on one port) and
//! the control socket, in one loop that waits on all sockets with `sock_poll`.
//!
//! The session is never re-established by this program: when it is lost, the program says
//! why and exits, and connecting again is the user's decision.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use liboos::net::{self, Addr, PollFd, Socket, POLL_HUP, POLL_IN, POLL_INVALID, POLL_OUT};
use liboos::println;
use liboos::sys::err;
use ostp_session::proxy::{self, Handshake, Kind, Step};
use ostp_session::{Event, Server, Session, SessionConfig};

use crate::control::CONTROL;
use crate::platform::{errtext, OosPlatform};

/// Most connections the proxy serves at once (the kernel has 16 TCP slots in all, and a
/// loopback connection takes two).
const MAX_CLIENTS: usize = 6;
/// Read from a program at most this much per turn.
const READ_CHUNK: usize = 16 * 1024;
/// Hold at most this much for a program that reads slowly before reading more from the
/// server (with flow control the server stops on its own at 8 MiB).
const MAX_TO_CLIENT: usize = 1024 * 1024;
/// Longest wait for a program to take the last bytes of a closed stream.
const DRAIN_LIMIT_MS: u64 = 60_000;

#[derive(PartialEq, Eq, Clone, Copy)]
enum State {
    /// Reading the SOCKS5 or CONNECT request.
    Handshake,
    /// Waiting for the server to reach the target.
    Opening,
    Open,
    /// Writing what is left, then closing.
    Draining,
}

struct Client {
    sock: Socket,
    peer: Addr,
    state: State,
    hs: Handshake,
    /// SOCKS5: the method reply already went out.
    sent_method: bool,
    kind: Kind,
    target: String,
    stream: Option<u16>,
    /// From the program, not yet taken by the session.
    up: Vec<u8>,
    /// The proxy's own replies, written before any stream data.
    reply: Vec<u8>,
    /// Stream data for the program, not yet written.
    down: VecDeque<u8>,
    /// When everything was handed to the kernel in `Draining` (ms).
    drain_since: Option<u64>,
    done: bool,
}

impl Client {
    fn pending_out(&self) -> bool {
        !self.reply.is_empty() || !self.down.is_empty()
    }

    /// Write what the socket takes now. Returns the stream bytes written (the proxy's
    /// replies do not count: the session only hears about its own data).
    fn write_some(&mut self) -> Result<usize, i64> {
        while !self.reply.is_empty() {
            match self.sock.send_nonblocking(&self.reply) {
                Ok(0) | Err(err::TIMEOUT) => return Ok(0),
                Ok(n) => {
                    self.reply.drain(..n);
                }
                Err(c) => return Err(c),
            }
        }
        let mut total = 0;
        while !self.down.is_empty() {
            let (a, _) = self.down.as_slices();
            let n = match self.sock.send_nonblocking(a) {
                Ok(n) => n,
                Err(err::TIMEOUT) => break,
                Err(c) => return Err(c),
            };
            if n == 0 {
                break;
            }
            self.down.drain(..n);
            total += n;
        }
        Ok(total)
    }
}

fn now_ms() -> u64 {
    liboos::screen::clock_ns() / 1_000_000
}

fn fmt_bytes(n: u64) -> String {
    ostp_session::ostp_core::fmt::fmt_bytes(n)
}

fn status_text(s: &Session<OosPlatform>, label: &str, proxy_addr: Addr, clients: usize) -> String {
    let st = s.stats();
    let (srv, carrier) = s.server();
    let rtt = match st.last_rtt_us {
        Some(us) => format!("{}.{:01} ms", us / 1000, (us % 1000) / 100),
        None => String::from("not measured yet"),
    };
    format!(
        "connected: {label}\nserver: {srv} over {}\nuptime: {} s, last datagram {} ms ago\nround trip: {rtt}\nsent: {} in {} datagrams\nreceived: {} in {} datagrams\nin flight: {} of {} packets\nstreams: {} ({} proxy connections)\nflow control: {}\nproxy: socks5 and http connect on {proxy_addr}",
        carrier.as_str(),
        st.uptime_ms / 1000,
        st.idle_ms,
        fmt_bytes(st.tx_bytes),
        st.tx_datagrams,
        fmt_bytes(st.rx_bytes),
        st.rx_datagrams,
        st.in_flight,
        st.cwnd,
        st.streams,
        clients,
        if st.flow_control { "on" } else { "off (the server does not offer it)" },
    )
}

/// Run a session to `server` until it is lost or `ostp disconnect`. Returns the exit code.
pub fn run(server: &Server, label: &str, proxy_addr: Addr) -> i32 {
    let ctl = match Socket::udp() {
        Ok(s) => s,
        Err(c) => {
            println!("ostp: cannot open the control socket: {}", errtext(c));
            return 1;
        }
    };
    if let Err(c) = ctl.bind(CONTROL) {
        if c == err::BUSY {
            println!("ostp: a session is already running (see `ostp status`; `ostp disconnect` ends it)");
        } else {
            println!("ostp: cannot open the control socket on {CONTROL}: {}", errtext(c));
        }
        return 1;
    }
    let listener = match Socket::tcp() {
        Ok(s) => s,
        Err(c) => {
            println!("ostp: cannot open the proxy socket: {}", errtext(c));
            return 1;
        }
    };
    if let Err(c) = listener.bind(proxy_addr).and_then(|_| listener.listen()) {
        println!("ostp: cannot listen on {proxy_addr}: {}", errtext(c));
        return 1;
    }

    println!("ostp: connecting to {} over {} ...", server.address(), server.carrier.as_str());
    let mut platform = OosPlatform;
    let mut s = match Session::connect(&mut platform, server, SessionConfig::default()) {
        Ok(s) => s,
        Err(e) => {
            println!("ostp: {e}");
            return 1;
        }
    };
    let st = s.stats();
    println!(
        "ostp: connected to {} ({}), handshake {} ms",
        s.server().0,
        label,
        st.handshake_us / 1000
    );
    println!("ostp: proxy on {proxy_addr} (SOCKS5 and HTTP CONNECT); `ostp proxy on` routes surf and curl through it");

    let mut clients: Vec<Client> = Vec::new();
    // Control requests waiting for a pong: (where to answer, deadline).
    let mut ping_waiters: Vec<(Addr, u64)> = Vec::new();
    let mut stopping = false;

    loop {
        // ── Wait ──
        let carrier_id = s
            .datagram_socket()
            .map(|d| d.0.id())
            .or_else(|| s.stream_socket().map(|t| t.0.id()));
        let mut fds: Vec<PollFd> = Vec::with_capacity(3 + clients.len());
        if let Some(id) = carrier_id {
            fds.push(PollFd { id, events: POLL_IN, revents: 0 });
        }
        fds.push(PollFd::new(&ctl, POLL_IN));
        if clients.len() < MAX_CLIENTS {
            fds.push(PollFd::new(&listener, POLL_IN));
        }
        for c in &clients {
            let mut ev = 0;
            let can_up = match (c.state, c.stream) {
                (State::Handshake, _) => true,
                (State::Open, Some(id)) => c.up.is_empty() && s.send_capacity(id) > 0,
                _ => false,
            };
            if can_up {
                ev |= POLL_IN;
            }
            if c.pending_out() {
                ev |= POLL_OUT;
            }
            fds.push(PollFd::new(&c.sock, ev));
        }
        let polled_clients = clients.len();
        let client_fds = fds.len() - polled_clients;
        let wait = if clients.iter().any(|c| !c.up.is_empty() || c.done) {
            0
        } else if clients.iter().any(|c| c.drain_since.is_some()) {
            // A send queue is emptying; nothing to poll for, look again next tick.
            10
        } else {
            s.next_wakeup_ms()
        };
        if let Err(c) = net::poll(&mut fds, wait) {
            println!("ostp: poll failed: {}", errtext(c));
            break;
        }

        // ── Session ──
        if let Err(e) = s.pump() {
            println!("ostp: {e}");
            for c in clients.iter_mut() {
                c.done = true;
            }
            return 1;
        }
        while let Some(ev) = s.next_event() {
            match ev {
                Event::Connected(id) => {
                    if let Some(c) = clients.iter_mut().find(|c| c.stream == Some(id)) {
                        let reply = proxy::success_reply(c.kind, c.kind == Kind::Socks5 && !c.sent_method);
                        c.reply.extend_from_slice(&reply);
                        c.state = State::Open;
                    }
                }
                Event::Data(id, d) => {
                    if let Some(c) = clients.iter_mut().find(|c| c.stream == Some(id)) {
                        c.down.extend(d.iter());
                    } else {
                        // The program is gone; let the server send on.
                        s.consumed(id, d.len());
                    }
                }
                Event::Closed(id) => {
                    if let Some(c) = clients.iter_mut().find(|c| c.stream == Some(id)) {
                        c.stream = None;
                        c.state = State::Draining;
                    }
                }
                Event::Failed(id, why) => {
                    if let Some(c) = clients.iter_mut().find(|c| c.stream == Some(id)) {
                        if c.state == State::Opening {
                            println!("ostp: {} -> {}: {}", c.peer, c.target, why);
                            let reply = proxy::failure_reply(c.kind, c.kind == Kind::Socks5 && !c.sent_method);
                            c.reply.extend_from_slice(&reply);
                        }
                        c.stream = None;
                        c.state = State::Draining;
                    }
                }
                Event::Pong { rtt_us } => {
                    let text = format!("pong from {}: {}.{:03} ms", s.server().0, rtt_us / 1000, rtt_us % 1000);
                    for (to, _) in ping_waiters.drain(..) {
                        let _ = ctl.send_to(text.as_bytes(), to);
                    }
                }
                Event::Silent { secs } => println!("ostp: no answer from the server for {secs} s"),
                Event::Resumed => println!("ostp: the server answers again"),
            }
        }
        let now = now_ms();
        ping_waiters.retain(|(to, deadline)| {
            if now >= *deadline {
                let _ = ctl.send_to(b"no pong within 3 s", *to);
                false
            } else {
                true
            }
        });

        // ── Control ──
        let mut buf = [0u8; 64];
        while let Ok((n, from)) = ctl.recv_from(&mut buf, 0) {
            // Only this machine may control the session.
            if from.ip[0] != 127 {
                continue;
            }
            match core::str::from_utf8(&buf[..n]).unwrap_or("").trim() {
                "status" => {
                    let t = status_text(&s, label, proxy_addr, clients.len());
                    let _ = ctl.send_to(t.as_bytes(), from);
                }
                "ping" => {
                    s.ping();
                    ping_waiters.push((from, now + 3000));
                }
                "disconnect" => {
                    let _ = ctl.send_to(b"disconnected", from);
                    stopping = true;
                }
                other => {
                    let t = format!("unknown request {other:?}");
                    let _ = ctl.send_to(t.as_bytes(), from);
                }
            }
        }
        if stopping {
            break;
        }

        // ── New proxy connections ──
        while clients.len() < MAX_CLIENTS {
            match listener.accept(0) {
                Ok((sock, peer)) => clients.push(Client {
                    sock,
                    peer,
                    state: State::Handshake,
                    hs: Handshake::new(),
                    sent_method: false,
                    kind: Kind::HttpConnect,
                    target: String::new(),
                    stream: None,
                    up: Vec::new(),
                    reply: Vec::new(),
                    down: VecDeque::new(),
                    drain_since: None,
                    done: false,
                }),
                Err(_) => break,
            }
        }

        // ── Proxy connections ──
        let mut rbuf = alloc::vec![0u8; READ_CHUNK];
        for c in clients.iter_mut() {
            // Program -> session.
            if let (State::Open, Some(id)) = (c.state, c.stream) {
                if !c.up.is_empty() {
                    let n = s.send(id, &c.up);
                    c.up.drain(..n);
                }
            }
            let want_read = match (c.state, c.stream) {
                (State::Handshake, _) => true,
                (State::Open, Some(id)) => c.up.is_empty() && s.send_capacity(id) > 0 && c.down.len() < MAX_TO_CLIENT,
                _ => false,
            };
            if want_read {
                match c.sock.recv(&mut rbuf, 0) {
                    Ok(0) => {
                        // The program closed its side.
                        if let Some(id) = c.stream.take() {
                            s.close_stream(id);
                        }
                        c.state = State::Draining;
                    }
                    Ok(n) => match c.state {
                        State::Handshake => match c.hs.feed(&rbuf[..n]) {
                            Step::NeedMore => {}
                            Step::Reply(r) => {
                                c.sent_method = true;
                                c.reply.extend_from_slice(&r);
                            }
                            Step::Connect { kind, target, leftover } => {
                                c.kind = kind;
                                match s.open_stream(&target) {
                                    Ok(id) => {
                                        c.stream = Some(id);
                                        c.state = State::Opening;
                                        c.up = leftover;
                                    }
                                    Err(e) => {
                                        println!("ostp: {} -> {target}: {e}", c.peer);
                                        c.reply.extend_from_slice(&proxy::failure_reply(kind, kind == Kind::Socks5 && !c.sent_method));
                                        c.state = State::Draining;
                                    }
                                }
                                c.target = target;
                            }
                            Step::Refuse { reply, reason } => {
                                println!("ostp: refused a proxy request from {}: {reason}", c.peer);
                                c.reply.extend_from_slice(&reply);
                                c.state = State::Draining;
                            }
                        },
                        _ => {
                            if let Some(id) = c.stream {
                                let taken = s.send(id, &rbuf[..n]);
                                c.up.extend_from_slice(&rbuf[taken..n]);
                            }
                        }
                    },
                    Err(err::TIMEOUT) => {}
                    Err(_) => {
                        if let Some(id) = c.stream.take() {
                            s.close_stream(id);
                        }
                        c.down.clear();
                        c.state = State::Draining;
                    }
                }
            }
            // Session -> program.
            if c.pending_out() {
                match c.write_some() {
                    Ok(n) => {
                        if n > 0 {
                            if let Some(id) = c.stream {
                                s.consumed(id, n);
                            }
                        }
                    }
                    Err(_) => {
                        if let Some(id) = c.stream.take() {
                            s.close_stream(id);
                        }
                        c.reply.clear();
                        c.down.clear();
                        c.state = State::Draining;
                    }
                }
            }
            if c.state == State::Draining && !c.pending_out() {
                // Close only once the kernel has delivered what we wrote: `sock_close`
                // gives a TCP send queue 3 s and drops the rest.
                let since = *c.drain_since.get_or_insert(now);
                let delivered = match c.sock.info() {
                    Ok(i) => i.unacked == 0 || !matches!(i.state, net::STATE_CONNECTED | net::STATE_PEER_CLOSED),
                    Err(_) => true,
                };
                if delivered || now.saturating_sub(since) > DRAIN_LIMIT_MS {
                    c.done = true;
                }
            }
        }
        // Peers that vanished (reset) while their socket was polled.
        for (c, f) in clients.iter_mut().take(polled_clients).zip(fds[client_fds..].iter()) {
            if f.revents & (POLL_HUP | POLL_INVALID) != 0 && !c.pending_out() {
                if let Some(id) = c.stream.take() {
                    s.close_stream(id);
                }
                c.done = true;
            }
        }
        clients.retain(|c| !c.done);
    }

    for c in clients.iter_mut() {
        if let Some(id) = c.stream.take() {
            s.close_stream(id);
        }
    }
    let _ = s.pump();
    s.close();
    println!("ostp: disconnected");
    0
}
