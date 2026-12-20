// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! `ostp_session::Platform` for ospab.os: sockets 340..=351, the wall clock (352),
//! RDRAND (353) and the kernel's resolver (354), all through liboos.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};

use liboos::net::{Addr, Socket};
use liboos::sys::err;
use ostp_session::{DatagramSocket, Error, Platform, StreamSocket};

pub struct OosPlatform;

pub struct Datagram(pub Socket);
pub struct Stream(pub Socket);

/// Words for a kernel error code.
pub fn errtext(code: i64) -> &'static str {
    match code {
        err::PERMISSION_DENIED => "no permission to use the network",
        err::INVALID_ARGUMENT => "invalid argument",
        err::NOT_FOUND => "not found",
        err::BUSY => "address already in use",
        err::NOT_SUPPORTED => "not supported on this machine",
        -8 => "network is down",
        err::BAD_HANDLE => "bad socket",
        err::PEER_CLOSED => "connection refused or reset",
        err::TABLE_FULL => "no free sockets or connections",
        err::TIMEOUT => "timed out",
        _ => "error",
    }
}

fn net_err(what: &str, code: i64) -> Error {
    Error::Net(format!("{what}: {} ({code})", errtext(code)))
}

fn addr_of(a: SocketAddr) -> Result<Addr, Error> {
    match a {
        SocketAddr::V4(v4) => Ok(Addr::new(v4.ip().octets(), v4.port())),
        SocketAddr::V6(_) => Err(Error::Net(String::from("IPv6 servers are not supported on ospab.os"))),
    }
}

impl DatagramSocket for Datagram {
    fn send(&mut self, data: &[u8]) -> Result<(), Error> {
        self.0.send(data).map(|_| ()).map_err(|c| net_err("UDP send", c))
    }

    fn recv(&mut self, buf: &mut [u8], timeout_ms: u64) -> Result<Option<usize>, Error> {
        match self.0.recv(buf, timeout_ms) {
            Ok(n) => Ok(Some(n)),
            Err(err::TIMEOUT) => Ok(None),
            Err(c) => Err(net_err("UDP receive", c)),
        }
    }
}

impl StreamSocket for Stream {
    fn send_all(&mut self, data: &[u8]) -> Result<(), Error> {
        let mut off = 0;
        while off < data.len() {
            match self.0.send(&data[off..]) {
                Ok(0) => return Err(Error::Net(String::from("TCP send: connection stalled"))),
                Ok(n) => off += n,
                Err(c) => return Err(net_err("TCP send", c)),
            }
        }
        Ok(())
    }

    fn recv(&mut self, buf: &mut [u8], timeout_ms: u64) -> Result<Option<usize>, Error> {
        match self.0.recv(buf, timeout_ms) {
            Ok(n) => Ok(Some(n)),
            Err(err::TIMEOUT) => Ok(None),
            Err(c) => Err(net_err("TCP receive", c)),
        }
    }
}

impl Platform for OosPlatform {
    type Datagram = Datagram;
    type Stream = Stream;

    fn now_ns() -> u64 {
        liboos::screen::clock_ns()
    }

    fn unix_secs() -> u64 {
        liboos::net::unix_secs()
    }

    fn fill_random(buf: &mut [u8]) {
        // `main` checked at start-up that RDRAND works; there is no weaker source to use.
        if liboos::net::getrandom(buf).is_err() {
            panic!("RDRAND failed");
        }
    }

    fn resolve(&mut self, host: &str, port: u16) -> Result<Vec<SocketAddr>, Error> {
        let h = host.trim_start_matches('[').trim_end_matches(']');
        if let Ok(ip) = h.parse::<IpAddr>() {
            return Ok(alloc::vec![SocketAddr::new(ip, port)]);
        }
        match liboos::net::resolve(h) {
            Ok(ip) => Ok(alloc::vec![SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::from(ip), port))]),
            Err(c) => Err(Error::Net(format!("cannot resolve {host}: {} ({c})", errtext(c)))),
        }
    }

    fn udp_connect(&mut self, addr: SocketAddr) -> Result<Datagram, Error> {
        let a = addr_of(addr)?;
        let s = Socket::udp().map_err(|c| net_err("UDP socket", c))?;
        s.connect(a).map_err(|c| net_err("UDP connect", c))?;
        Ok(Datagram(s))
    }

    fn tcp_connect(&mut self, addr: SocketAddr) -> Result<Stream, Error> {
        let a = addr_of(addr)?;
        let s = Socket::tcp().map_err(|c| net_err("TCP socket", c))?;
        s.connect(a).map_err(|c| net_err(&format!("TCP connect to {addr}"), c))?;
        Ok(Stream(s))
    }
}
