// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! OSTP client syscall wrapper (syscall 280).
//!
//! Exposes kernel-accelerated OSTP operations to ring-3 programs.

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use crate::sys::{self, nr};

pub const OP_CONNECT: u64 = 1;
pub const OP_STATUS: u64 = 2;
pub const OP_PING: u64 = 3;
pub const OP_CLOSE: u64 = 4;
pub const OP_DNS: u64 = 5;
pub const OP_HTTP_GET: u64 = 6;
pub const OP_TCP_EXCHANGE: u64 = 7;
pub const OP_RANDOM: u64 = 8;

#[repr(C)]
#[derive(Clone, Copy)]
struct WireConnParams {
    ip: [u8; 4],
    port: u16,
    tcp: u8,
    tls: u8,
    key_len: u16,
    sni_len: u16,
    key_ptr: u64,
    sni_ptr: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WireDnsRequest {
    name_ptr: u64,
    name_len: u32,
    res_ptr: u64,
    res_len: u32,
    out_ips_ptr: u64,
    max_ips: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WireHttpExchange {
    url_ptr: u64,
    url_len: u32,
    out_ptr: u64,
    max_len: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WireTcpExchange {
    target_ptr: u64,
    target_len: u32,
    req_ptr: u64,
    req_len: u32,
    out_ptr: u64,
    max_len: u32,
}

pub struct ConnParams<'a> {
    pub ip: [u8; 4],
    pub port: u16,
    pub tcp: bool,
    pub tls: bool,
    pub key: &'a str,
    pub sni: &'a str,
}

/// Connect to OSTP server. Returns handshake time in microseconds.
pub fn connect(params: &ConnParams<'_>) -> Result<u64, i64> {
    let wire = WireConnParams {
        ip: params.ip,
        port: params.port,
        tcp: params.tcp as u8,
        tls: params.tls as u8,
        key_len: params.key.len() as u16,
        sni_len: params.sni.len() as u16,
        key_ptr: params.key.as_ptr() as u64,
        sni_ptr: params.sni.as_ptr() as u64,
    };

    let r = unsafe {
        sys::syscall2(nr::OSTP_CTL, OP_CONNECT, &wire as *const _ as u64)
    };
    if r < 0 {
        Err(r)
    } else {
        Ok(r as u64)
    }
}

/// Query active tunnel status string.
pub fn status() -> Result<String, i64> {
    let mut buf = alloc::vec![0u8; 512];
    let r = unsafe {
        sys::syscall3(nr::OSTP_CTL, OP_STATUS, buf.as_mut_ptr() as u64, buf.len() as u64)
    };
    if r < 0 {
        Err(r)
    } else {
        buf.truncate(r as usize);
        Ok(String::from_utf8(buf).unwrap_or_default())
    }
}

/// Send a ping through the active tunnel. Returns round-trip time in microseconds.
pub fn ping() -> Result<u64, i64> {
    let r = unsafe { sys::syscall1(nr::OSTP_CTL, OP_PING) };
    if r < 0 {
        Err(r)
    } else {
        Ok(r as u64)
    }
}

/// Close active tunnel session.
pub fn close() -> Result<(), i64> {
    let r = unsafe { sys::syscall1(nr::OSTP_CTL, OP_CLOSE) };
    if r < 0 {
        Err(r)
    } else {
        Ok(())
    }
}

/// Query DNS through the active tunnel. Returns list of resolved IPv4 addresses.
pub fn dns(name: &str, resolver: &str) -> Result<Vec<[u8; 4]>, i64> {
    let mut ips = [[0u8; 4]; 8];
    let req = WireDnsRequest {
        name_ptr: name.as_ptr() as u64,
        name_len: name.len() as u32,
        res_ptr: resolver.as_ptr() as u64,
        res_len: resolver.len() as u32,
        out_ips_ptr: ips.as_mut_ptr() as u64,
        max_ips: 8,
    };

    let r = unsafe {
        sys::syscall2(nr::OSTP_CTL, OP_DNS, &req as *const _ as u64)
    };
    if r < 0 {
        Err(r)
    } else {
        let count = (r as usize).min(8);
        Ok(ips[..count].to_vec())
    }
}

/// Fetch a URL (HTTP or HTTPS) using the kernel's network and TLS stack.
pub fn http_get(url: &str, max_bytes: usize) -> Result<Vec<u8>, i64> {
    let mut buf = alloc::vec![0u8; max_bytes];
    let req = WireHttpExchange {
        url_ptr: url.as_ptr() as u64,
        url_len: url.len() as u32,
        out_ptr: buf.as_mut_ptr() as u64,
        max_len: max_bytes as u32,
    };

    let r = unsafe {
        sys::syscall2(nr::OSTP_CTL, OP_HTTP_GET, &req as *const _ as u64)
    };
    if r < 0 {
        Err(r)
    } else {
        buf.truncate(r as usize);
        Ok(buf)
    }
}

/// Perform TCP request/response through the tunnel.
pub fn tcp_exchange(target: &str, request: &[u8], max_bytes: usize) -> Result<Vec<u8>, i64> {
    let mut buf = alloc::vec![0u8; max_bytes];
    let req = WireTcpExchange {
        target_ptr: target.as_ptr() as u64,
        target_len: target.len() as u32,
        req_ptr: request.as_ptr() as u64,
        req_len: request.len() as u32,
        out_ptr: buf.as_mut_ptr() as u64,
        max_len: max_bytes as u32,
    };

    let r = unsafe {
        sys::syscall2(nr::OSTP_CTL, OP_TCP_EXCHANGE, &req as *const _ as u64)
    };
    if r < 0 {
        Err(r)
    } else {
        buf.truncate(r as usize);
        Ok(buf)
    }
}

/// Fill buffer with cryptographically secure random bytes from RDRAND/kernel CSPRNG.
pub fn random(buf: &mut [u8]) -> Result<(), i64> {
    let r = unsafe {
        sys::syscall3(nr::OSTP_CTL, OP_RANDOM, buf.as_mut_ptr() as u64, buf.len() as u64)
    };
    if r < 0 {
        Err(r)
    } else {
        Ok(())
    }
}
