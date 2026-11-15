// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Helpers around the OSTP client and the kernel's HTTP client.
//!
//! The OSTP client is the ring-3 package `ostp`. While a session runs it answers on a UDP
//! control socket at 127.0.0.1:1089 (one request word per datagram, a text reply);
//! [`status`] and [`close`] talk to it. [`http_get`] and [`http_fetch`] use the kernel's HTTP
//! and TLS client (syscall 280, operations 6 and 9).

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;
use crate::net::{Addr, Socket};
use crate::sys::{self, nr};

pub const OP_HTTP_GET: u64 = 6;
pub const OP_HTTP_FETCH: u64 = 9;

/// Control socket of a running `ostp connect`.
pub const CONTROL: Addr = Addr::new([127, 0, 0, 1], 1089);

/// No session answered on the control socket.
pub const ERR_NO_SESSION: i64 = -1;

fn ask(cmd: &str, timeout_ms: u64) -> Result<String, i64> {
    let s = Socket::udp()?;
    s.connect(CONTROL)?;
    s.send(cmd.as_bytes())?;
    let mut buf = [0u8; 1400];
    match s.recv(&mut buf, timeout_ms) {
        Ok(n) if n > 0 => Ok(String::from_utf8_lossy(&buf[..n]).into_owned()),
        Ok(_) => Err(ERR_NO_SESSION),
        Err(e) => Err(e),
    }
}

/// Status text of the running OSTP session. `Err`: no session is running.
/// Waits at most 50 ms, so it is cheap enough for a once-per-second status bar.
pub fn status() -> Result<String, i64> {
    ask("status", 50)
}

/// Ask the running OSTP session to disconnect.
pub fn close() -> Result<(), i64> {
    ask("disconnect", 4000).map(|_| ())
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WireHttpExchange {
    url_ptr: u64,
    url_len: u32,
    out_ptr: u64,
    max_len: u32,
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

#[repr(C)]
#[derive(Clone, Copy)]
struct WireHttpFetch {
    url_ptr: u64,
    url_len: u32,
    out_ptr: u64,
    max_len: u32,
    info_ptr: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct WireHttpInfo {
    status: u32,
    truncated: u32,
    ctype_len: u32,
    url_len: u32,
    ctype: [u8; 64],
    url: [u8; 512],
}

/// Result of [`http_fetch`].
pub struct HttpReply {
    /// HTTP status of the final response (404 and 500 pages are returned too).
    pub status: u16,
    /// `Content-Type` header, may be empty.
    pub content_type: String,
    /// URL after redirects (the kernel follows up to 5).
    pub final_url: String,
    pub body: Vec<u8>,
    /// The body was cut at `max_bytes` or is shorter than announced.
    pub truncated: bool,
}

/// Fetch a URL (HTTP or HTTPS) with the kernel's network and TLS stack and
/// return status, content type, final URL and body. At most 1 MiB of body.
pub fn http_fetch(url: &str, max_bytes: usize) -> Result<HttpReply, i64> {
    let max_bytes = max_bytes.min(1024 * 1024);
    let mut buf = alloc::vec![0u8; max_bytes.max(1)];
    let mut info = WireHttpInfo { status: 0, truncated: 0, ctype_len: 0, url_len: 0, ctype: [0; 64], url: [0; 512] };
    let req = WireHttpFetch {
        url_ptr: url.as_ptr() as u64,
        url_len: url.len() as u32,
        out_ptr: buf.as_mut_ptr() as u64,
        max_len: max_bytes as u32,
        info_ptr: &mut info as *mut _ as u64,
    };
    let r = unsafe { sys::syscall2(nr::OSTP_CTL, OP_HTTP_FETCH, &req as *const _ as u64) };
    if r < 0 {
        return Err(r);
    }
    buf.truncate(r as usize);
    let cl = (info.ctype_len as usize).min(64);
    let ul = (info.url_len as usize).min(512);
    Ok(HttpReply {
        status: info.status as u16,
        content_type: String::from_utf8_lossy(&info.ctype[..cl]).into_owned(),
        final_url: String::from_utf8_lossy(&info.url[..ul]).into_owned(),
        body: buf,
        truncated: info.truncated != 0,
    })
}
