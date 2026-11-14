// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Syscall 280: ostp_ctl — OSTP client operations for ring 3.
//!
//! Provides ring-3 programs (such as apps/ostp) full control over the
//! in-kernel OSTP tunnel engine and networking helper functions:
//!
//!   OP 1: connect(WireConnParams) -> handshake_us
//!   OP 2: status(out_buf, max_len) -> bytes_written
//!   OP 3: ping() -> rtt_us
//!   OP 4: close() -> 0
//!   OP 5: dns(WireDnsRequest) -> count_of_ips
//!   OP 6: http_get(WireHttpExchange) -> bytes_read
//!   OP 7: tcp_exchange(WireTcpExchange) -> bytes_received
//!   OP 8: random(buf, len) -> 0
//!   OP 9: http_fetch(WireHttpFetch) -> body bytes; status, type, final URL in WireHttpInfo

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::mem::size_of;

use crate::core::scheduler::{self, Capability};
use crate::mm::usercopy;
use crate::net::ostp::{self, ConnParams};
use super::SyscallError as E;

pub const OP_CONNECT: u64 = 1;
pub const OP_STATUS: u64 = 2;
pub const OP_PING: u64 = 3;
pub const OP_CLOSE: u64 = 4;
pub const OP_DNS: u64 = 5;
pub const OP_HTTP_GET: u64 = 6;
pub const OP_TCP_EXCHANGE: u64 = 7;
pub const OP_RANDOM: u64 = 8;
pub const OP_HTTP_FETCH: u64 = 9;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WireConnParams {
    pub ip: [u8; 4],
    pub port: u16,
    pub tcp: u8,
    pub tls: u8,
    pub key_len: u16,
    pub sni_len: u16,
    pub key_ptr: u64,
    pub sni_ptr: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WireDnsRequest {
    pub name_ptr: u64,
    pub name_len: u32,
    pub res_ptr: u64,
    pub res_len: u32,
    pub out_ips_ptr: u64,
    pub max_ips: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WireHttpExchange {
    pub url_ptr: u64,
    pub url_len: u32,
    pub out_ptr: u64,
    pub max_len: u32,
}

/// Request of OP_HTTP_FETCH. `info_ptr` points to a `WireHttpInfo`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WireHttpFetch {
    pub url_ptr: u64,
    pub url_len: u32,
    pub out_ptr: u64,
    pub max_len: u32,
    pub info_ptr: u64,
}

/// Reply metadata of OP_HTTP_FETCH (final URL and Content-Type are not NUL terminated).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct WireHttpInfo {
    pub status: u32,
    pub truncated: u32,
    pub ctype_len: u32,
    pub url_len: u32,
    pub ctype: [u8; 64],
    pub url: [u8; 512],
}

#[repr(C)]
#[derive(Clone, Copy)]
pub struct WireTcpExchange {
    pub target_ptr: u64,
    pub target_len: u32,
    pub req_ptr: u64,
    pub req_len: u32,
    pub out_ptr: u64,
    pub max_len: u32,
}

fn can_net() -> bool {
    scheduler::has_capability(Capability::Net) || scheduler::has_capability(Capability::System)
}

unsafe fn read_val<T: Copy>(src: u64) -> Result<T, E> {
    let mut val: T = core::mem::zeroed();
    let bytes = core::slice::from_raw_parts_mut(
        &mut val as *mut T as *mut u8,
        size_of::<T>(),
    );
    usercopy::copy_from_user(bytes, src).map_err(E::from)?;
    Ok(val)
}

pub fn ostp_ctl(op: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> i64 {
    if !can_net() {
        return E::PermissionDenied as i64;
    }

    match op {
        OP_CONNECT => {
            let wire = match unsafe { read_val::<WireConnParams>(a1) } {
                Ok(w) => w,
                Err(e) => return e as i64,
            };
            let key = match usercopy::read_user_str(wire.key_ptr, wire.key_len as usize, 512) {
                Ok(k) => k,
                Err(e) => return E::from(e) as i64,
            };
            let sni = if wire.sni_len > 0 {
                match usercopy::read_user_str(wire.sni_ptr, wire.sni_len as usize, 256) {
                    Ok(s) => s,
                    Err(e) => return E::from(e) as i64,
                }
            } else {
                String::new()
            };

            let p = ConnParams {
                ip: wire.ip,
                port: wire.port,
                key,
                tcp: wire.tcp != 0,
                tls: wire.tls != 0,
                sni,
            };

            match ostp::connect(p) {
                Ok(us) => us as i64,
                Err(_) => E::IoError as i64,
            }
        }

        OP_STATUS => {
            let st = match ostp::status() {
                Some(s) => s,
                None => return E::NotFound as i64,
            };
            let out_len = a2 as usize;
            if out_len == 0 {
                return E::InvalidArgument as i64;
            }
            let text = format!(
                "state={};server={};transport={};uptime_ms={};tx_bytes={};rx_bytes={};tx_dgrams={};rx_dgrams={};idle_ms={};in_flight={};cwnd={}",
                st.state, st.server, st.transport, st.uptime_ms, st.tx_bytes, st.rx_bytes,
                st.tx_dgrams, st.rx_dgrams, st.idle_ms, st.in_flight, st.cwnd_packets
            );
            let bytes = text.as_bytes();
            let n = bytes.len().min(out_len);
            if let Err(e) = usercopy::copy_to_user(a1, &bytes[..n]) {
                return E::from(e) as i64;
            }
            n as i64
        }

        OP_PING => {
            match ostp::ping() {
                Ok(us) => us as i64,
                Err(_) => E::IoError as i64,
            }
        }

        OP_CLOSE => {
            ostp::close();
            0
        }

        OP_DNS => {
            let req = match unsafe { read_val::<WireDnsRequest>(a1) } {
                Ok(r) => r,
                Err(e) => return e as i64,
            };
            let name = match usercopy::read_user_str(req.name_ptr, req.name_len as usize, 256) {
                Ok(n) => n,
                Err(e) => return E::from(e) as i64,
            };
            let resolver = if req.res_len > 0 {
                match usercopy::read_user_str(req.res_ptr, req.res_len as usize, 64) {
                    Ok(r) => r,
                    Err(e) => return E::from(e) as i64,
                }
            } else {
                String::from("1.1.1.1:53")
            };

            match ostp::dns(&name, &resolver) {
                Ok((ips, _rtt)) => {
                    let max = (req.max_ips as usize).min(ips.len());
                    for (i, &ip) in ips.iter().take(max).enumerate() {
                        let dst = req.out_ips_ptr + (i * 4) as u64;
                        if let Err(e) = usercopy::copy_to_user(dst, &ip) {
                            return E::from(e) as i64;
                        }
                    }
                    max as i64
                }
                Err(_) => E::IoError as i64,
            }
        }

        OP_HTTP_GET => {
            let req = match unsafe { read_val::<WireHttpExchange>(a1) } {
                Ok(r) => r,
                Err(e) => return e as i64,
            };
            let url = match usercopy::read_user_str(req.url_ptr, req.url_len as usize, 1024) {
                Ok(u) => u,
                Err(e) => return E::from(e) as i64,
            };
            let max_bytes = (req.max_len as usize).min(512 * 1024);
            match crate::userspace::axon::net_tools::http_get(&url, max_bytes) {
                Ok(body) => {
                    let n = body.len().min(req.max_len as usize);
                    if let Err(e) = usercopy::copy_to_user(req.out_ptr, &body[..n]) {
                        return E::from(e) as i64;
                    }
                    n as i64
                }
                Err(_) => E::IoError as i64,
            }
        }

        OP_HTTP_FETCH => {
            let req = match unsafe { read_val::<WireHttpFetch>(a1) } {
                Ok(r) => r,
                Err(e) => return e as i64,
            };
            let url = match usercopy::read_user_str(req.url_ptr, req.url_len as usize, 2048) {
                Ok(u) => u,
                Err(e) => return E::from(e) as i64,
            };
            let max_bytes = (req.max_len as usize).min(1024 * 1024);
            match crate::userspace::axon::net_tools::http_fetch(&url, max_bytes) {
                Ok(r) => {
                    let n = r.body.len().min(max_bytes);
                    if let Err(e) = usercopy::copy_to_user(req.out_ptr, &r.body[..n]) {
                        return E::from(e) as i64;
                    }
                    let mut info = WireHttpInfo {
                        status: r.status as u32,
                        truncated: r.truncated as u32,
                        ctype_len: 0,
                        url_len: 0,
                        ctype: [0; 64],
                        url: [0; 512],
                    };
                    let cl = r.content_type.len().min(64);
                    info.ctype[..cl].copy_from_slice(&r.content_type.as_bytes()[..cl]);
                    info.ctype_len = cl as u32;
                    let ul = r.final_url.len().min(512);
                    info.url[..ul].copy_from_slice(&r.final_url.as_bytes()[..ul]);
                    info.url_len = ul as u32;
                    let raw = unsafe {
                        core::slice::from_raw_parts(&info as *const WireHttpInfo as *const u8, size_of::<WireHttpInfo>())
                    };
                    if let Err(e) = usercopy::copy_to_user(req.info_ptr, raw) {
                        return E::from(e) as i64;
                    }
                    n as i64
                }
                Err(_) => E::IoError as i64,
            }
        }

        OP_TCP_EXCHANGE => {
            let req = match unsafe { read_val::<WireTcpExchange>(a1) } {
                Ok(r) => r,
                Err(e) => return e as i64,
            };
            let target = match usercopy::read_user_str(req.target_ptr, req.target_len as usize, 256) {
                Ok(t) => t,
                Err(e) => return E::from(e) as i64,
            };
            let request = match usercopy::read_user_bytes(req.req_ptr, req.req_len as usize, 64 * 1024) {
                Ok(b) => b,
                Err(e) => return E::from(e) as i64,
            };

            let mut out = Vec::new();
            let mut sink = |chunk: &[u8]| {
                out.extend_from_slice(chunk);
            };

            let max_bytes = (req.max_len as usize).min(1024 * 1024);
            match ostp::tcp_exchange(&target, &request, max_bytes, 3000, &mut sink) {
                Ok(n) => {
                    let count = n.min(req.max_len as usize);
                    if let Err(e) = usercopy::copy_to_user(req.out_ptr, &out[..count]) {
                        return E::from(e) as i64;
                    }
                    count as i64
                }
                Err(_) => E::IoError as i64,
            }
        }

        OP_RANDOM => {
            let len = a2 as usize;
            if len == 0 || len > 4096 {
                return E::InvalidArgument as i64;
            }
            let mut buf = alloc::vec![0u8; len];
            ostp::rng::fill(&mut buf);
            if let Err(e) = usercopy::copy_to_user(a1, &buf) {
                return E::from(e) as i64;
            }
            0
        }

        _ => E::InvalidArgument as i64,
    }
}
