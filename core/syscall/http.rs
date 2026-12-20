// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Syscall 280: the kernel's HTTP and TLS client for ring 3.
//!
//! The operation codes are historical (1-5, 7 and 8 are removed and return InvalidArgument).
//!
//!   OP 6: http_get(WireHttpExchange) -> bytes_read
//!   OP 9: http_fetch(WireHttpFetch) -> body bytes; status, type, final URL in WireHttpInfo

extern crate alloc;

use core::mem::size_of;

use crate::core::scheduler::{self, Capability};
use crate::mm::usercopy;
use super::SyscallError as E;

pub const OP_HTTP_GET: u64 = 6;
pub const OP_HTTP_FETCH: u64 = 9;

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

pub fn http(op: u64, a1: u64) -> i64 {
    if !can_net() {
        return E::PermissionDenied as i64;
    }

    match op {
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
                Err(why) => {
                    // Status 0: the reason in words, in place of the address.
                    let mut info: WireHttpInfo = unsafe { core::mem::zeroed() };
                    let n = why.len().min(info.url.len());
                    info.url[..n].copy_from_slice(&why.as_bytes()[..n]);
                    info.url_len = n as u32;
                    let raw = unsafe {
                        core::slice::from_raw_parts(&info as *const WireHttpInfo as *const u8, size_of::<WireHttpInfo>())
                    };
                    let _ = usercopy::copy_to_user(req.info_ptr, raw);
                    E::IoError as i64
                }
            }
        }

        _ => E::InvalidArgument as i64,
    }
}
