// SPDX-License-Identifier: AGPL-3.0-only
//! Network access through the kernel (`liboos::http::http_fetch`, syscall 280 op 9).
//! The kernel resolves, connects (TLS for https), follows up to 5 redirects and caps the body.

use alloc::format;
use alloc::string::String;

use surf_engine::{Fetcher, Response};

/// Largest body we ask for.
pub const MAX_BODY: usize = 1024 * 1024;

pub struct KernelFetcher;

impl Fetcher for KernelFetcher {
    fn fetch(&mut self, url: &str) -> Result<Response, String> {
        match liboos::http::http_fetch(url, MAX_BODY) {
            Ok(r) => Ok(Response {
                status: r.status,
                content_type: r.content_type,
                final_url: r.final_url,
                body: r.body,
                truncated: r.truncated,
            }),
            Err(-2) | Err(-1) => Err(String::from("no permission to use the network")),
            Err(c) => Err(format!("request failed (code {}): network down, name not found, TLS error or timeout", c)),
        }
    }
}
