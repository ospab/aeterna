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
        match liboos::http::http_fetch_why(url, MAX_BODY) {
            Ok(r) => Ok(Response {
                status: r.status,
                content_type: r.content_type,
                // The kernel cuts long addresses.
                final_url: if r.final_url.len() >= 512 { String::from(url) } else { r.final_url },
                body: r.body,
                truncated: r.truncated,
            }),
            Err((-2 | -1, _)) => Err(String::from("no permission to use the network")),
            Err((_, why)) if !why.is_empty() => Err(why),
            Err((c, _)) => Err(format!("request failed (code {})", c)),
        }
    }
}

/// `surf --fetch URL`: the response on the output, for the desktop version. It must not wait for
/// the network itself, or the whole desk would stand still.
pub fn fetch_to_stdout(url: &str) -> i32 {
    match KernelFetcher.fetch(url) {
        Ok(r) => if put(r.head_line().as_bytes()) && put(&r.body) { 0 } else { 2 },
        Err(e) => { put(e.as_bytes()); 1 }
    }
}

fn put(mut data: &[u8]) -> bool {
    while !data.is_empty() {
        let n = liboos::write(1, data);
        if n <= 0 { return false; }
        data = &data[n as usize..];
    }
    true
}
