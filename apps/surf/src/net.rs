// SPDX-License-Identifier: AGPL-3.0-only
//! Network access through Surf's separate native, certificate-verifying libcurl worker.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use surf_engine::{Fetcher, Response};
use liboos::process::{self, SpawnOptions};

/// Largest body we ask for.
pub const MAX_BODY: usize = 1024 * 1024;
const MAX_REPLY: usize = MAX_BODY + 1024;
const WORKER: &str = "/usr/bin/surf-verified-fetch";

pub struct KernelFetcher;

impl Fetcher for KernelFetcher {
    fn fetch(&mut self, url: &str) -> Result<Response, String> {
        let failed = || String::from("verified web transport unavailable");
        let (reader, writer) = process::pipe().map_err(|_| failed())?;
        let (stdin, no_input) = process::pipe().map_err(|_| failed())?;
        drop(no_input);
        let pid = process::spawn_with(&SpawnOptions {
            path: WORKER, args: &[WORKER, url], env: &[],
            fd_map: &[(0, stdin.as_raw()), (1, writer.as_raw())],
            inherit: false, caps: 0,
        }).map_err(|_| failed())?;
        drop(stdin);
        drop(writer);
        let mut data = Vec::new();
        let mut chunk = [0; 8192];
        let read_ok = loop {
            match reader.read(&mut chunk) {
                Ok(0) => break true,
                Ok(n) if n <= chunk.len() && n <= MAX_REPLY - data.len() => {
                    data.extend_from_slice(&chunk[..n]);
                }
                _ => break false,
            }
        };
        drop(reader);
        match process::wait_pid(pid).ok().and_then(|s| s.code()) {
            Some(0) if read_ok => Response::from_pipe(data)
                .filter(|r| r.body.len() <= MAX_BODY && !r.truncated)
                .ok_or_else(|| String::from("invalid response from verified web transport")),
            Some(60) => Err("the server certificate is not trusted for this address".into()),
            Some(77) => Err("the system CA certificate bundle is unavailable".into()),
            Some(47) => Err("the web address redirected too many times or to an unsafe destination".into()),
            Some(27) => Err("the response exceeded the browser's size limit".into()),
            Some(c) => Err(format!("verified web request failed (code {})", c)),
            None => Err(failed()),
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
