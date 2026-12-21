// SPDX-License-Identifier: AGPL-3.0-only
//! Network access through Surf's separate native, certificate-verifying libcurl worker.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use surf_engine::{Fetcher, Response};
use liboos::process::{self, SpawnOptions};

/// Largest body we ask for.
pub const MAX_BODY: usize = 1024 * 1024;
const MAX_STYLESHEET: usize = 64 * 1024;
const WORKER: &str = "/usr/bin/surf-verified-fetch";

pub struct KernelFetcher;

impl Fetcher for KernelFetcher {
    fn fetch(&mut self, url: &str) -> Result<Response, String> {
        fetch(url, false)
    }
}

// Generic navigation interprets short replies as truncated documents.
// Stylesheets require an exact frame and must never apply a partial body.
fn complete_style_frame(data: &[u8]) -> bool {
    let Some(end) = data.iter().take(1024).position(|&b| b == b'\n') else { return false };
    let Ok(line) = core::str::from_utf8(&data[..end]) else { return false };
    let mut fields = line.split('\t');
    let (Some("surf1"), Some("200"), Some("0"), Some(len), Some(kind), Some(url), None) =
        (fields.next(), fields.next(), fields.next(), fields.next(), fields.next(), fields.next(), fields.next())
    else { return false };
    let body_len = data.len() - end - 1;
    body_len <= MAX_STYLESHEET && len.parse::<usize>() == Ok(body_len) &&
        !kind.is_empty() && kind.len() <= 255 && !url.is_empty() && url.len() <= 511 &&
        kind.bytes().chain(url.bytes()).all(|b| (32..=126).contains(&b))
}

fn fetch(url: &str, stylesheet: bool) -> Result<Response, String> {
    let failed = || String::from("verified web transport unavailable");
    let max_body = if stylesheet { MAX_STYLESHEET } else { MAX_BODY };
    let max_reply = max_body + 1024;
    let (reader, writer) = process::pipe().map_err(|_| failed())?;
    let (stdin, no_input) = process::pipe().map_err(|_| failed())?;
    drop(no_input);
    let ordinary_args = [WORKER, url];
    let style_args = [WORKER, "--stylesheet", url];
    let args: &[&str] = if stylesheet { &style_args } else { &ordinary_args };
    let pid = process::spawn_with(&SpawnOptions {
        path: WORKER, args, env: &[],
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
            Ok(n) if n <= chunk.len() && n <= max_reply - data.len() => {
                data.extend_from_slice(&chunk[..n]);
            }
            _ => break false,
        }
    };
    drop(reader);
    match process::wait_pid(pid).ok().and_then(|s| s.code()) {
        Some(0) if read_ok && (!stylesheet || complete_style_frame(&data)) => Response::from_pipe(data)
            .filter(|r| r.body.len() <= max_body && !r.truncated)
            .ok_or_else(|| String::from("invalid response from verified web transport")),
        Some(60) => Err("the server certificate is not trusted for this address".into()),
        Some(77) => Err("the system CA certificate bundle is unavailable".into()),
        Some(47) => Err("the web address redirected too many times or to an unsafe destination".into()),
        Some(27) => Err("the response exceeded the browser's size limit".into()),
        Some(c) => Err(format!("verified web request failed (code {})", c)),
        None => Err(failed()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stylesheet_pipe_rejects_partial_overlong_and_ambiguous_frames() {
        assert!(complete_style_frame(b"surf1\t200\t0\t1\ttext/css\thttps://a.test/x.css\nx"));
        for bad in [
            &b"surf1\t200\t0\t2\ttext/css\thttps://a.test/x.css\nx"[..],
            &b"surf1\t200\t0\t1\ttext/css\thttps://a.test/x.css\nxx"[..],
            &b"surf1\t200\t1\t1\ttext/css\thttps://a.test/x.css\nx"[..],
            &b"surf1\t200\t0\t1\ttext/css\thttps://a.test/x.css\textra\nx"[..],
        ] { assert!(!complete_style_frame(bad)); }
    }
}

/// `surf --fetch URL`: the response on the output, for the desktop version. It must not wait for
/// the network itself, or the whole desk would stand still.
pub fn fetch_to_stdout(url: &str) -> i32 {
    response_to_stdout(fetch(url, false))
}

pub fn fetch_style_to_stdout(url: &str) -> i32 {
    response_to_stdout(fetch(url, true))
}

fn response_to_stdout(response: Result<Response, String>) -> i32 {
    match response {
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
