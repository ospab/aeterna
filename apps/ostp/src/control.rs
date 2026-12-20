// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! The running session answers `ostp status`, `ostp ping` and `ostp disconnect` on a UDP
//! socket at 127.0.0.1:1089: one request word per datagram, a text reply.

use alloc::string::String;

use liboos::net::{Addr, Socket};

pub const CONTROL: Addr = Addr::new([127, 0, 0, 1], 1089);

/// Send `cmd` to the running session and wait up to `timeout_ms` for its reply.
/// `None`: no session answered.
pub fn ask(cmd: &str, timeout_ms: u64) -> Option<String> {
    let s = Socket::udp().ok()?;
    s.connect(CONTROL).ok()?;
    s.send(cmd.as_bytes()).ok()?;
    let mut buf = [0u8; 1400];
    let n = s.recv(&mut buf, timeout_ms).ok()?;
    Some(String::from_utf8_lossy(&buf[..n]).into_owned())
}
