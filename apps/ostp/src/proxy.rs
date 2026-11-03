// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Inbound SOCKS5 and HTTP proxy servers for OSTP.

#![allow(dead_code)]

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

#[derive(Debug, PartialEq, Eq)]
pub enum SocksTarget {
    Ipv4([u8; 4], u16),
    Domain(String, u16),
}

pub struct Socks5Handler {
    pub state: SocksState,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SocksState {
    Greeting,
    Request,
    Connected(u16), // stream_id
}

impl Socks5Handler {
    pub fn new() -> Self {
        Self {
            state: SocksState::Greeting,
        }
    }

    /// Process incoming bytes from a local client, returning response bytes to client
    /// and optionally the target destination to connect to through the tunnel.
    pub fn handle_bytes(&mut self, input: &[u8], next_stream_id: u16) -> Result<(Vec<u8>, Option<SocksTarget>), String> {
        match self.state {
            SocksState::Greeting => {
                if input.len() < 2 || input[0] != 0x05 {
                    return Err("invalid SOCKS5 greeting".to_string());
                }
                let nmethods = input[1] as usize;
                if input.len() < 2 + nmethods {
                    return Err("truncated greeting".to_string());
                }
                let methods = &input[2..2 + nmethods];
                if !methods.contains(&0x00) {
                    return Err("unsupported auth method (only NO AUTH 0x00 supported)".to_string());
                }
                self.state = SocksState::Request;
                // [VER: 5, METHOD: 0 (NO AUTH)]
                Ok((alloc::vec![0x05, 0x00], None))
            }
            SocksState::Request => {
                if input.len() < 6 || input[0] != 0x05 {
                    return Err("invalid SOCKS5 request".to_string());
                }
                let cmd = input[1];
                if cmd != 0x01 {
                    // 0x01 = CONNECT
                    return Err(format!("unsupported SOCKS5 command: 0x{:02x}", cmd));
                }
                let atyp = input[3];
                let (target, _consumed) = match atyp {
                    0x01 => {
                        // IPv4
                        if input.len() < 10 {
                            return Err("truncated IPv4 address".to_string());
                        }
                        let mut ip = [0u8; 4];
                        ip.copy_from_slice(&input[4..8]);
                        let port = u16::from_be_bytes([input[8], input[9]]);
                        (SocksTarget::Ipv4(ip, port), 10)
                    }
                    0x03 => {
                        // Domain name
                        let len = input[4] as usize;
                        if input.len() < 5 + len + 2 {
                            return Err("truncated domain name".to_string());
                        }
                        let domain = String::from_utf8_lossy(&input[5..5 + len]).to_string();
                        let port = u16::from_be_bytes([input[5 + len], input[5 + len + 1]]);
                        (SocksTarget::Domain(domain, port), 5 + len + 2)
                    }
                    _ => return Err(format!("unsupported address type 0x{:02x}", atyp)),
                };

                self.state = SocksState::Connected(next_stream_id);
                // Reply: [VER: 5, REP: 0 (Success), RSV: 0, ATYP: 1, BND.ADDR: 0.0.0.0, BND.PORT: 0]
                let reply = alloc::vec![0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0];
                Ok((reply, Some(target)))
            }
            SocksState::Connected(_) => {
                // In connected state, bytes are plain payload forwarded to tunnel
                Ok((Vec::new(), None))
            }
        }
    }
}

pub struct HttpProxyHandler;

impl HttpProxyHandler {
    /// Parse an HTTP CONNECT request, e.g. "CONNECT host:port HTTP/1.1\r\n"
    pub fn parse_connect(req: &str) -> Option<(String, u16)> {
        if !req.starts_with("CONNECT ") {
            return None;
        }
        let rest = &req[8..];
        let hp = rest.split_whitespace().next()?;
        let (host, port_str) = hp.rsplit_once(':')?;
        let port: u16 = port_str.parse().ok()?;
        Some((host.to_string(), port))
    }

    pub fn connect_ok() -> &'static [u8] {
        b"HTTP/1.1 200 Connection Established\r\nProxy-Agent: ospab-ostp\r\n\r\n"
    }
}
