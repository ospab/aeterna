// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Configuration management for the OSTP client on OOS.

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use ostp_core::serde_json::{self, json, Value};
use ostp_core::share_link::ShareLink;

pub const CONFIG_PATH: &str = "/etc/ostp/config.json";

#[derive(Clone, Debug)]
pub struct ClientConfig {
    pub name: String,
    pub subscription: Option<String>,
    pub interval_h: u32,
    pub updated: u64,
    pub used: Option<u64>,
    pub limit: Option<u64>,
    pub selected: usize,
    pub links: Vec<String>,
    pub socks_port: u16,
    pub http_port: u16,
    pub dns_server: String,
}

impl Default for ClientConfig {
    fn default() -> Self {
        Self {
            name: String::new(),
            subscription: None,
            interval_h: 12,
            updated: 0,
            used: None,
            limit: None,
            selected: 0,
            links: Vec::new(),
            socks_port: 1080,
            http_port: 8080,
            dns_server: "1.1.1.1:53".to_string(),
        }
    }
}

impl ClientConfig {
    pub fn parsed_links(&self) -> Vec<Result<ShareLink, String>> {
        self.links
            .iter()
            .map(|l| ShareLink::parse(l).map_err(|e| format!("{}", e)))
            .collect()
    }

    pub fn current_link(&self) -> Result<ShareLink, String> {
        let link_str = self
            .links
            .get(self.selected)
            .ok_or_else(|| "no server selected (run `ostp use <n>`)".to_string())?;
        ShareLink::parse(link_str).map_err(|e| format!("{}", e))
    }
}

fn read_file(path: &str) -> Option<Vec<u8>> {
    let fd = liboos::open(path, liboos::O_READ);
    if fd < 0 {
        return None;
    }
    let mut data = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = unsafe {
            liboos::sys::syscall3(
                liboos::sys::nr::READ,
                fd as u64,
                chunk.as_mut_ptr() as u64,
                chunk.len() as u64,
            )
        };
        if n <= 0 {
            break;
        }
        data.extend_from_slice(&chunk[..n as usize]);
    }
    unsafe { liboos::sys::syscall1(liboos::sys::nr::CLOSE, fd as u64) };
    Some(data)
}

fn write_file(path: &str, data: &[u8]) -> bool {
    let fd = liboos::open(path, liboos::O_WRITE);
    if fd < 0 {
        return false;
    }
    let mut off = 0;
    while off < data.len() {
        let n = unsafe {
            liboos::sys::syscall3(
                liboos::sys::nr::WRITE,
                fd as u64,
                data[off..].as_ptr() as u64,
                (data.len() - off) as u64,
            )
        };
        if n <= 0 {
            break;
        }
        off += n as usize;
    }
    unsafe { liboos::sys::syscall1(liboos::sys::nr::CLOSE, fd as u64) };
    off == data.len()
}

pub fn load() -> Result<Option<ClientConfig>, String> {
    let Some(raw) = read_file(CONFIG_PATH) else { return Ok(None) };
    let text = String::from_utf8(raw).map_err(|_| "config is not valid UTF-8".to_string())?;
    let v: Value = serde_json::from_str(&text).map_err(|e| format!("invalid JSON: {}", e))?;

    if v.get("mode").and_then(Value::as_str) != Some("client") {
        return Err("not a client config (\"mode\" must be \"client\")".to_string());
    }

    let links = v
        .get("links")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|x| x.as_str().map(str::to_string)).collect())
        .unwrap_or_default();

    let usage = v.get("usage").filter(|u| u.is_object());
    let inbound = v.get("inbound");

    Ok(Some(ClientConfig {
        name: v.get("name").and_then(Value::as_str).unwrap_or("").to_string(),
        subscription: v.get("subscription").and_then(Value::as_str).map(str::to_string),
        interval_h: v.get("update_interval_hours").and_then(Value::as_u64).unwrap_or(12) as u32,
        updated: v.get("updated").and_then(Value::as_u64).unwrap_or(0),
        used: usage.and_then(|u| u.get("used_bytes")).and_then(Value::as_u64),
        limit: usage.and_then(|u| u.get("limit_bytes")).and_then(Value::as_u64),
        selected: v.get("selected").and_then(Value::as_u64).unwrap_or(0) as usize,
        links,
        socks_port: inbound.and_then(|i| i.get("socks_port")).and_then(Value::as_u64).unwrap_or(1080) as u16,
        http_port: inbound.and_then(|i| i.get("http_port")).and_then(Value::as_u64).unwrap_or(8080) as u16,
        dns_server: v.get("dns_server").and_then(Value::as_str).unwrap_or("1.1.1.1:53").to_string(),
    }))
}

pub fn save(cfg: &ClientConfig) -> Result<(), String> {
    let usage = match cfg.used {
        Some(u) => json!({ "used_bytes": u, "limit_bytes": cfg.limit }),
        None => Value::Null,
    };

    let doc = json!({
        "mode": "client",
        "config_version": 1,
        "name": cfg.name,
        "subscription": cfg.subscription,
        "update_interval_hours": cfg.interval_h,
        "updated": cfg.updated,
        "selected": cfg.selected,
        "links": cfg.links,
        "inbound": {
            "socks_port": cfg.socks_port,
            "http_port": cfg.http_port
        },
        "dns_server": cfg.dns_server,
        "usage": usage,
    });

    let text = serde_json::to_string_pretty(&doc).map_err(|e| format!("{}", e))?;
    if write_file(CONFIG_PATH, text.as_bytes()) {
        Ok(())
    } else {
        Err(format!("failed to write {}", CONFIG_PATH))
    }
}
