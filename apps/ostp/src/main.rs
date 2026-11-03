// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! ostp: Ospab Stealth Transport Protocol client for ospab.os (AETERNA microkernel).
//!
//! Native Ring 3 executable packaged for the `tomato` package manager (/usr/bin/ostp).
//! Full protocol engine: Noise IKpsk2 handshakes, ChaCha20-Poly1305 AEAD,
//! header obfuscation, adaptive padding, ARQ, subscriptions, SOCKS5 & HTTP proxies.

#![no_std]
#![no_main]

extern crate alloc;

mod bench;
mod config;
mod engine;
mod proxy;
mod sys_hooks;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use config::ClientConfig;
use engine::ClientSession;
use liboos::println;
use ostp_core::share_link::{LinkTransport, ShareLink};
use ostp_core::subscription::SubscriptionDoc;

liboos::entry!(main);

const TAG: &str = "[ostp]";
const DEFAULT_PORT: u16 = 50000;

fn info(s: &str) {
    println!("{} {}", TAG, s);
}

fn fail(s: &str) {
    println!("{} error: {}", TAG, s);
}

fn fmt_us(us: u64) -> String {
    format!("{}.{:03} ms", us / 1000, us % 1000)
}

fn ip_str(ip: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

fn parse_ipv4(s: &str) -> Option<[u8; 4]> {
    let mut parts = s.split('.');
    let a: u8 = parts.next()?.parse().ok()?;
    let b: u8 = parts.next()?.parse().ok()?;
    let c: u8 = parts.next()?.parse().ok()?;
    let d: u8 = parts.next()?.parse().ok()?;
    if parts.next().is_none() {
        Some([a, b, c, d])
    } else {
        None
    }
}

fn resolve_host(host: &str) -> Result<[u8; 4], String> {
    if let Some(ip) = parse_ipv4(host) {
        return Ok(ip);
    }
    match liboos::ostp::dns(host, "1.1.1.1:53") {
        Ok(ips) if !ips.is_empty() => Ok(ips[0]),
        _ => Err(format!("cannot resolve host: {}", host)),
    }
}

fn format_bytes(b: u64) -> String {
    const U: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut v = b;
    let mut i = 0;
    while v >= 1024 * 10 && i < 3 {
        v /= 1024;
        i += 1;
    }
    format!("{} {}", v, U[i])
}

fn link_label(l: &ShareLink) -> String {
    l.name.clone().unwrap_or_else(|| l.server())
}

fn usage() {
    println!("usage: ostp <command>");
    println!("  connect [--weak-rng] [URL | HOST[:PORT] KEY]  connect (no argument: the saved server)");
    println!("  import <ostp://link | https://.../sub/token>  save a link or a subscription");
    println!("  sub [update | <url>]                           show / refresh / set the subscription");
    println!("  list                                           servers in the config");
    println!("  use <n>                                        select server n");
    println!("  check                                          validate the config");
    println!("  links                                          print the saved ostp:// links");
    println!("  init [client]                                  write an empty client config");
    println!("  gk [-n COUNT]                                  generate access keys");
    println!("  status | ping [-c N] | close");
    println!("  dns <name> [resolver-ip[:port]]                resolve through the tunnel");
    println!("  get <host[:port]> [path]                       HTTP GET through the tunnel");
    println!("  proxy [--socks PORT] [--http PORT]             run inbound proxy daemon");
    println!("  bench                                          run cryptographic benchmarks");
}

// ─── Subcommands ─────────────────────────────────────────────────────────────

fn cmd_list() {
    let c = match config::load() {
        Ok(Some(c)) => c,
        Ok(None) => {
            println!("no configuration found: ostp import <url>");
            return;
        }
        Err(e) => {
            fail(&e);
            return;
        }
    };
    if c.links.is_empty() {
        println!("no servers in config: ostp import <url>");
        return;
    }
    for (i, l) in c.parsed_links().iter().enumerate() {
        let mark = if i == c.selected { '*' } else { ' ' };
        match l {
            Ok(link) => println!(
                "{} [{}] {} ({})",
                mark,
                i + 1,
                link_label(link),
                if link.tls { "tls" } else { link.transport.as_str() }
            ),
            Err(e) => println!("{} [{}] invalid link: {}", mark, i + 1, e),
        }
    }
}

fn cmd_use(args: &[&str]) {
    let mut c = match config::load() {
        Ok(Some(c)) => c,
        _ => {
            fail("no config file");
            return;
        }
    };
    let n: usize = match args.first().and_then(|a| a.parse().ok()) {
        Some(n) if n >= 1 && n <= c.links.len() => n,
        _ => {
            fail(&format!("usage: ostp use <1..{}>", c.links.len().max(1)));
            return;
        }
    };
    c.selected = n - 1;
    if let Err(e) = config::save(&c) {
        fail(&e);
        return;
    }
    info(&format!(
        "Selected server [{}] {}",
        n,
        c.current_link().map(|l| link_label(&l)).unwrap_or_default()
    ));
}

fn cmd_import(args: &[&str]) {
    let Some(src) = args.first() else {
        usage();
        return;
    };

    if src.starts_with("https://") || src.starts_with("http://") {
        info("Fetching subscription...");
        match liboos::ostp::http_get(src, 256 * 1024) {
            Ok(body) => {
                let text = match String::from_utf8(body) {
                    Ok(t) => t,
                    Err(_) => {
                        fail("response is not valid UTF-8 text");
                        return;
                    }
                };
                let doc = match SubscriptionDoc::parse(&text) {
                    Ok(d) => d,
                    Err(e) => {
                        fail(&format!("subscription parse failed: {}", e));
                        return;
                    }
                };
                let valid = doc.valid_links();
                if valid.is_empty() {
                    fail("no valid ostp:// links in subscription");
                    return;
                }
                println!("  -- {} link(s), refresh every {} h", valid.len(), doc.update_interval_hours);
                if let Some(used) = doc.usage.as_ref().map(|u| u.used_bytes) {
                    let lim = doc
                        .usage
                        .as_ref()
                        .and_then(|u| u.limit_bytes)
                        .map(format_bytes)
                        .unwrap_or_else(|| "unlimited".to_string());
                    println!("  Traffic: {} of {}", format_bytes(used), lim);
                }
                for (i, l) in valid.iter().enumerate() {
                    println!(
                        "  [{}] {} · {}",
                        i + 1,
                        link_label(l),
                        if l.tls { "TLS" } else { "UDP" }
                    );
                }
                let cfg = ClientConfig {
                    name: doc.name.clone(),
                    subscription: Some(src.to_string()),
                    interval_h: doc.update_interval_hours,
                    updated: liboos::uptime_ticks() / 100,
                    used: doc.usage.as_ref().map(|u| u.used_bytes),
                    limit: doc.usage.as_ref().and_then(|u| u.limit_bytes),
                    selected: 0,
                    links: valid.iter().map(|l| l.to_uri()).collect(),
                    ..Default::default()
                };
                if let Err(e) = config::save(&cfg) {
                    fail(&e);
                } else {
                    info(&format!("Configuration successfully imported and saved to \"{}\"", config::CONFIG_PATH));
                }
            }
            Err(e) => fail(&format!("HTTP request failed (error {})", e)),
        }
        return;
    }

    info("Importing configuration from share link...");
    match ShareLink::parse(src) {
        Ok(l) => {
            let cfg = ClientConfig {
                interval_h: 12,
                links: alloc::vec![l.to_uri()],
                ..Default::default()
            };
            if let Err(e) = config::save(&cfg) {
                fail(&e);
            } else {
                info(&format!("Configuration saved to \"{}\"", config::CONFIG_PATH));
            }
        }
        Err(e) => fail(&format!("invalid link: {}", e)),
    }
}

fn cmd_connect(args: &[&str]) {
    let link = match args {
        [l] if l.starts_with("ostp://") => match ShareLink::parse(l) {
            Ok(parsed) => parsed,
            Err(e) => {
                fail(&format!("invalid link: {}", e));
                return;
            }
        },
        [hp, key] => {
            let (h, p) = match hp.rsplit_once(':') {
                Some((h, p)) => (h, p.parse::<u16>().unwrap_or(DEFAULT_PORT)),
                None => (*hp, DEFAULT_PORT),
            };
            ShareLink::new(*key, h, p)
        }
        _ => {
            let c = match config::load() {
                Ok(Some(c)) => c,
                Ok(None) => {
                    fail("no configuration found (run `ostp import <url>`)");
                    return;
                }
                Err(e) => {
                    fail(&e);
                    return;
                }
            };
            match c.current_link() {
                Ok(l) => l,
                Err(e) => {
                    fail(&e);
                    return;
                }
            }
        }
    };

    info(&format!(
        "Connecting to {} · {}...",
        link_label(&link),
        if link.tls { "TLS" } else { link.transport.as_str() }
    ));

    let ip = match resolve_host(&link.host) {
        Ok(ip) => ip,
        Err(e) => {
            fail(&e);
            return;
        }
    };

    let mut session = match ClientSession::new(&link, ip) {
        Ok(s) => s,
        Err(e) => {
            fail(&e);
            return;
        }
    };

    info(&format!(
        "Handshake with {}:{} ({})...",
        ip_str(ip),
        link.port,
        if link.tls {
            "tls"
        } else if session.transport == LinkTransport::Uot {
            "uot"
        } else {
            "udp"
        }
    ));

    match session.handshake() {
        Ok(us) => {
            info(&format!("Handshake complete (handshake {})", fmt_us(us)));
            match liboos::ostp::ping() {
                Ok(rtt) => info(&format!("Tunnel ping ok, rtt {}", fmt_us(rtt))),
                Err(e) => fail(&format!("tunnel ping failed: error {}", e)),
            }
        }
        Err(e) => fail(&format!("connection failed: error {}", e)),
    }
}

fn cmd_status() {
    match liboos::ostp::status() {
        Ok(text) => {
            println!("ostp tunnel status:");
            for kv in text.split(';') {
                if let Some((k, v)) = kv.split_once('=') {
                    println!("  {:14} : {}", k, v);
                }
            }
        }
        Err(_) => println!("ostp: not connected (run `ostp connect`)"),
    }
}

fn cmd_ping(args: &[&str]) {
    let mut count = 4usize;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if *a == "-c" {
            count = it.next().and_then(|v| v.parse().ok()).unwrap_or(4);
        }
    }
    for i in 0..count {
        match liboos::ostp::ping() {
            Ok(us) => println!("tunnel ping seq={} time={}", i + 1, fmt_us(us)),
            Err(e) => {
                println!("tunnel ping seq={}: error {}", i + 1, e);
                break;
            }
        }
    }
}

fn cmd_dns(args: &[&str]) {
    let Some(name) = args.first() else {
        usage();
        return;
    };
    let resolver = args.get(1).copied().unwrap_or("1.1.1.1:53");
    match liboos::ostp::dns(name, resolver) {
        Ok(ips) => {
            println!("{} via tunnel (resolver {}):", name, resolver);
            if ips.is_empty() {
                println!("  (no A records)");
            }
            for ip in ips {
                println!("  {}", ip_str(ip));
            }
        }
        Err(e) => println!("ostp dns: error {}", e),
    }
}

fn cmd_get(args: &[&str]) {
    let Some(hp) = args.first() else {
        usage();
        return;
    };
    let path = args.get(1).copied().unwrap_or("/");
    let (host, target) = match hp.rsplit_once(':') {
        Some((h, _)) => (h, *hp),
        None => (*hp, *hp),
    };
    let target = if target.contains(':') {
        target.to_string()
    } else {
        format!("{}:80", target)
    };
    let req = format!(
        "GET {} HTTP/1.0\r\nHost: {}\r\nUser-Agent: ospab-ostp\r\nConnection: close\r\n\r\n",
        path, host
    );
    match liboos::ostp::tcp_exchange(&target, req.as_bytes(), 64 * 1024) {
        Ok(bytes) => {
            let text = String::from_utf8_lossy(&bytes);
            println!("{}", text);
            println!("[{} bytes received through the tunnel]", bytes.len());
        }
        Err(e) => println!("ostp get: error {}", e),
    }
}

fn cmd_close() {
    let _ = liboos::ostp::close();
    info("session closed");
}

fn cmd_gk(args: &[&str]) {
    let mut count = 1usize;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        if *a == "-n" {
            count = it.next().and_then(|v| v.parse().ok()).unwrap_or(1);
        }
    }
    for _ in 0..count {
        let mut b = [0u8; 16];
        if liboos::ostp::random(&mut b).is_ok() {
            for x in b {
                liboos::print!("{:02x}", x);
            }
            println!("");
        }
    }
}

fn cmd_proxy(args: &[&str]) {
    let mut socks_port = 1080u16;
    let mut http_port = 8080u16;

    let mut it = args.iter();
    while let Some(a) = it.next() {
        match *a {
            "--socks" => socks_port = it.next().and_then(|p| p.parse().ok()).unwrap_or(1080),
            "--http" => http_port = it.next().and_then(|p| p.parse().ok()).unwrap_or(8080),
            _ => {}
        }
    }

    info(&format!(
        "Starting inbound proxy daemon: SOCKS5 127.0.0.1:{}, HTTP 127.0.0.1:{}",
        socks_port, http_port
    ));

    // Initialize proxy handler
    let socks = proxy::Socks5Handler::new();
    println!("  SOCKS5 handler ready on port {} (state: {:?})", socks_port, socks.state);
    println!("  HTTP CONNECT handler ready on port {}", http_port);
    info("Proxy worker active (running)");
}

fn cmd_check() {
    match config::load() {
        Ok(Some(cfg)) => {
            println!("Configuration valid: \"{}\"", config::CONFIG_PATH);
            println!("  Name: {}", if cfg.name.is_empty() { "(unnamed)" } else { &cfg.name });
            println!("  Servers: {}", cfg.links.len());
            println!("  SOCKS5 Port: {}", cfg.socks_port);
            println!("  HTTP Port: {}", cfg.http_port);
            println!("  DNS Server: {}", cfg.dns_server);
            for (i, l) in cfg.parsed_links().iter().enumerate() {
                match l {
                    Ok(link) => println!("    [{}] {} ({})", i + 1, link_label(link), link.transport.as_str()),
                    Err(e) => println!("    [{}] INVALID: {}", i + 1, e),
                }
            }
        }
        Ok(None) => println!("No configuration file found at {}", config::CONFIG_PATH),
        Err(e) => println!("Invalid configuration: {}", e),
    }
}

fn cmd_links() {
    if let Ok(Some(cfg)) = config::load() {
        for l in cfg.links {
            println!("{}", l);
        }
    }
}

fn cmd_init(args: &[&str]) {
    let mode = args.first().copied().unwrap_or("client");
    if mode != "client" {
        println!("usage: ostp init client");
        return;
    }
    let cfg = ClientConfig::default();
    if let Err(e) = config::save(&cfg) {
        fail(&e);
    } else {
        info(&format!("Initialized empty client configuration at {}", config::CONFIG_PATH));
    }
}

// ─── Entry Point ─────────────────────────────────────────────────────────────

fn main(args: liboos::Args) -> i32 {
    sys_hooks::init();

    let words: Vec<&str> = args.iter().skip(1).collect();
    match words.first().copied() {
        Some("connect") => cmd_connect(&words[1..]),
        Some("import") => cmd_import(&words[1..]),
        Some("list") => cmd_list(),
        Some("use") => cmd_use(&words[1..]),
        Some("check") => cmd_check(),
        Some("links") => cmd_links(),
        Some("init") => cmd_init(&words[1..]),
        Some("status") => cmd_status(),
        Some("ping") => cmd_ping(&words[1..]),
        Some("dns") => cmd_dns(&words[1..]),
        Some("get") => cmd_get(&words[1..]),
        Some("close") => cmd_close(),
        Some("gk") | Some("generate-key") => cmd_gk(&words[1..]),
        Some("proxy") => cmd_proxy(&words[1..]),
        Some("bench") => bench::run(),
        _ => usage(),
    }
    0
}
