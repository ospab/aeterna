// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! ostp: the OSTP client for ospab.os.
//!
//! The protocol and the session are the OSTP project's own crates (`ostp-session` on
//! `ostp-core`, built without `std`); this program adds the ospab.os side: sockets,
//! clock and entropy through liboos (`platform.rs`), the session loop with the local
//! proxy (`daemon.rs`) and the command line.

#![no_std]
#![no_main]

extern crate alloc;

mod control;
mod daemon;
mod platform;

use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use liboos::net::{parse_ipv4, Addr};
use liboos::println;
use ostp_session::link::{parse_subscription, usable_servers};
use ostp_session::subs::{self, Store};
use ostp_session::Server;

liboos::entry!(main);

const VERSION: &str = env!("CARGO_PKG_VERSION");
const DIR: &str = "/etc/ostp";
const SUBS_PATH: &str = "/etc/ostp/subscriptions.json";
/// Read by the kernel's HTTP clients (`curl`, `surf`, `tomato`): `http_proxy=ip:port`.
const PROXY_CONF: &str = "/etc/proxy.conf";
const DEFAULT_PROXY: Addr = Addr::new([127, 0, 0, 1], 1088);
const MAX_SUBSCRIPTION: usize = 512 * 1024;

fn usage() {
    println!("ostp {VERSION}: OSTP client for ospab.os");
    println!();
    println!("  ostp connect <ostp://link | subscription name or number | https://subscription-url> [--proxy ip:port]");
    println!("                         open a session; it runs until disconnect (add & to run it in the background)");
    println!("  ostp status            the running session");
    println!("  ostp ping              round trip to the server through the session");
    println!("  ostp disconnect        end the running session");
    println!("  ostp sub add <https://url> [name]   fetch a subscription and keep it");
    println!("  ostp sub list          kept subscriptions");
    println!("  ostp sub update [name | number]     fetch them again (all, or one)");
    println!("  ostp sub remove <name | number>");
    println!("  ostp proxy on [ip:port] | off | status");
    println!("                         route the system's HTTP clients (curl, surf) through the local proxy");
    println!();
    println!("Links: UDP and plain UoT (type=udp, type=uot). TLS links are not supported yet.");
    println!("The local proxy (SOCKS5 and HTTP CONNECT) listens on {DEFAULT_PROXY} while a session runs.");
}

fn main(args: liboos::Args) -> i32 {
    // ostp-core without std takes its clock and entropy from us.
    ostp_session::install_core_hooks::<platform::OosPlatform>();
    let argv: Vec<&str> = args.iter().skip(1).collect();
    match argv.first().copied() {
        None | Some("help") | Some("-h") | Some("--help") => {
            usage();
            0
        }
        Some("version") | Some("--version") => {
            println!("ostp {VERSION}");
            0
        }
        Some("connect") => cmd_connect(&argv[1..]),
        Some("status") => cmd_ask("status", 2000),
        Some("ping") => cmd_ask("ping", 4000),
        Some("disconnect") => cmd_ask("disconnect", 4000),
        Some("sub") => cmd_sub(&argv[1..]),
        Some("proxy") => cmd_proxy(&argv[1..]),
        Some(other) => {
            println!("ostp: unknown command {other:?}; `ostp help` lists the commands");
            2
        }
    }
}

fn parse_addr(s: &str) -> Option<Addr> {
    let (ip, port) = s.rsplit_once(':')?;
    Some(Addr::new(parse_ipv4(ip)?, port.parse().ok()?))
}

fn load_store() -> Result<Store, String> {
    match liboos::fs::read_file(SUBS_PATH) {
        None => Ok(Store::default()),
        Some(b) => Store::parse(&String::from_utf8_lossy(&b)).map_err(|e| e.to_string()),
    }
}

fn save_store(st: &Store) -> Result<(), String> {
    let _ = liboos::fs::mkdir(DIR);
    let tmp = format!("{SUBS_PATH}.new.{}", liboos::getpid());
    if !liboos::fs::write_file(&tmp, st.to_json().as_bytes()) {
        return Err(format!("cannot write {tmp}"));
    }
    // Rename replaces the old file in the same VFS. Keep it intact if rename fails.
    if !liboos::fs::rename(&tmp, SUBS_PATH) {
        let _ = liboos::fs::remove(&tmp);
        return Err(format!("cannot replace {SUBS_PATH}"));
    }
    Ok(())
}

/// GET a subscription over HTTPS (the kernel's TLS client, `http_fetch`).
fn fetch(url: &str) -> Result<ostp_session::ostp_core::subscription::SubscriptionDoc, String> {
    subs::check_url(url).map_err(|e| e.to_string())?;
    let shown = subs::redact_url(url);
    let r = liboos::http::http_fetch(url, MAX_SUBSCRIPTION)
        .map_err(|c| format!("{shown}: request failed ({}): network down, name not found, TLS error or timeout", c))?;
    match r.status {
        200 => {}
        403 => return Err(format!("{shown}: the server refused the subscription (HTTP 403: device limit or a revoked key)")),
        404 => return Err(format!("{shown}: no such subscription (HTTP 404)")),
        s => return Err(format!("{shown}: HTTP {s}")),
    }
    if r.truncated {
        return Err(format!("{shown}: the reply is larger than {} KiB", MAX_SUBSCRIPTION / 1024));
    }
    parse_subscription(&String::from_utf8_lossy(&r.body)).map_err(|e| format!("{shown}: {e}"))
}

fn rdrand_ok() -> bool {
    let mut b = [0u8; 8];
    liboos::net::getrandom(&mut b).is_ok()
}

fn cmd_connect(args: &[&str]) -> i32 {
    let mut target: Option<&str> = None;
    let mut proxy = DEFAULT_PROXY;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        match *a {
            "--proxy" => match it.next().and_then(|v| parse_addr(v)) {
                Some(p) => proxy = p,
                None => {
                    println!("ostp: --proxy needs ip:port, e.g. 127.0.0.1:1088");
                    return 2;
                }
            },
            t if target.is_none() => target = Some(t),
            other => {
                println!("ostp: unexpected argument {other:?}");
                return 2;
            }
        }
    }
    let target = match target {
        Some(t) => t,
        None => {
            println!("ostp: connect needs an ostp:// link, a subscription (see `ostp sub list`) or a subscription URL");
            return 2;
        }
    };
    if !rdrand_ok() {
        println!("ostp: this CPU has no RDRAND, which the keys are made from (QEMU: use -cpu max)");
        return 1;
    }

    let (server, label) = if target.starts_with("ostp://") {
        match Server::parse(target) {
            Ok(s) => {
                let label = s.name.clone().unwrap_or_else(|| s.address());
                (s, label)
            }
            Err(e) => {
                println!("ostp: {e}");
                return 1;
            }
        }
    } else {
        let (doc, label) = if target.starts_with("https://") || target.starts_with("http://") {
            match fetch(target) {
                Ok(d) => {
                    let label = if d.name.is_empty() { subs::redact_url(target) } else { d.name.clone() };
                    (d, label)
                }
                Err(e) => {
                    println!("ostp: {e}");
                    return 1;
                }
            }
        } else {
            let st = match load_store() {
                Ok(s) => s,
                Err(e) => {
                    println!("ostp: {e}");
                    return 1;
                }
            };
            match st.find(target) {
                Some(i) => {
                    let sub = &st.subscriptions[i];
                    let doc = ostp_session::ostp_core::subscription::SubscriptionDoc {
                        name: sub.name.clone(),
                        update_interval_hours: sub.update_interval_hours,
                        links: sub.links.clone(),
                        usage: None,
                    };
                    (doc, sub.name.clone())
                }
                None => {
                    println!("ostp: {target:?} is not a link, a subscription URL or a kept subscription (`ostp sub list`)");
                    return 1;
                }
            }
        };
        let (ok, skipped) = usable_servers(&doc);
        match ok.into_iter().next() {
            Some(s) => {
                for why in &skipped {
                    println!("ostp: skipped {why}");
                }
                (s, label)
            }
            None => {
                println!("ostp: {label}: no link this client can use");
                for why in &skipped {
                    println!("  {why}");
                }
                return 1;
            }
        }
    };
    daemon::run(&server, &label, proxy)
}

fn cmd_ask(cmd: &str, timeout_ms: u64) -> i32 {
    match control::ask(cmd, timeout_ms) {
        Some(reply) => {
            println!("{reply}");
            0
        }
        None => {
            println!("ostp: not connected (no session answered on {})", control::CONTROL);
            1
        }
    }
}

fn fmt_age(updated: u64) -> String {
    let now = liboos::net::unix_secs();
    if updated == 0 || now < updated {
        return String::from("unknown");
    }
    let s = now - updated;
    if s < 120 {
        format!("{s} s ago")
    } else if s < 7200 {
        format!("{} min ago", s / 60)
    } else if s < 172_800 {
        format!("{} h ago", s / 3600)
    } else {
        format!("{} days ago", s / 86_400)
    }
}

fn cmd_sub(args: &[&str]) -> i32 {
    let mut st = match load_store() {
        Ok(s) => s,
        Err(e) => {
            println!("ostp: {e}");
            return 1;
        }
    };
    match args.first().copied() {
        Some("add") => {
            let url = match args.get(1) {
                Some(u) => *u,
                None => {
                    println!("ostp: sub add needs an https:// URL");
                    return 2;
                }
            };
            let name = if args.len() > 2 { Some(args[2..].join(" ")) } else { None };
            let doc = match fetch(url) {
                Ok(d) => d,
                Err(e) => {
                    println!("ostp: {e}");
                    return 1;
                }
            };
            let i = match st.add(name.as_deref(), url, &doc, liboos::net::unix_secs()) {
                Ok(i) => i,
                Err(e) => {
                    println!("ostp: {e}");
                    return 1;
                }
            };
            if let Err(e) = save_store(&st) {
                println!("ostp: {e}");
                return 1;
            }
            let (ok, skipped) = usable_servers(&doc);
            println!("{}. {}: {} links, {} usable here", i + 1, st.subscriptions[i].name, doc.links.len(), ok.len());
            for why in skipped {
                println!("  skipped {why}");
            }
            0
        }
        Some("list") | None => {
            if st.subscriptions.is_empty() {
                println!("no subscriptions (ostp sub add <https://url>)");
                return 0;
            }
            for (i, s) in st.subscriptions.iter().enumerate() {
                let doc = ostp_session::ostp_core::subscription::SubscriptionDoc {
                    name: s.name.clone(),
                    update_interval_hours: s.update_interval_hours,
                    links: s.links.clone(),
                    usage: None,
                };
                let (ok, _) = usable_servers(&doc);
                println!(
                    "{}. {}  {}  {} links ({} usable), updated {}",
                    i + 1,
                    s.name,
                    subs::redact_url(&s.url),
                    s.links.len(),
                    ok.len(),
                    fmt_age(s.updated_unix)
                );
            }
            0
        }
        Some("update") => {
            let which: Vec<usize> = match args.get(1) {
                Some(w) => match st.find(w) {
                    Some(i) => alloc::vec![i],
                    None => {
                        println!("ostp: no subscription {w:?} (ostp sub list)");
                        return 1;
                    }
                },
                None => (0..st.subscriptions.len()).collect(),
            };
            if which.is_empty() {
                println!("no subscriptions (ostp sub add <https://url>)");
                return 0;
            }
            let mut failed = 0;
            for i in which {
                let url = st.subscriptions[i].url.clone();
                match fetch(&url) {
                    Ok(doc) => {
                        st.update(i, &doc, liboos::net::unix_secs());
                        println!("{}. {}: {} links", i + 1, st.subscriptions[i].name, doc.links.len());
                    }
                    Err(e) => {
                        failed += 1;
                        println!("{}. {}: {e}", i + 1, st.subscriptions[i].name);
                    }
                }
            }
            if let Err(e) = save_store(&st) {
                println!("ostp: {e}");
                return 1;
            }
            if failed > 0 { 1 } else { 0 }
        }
        Some("remove") => {
            let w = match args.get(1) {
                Some(w) => *w,
                None => {
                    println!("ostp: sub remove needs a name or number");
                    return 2;
                }
            };
            match st.find(w).and_then(|i| st.remove(i)) {
                Some(s) => {
                    if let Err(e) = save_store(&st) {
                        println!("ostp: {e}");
                        return 1;
                    }
                    println!("removed {}", s.name);
                    0
                }
                None => {
                    println!("ostp: no subscription {w:?} (ostp sub list)");
                    1
                }
            }
        }
        Some(other) => {
            println!("ostp: unknown sub command {other:?} (add, list, update, remove)");
            2
        }
    }
}

fn cmd_proxy(args: &[&str]) -> i32 {
    match args.first().copied() {
        Some("on") => {
            let addr = match args.get(1) {
                Some(a) => match parse_addr(a) {
                    Some(a) => a,
                    None => {
                        println!("ostp: expected ip:port, e.g. 127.0.0.1:1088");
                        return 2;
                    }
                },
                None => DEFAULT_PROXY,
            };
            let text = format!("# Written by `ostp proxy on`; `ostp proxy off` removes it.\nhttp_proxy={addr}\n");
            if !liboos::fs::write_file(PROXY_CONF, text.as_bytes()) {
                println!("ostp: cannot write {PROXY_CONF}");
                return 1;
            }
            println!("curl, surf and other kernel HTTP clients now go through {addr} ({PROXY_CONF})");
            if control::ask("status", 1000).is_none() {
                println!("note: no session is running, so their requests fail until `ostp connect`");
            }
            0
        }
        Some("off") => {
            if liboos::fs::stat(PROXY_CONF).is_none() {
                println!("no system proxy is set");
                return 0;
            }
            if !liboos::fs::remove(PROXY_CONF) {
                println!("ostp: cannot remove {PROXY_CONF}");
                return 1;
            }
            println!("curl, surf and other kernel HTTP clients connect directly again");
            0
        }
        Some("status") | None => {
            match liboos::fs::read_file(PROXY_CONF) {
                Some(b) => {
                    let t = String::from_utf8_lossy(&b);
                    let line = t.lines().find(|l| l.trim_start().starts_with("http_proxy=")).unwrap_or("(no http_proxy line)");
                    println!("system proxy: {} ({PROXY_CONF})", line.trim());
                }
                None => println!("system proxy: off"),
            }
            0
        }
        Some(other) => {
            println!("ostp: unknown proxy command {other:?} (on, off, status)");
            2
        }
    }
}
