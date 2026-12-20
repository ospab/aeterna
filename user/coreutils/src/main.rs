// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! coreutils: the file and text commands of ospab.os in one program (busybox style).
//!
//! The program looks at argv[0] (or at its first argument when it is started as `coreutils`)
//! and runs that command. /bin holds a copy of this file under every command name. Names that
//! are not native here are commands that still live in the kernel: they go through the
//! bridge (`liboos::tty::kcmd`, syscall 409), which runs the old implementation and returns
//! its text; this program writes it to stdout.
//!
//! Native: ls cat echo mkdir rmdir rm cp mv touch stat head tail wc sort uniq cut tr grep
//! egrep tee xargs seq printf yes sleep true false env pwd basename dirname rev nl ps free uptime.
//! The interface view of netstat is native; the full view still uses the bridge.
//!
//! Relative paths are resolved against $PWD (the shell exports it; the kernel has no
//! working directory).
#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

mod files;
mod free;
mod netstat;
mod netstat_format;
mod ps;
mod ps_format;
mod text;
mod uptime;

#[path = "../../../src/userspace/axon/regex.rs"]
#[allow(dead_code)]
mod regex;

liboos::entry!(main);

static mut PWD: Option<String> = None;
static mut OUT: Vec<u8> = Vec::new();

// ─── Shared helpers ─────────────────────────────────────────────────────────

static mut ENV: Vec<String> = Vec::new();

/// The environment this program was started with ("NAME=value").
#[allow(non_snake_case)]
pub fn ENV_STRINGS() -> Vec<String> {
    unsafe { (*core::ptr::addr_of!(ENV)).clone() }
}

pub fn pwd() -> String {
    unsafe { (*core::ptr::addr_of!(PWD)).clone().unwrap_or_else(|| String::from("/")) }
}

/// Absolute, normalised path ($PWD for relative ones).
pub fn abs(path: &str) -> String {
    let mut full = String::new();
    if path.starts_with('/') {
        full.push_str(path);
    } else {
        full.push_str(&pwd());
        full.push('/');
        full.push_str(path);
    }
    let mut parts: Vec<&str> = Vec::new();
    for c in full.split('/') {
        match c {
            "" | "." => {}
            ".." => {
                parts.pop();
            }
            c => parts.push(c),
        }
    }
    let mut out = String::new();
    for p in parts {
        out.push('/');
        out.push_str(p);
    }
    if out.is_empty() {
        out.push('/');
    }
    out
}

fn out_buf() -> &'static mut Vec<u8> {
    unsafe { &mut *core::ptr::addr_of_mut!(OUT) }
}

/// Write to stdout (buffered). A closed pipe ends the program, like SIGPIPE.
pub fn put(b: &[u8]) {
    out_buf().extend_from_slice(b);
    if out_buf().len() >= 8192 {
        flush();
    }
}

pub fn puts(s: &str) {
    put(s.as_bytes());
}

pub fn flush() {
    let buf = core::mem::take(out_buf());
    let mut b = &buf[..];
    while !b.is_empty() {
        let n = liboos::write(1, b);
        if n <= 0 {
            liboos::exit(141);
        }
        b = &b[n as usize..];
    }
}

pub fn eprint(s: &str) {
    flush();
    liboos::write(2, s.as_bytes());
}

pub fn read_fd(fd: u64) -> Vec<u8> {
    let mut data = Vec::new();
    let mut buf = alloc::vec![0u8; 4096];
    loop {
        let n = liboos::read(fd, &mut buf);
        if n <= 0 {
            break;
        }
        data.extend_from_slice(&buf[..n as usize]);
    }
    data
}

/// Contents of a file argument (`-` or none = stdin). Prints an error and gives None if it
/// cannot be read.
pub fn read_input(cmd: &str, name: &str) -> Option<Vec<u8>> {
    if name == "-" {
        return Some(read_fd(0));
    }
    let p = abs(name);
    match liboos::fs::stat(&p) {
        None => {
            eprint(&format!("{}: {}: No such file or directory\n", cmd, name));
            None
        }
        Some(s) if s.is_dir => {
            eprint(&format!("{}: {}: Is a directory\n", cmd, name));
            None
        }
        Some(_) => match liboos::fs::read_file(&p) {
            Some(d) => Some(d),
            None => {
                eprint(&format!("{}: {}: cannot read\n", cmd, name));
                None
            }
        },
    }
}

/// All input of a command: the named files in order, or stdin. Err(()) if one failed (the
/// rest is still returned in the Ok part by `status`).
pub fn read_all(cmd: &str, files: &[String], status: &mut i32) -> Vec<u8> {
    if files.is_empty() {
        return read_fd(0);
    }
    let mut data = Vec::new();
    for f in files {
        match read_input(cmd, f) {
            Some(d) => data.extend_from_slice(&d),
            None => *status = 1,
        }
    }
    data
}

pub fn find_in_path(name: &str) -> Option<String> {
    if name.contains('/') {
        let p = abs(name);
        return liboos::fs::stat(&p).map(|_| p);
    }
    let path = ENV_STRINGS()
        .into_iter()
        .find_map(|e| e.strip_prefix("PATH=").map(String::from))
        .unwrap_or_else(|| String::from("/bin:/usr/bin"));
    for d in path.split(':').filter(|d| !d.is_empty()) {
        let c = format!("{}/{}", d.trim_end_matches('/'), name);
        if liboos::fs::stat(&c).map_or(false, |s| !s.is_dir) {
            return Some(c);
        }
    }
    None
}

// ─── Dispatch ───────────────────────────────────────────────────────────────

/// Commands that run in the kernel (docs/en/shell.md, "Native and bridged commands").
const BRIDGED: &[&str] = &[
    "du", "df", "tree", "find", "xxd", "diff", "awk", "kill", "clip", "display", "ping",
    "traceroute", "ip", "curl", "nslookup", "lspci", "irqstat", "fdisk", "lsblk", "parted", "mkfs", "fsck", "snap",
    "mount", "umount", "unmount", "help", "version", "uname", "whoami", "hostname", "date", "lsmem", "dmesg",
    "ntpdate", "soundtest", "vol", "mute", "sync", "dump_disk", "changelog", "reboot", "shutdown", "poweroff",
    "halt", "tomato", "seed", "rights", "trace",
];
/// Kernel commands that need the whole screen or the keyboard: not available here.
const SCREEN_ONLY: &[&str] = &["grape", "doom", "top", "install", "tutor"];

pub const NATIVE: &[&str] = &[
    "ls", "cat", "echo", "mkdir", "rmdir", "rm", "cp", "mv", "touch", "stat", "head", "tail", "wc", "sort",
    "uniq", "cut", "tr", "grep", "egrep", "tee", "xargs", "seq", "printf", "yes", "sleep", "true", "false",
    "env", "pwd", "basename", "dirname", "rev", "nl", "ps", "free", "uptime", "netstat",
];

fn bridge(name: &str, args: &[String]) -> i32 {
    if SCREEN_ONLY.contains(&name) {
        eprint(&format!("{}: needs the full screen; boot with shell=kernel to use it\n", name));
        return 1;
    }
    let mut argv: Vec<&str> = alloc::vec![name];
    argv.extend(args.iter().map(|s| s.as_str()));
    match liboos::tty::kcmd(&pwd(), &argv, 256 * 1024) {
        Ok((st, text)) => {
            // Explicit kcmd ps combines streams, unlike native ps.
            if name == "ps" && st != 0 {
                eprint(&text);
            } else {
                puts(&text);
            }
            st
        }
        Err(e) => {
            eprint(&format!("{}: kernel command bridge failed ({})\n", name, e));
            126
        }
    }
}

fn main(args: liboos::Args) -> i32 {
    unsafe {
        *core::ptr::addr_of_mut!(PWD) = args.getenv("PWD").map(String::from);
        *core::ptr::addr_of_mut!(ENV) = args.env().map(String::from).collect();
    }
    let argv: Vec<String> = args.iter().map(String::from).collect();
    let base = |s: &str| String::from(s.rsplit('/').next().unwrap_or(s));
    let mut name = base(argv.first().map(|s| s.as_str()).unwrap_or("coreutils"));
    let mut rest: Vec<String> = argv.iter().skip(1).cloned().collect();
    if name == "coreutils" || name == "kcmd" {
        if rest.is_empty() {
            puts("usage: coreutils COMMAND [ARGS]  (or kcmd COMMAND [ARGS] for a kernel command)\ncommands:");
            for n in NATIVE {
                puts(" ");
                puts(n);
            }
            puts("\nkernel commands:");
            for n in BRIDGED {
                puts(" ");
                puts(n);
            }
            puts("\n");
            flush();
            return 0;
        }
        let forced_bridge = name == "kcmd";
        name = rest.remove(0);
        if forced_bridge {
            let st = bridge(&name, &rest);
            flush();
            return st;
        }
    }
    let st = if NATIVE.contains(&name.as_str()) {
        run_native(&name, &rest)
    } else if BRIDGED.contains(&name.as_str()) || SCREEN_ONLY.contains(&name.as_str()) {
        bridge(&name, &rest)
    } else {
        eprint(&format!("coreutils: {}: unknown command\n", name));
        127
    };
    flush();
    st
}

fn run_native(name: &str, a: &[String]) -> i32 {
    match name {
        "ls" => files::ls(a),
        "cat" => files::cat(a),
        "mkdir" => files::mkdir(a),
        "rmdir" => files::rmdir(a),
        "rm" => files::rm(a),
        "cp" => files::cp(a),
        "mv" => files::mv(a),
        "touch" => files::touch(a),
        "stat" => files::stat(a),
        "ps" => ps::run(a),
        "free" => free::run(a),
        "uptime" => uptime::run(a),
        "netstat" => netstat::run(a),
        "tee" => files::tee(a),
        "head" => text::head(a),
        "tail" => text::tail(a),
        "wc" => text::wc(a),
        "sort" => text::sort(a),
        "uniq" => text::uniq(a),
        "cut" => text::cut(a),
        "tr" => text::tr(a),
        "grep" => text::grep(a, false),
        "egrep" => text::grep(a, true),
        "xargs" => text::xargs(a),
        "seq" => text::seq(a),
        "printf" => text::printf(a),
        "yes" => text::yes(a),
        "rev" => text::rev(a),
        "nl" => text::nl(a),
        "echo" => {
            let mut nl = true;
            let mut esc = false;
            let mut i = 0;
            while i < a.len() && a[i].len() > 1 && a[i].starts_with('-') && a[i][1..].bytes().all(|c| c == b'n' || c == b'e') {
                nl &= !a[i].contains('n');
                esc |= a[i].contains('e');
                i += 1;
            }
            let mut s = a[i..].join(" ");
            if esc {
                s = text::unescape(&s);
            }
            puts(&s);
            if nl {
                puts("\n");
            }
            0
        }
        "sleep" => {
            let mut ms = 0u64;
            for x in a {
                let (whole, frac) = match x.split_once('.') {
                    Some((w, f)) => (w, f),
                    None => (x.as_str(), ""),
                };
                ms += whole.parse::<u64>().unwrap_or(0) * 1000;
                let f: String = frac.chars().take(3).collect();
                if !f.is_empty() {
                    ms += f.parse::<u64>().unwrap_or(0) * 10u64.pow(3 - f.len() as u32);
                }
            }
            liboos::screen::sleep_ms(ms);
            0
        }
        "true" => 0,
        "false" => 1,
        "pwd" => {
            puts(&pwd());
            puts("\n");
            0
        }
        "basename" => {
            if let Some(p) = a.first() {
                let b = p.trim_end_matches('/').rsplit('/').next().unwrap_or("");
                let b = match a.get(1) {
                    Some(suf) if b.ends_with(suf.as_str()) && b != suf => &b[..b.len() - suf.len()],
                    _ => b,
                };
                puts(if b.is_empty() { "/" } else { b });
                puts("\n");
            }
            0
        }
        "dirname" => {
            if let Some(p) = a.first() {
                let t = p.trim_end_matches('/');
                puts(match t.rfind('/') {
                    Some(0) => "/",
                    Some(i) => &t[..i],
                    None => ".",
                });
                puts("\n");
            }
            0
        }
        "env" => text::env(a),
        _ => 127,
    }
}
