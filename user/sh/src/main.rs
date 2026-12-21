// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! sh: the ring-3 shell (ROADMAP stage 3, item 15). Installed as /bin/sh.
//!
//! Syntax and semantics follow plum, the shell in the kernel: variables, ${...}, $(...),
//! $((...)), pipelines, && || ;, redirections, if/for/while/until/case, functions, globbing,
//! quoting, scripts. The difference is that every command is a real process: a pipeline
//! starts its stages together and joins them with kernel pipes, redirections hand the
//! child its descriptors, `&` leaves a child running.
//!
//! Usage: `sh` (interactive on a terminal, or reads a script from stdin), `sh -c 'text'
//! [name args]`, `sh file [args]`, `sh --login [user]` (a login first, then interactive).
//!
//! The kernel tracks the working directory and passes it to children.
//! PWD is an environment mirror, not the source of path resolution.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;

use liboos::process;
use liboos::tty;

mod account;
mod edit;
mod exec;
mod expand;
mod help;

mod plum;

liboos::entry!(main);

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Control {
    None,
    Break(usize),
    Continue(usize),
    Return,
    Exit(i32),
}

/// The three standard streams of the command being run (descriptors of this process).
#[derive(Clone, Copy)]
pub struct Io {
    pub inp: i32,
    pub out: i32,
    pub err: i32,
}

pub struct Job {
    pub pids: Vec<u32>,
}

pub struct Shell {
    pub vars: BTreeMap<String, String>,
    pub exported: BTreeSet<String>,
    pub aliases: BTreeMap<String, String>,
    pub functions: BTreeMap<String, Rc<plum::parse::Node>>,
    pub positional: Vec<String>,
    pub script_name: String,
    pub last_exit: i32,
    pub last_bg: u32,
    pub control: Control,
    pub loop_depth: usize,
    pub func_depth: usize,
    pub nest: usize,
    pub subst_depth: usize,
    pub locals: Vec<Vec<(String, Option<String>)>>,
    pub io: Io,
    pub interactive: bool,
    pub tty: bool,
    pub background: bool,
    pub expanding_alias: bool,
    pub history: Vec<String>,
    pub jobs: Vec<Job>,
    tmp_n: u32,
}

impl Shell {
    pub fn tmp_path(&mut self) -> String {
        self.tmp_n += 1;
        format!("/tmp/.sh{}.{}", liboos::getpid(), self.tmp_n)
    }
}

static mut SHELL: Option<Shell> = None;

pub fn sh() -> &'static mut Shell {
    // SAFETY: the shell is one thread; callers never keep the reference across a call that
    // takes another.
    unsafe { (*core::ptr::addr_of_mut!(SHELL)).as_mut().unwrap() }
}

pub fn var_get(name: &str) -> Option<String> {
    sh().vars.get(name).cloned()
}

pub fn var_set(name: &str, value: &str) {
    sh().vars.insert(String::from(name), String::from(value));
}

/// Write text to a descriptor (errors are ignored: a closed pipe ends the writer anyway).
pub fn wr(fd: i32, s: &str) {
    let mut b = s.as_bytes();
    while !b.is_empty() {
        let n = liboos::write(fd as u64, b);
        if n <= 0 {
            return;
        }
        b = &b[n as usize..];
    }
}

/// Read the effective directory. Legacy kernels only have the shell's PWD.
pub fn working_dir() -> String {
    match liboos::process::current_dir() {
        Ok(cwd) => cwd,
        Err(liboos::sys::err::INVALID_SYSCALL) => var_get("PWD").unwrap_or_else(|| String::from("/")),
        Err(_) => String::from("/"),
    }
}

/// Absolute, normalised form of `path` (relative paths start at the cwd, ~ at $HOME).
pub fn abspath(path: &str) -> String {
    let mut full = String::new();
    if path == "~" || path.starts_with("~/") {
        full.push_str(&var_get("HOME").unwrap_or_else(|| String::from("/")));
        full.push_str(&path[1..]);
    } else if path.starts_with('/') {
        full.push_str(path);
    } else {
        full.push_str(&working_dir());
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

/// The program a command name stands for: a path, or the first match in $PATH.
pub fn find_exec(name: &str) -> Option<String> {
    if name.is_empty() {
        return None;
    }
    if name.contains('/') {
        let p = abspath(name);
        return liboos::fs::stat(&p).map(|_| p);
    }
    let path = var_get("PATH").unwrap_or_else(|| String::from("/bin:/usr/bin"));
    for d in path.split(':').filter(|d| !d.is_empty()) {
        let cand = format!("{}/{}", d.trim_end_matches('/'), name);
        if let Some(s) = liboos::fs::stat(&cand) {
            if !s.is_dir {
                return Some(cand);
            }
        }
    }
    None
}

/// Directory of the shell's commands (installed by the kernel, src/main.rs).
const SH_BIN: &str = "/usr/lib/sh/bin";

fn init_shell(args: &liboos::Args) {
    let mut vars = BTreeMap::new();
    let mut exported = BTreeSet::new();
    for e in args.env() {
        if let Some(i) = e.find('=') {
            vars.insert(String::from(&e[..i]), String::from(&e[i + 1..]));
            exported.insert(String::from(&e[..i]));
        }
    }
    if let Ok(cwd) = liboos::process::current_dir() {
        vars.insert(String::from("PWD"), cwd);
        exported.insert(String::from("PWD"));
    }
    for (k, v) in [
        ("PATH", "/bin:/usr/bin:/sbin"),
        ("HOME", "/home/live"),
        ("PWD", "/"),
        ("USER", "live"),
        ("TERM", "ospab"),
        ("PS1", "\\u@\\h:\\w$ "),
    ] {
        if !vars.contains_key(k) {
            vars.insert(String::from(k), String::from(v));
            exported.insert(String::from(k));
        }
    }
    if !vars.contains_key("HOSTNAME") {
        let host = liboos::fs::read_file("/etc/hostname")
            .and_then(|bytes| String::from_utf8(bytes).ok())
            .map(|name| String::from(name.trim()))
            .filter(|name| !name.is_empty())
            .unwrap_or_else(|| String::from("aeterna"));
        vars.insert(String::from("HOSTNAME"), host);
        exported.insert(String::from("HOSTNAME"));
    }
    // The shell's own commands (coreutils and the kcmd bridge) live in /usr/lib/sh/bin, so they
    // do not shadow plum's commands in /bin when plum is the console. Searched last.
    if let Some(p) = vars.get_mut("PATH") {
        if !p.split(':').any(|d| d == SH_BIN) {
            p.push(':');
            p.push_str(SH_BIN);
        }
    }
    let mut aliases = BTreeMap::new();
    aliases.insert(String::from("ll"), String::from("ls -l"));
    aliases.insert(String::from("la"), String::from("ls -a"));
    let tty_in = tty::isatty(0);
    let shell = Shell {
        vars,
        exported,
        aliases,
        functions: BTreeMap::new(),
        positional: Vec::new(),
        script_name: String::from("sh"),
        last_exit: 0,
        last_bg: 0,
        control: Control::None,
        loop_depth: 0,
        func_depth: 0,
        nest: 0,
        subst_depth: 0,
        locals: Vec::new(),
        io: Io { inp: 0, out: 1, err: 2 },
        interactive: false,
        tty: tty_in,
        background: false,
        expanding_alias: false,
        history: Vec::new(),
        jobs: Vec::new(),
        tmp_n: 0,
    };
    unsafe { *core::ptr::addr_of_mut!(SHELL) = Some(shell) };
}

/// The prompt text with colours, and its width on the screen.
fn prompt() -> (String, usize) {
    let ps1 = var_get("PS1").unwrap_or_else(|| String::from("$ "));
    let user = var_get("USER").unwrap_or_default();
    let host = var_get("HOSTNAME").unwrap_or_default();
    let pwd = var_get("PWD").unwrap_or_else(|| String::from("/"));
    let home = var_get("HOME").unwrap_or_default();
    let w = if !home.is_empty() && home != "/" && (pwd == home || pwd.starts_with(&format!("{}/", home))) {
        format!("~{}", &pwd[home.len()..])
    } else {
        pwd
    };
    let mut styled = String::new();
    let mut vis = 0;
    let mut it = ps1.chars();
    while let Some(c) = it.next() {
        if c == '\\' {
            match it.next() {
                Some('u') => {
                    styled.push_str(&format!("\x1b[32m{}\x1b[0m", user));
                    vis += user.chars().count();
                }
                Some('h') => {
                    styled.push_str(&format!("\x1b[32m{}\x1b[0m", host));
                    vis += host.chars().count();
                }
                Some('w') => {
                    styled.push_str(&format!("\x1b[36m{}\x1b[0m", w));
                    vis += w.chars().count();
                }
                Some('$') => {
                    styled.push('$');
                    vis += 1;
                }
                Some('\\') => {
                    styled.push('\\');
                    vis += 1;
                }
                Some(o) => {
                    styled.push(o);
                    vis += 1;
                }
                None => {}
            }
        } else {
            styled.push(c);
            vis += 1;
        }
    }
    (styled, vis)
}

/// Collect finished background jobs.
fn reap_jobs() {
    loop {
        match process::wait(None, true) {
            Ok(Some((pid, _))) => {
                let s = sh();
                if let Some(i) = s.jobs.iter().position(|j| j.pids.contains(&pid)) {
                    s.jobs[i].pids.retain(|&p| p != pid);
                    if s.jobs[i].pids.is_empty() {
                        s.jobs.remove(i);
                        if s.interactive {
                            wr(1, &format!("[{}] Done\n", i + 1));
                        }
                    }
                }
            }
            _ => break,
        }
    }
}

fn read_all_stdin() -> String {
    let mut data: Vec<u8> = Vec::new();
    let mut buf = [0u8; 1024];
    loop {
        let n = liboos::read(0, &mut buf);
        if n <= 0 {
            break;
        }
        data.extend_from_slice(&buf[..n as usize]);
    }
    String::from_utf8_lossy(&data).into_owned()
}

fn exit_code() -> i32 {
    match sh().control {
        Control::Exit(c) => c,
        _ => sh().last_exit,
    }
}

fn main(args: liboos::Args) -> i32 {
    init_shell(&args);
    let login = args.get(1) == Some("--login");
    if login && !account::login(args.get(2)) { return 1; }
    if !login { account::set_vars(false); }
    if !liboos::fs::stat("/tmp").map_or(false, |s| s.is_dir) {
        liboos::fs::mkdir("/tmp");
    }
    if liboos::fs::stat("/tmp/.null").is_none() {
        liboos::fs::write_file("/tmp/.null", b"");
    }
    let argv: Vec<&str> = args.iter().collect();
    let mut i = if login { argv.len() } else { 1 };
    let mut command: Option<String> = None;
    while i < argv.len() {
        match argv[i] {
            "-c" if i + 1 < argv.len() => {
                command = Some(String::from(argv[i + 1]));
                i += 2;
                break;
            }
            "-i" | "-l" | "-s" => i += 1,
            "--" => {
                i += 1;
                break;
            }
            a if a.starts_with('-') && a.len() > 1 => i += 1,
            _ => break,
        }
    }
    let rest: Vec<String> = argv[i..].iter().map(|s| String::from(*s)).collect();

    if let Some(cmd) = command {
        if let Some(name) = rest.first() {
            sh().script_name = name.clone();
            sh().positional = rest[1..].to_vec();
        }
        exec::run_text(&cmd);
        return exit_code();
    }
    if let Some(file) = rest.first() {
        sh().script_name = file.clone();
        sh().positional = rest[1..].to_vec();
        let data = match liboos::fs::read_file(&abspath(file)) {
            Some(d) => d,
            None => {
                wr(2, &format!("sh: {}: No such file or directory\n", file));
                return 127;
            }
        };
        exec::run_text(&String::from_utf8_lossy(&data));
        return exit_code();
    }
    if !tty::isatty(0) {
        let text = read_all_stdin();
        exec::run_text(&text);
        return exit_code();
    }

    // Interactive.
    sh().interactive = true;
    if liboos::fs::stat("/etc/shrc").is_some() {
        exec::source_file("/etc/shrc", &[]);
        sh().control = Control::None;
    }
    loop {
        reap_jobs();
        account::unlock();
        let (p, w) = prompt();
        let line = match edit::read_line(&p, w) {
            Some(l) => l,
            None => break,
        };
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        if sh().history.last().map(|s| s.as_str()) != Some(line) {
            sh().history.push(String::from(line));
        }
        let st = exec::run_text(line);
        sh().last_exit = st;
        if let Control::Exit(c) = sh().control {
            return c;
        }
        sh().control = Control::None;
    }
    0
}
