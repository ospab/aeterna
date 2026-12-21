// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Running parsed commands: lists, pipelines of real processes, redirections, control flow,
//! functions, builtins.

use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;

use liboos::process::{self, SpawnOptions};
use liboos::tty;

use crate::expand::{expand_fields, expand_pattern, expand_string, glob_match};
use crate::plum::parse::{self, Node, Redir, RedirKind};
use crate::{abspath, find_exec, sh, var_get, var_set, wr, Control, Io, Job};

const MAX_NEST: usize = 200;
const MAX_FUNC_DEPTH: usize = 100;

/// Builtins that change the shell's own state (or read its streams): they cannot run as a
/// separate process, so a pipeline runs them inside the shell.
const INPROC: &[&str] = &[
    "cd", "export", "unset", "set", "read", "exit", "return", "shift", "source", ".", "eval", "alias",
    "unalias", "break", "continue", "local", "let", "history", "jobs", "wait", "kill", "type", "which",
    "command", "exec", ":", "help", "clear", "fg", "bg", "passwd", "useradd", "userdel", "su", "lock", "logout",
];
/// Builtins that only print: a pipeline stage prefers the program of the same name.
const PURE: &[&str] = &["echo", "pwd", "true", "false", "test", "["];

fn err(msg: &str) {
    wr(sh().io.err, "sh: ");
    wr(sh().io.err, msg);
    wr(sh().io.err, "\n");
}

pub fn run_node(n: &Node) -> i32 {
    if sh().nest >= MAX_NEST {
        err("maximum nesting depth exceeded");
        sh().control = Control::Exit(1);
        return 1;
    }
    sh().nest += 1;
    let st = run_inner(n);
    sh().nest -= 1;
    sh().last_exit = st;
    st
}

fn control_active() -> bool {
    sh().control != Control::None
}

fn run_inner(n: &Node) -> i32 {
    match n {
        Node::Simple { words, redirs } => run_simple(words, redirs),
        Node::Seq(items) => {
            let mut st = sh().last_exit;
            for item in items {
                st = run_node(item);
                if control_active() {
                    break;
                }
            }
            st
        }
        Node::Pipeline { cmds, negate } => {
            let st = run_pipeline(cmds);
            if *negate { (st == 0) as i32 } else { st }
        }
        Node::And(a, b) => {
            let st = run_node(a);
            if control_active() || st != 0 {
                return st;
            }
            run_node(b)
        }
        Node::Or(a, b) => {
            let st = run_node(a);
            if control_active() || st == 0 {
                return st;
            }
            run_node(b)
        }
        Node::Background(inner) => {
            let prev = sh().background;
            sh().background = true;
            let st = run_node(inner);
            sh().background = prev;
            st
        }
        Node::If { branches, else_body } => {
            for (cond, body) in branches {
                let c = run_node(cond);
                if control_active() {
                    return c;
                }
                if c == 0 {
                    return run_node(body);
                }
            }
            match else_body {
                Some(b) => run_node(b),
                None => 0,
            }
        }
        Node::For { var, items, body } => {
            let list: Vec<String> = match items {
                Some(words) => {
                    let mut v = Vec::new();
                    for w in words {
                        match expand_fields(w) {
                            Ok(f) => v.extend(f),
                            Err(e) => return expand_error(&e),
                        }
                    }
                    v
                }
                None => sh().positional.clone(),
            };
            let mut st = 0;
            sh().loop_depth += 1;
            for item in list {
                var_set(var, &item);
                st = run_node(body);
                if loop_control() {
                    break;
                }
            }
            sh().loop_depth -= 1;
            st
        }
        Node::While { cond, body, until } => {
            let mut st = 0;
            sh().loop_depth += 1;
            loop {
                let c = run_node(cond);
                if control_active() && loop_control() {
                    break;
                }
                let go = if *until { c != 0 } else { c == 0 };
                if !go {
                    break;
                }
                st = run_node(body);
                if loop_control() {
                    break;
                }
            }
            sh().loop_depth -= 1;
            st
        }
        Node::Case { word, arms } => {
            let w = match expand_string(word) {
                Ok(s) => s,
                Err(e) => return expand_error(&e),
            };
            for arm in arms {
                for p in &arm.patterns {
                    let pat = match expand_pattern(p) {
                        Ok(s) => s,
                        Err(e) => return expand_error(&e),
                    };
                    if glob_match(&pat, &w) {
                        return run_node(&arm.body);
                    }
                }
            }
            0
        }
        Node::Group { body, subshell } => {
            if *subshell {
                let saved_cwd = liboos::process::current_dir().ok();
                let s = sh();
                let saved_vars = s.vars.clone();
                let saved_pos = s.positional.clone();
                let saved_funcs = s.functions.clone();
                let st = run_node(body);
                let s = sh();
                s.vars = saved_vars;
                s.positional = saved_pos;
                s.functions = saved_funcs;
                if let Control::Exit(_) = s.control {
                    s.control = Control::None;
                }
                if restore_cwd(saved_cwd.as_deref()).is_err() { return 1; }
                st
            } else {
                run_node(body)
            }
        }
        Node::FuncDef { name, body } => {
            sh().functions.insert(name.clone(), Rc::clone(body));
            0
        }
        Node::Arith(expr) => {
            let text = match expand_string(expr) {
                Ok(s) => s,
                Err(e) => return expand_error(&e),
            };
            match crate::plum::arith::eval(&text) {
                Ok(v) => (v == 0) as i32,
                Err(e) => {
                    err(&format!("(({})): {}", text, e));
                    1
                }
            }
        }
        Node::Redirected { node, redirs } => with_redirs(redirs, || run_node(node)),
    }
}

fn loop_control() -> bool {
    let s = sh();
    match s.control {
        Control::None => false,
        Control::Break(n) => {
            s.control = if n > 1 { Control::Break(n - 1) } else { Control::None };
            true
        }
        Control::Continue(n) => {
            if n > 1 {
                s.control = Control::Continue(n - 1);
                true
            } else {
                s.control = Control::None;
                false
            }
        }
        Control::Return | Control::Exit(_) => true,
    }
}

fn expand_error(e: &str) -> i32 {
    err(e);
    1
}

// ─── Redirections ───────────────────────────────────────────────────────────

/// Apply redirections to a copy of the streams. Returns the streams and the descriptors that
/// were opened (to close afterwards).
fn setup_redirs(redirs: &[Redir], base: Io) -> Result<(Io, Vec<i32>), ()> {
    let mut io = base;
    let mut opened: Vec<i32> = Vec::new();
    for r in redirs {
        let target = if r.target.is_empty() {
            String::new()
        } else {
            match expand_string(&r.target) {
                Ok(t) => t,
                Err(e) => {
                    expand_error(&e);
                    close_all(&opened);
                    return Err(());
                }
            }
        };
        let mut open = |flags: u64| -> Result<i32, ()> {
            let path = if target == "/dev/null" { String::from("/tmp/.null") } else { abspath(&target) };
            let fd = liboos::open(&path, flags);
            if fd < 0 {
                err(&format!("{}: cannot open", target));
                return Err(());
            }
            opened.push(fd as i32);
            Ok(fd as i32)
        };
        let res: Result<(), ()> = (|| {
            match r.kind {
                RedirKind::Out => io.out = open(liboos::O_WRITE)?,
                RedirKind::Append => io.out = open(liboos::O_WRITE | liboos::O_APPEND)?,
                RedirKind::In => io.inp = open(liboos::O_READ)?,
                RedirKind::ErrOut => io.err = open(liboos::O_WRITE)?,
                RedirKind::ErrAppend => io.err = open(liboos::O_WRITE | liboos::O_APPEND)?,
                RedirKind::ErrToOut => io.err = io.out,
                RedirKind::OutToErr => io.out = io.err,
                RedirKind::BothOut => {
                    let fd = open(liboos::O_WRITE)?;
                    io.out = fd;
                    io.err = fd;
                }
            }
            Ok(())
        })();
        if res.is_err() {
            close_all(&opened);
            return Err(());
        }
    }
    Ok((io, opened))
}

fn close_all(fds: &[i32]) {
    for &fd in fds {
        liboos::close(fd as u64);
    }
}

fn with_redirs(redirs: &[Redir], f: impl FnOnce() -> i32) -> i32 {
    let saved = sh().io;
    let (io, opened) = match setup_redirs(redirs, saved) {
        Ok(v) => v,
        Err(()) => return 1,
    };
    sh().io = io;
    let st = f();
    sh().io = saved;
    close_all(&opened);
    st
}

// ─── Simple commands ────────────────────────────────────────────────────────

fn is_assign(w: &str) -> Option<(&str, &str)> {
    let eq = w.find('=')?;
    let name = &w[..eq];
    if name.is_empty() || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_') || name.as_bytes()[0].is_ascii_digit() {
        return None;
    }
    Some((name, &w[eq + 1..]))
}

/// What a simple command became.
enum Ran {
    Status(i32),
    Spawned(u32),
}

fn run_simple(words: &[String], redirs: &[Redir]) -> i32 {
    let io = sh().io;
    match exec_simple(words, redirs, io, false) {
        Ran::Status(s) => s,
        Ran::Spawned(pid) => {
            if sh().background {
                note_job(&[pid]);
                0
            } else {
                wait_fg(&[pid])
            }
        }
    }
}

fn note_job(pids: &[u32]) {
    let s = sh();
    s.last_bg = *pids.last().unwrap_or(&0);
    s.jobs.push(Job { pids: pids.to_vec() });
    let n = s.jobs.len();
    if s.interactive {
        wr(1, &format!("[{}] {}\n", n, s.last_bg));
    }
}

fn exec_simple(words: &[String], redirs: &[Redir], base: Io, force_spawn: bool) -> Ran {
    // Alias on the first word.
    let mut words: Vec<String> = words.to_vec();
    if let Some(first) = words.first().cloned() {
        if let Some(rep) = sh().aliases.get(&first).cloned() {
            if !sh().expanding_alias {
                let mut w: Vec<String> = rep.split_whitespace().map(String::from).collect();
                w.extend(words.drain(1..));
                words = w;
            }
        }
    }
    // Leading assignments.
    let mut assigns: Vec<(String, String)> = Vec::new();
    let mut idx = 0;
    while idx < words.len() {
        match is_assign(&words[idx]) {
            Some((n, v)) => {
                let val = match expand_string(v) {
                    Ok(s) => s,
                    Err(e) => return Ran::Status(expand_error(&e)),
                };
                assigns.push((String::from(n), val));
                idx += 1;
            }
            None => break,
        }
    }
    let mut argv: Vec<String> = Vec::new();
    for w in &words[idx..] {
        match expand_fields(w) {
            Ok(f) => argv.extend(f),
            Err(e) => return Ran::Status(expand_error(&e)),
        }
    }
    let (io, opened) = match setup_redirs(redirs, base) {
        Ok(v) => v,
        Err(()) => return Ran::Status(1),
    };
    if argv.is_empty() {
        for (n, v) in assigns {
            var_set(&n, &v);
        }
        close_all(&opened);
        return Ran::Status(0);
    }
    let name = argv[0].clone();
    let is_func = sh().functions.contains_key(&name);
    let in_proc = is_func
        || INPROC.contains(&name.as_str())
        || (PURE.contains(&name.as_str()) && !(force_spawn && find_exec(&name).is_some()));
    let saved_io = sh().io;
    let r = if in_proc {
        // Assignments before a builtin or function are temporary.
        let mut old: Vec<(String, Option<String>)> = Vec::new();
        for (n, v) in &assigns {
            old.push((n.clone(), var_get(n)));
            var_set(n, v);
        }
        sh().io = io;
        let st = if is_func {
            let body = sh().functions.get(&name).cloned().unwrap();
            call_function(&name, &body, &argv[1..])
        } else {
            run_builtin(&name, &argv[1..]).unwrap_or(127)
        };
        sh().io = saved_io;
        for (n, o) in old.into_iter().rev() {
            match o {
                Some(v) => var_set(&n, &v),
                None => {
                    sh().vars.remove(&n);
                }
            }
        }
        Ran::Status(st)
    } else {
        match spawn_external(&argv, &assigns, io) {
            Ok(pid) => Ran::Spawned(pid),
            Err(st) => Ran::Status(st),
        }
    };
    close_all(&opened);
    r
}

fn env_strings(extra: &[(String, String)]) -> Vec<String> {
    let s = sh();
    let mut out: Vec<String> = Vec::new();
    for name in s.exported.iter() {
        if extra.iter().any(|(n, _)| n == name) {
            continue;
        }
        if let Some(v) = s.vars.get(name) {
            out.push(format!("{}={}", name, v));
        }
    }
    for (n, v) in extra {
        out.push(format!("{}={}", n, v));
    }
    out
}

fn spawn_external(argv: &[String], assigns: &[(String, String)], io: Io) -> Result<u32, i32> {
    let name = &argv[0];
    let path = match find_exec(name) {
        Some(p) => p,
        None => {
            if name.contains('/') && liboos::fs::stat(&abspath(name)).is_none() {
                err(&format!("{}: No such file or directory", name));
            } else {
                err(&format!("{}: command not found", name));
            }
            return Err(127);
        }
    };
    if liboos::fs::stat(&path).map_or(false, |s| s.is_dir) {
        err(&format!("{}: Is a directory", name));
        return Err(126);
    }
    // A script runs under this shell.
    let head = liboos::fs::read_file(&path).map(|d| d.iter().take(4).copied().collect::<Vec<u8>>()).unwrap_or_default();
    let (prog, args): (String, Vec<String>) = if head.starts_with(b"\x7fELF") {
        (path.clone(), argv.to_vec())
    } else {
        let mut a = alloc::vec![String::from("sh"), path.clone()];
        a.extend(argv[1..].iter().cloned());
        (String::from("/bin/sh"), a)
    };
    let env = env_strings(assigns);
    let args_r: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    let env_r: Vec<&str> = env.iter().map(|s| s.as_str()).collect();
    let mut inp = io.inp;
    let mut closer = None;
    if sh().background && sh().tty && liboos::tty::isatty(inp) {
        // A background job does not read the terminal: it gets an empty input.
        if let Ok((r, w)) = process::pipe() {
            drop(w);
            inp = r.as_raw();
            closer = Some(r);
        }
    }
    let res = process::spawn_with(&SpawnOptions {
        path: &prog,
        args: &args_r,
        env: &env_r,
        fd_map: &[(0, inp), (1, io.out), (2, io.err)],
        inherit: false,
        caps: 0,
    });
    drop(closer);
    match res {
        Ok(pid) => Ok(pid),
        Err(e) => {
            err(&format!("{}: cannot execute (error {})", name, e));
            Err(126)
        }
    }
}

/// Wait for foreground processes; Ctrl+C reaches them through the terminal.
pub fn wait_fg(pids: &[u32]) -> i32 {
    let tty_fd = if sh().tty { Some(0) } else { None };
    if let Some(fd) = tty_fd {
        let mut set: Vec<u32> = pids.to_vec();
        if sh().loop_depth > 0 && sh().interactive {
            set.push(liboos::getpid());
        }
        set.truncate(8);
        tty::set_foreground(fd, &set);
    }
    let mut st = 0;
    for &p in pids {
        let done = if tty_fd.is_some() && sh().interactive { wait_and_ask(p, pids) } else { process::wait_pid(p) };
        st = match done {
            Ok(s) => match (s.code(), s.signal()) {
                (Some(c), _) => c,
                (_, Some(9)) => 130,
                (_, Some(n)) => 128 + n,
                _ => 1,
            },
            Err(_) => 1,
        };
    }
    if let Some(fd) = tty_fd {
        tty::set_foreground(fd, &[]);
        if st == 130 && sh().interactive {
            // consoled already echoed ^C
        }
    }
    st
}

/// Wait for `pid`. Meanwhile programs may want something their command did not give them: ask.
fn wait_and_ask(pid: u32, fg: &[u32]) -> process::Result<process::Status> {
    let start = liboos::uptime_ticks();
    loop {
        if let Some((_, s)) = process::wait(Some(pid), true)? { return Ok(s); }
        if let Some(q) = liboos::rights::take(liboos::rights::Taker::Shell) {
            ask(&q);
            tty::set_foreground(0, fg);
        }
        // Short commands are not slowed down by a whole tick.
        if liboos::uptime_ticks() < start + 2 { liboos::yield_now() } else { liboos::screen::sleep_ms(10) }
    }
}

fn ask(q: &liboos::rights::Question) {
    use liboos::rights::Answer;
    let mode = tty::mode(0).max(0) as u32;
    tty::set_mode(0, tty::MODE_RAW | tty::MODE_NOECHO);
    tty::set_foreground(0, &[]); // Ctrl+C arrives as a byte and means no
    wr(1, &format!("\n{} wants to {}.  [o] this time  [a] always  [n] no: ", q.program, q.what));
    let shown = liboos::uptime_ticks();
    let a = loop {
        let mut b = [0u8; 1];
        if liboos::read(0, &mut b) <= 0 { break Answer::No; }
        // What was typed for the program before the question appeared is not an answer.
        if liboos::uptime_ticks() < shown + 40 { continue; }
        match b[0] {
            b'o' | b'O' => break Answer::Once,
            b'a' | b'A' => break Answer::Always,
            b'n' | b'N' | b'\n' | b'\r' | 0x1b | 3 => break Answer::No,
            _ => {}
        }
    };
    wr(1, match a { Answer::Once => "this time\n", Answer::Always => "always\n", Answer::No => "no\n" });
    tty::set_mode(0, mode);
    liboos::rights::answer(q.id, a);
}

// ─── Pipelines ──────────────────────────────────────────────────────────────

fn stage_in_process(n: &Node) -> bool {
    match n {
        Node::Simple { words, .. } => match words.first() {
            Some(w) => {
                if is_assign(w).is_some() {
                    return true;
                }
                INPROC.contains(&w.as_str()) || sh().functions.contains_key(w)
            }
            None => true,
        },
        _ => true,
    }
}

fn run_pipeline(cmds: &[Node]) -> i32 {
    if cmds.len() == 1 {
        return run_node(&cmds[0]);
    }
    let base = sh().io;
    let bg = sh().background;
    let mut pids: Vec<u32> = Vec::new();
    let mut carry_in: Option<i32> = None; // read end (pipe or temp file) for the next stage
    let mut carry_is_file = false;
    let mut temps: Vec<String> = Vec::new();
    let mut st = 0;
    for (i, cmd) in cmds.iter().enumerate() {
        let last = i + 1 == cmds.len();
        let inp = carry_in.take().unwrap_or(base.inp);
        let was_carried = inp != base.inp;
        let inproc = stage_in_process(cmd);
        // Output: the real output, a pipe to the next stage, or a temporary file when the
        // stage runs inside the shell (nothing reads the pipe while it runs).
        let mut pipe_r: Option<process::Fd> = None;
        let out;
        let mut out_close: Option<i32> = None;
        if last {
            out = base.out;
        } else if inproc {
            let path = sh().tmp_path();
            let fd = liboos::open(&path, liboos::O_WRITE);
            if fd < 0 {
                err("cannot create a temporary file in /tmp");
                return 1;
            }
            out = fd as i32;
            out_close = Some(out);
            temps.push(path);
        } else {
            match process::pipe() {
                Ok((r, w)) => {
                    out = w.into_raw();
                    out_close = Some(out);
                    pipe_r = Some(r);
                }
                Err(_) => {
                    err("cannot create a pipe");
                    return 1;
                }
            }
        }
        let io = Io { inp, out, err: base.err };
        if !inproc {
            if let Node::Simple { words, redirs } = cmd {
                match exec_simple(words, redirs, io, true) {
                    Ran::Spawned(p) => pids.push(p),
                    Ran::Status(s) => st = s,
                }
            }
        } else {
            let saved = sh().io;
            sh().io = io;
            let was_bg = sh().background;
            sh().background = false;
            st = run_node(cmd);
            sh().background = was_bg;
            sh().io = saved;
            if !last {
                if let Control::Exit(_) | Control::Break(_) | Control::Continue(_) = sh().control {
                    sh().control = Control::None;
                }
            }
        }
        if let Some(fd) = out_close {
            liboos::close(fd as u64);
        }
        if was_carried {
            liboos::close(inp as u64);
        }
        if !last {
            if let Some(r) = pipe_r {
                carry_in = Some(r.into_raw());
                carry_is_file = false;
            } else if inproc {
                let path = temps.last().unwrap();
                let fd = liboos::open(path, liboos::O_READ);
                carry_in = if fd >= 0 { Some(fd as i32) } else { None };
                carry_is_file = true;
            }
        }
    }
    let _ = carry_is_file;
    if let Some(fd) = carry_in {
        liboos::close(fd as u64);
    }
    // The last stage decides the status; wait for every process.
    let spawned_last = !pids.is_empty() && !stage_in_process(cmds.last().unwrap());
    if bg {
        if !pids.is_empty() {
            note_job(&pids);
        }
    } else if !pids.is_empty() {
        let s = wait_fg(&pids);
        if spawned_last {
            st = s;
        }
    }
    for t in temps {
        liboos::fs::remove(&t);
    }
    st
}

// ─── Command substitution ───────────────────────────────────────────────────

fn restore_cwd(saved: Option<&str>) -> Result<(), ()> {
    let Some(path) = saved else { return Ok(()); }; // legacy kernel
    if liboos::process::current_dir().as_deref().ok() == Some(path) { return Ok(()); }
    if liboos::process::set_current_dir(path).is_ok() { return Ok(()); }
    var_set("PWD", &crate::working_dir());
    err("Cannot restore working directory");
    Err(())
}

pub fn command_subst(code: &str) -> Result<String, String> {
    if sh().subst_depth >= 8 {
        return Err(String::from("command substitution nested too deeply"));
    }
    let node = parse::parse(code)?;
    let path = sh().tmp_path();
    let fd = liboos::open(&path, liboos::O_WRITE);
    if fd < 0 {
        return Err(String::from("cannot create a temporary file in /tmp"));
    }
    sh().subst_depth += 1;
    let saved_io = sh().io;
    let saved_control = sh().control;
    let saved_bg = sh().background;
    let saved_cwd = liboos::process::current_dir().ok();
    let saved_dirs = ["PWD", "OLDPWD"].map(|name| (name, var_get(name), sh().exported.contains(name)));
    sh().background = false;
    sh().io.out = fd as i32;
    let st = run_node(&node);
    sh().io = saved_io;
    sh().control = saved_control;
    sh().background = saved_bg;
    sh().subst_depth -= 1;
    liboos::close(fd as u64);
    let data = liboos::fs::read_file(&path).unwrap_or_default();
    liboos::fs::remove(&path);
    for (name, value, exported) in saved_dirs {
        if let Some(value) = value { var_set(name, &value); } else { sh().vars.remove(name); }
        if exported { sh().exported.insert(String::from(name)); } else { sh().exported.remove(name); }
    }
    restore_cwd(saved_cwd.as_deref()).map_err(|()| String::from("cannot restore working directory"))?;
    sh().last_exit = st;
    let mut s = String::from_utf8_lossy(&data).into_owned();
    while s.ends_with('\n') {
        s.pop();
    }
    Ok(s)
}

// ─── Functions ──────────────────────────────────────────────────────────────

fn call_function(name: &str, body: &Rc<Node>, args: &[String]) -> i32 {
    let s = sh();
    if s.func_depth >= MAX_FUNC_DEPTH {
        err(&format!("{}: maximum function nesting depth exceeded", name));
        return 1;
    }
    s.func_depth += 1;
    let saved_pos = core::mem::replace(&mut s.positional, args.to_vec());
    s.locals.push(Vec::new());
    let st = run_node(body);
    let s = sh();
    if let Some(frame) = s.locals.pop() {
        for (k, old) in frame.into_iter().rev() {
            match old {
                Some(v) => {
                    s.vars.insert(k, v);
                }
                None => {
                    s.vars.remove(&k);
                }
            }
        }
    }
    s.positional = saved_pos;
    s.func_depth -= 1;
    if s.control == Control::Return {
        s.control = Control::None;
        return s.last_exit;
    }
    st
}

/// Run a line or a whole script text. Returns the status.
pub fn run_text(text: &str) -> i32 {
    match parse::parse(text) {
        Ok(node) => {
            sh().control = Control::None;
            sh().nest = 0;
            let st = run_node(&node);
            st
        }
        Err(e) => {
            err(&e);
            2
        }
    }
}

pub fn source_file(path: &str, args: &[String]) -> i32 {
    let data = match liboos::fs::read_file(&abspath(path)) {
        Some(d) => d,
        None => {
            err(&format!("{}: No such file or directory", path));
            return 1;
        }
    };
    let text = String::from_utf8_lossy(&data).into_owned();
    let saved = if args.is_empty() { None } else { Some(core::mem::replace(&mut sh().positional, args.to_vec())) };
    let st = run_text(&text);
    if let Some(p) = saved {
        sh().positional = p;
    }
    st
}

// ─── Builtins ───────────────────────────────────────────────────────────────

fn out(s: &str) {
    wr(sh().io.out, s);
}

pub fn is_builtin(name: &str) -> bool {
    INPROC.contains(&name) || PURE.contains(&name)
}

fn run_builtin(name: &str, args: &[String]) -> Option<i32> {
    Some(match name {
        ":" | "true" => 0,
        "false" => 1,
        "echo" => {
            let mut nl = true;
            let mut esc = false;
            let mut i = 0;
            while i < args.len() && args[i].starts_with('-') && args[i].len() > 1 && args[i][1..].bytes().all(|c| c == b'n' || c == b'e') {
                if args[i].contains('n') {
                    nl = false;
                }
                if args[i].contains('e') {
                    esc = true;
                }
                i += 1;
            }
            let mut s = args[i..].join(" ");
            if esc {
                s = s.replace("\\n", "\n").replace("\\t", "\t").replace("\\033", "\x1b").replace("\\e", "\x1b").replace("\\\\", "\\");
            }
            if nl {
                s.push('\n');
            }
            out(&s);
            0
        }
        "pwd" => {
            out(&format!("{}\n", crate::working_dir()));
            0
        }
        "cd" => {
            let target = match args.first().map(|s| s.as_str()) {
                None => var_get("HOME").unwrap_or_else(|| String::from("/")),
                Some("-") => var_get("OLDPWD").unwrap_or_else(|| String::from("/")),
                Some(p) => String::from(p),
            };
            let abs = abspath(&target);
            match liboos::fs::stat(&abs) {
                Some(s) if s.is_dir => {
                    let old = crate::working_dir();
                    match liboos::process::set_current_dir(&abs) {
                        Ok(()) | Err(liboos::sys::err::INVALID_SYSCALL) => {}
                        Err(_) => {
                            err(&format!("cd: {}: Cannot change directory", target));
                            return Some(1);
                        }
                    }
                    var_set("OLDPWD", &old);
                    var_set("PWD", &abs);
                    sh().exported.insert(String::from("PWD"));
                    if args.first().map(|s| s.as_str()) == Some("-") {
                        out(&format!("{}\n", abs));
                    }
                    0
                }
                Some(_) => {
                    err(&format!("cd: {}: Not a directory", target));
                    1
                }
                None => {
                    err(&format!("cd: {}: No such file or directory", target));
                    1
                }
            }
        }
        "export" => {
            if args.is_empty() {
                let names: Vec<String> = sh().exported.iter().cloned().collect();
                for n in names {
                    out(&format!("export {}={}\n", n, var_get(&n).unwrap_or_default()));
                }
            }
            for a in args {
                match is_assign(a) {
                    Some((n, v)) => {
                        let val = expand_string(v).unwrap_or_default();
                        var_set(n, &val);
                        sh().exported.insert(String::from(n));
                    }
                    None => {
                        sh().exported.insert(a.clone());
                    }
                }
            }
            0
        }
        "unset" => {
            for a in args {
                sh().vars.remove(a);
                sh().exported.remove(a);
                sh().functions.remove(a);
            }
            0
        }
        "set" => {
            if args.is_empty() {
                let list: Vec<String> = sh().vars.iter().map(|(k, v)| format!("{}={}\n", k, v)).collect();
                for l in list {
                    out(&l);
                }
            } else if let Some(p) = args.iter().position(|a| a == "--") {
                sh().positional = args[p + 1..].to_vec();
            }
            0
        }
        "shift" => {
            let n = args.first().and_then(|s| s.parse::<usize>().ok()).unwrap_or(1);
            let s = sh();
            if n > s.positional.len() {
                1
            } else {
                s.positional.drain(..n);
                0
            }
        }
        "passwd" | "useradd" | "userdel" => crate::account::command(name, args),
        "su" => match args {
            [user] if !user.starts_with('-') => run_text(&alloc::format!("/bin/sh --login '{}'", user.replace('\'', ""))),
            _ => { err("usage: su <user>"); 2 }
        },
        "lock" => { liboos::account::lock(); 0 }
        "exit" | "logout" => {
            let c = args.first().and_then(|s| s.parse::<i32>().ok()).unwrap_or(sh().last_exit);
            sh().control = Control::Exit(c);
            c
        }
        "return" => {
            let c = args.first().and_then(|s| s.parse::<i32>().ok()).unwrap_or(sh().last_exit);
            if sh().func_depth > 0 {
                sh().control = Control::Return;
            }
            sh().last_exit = c;
            c
        }
        "break" | "continue" => {
            let n = args.first().and_then(|s| s.parse::<usize>().ok()).unwrap_or(1);
            if sh().loop_depth > 0 {
                sh().control = if name == "break" { Control::Break(n) } else { Control::Continue(n) };
            }
            0
        }
        "local" => {
            for a in args {
                let (n, v) = match is_assign(a) {
                    Some((n, v)) => (String::from(n), Some(expand_string(v).unwrap_or_default())),
                    None => (a.clone(), None),
                };
                let old = var_get(&n);
                if let Some(f) = sh().locals.last_mut() {
                    f.push((n.clone(), old));
                }
                if let Some(v) = v {
                    var_set(&n, &v);
                }
            }
            0
        }
        "let" => {
            let mut st = 1;
            for a in args {
                match crate::plum::arith::eval(a) {
                    Ok(v) => st = (v == 0) as i32,
                    Err(e) => {
                        err(&format!("let: {}", e));
                        return Some(1);
                    }
                }
            }
            st
        }
        "source" | "." => match args.first() {
            Some(f) => source_file(f, &args[1..]),
            None => {
                err("source: filename argument required");
                2
            }
        },
        "eval" => run_text(&args.join(" ")),
        "alias" => {
            if args.is_empty() {
                let l: Vec<String> = sh().aliases.iter().map(|(k, v)| format!("alias {}='{}'\n", k, v)).collect();
                for x in l {
                    out(&x);
                }
            }
            for a in args {
                match a.find('=') {
                    Some(i) => {
                        sh().aliases.insert(String::from(&a[..i]), String::from(&a[i + 1..]));
                    }
                    None => match sh().aliases.get(a) {
                        Some(v) => out(&format!("alias {}='{}'\n", a, v)),
                        None => {
                            err(&format!("alias: {}: not found", a));
                        }
                    },
                }
            }
            0
        }
        "unalias" => {
            for a in args {
                sh().aliases.remove(a);
            }
            0
        }
        "type" | "which" => {
            let mut st = 0;
            for a in args {
                if sh().aliases.contains_key(a) {
                    out(&format!("{} is an alias for {}\n", a, sh().aliases[a]));
                } else if sh().functions.contains_key(a) {
                    out(&format!("{} is a function\n", a));
                } else if is_builtin(a) && name == "type" {
                    out(&format!("{} is a shell builtin\n", a));
                } else if let Some(p) = find_exec(a) {
                    if name == "type" {
                        out(&format!("{} is {}\n", a, p));
                    } else {
                        out(&format!("{}\n", p));
                    }
                } else {
                    if name == "type" {
                        err(&format!("type: {}: not found", a));
                    }
                    st = 1;
                }
            }
            st
        }
        "command" => {
            if args.is_empty() {
                0
            } else {
                match spawn_external(args, &[], sh().io) {
                    Ok(pid) => wait_fg(&[pid]),
                    Err(s) => s,
                }
            }
        }
        "exec" => {
            if args.is_empty() {
                0
            } else {
                let st = match spawn_external(args, &[], sh().io) {
                    Ok(pid) => wait_fg(&[pid]),
                    Err(s) => s,
                };
                sh().control = Control::Exit(st);
                st
            }
        }
        "history" => {
            let h: Vec<String> = sh().history.iter().enumerate().map(|(i, l)| format!("{:5}  {}\n", i + 1, l)).collect();
            for l in h {
                out(&l);
            }
            0
        }
        "jobs" => {
            let n = sh().jobs.len();
            for i in 0..n {
                out(&format!("[{}] Running {}\n", i + 1, sh().jobs[i].pids[0]));
            }
            0
        }
        "wait" => {
            let mut st = 0;
            if args.is_empty() {
                let jobs: Vec<Job> = core::mem::take(&mut sh().jobs);
                for j in jobs {
                    st = wait_fg(&j.pids);
                }
            } else {
                for a in args {
                    if let Ok(p) = a.parse::<u32>() {
                        st = wait_fg(&[p]);
                        sh().jobs.retain(|j| !j.pids.contains(&p));
                    }
                }
            }
            st
        }
        "fg" | "bg" => {
            err("job control is not available");
            1
        }
        "kill" => {
            let mut sig = 9u32;
            let mut st = 0;
            for a in args {
                if let Some(s) = a.strip_prefix('-') {
                    sig = match s {
                        "KILL" | "9" => 9,
                        "TERM" | "15" => 15,
                        "INT" | "2" => 9,
                        _ => s.parse().unwrap_or(9),
                    };
                } else if let Ok(p) = a.parse::<u32>() {
                    if liboos::sys::proc_signal(p, sig) != 0 {
                        err(&format!("kill: ({}) - no such process or not allowed", p));
                        st = 1;
                    }
                }
            }
            st
        }
        "read" => builtin_read(args),
        "test" | "[" => {
            let mut a: Vec<String> = args.to_vec();
            if name == "[" {
                if a.last().map(|s| s.as_str()) == Some("]") {
                    a.pop();
                } else {
                    err("[: missing ]");
                    return Some(2);
                }
            }
            match test_eval(&a) {
                Ok(true) => 0,
                Ok(false) => 1,
                Err(e) => {
                    err(&format!("test: {}", e));
                    2
                }
            }
        }
        "clear" => {
            out("\x1b[2J\x1b[H");
            0
        }
        "help" => crate::help::run(args, out, err),
        _ => return None,
    })
}

fn builtin_read(args: &[String]) -> i32 {
    let mut names: Vec<&str> = args.iter().filter(|a| !a.starts_with('-')).map(|s| s.as_str()).collect();
    if names.is_empty() {
        names.push("REPLY");
    }
    let fd = sh().io.inp as u64;
    let mut line: Vec<u8> = Vec::new();
    let mut got = false;
    let mut b = [0u8; 1];
    loop {
        let n = liboos::read(fd, &mut b);
        if n <= 0 {
            break;
        }
        got = true;
        if b[0] == b'\n' {
            break;
        }
        line.push(b[0]);
    }
    let text = String::from_utf8_lossy(&line).into_owned();
    let mut rest = text.trim_start();
    for (i, n) in names.iter().enumerate() {
        if i + 1 == names.len() {
            var_set(n, rest.trim_end());
        } else {
            match rest.find(char::is_whitespace) {
                Some(p) => {
                    var_set(n, &rest[..p]);
                    rest = rest[p..].trim_start();
                }
                None => {
                    var_set(n, rest);
                    rest = "";
                }
            }
        }
    }
    if got { 0 } else { 1 }
}

// ─── test ───────────────────────────────────────────────────────────────────

fn test_eval(a: &[String]) -> Result<bool, String> {
    let mut a: Vec<&str> = a.iter().map(|s| s.as_str()).collect();
    if a.first() == Some(&"[[") {
        a.remove(0);
    }
    if a.last() == Some(&"]]") {
        a.pop();
    }
    let mut p = 0;
    let r = t_or(&a, &mut p)?;
    if p != a.len() {
        return Err(String::from("syntax error"));
    }
    Ok(r)
}

fn t_or(a: &[&str], p: &mut usize) -> Result<bool, String> {
    let mut r = t_and(a, p)?;
    while *p < a.len() && (a[*p] == "-o" || a[*p] == "||") {
        *p += 1;
        let x = t_and(a, p)?;
        r = r || x;
    }
    Ok(r)
}

fn t_and(a: &[&str], p: &mut usize) -> Result<bool, String> {
    let mut r = t_not(a, p)?;
    while *p < a.len() && (a[*p] == "-a" || a[*p] == "&&") {
        *p += 1;
        let x = t_not(a, p)?;
        r = r && x;
    }
    Ok(r)
}

fn t_not(a: &[&str], p: &mut usize) -> Result<bool, String> {
    if *p < a.len() && a[*p] == "!" {
        *p += 1;
        return Ok(!t_not(a, p)?);
    }
    t_prim(a, p)
}

fn t_prim(a: &[&str], p: &mut usize) -> Result<bool, String> {
    if *p >= a.len() {
        return Ok(false);
    }
    if a[*p] == "(" {
        *p += 1;
        let r = t_or(a, p)?;
        if *p < a.len() && a[*p] == ")" {
            *p += 1;
        }
        return Ok(r);
    }
    // binary operators
    if *p + 2 < a.len() {
        let op = a[*p + 1];
        if matches!(op, "=" | "==" | "!=" | "-eq" | "-ne" | "-lt" | "-le" | "-gt" | "-ge") {
            let (l, r) = (a[*p], a[*p + 2]);
            *p += 3;
            return Ok(match op {
                "=" | "==" => {
                    if r.contains('*') || r.contains('?') { glob_match(r, l) } else { l == r }
                }
                "!=" => l != r,
                _ => {
                    let x: i64 = l.trim().parse().map_err(|_| format!("{}: integer expression expected", l))?;
                    let y: i64 = r.trim().parse().map_err(|_| format!("{}: integer expression expected", r))?;
                    match op {
                        "-eq" => x == y,
                        "-ne" => x != y,
                        "-lt" => x < y,
                        "-le" => x <= y,
                        "-gt" => x > y,
                        _ => x >= y,
                    }
                }
            });
        }
    }
    // unary operators
    if *p + 1 < a.len() && a[*p].starts_with('-') && a[*p].len() == 2 {
        let op = a[*p].as_bytes()[1];
        let arg = a[*p + 1];
        if matches!(op, b'e' | b'f' | b'd' | b'r' | b'w' | b'x' | b's' | b'n' | b'z' | b'L') {
            *p += 2;
            let st = || liboos::fs::stat(&abspath(arg));
            return Ok(match op {
                b'n' => !arg.is_empty(),
                b'z' => arg.is_empty(),
                b'e' | b'r' | b'w' | b'x' | b'L' => st().is_some(),
                b'f' => st().map_or(false, |s| !s.is_dir),
                b'd' => st().map_or(false, |s| s.is_dir),
                _ => st().map_or(false, |s| s.size > 0),
            });
        }
    }
    let s = a[*p];
    *p += 1;
    Ok(!s.is_empty())
}
