/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab
rights — what programs may do (core/rights.rs, docs/en/rights.md)

  rights                          programs that have rights of their own
  rights <program>                what one program may do, and who decided it
  rights allow <program> <right>  allow for good
  rights deny <program> <right>   refuse for good, without a question
  rights forget <program> [right] take back one decision, or all of them
  rights log [program]            what programs used and what was refused
  trace [program]                 the same journal
*/
extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::core::rights;
use crate::userspace::plum::{self, io};

const USAGE: &str = "usage: rights [program]
       rights allow|deny <program> <right>
       rights forget <program> [right]
       rights log [program]
rights: net | net <host> | read <path> | write <path> | files | processes | session
";

fn fail(msg: &str) {
    io::err(&format!("rights: {}\n", msg));
    io::set_status(1);
}

fn key(program: &str) -> String {
    if program.contains('/') { rights::key_of(&rights::clean(&plum::resolve_path(program))) } else { program.into() }
}

/// What a line of a rights file means.
pub fn explain(line: &str) -> String {
    let (word, rest) = line.split_once(' ').map_or((line, ""), |(a, b)| (a, b.trim()));
    match word {
        "net" if rest.is_empty() => "use the network".into(),
        "net" => format!("connect to {}", rest),
        "read" => format!("read {}", rest),
        "write" => format!("read and change {}", rest),
        "files" => "read and change all files except those of the system".into(),
        "processes" => "control other programs".into(),
        "session" => "do everything that you may do".into(),
        "deny" => format!("never {}", explain(rest)),
        _ => format!("{} (unknown, gives nothing)", line),
    }
}

pub fn run(args: &[String]) {
    let a: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
    match a.as_slice() {
        [] => list(),
        ["-h"] | ["--help"] => io::out(USAGE),
        ["log"] => log(None),
        ["log", p] => log(Some(&key(p))),
        ["allow" | "deny", p, words @ ..] if !words.is_empty() => {
            let line = words.join(" ");
            if !rights::valid_line(&line) || line.starts_with("deny") {
                io::err(USAGE);
                io::set_status(2);
                return;
            }
            let k = key(p);
            let ok = if a[0] == "allow" { rights::allow(&k, &line) } else { rights::deny(&k, &line) };
            if !ok { return fail(&format!("cannot write {}/{}", rights::user_dir(), k)); }
            io::out(&format!("{}: {}{}\n", k, if a[0] == "deny" { "never " } else { "may " }, explain(&line)));
        }
        ["forget", p, words @ ..] => {
            let (k, line) = (key(p), words.join(" "));
            let mut lines = rights::user_lines(&k);
            let before = lines.len();
            lines.retain(|l| !line.is_empty() && *l != line && l.strip_prefix("deny ") != Some(line.as_str()));
            if lines.len() == before { return fail(&format!("no such decision for {}", k)); }
            if !rights::set_user_lines(&k, &lines) { return fail(&format!("cannot write {}/{}", rights::user_dir(), k)); }
        }
        [p] if !p.starts_with('-') => show(&key(p)),
        _ => {
            io::err(USAGE);
            io::set_status(2);
        }
    }
}

fn list() {
    let mut names: Vec<String> = Vec::new();
    for dir in [rights::DECLARED_DIR, &rights::user_dir()] {
        for e in crate::fs::readdir(dir).unwrap_or_default() {
            if !names.contains(&e.name) { names.push(e.name); }
        }
    }
    names.sort();
    if names.is_empty() { io::out("No program has rights of its own.\n"); }
    for n in names {
        let mut all = rights::declared_lines(&n);
        all.extend(rights::user_lines(&n));
        io::out_c(&format!("{:<16}", rights::title(&n)), io::FG_HL);
        io::out(&format!(" {}\n", all.join(", ")));
    }
}

fn show(k: &str) {
    let (pkg, user) = (rights::declared_lines(k), rights::user_lines(k));
    io::out_c(&rights::title(k), io::FG_HL);
    io::out(" may\n");
    io::out("  use the files named in its command\n");
    for l in &pkg {
        io::out(&format!("  {}", explain(l)));
        io::out_c("   (package)\n", io::FG_DIM);
    }
    for l in &user {
        io::out(&format!("  {}", explain(l)));
        io::out_c("   (you)\n", io::FG_DIM);
    }
    io::out("  and asks for anything else\n");
}

fn log(only: Option<&str>) {
    let mut any = false;
    for e in rights::journal() {
        if only.map_or(false, |p| p != e.prog) { continue; }
        any = true;
        io::out_c(&format!("[{:>6}s] ", e.at), io::FG_DIM);
        if e.allowed { io::out_c("allowed ", io::FG_OK) } else { io::out_c("refused ", io::FG_ERR) }
        io::out(&format!("{}: {}", rights::title(&e.prog), e.what));
        if e.times > 1 { io::out_c(&format!("  ({} times)", e.times), io::FG_DIM); }
        io::out("\n");
    }
    if !any { io::out("Nothing was used or refused yet.\n"); }
}
