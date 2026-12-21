// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Login, `su`, `passwd`, `useradd`, `userdel`, `lock` (liboos::account).

use alloc::format;
use alloc::string::String;

use liboos::account as acc;
use liboos::tty;

use crate::{var_set, wr};

/// A line typed at the terminal; a password shows `*`. None: Ctrl+C, Escape or no terminal.
fn line(question: &str, secret: bool) -> Option<String> {
    if !tty::isatty(0) {
        wr(2, "sh: a password is typed at a terminal\n");
        return None;
    }
    wr(1, question);
    let mode = tty::mode(0).max(0) as u32;
    tty::set_mode(0, tty::MODE_RAW | tty::MODE_NOECHO);
    let mut s = String::new();
    let done = loop {
        let mut b = [0u8; 1];
        if liboos::read(0, &mut b) <= 0 { break false; }
        match b[0] {
            b'\n' | b'\r' => break true,
            3 | 0x1B => break false,
            8 | 0x7F => if s.pop().is_some() { wr(1, "\x08 \x08"); },
            0x20..=0x7E if s.len() < 64 => {
                s.push(b[0] as char);
                wr(1, if secret { "*" } else { &s[s.len() - 1..] });
            }
            _ => {}
        }
    };
    tty::set_mode(0, mode);
    wr(1, "\n");
    done.then_some(s)
}

/// The variables of the user who is logged in.
pub fn set_vars(go_home: bool) {
    let Some(me) = acc::me() else { return };
    let home = me.home();
    var_set("USER", &me.name);
    var_set("LOGNAME", &me.name);
    var_set("HOME", &home);
    if go_home {
        let target = if liboos::fs::stat(&home).is_some_and(|s| s.is_dir) { &home } else { "/" };
        match liboos::process::set_current_dir(target) {
            Ok(()) | Err(liboos::sys::err::INVALID_SYSCALL) => var_set("PWD", target),
            Err(_) => var_set("PWD", &crate::working_dir()),
        }
    }
}

/// `sh --login [name]`: become a user before the shell starts. With a name (`su`) there is one
/// try. Without one the settings may log in without a question, unless `name` is `-` (somebody
/// has just logged out). False: no login, the shell ends.
pub fn login(name: Option<&str>) -> bool {
    match name {
        Some(n) if n != "-" => {
            let Some(p) = line(&format!("Password of {}: ", n), true) else { return false };
            if let Err(e) = acc::login(n, &p) {
                wr(2, &format!("su: {}\n", e));
                return false;
            }
        }
        _ => {
            let ask = name.is_some() && !acc::users().is_empty();
            if ask || !acc::login_automatic() {
                loop {
                    let Some(n) = line("\nlogin: ", false).filter(|n| !n.is_empty()) else { continue };
                    let Some(p) = line("password: ", true) else { continue };
                    match acc::login(&n, &p) {
                        Ok(()) => break,
                        Err(e) => wr(2, &format!("{}\n", e)),
                    }
                }
            }
        }
    }
    set_vars(true);
    true
}

/// The desktop was ended by force while its screen was locked, or `lock` was called: the
/// password, again and again.
pub fn unlock() {
    while let Some(me) = acc::me().filter(|m| m.locked) {
        let Some(p) = line(&format!("\nThis session is locked. Password of {}: ", me.name), true) else { continue };
        if let Err(e) = acc::unlock(&p) { wr(2, &format!("{}\n", e)); }
    }
}

/// `passwd`, `useradd`, `userdel`.
pub fn command(name: &str, args: &[String]) -> i32 {
    let admin = args.iter().any(|a| a == "-a");
    let rest: alloc::vec::Vec<&str> = args.iter().map(|a| a.as_str()).filter(|a| *a != "-a").collect();
    let Some(me) = acc::me() else {
        wr(2, &format!("{}: nobody is logged in here\n", name));
        return 1;
    };
    let who = match (name, rest.as_slice()) {
        ("passwd", []) => me.name.as_str(),
        (_, [n]) if !n.starts_with('-') => *n,
        _ => {
            wr(2, "usage: passwd [user]  |  useradd [-a] <user>   (-a: an administrator)  |  userdel <user>\n");
            return 2;
        }
    };
    // One's own password needs the old one. Anything else asks for an administrator in the
    // system dialog while the call waits.
    let own = if name == "passwd" && who == me.name && me.has_password {
        let Some(p) = line(&format!("Your password ({}): ", me.name), true) else { return 130 };
        p
    } else { String::new() };
    let mut new = String::new();
    if name != "userdel" {
        let Some(p) = line(&format!("New password for {} (empty: none): ", who), true) else { return 130 };
        let Some(again) = line("Again: ", true) else { return 130 };
        if p != again {
            wr(2, "The passwords differ. Nothing was changed.\n");
            return 1;
        }
        new = p;
    }
    let (r, done) = match name {
        "passwd" => (acc::set_password(who, &own, &new), "The password was changed."),
        "useradd" => (acc::add(who, admin, &own, &new), "The user was added."),
        _ => (acc::remove(who, &own), "The user was removed. The home directory stays."),
    };
    match r {
        Ok(()) => { wr(1, &format!("{}\n", done)); 0 }
        Err(e) => { wr(2, &format!("{}: {}\n", name, e)); 1 }
    }
}
