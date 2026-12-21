// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! 411: account(op, req, req_len, out, out_cap). Users and passwords for the programs that are a
//! session: the shells and the desktop. The work is in plum/account.rs.
//!
//! `req` holds the fields of the request, separated by NUL bytes. The answer is text in `out`:
//! the data of operations 0 and 1, otherwise the reason why it was refused. The result is the
//! length of the text, or a negative error (PermissionDenied: refused, read the reason; the text
//! then ends with a NUL byte).
//!
//! | op | request | does |
//! |---|---|---|
//! | 0 | | who is logged in: name, `admin` or `user`, `password` or `open`, `locked` or `free`, one per line; empty: nobody |
//! | 1 | | all users, one per line: name, `admin` or `user` |
//! | 2 | name, password | the caller becomes the session of this user |
//! | 3 | password | is it the password of the user of this session? Also unlocks |
//! | 4 | name, own password, new password | set a password (the own one needs the old password) |
//! | 5 | name, `admin` or `user`, own password (unused), password | add a user |
//! | 6 | name, own password (unused) | remove a user |
//!
//! Operations 4 to 6 on somebody else ask for an administrator in the system dialog
//! (core/rights.rs, `elevate`); the call waits for the answer.
//! | 7 | | lock: a shell that gets the console asks for the password |
//! | 8 | | log in without a password where the settings allow it |
//! | 9 | | return the current user's name in an ordinary session, also for restricted programs |
//! | 10 | password bytes; empty for availability | SSH daemon: verify its own account without changing the session |

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::core::rights;
use crate::mm::usercopy;
use crate::userspace::plum::account as acc;

use super::SyscallError as E;

pub fn account(op: u64, req: u64, req_len: u64, out: u64, out_cap: u64) -> i64 {
    if op == 10 {
        let Some(user) = rights::ssh_password_user() else { return E::PermissionDenied as i64; };
        const MAX_PASSWORD: u64 = 256;
        if req_len > MAX_PASSWORD || out_cap != 0 { return E::InvalidArgument as i64; }
        if req_len == 0 {
            return if acc::has_password(&user.name) { 0 } else { E::PermissionDenied as i64 };
        }
        let mut bytes = [0u8; MAX_PASSWORD as usize];
        let input = &mut bytes[..req_len as usize];
        let result = match usercopy::copy_from_user(input, req) {
            Err(error) => E::from(error) as i64,
            Ok(()) => match core::str::from_utf8(input) {
                Ok(password) if !input.contains(&0) && acc::check(&user.name, password) => 0,
                _ => E::PermissionDenied as i64,
            },
        };
        // Clear even if copying failed after writing part of the buffer.
        for byte in &mut bytes { unsafe { core::ptr::write_volatile(byte, 0); } }
        return result;
    }
    if op == 9 {
        let Some(user) = rights::user().filter(|_| !rights::changes_system()) else {
            return E::PermissionDenied as i64;
        };
        if req_len != 0 || out_cap < user.name.len() as u64 {
            return E::InvalidArgument as i64;
        }
        return match usercopy::copy_to_user(out, user.name.as_bytes()) {
            Ok(()) => user.name.len() as i64,
            Err(e) => E::from(e) as i64,
        };
    }
    if !rights::full() { return E::PermissionDenied as i64; }
    if !usercopy::range_ok(out, out_cap as usize) { return E::BadAddress as i64; }
    let req = if req_len == 0 { Vec::new() } else {
        match usercopy::read_user_bytes(req, req_len as usize, 1024) {
            Ok(r) => r,
            Err(e) => return E::from(e) as i64,
        }
    };
    let Ok(text) = core::str::from_utf8(&req) else { return E::InvalidArgument as i64 };
    let f: Vec<&str> = text.split('\0').collect();

    let done = |r: bool, why: &str| if r { Ok(String::new()) } else { Err(String::from(why)) };
    let class = |a: bool| if a { "admin" } else { "user" };
    let answer = match (op, f.as_slice()) {
        (0, _) => Ok(rights::user().map_or(String::new(), |u| {
            let open = acc::has_no_password(&u.name);
            format!("{}\n{}\n{}\n{}\n", u.name, class(u.admin), if open { "open" } else { "password" }, if acc::locked() { "locked" } else { "free" })
        })),
        (1, _) => Ok(acc::users().iter().map(|a| format!("{} {}\n", a.name, class(a.admin))).collect()),
        (2, [name, password]) => done(acc::login(name, password), "Wrong name or password"),
        (3, [password]) => {
            let ok = acc::check(&acc::current_user(), password);
            if ok { acc::set_locked(false); }
            done(ok, "Wrong password")
        }
        (4, [name, own, new]) => rights::command_scope(|| acc::set_password(name, own, new)).map(|_| String::new()).map_err(String::from),
        (5, [name, class, own, new]) => rights::command_scope(|| acc::add(name, *class == "admin", own, new)).map(|_| String::new()).map_err(String::from),
        (6, [name, own]) => rights::command_scope(|| acc::delete(name, own)).map(|_| String::new()).map_err(String::from),
        (7, _) => { acc::set_locked(true); Ok(String::new()) }
        (8, _) => done(acc::login_automatic(), "A login is needed"),
        _ => return E::InvalidArgument as i64,
    };
    let (mut text, ok) = match answer { Ok(t) => (t, true), Err(t) => (t, false) };
    if !ok { text.push('\0'); }
    let n = text.len().min(out_cap as usize);
    if n > 0 {
        if let Err(e) = usercopy::copy_to_user(out, &text.as_bytes()[..n]) { return E::from(e) as i64; }
    }
    if ok { n as i64 } else { E::PermissionDenied as i64 }
}
