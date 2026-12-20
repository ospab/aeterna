// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Users and passwords (syscall 411, docs/en/accounts.md). Only for programs with the rights of
//! the session: shells, the desktop. A wrong password costs a second.
use alloc::string::String;
use alloc::vec::Vec;

use crate::sys::{self, nr};

/// Who is logged in here.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Me {
    pub name: String,
    pub admin: bool,
    pub has_password: bool,
    /// The screen was locked and nobody has given the password since.
    pub locked: bool,
}

impl Me {
    pub fn home(&self) -> String { alloc::format!("/home/{}", self.name) }
}

/// Text of the answer, or the reason of the refusal.
fn call(op: u64, fields: &[&str]) -> Result<String, String> {
    let req = fields.join("\0");
    let mut buf = alloc::vec![0u8; 8192];
    let n = unsafe {
        sys::syscall5(nr::ACCOUNT, op, req.as_ptr() as u64, req.len() as u64, buf.as_mut_ptr() as u64, buf.len() as u64)
    };
    let end = if n >= 0 { n as usize } else { buf.iter().position(|&b| b == 0).unwrap_or(0) };
    let text = String::from_utf8_lossy(&buf[..end]).into_owned();
    if n >= 0 { Ok(text) } else if text.is_empty() { Err(alloc::format!("not allowed (error {})", n)) } else { Err(text) }
}

/// The user of this process. None: nobody has logged in, or the program may not know.
pub fn me() -> Option<Me> {
    let text = call(0, &[]).ok()?;
    let l: Vec<&str> = text.lines().collect();
    match l.as_slice() {
        [name, class, password, lock] => Some(Me {
            name: (*name).into(), admin: *class == "admin", has_password: *password == "password", locked: *lock == "locked",
        }),
        _ => None,
    }
}

/// All users: (name, administrator).
pub fn users() -> Vec<(String, bool)> {
    call(1, &[]).unwrap_or_default().lines().filter_map(|l| l.split_once(' ')).map(|(n, c)| (n.into(), c == "admin")).collect()
}

/// This process becomes the session of the user. What it starts from now on belongs to them.
pub fn login(name: &str, password: &str) -> Result<(), String> { call(2, &[name, password]).map(drop) }

/// Log in without a password where the settings allow it (the live system, autologin).
pub fn login_automatic() -> bool { call(8, &[]).is_ok() }

/// Check the password of the user of this session and end the lock.
pub fn unlock(password: &str) -> Result<(), String> { call(3, &[password]).map(drop) }

/// From now on a shell that gets this console back asks for the password.
pub fn lock() { let _ = call(7, &[]); }

pub fn set_password(name: &str, own: &str, new: &str) -> Result<(), String> { call(4, &[name, own, new]).map(drop) }

pub fn add(name: &str, admin: bool, own: &str, password: &str) -> Result<(), String> {
    call(5, &[name, if admin { "admin" } else { "user" }, own, password]).map(drop)
}

/// Remove the account; the home directory stays.
pub fn remove(name: &str, own: &str) -> Result<(), String> { call(6, &[name, own]).map(drop) }
