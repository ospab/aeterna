// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Questions of programs to the user (syscall 410, docs/en/rights.md). For shells: a program
//! waits inside a system call until the answer is there.
use alloc::string::String;

use crate::sys::{self, nr};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    No = 0,
    Once = 1,
    Always = 2,
}

pub struct Question {
    pub id: u32,
    pub program: String,
    /// "use the network", "read /home/anna/key": completes "... wants to".
    pub what: String,
    /// A change of the system: None for an ordinary question.
    pub system: Option<Approval>,
}

/// How a change of the system is approved (docs/en/accounts.md, "Changes of the system").
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Approval {
    /// Name and password of an administrator ([`approve`]); the user of the session that asks.
    Password(String),
    /// Yes or no ([`answer`]): the live system.
    Confirm,
}

/// Who takes questions.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Taker {
    /// The questions of the programs the caller started.
    Shell = 1,
    /// What no shell has taken for a moment; changes of the system while it owns the screen.
    Desktop = 0,
    /// Only changes of the system, while the caller owns the screen (the console server).
    Console = 2,
}

/// Take the next question. Whoever takes it must answer it. None: there is none, or this
/// program does not have the rights of the session.
pub fn take(taker: Taker) -> Option<Question> {
    let mut buf = [0u8; 768];
    let id = unsafe { sys::syscall4(nr::RIGHTS, 0, buf.as_mut_ptr() as u64, buf.len() as u64, taker as u64) };
    if id <= 0 { return None; }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let text = String::from_utf8_lossy(&buf[..end]).into_owned();
    let mut lines = text.splitn(3, '\n');
    let program = lines.next().unwrap_or("");
    let what = lines.next().unwrap_or("do something unknown");
    let system = match lines.next() {
        Some("confirm") => Some(Approval::Confirm),
        Some(l) => Some(Approval::Password(l.strip_prefix("password").unwrap_or("").trim().into())),
        None => None,
    };
    Some(Question { id: id as u32, program: program.into(), what: what.into(), system })
}

pub fn answer(id: u32, a: Answer) { unsafe { sys::syscall3(nr::RIGHTS, 1, id as u64, a as u64) }; }

/// Approve a change of the system with the name and the password of an administrator. Err: wrong
/// name or password; the question stays open for another try.
pub fn approve(id: u32, name: &str, password: &str) -> Result<(), ()> {
    let mut req = alloc::vec::Vec::with_capacity(name.len() + password.len() + 1);
    req.extend_from_slice(name.as_bytes());
    req.push(0);
    req.extend_from_slice(password.as_bytes());
    let r = unsafe { sys::syscall4(nr::RIGHTS, 3, id as u64, req.as_ptr() as u64, req.len() as u64) };
    if r == 0 { Ok(()) } else { Err(()) }
}

/// Does the program still wait for the answer?
pub fn is_open(id: u32) -> bool { unsafe { sys::syscall3(nr::RIGHTS, 2, id as u64, 0) == 1 } }
