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
}

/// Take the next question. Whoever takes it must answer it. `shell`: only of programs that the
/// caller started; otherwise what no shell has taken for a moment. None: there is none, or this
/// program does not have the rights of the session.
pub fn take(shell: bool) -> Option<Question> {
    let mut buf = [0u8; 640];
    let id = unsafe { sys::syscall4(nr::RIGHTS, 0, buf.as_mut_ptr() as u64, buf.len() as u64, shell as u64) };
    if id <= 0 { return None; }
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let text = String::from_utf8_lossy(&buf[..end]).into_owned();
    let (program, what) = text.split_once('\n').unwrap_or((&text, "do something unknown"));
    Some(Question { id: id as u32, program: program.into(), what: what.into() })
}

pub fn answer(id: u32, a: Answer) { unsafe { sys::syscall3(nr::RIGHTS, 1, id as u64, a as u64) }; }

/// Does the program still wait for the answer?
pub fn is_open(id: u32) -> bool { unsafe { sys::syscall3(nr::RIGHTS, 2, id as u64, 0) == 1 } }
