// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Whose desktop this is (docs/en/accounts.md): the home directory and the environment of the
//! programs it starts.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use liboos::account::{self, Me};

static mut ME: Option<Me> = None;

/// Ask the system who is logged in. False: nobody.
pub fn load() -> bool {
    unsafe { ME = account::me(); }
    me().is_some()
}

pub fn me() -> Option<&'static Me> { unsafe { (*core::ptr::addr_of!(ME)).as_ref() } }

pub fn home() -> String { me().map_or("/home".into(), Me::home) }

/// The environment of a program. It starts in the home directory.
pub fn env() -> Vec<String> {
    let mut e: Vec<String> = ["TERM=ospab", "PATH=/bin:/usr/bin:/usr/lib/sh/bin:/sbin"].map(String::from).into();
    match me() {
        Some(m) => e.extend([format!("USER={}", m.name), format!("LOGNAME={}", m.name), format!("HOME={}", m.home()), format!("PWD={}", m.home())]),
        None => e.push("PWD=/".into()),
    }
    e
}
