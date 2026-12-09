// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! The parser and the arithmetic of the kernel's plum shell, used unchanged, with the few
//! functions they expect from their parent module.

#[path = "../../../src/userspace/plum/arith.rs"]
pub mod arith;
// Not all of it is used here. The warning about that makes the Linux build of the compiler panic.
#[allow(dead_code)]
#[path = "../../../src/userspace/plum/parse.rs"]
pub mod parse;

pub fn getenv(name: &str) -> Option<&'static str> {
    crate::sh().vars.get(name).map(|s| unsafe { &*(s.as_str() as *const str) })
}

pub fn setenv(name: &str, value: &str) {
    crate::var_set(name, value);
}

pub mod io {
    pub fn fmt_i64(v: i64) -> alloc::string::String {
        alloc::format!("{}", v)
    }
}
