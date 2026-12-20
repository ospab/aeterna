// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Superprograms: programs that are the session, not something that runs in it.
//!
//! An ordinary program ends on Ctrl+C. For the desktop that is wrong: Ctrl+C means copy there,
//! or it is meant for a program in one of its windows. A superprogram gets the key like any
//! other and nothing but itself (or the `kill` command) ends it.
//!
//! - A program asks for it with the syscall `superprogram` (301); it needs the Framebuf or the
//!   System capability.
//! - There is one at a time. The place is free again when the program ends.
//! - Its children are ordinary programs: Ctrl+C ends a game that the desktop started, and the
//!   desktop comes back.
//! - Ctrl+Alt+Backspace ends it by force, so a superprogram that hangs does not take the
//!   computer with it.

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::core::scheduler;

static PID: AtomicU32 = AtomicU32::new(0);
static FORCE_END: AtomicBool = AtomicBool::new(false);

/// The running superprogram, or 0.
pub fn pid() -> u32 { PID.load(Ordering::Relaxed) }

pub fn is(pid: u32) -> bool { pid != 0 && self::pid() == pid }

/// Make `pid` the superprogram. False if another one is alive.
pub fn enter(pid: u32) -> bool {
    let old = self::pid();
    if old != 0 && old != pid && scheduler::task_alive(old) { return false; }
    if PID.compare_exchange(old, pid, Ordering::AcqRel, Ordering::Relaxed).is_err() { return false; }
    FORCE_END.store(false, Ordering::Relaxed);
    true
}

/// `pid` is an ordinary program again (or gone).
pub fn leave(pid: u32) { let _ = PID.compare_exchange(pid, 0, Ordering::AcqRel, Ordering::Relaxed); }

/// Ctrl+Alt+Backspace was pressed. Called in interrupt context.
pub fn force_end() { if pid() != 0 { FORCE_END.store(true, Ordering::Relaxed); } }

/// Must `pid` end now? True once per Ctrl+Alt+Backspace.
pub fn take_force_end(pid: u32) -> bool { is(pid) && FORCE_END.swap(false, Ordering::Relaxed) }
