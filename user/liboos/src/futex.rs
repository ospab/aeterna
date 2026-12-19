// SPDX-License-Identifier: AGPL-3.0-only
//! Native waits on aligned atomic words in the current address space.

use core::sync::atomic::AtomicU32;
use crate::sys::{self, nr};

/// Wait for a wake if `word` initially equals `expected`. Recheck the
/// condition after waking.
/// Returns 0 when signaled, or a negative kernel error (including WOULD_BLOCK
/// for a mismatch and TIMEOUT for expiration). `u64::MAX` waits indefinitely;
/// zero requests an immediate timeout.
pub fn wait(word: &AtomicU32, expected: u32, timeout_ms: u64) -> i64 {
    // SAFETY: the atomic reference keeps an aligned, valid word alive during the call.
    unsafe { sys::syscall3(nr::FUTEX_WAIT, word as *const AtomicU32 as u64, expected as u64, timeout_ms) }
}

/// Wake up to `max_count` waiters on this word in the current address space.
/// Returns the number awakened or a negative kernel error.
pub fn wake(word: &AtomicU32, max_count: u32) -> i64 {
    // SAFETY: the atomic reference supplies a valid aligned word.
    unsafe { sys::syscall2(nr::FUTEX_WAKE, word as *const AtomicU32 as u64, max_count as u64) }
}
