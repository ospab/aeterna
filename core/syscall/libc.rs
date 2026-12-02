/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab

Calls for the C library (libc/, docs/en/dev/c-programs.md). Range 380..=399.

  380 set_fs_base(addr)   thread pointer of the calling process (IA32_FS_BASE), kept per task
  381 clock_real_ns()     wall clock, nanoseconds since 1970-01-01 UTC (0 when the clock is not set)
*/

/// 380: set the FS base of the calling task. The value is restored on every switch to the task.
/// Returns 0, or -3 when `addr` is not a canonical user address.
pub fn set_fs_base(addr: u64) -> i64 {
    if addr >= 0x0000_8000_0000_0000 {
        return -3;
    }
    crate::core::scheduler::set_current_fs_base(addr);
    0
}

/// 381: Unix time in nanoseconds. Needs no capability.
pub fn clock_real_ns() -> i64 {
    let ns = crate::time::now();
    let secs = crate::time::to_unix_secs(ns);
    let frac = ns.rem_euclid(1_000_000_000);
    secs.saturating_mul(1_000_000_000).saturating_add(frac)
}
