/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab

Calls for the C library (libc/, docs/en/dev/c-programs.md). Range 380..=399.

  380 set_fs_base(addr)   thread pointer of the calling process (IA32_FS_BASE), kept per task
  381 clock_real_ns()     wall clock, nanoseconds since 1970-01-01 UTC (0 when the clock is not set)
  382 futex_wait(addr, expected, timeout_ms)
  383 futex_wake(addr, max_tasks)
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

fn validate_futex(addr: u64, value: u64) -> Result<u32, super::SyscallError> {
    use super::SyscallError;
    if addr & 3 != 0 {
        return Err(SyscallError::InvalidArgument);
    }
    if addr == 0 || !crate::mm::usercopy::range_ok(addr, 4) {
        return Err(SyscallError::BadAddress);
    }
    u32::try_from(value).map_err(|_| SyscallError::InvalidArgument)
}

pub fn futex_wait(addr: u64, expected: u64, timeout_ms: u64) -> i64 {
    match validate_futex(addr, expected)
        .and_then(|expected| crate::core::scheduler::futex_wait(addr, expected, timeout_ms))
    {
        Ok(()) => 0,
        Err(error) => error as i64,
    }
}

pub fn futex_wake(addr: u64, limit: u64) -> i64 {
    match validate_futex(addr, limit) {
        Ok(limit) => crate::core::scheduler::futex_wake(addr, limit) as i64,
        Err(error) => error as i64,
    }
}

pub fn thread_create(entry: u64, top: u64, arg: u64, fs_base: u64) -> i64 {
    use super::SyscallError as E;
    use crate::mm::usercopy::range_ok;
    if top & 15 != 0 {
        return E::InvalidArgument as i64;
    }
    if entry == 0 || !range_ok(entry, 1) || top < 136 || !range_ok(top - 136, 136)
        || !range_ok(fs_base, 1)
    {
        return E::BadAddress as i64;
    }
    match crate::core::scheduler::create_user_thread(entry, top - 8, arg, fs_base) {
        Ok(tid) => tid as i64,
        Err(e) => e as i64,
    }
}

pub fn thread_exit(result: u64) -> ! {
    crate::core::scheduler::exit_user_thread(result);
    loop {
        // The timer leaves this dead task's kernel stack on its next pass.
        unsafe { core::arch::asm!("sti; hlt", options(nostack)) };
    }
}

pub fn thread_join(tid: u64, result: u64) -> i64 {
    let Ok(tid) = u32::try_from(tid) else { return super::SyscallError::InvalidArgument as i64 };
    match crate::core::scheduler::join_user_thread(tid, result) {
        Ok(()) => 0,
        Err(e) => e as i64,
    }
}
