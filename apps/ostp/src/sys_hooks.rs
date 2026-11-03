// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! OOS platform hooks for ostp-core.

use ostp_core::sys::Hooks;

fn monotonic_ns() -> u64 {
    // 100 Hz ticks on AETERNA = 10 ms per tick = 10_000_000 ns per tick
    liboos::uptime_ticks().saturating_mul(10_000_000)
}

fn unix_secs() -> u64 {
    // Wall-clock time or uptime seconds
    liboos::uptime_ticks() / 100
}

fn fill_random(buf: &mut [u8]) {
    // Use kernel entropy syscall / RDRAND
    if liboos::ostp::random(buf).is_err() {
        // Fallback: simple xorshift from TSC and uptime if entropy syscall fails
        let mut seed = liboos::uptime_ticks() ^ 0x9E3779B97F4A7C15;
        for b in buf.iter_mut() {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            *b = (seed & 0xFF) as u8;
        }
    }
}

pub fn init() {
    ostp_core::sys::install(Hooks {
        monotonic_ns,
        unix_secs,
        fill_random,
    });
}
