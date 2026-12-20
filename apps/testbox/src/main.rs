// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! testbox — ospab.os test suite and benchmark utilities running in Ring 3.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

liboos::entry!(main);

const DIM: usize = 128;
const DEFAULT_BENCH_ITERS: usize = 2048;
const SCALE_STRIDE: f64 = 7.461e-4_f64;
const OFFSET_STRIDE: f64 = 3.0518e-5_f64;

#[inline(always)]
fn tsc_start() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        core::arch::asm!(
            "lfence",
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nostack, nomem),
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

#[inline(always)]
fn tsc_stop() -> u64 {
    let lo: u32;
    let hi: u32;
    unsafe {
        core::arch::asm!(
            "rdtsc",
            "lfence",
            out("eax") lo,
            out("edx") hi,
            options(nostack, nomem),
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

#[inline(never)]
fn bench_workload() -> f64 {
    let mut acc: f64 = 1.0_f64;
    let mut i: usize = 0;
    while i < DIM {
        let scale_i: f64 = 1.0_f64 + (i as f64) * SCALE_STRIDE;
        let mut j: usize = 0;
        while j < DIM {
            let offset_j: f64 = (j as f64) * OFFSET_STRIDE;
            acc = core::hint::black_box(acc * scale_i + offset_j);
            j += 1;
        }
        i += 1;
    }
    core::hint::black_box(acc)
}

fn run_bench(iters: usize) -> bool {
    if iters == 0 {
        liboos::println!("testbox: iterations must be a positive integer");
        return false;
    }
    liboos::println!("=== testbox bench ({} iterations) ===", iters);
    liboos::println!("Measuring CPU cycle latency (TSC) and scheduler jitter...");

    // Warm-up
    for _ in 0..16 {
        bench_workload();
    }

    let mut min_cycles: u64 = u64::MAX;
    let mut max_cycles: u64 = 0;
    let mut sum_cycles: u128 = 0;

    let t_total_start = tsc_start();
    for _ in 0..iters {
        let t0 = tsc_start();
        bench_workload();
        let t1 = tsc_stop();
        let diff = t1.saturating_sub(t0);

        if diff < min_cycles { min_cycles = diff; }
        if diff > max_cycles { max_cycles = diff; }
        sum_cycles += u128::from(diff);
    }
    let t_total_end = tsc_stop();
    let total_elapsed = t_total_end.saturating_sub(t_total_start);

    let avg = sum_cycles / (iters as u128);
    let jitter = max_cycles.saturating_sub(min_cycles);

    liboos::println!("Results:");
    liboos::println!("  Total cycles : {}", total_elapsed);
    liboos::println!("  Min cycles   : {}", min_cycles);
    liboos::println!("  Avg cycles   : {}", avg);
    liboos::println!("  Max cycles   : {}", max_cycles);
    liboos::println!("  Jitter spread: {} cycles", jitter);
    liboos::println!("  Status       : PASSED\n");
    true
}

fn run_ring3() -> bool {
    liboos::println!("=== testbox ring-3 environment test ===");
    let pid = liboos::getpid();
    liboos::println!("[+] getpid() returned: {}", pid);
    if pid == 0 {
        liboos::println!("[-] FAIL: invalid PID 0 in ring-3");
        return false;
    }

    let ticks = liboos::uptime_ticks();
    liboos::println!("[+] uptime_ticks() returned: {}", ticks);

    liboos::println!("[+] Testing cooperative yield (sys_yield)...");
    liboos::yield_now();
    liboos::println!("[+] Resumed successfully after yield");

    liboos::println!("  Status: PASSED\n");
    true
}

fn run_mem() -> bool {
    liboos::println!("=== testbox virtual memory test ===");
    const SIZE: usize = 64 * 1024; // 64 KiB
    liboos::println!("[+] Allocating {} bytes via mmap...", SIZE);

    let ptr = match liboos::mmap(SIZE) {
        Ok(p) => p,
        Err(e) => {
            liboos::println!("[-] FAIL: mmap failed with error {}", e);
            return false;
        }
    };
    liboos::println!("[+] Mapped address: 0x{:016x}", ptr as u64);

    liboos::println!("[+] Writing test patterns to mapped pages...");
    unsafe {
        for i in 0..SIZE {
            *ptr.add(i) = (i & 0xFF) as u8;
        }
        for i in 0..SIZE {
            if *ptr.add(i) != (i & 0xFF) as u8 {
                liboos::println!("[-] FAIL: Memory verify mismatch at byte {}", i);
                return false;
            }
        }
    }
    liboos::println!("[+] Verification passed (64 KiB written and verified)");
    liboos::println!("  Status: PASSED\n");
    true
}

fn run_fs() -> bool {
    liboos::println!("=== testbox VFS test ===");
    let test_path = alloc::format!("/tmp/testbox_io_{}.tmp", liboos::getpid());
    let test_data = b"Hello from testbox Ring-3 VFS test!\n";

    if liboos::fs::stat(&test_path).is_some() {
        liboos::println!("[-] FAIL: test path already exists: {}", test_path);
        return false;
    }
    liboos::println!("[+] Writing test file: {}", test_path);
    let fd = liboos::open(&test_path, liboos::O_WRITE);
    if fd < 0 {
        liboos::println!("[-] FAIL: open(O_WRITE) returned error {}", fd);
        return false;
    }
    let io_ok = (|| {
        let written = liboos::write(fd as u64, test_data);
        let closed = liboos::close(fd as u64);
        if written != test_data.len() as i64 || closed != 0 {
            liboos::println!("[-] FAIL: wrote {} of {} bytes; close returned {}",
                written, test_data.len(), closed);
            return false;
        }

        liboos::println!("[+] Reading back test file: {}", test_path);
        let fd2 = liboos::open(&test_path, liboos::O_READ);
        if fd2 < 0 {
            liboos::println!("[-] FAIL: open(O_READ) returned error {}", fd2);
            return false;
        }
        let mut buf = [0u8; 64];
        let nread = liboos::read(fd2 as u64, &mut buf);
        let closed = liboos::close(fd2 as u64);
        if nread != test_data.len() as i64 || &buf[..test_data.len()] != test_data || closed != 0 {
            liboos::println!("[-] FAIL: readback or close failed");
            return false;
        }
        true
    })();

    let removed = liboos::fs::remove(&test_path);
    if !removed {
        liboos::println!("[-] FAIL: could not remove {}", test_path);
    }
    let ok = io_ok && removed;
    liboos::println!("  Status: {}\n", if ok { "PASSED" } else { "FAILED" });
    ok
}

/// Hidden kernel self-test syscall (360). Ids: 1 heap, 2 sched, 3 net,
/// 4 audio, 6 netdiag. The kernel prints the details to the console.
const SYS_SELFTEST: u64 = 360;

fn kernel_test(title: &str, id: u64) -> bool {
    liboos::println!("=== testbox {} (kernel self-test) ===", title);
    let r = unsafe { liboos::sys::syscall2(SYS_SELFTEST, id, 0) };
    if r < 0 {
        liboos::println!("[-] FAIL: kernel has no self-test {} (error {})", id, r);
        return false;
    }
    liboos::println!("  Status: {}\n", if r == 0 { "PASSED" } else { "FAILED" });
    r == 0
}

fn run_kheap() -> bool { kernel_test("kheap", 1) }
fn run_sched() -> bool { kernel_test("sched", 2) }
fn run_net() -> bool { kernel_test("net", 3) }
fn run_audio() -> bool { kernel_test("audio", 4) }
fn run_netdiag() -> bool {
    let r = unsafe { liboos::sys::syscall2(SYS_SELFTEST, 6, 0) };
    if r != 0 {
        liboos::println!("testbox: netdiag did not complete (status {})", r);
        return false;
    }
    liboos::println!("netdiag completed; see COM1 for the report. Connectivity is not graded.");
    true
}

fn print_help() {
    liboos::println!("testbox - ospab.os test suite and benchmark runner");
    liboos::println!("Usage: testbox <test> [args]   |   testbox list   |   testbox all");
    liboos::println!("");
    liboos::println!("Tests:");
    liboos::println!("  ring3           Ring-3 execution, getpid, uptime, yield");
    liboos::println!("  mem             mmap a region, write and verify every byte");
    liboos::println!("  fs              VFS create, write, readback, remove");
    liboos::println!("  kheap           Kernel heap write/read test (kernel self-test)");
    liboos::println!("  sched           Timer and scheduler test (kernel self-test)");
    liboos::println!("  net             Network stack self-test (needs a NIC)");
    liboos::println!("  audio           Audio driver self-test (needs a sound device)");
    liboos::println!("  netdiag         NIC diagnostics, full report on serial COM1");
    liboos::println!("  bench [iters]   CPU latency and jitter benchmark (default {})", DEFAULT_BENCH_ITERS);
    liboos::println!("");
    liboos::println!("  all             ring3, mem, fs, kheap, sched, bench (net/audio/netdiag run on request)");
    liboos::println!("  list            names only");
    liboos::println!("  help            this text");
}

fn main(args: liboos::Args) -> i32 {
    let mut argv: Vec<String> = Vec::new();
    for a in args.iter() {
        argv.push(String::from(a));
    }

    let cmd = if argv.len() > 1 { argv[1].as_str() } else { "help" };

    match cmd {
        "bench" => {
            let iters = match argv.get(2) {
                None => DEFAULT_BENCH_ITERS,
                Some(s) => match s.parse::<usize>() {
                    Ok(n) if n > 0 => n,
                    _ => {
                        liboos::println!("testbox: iterations must be a positive integer");
                        return 2;
                    }
                },
            };
            if run_bench(iters) { 0 } else { 1 }
        }
        "ring3" | "ring3test" => {
            if run_ring3() { 0 } else { 1 }
        }
        "mem" => {
            if run_mem() { 0 } else { 1 }
        }
        "fs" => {
            if run_fs() { 0 } else { 1 }
        }
        "kheap" => { if run_kheap() { 0 } else { 1 } }
        "sched" => { if run_sched() { 0 } else { 1 } }
        "net" => { if run_net() { 0 } else { 1 } }
        "audio" => { if run_audio() { 0 } else { 1 } }
        "netdiag" => { if run_netdiag() { 0 } else { 1 } }
        "list" => {
            for n in ["ring3", "mem", "fs", "kheap", "sched", "net", "audio", "netdiag", "bench"] {
                liboos::println!("{}", n);
            }
            0
        }
        "all" => {
            liboos::println!("========================================");
            liboos::println!("        testbox: Running All Tests      ");
            liboos::println!("========================================\n");
            let mut ok = true;
            ok &= run_ring3();
            ok &= run_mem();
            ok &= run_fs();
            ok &= run_kheap();
            ok &= run_sched();
            ok &= run_bench(512);

            if ok {
                liboos::println!(">>> ALL TEST SUITES PASSED SUCCESSFULLY <<<");
                0
            } else {
                liboos::println!(">>> SOME TESTS FAILED <<<");
                1
            }
        }
        "help" | "--help" | "-h" => {
            print_help();
            0
        }
        other => {
            liboos::println!("testbox: unknown command '{}'. Type 'testbox help' for usage.", other);
            1
        }
    }
}
