// SPDX-License-Identifier: AGPL-3.0-only
#![no_std]
#![no_main]

use core::arch::{asm, global_asm};
use core::sync::atomic::{AtomicU32, Ordering};
use liboos::{futex, println, sys};

liboos::entry!(main);

const THREAD_CREATE: u64 = 384;
const THREAD_EXIT: u64 = 385;
const THREAD_JOIN: u64 = 386;
const STACK_SIZE: usize = 16 * 1024;
const WAIT_MS: u64 = 3000;
static MARKERS: [u64; 2] = [0x1133_5577_99bb_ddff, 0x2244_6688_aacc_ee00];
const RESULTS: [u64; 2] = [0x1234_5678_9abc_def0, 0xfedc_ba98_7654_3210];

#[repr(align(16))]
struct Stack([u8; STACK_SIZE]);

static mut STACKS: [Stack; 2] = [Stack([0; STACK_SIZE]), Stack([0; STACK_SIZE])];
static GATE: AtomicU32 = AtomicU32::new(0);
static TOTAL: AtomicU32 = AtomicU32::new(0);

// The kernel passes the argument in RDI. Align RSP before entering Rust
// regardless of whether the kernel reserved a return slot.
global_asm!(
    ".global threadtest_entry",
    "threadtest_entry:",
    "and rsp, -16",
    "call {worker}",
    "ud2",
    worker = sym worker,
);

extern "C" {
    fn threadtest_entry();
}

extern "C" fn worker(index: usize) -> ! {
    let result = match (MARKERS.get(index), RESULTS.get(index)) {
        (Some(&marker), Some(&result)) => {
            let wait = futex::wait(&GATE, 0, WAIT_MS);
            let fs_word: u64;
            // SAFETY: create installs the address of a live marker as FS base.
            unsafe {
                asm!("mov {}, fs:[0]", out(reg) fs_word, options(nostack, readonly, preserves_flags));
            }
            if wait != 0 {
                1
            } else if fs_word != marker {
                2
            } else {
                TOTAL.fetch_add(1 << index, Ordering::Release);
                result
            }
        }
        _ => 3,
    };

    // SAFETY: the native thread exit ABI takes one result word.
    unsafe { sys::syscall1(THREAD_EXIT, result) };
    // Fail visibly if the kernel returned to the exiting thread.
    unsafe { asm!("ud2", options(noreturn, nostack)) };
}

fn main(_: liboos::Args) -> i32 {
    let mut tids = [0; 2];
    let mut created = 0;
    for (index, tid) in tids.iter_mut().enumerate() {
        // SAFETY: each thread gets its own static writable stack and marker.
        *tid = unsafe {
            let stack = &raw mut STACKS[index].0;
            sys::syscall4(
                THREAD_CREATE,
                threadtest_entry as *const () as u64,
                stack.cast::<u8>().add(STACK_SIZE) as u64,
                index as u64,
                &MARKERS[index] as *const u64 as u64,
            )
        };
        if *tid <= 0 {
            println!("[threadtest] create {} returned {}", index, *tid);
            break;
        }
        created += 1;
    }

    // Keep GATE at zero so that each successful wait requires a real wake.
    // Retry while a newly created thread has yet to park.
    let mut woken = 0;
    for _ in 0..WAIT_MS {
        if woken >= created {
            break;
        }
        let count = futex::wake(&GATE, (created - woken) as u32);
        if count < 0 {
            println!("[threadtest] wake returned {}", count);
            break;
        }
        woken += count as usize;
        if woken < created {
            liboos::screen::sleep_ms(1);
        }
    }

    let mut joined = true;
    for (index, &tid) in tids[..created].iter().enumerate() {
        let mut result = 0u64;
        // SAFETY: join writes a result word to a live, aligned destination.
        let status = unsafe { sys::syscall2(THREAD_JOIN, tid as u64, &mut result as *mut u64 as u64) };
        if status != 0 || result != RESULTS[index] {
            println!("[threadtest] join {} returned {}, result {:#x}", tid, status, result);
            joined = false;
        }
    }

    let total = TOTAL.load(Ordering::Acquire);
    if created != 2 || tids[0] == tids[1] || woken != 2 || !joined || total != 3 {
        println!("[threadtest] FAIL: tids {:?}, woke {}, shared total {}", tids, woken, total);
        return 1;
    }

    println!("[threadtest] PASS");
    0
}
