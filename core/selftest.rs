/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab

Boot-time self-tests for the synchronization layer (run with kernel parameter selftest=sched
or selftest=all):

  sync_basic    spinlock: IRQs off while held, restored after; try_lock; OnceCell.
  sched_stress  Several kernel threads create and reap tasks at the same time while using
                their own file descriptor tables. Before the SCHED lock, concurrent spawns
                picked the same table slot, and a timer interrupt could switch to a control
                block that was only half written (RIP 0).
*/

use crate::core::scheduler::{self, Priority, TaskId};
use crate::core::sync::{self, IrqSpinLock, Mutex, OnceCell};
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

const WORKERS: usize = 6;
const ROUNDS: usize = 16;
const STACK: usize = 32 * 1024;

static DONE_WORKERS: AtomicUsize = AtomicUsize::new(0);
static LEAVES: AtomicUsize = AtomicUsize::new(0);
static ERRORS: AtomicUsize = AtomicUsize::new(0);
static FD_CHECKS: AtomicUsize = AtomicUsize::new(0);

/// Pid and stack of every thread the test created; stacks are freed after the pid is reaped.
static THREADS: Mutex<Vec<(TaskId, Vec<u8>)>> = Mutex::new(Vec::new());

fn serial(s: &str) {
    crate::arch::x86_64::serial::write_str(s);
}

// Neither drop order may enable IRQs while a guard remains. Also check the
// handoff used across park(), without actually putting the test task to sleep.
fn nested_irq_guards() -> bool {
    let a = IrqSpinLock::new("TEST.a", sync::rank::DEV, ());
    let b = IrqSpinLock::new("TEST.b", sync::rank::VMM, ());
    let before = sync::irq_enabled();
    let mut ok = true;
    for outer_first in [false, true] {
        let ga = a.lock();
        let Some(gb) = b.try_lock() else { return false; };
        if outer_first {
            drop(ga);
            ok &= !sync::irq_enabled();
            drop(gb);
        } else {
            drop(gb);
            ok &= !sync::irq_enabled();
            drop(ga);
        }
        ok &= sync::irq_enabled() == before;
    }

    let ga = a.lock();
    let gb = b.lock();
    drop(ga);
    let (lock, flags) = gb.unlock_keep_irq_off();
    ok &= !sync::irq_enabled() && !sync::locks_held();
    // Another acquisition can happen while the original flags are handed off.
    drop(a.lock());
    ok &= !sync::irq_enabled();
    drop(lock.relock_with(flags));
    ok && sync::irq_enabled() == before
}

/// Lock and OnceCell behavior that does not need other tasks.
pub fn sync_basic() -> bool {
    let mut ok = true;
    static L: IrqSpinLock<u32> = IrqSpinLock::new("TEST", sync::rank::DEV, 7);
    let before = sync::irq_enabled();
    {
        let mut g = L.lock();
        if sync::irq_enabled() { ok = false; }
        *g += 1;
        if L.try_lock().is_some() { ok = false; }
        if !L.is_locked() { ok = false; }
    }
    if sync::irq_enabled() != before { ok = false; }
    if *L.lock() != 8 { ok = false; }
    if L.is_locked() { ok = false; }
    ok &= nested_irq_guards();
    ok &= sync::without_interrupts(nested_irq_guards);
    if sync::irq_enabled() != before { ok = false; }

    static C: OnceCell<u32> = OnceCell::new();
    if C.get().is_some() || C.set(5).is_err() || C.set(6).is_ok() || C.get() != Some(&5) { ok = false; }

    let m: Mutex<u32> = Mutex::new(1);
    {
        let mut g = m.lock();
        *g += 1;
        if m.try_lock().is_some() { ok = false; }
    }
    if *m.lock() != 2 { ok = false; }
    ok
}

/// Create a kernel thread; retries while the task table is full (slots free up as dead
/// tasks are reaped). The stack is kept until the thread is gone.
fn spawn_thread(name: &str, entry: extern "C" fn() -> !) -> Option<TaskId> {
    let stack = alloc::vec![0u8; STACK];
    let top = (stack.as_ptr() as u64 + STACK as u64) & !0xF;
    for _ in 0..2000 {
        if let Some(pid) = scheduler::spawn_named(name, Priority::Normal, entry as usize as u64, top - 8, 0, &[]) {
            THREADS.lock().push((pid, stack));
            return Some(pid);
        }
        scheduler::sys_yield();
    }
    None
}

fn finish() -> ! {
    scheduler::exit_current(0);
    loop {
        scheduler::sys_yield();
    }
}

extern "C" fn leaf() -> ! {
    LEAVES.fetch_add(1, Ordering::Relaxed);
    finish()
}

extern "C" fn worker() -> ! {
    // File descriptors are per task: every worker's first file is fd 3, whatever the others do.
    let expected = crate::fs::read_file("/etc/hostname").unwrap_or_default();
    let a = crate::fs::sys_open("/etc/hostname", 0);
    let b = crate::fs::sys_open("/etc/os-release", 0);
    let mut buf = [0u8; 6];
    let n = crate::fs::sys_read(a as usize, &mut buf);
    let len = expected.len().min(buf.len());
    let mut ok = a == 3 && b == 4 && len != 0 && n == len as i64 && buf[..len] == expected[..len];
    ok &= crate::fs::sys_seek(a as usize, 1, 0) == 1;
    ok &= crate::fs::sys_close(a as usize) == 0;
    ok &= crate::fs::sys_close(a as usize) == -1; // already closed
    ok &= crate::fs::sys_close(1) == -1; // std streams stay
    FD_CHECKS.fetch_add(1, Ordering::Relaxed);
    if !ok {
        ERRORS.fetch_add(1, Ordering::Relaxed);
    }

    for _ in 0..ROUNDS {
        if spawn_thread("stress-leaf", leaf).is_none() {
            ERRORS.fetch_add(1, Ordering::Relaxed);
        }
        scheduler::sys_yield();
    }
    // fd 4 is still open: it must go away with the task.
    DONE_WORKERS.fetch_add(1, Ordering::Relaxed);
    finish()
}

// Check ordinary open failures on disposable files while the table is full,
// then verify that freeing a slot permits the next open to use that slot.
fn fd_exhaustion() -> bool {
    use crate::core::fd::MAX_FDS;
    use crate::fs::{self, OPEN_READ, OPEN_WRITE};

    let path = alloc::format!("/tmp/aeterna-fd-test-{}", scheduler::current_pid());
    let missing = alloc::format!("{}.missing", path);
    let original = b"keep";
    if fs::exists(&path) || fs::exists(&missing) || !fs::write_file(&path, original) {
        return false;
    }

    let mut fds = Vec::new();
    for _ in 3..MAX_FDS {
        let Some(fd) = fs::open_into_table(&path, OPEN_READ, 3, false) else { break; };
        fds.push(fd);
    }

    let mut ok = fds.len() == MAX_FDS - 3;
    for candidate in [&path, &missing] {
        if let Some(fd) = fs::open_into_table(candidate, OPEN_WRITE, 3, false) {
            ok = false;
            fs::sys_close(fd);
        }
    }
    ok &= fs::read_file(&path).as_deref() == Some(original.as_slice());
    ok &= !fs::exists(&missing);

    if let Some(fd) = fds.pop() {
        ok &= fs::sys_close(fd) == 0;
        if let Some(unexpected) = fs::open_into_table(&missing, OPEN_READ, 3, false) {
            ok = false;
            fs::sys_close(unexpected);
        }
        let reused = fs::open_into_table(&path, OPEN_READ, 3, true);
        ok &= reused == Some(fd);
        if let Some(reused) = reused {
            ok &= scheduler::with_current_fds(|t| t.cloexec(reused)) == Some(true);
            ok &= fs::sys_close(reused) == 0;
        }
    }
    for fd in fds {
        ok &= fs::sys_close(fd) == 0;
    }
    if fs::exists(&missing) {
        fs::remove(&missing);
    }
    ok & fs::remove(&path)
}

/// Run the stress test. True when every check passed.
pub fn sched_stress() -> bool {
    let fd_ok = fd_exhaustion();
    serial(if fd_ok { "[SELFTEST] fd exhaustion: pass\r\n" }
        else { "[SELFTEST] fd exhaustion: FAIL\r\n" });

    DONE_WORKERS.store(0, Ordering::Relaxed);
    LEAVES.store(0, Ordering::Relaxed);
    ERRORS.store(0, Ordering::Relaxed);
    FD_CHECKS.store(0, Ordering::Relaxed);

    let frames_before = crate::mm::physical::frames_free();
    let tasks_before = scheduler::task_count();
    let heap_before = crate::mm::heap::stats().0;

    let mut workers: Vec<TaskId> = Vec::new();
    for _ in 0..WORKERS {
        match spawn_thread("stress-worker", worker) {
            Some(p) => workers.push(p),
            None => {
                ERRORS.fetch_add(1, Ordering::Relaxed);
            }
        }
    }
    serial("[SELFTEST] sched: workers spawned
");
    for &p in &workers {
        if scheduler::wait_pid_timeout(p, 6000).is_none() {
            serial("[SELFTEST] sched: worker timed out
");
            ERRORS.fetch_add(1, Ordering::Relaxed);
        }
    }

    // Let the reaper catch up: every thread must disappear from the table.
    let deadline = crate::arch::x86_64::idt::timer_ticks() + 6000;
    loop {
        let all_gone = THREADS.lock().iter().all(|(pid, _)| scheduler::task_state(*pid).is_none());
        if all_gone {
            break;
        }
        if crate::arch::x86_64::idt::timer_ticks() >= deadline {
            ERRORS.fetch_add(1, Ordering::Relaxed);
            // Kill what is left; leak its stack rather than free memory still in use.
            let left: Vec<(TaskId, Vec<u8>)> = core::mem::take(&mut *THREADS.lock());
            for (pid, st) in left {
                scheduler::exit_pid(pid);
                core::mem::forget(st);
            }
            break;
        }
        scheduler::sys_yield();
    }
    THREADS.lock().clear(); // frees the stacks

    let leaves = LEAVES.load(Ordering::Relaxed);
    let done = DONE_WORKERS.load(Ordering::Relaxed);
    let fd_checks = FD_CHECKS.load(Ordering::Relaxed);
    let errors = ERRORS.load(Ordering::Relaxed);
    let frames_after = crate::mm::physical::frames_free();
    let tasks_after = scheduler::task_count();
    let heap_after = crate::mm::heap::stats().0;
    serial("[SELFTEST] sched: workers done ");
    crate::arch::x86_64::init::serial_dec(done as u64);
    serial("/");
    crate::arch::x86_64::init::serial_dec(WORKERS as u64);
    serial(", leaves ");
    crate::arch::x86_64::init::serial_dec(leaves as u64);
    serial("/");
    crate::arch::x86_64::init::serial_dec((WORKERS * ROUNDS) as u64);
    serial(", fd checks ");
    crate::arch::x86_64::init::serial_dec(fd_checks as u64);
    serial(", errors ");
    crate::arch::x86_64::init::serial_dec(errors as u64);
    serial(", frames leaked ");
    crate::arch::x86_64::init::serial_dec(frames_before.saturating_sub(frames_after));
    serial(", heap delta ");
    crate::arch::x86_64::init::serial_dec(heap_after.abs_diff(heap_before) as u64);
    serial("\r\n");

    fd_ok
        && errors == 0
        && done == WORKERS
        && leaves == WORKERS * ROUNDS
        && fd_checks == WORKERS
        && tasks_after == tasks_before
        && frames_after >= frames_before
        // Open files and table entries were freed with their tasks (slack for allocator metadata).
        && heap_after.abs_diff(heap_before) < 64 * 1024
}

// ─── SMP ────────────────────────────────────────────────────────────────────────────────────

/// Several ring-3 busy tasks at once: together they must have run on at least two CPUs. Each
/// task reports the local APIC ids it saw (CPUID, no syscall that pins it to the boot CPU) as a
/// bit mask in its exit code. Returns None with one CPU, else (passed, CPUs seen).
pub fn smp_busy() -> Option<(bool, u32)> {
    let online = crate::arch::x86_64::percpu::online_count();
    if online < 2 {
        return None;
    }
    let n = (online + 1).min(8);
    let mut pids: Vec<TaskId> = Vec::new();
    for _ in 0..n {
        match crate::arch::x86_64::ring::launch_ring3_busy_test() {
            Some(p) => pids.push(p),
            None => return Some((false, 0)),
        }
    }
    let mut seen: u64 = 0;
    let mut all_exited = true;
    for &p in &pids {
        match scheduler::wait_pid_timeout(p, 1500) {
            Some(code) if code > 0 => seen |= code as u64,
            _ => all_exited = false,
        }
    }
    let cpus = seen.count_ones();
    serial("[SELFTEST] smp: ");
    crate::arch::x86_64::init::serial_dec(n as u64);
    serial(" busy tasks ran on ");
    crate::arch::x86_64::init::serial_dec(cpus as u64);
    serial(" CPU(s), APIC id mask 0x");
    crate::arch::x86_64::init::serial_hex(seen);
    serial("\r\n");
    Some((all_exited && cpus >= 2, cpus))
}

/// A ring-3 task that makes a call into a legacy subsystem (write) must run it on the boot CPU,
/// wherever it started (see `ring::ring3_migrate_entry`). Returns None with one CPU, else
/// (passed, started on another CPU). Several tasks are run: the first may well start on the boot CPU.
pub fn smp_migrate() -> Option<(bool, bool)> {
    let online = crate::arch::x86_64::percpu::online_count();
    if online < 2 {
        return None;
    }
    let bsp_apic = crate::arch::x86_64::percpu::cpu(0).apic_id.load(Ordering::Relaxed) as i64;
    let mut ok = true;
    let mut from_ap = false;
    for _ in 0..6 {
        let pid = match crate::arch::x86_64::ring::launch_ring3_migrate_test() {
            Some(p) => p,
            None => return Some((false, false)),
        };
        match scheduler::wait_pid_timeout(pid, 1000) {
            Some(code) if code >> 24 == 1 => {
                let end = (code >> 8) & 0xFF;
                let start = code & 0xFF;
                ok &= end == bsp_apic;
                from_ap |= start != bsp_apic;
            }
            _ => ok = false,
        }
    }
    serial(if ok { "[SELFTEST] smp: write() ran on the boot CPU" } else { "[SELFTEST] smp: write() ran on a non-boot CPU or failed" });
    serial(if from_ap { " (a task started on another CPU and moved)\r\n" } else { " (every task started on the boot CPU)\r\n" });
    Some((ok, from_ap))
}

/// Print per-CPU scheduler statistics to serial.
pub fn smp_report() {
    use crate::arch::x86_64::{init::serial_dec, percpu};
    use core::sync::atomic::Ordering::Relaxed;
    for c in 0..percpu::MAX_CPUS {
        let p = percpu::cpu(c);
        if !p.online.load(Relaxed) {
            continue;
        }
        serial("[SMP] cpu");
        serial_dec(c as u64);
        serial(": ticks ");
        serial_dec(p.ticks.load(Relaxed));
        serial(", busy ");
        serial_dec(p.busy_ticks.load(Relaxed));
        serial(", idle ");
        serial_dec(p.idle_ticks.load(Relaxed));
        serial(", switches ");
        serial_dec(p.switches.load(Relaxed));
        serial(", ipis ");
        serial_dec(p.ipis.load(Relaxed));
        serial(", tlb flushes ");
        serial_dec(p.tlb_flushes.load(Relaxed));
        serial("\r\n");
    }
}

/// Spawn and exit ring-3 tasks in waves while other CPUs run them: every task must exit with
/// its pid. Leaks (frames, kernel objects) are caught by the checks at the end of the boot
/// self-test. Returns None with one CPU.
pub fn smp_spawn_stress() -> Option<bool> {
    let online = crate::arch::x86_64::percpu::online_count();
    if online < 2 {
        return None;
    }
    const WAVES: usize = 10;
    const PER_WAVE: usize = 8;
    let mut ok = true;
    let mut done = 0usize;
    for _ in 0..WAVES {
        let mut pids: Vec<TaskId> = Vec::new();
        for _ in 0..PER_WAVE {
            match crate::arch::x86_64::ring::launch_ring3_smoke_test() {
                Some(p) => pids.push(p),
                None => ok = false,
            }
        }
        for &p in &pids {
            if scheduler::wait_pid_timeout(p, 1000) == Some(p as i64) {
                done += 1;
            } else {
                ok = false;
            }
        }
    }
    serial("[SELFTEST] smp: spawn/exit stress, ");
    crate::arch::x86_64::init::serial_dec(done as u64);
    serial("/");
    crate::arch::x86_64::init::serial_dec((WAVES * PER_WAVE) as u64);
    serial(" tasks exited with their pid\r\n");
    Some(ok && done == WAVES * PER_WAVE)
}

/// TLB shootdown round trip: every other CPU takes the IPI and acknowledges (its `tlb_flushes`
/// counter grows). Returns None with one CPU.
pub fn smp_tlb() -> Option<bool> {
    use crate::arch::x86_64::{percpu, smp};
    use core::sync::atomic::Ordering::Relaxed;
    let online = percpu::online_count();
    if online < 2 {
        return None;
    }
    let before: Vec<u64> = (0..percpu::MAX_CPUS).map(|c| percpu::cpu(c).tlb_flushes.load(Relaxed)).collect();
    for _ in 0..8 {
        smp::tlb_shootdown_all();
    }
    let mut ok = true;
    for c in 1..percpu::MAX_CPUS {
        if percpu::cpu(c).online.load(Relaxed) && percpu::cpu(c).tlb_flushes.load(Relaxed) < before[c] + 8 {
            ok = false;
        }
    }
    Some(ok)
}
