/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab
Per-CPU data. Every CPU has one `PerCpu` block; the kernel reaches its own through GS.

GS convention (unchanged from the single-CPU kernel): while the CPU runs kernel code,
GS.base is the address of this CPU's block and IA32_KERNEL_GS_BASE holds the user value (0).
Every entry from ring 3 (SYSCALL and the interrupt stubs) does `swapgs`, every return to
ring 3 swaps back. Kernel code never runs with the user GS base.

The first fields are read by assembly (syscall entry): do not move them.
  gs:[0]   kernel_stack   top of the kernel stack the next SYSCALL switches to
  gs:[8]   user_rsp       scratch for the user RSP during SYSCALL entry
  gs:[16]  self_ptr       address of this block (lets Rust find it with one load)
  gs:[24]  cpu_id
*/

use core::arch::asm;
use core::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering};

/// Most CPUs the kernel manages (the scheduler reserves one idle slot per CPU).
pub const MAX_CPUS: usize = 16;
/// "No task slot" marker.
pub const NO_SLOT: usize = usize::MAX;

#[repr(C)]
pub struct PerCpu {
    pub kernel_stack: AtomicU64, // 0
    pub user_rsp: AtomicU64,     // 8
    pub self_ptr: AtomicU64,     // 16
    pub cpu_id: AtomicU32,       // 24
    pub apic_id: AtomicU32,      // 28
    /// Ranks of the spinlocks this CPU holds (core/sync.rs).
    pub held: AtomicU64,
    /// The CPU finished its start-up and takes part in scheduling.
    pub online: AtomicBool,
    /// The CPU is running its idle task (a wake-up IPI is worth sending).
    pub idle: AtomicBool,
    /// Task slot this CPU is running (core/scheduler); written under the scheduler lock.
    pub cur_slot: AtomicUsize,
    /// Slot this CPU just switched away from; its `on_cpu` is cleared at the next scheduler
    /// entry, when the CPU is certainly off the old kernel stack.
    pub prev_slot: AtomicUsize,
    /// Page-table root loaded on this CPU (TLB shootdown looks at it).
    pub cur_cr3: AtomicU64,
    /// TLB flush requests sent to this CPU / acknowledged by it.
    pub tlb_req: AtomicU64,
    pub tlb_ack: AtomicU64,
    // Statistics (/proc/stat, /proc/cpuinfo)
    pub ticks: AtomicU64,
    pub busy_ticks: AtomicU64,
    pub idle_ticks: AtomicU64,
    pub switches: AtomicU64,
    pub ipis: AtomicU64,
    pub tlb_flushes: AtomicU64,
    /// Interrupt flags before the first currently held spinlock (core/sync.rs).
    pub outer_irq_flags: AtomicU64,
}

impl PerCpu {
    const fn new() -> Self {
        PerCpu {
            kernel_stack: AtomicU64::new(0),
            user_rsp: AtomicU64::new(0),
            self_ptr: AtomicU64::new(0),
            cpu_id: AtomicU32::new(0),
            apic_id: AtomicU32::new(0),
            held: AtomicU64::new(0),
            online: AtomicBool::new(false),
            idle: AtomicBool::new(false),
            cur_slot: AtomicUsize::new(0),
            prev_slot: AtomicUsize::new(NO_SLOT),
            cur_cr3: AtomicU64::new(0),
            tlb_req: AtomicU64::new(0),
            tlb_ack: AtomicU64::new(0),
            ticks: AtomicU64::new(0),
            busy_ticks: AtomicU64::new(0),
            idle_ticks: AtomicU64::new(0),
            switches: AtomicU64::new(0),
            ipis: AtomicU64::new(0),
            tlb_flushes: AtomicU64::new(0),
            outer_irq_flags: AtomicU64::new(0),
        }
    }
}

static PERCPU: [PerCpu; MAX_CPUS] = [const { PerCpu::new() }; MAX_CPUS];

/// GS points at the boot CPU's block (set early in `arch::init`). Before that `this()`
/// falls back to block 0 without touching GS.
static READY: AtomicBool = AtomicBool::new(false);
/// CPUs that are online (the boot CPU counts from `init_cpu(0, ..)`).
static ONLINE: AtomicU32 = AtomicU32::new(0);

const MSR_GS_BASE: u32 = 0xC000_0101;
const MSR_KERNEL_GS_BASE: u32 = 0xC000_0102;

/// Block of CPU `id` (any CPU's, for statistics and cross-CPU requests).
pub fn cpu(id: usize) -> &'static PerCpu {
    &PERCPU[id.min(MAX_CPUS - 1)]
}

/// Block of the CPU executing this code.
#[inline(always)]
pub fn this() -> &'static PerCpu {
    if !READY.load(Ordering::Relaxed) {
        return &PERCPU[0];
    }
    let p: u64;
    // SAFETY: GS.base points at this CPU's block while kernel code runs (see the header).
    unsafe { asm!("mov {}, gs:[16]", out(reg) p, options(nostack, readonly, preserves_flags)) };
    // SAFETY: self_ptr always holds the address of a static block.
    unsafe { &*(p as *const PerCpu) }
}

/// Index of the CPU executing this code (0 = boot CPU).
#[inline(always)]
pub fn cpu_id() -> usize {
    if !READY.load(Ordering::Relaxed) {
        return 0;
    }
    let id: u32;
    // SAFETY: as in `this`.
    unsafe { asm!("mov {:e}, gs:[24]", out(reg) id, options(nostack, readonly, preserves_flags)) };
    id as usize
}

/// Number of CPUs that are online.
pub fn online_count() -> usize {
    ONLINE.load(Ordering::Relaxed) as usize
}

/// Make CPU `id` use its block: GS.base = block, KERNEL_GS_BASE = 0 (user value). Must run
/// after the CPU loaded its GDT (reloading a data segment register resets GS.base).
pub fn init_cpu(id: usize, apic_id: u32) {
    let b = &PERCPU[id];
    b.self_ptr.store(b as *const PerCpu as u64, Ordering::Relaxed);
    b.cpu_id.store(id as u32, Ordering::Relaxed);
    b.apic_id.store(apic_id, Ordering::Relaxed);
    let addr = b as *const PerCpu as u64;
    // SAFETY: plain MSR writes of the GS bases on the executing CPU.
    unsafe {
        wrmsr(MSR_GS_BASE, addr);
        wrmsr(MSR_KERNEL_GS_BASE, 0);
    }
    if id == 0 {
        READY.store(true, Ordering::SeqCst);
    }
}

/// Mark the executing CPU online (after its start-up is complete).
pub fn mark_online() {
    this().online.store(true, Ordering::SeqCst);
    ONLINE.fetch_add(1, Ordering::SeqCst);
}

/// Lowest-numbered CPU other than the caller that is online and idle, if any.
pub fn find_idle_cpu(exclude: usize) -> Option<usize> {
    (0..MAX_CPUS).find(|&i| i != exclude && PERCPU[i].online.load(Ordering::Relaxed) && PERCPU[i].idle.load(Ordering::Relaxed))
}

unsafe fn wrmsr(msr: u32, value: u64) {
    asm!("wrmsr", in("ecx") msr, in("eax") value as u32, in("edx") (value >> 32) as u32,
        options(nomem, nostack, preserves_flags));
}
