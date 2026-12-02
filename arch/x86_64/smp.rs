/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab
SMP: starting the application processors (APs), inter-processor interrupts, TLB shootdown.

Start-up (the boot loader is our own ospab-boot, so the kernel starts the APs itself):
  1. Four pages below 1 MiB are reserved (`physical::reserve_low_frames`): the trampoline (real
     mode code, GDT, data), a PML4, a PDPT and a PD.
  2. The temporary page tables identity-map the first 2 MiB and share the upper half (kernel,
     HHDM) of the kernel PML4. PML4 below 4 GiB because the AP loads CR3 from 32-bit code.
  3. For each CPU of the MADT (one at a time): a kernel stack is allocated, then INIT, SIPI,
     SIPI. The trampoline goes 16-bit real -> 32-bit protected -> 64-bit long mode, copies the
     boot CPU's CR0/CR4/XCR0, switches to the stack and calls `ap_main`.
  4. `ap_main` loads the kernel PML4, its own GDT/TSS, GS (per-CPU block), the shared IDT, the
     SYSCALL MSRs, enables its local APIC timer (periodic, 1 kHz), registers its idle task with
     the scheduler, reports `online` and idles in `hlt`. A CPU that does not report within a
     timeout is skipped with a warning.

IPIs: vector 0xF0 reschedule, 0xF1 TLB shootdown, 0xF2 stop (panic).

TLB shootdown: whoever removes user mappings calls `vmm::tlb_shootdown(cr3)` BEFORE the frames
are reused. Every CPU publishes the root it runs (`PerCpu::cur_cr3`); CPUs on that root get an
IPI and flush. Spin loops (`IrqSpinLock`) poll for pending flushes, so a CPU waiting with
interrupts off for a lock held by the sender cannot block the sender.
*/

use core::arch::{asm, global_asm};
use core::sync::atomic::{fence, AtomicBool, AtomicU64, AtomicU8, Ordering};

use super::percpu::{self, MAX_CPUS};
use super::{apic, gdt_simple, idt, serial, tsc};

pub const IPI_RESCHED: u8 = 0xF0;
pub const IPI_TLB: u8 = 0xF1;
pub const IPI_STOP: u8 = 0xF2;

/// Kernel stack of an application processor's idle task (it also runs the idle task's
/// interrupt handlers, including the reaper).
const AP_STACK_FRAMES: u64 = 16;
/// How long the boot CPU waits for one AP to report (microseconds).
const AP_TIMEOUT_US: u64 = 500_000;

// ─── The real-mode trampoline ──────────────────────────────────────────────────────────────
// Position independent: copied to a page below 1 MiB, entered by SIPI with CS:IP = page:0.
// Absolute fields (jump targets, GDT base) are patched after the copy.

global_asm!(
    r#"
    .section .rodata.ap_tramp, "a"
    .balign 16
    .global ap_tramp_start
    .global ap_tramp_end
    .global ap_tramp_pm_target
    .global ap_tramp_lm_target
    .global ap_tramp_gdtr
    .global ap_tramp_gdt
    .global ap_tramp_data
    .global ap_tramp_pm32
    .global ap_tramp_lm64
    .code16
ap_tramp_start:
    cli
    cld
    movw %cs, %ax
    movw %ax, %ds
    movb $1, ap_tramp_data - ap_tramp_start + 64
    xorl %ebx, %ebx
    movw %cs, %bx
    shll $4, %ebx               /* ebx = physical address of this page (kept up to long mode) */
    lgdtl ap_tramp_gdtr - ap_tramp_start
    movl %cr0, %eax
    orl $1, %eax
    movl %eax, %cr0
    .byte 0x66, 0xea
ap_tramp_pm_target:
    .long 0
    .word 0x08

    .code32
ap_tramp_pm32:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movw %ax, %fs
    movw %ax, %gs
    movb $2, (ap_tramp_data - ap_tramp_start + 64)(%ebx)
    movl %cr4, %eax
    orl $0x20, %eax
    movl %eax, %cr4
    movl (ap_tramp_data - ap_tramp_start + 0)(%ebx), %eax
    movl %eax, %cr3
    movl $0xC0000080, %ecx
    rdmsr
    orl $0x100, %eax
    orl (ap_tramp_data - ap_tramp_start + 8)(%ebx), %eax
    wrmsr
    movl %cr0, %eax
    orl $0x80000000, %eax
    movl %eax, %cr0
    .byte 0xea
ap_tramp_lm_target:
    .long 0
    .word 0x18

    .code64
ap_tramp_lm64:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    xorl %eax, %eax
    movw %ax, %fs
    movw %ax, %gs
    leaq ap_tramp_start(%rip), %rbx
    movb $3, (ap_tramp_data - ap_tramp_start + 64)(%rbx)
    movq (ap_tramp_data - ap_tramp_start + 24)(%rbx), %rax
    movq %rax, %cr4
    movq (ap_tramp_data - ap_tramp_start + 16)(%rbx), %rax
    movq %rax, %cr0
    movl (ap_tramp_data - ap_tramp_start + 32)(%rbx), %eax
    testl %eax, %eax
    jz 2f
    xorl %ecx, %ecx
    xorl %edx, %edx
    xsetbv
2:
    movb $4, (ap_tramp_data - ap_tramp_start + 64)(%rbx)
    movq (ap_tramp_data - ap_tramp_start + 40)(%rbx), %rsp
    movq (ap_tramp_data - ap_tramp_start + 48)(%rbx), %rdi
    movq (ap_tramp_data - ap_tramp_start + 56)(%rbx), %rax
    xorl %ebp, %ebp
    callq *%rax
3:
    hlt
    jmp 3b

    .balign 8
ap_tramp_gdt:
    .quad 0
    .quad 0x00cf9a000000ffff
    .quad 0x00cf92000000ffff
    .quad 0x00af9a000000ffff
ap_tramp_gdt_end:
ap_tramp_gdtr:
    .word ap_tramp_gdt_end - ap_tramp_gdt - 1
    .long 0

    .balign 8
ap_tramp_data:
    .quad 0     /* +0  PML4 (physical, < 4 GiB) */
    .quad 0     /* +8  EFER bits to add (NXE) */
    .quad 0     /* +16 CR0 */
    .quad 0     /* +24 CR4 */
    .quad 0     /* +32 XCR0 (0 = leave) */
    .quad 0     /* +40 stack top */
    .quad 0     /* +48 cpu index */
    .quad 0     /* +56 entry point */
    .quad 0     /* +64 stage reached (1 real, 2 protected, 3 long mode, 4 registers set) */
ap_tramp_end:
    .code64
    .text
    "#,
    options(att_syntax)
);

extern "C" {
    static ap_tramp_start: u8;
    static ap_tramp_end: u8;
    static ap_tramp_pm_target: u8;
    static ap_tramp_lm_target: u8;
    static ap_tramp_gdtr: u8;
    static ap_tramp_gdt: u8;
    static ap_tramp_data: u8;
    static ap_tramp_pm32: u8;
    static ap_tramp_lm64: u8;
}

/// Offset of a trampoline symbol from its start.
fn off(sym: *const u8) -> u64 {
    (sym as u64) - (core::ptr::addr_of!(ap_tramp_start) as u64)
}

// ─── State shared between the boot CPU and the APs ────────────────────────────────────────────

const ST_NONE: u8 = 0;
const ST_STARTED: u8 = 1;
const ST_ONLINE: u8 = 2;
const ST_FAILED: u8 = 3;
const ST_ABANDONED: u8 = 4;

static AP_STATE: [AtomicU8; MAX_CPUS] = [const { AtomicU8::new(ST_NONE) }; MAX_CPUS];
static AP_STACK_TOP: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
static AP_ACPI_ID: [AtomicU64; MAX_CPUS] = [const { AtomicU64::new(0) }; MAX_CPUS];
/// Number of CPUs the MADT lists (enabled), whether or not they started.
static LISTED: AtomicU64 = AtomicU64::new(1);
static SMP_DISABLED: AtomicBool = AtomicBool::new(false);

/// CPUs found online at the end of `init` (including the boot CPU).
pub fn online() -> usize {
    percpu::online_count()
}

/// CPUs the firmware lists (usable processors in the MADT).
pub fn listed() -> usize {
    LISTED.load(Ordering::Relaxed) as usize
}

/// True when `smp=off` / `nosmp` kept the machine on one CPU.
pub fn disabled_by_cmdline() -> bool {
    SMP_DISABLED.load(Ordering::Relaxed)
}

/// `debug=1`: the start-up log also goes to the screen (machines without COM1).
static LOG_SCREEN: AtomicBool = AtomicBool::new(false);

fn log(s: &str) {
    serial::write_str(s);
    if LOG_SCREEN.load(Ordering::Relaxed) && super::framebuffer::is_initialized() {
        super::framebuffer::draw_string(&s.replace('\r', ""), 0x00A0A0A0, 0);
    }
}

fn log_dec(v: u64) {
    let mut buf = [0u8; 20];
    let mut i = buf.len();
    let mut v = v;
    loop {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    log(core::str::from_utf8(&buf[i..]).unwrap_or("?"));
}

fn read_cr0() -> u64 {
    let v: u64;
    // SAFETY: reads CR0.
    unsafe { asm!("mov {}, cr0", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

fn read_cr4() -> u64 {
    let v: u64;
    // SAFETY: reads CR4.
    unsafe { asm!("mov {}, cr4", out(reg) v, options(nomem, nostack, preserves_flags)) };
    v
}

fn read_efer() -> u64 {
    let (lo, hi): (u32, u32);
    // SAFETY: reads EFER.
    unsafe { asm!("rdmsr", in("ecx") 0xC000_0080u32, out("eax") lo, out("edx") hi, options(nomem, nostack)) };
    ((hi as u64) << 32) | lo as u64
}

/// XCR0 of this CPU, 0 if XSAVE is not enabled in CR4.
fn read_xcr0() -> u64 {
    if read_cr4() & (1 << 18) == 0 {
        return 0;
    }
    let (lo, hi): (u32, u32);
    // SAFETY: CR4.OSXSAVE is set.
    unsafe { asm!("xor ecx, ecx", "xgetbv", out("eax") lo, out("edx") hi, out("ecx") _, options(nomem, nostack)) };
    ((hi as u64) << 32) | lo as u64
}

/// Start every application processor of the MADT. Call on the boot CPU after the scheduler,
/// the SYSCALL MSRs, memory protection and the local APIC are set up. Returns the number of
/// CPUs online (1 = no SMP). Honors the kernel parameter `smp=off` / `nosmp` / `smp=N`.
pub fn init() -> usize {
    // The boot CPU: its APIC id, online.
    let bsp_apic = apic::local_id();
    percpu::cpu(0).apic_id.store(bsp_apic, Ordering::Relaxed);
    percpu::mark_online();

    LOG_SCREEN.store(super::boot::cmdline_get("debug") == "1", Ordering::Relaxed);
    let cmd = super::boot::cmdline_get("smp");
    let mut limit = MAX_CPUS;
    if super::boot::cmdline_has("nosmp") || cmd == "off" || cmd == "0" || cmd == "1" {
        SMP_DISABLED.store(true, Ordering::Relaxed);
        log("[SMP] disabled by the kernel command line (one CPU)\r\n");
        return 1;
    }
    if let Ok(n) = cmd.parse::<usize>() {
        if n >= 1 {
            limit = n.min(MAX_CPUS);
        }
    }
    if !apic::is_present() {
        log("[SMP] no usable local APIC: one CPU\r\n");
        return 1;
    }
    let madt = match crate::acpi::madt() {
        Some(m) => m,
        None => {
            log("[SMP] no MADT: one CPU\r\n");
            return 1;
        }
    };
    LISTED.store(madt.cpu_count as u64, Ordering::Relaxed);
    if madt.cpu_listed < 2 {
        log("[SMP] the firmware lists one CPU\r\n");
        return 1;
    }

    // Trampoline + temporary page tables below 1 MiB.
    let low = match crate::mm::physical::reserve_low_frames(4) {
        Some(p) => p,
        None => {
            log("[SMP] WARN: no usable page below 1 MiB for the start-up code: one CPU\r\n");
            return 1;
        }
    };
    log("[SMP] ");
    log_dec(madt.cpu_listed as u64);
    log(" CPUs in the MADT, start-up code at ");
    log_dec(low / 1024);
    log(" KiB\r\n");
    let hhdm = super::boot::hhdm_offset().unwrap_or(0);
    let len = (core::ptr::addr_of!(ap_tramp_end) as u64) - (core::ptr::addr_of!(ap_tramp_start) as u64);
    if len > 4096 {
        log("[SMP] WARN: trampoline too large: one CPU\r\n");
        return 1;
    }
    // SAFETY: `low` is four reserved frames below 1 MiB, mapped by the HHDM; the symbols
    // delimit the trampoline blob.
    unsafe {
        let dst = (low + hhdm) as *mut u8;
        core::ptr::copy_nonoverlapping(core::ptr::addr_of!(ap_tramp_start), dst, len as usize);
        // Patch the absolute addresses.
        let w32 = |o: u64, v: u32| core::ptr::write_unaligned(dst.add(o as usize) as *mut u32, v);
        w32(off(core::ptr::addr_of!(ap_tramp_pm_target)), (low + off(core::ptr::addr_of!(ap_tramp_pm32))) as u32);
        w32(off(core::ptr::addr_of!(ap_tramp_lm_target)), (low + off(core::ptr::addr_of!(ap_tramp_lm64))) as u32);
        w32(off(core::ptr::addr_of!(ap_tramp_gdtr)) + 2, (low + off(core::ptr::addr_of!(ap_tramp_gdt))) as u32);

        // Temporary page tables: identity map of the first 2 MiB + the kernel's upper half.
        let pml4 = (low + 0x1000 + hhdm) as *mut u64;
        let pdpt = (low + 0x2000 + hhdm) as *mut u64;
        let pd = (low + 0x3000 + hhdm) as *mut u64;
        let kernel = (crate::mm::r#virtual::kernel_pml4() + hhdm) as *const u64;
        for i in 256..512 {
            *pml4.add(i) = *kernel.add(i);
        }
        *pml4 = (low + 0x2000) | 3;
        *pdpt = (low + 0x3000) | 3;
        *pd = 0x83; // 0..2 MiB, present, writable, 2 MiB page

        // Data shared by every AP.
        let data = dst.add(off(core::ptr::addr_of!(ap_tramp_data)) as usize) as *mut u64;
        *data.add(0) = low + 0x1000;
        *data.add(1) = read_efer() & (1 << 11); // NXE if the boot CPU uses it
        *data.add(2) = read_cr0();
        *data.add(3) = read_cr4();
        *data.add(4) = read_xcr0();
        *data.add(7) = ap_main as usize as u64;
    }

    let mut started = 0usize;
    let mut next_id = 1usize;
    for i in 0..madt.cpu_listed {
        let c = madt.cpus[i];
        if c.apic_id == bsp_apic {
            continue;
        }
        if next_id >= limit.min(MAX_CPUS) {
            log("[SMP] CPU limit reached, ignoring the remaining processors\r\n");
            break;
        }
        let id = next_id;
        next_id += 1;
        if c.x2apic && c.apic_id > 254 {
            log("[SMP] WARN: CPU with x2APIC id above 254 skipped (xAPIC only)\r\n");
            continue;
        }
        AP_ACPI_ID[id].store(c.acpi_id as u64, Ordering::Relaxed);
        percpu::cpu(id).apic_id.store(c.apic_id, Ordering::Relaxed);
        if start_ap(id, c.apic_id, low, hhdm) {
            started += 1;
        }
    }
    let _ = started;
    percpu::online_count()
}

/// Start one AP and wait for it. False if it did not come online.
fn start_ap(id: usize, apic_id: u32, low: u64, hhdm: u64) -> bool {
    let stack = match crate::mm::physical::alloc_frames(AP_STACK_FRAMES) {
        Some(p) => p,
        None => {
            log("[SMP] WARN: no memory for the stack of CPU ");
            log_dec(id as u64);
            log("\r\n");
            return false;
        }
    };
    let top = stack + hhdm + AP_STACK_FRAMES * crate::mm::physical::FRAME_SIZE;
    AP_STACK_TOP[id].store(top, Ordering::Relaxed);
    AP_STATE[id].store(ST_NONE, Ordering::SeqCst);
    // SAFETY: the per-AP data slots of the trampoline copy (see `init`).
    unsafe {
        let data = ((low + hhdm) as *mut u8).add(off(core::ptr::addr_of!(ap_tramp_data)) as usize) as *mut u64;
        core::ptr::write_volatile(data.add(5), top);
        core::ptr::write_volatile(data.add(6), id as u64);
        core::ptr::write_volatile(data.add(8), 0);
    }
    fence(Ordering::SeqCst);
    // Printed before the INIT: if a faulting AP takes the whole machine down, this is the
    // last line on the screen.
    log("[SMP] CPU ");
    log_dec(id as u64);
    log(" (APIC id ");
    log_dec(apic_id as u64);
    log("): INIT/SIPI ... ");

    apic::send_init(apic_id);
    tsc::busy_wait_us(10_000);
    apic::send_startup(apic_id, (low >> 12) as u8);
    tsc::busy_wait_us(300);
    if AP_STATE[id].load(Ordering::SeqCst) == ST_NONE {
        apic::send_startup(apic_id, (low >> 12) as u8);
    }

    let mut waited = 0u64;
    while AP_STATE[id].load(Ordering::SeqCst) < ST_ONLINE && waited < AP_TIMEOUT_US {
        tsc::busy_wait_us(1_000);
        waited += 1_000;
    }
    // SAFETY: the stage slot of the trampoline copy, written by the AP.
    let stage = unsafe {
        let data = ((low + hhdm) as *const u8).add(off(core::ptr::addr_of!(ap_tramp_data)) as usize) as *const u64;
        core::ptr::read_volatile(data.add(8))
    };
    match AP_STATE[id].load(Ordering::SeqCst) {
        ST_ONLINE => {
            log("online\r\n");
            true
        }
        st => {
            // Late arrivals see ABANDONED and park without joining the scheduler.
            AP_STATE[id].store(ST_ABANDONED, Ordering::SeqCst);
            log(if st == ST_NONE { "WARN: did not start" } else { "WARN: did not finish start-up" });
            log(", trampoline stage ");
            log_dec(stage);
            log(", skipped\r\n");
            false
        }
    }
}

/// First Rust code of an application processor (called by the trampoline, long mode, on the
/// temporary page tables, interrupts off, stack = the CPU's idle stack).
extern "C" fn ap_main(cpu: u64) -> ! {
    let cpu = cpu as usize;
    // Leave the temporary identity map for the kernel's page tables.
    // SAFETY: the kernel PML4 maps this code and the stack (HHDM).
    unsafe { asm!("mov cr3, {}", in(reg) crate::mm::r#virtual::kernel_pml4(), options(nostack)) };
    // Same PAT as the boot CPU (framebuffer write-combining, boot/postcode.rs).
    super::boot::postcode::set_pat();

    let top = AP_STACK_TOP[cpu].load(Ordering::Relaxed);
    gdt_simple::init_ap(cpu, top);
    // GS.base = this CPU's block. From here on locks and `percpu::this()` work.
    let apic_id = apic::local_id();
    percpu::init_cpu(cpu, apic_id);
    idt::load_on_ap();
    crate::core::syscall::init_syscall_msr_ap();
    percpu::this().kernel_stack.store(top, Ordering::Relaxed);
    AP_STATE[cpu].store(ST_STARTED, Ordering::SeqCst);

    let timer_ok = apic::init_ap();
    apic::apply_nmi_config(AP_ACPI_ID[cpu].load(Ordering::Relaxed) as u32);
    if !timer_ok || AP_STATE[cpu].load(Ordering::SeqCst) == ST_ABANDONED {
        if AP_STATE[cpu].load(Ordering::SeqCst) != ST_ABANDONED {
            AP_STATE[cpu].store(ST_FAILED, Ordering::SeqCst);
        }
        loop {
            // SAFETY: parks the CPU.
            unsafe { asm!("cli; hlt", options(nomem, nostack)) };
        }
    }

    crate::core::scheduler::register_ap_idle(cpu, crate::mm::r#virtual::kernel_pml4());
    percpu::mark_online();
    AP_STATE[cpu].store(ST_ONLINE, Ordering::SeqCst);
    log("[SMP] CPU ");
    log_dec(cpu as u64);
    log(" (APIC id ");
    log_dec(apic_id as u64);
    log(") online\r\n");

    // Idle: every interrupt (timer tick, reschedule IPI) enters the scheduler, which switches
    // to a ready task or comes back here.
    loop {
        // SAFETY: waits for interrupts.
        unsafe { asm!("sti; hlt", options(nomem, nostack)) };
    }
}

// ─── IPIs ───────────────────────────────────────────────────────────────────────────────────

/// Interrupt CPU `cpu` so that it runs a scheduler pass.
pub fn kick(cpu: usize) {
    let p = percpu::cpu(cpu);
    if !p.online.load(Ordering::Relaxed) {
        return;
    }
    apic::send_ipi(p.apic_id.load(Ordering::Relaxed), IPI_RESCHED);
}

/// Halt every other CPU (a panic is being reported).
pub fn stop_other_cpus() {
    if percpu::online_count() < 2 {
        return;
    }
    let me = percpu::cpu_id();
    for c in 0..MAX_CPUS {
        if c != me && percpu::cpu(c).online.load(Ordering::Relaxed) {
            apic::send_ipi(percpu::cpu(c).apic_id.load(Ordering::Relaxed), IPI_STOP);
        }
    }
    tsc::busy_wait_us(2_000);
}

// ─── TLB shootdown ──────────────────────────────────────────────────────────────────────────

/// Reload CR3: drops every non-global translation of this CPU.
pub fn flush_local() {
    // SAFETY: writes back the current CR3 (no address space change).
    unsafe {
        asm!("mov {t}, cr3", "mov cr3, {t}", t = out(reg) _, options(nostack));
    }
}

/// Serve a pending flush request on this CPU. Called by the IPI handler and from spin loops.
pub fn poll_tlb() {
    let p = percpu::this();
    let req = p.tlb_req.load(Ordering::Acquire);
    if req != p.tlb_ack.load(Ordering::Relaxed) {
        flush_local();
        p.tlb_flushes.fetch_add(1, Ordering::Relaxed);
        p.tlb_ack.store(req, Ordering::Release);
    }
}

/// Flush the TLBs of the CPUs that run the address space `cr3` (physical PML4 address, no
/// flag bits) and wait for them. The caller changed the page tables first; the local TLB is
/// its own business.
pub fn tlb_shootdown(cr3: u64) {
    shoot(Some(cr3));
}

/// Flush the TLB of every other online CPU (self-test, kernel mapping changes).
pub fn tlb_shootdown_all() {
    shoot(None);
}

fn shoot(cr3: Option<u64>) {
    if percpu::online_count() < 2 {
        return;
    }
    let me = percpu::cpu_id();
    // Page-table stores must be visible before the CPUs are looked at (see `cur_cr3`).
    fence(Ordering::SeqCst);
    let mut waits = [(0usize, 0u64); MAX_CPUS];
    let mut n = 0;
    for c in 0..MAX_CPUS {
        if c == me {
            continue;
        }
        let p = percpu::cpu(c);
        if !p.online.load(Ordering::Relaxed) {
            continue;
        }
        if let Some(root) = cr3 {
            if p.cur_cr3.load(Ordering::SeqCst) != root {
                continue;
            }
        }
        let req = p.tlb_req.fetch_add(1, Ordering::SeqCst) + 1;
        waits[n] = (c, req);
        n += 1;
        apic::send_ipi(p.apic_id.load(Ordering::Relaxed), IPI_TLB);
    }
    for &(c, req) in &waits[..n] {
        let p = percpu::cpu(c);
        let mut spins = 0u64;
        while p.tlb_ack.load(Ordering::Acquire) < req {
            // A CPU waiting for our flush while we wait for theirs: serve our own request.
            poll_tlb();
            core::hint::spin_loop();
            spins += 1;
            if spins > 400_000_000 {
                log("[SMP] WARN: TLB shootdown not acknowledged by CPU ");
                log_dec(c as u64);
                log("\r\n");
                break;
            }
        }
    }
}
