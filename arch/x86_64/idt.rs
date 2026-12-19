/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab
Interrupt Descriptor Table (IDT) and exception handlers for AETERNA microkernel.
Rewritten for proper PIC support and diagnostic output (tech-manifest п.4, п.8).
*/

use core::arch::asm;
use core::arch::naked_asm;
use bitflags::bitflags;

pub const IDT_ENTRIES: usize = 256;

#[derive(Debug, Clone, Copy)]
#[repr(C, packed)]
pub struct IdtEntry {
    offset_low: u16,
    selector: u16,
    ist: u8,
    type_attr: u8,
    offset_mid: u16,
    offset_high: u32,
    zero: u32,
}

impl IdtEntry {
    pub const fn new() -> Self {
        Self {
            offset_low: 0,
            selector: 0,
            ist: 0,
            type_attr: 0,
            offset_mid: 0,
            offset_high: 0,
            zero: 0,
        }
    }

    pub fn set_handler(&mut self, handler: u64, selector: u16, flags: &IdtFlags) {
        self.offset_low = (handler & 0xFFFF) as u16;
        self.offset_mid = ((handler >> 16) & 0xFFFF) as u16;
        self.offset_high = ((handler >> 32) & 0xFFFFFFFF) as u32;
        self.selector = selector;
        self.type_attr = flags.bits();
        self.ist = 0;
    }

    pub fn set_handler_ist(&mut self, handler: u64, selector: u16, flags: &IdtFlags, ist: u8) {
        self.set_handler(handler, selector, flags);
        self.ist = ist & 0x07;
    }
}

bitflags! {
    pub struct IdtFlags: u8 {
        const PRESENT = 1 << 7;
        const INTERRUPT_GATE = 0x0E;
        const TRAP_GATE = 0x0F;
        const TASK_GATE = 0x05;
        const RING_0 = 0x00;
        const RING_1 = 0x20;
        const RING_2 = 0x40;
        const RING_3 = 0x60;
        const SIZE = 1 << 3;
    }
}

#[repr(C, packed)]
pub struct Idt {
    entries: [IdtEntry; IDT_ENTRIES],
}

impl Idt {
    pub fn new() -> Self {
        Self {
            entries: [IdtEntry::new(); IDT_ENTRIES],
        }
    }

    pub fn set_handler(&mut self, index: usize, handler: u64, selector: u16, flags: &IdtFlags) {
        if index < IDT_ENTRIES {
            self.entries[index].set_handler(handler, selector, flags);
        }
    }

    pub fn load(&'static self) {
        let ptr = IdtPointer {
            limit: (core::mem::size_of::<Self>() - 1) as u16,
            base: self as *const _ as u64,
        };
        
        unsafe {
            asm!("lidt [{}]", in(reg) &ptr, options(readonly, nostack, preserves_flags));
        }
    }
}

#[repr(C, packed)]
struct IdtPointer {
    limit: u16,
    base: u64,
}

// ============================================================================
// Exception stack frames
// ============================================================================

/// Stack frame pushed by CPU for exceptions without error code
#[derive(Debug)]
#[repr(C)]
pub struct ExceptionStackFrame {
    pub rip: u64,
    pub cs: u64,
    pub rflags: u64,
    pub rsp: u64,
    pub ss: u64,
}

/// Saved general-purpose registers (pushed by our handler stubs)
#[derive(Debug)]
#[repr(C)]
pub struct SavedRegisters {
    pub r15: u64,
    pub r14: u64,
    pub r13: u64,
    pub r12: u64,
    pub r11: u64,
    pub r10: u64,
    pub r9: u64,
    pub r8: u64,
    pub rbp: u64,
    pub rdi: u64,
    pub rsi: u64,
    pub rdx: u64,
    pub rcx: u64,
    pub rbx: u64,
    pub rax: u64,
}

// ============================================================================
// Exception handler stubs (naked functions)
// ============================================================================

// Exception without error code: CPU pushes SS, RSP, RFLAGS, CS, RIP
macro_rules! exception_no_error {
    ($name:ident, $vector:expr) => {
        #[unsafe(naked)]
        pub extern "C" fn $name() {
            naked_asm!(
                "cld",            // Clear live DF; IRETQ restores the stacked RFLAGS.
                "push 0",         // fake error code for uniform stack layout
                "test qword ptr [rsp + 16], 3", // came from ring 3? (CS RPL)
                "jz 7f",
                "swapgs",               // ... then switch to the kernel GS base
                "7:",
                "push rax",
                "push rbx",
                "push rcx",
                "push rdx",
                "push rsi",
                "push rdi",
                "push rbp",
                "push r8",
                "push r9",
                "push r10",
                "push r11",
                "push r12",
                "push r13",
                "push r14",
                "push r15",
                "mov rdi, rsp",   // arg1: pointer to saved state
                "mov rsi, {}",    // arg2: vector number
                "call {}",
                "pop r15",
                "pop r14",
                "pop r13",
                "pop r12",
                "pop r11",
                "pop r10",
                "pop r9",
                "pop r8",
                "pop rbp",
                "pop rdi",
                "pop rsi",
                "pop rdx",
                "pop rcx",
                "pop rbx",
                "pop rax",
                "add rsp, 8",    // skip error code
                "test qword ptr [rsp + 8], 3",  // returning to ring 3 (possibly another task)?
                "jz 8f",
                "swapgs",               // ... then restore the user GS base
                "8:",
                "iretq",
                const $vector,
                sym exception_dispatch,
            );
        }
    };
}

// Exception with error code: CPU pushes SS, RSP, RFLAGS, CS, RIP, ERROR_CODE
macro_rules! exception_with_error {
    ($name:ident, $vector:expr) => {
        #[unsafe(naked)]
        pub extern "C" fn $name() {
            naked_asm!(
                "cld",
                // error code already on stack from CPU
                "test qword ptr [rsp + 16], 3", // came from ring 3? (CS RPL)
                "jz 7f",
                "swapgs",
                "7:",
                "push rax",
                "push rbx",
                "push rcx",
                "push rdx",
                "push rsi",
                "push rdi",
                "push rbp",
                "push r8",
                "push r9",
                "push r10",
                "push r11",
                "push r12",
                "push r13",
                "push r14",
                "push r15",
                "mov rdi, rsp",
                "mov rsi, {}",
                "call {}",
                "pop r15",
                "pop r14",
                "pop r13",
                "pop r12",
                "pop r11",
                "pop r10",
                "pop r9",
                "pop r8",
                "pop rbp",
                "pop rdi",
                "pop rsi",
                "pop rdx",
                "pop rcx",
                "pop rbx",
                "pop rax",
                "add rsp, 8",   // skip error code
                "test qword ptr [rsp + 8], 3",  // returning to ring 3 (possibly another task)?
                "jz 8f",
                "swapgs",               // ... then restore the user GS base
                "8:",
                "iretq",
                const $vector,
                sym exception_dispatch,
            );
        }
    };
}

// IRQ handler stub: no error code, sends EOI
// CRITICAL: saves all GPRs AND full FPU/SSE state (fxsave/fxrstor) so that
//           interrupts don't corrupt XMM registers used by DOOM rendering.
macro_rules! irq_handler {
    ($name:ident, $irq:expr) => {
        #[unsafe(naked)]
        pub extern "C" fn $name() {
            naked_asm!(
                "cld",
                "push 0",
                "test qword ptr [rsp + 16], 3", // came from ring 3? (CS RPL)
                "jz 7f",
                "swapgs",               // ... then switch to the kernel GS base
                "7:",
                "push rax",
                "push rbx",
                "push rcx",
                "push rdx",
                "push rsi",
                "push rdi",
                "push rbp",
                "push r8",
                "push r9",
                "push r10",
                "push r11",
                "push r12",
                "push r13",
                "push r14",
                "push r15",
                // ── Save FPU/SIMD state: XSAVE (64-byte aligned) or FXSAVE ──
                // rbp is already saved on the stack; re-use it as a frame ptr
                "mov rbp, rsp",        // save GPR-area pointer
                "mov rax, [rip + {xsz}]",
                "sub rsp, rax",
                "and rsp, -64",        // 64-byte alignment (xsave requirement)
                "cmp byte ptr [rip + {xen}], 0",
                "je 5f",
                // XSAVE writes only XSTATE_BV of the header; XRSTOR faults on stale reserved bytes.
                "mov qword ptr [rsp + 512], 0",
                "mov qword ptr [rsp + 520], 0",
                "mov qword ptr [rsp + 528], 0",
                "mov qword ptr [rsp + 536], 0",
                "mov qword ptr [rsp + 544], 0",
                "mov qword ptr [rsp + 552], 0",
                "mov qword ptr [rsp + 560], 0",
                "mov qword ptr [rsp + 568], 0",
                "mov eax, [rip + {xlo}]",
                "mov edx, [rip + {xhi}]",
                "xsave [rsp]",
                "jmp 6f",
                "5:",
                "fxsave [rsp]",
                "6:",
                "mov rdi, rbp",        // saved_state = GPR save area
                "mov rsi, {}",
                "mov rdx, rsp",        // fx_area = FPU/SIMD save area
                "call {}",
                // ── Restore FPU/SIMD state ──
                "cmp byte ptr [rip + {xen}], 0",
                "je 3f",
                "mov eax, [rip + {xlo}]",
                "mov edx, [rip + {xhi}]",
                "xrstor [rsp]",
                "jmp 4f",
                "3:",
                "fxrstor [rsp]",
                "4:",
                "mov rsp, rbp",        // restore exact pre-save RSP
                "pop r15",
                "pop r14",
                "pop r13",
                "pop r12",
                "pop r11",
                "pop r10",
                "pop r9",
                "pop r8",
                "pop rbp",
                "pop rdi",
                "pop rsi",
                "pop rdx",
                "pop rcx",
                "pop rbx",
                "pop rax",
                "add rsp, 8",
                "test qword ptr [rsp + 8], 3",  // returning to ring 3 (possibly another task)?
                "jz 8f",
                "swapgs",               // ... then restore the user GS base
                "8:",
                "iretq",
                const $irq,
                sym irq_dispatch,
                xsz = sym crate::arch::x86_64::init::XSAVE_AREA_SIZE,
                xen = sym crate::arch::x86_64::init::XSAVE_ENABLED,
                xlo = sym crate::arch::x86_64::init::XSAVE_MASK_LO,
                xhi = sym crate::arch::x86_64::init::XSAVE_MASK_HI,
            );
        }
    };
}

// ============================================================================
// Exception handlers (vectors 0-31)
// ============================================================================

exception_no_error!(exc_divide_error, 0u64);
exception_no_error!(exc_debug, 1u64);
exception_no_error!(exc_nmi, 2u64);
exception_no_error!(exc_breakpoint, 3u64);
exception_no_error!(exc_overflow, 4u64);
exception_no_error!(exc_bound_range, 5u64);
exception_no_error!(exc_invalid_opcode, 6u64);
exception_no_error!(exc_device_not_available, 7u64);
exception_with_error!(exc_double_fault, 8u64);
exception_with_error!(exc_invalid_tss, 10u64);
exception_with_error!(exc_segment_not_present, 11u64);
exception_with_error!(exc_stack_segment, 12u64);
exception_with_error!(exc_general_protection, 13u64);
exception_with_error!(exc_page_fault, 14u64);
exception_no_error!(exc_x87_fpu, 16u64);
exception_with_error!(exc_alignment_check, 17u64);
exception_no_error!(exc_machine_check, 18u64);
exception_no_error!(exc_simd_fp, 19u64);
exception_no_error!(exc_virtualization, 20u64);
exception_with_error!(exc_control_protection, 21u64);
exception_no_error!(exc_hypervisor_injection, 28u64);
exception_with_error!(exc_vmm_communication, 29u64);
exception_with_error!(exc_security, 30u64);

// ============================================================================
// IRQ handlers (vectors 32-47 = IRQ 0-15)
// ============================================================================

irq_handler!(irq_timer, 0u64);
irq_handler!(irq_keyboard, 1u64);
irq_handler!(irq_cascade, 2u64);

// ── APIC one-shot timer: vector 48, NOT routed through PIC ──────────────────
/// Raw APIC timer ISR stub — saves GPRs + FPU/SSE, calls dispatch, restores, iretq.
#[unsafe(naked)]
pub extern "C" fn apic_timer_isr() {
    naked_asm!(
        "cld",
        "push 0",
        "test qword ptr [rsp + 16], 3", // came from ring 3? (CS RPL)
        "jz 7f",
        "swapgs",               // ... then switch to the kernel GS base
        "7:",
        "push rax",
        "push rbx",
        "push rcx",
        "push rdx",
        "push rsi",
        "push rdi",
        "push rbp",
        "push r8",
        "push r9",
        "push r10",
        "push r11",
        "push r12",
        "push r13",
        "push r14",
        "push r15",
        // ── Save FPU/SIMD state: XSAVE (64-byte aligned) or FXSAVE ──
        "mov rbp, rsp",        // save GPR-area pointer
        "mov rax, [rip + {xsz}]",
        "sub rsp, rax",
        "and rsp, -64",        // 64-byte alignment (xsave requirement)
        "cmp byte ptr [rip + {xen}], 0",
        "je 5f",
        // XSAVE writes only XSTATE_BV of the header; XRSTOR faults on stale reserved bytes.
        "mov qword ptr [rsp + 512], 0",
        "mov qword ptr [rsp + 520], 0",
        "mov qword ptr [rsp + 528], 0",
        "mov qword ptr [rsp + 536], 0",
        "mov qword ptr [rsp + 544], 0",
        "mov qword ptr [rsp + 552], 0",
        "mov qword ptr [rsp + 560], 0",
        "mov qword ptr [rsp + 568], 0",
        "mov eax, [rip + {xlo}]",
        "mov edx, [rip + {xhi}]",
        "xsave [rsp]",
        "jmp 6f",
        "5:",
        "fxsave [rsp]",
        "6:",
        "mov rdi, rbp",        // saved_state = GPR save area
        "mov rsi, rsp",        // fx_area = FPU/SIMD save area
        "call {}",
        // ── Restore FPU/SIMD state ──
        "cmp byte ptr [rip + {xen}], 0",
        "je 3f",
        "mov eax, [rip + {xlo}]",
        "mov edx, [rip + {xhi}]",
        "xrstor [rsp]",
        "jmp 4f",
        "3:",
        "fxrstor [rsp]",
        "4:",
        "mov rsp, rbp",        // restore exact pre-save RSP
        "pop r15",
        "pop r14",
        "pop r13",
        "pop r12",
        "pop r11",
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rbp",
        "pop rdi",
        "pop rsi",
        "pop rdx",
        "pop rcx",
        "pop rbx",
        "pop rax",
        "add rsp, 8",
        "test qword ptr [rsp + 8], 3",  // returning to ring 3 (possibly another task)?
        "jz 8f",
        "swapgs",               // ... then restore the user GS base
        "8:",
        "iretq",
        sym apic_timer_dispatch,
        xsz = sym crate::arch::x86_64::init::XSAVE_AREA_SIZE,
        xen = sym crate::arch::x86_64::init::XSAVE_ENABLED,
        xlo = sym crate::arch::x86_64::init::XSAVE_MASK_LO,
        xhi = sym crate::arch::x86_64::init::XSAVE_MASK_HI,
    );
}

/// Dispatcher called from `apic_timer_isr`.
/// Re-arms a 1 ms one-shot, drives scheduler preemption, ACKs APIC.
extern "C" fn apic_timer_dispatch(saved_state: *mut u8, fx_area: *mut u8) {
    // ACK the APIC *first* so the CPU can take the next interrupt.
    crate::arch::x86_64::apic::send_eoi();

    // Application processors run the timer periodic and only drive the scheduler: the tick
    // counter, the audio hook and the one-shot re-arm belong to the boot CPU.
    if crate::arch::x86_64::percpu::cpu_id() != 0 {
        crate::core::scheduler::on_timer_irq(saved_state as *mut u8, fx_area);
        return;
    }

    // Re-arm: fire again in 1 ms (gives 1 kHz preemption rate when idle,
    // but NIC IRQs will still land on separate PIC-routed vectors).
    if !crate::arch::x86_64::apic::is_periodic() {
        crate::arch::x86_64::apic::one_shot_us(1_000);
    }
    crate::arch::x86_64::irq::count_timer();

    // The PIT is off or absent: the 100 Hz tick counter goes on from here.
    if !PIT_ALIVE.load(core::sync::atomic::Ordering::Relaxed) {
        use core::sync::atomic::Ordering::Relaxed;
        // Only the timer interrupt writes these, so load + store is enough.
        let ticks = TIMER_TICKS.load(Relaxed);
        let next = match crate::arch::x86_64::tsc::ticks_100hz() {
            // By the clock and not by the number of interrupts: a virtual machine gets fewer
            // of them than it asks for (a Windows host gives 64 a second to a hidden window).
            Some(t) => {
                if TICK_OFFSET.load(Relaxed) == u64::MAX {
                    TICK_OFFSET.store(ticks.wrapping_sub(t) & (u64::MAX >> 1), Relaxed);
                }
                // 63 bits: the offset is never the mark for "not set".
                t.wrapping_add(TICK_OFFSET.load(Relaxed)) & (u64::MAX >> 1)
            }
            None => {
                let sub = (APIC_SUBTICKS.load(Relaxed) + 1) % 10;
                APIC_SUBTICKS.store(sub, Relaxed);
                ticks + (sub == 0) as u64
            }
        };
        if next > ticks {
            TIMER_TICKS.store(next, Relaxed);
            crate::drivers::audio::timer_tick();
        }
    }

    // Drive scheduler context switch — same interface as PIT handler.
    crate::core::scheduler::on_timer_irq(saved_state as *mut u8, fx_area);
}

// ── Inter-processor interrupts (smp.rs): same stub as the APIC timer, own dispatcher ──
macro_rules! ipi_stub {
    ($name:ident, $dispatch:ident) => {
        #[unsafe(naked)]
        pub extern "C" fn $name() {
            naked_asm!(
                "cld",
                "push 0",
                "test qword ptr [rsp + 16], 3", // came from ring 3? (CS RPL)
                "jz 7f",
                "swapgs",
                "7:",
                "push rax",
                "push rbx",
                "push rcx",
                "push rdx",
                "push rsi",
                "push rdi",
                "push rbp",
                "push r8",
                "push r9",
                "push r10",
                "push r11",
                "push r12",
                "push r13",
                "push r14",
                "push r15",
                "mov rbp, rsp",
                "mov rax, [rip + {xsz}]",
                "sub rsp, rax",
                "and rsp, -64",
                "cmp byte ptr [rip + {xen}], 0",
                "je 5f",
                "mov qword ptr [rsp + 512], 0",
                "mov qword ptr [rsp + 520], 0",
                "mov qword ptr [rsp + 528], 0",
                "mov qword ptr [rsp + 536], 0",
                "mov qword ptr [rsp + 544], 0",
                "mov qword ptr [rsp + 552], 0",
                "mov qword ptr [rsp + 560], 0",
                "mov qword ptr [rsp + 568], 0",
                "mov eax, [rip + {xlo}]",
                "mov edx, [rip + {xhi}]",
                "xsave [rsp]",
                "jmp 6f",
                "5:",
                "fxsave [rsp]",
                "6:",
                "mov rdi, rbp",
                "mov rsi, rsp",
                "call {disp}",
                "cmp byte ptr [rip + {xen}], 0",
                "je 3f",
                "mov eax, [rip + {xlo}]",
                "mov edx, [rip + {xhi}]",
                "xrstor [rsp]",
                "jmp 4f",
                "3:",
                "fxrstor [rsp]",
                "4:",
                "mov rsp, rbp",
                "pop r15",
                "pop r14",
                "pop r13",
                "pop r12",
                "pop r11",
                "pop r10",
                "pop r9",
                "pop r8",
                "pop rbp",
                "pop rdi",
                "pop rsi",
                "pop rdx",
                "pop rcx",
                "pop rbx",
                "pop rax",
                "add rsp, 8",
                "test qword ptr [rsp + 8], 3",
                "jz 8f",
                "swapgs",
                "8:",
                "iretq",
                disp = sym $dispatch,
                xsz = sym crate::arch::x86_64::init::XSAVE_AREA_SIZE,
                xen = sym crate::arch::x86_64::init::XSAVE_ENABLED,
                xlo = sym crate::arch::x86_64::init::XSAVE_MASK_LO,
                xhi = sym crate::arch::x86_64::init::XSAVE_MASK_HI,
            );
        }
    };
}

ipi_stub!(ipi_resched_isr, ipi_resched_dispatch);
ipi_stub!(ipi_tlb_isr, ipi_tlb_dispatch);
ipi_stub!(ipi_stop_isr, ipi_stop_dispatch);

/// Reschedule IPI: run a scheduler pass (a task became runnable for this CPU).
extern "C" fn ipi_resched_dispatch(saved_state: *mut u8, fx_area: *mut u8) {
    crate::arch::x86_64::apic::send_eoi();
    crate::arch::x86_64::percpu::this().ipis.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    crate::core::scheduler::on_ipi(saved_state, fx_area);
}

/// TLB shootdown IPI: flush this CPU's TLB and acknowledge.
extern "C" fn ipi_tlb_dispatch(_saved_state: *mut u8, _fx_area: *mut u8) {
    crate::arch::x86_64::apic::send_eoi();
    crate::arch::x86_64::percpu::this().ipis.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
    crate::arch::x86_64::smp::poll_tlb();
}

/// Stop IPI (sent by a panicking CPU): halt this CPU for good.
extern "C" fn ipi_stop_dispatch(_saved_state: *mut u8, _fx_area: *mut u8) {
    crate::arch::x86_64::apic::send_eoi();
    loop {
        // SAFETY: parks the CPU.
        unsafe { asm!("cli; hlt", options(nomem, nostack)) };
    }
}

irq_handler!(irq_com2, 3u64);
irq_handler!(irq_com1, 4u64);
irq_handler!(irq_lpt2, 5u64);
irq_handler!(irq_floppy, 6u64);
irq_handler!(irq_lpt1, 7u64);
irq_handler!(irq_rtc, 8u64);
irq_handler!(irq_free1, 9u64);
irq_handler!(irq_free2, 10u64);
irq_handler!(irq_free3, 11u64);
irq_handler!(irq_mouse, 12u64);
irq_handler!(irq_fpu, 13u64);
irq_handler!(irq_primary_ata, 14u64);
irq_handler!(irq_secondary_ata, 15u64);

// ============================================================================
// Dispatch functions (called from assembly stubs)
// ============================================================================

/// Exception names for diagnostic output
static EXCEPTION_NAMES: [&str; 32] = [
    "Divide Error (#DE)",
    "Debug (#DB)",
    "NMI",
    "Breakpoint (#BP)",
    "Overflow (#OF)",
    "Bound Range (#BR)",
    "Invalid Opcode (#UD)",
    "Device Not Available (#NM)",
    "Double Fault (#DF)",
    "Coprocessor Segment Overrun",
    "Invalid TSS (#TS)",
    "Segment Not Present (#NP)",
    "Stack-Segment Fault (#SS)",
    "General Protection (#GP)",
    "Page Fault (#PF)",
    "Reserved",
    "x87 FPU Error (#MF)",
    "Alignment Check (#AC)",
    "Machine Check (#MC)",
    "SIMD FP Exception (#XM)",
    "Virtualization (#VE)",
    "Control Protection (#CP)",
    "Reserved",
    "Reserved",
    "Reserved",
    "Reserved",
    "Reserved",
    "Reserved",
    "Hypervisor Injection (#HV)",
    "VMM Communication (#VC)",
    "Security Exception (#SX)",
    "Reserved",
];

/// Main exception dispatcher - handles ring-3 faults gracefully, panics on ring-0.
/// Stack layout at entry: [r15..rax] [error_code] [rip] [cs] [rflags] [rsp] [ss]
/// Offsets (u64): r15=0..rax=14, error_code=15, RIP=16, CS=17, RFLAGS=18, RSP=19, SS=20
extern "C" fn exception_dispatch(saved_state: *mut u8, vector: u64) {
    let name = if (vector as usize) < EXCEPTION_NAMES.len() {
        EXCEPTION_NAMES[vector as usize]
    } else {
        "Unknown Exception"
    };

    // Extract fault context from saved stack frame
    let error_code: u64;
    let fault_rip: u64;
    let fault_rsp: u64;
    let fault_cs: u64;
    unsafe {
        let base = saved_state as *const u64;
        error_code = *base.add(15); // error code at offset 15
        fault_rip  = *base.add(16); // RIP at offset 16
        fault_cs   = *base.add(17); // CS  at offset 17
        fault_rsp  = *base.add(19); // RSP at offset 19
    }

    // Page fault inside copy_from_user/copy_to_user: the user passed a bad pointer.
    // Resume at the copy routine's fixup label, which reports the failure to the syscall.
    if vector == 14 && fault_cs & 3 == 0 {
        if let Some(fixup) = crate::mm::usercopy::fixup_for(fault_rip) {
            unsafe { *(saved_state as *mut u64).add(16) = fixup };
            return;
        }
    }

    // ── Ring-3 process fault: kill process, yield to next ready task ──
    if fault_cs & 3 != 0 {
        let pid = crate::core::scheduler::current_task_id();

        // Page fault (#PF, vector 14): CR2 holds the faulting virtual address.
        // All other exceptions: use the faulting RIP as the address.
        let fault_addr = if vector == 14 {
            let cr2: u64;
            unsafe { core::arch::asm!("mov {}, cr2", out(reg) cr2, options(nomem, nostack)); }
            cr2
        } else {
            fault_rip
        };

        crate::arch::x86_64::serial::write_str("[CRITICAL] Process ");
        serial_dec(pid as u64);
        crate::arch::x86_64::serial::write_str(" ");
        crate::arch::x86_64::serial::write_str(name);
        crate::arch::x86_64::serial::write_str(" at 0x");
        serial_hex(fault_addr);
        crate::arch::x86_64::serial::write_str(" (rip 0x");
        serial_hex(fault_rip);
        crate::arch::x86_64::serial::write_str(" rsp 0x");
        serial_hex(fault_rsp);
        crate::arch::x86_64::serial::write_str(" error 0x");
        serial_hex(error_code);
        crate::arch::x86_64::serial::write_str("). Terminating.\r\n");

        // The framebuffer belongs to the legacy subsystems: only the boot CPU draws on it.
        if crate::arch::x86_64::percpu::cpu_id() == 0 {
            crate::arch::x86_64::panic::report_process_fault(pid as u64, name, fault_addr);
        }
        crate::core::scheduler::exit_pid(pid);

        // Patch saved_state so iretq resumes the next ready task instead of
        // returning into the now-dead process's faulting instruction.
        crate::core::scheduler::on_timer_irq(saved_state, core::ptr::null_mut());
        return;
    }

    // ── Ring-0 exception: fatal kernel panic ──
    crate::arch::x86_64::serial::write_str("\r\n[FATAL] CPU Exception: ");
    crate::arch::x86_64::serial::write_str(name);
    crate::arch::x86_64::serial::write_str(" (vector ");
    serial_dec(vector);
    crate::arch::x86_64::serial::write_str(")\r\n");

    crate::arch::x86_64::serial::write_str("  Error code: 0x");
    serial_hex(error_code);
    crate::arch::x86_64::serial::write_str("\r\n");

    crate::arch::x86_64::serial::write_str("  Fault RIP:  0x");
    serial_hex(fault_rip);
    crate::arch::x86_64::serial::write_str("\r\n");

    crate::arch::x86_64::serial::write_str("  Fault RSP:  0x");
    serial_hex(fault_rsp);
    crate::arch::x86_64::serial::write_str("\r\n");

    let cr2 = if vector == 14 {
        let v: u64;
        unsafe { core::arch::asm!("mov {}, cr2", out(reg) v, options(nomem, nostack)); }
        v
    } else {
        0
    };
    crate::arch::x86_64::panic::record_exception(crate::arch::x86_64::panic::ExceptionInfo {
        name,
        vector,
        error_code,
        rip: fault_rip,
        rsp: fault_rsp,
        cs: fault_cs,
        cr2,
    });
    panic!("CPU Exception");
}

/// IRQ dispatcher - handles hardware interrupts, sends EOI
extern "C" fn irq_dispatch(saved_state: *const u8, irq: u64, fx_area: *mut u8) {
    // ACPI SCI can be routed to any IRQ (FADT.sci_interrupt, typically 9).
    // Handle it first so the power button is processed regardless of which
    // IRQ slot the firmware chose.
    if crate::acpi::is_sci_irq(irq as u8) {
        crate::acpi::handle_sci();
        crate::arch::x86_64::pic::send_eoi(irq as u8);
        return;
    }

    // A line handed to a ring-3 driver (Interrupt object): masked and delivered as a
    // notification; the driver unmasks it with irq_ack.
    if crate::core::object::irq_fire(irq as u8) {
        crate::arch::x86_64::irq::count_legacy(32 + irq as u8);
        crate::arch::x86_64::pic::send_eoi(irq as u8);
        return;
    }

    // Handlers registered through the irq registry (NIC INTx, ...) replace the static arms below.
    if crate::arch::x86_64::irq::dispatch(32 + irq as u8) {
        crate::arch::x86_64::pic::send_eoi(irq as u8);
        return;
    }

    match irq {
        0 => {
            // Timer interrupt - tick counter
            TIMER_TICKS.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
            // Audio: wipe played ring data / keep DMA alive (try-lock, cheap)
            crate::drivers::audio::timer_tick();
            crate::core::scheduler::on_timer_irq(saved_state as *mut u8, fx_area);
        }
        1 => {
            // Keyboard interrupt - read scancode and buffer it
            let scancode: u8;
            // SAFETY: reads the PS/2 data port, which acknowledges the byte.
            unsafe { asm!("in al, dx", in("dx") 0x60u16, out("al") scancode, options(nomem, nostack)) };
            crate::arch::x86_64::keyboard::irq_scancode(scancode); // Ctrl+C flag

            // Store in ring buffer for keyboard driver to pick up
            kb_push(scancode);
        }
        5 => {
            // IRQ 5: AC97 (QEMU default) or ES1371 (VMware default)
            crate::drivers::audio::handle_ac97_irq();
            crate::drivers::audio::handle_es1371_irq();
        }
        7 => {
            // IRQ 7: spurious LPT1 / also used by some PCI audio
            crate::drivers::audio::handle_es1371_irq();
        }
        9 | 10 | 11 => {
            // Network IRQ — dispatch to the active NIC driver
            crate::userspace::net::handle_net_irq();
            NET_IRQ_PENDING.store(true, core::sync::atomic::Ordering::Release);
            // Also dispatch to audio if the ES1371 was assigned one of these IRQs
            crate::drivers::audio::handle_es1371_irq();
        }
        14 => {
            // Primary ATA (IRQ 14) — MUST read status register to de-assert the IRQ line.
            // Without this, the drive keeps the line high → interrupt storm → CPU starved.
            unsafe {
                asm!("in al, dx", in("dx") 0x1F7u16, out("al") _, options(nomem, nostack));
            }
        }
        15 => {
            // Secondary ATA (IRQ 15) — same: read status to clear interrupt.
            unsafe {
                asm!("in al, dx", in("dx") 0x177u16, out("al") _, options(nomem, nostack));
            }
        }
        12 => {
            // PS/2 Mouse
            crate::arch::x86_64::mouse::handle_irq();
        }
        _ => {
            // Other IRQs - ignore for now
        }
    }

    // Send EOI to PIC
    crate::arch::x86_64::pic::send_eoi(irq as u8);
}

// ============================================================================
// Timer
// ============================================================================

static TIMER_TICKS: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// False when the PIT gives no interrupts or is masked; the 1 ms APIC timer then also
/// advances the 100 Hz tick counter: from the TSC, or every 10th interrupt when the TSC
/// frequency is not known.
pub static PIT_ALIVE: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(true);
/// Ticks minus TSC ticks at the moment the APIC timer took over; all ones: not yet.
static TICK_OFFSET: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(u64::MAX);
static APIC_SUBTICKS: core::sync::atomic::AtomicU32 = core::sync::atomic::AtomicU32::new(0);

/// Get current timer tick count
pub fn timer_ticks() -> u64 {
    TIMER_TICKS.load(core::sync::atomic::Ordering::Relaxed)
}

// ============================================================================
// Network IRQ flag
// ============================================================================

static NET_IRQ_PENDING: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Check and clear network IRQ pending flag.
/// Returns `true` if at least one NIC IRQ arrived since the last call.
pub fn net_irq_pending() -> bool {
    NET_IRQ_PENDING.swap(false, core::sync::atomic::Ordering::AcqRel)
}

/// Alias consumed by the network wait loops — see `net::icmp::wait_reply()`.
#[inline(always)]
pub fn take_net_irq() -> bool { net_irq_pending() }

// ============================================================================
// Keyboard IRQ buffer
// ============================================================================

const KB_BUFFER_SIZE: usize = 256; // must be power of 2

/// Scancode ring. Written by the keyboard IRQ and by the USB HID path (task context),
/// read by the console: lock class DEV, IRQ-safe.
struct KbRing {
    buf: [u8; KB_BUFFER_SIZE],
    write: usize,
    read: usize,
}

static KB_RING: crate::core::sync::IrqSpinLock<KbRing> = crate::core::sync::IrqSpinLock::new(
    "KB",
    crate::core::sync::rank::DEV,
    KbRing { buf: [0; KB_BUFFER_SIZE], write: 0, read: 0 },
);

fn kb_push(scancode: u8) {
    let mut r = KB_RING.lock();
    let w = r.write & (KB_BUFFER_SIZE - 1);
    r.buf[w] = scancode;
    r.write = r.write.wrapping_add(1);
}

/// Read a scancode from the IRQ keyboard buffer (non-blocking)
pub fn kb_irq_read() -> Option<u8> {
    let mut r = KB_RING.lock();
    if r.read == r.write {
        None
    } else {
        let idx = r.read & (KB_BUFFER_SIZE - 1);
        let sc = r.buf[idx];
        r.read = r.read.wrapping_add(1);
        Some(sc)
    }
}

/// Write a scancode into the keyboard ring buffer (for USB HID injection).
/// Called by the XHCI driver to feed translated scancodes into the same
/// pipeline used by the PS/2 keyboard IRQ handler.
pub fn kb_buffer_write(scancode: u8) {
    crate::arch::x86_64::keyboard::irq_scancode(scancode); // Ctrl+C flag
    kb_push(scancode);
}

// ============================================================================
// Helper functions
// ============================================================================

fn serial_hex(val: u64) {
    const HEX: [u8; 16] = *b"0123456789ABCDEF";
    let mut buf = [0u8; 16];
    let mut v = val;
    for i in (0..16).rev() {
        buf[i] = HEX[(v & 0xF) as usize];
        v >>= 4;
    }
    for b in buf {
        crate::arch::x86_64::serial::write_byte(b);
    }
}

fn serial_dec(mut val: u64) {
    if val == 0 {
        crate::arch::x86_64::serial::write_byte(b'0');
        return;
    }
    let mut buf = [0u8; 20];
    let mut i = 0;
    while val > 0 {
        buf[i] = b'0' + (val % 10) as u8;
        val /= 10;
        i += 1;
    }
    for j in (0..i).rev() {
        crate::arch::x86_64::serial::write_byte(buf[j]);
    }
}

#[allow(dead_code)]
fn draw_hex_fb(val: u64) {
    const HEX: [u8; 16] = *b"0123456789ABCDEF";
    let mut v = val;
    let mut buf = [0u8; 16];
    for i in (0..16).rev() {
        buf[i] = HEX[(v & 0xF) as usize];
        v >>= 4;
    }
    for b in buf {
        crate::arch::x86_64::framebuffer::draw_char(b as char, 0x00FFFFFF, 0x00000000);
    }
}

// ============================================================================
// IDT initialization
// ============================================================================

static IDT_LIMIT: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);
static IDT_BASE: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

/// Load the (shared) IDT on an application processor.
pub fn load_on_ap() {
    let ptr = IdtPointer {
        limit: IDT_LIMIT.load(core::sync::atomic::Ordering::Relaxed) as u16,
        base: IDT_BASE.load(core::sync::atomic::Ordering::Relaxed),
    };
    // SAFETY: the table was built and loaded by the boot CPU before any AP started.
    unsafe { asm!("lidt [{}]", in(reg) &ptr, options(readonly, nostack, preserves_flags)) };
}

pub fn init() {
    crate::arch::x86_64::serial::write_str("[CPU] IDT init...\r\n");
    
    static mut IDT: Option<Idt> = None;
    
    let flags = IdtFlags::PRESENT | IdtFlags::INTERRUPT_GATE | IdtFlags::RING_0;
    
    unsafe {
        IDT = Some(Idt::new());
        let idt = IDT.as_mut().unwrap();
        
        // Exception handlers (vectors 0-31)
        idt.set_handler(0, exc_divide_error as *const () as u64, 0x08, &flags);
        idt.set_handler(1, exc_debug as *const () as u64, 0x08, &flags);
        idt.set_handler(2, exc_nmi as *const () as u64, 0x08, &flags);
        idt.set_handler(3, exc_breakpoint as *const () as u64, 0x08, &flags);
        idt.set_handler(4, exc_overflow as *const () as u64, 0x08, &flags);
        idt.set_handler(5, exc_bound_range as *const () as u64, 0x08, &flags);
        idt.set_handler(6, exc_invalid_opcode as *const () as u64, 0x08, &flags);
        idt.set_handler(7, exc_device_not_available as *const () as u64, 0x08, &flags);
        idt.set_handler(8, exc_double_fault as *const () as u64, 0x08, &flags);
        idt.set_handler(10, exc_invalid_tss as *const () as u64, 0x08, &flags);
        idt.set_handler(11, exc_segment_not_present as *const () as u64, 0x08, &flags);
        idt.set_handler(12, exc_stack_segment as *const () as u64, 0x08, &flags);
        idt.set_handler(13, exc_general_protection as *const () as u64, 0x08, &flags);
        idt.set_handler(14, exc_page_fault as *const () as u64, 0x08, &flags);
        idt.set_handler(16, exc_x87_fpu as *const () as u64, 0x08, &flags);
        idt.set_handler(17, exc_alignment_check as *const () as u64, 0x08, &flags);
        idt.set_handler(18, exc_machine_check as *const () as u64, 0x08, &flags);
        idt.set_handler(19, exc_simd_fp as *const () as u64, 0x08, &flags);
        idt.set_handler(20, exc_virtualization as *const () as u64, 0x08, &flags);
        idt.set_handler(21, exc_control_protection as *const () as u64, 0x08, &flags);
        idt.set_handler(28, exc_hypervisor_injection as *const () as u64, 0x08, &flags);
        idt.set_handler(29, exc_vmm_communication as *const () as u64, 0x08, &flags);
        idt.set_handler(30, exc_security as *const () as u64, 0x08, &flags);
        
        // IRQ handlers (IRQ 0-15 -> IDT 32-47)
        idt.set_handler(32, irq_timer as *const () as u64, 0x08, &flags);
        idt.set_handler(33, irq_keyboard as *const () as u64, 0x08, &flags);
        idt.set_handler(34, irq_cascade as *const () as u64, 0x08, &flags);
        idt.set_handler(35, irq_com2 as *const () as u64, 0x08, &flags);
        idt.set_handler(36, irq_com1 as *const () as u64, 0x08, &flags);
        idt.set_handler(37, irq_lpt2 as *const () as u64, 0x08, &flags);
        idt.set_handler(38, irq_floppy as *const () as u64, 0x08, &flags);
        idt.set_handler(39, irq_lpt1 as *const () as u64, 0x08, &flags);
        idt.set_handler(40, irq_rtc as *const () as u64, 0x08, &flags);
        idt.set_handler(41, irq_free1 as *const () as u64, 0x08, &flags);
        idt.set_handler(42, irq_free2 as *const () as u64, 0x08, &flags);
        idt.set_handler(43, irq_free3 as *const () as u64, 0x08, &flags);
        idt.set_handler(44, irq_mouse as *const () as u64, 0x08, &flags);
        idt.set_handler(45, irq_fpu as *const () as u64, 0x08, &flags);
        idt.set_handler(46, irq_primary_ata as *const () as u64, 0x08, &flags);
        idt.set_handler(47, irq_secondary_ata as *const () as u64, 0x08, &flags);

        // APIC one-shot timer (vector 48) — set here; only fires after apic::init_timer()
        idt.set_handler(48, apic_timer_isr as *const () as u64, 0x08, &flags);

        // Dynamic vectors (PCI INTx above GSI 15, MSI, MSI-X) and the spurious vector
        crate::arch::x86_64::irq::install(&mut |v, addr| idt.set_handler(v, addr, 0x08, &flags));

        // Inter-processor interrupts (smp.rs)
        idt.set_handler(crate::arch::x86_64::smp::IPI_RESCHED as usize, ipi_resched_isr as *const () as u64, 0x08, &flags);
        idt.set_handler(crate::arch::x86_64::smp::IPI_TLB as usize, ipi_tlb_isr as *const () as u64, 0x08, &flags);
        idt.set_handler(crate::arch::x86_64::smp::IPI_STOP as usize, ipi_stop_isr as *const () as u64, 0x08, &flags);

        // Load IDT
        idt.load();
        IDT_LIMIT.store((core::mem::size_of::<Idt>() - 1) as u64, core::sync::atomic::Ordering::Relaxed);
        IDT_BASE.store(idt as *const Idt as u64, core::sync::atomic::Ordering::Relaxed);
    }
    
    crate::arch::x86_64::serial::write_str("[CPU] IDT loaded (exceptions 0-31, IRQ 0-15)\r\n");
}
/// Registry handler for NIC interrupts (INTx or MSI): run the active driver's handler
/// and wake the network wait loops.
pub fn net_irq_handler(_vector: u8, _ctx: usize) {
    crate::userspace::net::handle_net_irq();
    NET_IRQ_PENDING.store(true, core::sync::atomic::Ordering::Release);
}
