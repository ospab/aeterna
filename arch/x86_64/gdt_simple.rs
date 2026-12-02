/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab
Simple GDT implementation without external dependencies.
*/

use core::arch::asm;

#[derive(Debug, Clone, Copy)]
#[repr(C, packed)]
pub struct TaskStateSegment {
    _reserved1: u32,
    pub rsp: [u64; 3],
    _reserved2: u64,
    pub ist: [u64; 7],
    _reserved3: u64,
    _reserved4: u16,
    pub iopb_offset: u16,
}

impl TaskStateSegment {
    pub const fn new() -> Self {
        Self {
            _reserved1: 0,
            rsp: [0; 3],
            _reserved2: 0,
            ist: [0; 7],
            _reserved3: 0,
            _reserved4: 0,
            iopb_offset: core::mem::size_of::<TaskStateSegment>() as u16,
        }
    }
}

#[derive(Debug, Clone, Copy)]
#[repr(C, packed)]
pub struct GdtEntry {
    limit_low: u16,
    base_low: u16,
    base_mid: u8,
    access: u8,
    flags_limit_high: u8,
    base_high: u8,
}

impl GdtEntry {
    pub const fn new() -> Self {
        Self {
            limit_low: 0,
            base_low: 0,
            base_mid: 0,
            access: 0,
            flags_limit_high: 0,
            base_high: 0,
        }
    }

    pub fn set_code_segment(&mut self) {
        self.access = 0x9A; // Present, Ring 0, Code, Executable, Accessed
        self.flags_limit_high = 0xA0; // Granularity 4KB, 32-bit, Limit high 0xF
    }

    pub fn set_data_segment(&mut self) {
        self.access = 0x92; // Present, Ring 0, Data, Writable, Accessed
        self.flags_limit_high = 0xC0; // Granularity 4KB, 32-bit, Limit high 0xF
    }

    pub fn set_user_code_segment(&mut self) {
        self.access = 0xFA; // Present, Ring 3, Code, Executable, Accessed
        self.flags_limit_high = 0xA0; // Granularity 4KB, 64-bit, Limit high 0xF
    }

    pub fn set_user_data_segment(&mut self) {
        self.access = 0xF2; // Present, Ring 3, Data, Writable, Accessed
        self.flags_limit_high = 0xC0; // Granularity 4KB, 32-bit, Limit high 0xF
    }

    pub fn set_tss_segment(&mut self) {
        self.access = 0x89; // Present, Ring 0, TSS, Available
        self.flags_limit_high = 0x00; // TSS special case
    }
}

#[derive(Debug, Clone, Copy)]
#[repr(C, packed)]
pub struct GdtPointer {
    pub limit: u16,
    pub base: u64,
}

use super::percpu::MAX_CPUS;

pub const GDT_ENTRIES: usize = 7;
/// One GDT per CPU (each has its own TSS descriptor; a TSS can be loaded on one CPU only).
const GDT_INIT: [GdtEntry; GDT_ENTRIES] = [
    GdtEntry::new(), // 0: Null
    GdtEntry::new(), // 1: Kernel Code
    GdtEntry::new(), // 2: Kernel Data
    GdtEntry::new(), // 3: User Data
    GdtEntry::new(), // 4: User Code
    GdtEntry::new(), // 5: TSS (low)
    GdtEntry::new(), // 6: TSS (high)
];
static mut GDT: [[GdtEntry; GDT_ENTRIES]; MAX_CPUS] = [GDT_INIT; MAX_CPUS];

/// Kernel code segment selector (GDT index 1)
pub const KERNEL_CS: u16 = 0x08;
/// Kernel data segment selector (GDT index 2)
pub const KERNEL_DS: u16 = 0x10;
/// User data segment selector (GDT index 3, RPL 3)
pub const USER_DS: u16 = 0x18 | 3;
/// User code segment selector (GDT index 4, RPL 3)
pub const USER_CS: u16 = 0x20 | 3;
/// TSS segment selector (GDT index 5)
pub const TSS_SELECTOR: u16 = 0x28;

/// Bytes in the I/O permission bitmap: one bit per port, 65536 ports.
pub const IOPB_BYTES: usize = 8192;
/// `iopb_offset` when the bitmap is in use: it follows the 104-byte TSS directly.
const IOPB_ON: u16 = core::mem::size_of::<TaskStateSegment>() as u16;
/// `iopb_offset` beyond the TSS limit: no bitmap, every IN/OUT from ring 3 faults (#GP).
const IOPB_OFF: u16 = 0xFFFF;

/// The TSS followed by its I/O permission bitmap. The CPU checks the bit for each port a
/// ring-3 IN/OUT touches (IOPL stays 0, so the bitmap is the only way in); a set bit
/// means "denied". The extra final byte must be 0xFF (the CPU may read one byte past the
/// bitmap). One bitmap for the CPU: the scheduler copies the next task's bitmap in on
/// every switch to a ring-3 task, or turns it off (`IOPB_OFF`) for tasks without ports.
#[repr(C, packed)]
struct TssBlock {
    tss: TaskStateSegment,
    iopb: [u8; IOPB_BYTES + 1],
}

const TSS_INIT: TssBlock = TssBlock {
    tss: TaskStateSegment {
        _reserved1: 0,
        rsp: [0; 3],
        _reserved2: 0,
        ist: [0; 7],
        _reserved3: 0,
        _reserved4: 0,
        iopb_offset: IOPB_OFF,
    },
    iopb: [0xFF; IOPB_BYTES + 1],
};
/// One TSS (with its I/O bitmap) per CPU; each CPU touches only its own.
static mut TSS: [TssBlock; MAX_CPUS] = [TSS_INIT; MAX_CPUS];
/// Task whose bitmap is in `TSS[cpu].iopb` (pids are never reused), and how many leading
/// bytes it set (everything after them is 0xFF).
static mut IOPB_PID: [u32; MAX_CPUS] = [0; MAX_CPUS];
static mut IOPB_LEN: [usize; MAX_CPUS] = [0; MAX_CPUS];
static mut RING0_STACK: [u8; 16384] = [0; 16384];

#[inline]
fn tss_of(cpu: usize) -> &'static mut TssBlock {
    // SAFETY: each CPU only ever touches the block of its own index (cpu < MAX_CPUS).
    unsafe { &mut (*core::ptr::addr_of_mut!(TSS))[cpu] }
}

unsafe fn install_tss_descriptor(cpu: usize) {
    let tss_base = tss_of(cpu) as *const TssBlock as u64;
    let tss_limit = (core::mem::size_of::<TssBlock>() - 1) as u64;

    let low: u64 =
        (tss_limit & 0xFFFF)
        | ((tss_base & 0x00FF_FFFF) << 16)
        | (0x89u64 << 40)
        | (((tss_limit >> 16) & 0xF) << 48)
        | (((tss_base >> 24) & 0xFF) << 56);
    let high: u64 = tss_base >> 32;

    let gdt64 = core::ptr::addr_of_mut!(GDT[cpu]) as *mut u64;
    *gdt64.add(5) = low;
    *gdt64.add(6) = high;
}

/// Set the ring-0 stack the CPU switches to on a ring 3 -> ring 0 interrupt (this CPU's TSS).
pub fn set_tss_rsp0(rsp0: u64) {
    let t = tss_of(super::percpu::cpu_id());
    t.tss.rsp[0] = rsp0;
}

/// Make `bm` (hardware layout, bit set = denied; empty = no ports at all) the I/O
/// permission bitmap for ring 3. Copies only when another task's bitmap is loaded or
/// `force` is set. Called with interrupts disabled.
pub fn load_io_bitmap(pid: u32, bm: &[u8], force: bool) {
    let cpu = super::percpu::cpu_id();
    unsafe {
        let t = tss_of(cpu);
        if bm.is_empty() {
            t.tss.iopb_offset = IOPB_OFF;
            return;
        }
        if force || IOPB_PID[cpu] != pid {
            let n = bm.len().min(IOPB_BYTES);
            t.iopb[..n].copy_from_slice(&bm[..n]);
            if IOPB_LEN[cpu] > n {
                t.iopb[n..IOPB_LEN[cpu]].fill(0xFF);
            }
            IOPB_LEN[cpu] = n;
            IOPB_PID[cpu] = pid;
        }
        t.tss.iopb_offset = IOPB_ON;
    }
}

/// GDT and TSS of the boot CPU.
pub fn init() {
    let rsp0 = unsafe { (core::ptr::addr_of!(RING0_STACK) as u64) + 16384 };
    load_for_cpu(0, rsp0);
}

/// GDT and TSS of an application processor; `rsp0` is its initial kernel stack top.
pub fn init_ap(cpu: usize, rsp0: u64) {
    load_for_cpu(cpu, rsp0);
}

/// Build the GDT and TSS of `cpu`, load them on the executing CPU and reload every segment
/// register. Resets GS.base: `percpu::init_cpu` must run afterwards.
fn load_for_cpu(cpu: usize, rsp0: u64) {
    unsafe {
        let gdt = &mut (*core::ptr::addr_of_mut!(GDT))[cpu];
        // 1: Kernel Code
        gdt[1].set_code_segment();
        gdt[1].limit_low = 0xFFFF;

        // 2: Kernel Data
        gdt[2].set_data_segment();
        gdt[2].limit_low = 0xFFFF;

        // 3: User Data (Ring 3)
        gdt[3].set_user_data_segment();
        gdt[3].limit_low = 0xFFFF;

        // 4: User Code (Ring 3)
        gdt[4].set_user_code_segment();
        gdt[4].limit_low = 0xFFFF;

        // Install TSS descriptor entries (5 and 6)
        install_tss_descriptor(cpu);

        // Default ring0 stack for CPL3 -> CPL0 transitions
        tss_of(cpu).tss.rsp[0] = rsp0;

        let gdt_ptr = GdtPointer {
            limit: (core::mem::size_of::<[GdtEntry; GDT_ENTRIES]>() - 1) as u16,
            base: core::ptr::addr_of!(GDT[cpu]) as u64,
        };

        asm!("lgdt [{}]", in(reg) &gdt_ptr, options(readonly, nostack));

        // Reload CS via far return
        asm!(
            "push {cs}",        // push new CS selector
            "lea {tmp}, [rip + 2f]", 
            "push {tmp}",       
            "retfq",            
            "2:",               
            cs = in(reg) KERNEL_CS as u64,
            tmp = lateout(reg) _,
            options(preserves_flags),
        );

        // Reload all data segment registers
        asm!(
            "mov ds, {0:x}",
            "mov es, {0:x}",
            "mov fs, {0:x}",
            "mov gs, {0:x}",
            "mov ss, {0:x}",
            in(reg) KERNEL_DS as u64,
            options(nostack, preserves_flags),
        );

        // Load TSS so interrupts/exceptions from Ring 3 get a valid RSP0
        asm!(
            "ltr ax",
            in("ax") TSS_SELECTOR,
            options(nostack, preserves_flags),
        );
    }
}
