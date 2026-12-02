/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab
Boot progress squares ("POST codes") drawn straight into the boot framebuffer.

They work before the serial port, the IDT and the kernel's own console exist, so a machine
that hangs early (and has no COM1) still shows how far the kernel got. Square N is drawn
when step N starts, in a row across the middle of the screen (side 1/32 of the width); the
first framebuffer clear wipes them. The steps are listed in docs/en/boot.md ("Boot progress squares").
*/
use core::sync::atomic::{AtomicU64, Ordering};

static FB: AtomicU64 = AtomicU64::new(0);
static PITCH: AtomicU64 = AtomicU64::new(0);
static WIDTH: AtomicU64 = AtomicU64::new(0);

/// Kernel entry reached (first instruction of `_start` after the loader's jump).
pub const ENTRY: u32 = 1;
/// BootInfo checked; about to enable NX and write protection.
pub const NX_WP: u32 = 2;
/// About to remove the loader's identity map (lower half).
pub const LOWER_HALF: u32 = 3;
/// About to copy the boot data (command line, framebuffer, memory map, modules).
pub const BOOTINFO: u32 = 4;
/// About to enable SSE.
pub const SSE: u32 = 5;
/// About to probe the serial port.
pub const SERIAL: u32 = 6;
/// About to set up the kernel's framebuffer console.
pub const FRAMEBUFFER: u32 = 7;

/// Square side in pixels: 1/32 of the screen width (60 px at 1920), at least 24.
static SIZE: AtomicU64 = AtomicU64::new(0);
/// Top edge of the row: the middle of the screen, below the loader's text.
static TOP: AtomicU64 = AtomicU64::new(0);

/// Take the framebuffer from the loader's BootInfo (physical `info_phys`, mapped at `hhdm`).
///
/// # Safety
/// `info_phys + hhdm` must point at a valid BootInfo from ospab-boot.
pub unsafe fn setup(info_phys: u64, hhdm: u64) {
    let info = &*((info_phys + hhdm) as *const super::ospab_proto::BootInfo);
    set_pat();
    let fb = &info.framebuffer;
    if fb.phys_addr == 0 || fb.bpp != 32 || fb.width < 200 || fb.height < 40 {
        return;
    }
    PITCH.store(fb.pitch, Ordering::Relaxed);
    WIDTH.store(fb.width, Ordering::Relaxed);
    SIZE.store((fb.width / 32).max(24), Ordering::Relaxed);
    TOP.store(fb.height / 2, Ordering::Relaxed);
    FB.store(fb.phys_addr + hhdm, Ordering::Relaxed);
    // Square 1 before the remap below, so a hang in the remap still shows one square.
    mark(ENTRY);
    map_write_combining(fb.phys_addr + hhdm, fb.pitch * fb.height, hhdm);
}

/// PAT with entry 1 = write-combining (WC) instead of write-through; the other entries keep
/// their power-on values (0 WB, 2 UC-, 3 UC, 4-7 the same again). A page with only PWT set
/// selects entry 1. Every CPU must load the same value (smp.rs calls this on each AP).
pub const PAT_VALUE: u64 = 0x0007_0406_0007_0106;

/// Load `PAT_VALUE` into IA32_PAT on this CPU.
pub fn set_pat() {
    // SAFETY: IA32_PAT (0x277) exists on every x86-64 CPU; only entry 1 changes, and no
    // mapping uses PWT alone before `map_write_combining`.
    unsafe {
        core::arch::asm!("wrmsr", in("ecx") 0x277u32, in("eax") PAT_VALUE as u32,
                         in("edx") (PAT_VALUE >> 32) as u32, options(nomem, nostack));
    }
}

/// Make the HHDM view of the framebuffer write-combining.
///
/// The loader maps it like RAM (write-back). On machines whose MTRRs do not mark the
/// framebuffer uncached, every pixel the kernel writes then stays in the CPU cache and the
/// screen never changes. Linux maps the EFI framebuffer WC for the same reason.
///
/// # Safety
/// Called on the boot CPU before other CPUs run; `virt` is the HHDM address of the framebuffer.
unsafe fn map_write_combining(virt: u64, len: u64, hhdm: u64) {
    const P: u64 = 1;
    const PWT: u64 = 1 << 3;
    const PCD: u64 = 1 << 4;
    const PS: u64 = 1 << 7;
    const PAT_LARGE: u64 = 1 << 12;
    const PAT_4K: u64 = 1 << 7;
    const ADDR: u64 = 0x000F_FFFF_FFFF_F000;
    let cr3: u64;
    core::arch::asm!("mov {}, cr3", out(reg) cr3, options(nomem, nostack));
    // Page tables are reached through the HHDM.
    let table = |phys: u64| (phys & ADDR) + hhdm;

    let mut v = virt & !0xFFF;
    let end = virt + len;
    while v < end {
        let pml4e = (table(cr3) as *mut u64).add(((v >> 39) & 0x1FF) as usize);
        if *pml4e & P == 0 { v += 1 << 39; continue; }
        let pdpte = (table(*pml4e) as *mut u64).add(((v >> 30) & 0x1FF) as usize);
        if *pdpte & P == 0 { v = (v | ((1 << 30) - 1)) + 1; continue; }
        if *pdpte & PS != 0 {
            *pdpte = (*pdpte & !(PCD | PAT_LARGE)) | PWT;
            v = (v | ((1 << 30) - 1)) + 1;
            continue;
        }
        let pde = (table(*pdpte) as *mut u64).add(((v >> 21) & 0x1FF) as usize);
        if *pde & P == 0 { v = (v | ((1 << 21) - 1)) + 1; continue; }
        if *pde & PS != 0 {
            *pde = (*pde & !(PCD | PAT_LARGE)) | PWT;
            v = (v | ((1 << 21) - 1)) + 1;
            continue;
        }
        let pte = (table(*pde) as *mut u64).add(((v >> 12) & 0x1FF) as usize);
        if *pte & P != 0 {
            *pte = (*pte & !(PCD | PAT_4K)) | PWT;
        }
        v += 0x1000;
    }
    // Write back what the old write-back mapping cached, then drop the old TLB entries.
    core::arch::asm!("wbinvd", options(nostack));
    core::arch::asm!("mov cr3, {}", in(reg) cr3, options(nostack));
}

/// Draw square `step` (1-based). Colours cycle so neighbouring squares are easy to count.
pub fn mark(step: u32) {
    let base = FB.load(Ordering::Relaxed);
    if base == 0 || step == 0 {
        return;
    }
    const COLORS: [u32; 4] = [0x00FFD000, 0x0000B0FF, 0x00FF4060, 0x00FFFFFF];
    let color = COLORS[(step as usize - 1) % COLORS.len()];
    let pitch = PITCH.load(Ordering::Relaxed);
    let size = SIZE.load(Ordering::Relaxed);
    let top = TOP.load(Ordering::Relaxed);
    let gap = size / 3;
    let x0 = size + (step as u64 - 1) * (size + gap);
    if x0 + size > WIDTH.load(Ordering::Relaxed) {
        return;
    }
    for y in top..top + size {
        for x in x0..x0 + size {
            // SAFETY: inside the framebuffer the loader reported (checked width, height >= 40).
            unsafe { core::ptr::write_volatile((base + y * pitch + x * 4) as *mut u32, color) };
        }
        // Push the row out even if the mapping is still write-back.
        let mut line = (base + y * pitch + x0 * 4) & !63;
        while line < base + y * pitch + (x0 + size) * 4 {
            // SAFETY: clflush of a mapped framebuffer line.
            unsafe { core::arch::asm!("clflush [{}]", in(reg) line, options(nostack)) };
            line += 64;
        }
    }
    // SAFETY: orders the writes (write-combining buffers drain).
    unsafe { core::arch::asm!("mfence", options(nostack)) };
}
