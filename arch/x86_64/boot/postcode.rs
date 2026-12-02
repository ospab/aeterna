/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab
Boot progress squares ("POST codes") drawn straight into the boot framebuffer.

They work before the serial port, the IDT and the kernel's own console exist, so a machine
that hangs early (and has no COM1) still shows how far the kernel got. Square N is drawn
when step N starts, in a row below the loader's green bar; the first framebuffer clear wipes
them. The steps are listed in docs/en/boot.md ("Boot progress squares").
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

const SIZE: u64 = 16;
const GAP: u64 = 8;
const TOP: u64 = 12;

/// Take the framebuffer from the loader's BootInfo (physical `info_phys`, mapped at `hhdm`).
///
/// # Safety
/// `info_phys + hhdm` must point at a valid BootInfo from ospab-boot.
pub unsafe fn setup(info_phys: u64, hhdm: u64) {
    let info = &*((info_phys + hhdm) as *const super::ospab_proto::BootInfo);
    let fb = &info.framebuffer;
    if fb.phys_addr == 0 || fb.bpp != 32 || fb.width < 200 || fb.height < 40 {
        return;
    }
    PITCH.store(fb.pitch, Ordering::Relaxed);
    WIDTH.store(fb.width, Ordering::Relaxed);
    FB.store(fb.phys_addr + hhdm, Ordering::Relaxed);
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
    let x0 = GAP + (step as u64 - 1) * (SIZE + GAP);
    if x0 + SIZE > WIDTH.load(Ordering::Relaxed) {
        return;
    }
    for y in TOP..TOP + SIZE {
        for x in x0..x0 + SIZE {
            // SAFETY: inside the framebuffer the loader reported (checked width, height >= 40).
            unsafe { core::ptr::write_volatile((base + y * pitch + x * 4) as *mut u32, color) };
        }
    }
}
