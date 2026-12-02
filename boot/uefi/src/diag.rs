/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab
Machine details printed before the hand-off when the entry has `debug=1`.

They are the facts that decide whether the kernel can start and draw on this machine: the
CPU, the control registers the firmware left, and the cache type of the framebuffer. The
last one matters because the kernel writes the framebuffer through its own mapping; if the
memory type ranges (MTRRs) leave the framebuffer write-back, nothing it draws reaches the
screen until the kernel remaps it write-combining.
*/
use crate::proto::FramebufferInfo;

unsafe fn rdmsr(msr: u32) -> u64 {
    let (lo, hi): (u32, u32);
    core::arch::asm!("rdmsr", in("ecx") msr, out("eax") lo, out("edx") hi, options(nomem, nostack));
    ((hi as u64) << 32) | lo as u64
}

fn cpuid(leaf: u32) -> [u32; 4] {
    let r = unsafe { core::arch::x86_64::__cpuid_count(leaf, 0) };
    [r.eax, r.ebx, r.ecx, r.edx]
}

fn mem_type(t: u64) -> &'static str {
    match t & 0xFF {
        0 => "UC",
        1 => "WC",
        4 => "WT",
        5 => "WP",
        6 => "WB",
        7 => "UC-",
        _ => "?",
    }
}

/// Print the lines. `cmdline` is the kernel command line that will be passed.
pub fn print(fb: &FramebufferInfo, cmdline: &str) {
    // CPU brand string (leaves 0x80000002..4).
    let mut brand = [0u8; 48];
    if cpuid(0x8000_0000)[0] >= 0x8000_0004 {
        for (i, leaf) in (0x8000_0002u32..=0x8000_0004).enumerate() {
            let r = cpuid(leaf);
            for (j, w) in r.iter().enumerate() {
                brand[i * 16 + j * 4..i * 16 + j * 4 + 4].copy_from_slice(&w.to_le_bytes());
            }
        }
    }
    let brand = core::str::from_utf8(&brand).unwrap_or("?").trim_matches(|c: char| c == '\0' || c == ' ');
    let logical = (cpuid(1)[1] >> 16) & 0xFF;
    println!("Debug: CPU {} ({} logical per package)", brand, logical);
    println!("Debug: cmdline {}", cmdline);

    let (cr0, cr4): (u64, u64);
    unsafe {
        core::arch::asm!("mov {}, cr0", out(reg) cr0, options(nomem, nostack));
        core::arch::asm!("mov {}, cr4", out(reg) cr4, options(nomem, nostack));
    }
    let efer = unsafe { rdmsr(0xC000_0080) };
    let pat = unsafe { rdmsr(0x277) };
    println!("Debug: CR0 {:#x} CR4 {:#x} EFER {:#x} PAT {:#018x}", cr0, cr4, efer, pat);

    if fb.phys_addr == 0 {
        println!("Debug: no framebuffer");
        return;
    }
    println!(
        "Debug: framebuffer {:#x}, pitch {} bytes, {} KiB",
        fb.phys_addr, fb.pitch, fb.pitch * fb.height / 1024
    );

    // MTRRs: default type, then the variable ranges that cover the framebuffer start.
    if cpuid(1)[3] & (1 << 12) == 0 {
        println!("Debug: no MTRRs");
        return;
    }
    let cap = unsafe { rdmsr(0xFE) };
    let def = unsafe { rdmsr(0x2FF) };
    let phys_bits = if cpuid(0x8000_0000)[0] >= 0x8000_0008 { cpuid(0x8000_0008)[0] & 0xFF } else { 36 };
    let addr_mask = ((1u64 << phys_bits) - 1) & !0xFFF;
    let mut hit = alloc::string::String::new();
    for i in 0..(cap & 0xFF) as u32 {
        let base = unsafe { rdmsr(0x200 + 2 * i) };
        let mask = unsafe { rdmsr(0x201 + 2 * i) };
        if mask & (1 << 11) == 0 {
            continue;
        }
        let m = mask & addr_mask;
        if fb.phys_addr & m == base & addr_mask & m {
            if !hit.is_empty() {
                hit.push_str(", ");
            }
            hit.push_str(mem_type(base));
        }
    }
    let enabled = def & (1 << 11) != 0;
    println!(
        "Debug: MTRR {} default {}, {} variable; framebuffer range: {}",
        if enabled { "on," } else { "off," },
        mem_type(def),
        cap & 0xFF,
        if hit.is_empty() { "default type" } else { &hit }
    );
}
