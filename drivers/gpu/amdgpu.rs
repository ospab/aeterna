/*
 * AMD GPU: detection, status read-out and DCN 2.1 vblank wait (aeterna).
 *
 * What is implemented (and nothing else):
 *   - PCI detection of vendor 0x1002 display controllers and chip name by device id.
 *   - Only for the DCN 2.1 APUs listed in DCN21_IDS (Renoir, Cezanne, Lucienne, Barcelo):
 *     map the register BAR (BAR5, 512 KiB) uncached and READ the display engine state.
 *   - wait_vblank(): poll OTG_STATUS of the OTG that the firmware left enabled.
 *   - Optional page flip (cmdline `amdgpu.flip=1`, default off): see flip_present().
 *
 * Register layout is taken from the public Linux headers dcn_2_1_0_offset.h /
 * dcn_2_1_0_sh_mask.h and renoir_ip_offset.h: DCN_BASE__INST0_SEG2 = 0x34C0 dwords,
 * every register used here has BASE_IDX 2, so byte offset = (0x34C0 + mmREG) * 4.
 *
 * Not done: no modesetting, no power management, no acceleration, no interrupts.
 * No register is written unless flip is enabled. Other AMD GPUs are only identified.
 */

#![allow(dead_code)]

use core::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use core::fmt::Write;
use core::ptr::{read_volatile, write_volatile};
use crate::arch::x86_64::serial;
use crate::drivers::driver_trait::{Driver, DriverStatus};
use crate::mm::r#virtual::{self as vmm, FLAG_NX, FLAG_PCD, FLAG_PWT, FLAG_WRITABLE};

pub const AMD_VENDOR_ID: u16 = 0x1002;

/// Device ids with a DCN 2.1 display engine (Linux: Renoir, Cezanne, Lucienne, Barcelo).
const DCN21_IDS: &[(u16, &str)] = &[
    (0x1636, "Renoir"),
    (0x1638, "Cezanne"),
    (0x164C, "Lucienne"),
    (0x15E7, "Barcelo"),
];

// ---- DCN 2.1 registers (dword index inside segment 2, from dcn_2_1_0_offset.h) ----
const DCN_SEG2: usize = 0x34C0;
const OTG_STRIDE: usize = 0x80;          // mmOTG1_OTG_CONTROL - mmOTG0_OTG_CONTROL
const OTG_COUNT: usize = 4;              // DCN 2.1 has 4 OTGs (0x1b41, 0x1bc1, 0x1c41, 0x1cc1)
const MM_OTG0_CONTROL: usize = 0x1b41;   // bit0 OTG_MASTER_EN
const MM_OTG0_STATUS: usize = 0x1b49;    // bit0 OTG_V_BLANK, bit1 OTG_V_ACTIVE_DISP
const MM_OTG0_STATUS_POSITION: usize = 0x1b4a; // 14:0 VERT_COUNT, 30:16 HORZ_COUNT
const MM_OTG0_STATUS_FRAME_COUNT: usize = 0x1b4c; // 23:0
const MM_OTG0_V_BLANK_START_END: usize = 0x1b36;  // 14:0 start, 30:16 end
const MM_OTG0_V_TOTAL: usize = 0x1b2f;
const HUBP_STRIDE: usize = 0xDC;         // mmHUBPREQ1_* - mmHUBPREQ0_*
const MM_HUBP0_DCHUBP_CNTL: usize = 0x05f3; // bit0 BLANK_EN, bit2 DISABLE, 7:4 VTG_SEL
const MM_HUBPREQ0_ADDR: usize = 0x060a;      // PRIMARY_SURFACE_ADDRESS, 31:0
const MM_HUBPREQ0_ADDR_HIGH: usize = 0x060b; // 15:0
const MM_HUBPREQ0_FLIP_CONTROL: usize = 0x061b; // bit0 UPDATE_LOCK, bit1 FLIP_TYPE (1 = immediate), bit8 FLIP_PENDING

const MMIO_SIZE: u64 = 0x80000;
const MMIO_UC_BASE: u64 = 0xFFFF_FF50_0000_0000;
const BACK_UC_BASE: u64 = 0xFFFF_FF58_0000_0000;

static AMD_READY: AtomicBool = AtomicBool::new(false);
static VBLANK_OK: AtomicBool = AtomicBool::new(false);
static FLIP_OK: AtomicBool = AtomicBool::new(false);
static ACTIVE_OTG: AtomicU8 = AtomicU8::new(0xFF);
static ACTIVE_HUBP: AtomicU8 = AtomicU8::new(0xFF);
static mut CHIP_NAME: &'static str = "AMD GPU";
static mut DEVICE_ID: u16 = 0;
static mut MMIO_VIRT: usize = 0;
static mut BACK_VIRT: usize = 0;
static mut BACK_MC_DELTA: u64 = 0;
static mut FRONT_MC: u64 = 0;
static mut FB_BYTES: usize = 0;
static mut SHOWING_BACK: bool = false;

fn dcn21_name(dev_id: u16) -> Option<&'static str> {
    for (id, n) in DCN21_IDS {
        if *id == dev_id { return Some(n); }
    }
    None
}

#[inline]
unsafe fn rd(mm: usize) -> u32 {
    read_volatile((MMIO_VIRT + (DCN_SEG2 + mm) * 4) as *const u32)
}
#[inline]
unsafe fn wr(mm: usize, v: u32) {
    write_volatile((MMIO_VIRT + (DCN_SEG2 + mm) * 4) as *mut u32, v)
}

/// Map the 512 KiB register BAR uncached.
fn map_regs(phys: u64) -> bool {
    for p in 0..(MMIO_SIZE / 0x1000) {
        if !vmm::map_page_current(MMIO_UC_BASE + p * 0x1000, phys + p * 0x1000,
            FLAG_WRITABLE | FLAG_PCD | FLAG_PWT | FLAG_NX) { return false; }
    }
    unsafe { MMIO_VIRT = MMIO_UC_BASE as usize; }
    true
}

fn find_gpu() -> Option<crate::pci::PciDevice> {
    for i in 0..crate::pci::device_count() {
        if let Some(d) = crate::pci::get_device(i) {
            if d.vendor_id == AMD_VENDOR_ID && d.class == 0x03 { return Some(*d); }
        }
    }
    None
}

/// True if an AMD display controller is on the PCI bus.
pub fn probe() -> bool { find_gpu().is_some() }

/// Identify the chip; on a DCN 2.1 APU also read the display engine state (read-only).
/// Returns true if an AMD GPU was found.
pub fn init() -> bool {
    let d = match find_gpu() { Some(d) => d, None => return false };
    let name = dcn21_name(d.device_id);
    unsafe {
        DEVICE_ID = d.device_id;
        CHIP_NAME = match name { Some(n) => n, None => "unidentified AMD GPU" };
    }
    let _ = write!(serial::SerialWriter, "[AMDGPU] {:02x}:{:02x}.{} 1002:{:04x} {}\r\n",
        d.bus, d.device, d.function, d.device_id,
        match name { Some(_) => "DCN 2.1 APU", None => "no display-engine support (detected only)" });
    AMD_READY.store(true, Ordering::Release);
    let name = match name { Some(n) => n, None => return true };
    if crate::arch::x86_64::boot::cmdline_get("amdgpu.off") == "1" {
        serial::write_str("[AMDGPU] amdgpu.off=1: display engine not touched\r\n");
        return true;
    }
    let _ = write!(serial::SerialWriter, "[AMDGPU] chip: {}\r\n", name);

    // BAR5 (32-bit memory BAR, 512 KiB). Read straight from config space; nothing is written.
    let bar = crate::pci::config_read32(d.bus, d.device, d.function, 0x24);
    if bar & 1 != 0 || (bar >> 1) & 3 != 0 || bar & !0xF == 0 {
        serial::write_str("[AMDGPU] BAR5 is not a 32-bit memory BAR, display engine not touched\r\n");
        return true;
    }
    if !map_regs((bar & !0xF) as u64) {
        serial::write_str("[AMDGPU] cannot map BAR5\r\n");
        return true;
    }
    unsafe {
        for i in 0..OTG_COUNT {
            let ctl = rd(MM_OTG0_CONTROL + i * OTG_STRIDE);
            let pos = rd(MM_OTG0_STATUS_POSITION + i * OTG_STRIDE);
            let _ = write!(serial::SerialWriter, "[AMDGPU] OTG{} control={:08x} position={:08x}\r\n", i, ctl, pos);
            if ctl == 0xFFFF_FFFF { // reads of a dead or powered-down block
                serial::write_str("[AMDGPU] registers read as all-ones, vblank disabled\r\n");
                return true;
            }
        }
        // Active OTG = first one with MASTER_EN and a position that moves.
        let mut found = 0xFFu8;
        for i in 0..OTG_COUNT {
            if rd(MM_OTG0_CONTROL + i * OTG_STRIDE) & 1 == 0 { continue; }
            let a = rd(MM_OTG0_STATUS_FRAME_COUNT + i * OTG_STRIDE) & 0xFF_FFFF;
            let t0 = crate::time::monotonic_ns();
            while crate::time::monotonic_ns() - t0 < 40_000_000 {}
            let b = rd(MM_OTG0_STATUS_FRAME_COUNT + i * OTG_STRIDE) & 0xFF_FFFF;
            let _ = write!(serial::SerialWriter, "[AMDGPU] OTG{} frame counter {} -> {} in 40 ms\r\n", i, a, b);
            if a != b { found = i as u8; break; }
        }
        if found == 0xFF {
            serial::write_str("[AMDGPU] no running OTG, vblank disabled\r\n");
            return true;
        }
        ACTIVE_OTG.store(found, Ordering::Relaxed);
        // HUBP fed by this OTG.
        for h in 0..OTG_COUNT {
            let c = rd(MM_HUBP0_DCHUBP_CNTL + h * HUBP_STRIDE);
            if c & 4 == 0 && ((c >> 4) & 0xF) as u8 == found { ACTIVE_HUBP.store(h as u8, Ordering::Relaxed); break; }
        }
        let _ = write!(serial::SerialWriter, "[AMDGPU] active OTG{} HUBP{}\r\n", found, ACTIVE_HUBP.load(Ordering::Relaxed) as i8);
        VBLANK_OK.store(true, Ordering::Release);
        serial::write_str("[AMDGPU] vblank wait available\r\n");
        if crate::arch::x86_64::boot::cmdline_get("amdgpu.flip") == "1" {
            setup_flip(&d);
        }
    }
    true
}

/// Flip setup: needs the active HUBP, a readable surface address and room in BAR0 behind
/// the framebuffer for a second buffer. The surface address is a GPU (MC) address; the
/// second buffer is assumed to sit at the same offset from the framebuffer in both spaces.
unsafe fn setup_flip(d: &crate::pci::PciDevice) {
    let h = ACTIVE_HUBP.load(Ordering::Relaxed);
    if h == 0xFF { serial::write_str("[AMDGPU] flip: no HUBP, off\r\n"); return; }
    let fb = match crate::arch::x86_64::framebuffer::info() { Some(f) => f, None => return };
    let (bar0, bsz) = match crate::pci::read_bar(d.bus, d.device, d.function, 0) {
        crate::pci::BarType::Mmio { base, size, .. } => (base, size),
        _ => { serial::write_str("[AMDGPU] flip: BAR0 unreadable, off\r\n"); return; }
    };
    let hoff = h as usize * HUBP_STRIDE;
    let mc = ((rd(MM_HUBPREQ0_ADDR_HIGH + hoff) as u64 & 0xFFFF) << 32) | rd(MM_HUBPREQ0_ADDR + hoff) as u64;
    let bytes = (fb.pitch * fb.height) as usize;
    let delta = ((bytes + 0xFFFF) & !0xFFFF) as u64;
    let fb_phys = vmm::virt_to_phys_hhdm(fb.address as u64);
    let _ = write!(serial::SerialWriter, "[AMDGPU] flip: surface MC {:#x}, fb phys {:#x}, BAR0 {:#x}+{:#x}\r\n", mc, fb_phys, bar0, bsz);
    if mc == 0 || fb_phys < bar0 || fb_phys + delta + bytes as u64 > bar0 + bsz {
        serial::write_str("[AMDGPU] flip: layout not verified, off\r\n");
        return;
    }
    let pages = (bytes as u64 + 0xFFF) / 0x1000;
    for p in 0..pages {
        if !vmm::map_page_current(BACK_UC_BASE + p * 0x1000, fb_phys + delta + p * 0x1000,
            FLAG_WRITABLE | FLAG_PCD | FLAG_PWT | FLAG_NX) { return; }
    }
    BACK_VIRT = BACK_UC_BASE as usize;
    BACK_MC_DELTA = delta;
    FRONT_MC = mc;
    FB_BYTES = bytes;
    FLIP_OK.store(true, Ordering::Release);
    serial::write_str("[AMDGPU] flip: enabled (experimental)\r\n");
}

/// Wait for the start of the next vertical blank on the active OTG (read-only).
/// True when vblank was seen, false if unsupported or timed out (caller keeps software pacing).
pub fn wait_vblank() -> bool {
    if !VBLANK_OK.load(Ordering::Acquire) { return false; }
    let st = MM_OTG0_STATUS + ACTIVE_OTG.load(Ordering::Relaxed) as usize * OTG_STRIDE;
    let limit = 40_000_000u64; // 40 ms per phase, i.e. down to 25 Hz
    unsafe {
        let t0 = crate::time::monotonic_ns();
        while rd(st) & 1 != 0 { // already in vblank: wait for active area
            if crate::time::monotonic_ns() - t0 > limit { return false; }
        }
        let t1 = crate::time::monotonic_ns();
        while rd(st) & 1 == 0 {
            if crate::time::monotonic_ns() - t1 > limit { return false; }
        }
    }
    true
}

/// Experimental: copy `bytes` of a finished frame (same pitch as the framebuffer) into the
/// hidden VRAM buffer, then point the HUBP at it at vblank. Only after `amdgpu.flip=1`
/// verified the layout. Nothing in the kernel calls this yet. Returns false if not enabled.
pub unsafe fn flip_present(src: *const u8) -> bool {
    if !FLIP_OK.load(Ordering::Acquire) { return false; }
    let hoff = ACTIVE_HUBP.load(Ordering::Relaxed) as usize * HUBP_STRIDE;
    let to_back = !SHOWING_BACK;
    // The hidden buffer is the one not scanned out now.
    let dst = if to_back { BACK_VIRT } else { crate::arch::x86_64::framebuffer::info().map(|f| f.address as usize).unwrap_or(0) };
    if dst == 0 { return false; }
    core::ptr::copy_nonoverlapping(src, dst as *mut u8, FB_BYTES);
    let target = if to_back { FRONT_MC + BACK_MC_DELTA } else { FRONT_MC };
    if !wait_vblank() { return false; }
    let fc = MM_HUBPREQ0_FLIP_CONTROL + hoff;
    wr(fc, rd(fc) | 1);                                   // SURFACE_UPDATE_LOCK
    wr(MM_HUBPREQ0_ADDR_HIGH + hoff, (target >> 32) as u32 & 0xFFFF);
    wr(MM_HUBPREQ0_ADDR + hoff, target as u32);
    wr(fc, rd(fc) & !1);
    SHOWING_BACK = to_back;
    true
}

pub fn is_ready() -> bool { AMD_READY.load(Ordering::Relaxed) }
pub fn vblank_available() -> bool { VBLANK_OK.load(Ordering::Relaxed) }
pub fn flip_enabled() -> bool { FLIP_OK.load(Ordering::Relaxed) }
pub fn chip_name() -> &'static str { unsafe { CHIP_NAME } }
pub fn device_id() -> u16 { unsafe { DEVICE_ID } }

pub struct AmdGpuDriver;

impl Driver for AmdGpuDriver {
    fn name(&self) -> &'static str { "AMD GPU (detect, DCN 2.1 vblank)" }
    fn probe(&self) -> bool { probe() }
    fn init(&self) -> bool { init() }
    fn status(&self) -> DriverStatus {
        if is_ready() { DriverStatus::Active } else if probe() { DriverStatus::Registered } else { DriverStatus::Failed }
    }
}

pub static AMD_GPU_DRIVER: AmdGpuDriver = AmdGpuDriver;
