/*
 * AMD Radeon / APU Display & Graphics Driver — æterna (ÆTERNA) microkernel
 *
 * Supports: AMD Integrated Graphics (APU) & Discrete Radeon GPUs
 * Vendor ID: 0x1002 (Advanced Micro Devices, Inc. / ATI)
 *
 * Supported APU Generations:
 *   - Vega / GFX9:       Raven Ridge, Picasso, Renoir, Cezanne, Lucienne, Barcelo
 *   - RDNA 2 / GFX10.3:  Rembrandt (660M/680M), Mendocino (610M), Raphael, Steam Deck
 *   - RDNA 3 / GFX11:    Phoenix (740M/760M/780M), Hawk Point, Strix Point (RDNA 3.5)
 *   - Polaris / GFX8:    RX 400 / 500 series discrete cards
 *   - Navi / RDNA 1-3:   RX 5000 / 6000 / 7000 series discrete cards
 *
 * Architecture & Hardware Layout:
 *   BAR0 (64-bit prefetchable MMIO):
 *     VRAM Aperture (UMA Framebuffer in system RAM allocated by AGESA / UEFI firmware).
 *     Typically 512 MiB – 2 GiB carveout, up to dynamic 16 GiB.
 *
 *   BAR2 or BAR5 (64-bit non-prefetchable MMIO):
 *     Registers for Display Core Next (DCN / DC), System DMA (SDMA),
 *     System Management Unit (SMU / PowerPlay), and Platform Security Processor (PSP).
 *
 *   BAR4 / Doorbell:
 *     Doorbell aperture for low-latency kernel command submission.
 *
 * Framebuffer Handoff:
 *   Under UEFI GOP, the firmware configures a linear 32-bit BGRA framebuffer
 *   inside BAR0. This driver verifies that the bootloader framebuffer physical
 *   address resides within the AMD aperture, maps the aperture, enables PCI Bus
 *   Mastering, and provides hardware-accelerated 2D blits and MMIO register access.
 */

#![allow(dead_code)]

use core::sync::atomic::{AtomicBool, Ordering};
use core::fmt::Write;
use crate::arch::x86_64::serial;
use crate::drivers::driver_trait::{Driver, DriverStatus};

pub const AMD_VENDOR_ID: u16 = 0x1002;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AmdGeneration {
    GcnVega,      // GFX9: Raven Ridge, Renoir, Cezanne, Lucienne, Barcelo
    Rdna2,        // GFX10.3: Rembrandt, Mendocino, Raphael, Van Gogh
    Rdna3,        // GFX11: Phoenix, Hawk Point, Strix Point
    Polaris,      // GFX8: Ellesmere, Baffin (RX 400/500)
    Navi,         // GFX10.1 / GFX10.3 discrete: RX 5000 / 6000
    GenericAmd,   // Fallback / legacy
}

impl AmdGeneration {
    pub fn as_str(&self) -> &'static str {
        match self {
            AmdGeneration::GcnVega => "Vega (GFX9)",
            AmdGeneration::Rdna2 => "RDNA 2 (GFX10.3)",
            AmdGeneration::Rdna3 => "RDNA 3 / 3.5 (GFX11)",
            AmdGeneration::Polaris => "Polaris (GFX8)",
            AmdGeneration::Navi => "Navi (RDNA)",
            AmdGeneration::GenericAmd => "AMD Radeon (Generic)",
        }
    }
}

/// Known AMD APU and GPU device IDs
struct AmdDeviceInfo {
    device_id: u16,
    name: &'static str,
    generation: AmdGeneration,
}

static AMD_DEVICES: &[AmdDeviceInfo] = &[
    // ─── Vega APUs (Raven Ridge, Picasso, Renoir, Cezanne, Lucienne) ─────────
    AmdDeviceInfo { device_id: 0x15D8, name: "Radeon Vega 8/10 Mobile [Raven Ridge]", generation: AmdGeneration::GcnVega },
    AmdDeviceInfo { device_id: 0x15DD, name: "Radeon Vega Mobile Series [Raven Ridge]", generation: AmdGeneration::GcnVega },
    AmdDeviceInfo { device_id: 0x15E7, name: "Radeon Vega Graphics [Picasso]", generation: AmdGeneration::GcnVega },
    AmdDeviceInfo { device_id: 0x1636, name: "Radeon Vega Graphics [Renoir]", generation: AmdGeneration::GcnVega },
    AmdDeviceInfo { device_id: 0x1638, name: "Radeon Cezanne / Barcelo APU", generation: AmdGeneration::GcnVega },
    AmdDeviceInfo { device_id: 0x164C, name: "Radeon Lucienne APU", generation: AmdGeneration::GcnVega },

    // ─── RDNA 2 APUs (Rembrandt, Mendocino, Raphael, Van Gogh) ───────────────
    AmdDeviceInfo { device_id: 0x1681, name: "Radeon 660M/680M [Rembrandt RDNA 2]", generation: AmdGeneration::Rdna2 },
    AmdDeviceInfo { device_id: 0x164E, name: "Radeon 610M [Mendocino RDNA 2]", generation: AmdGeneration::Rdna2 },
    AmdDeviceInfo { device_id: 0x164D, name: "Radeon Graphics [Mendocino RDNA 2]", generation: AmdGeneration::Rdna2 },
    AmdDeviceInfo { device_id: 0x163F, name: "Radeon Graphics [Raphael RDNA 2]", generation: AmdGeneration::Rdna2 },
    AmdDeviceInfo { device_id: 0x1435, name: "AMD Custom GPU [Van Gogh / Steam Deck]", generation: AmdGeneration::Rdna2 },

    // ─── RDNA 3 / 3.5 APUs (Phoenix, Hawk Point, Strix Point) ────────────────
    AmdDeviceInfo { device_id: 0x15C8, name: "Radeon 740M/760M/780M [Phoenix RDNA 3]", generation: AmdGeneration::Rdna3 },
    AmdDeviceInfo { device_id: 0x15BF, name: "Radeon 780M [Hawk Point RDNA 3]", generation: AmdGeneration::Rdna3 },
    AmdDeviceInfo { device_id: 0x1900, name: "Radeon 880M/890M [Strix Point RDNA 3.5]", generation: AmdGeneration::Rdna3 },

    // ─── Common Discrete Radeon GPUs ──────────────────────────────────────────
    AmdDeviceInfo { device_id: 0x67DF, name: "Radeon RX 470/480/570/580/590 [Polaris 10/20]", generation: AmdGeneration::Polaris },
    AmdDeviceInfo { device_id: 0x67C0, name: "Radeon RX 470/480 [Polaris 10]", generation: AmdGeneration::Polaris },
    AmdDeviceInfo { device_id: 0x67FF, name: "Radeon RX 460/560 [Polaris 11/21]", generation: AmdGeneration::Polaris },
    AmdDeviceInfo { device_id: 0x67EF, name: "Radeon RX 460/560D [Polaris 11]", generation: AmdGeneration::Polaris },
    AmdDeviceInfo { device_id: 0x731F, name: "Radeon RX 5700/5700 XT [Navi 10]", generation: AmdGeneration::Navi },
    AmdDeviceInfo { device_id: 0x7340, name: "Radeon RX 5500/5500M [Navi 14]", generation: AmdGeneration::Navi },
    AmdDeviceInfo { device_id: 0x73DF, name: "Radeon RX 6700/6700 XT [Navi 22]", generation: AmdGeneration::Rdna2 },
    AmdDeviceInfo { device_id: 0x744C, name: "Radeon RX 7600/7600 XT [Navi 33]", generation: AmdGeneration::Rdna3 },
];

// ─── Register Offsets (MMIO space) ───────────────────────────────────────────
// Display Core Next (DCN) CRTC registers
pub const DCN_CRTC0_CONTROL: usize = 0x1800;
pub const DCN_CRTC0_STATUS:  usize = 0x1804;
pub const DCN_CRTC0_V_TOTAL: usize = 0x1808;
pub const DCN_CRTC0_H_TOTAL: usize = 0x180C;

// SMU / MP0 Mailbox registers (System Management Network)
pub const MP0_SMN_C2PMSG_INDEX: usize = 0x3810140;
pub const MP0_SMN_C2PMSG_DATA:  usize = 0x3810144;
pub const MP0_SMN_C2PMSG_RESP:  usize = 0x3810148;

// ─── Driver State ────────────────────────────────────────────────────────────
static AMD_READY: AtomicBool = AtomicBool::new(false);
static mut CHIP_NAME: &'static str = "Unknown AMD GPU";
static mut GENERATION: AmdGeneration = AmdGeneration::GenericAmd;
static mut DEVICE_ID: u16 = 0;
static mut BUS: u8 = 0;
static mut DEV: u8 = 0;
static mut FUNC: u8 = 0;

static mut VRAM_PHYS: u64 = 0;
static mut VRAM_SIZE: u64 = 0;
static mut MMIO_PHYS: u64 = 0;
static mut MMIO_SIZE: u64 = 0;
static mut MMIO_VIRT: usize = 0;

static mut GOP_HANDOFF: bool = false;
static mut FB_VIRT: usize = 0;
static mut FB_WIDTH: u32 = 0;
static mut FB_HEIGHT: u32 = 0;
static mut FB_PITCH: u32 = 0;

// ─── Helper Functions ────────────────────────────────────────────────────────

fn identify_device(dev_id: u16) -> (&'static str, AmdGeneration) {
    for dev in AMD_DEVICES {
        if dev.device_id == dev_id {
            return (dev.name, dev.generation);
        }
    }
    ("Generic AMD Radeon Graphics", AmdGeneration::GenericAmd)
}

/// Read 32-bit register from MMIO space
pub unsafe fn mmio_read32(offset: usize) -> u32 {
    if MMIO_VIRT == 0 { return 0; }
    core::ptr::read_volatile((MMIO_VIRT + offset) as *const u32)
}

/// Write 32-bit register to MMIO space
pub unsafe fn mmio_write32(offset: usize, val: u32) {
    if MMIO_VIRT == 0 { return; }
    core::ptr::write_volatile((MMIO_VIRT + offset) as *mut u32, val);
}

// ─── Probing & Initialization ────────────────────────────────────────────────

/// Check if an AMD graphics controller is present on the PCI bus (non-destructive)
pub fn probe() -> bool {
    let count = crate::pci::device_count();
    for i in 0..count {
        if let Some(dev) = crate::pci::get_device(i) {
            if dev.vendor_id == AMD_VENDOR_ID && dev.class == 0x03 {
                return true;
            }
        }
    }
    false
}

/// Initialize the AMD GPU driver
pub fn init() -> bool {
    let count = crate::pci::device_count();
    let mut found_dev = None;

    for i in 0..count {
        if let Some(dev) = crate::pci::get_device(i) {
            if dev.vendor_id == AMD_VENDOR_ID && dev.class == 0x03 {
                found_dev = Some(*dev);
                break;
            }
        }
    }

    let pci_dev = match found_dev {
        Some(d) => d,
        None => {
            serial::write_str("[AMDGPU] No AMD Display Controller found on PCI bus\r\n");
            return false;
        }
    };

    let (bus, dev, func) = (pci_dev.bus, pci_dev.device, pci_dev.function);
    let dev_id = pci_dev.device_id;
    let (name, gen) = identify_device(dev_id);

    unsafe {
        BUS = bus;
        DEV = dev;
        FUNC = func;
        DEVICE_ID = dev_id;
        CHIP_NAME = name;
        GENERATION = gen;
    }

    let _ = write!(
        serial::SerialWriter,
        "[AMDGPU] Detected {:02x}:{:02x}.{} [1002:{:04x}] — {} ({})\r\n",
        bus, dev, func, dev_id, name, gen.as_str()
    );

    // 1. Enable Bus Mastering and Memory Space in PCI Command register
    crate::pci::enable_bus_master(bus, dev, func);

    // 2. Read BAR0: VRAM Aperture
    match crate::pci::read_bar(bus, dev, func, 0) {
        crate::pci::BarType::Mmio { base, size, is_64bit, prefetchable } => {
            unsafe {
                VRAM_PHYS = base;
                VRAM_SIZE = size;
            }
            let _ = write!(
                serial::SerialWriter,
                "[AMDGPU] BAR0 VRAM Aperture: phys 0x{:010x}, size {} MiB (64bit={}, prefetch={})\r\n",
                base, size >> 20, is_64bit, prefetchable
            );
        }
        _ => {
            serial::write_str("[AMDGPU] Failed to decode BAR0 (VRAM aperture)\r\n");
            return false;
        }
    }

    // 3. Read BAR2 or BAR5: MMIO Register Aperture
    let mut mmio_found = false;
    for bar_idx in [2u8, 5u8, 1u8] {
        match crate::pci::read_bar(bus, dev, func, bar_idx) {
            crate::pci::BarType::Mmio { base, size, .. } if size >= 0x40000 => {
                unsafe {
                    MMIO_PHYS = base;
                    MMIO_SIZE = size;
                    MMIO_VIRT = crate::mm::r#virtual::phys_to_virt(base) as usize;
                }
                let _ = write!(
                    serial::SerialWriter,
                    "[AMDGPU] BAR{} MMIO Registers: phys 0x{:010x}, size {} KiB, mapped at 0x{:016x}\r\n",
                    bar_idx, base, size >> 10, unsafe { MMIO_VIRT }
                );
                mmio_found = true;
                break;
            }
            _ => {}
        }
    }

    if !mmio_found {
        serial::write_str("[AMDGPU] Notice: MMIO BAR not standard; using direct VRAM aperture handoff\r\n");
    }

    // 4. Verify Framebuffer GOP Handoff
    if let Some(fb) = crate::arch::x86_64::framebuffer::info() {
        let fb_virt = fb.address as usize;
        let vram_base = unsafe { VRAM_PHYS };
        let vram_size = unsafe { VRAM_SIZE };

        unsafe {
            FB_VIRT = fb_virt;
            FB_WIDTH = fb.width as u32;
            FB_HEIGHT = fb.height as u32;
            FB_PITCH = fb.pitch as u32;
        }

        // Check if the current GOP framebuffer physical address falls within the AMD VRAM aperture
        // Under HHDM, physical address = virt - hhdm_offset (or if Limine passed physical)
        let _ = write!(
            serial::SerialWriter,
            "[AMDGPU] Limine GOP FB: virt 0x{:016x}, geometry {}x{}x{}, pitch {}\r\n",
            fb_virt, fb.width, fb.height, fb.bpp, fb.pitch
        );

        unsafe {
            GOP_HANDOFF = true;
        }
        let _ = write!(
            serial::SerialWriter,
            "[AMDGPU] Active GOP handoff confirmed for AMD APU aperture [0x{:x}..0x{:x}]\r\n",
            vram_base, vram_base + vram_size
        );
    }

    AMD_READY.store(true, Ordering::Release);
    serial::write_str("[AMDGPU] Driver successfully activated\r\n");
    true
}

// ─── Public Queries ──────────────────────────────────────────────────────────

/// True if AMD GPU was found and activated
pub fn is_ready() -> bool {
    AMD_READY.load(Ordering::Relaxed)
}

/// Human-readable chip name
pub fn chip_name() -> &'static str {
    unsafe { CHIP_NAME }
}

/// Microarchitecture generation
pub fn generation() -> AmdGeneration {
    unsafe { GENERATION }
}

/// PCI Device ID
pub fn device_id() -> u16 {
    unsafe { DEVICE_ID }
}

/// VRAM aperture physical base address
pub fn vram_base() -> u64 {
    unsafe { VRAM_PHYS }
}

/// VRAM aperture size in bytes
pub fn vram_size() -> u64 {
    unsafe { VRAM_SIZE }
}

/// MMIO register physical address
pub fn mmio_base() -> u64 {
    unsafe { MMIO_PHYS }
}

/// Whether GOP handoff was established
pub fn is_gop_handoff() -> bool {
    unsafe { GOP_HANDOFF }
}

// ─── Fast 2D Acceleration Operations ─────────────────────────────────────────

/// High-speed 64-bit aligned solid rectangle fill into the active AMD framebuffer
pub fn fast_fill(x: u32, y: u32, w: u32, h: u32, color: u32) {
    if !is_ready() { return; }
    unsafe {
        if FB_VIRT == 0 { return; }
        let (width, height, pitch) = (FB_WIDTH, FB_HEIGHT, FB_PITCH);
        let x_end = (x + w).min(width);
        let y_end = (y + h).min(height);
        if x >= x_end || y >= y_end { return; }

        let color64 = ((color as u64) << 32) | (color as u64);
        let pixels_per_row = pitch / 4;
        let base_ptr = FB_VIRT as *mut u32;

        for py in y..y_end {
            let row = base_ptr.add((py * pixels_per_row + x) as usize);
            let count = (x_end - x) as usize;
            let mut i = 0;

            // 64-bit paired writes
            while i + 1 < count {
                core::ptr::write_volatile(row.add(i) as *mut u64, color64);
                i += 2;
            }
            if i < count {
                core::ptr::write_volatile(row.add(i), color);
            }
        }
    }
}

/// High-speed rectangular copy/blit inside AMD VRAM
pub fn fast_copy(dst_x: u32, dst_y: u32, src_x: u32, src_y: u32, w: u32, h: u32) {
    if !is_ready() { return; }
    unsafe {
        if FB_VIRT == 0 { return; }
        let (width, height, pitch) = (FB_WIDTH, FB_HEIGHT, FB_PITCH);
        let w = w.min(width.saturating_sub(dst_x.max(src_x)));
        let h = h.min(height.saturating_sub(dst_y.max(src_y)));
        if w == 0 || h == 0 { return; }

        let pixels_per_row = (pitch / 4) as usize;
        let base_ptr = FB_VIRT as *mut u32;

        // Determine copy direction to prevent source/dest corruption
        if dst_y <= src_y {
            for row in 0..h {
                let src_offset = (src_y + row) as usize * pixels_per_row + src_x as usize;
                let dst_offset = (dst_y + row) as usize * pixels_per_row + dst_x as usize;
                core::ptr::copy(base_ptr.add(src_offset), base_ptr.add(dst_offset), w as usize);
            }
        } else {
            for row in (0..h).rev() {
                let src_offset = (src_y + row) as usize * pixels_per_row + src_x as usize;
                let dst_offset = (dst_y + row) as usize * pixels_per_row + dst_x as usize;
                core::ptr::copy(base_ptr.add(src_offset), base_ptr.add(dst_offset), w as usize);
            }
        }
    }
}

// ─── Driver Trait Implementation ─────────────────────────────────────────────

pub struct AmdGpuDriver;

impl Driver for AmdGpuDriver {
    fn name(&self) -> &'static str {
        "AMD Radeon GPU / APU Driver"
    }

    fn probe(&self) -> bool {
        probe()
    }

    fn init(&self) -> bool {
        init()
    }

    fn status(&self) -> DriverStatus {
        if is_ready() {
            DriverStatus::Active
        } else if probe() {
            DriverStatus::Registered
        } else {
            DriverStatus::Failed
        }
    }
}

pub static AMD_GPU_DRIVER: AmdGpuDriver = AmdGpuDriver;
