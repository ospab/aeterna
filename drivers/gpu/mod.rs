/*
 * AETERNA GPU / Display Driver Subsystem
 *
 * Supported hardware:
 *   amdgpu      — AMD Radeon Integrated Graphics (APU) & Discrete GPUs (PCI 1002:xxxx)
 *                 Provides UMA VRAM aperture handoff, MMIO registers & fast 2D blits
 *   vmware_svga — VMware SVGA II virtual GPU (PCI 15AD:0405)
 *                 Provides resolution switching and FIFO command queue
 *   vmmouse     — VMware Backdoor Absolute Mouse (port 0x5658)
 *                 Delivers absolute cursor coordinates without PS/2 relative math
 */

pub mod amdgpu;
pub mod vmware_svga;
pub mod vmmouse;
pub mod vmclip;
pub mod vmrpc;
pub mod display;

/// Probe all GPU/display accelerators — call after PCI enumeration.
/// Probes AMD Radeon APU/dGPU hardware first, then VMware SVGA II.
/// Returns true if any accelerated display controller was detected and initialized.
pub fn init() -> bool {
    let mut found = false;

    // 1. Probe AMD Radeon graphics (APU / dGPU)
    if amdgpu::probe() {
        if amdgpu::init() {
            found = true;
        }
    }

    // 2. Probe VMware SVGA II virtual display adapter
    let svga = vmware_svga::init();
    if svga {
        // VMMouse is only useful alongside the SVGA adapter
        vmmouse::init();
        found = true;
    }

    found
}

/// Re-export high-level accessors
pub use vmware_svga::{is_ready as svga_ready, set_mode, activate as svga_activate, flush_screen, flush_rect, update_rect};
pub use amdgpu::{is_ready as amdgpu_ready, chip_name as amdgpu_chip_name, generation as amdgpu_generation};
pub use vmmouse::{poll as mouse_poll, is_absolute};
