/*
 * AETERNA ACPI Subsystem
 *
 * Parses ACPI tables (RSDP → RSDT/XSDT → FADT) for:
 *   - Real hardware shutdown (S5 sleep state via PM1a_CNT)
 *   - Real hardware reboot (FADT reset register, or 0xCF9 fallback)
 *   - MCFG table for PCIe MMIO config space (future use)
 *
 * RSDP is obtained from the Limine bootloader.
 * All pointers are physical addresses accessed via HHDM.
 */

use core::arch::asm;
use crate::arch::x86_64::serial;
use crate::arch::x86_64::boot;

// ══════════════════════════════════════════════════════════════════════════════
// ACPI table structures
// ══════════════════════════════════════════════════════════════════════════════

/// RSDP v1 (ACPI 1.0) — 20 bytes
#[repr(C, packed)]
struct Rsdp {
    signature:    [u8; 8],   // "RSD PTR "
    checksum:     u8,
    oem_id:       [u8; 6],
    revision:     u8,        // 0 = ACPI 1.0, 2 = ACPI 2.0+
    rsdt_address: u32,       // physical address of RSDT
}

/// RSDP v2 (ACPI 2.0+) — 36 bytes
#[repr(C, packed)]
struct Rsdp2 {
    v1:             Rsdp,
    length:         u32,
    xsdt_address:   u64,     // physical address of XSDT (64-bit)
    extended_checksum: u8,
    reserved:       [u8; 3],
}

/// Standard ACPI table header (SDT header) — 36 bytes
#[repr(C, packed)]
pub struct SdtHeader {
    pub signature:    [u8; 4],
    pub length:       u32,
    pub revision:     u8,
    pub checksum:     u8,
    pub oem_id:       [u8; 6],
    pub oem_table_id: [u8; 8],
    pub oem_revision: u32,
    pub creator_id:   u32,
    pub creator_revision: u32,
}

/// Fixed ACPI Description Table (FADT / FACP) — partial, we only need specific fields
#[repr(C, packed)]
struct Fadt {
    header:         SdtHeader,
    firmware_ctrl:  u32,          // offset 36
    dsdt:           u32,          // offset 40
    _reserved1:     u8,           // offset 44
    preferred_pm_profile: u8,     // offset 45
    sci_interrupt:  u16,          // offset 46
    smi_command_port: u32,        // offset 48
    acpi_enable:    u8,           // offset 52
    acpi_disable:   u8,           // offset 53
    s4bios_req:     u8,           // offset 54
    pstate_control: u8,           // offset 55
    pm1a_event_block: u32,        // offset 56
    pm1b_event_block: u32,        // offset 60
    pm1a_control_block: u32,      // offset 64 ← PM1a_CNT_BLK (I/O port)
    pm1b_control_block: u32,      // offset 68
    pm2_control_block: u32,       // offset 72
    pm_timer_block: u32,          // offset 76
    gpe0_block:     u32,          // offset 80
    gpe1_block:     u32,          // offset 84
    pm1_event_length: u8,         // offset 88
    pm1_control_length: u8,       // offset 89
    pm2_control_length: u8,       // offset 90
    pm_timer_length: u8,          // offset 91
    gpe0_block_length: u8,        // offset 92
    gpe1_block_length: u8,        // offset 93
    gpe1_base:      u8,           // offset 94
    cstate_control: u8,           // offset 95
    worst_c2_latency: u16,        // offset 96
    worst_c3_latency: u16,        // offset 98
    flush_size:     u16,          // offset 100
    flush_stride:   u16,          // offset 102
    duty_offset:    u8,           // offset 104
    duty_width:     u8,           // offset 105
    day_alarm:      u8,           // offset 106
    month_alarm:    u8,           // offset 107
    century:        u8,           // offset 108
    boot_arch_flags: u16,         // offset 109 (ACPI 2.0+)
    _reserved2:     u8,           // offset 111
    flags:          u32,          // offset 112
    reset_register: GenericAddress, // offset 116 (ACPI 2.0+)
    reset_value:    u8,           // offset 128
    arm_boot_arch:  u16,          // offset 129
    fadt_minor_version: u8,       // offset 131
}

/// ACPI Generic Address Structure (GAS) — 12 bytes
#[repr(C, packed)]
#[derive(Clone, Copy)]
struct GenericAddress {
    address_space: u8,   // 0=system memory, 1=system I/O, 2=PCI config
    bit_width:     u8,
    bit_offset:    u8,
    access_size:   u8,   // 0=undefined, 1=byte, 2=word, 3=dword, 4=qword
    address:       u64,
}

// ══════════════════════════════════════════════════════════════════════════════
// Parsed ACPI state
// ══════════════════════════════════════════════════════════════════════════════

/// Cached ACPI data extracted from tables
struct AcpiState {
    initialized:     bool,
    /// PM1a Control Block I/O port (from FADT)
    pm1a_cnt_blk:    u32,
    /// PM1b Control Block I/O port (0 if not present)
    pm1b_cnt_blk:    u32,
    /// PM1a Event Block I/O port (from FADT) — used for SCI status/enable
    pm1a_evt_blk:    u32,
    /// Length of the PM1 event register block in bytes (pm1_event_length from FADT)
    pm1_event_len:   u8,
    /// SLP_TYPa value for S5 (shutdown) state
    slp_typa_s5:     u16,
    /// SLP_TYPb value for S5 (if PM1b exists)
    slp_typb_s5:     u16,
    /// FADT reset register (ACPI 2.0+)
    reset_reg:       GenericAddress,
    /// FADT reset value
    reset_val:       u8,
    /// Whether FADT has valid reset register (ACPI 2.0+ with RESET_REG_SUP flag)
    has_reset_reg:   bool,
    /// SCI interrupt number
    sci_irq:         u16,
    /// SMI command port and the value that switches the chipset into ACPI mode
    smi_cmd:         u32,
    acpi_enable_val: u8,
}

static mut ACPI: AcpiState = AcpiState {
    initialized:   false,
    pm1a_cnt_blk:  0,
    pm1b_cnt_blk:  0,
    pm1a_evt_blk:  0,
    pm1_event_len: 0,
    slp_typa_s5:   0,
    slp_typb_s5:   0,
    reset_reg:     GenericAddress {
        address_space: 0, bit_width: 0, bit_offset: 0, access_size: 0, address: 0,
    },
    reset_val:     0,
    has_reset_reg: false,
    sci_irq:       0,
    smi_cmd:       0,
    acpi_enable_val: 0,
};

// ══════════════════════════════════════════════════════════════════════════════
// HHDM helper: physical → virtual
// ══════════════════════════════════════════════════════════════════════════════

fn phys_to_virt(phys: u64) -> *const u8 {
    let offset = boot::hhdm_offset().unwrap_or(0);
    (phys + offset) as *const u8
}

// ══════════════════════════════════════════════════════════════════════════════
// ACPI initialization
// ══════════════════════════════════════════════════════════════════════════════

/// Initialize ACPI subsystem: parse RSDP → RSDT/XSDT → FADT → DSDT (for S5).
/// Call once during boot (after HHDM is set up).
pub fn init() -> bool {
    serial::write_str("[ACPI] Initializing...\r\n");

    // Get RSDP from Limine bootloader
    let rsdp_ptr = match boot::rsdp_address() {
        Some(p) => p,
        None => {
            // Fallback: scan EBDA and BIOS ROM area
            serial::write_str("[ACPI] Limine RSDP not available, scanning memory...\r\n");
            match scan_for_rsdp() {
                Some(p) => p,
                None => {
                    serial::write_str("[ACPI] RSDP not found!\r\n");
                    return false;
                }
            }
        }
    };

    serial::write_str("[ACPI] RSDP found at 0x");
    serial_hex(rsdp_ptr as u64);
    serial::write_str("\r\n");

    // Validate RSDP signature
    let rsdp = unsafe { &*(rsdp_ptr as *const Rsdp) };
    if &rsdp.signature != b"RSD PTR " {
        serial::write_str("[ACPI] Invalid RSDP signature\r\n");
        return false;
    }

    // Checksum validation (RSDP v1: first 20 bytes sum to 0 mod 256)
    let rsdp_bytes = unsafe { core::slice::from_raw_parts(rsdp_ptr, 20) };
    let sum: u8 = rsdp_bytes.iter().fold(0u8, |a, &b| a.wrapping_add(b));
    if sum != 0 {
        serial::write_str("[ACPI] RSDP checksum failed\r\n");
        return false;
    }

    // Determine ACPI version and get table root
    let acpi_v2 = rsdp.revision >= 2;
    serial::write_str("[ACPI] ACPI revision: ");
    if acpi_v2 { serial::write_str("2.0+\r\n"); } else { serial::write_str("1.0\r\n"); }

    // Parse RSDT or XSDT to find FADT
    let fadt_ptr = if acpi_v2 {
        let rsdp2 = unsafe { &*(rsdp_ptr as *const Rsdp2) };
        let xsdt_phys = rsdp2.xsdt_address;
        if xsdt_phys != 0 {
            serial::write_str("[ACPI] XSDT at 0x");
            serial_hex(xsdt_phys);
            serial::write_str("\r\n");
            find_table_xsdt(xsdt_phys, b"FACP")
        } else {
            // Fallback to RSDT
            let rsdt_phys = rsdp.rsdt_address as u64;
            find_table_rsdt(rsdt_phys, b"FACP")
        }
    } else {
        let rsdt_phys = rsdp.rsdt_address as u64;
        serial::write_str("[ACPI] RSDT at 0x");
        serial_hex(rsdt_phys);
        serial::write_str("\r\n");
        find_table_rsdt(rsdt_phys, b"FACP")
    };

    let fadt_virt = match fadt_ptr {
        Some(p) => p,
        None => {
            serial::write_str("[ACPI] FADT (FACP) not found!\r\n");
            return false;
        }
    };

    serial::write_str("[ACPI] FADT found\r\n");

    // Remember the root table so other tables (MADT, ...) can be found later.
    unsafe {
        if acpi_v2 {
            let x = (*(rsdp_ptr as *const Rsdp2)).xsdt_address;
            if x != 0 {
                ROOT_PHYS = x;
                ROOT_XSDT = true;
            } else {
                ROOT_PHYS = rsdp.rsdt_address as u64;
            }
        } else {
            ROOT_PHYS = rsdp.rsdt_address as u64;
        }
    }
    parse_madt();

    // Extract FADT fields
    let fadt = unsafe { &*(fadt_virt as *const Fadt) };
    unsafe {
        ACPI.pm1a_cnt_blk = fadt.pm1a_control_block;
        ACPI.pm1b_cnt_blk = fadt.pm1b_control_block;
        ACPI.sci_irq = fadt.sci_interrupt;
        ACPI.pm1a_evt_blk = fadt.pm1a_event_block;
        ACPI.pm1_event_len = fadt.pm1_event_length;

        serial::write_str("[ACPI] PM1a_CNT_BLK: 0x");
        serial_hex(ACPI.pm1a_cnt_blk as u64);
        serial::write_str("\r\n");
        serial::write_str("[ACPI] PM1a_EVT_BLK: 0x");
        serial_hex(ACPI.pm1a_evt_blk as u64);
        serial::write_str(" SCI_IRQ=");
        serial_dec(ACPI.sci_irq as u64);
        serial::write_str("\r\n");

        if ACPI.pm1b_cnt_blk != 0 {
            serial::write_str("[ACPI] PM1b_CNT_BLK: 0x");
            serial_hex(ACPI.pm1b_cnt_blk as u64);
            serial::write_str("\r\n");
        }

        // Take ACPI ownership from UEFI/SMM: set SCI_EN (bit 0) in PM1a_CNT.
        // This routes ACPI events (including power button) to the OS via SCI IRQ
        // instead of letting firmware handle them (which causes instant power-off).
        ACPI.smi_cmd = fadt.smi_command_port;
        ACPI.acpi_enable_val = fadt.acpi_enable;
        if ACPI.pm1a_cnt_blk != 0 {
            enable_acpi_mode();

            // Enable power-button SCI: PWRBTN_EN is bit 8 in PM1a_EVT_EN.
            // PM1a_EVT_EN is in the upper half of the PM1 event block:
            //   PM1a_EVT_BLK[0 .. len/2-1]  = PM1a_STS  (status, R/W1C)
            //   PM1a_EVT_BLK[len/2 .. len-1] = PM1a_EN   (enable, R/W)
            if ACPI.pm1a_evt_blk != 0 && ACPI.pm1_event_len >= 2 {
                let half = (ACPI.pm1_event_len / 2) as u32;
                let en_port = (ACPI.pm1a_evt_blk + half) as u16;
                let en_val: u16;
                asm!("in ax, dx", in("dx") en_port, out("ax") en_val, options(nomem, nostack));
                // bit 8 = PWRBTN_EN
                asm!("out dx, ax", in("dx") en_port, in("ax") en_val | (1u16 << 8), options(nomem, nostack));
                serial::write_str("[ACPI] PWRBTN_EN set\r\n");
            }
        }

        // Check for ACPI 2.0+ reset register
        // FADT flags bit 10 = RESET_REG_SUP
        if acpi_v2 && fadt.header.length >= 129 && (fadt.flags & (1 << 10)) != 0 {
            ACPI.reset_reg = fadt.reset_register;
            ACPI.reset_val = fadt.reset_value;
            ACPI.has_reset_reg = ACPI.reset_reg.address != 0;
            if ACPI.has_reset_reg {
                serial::write_str("[ACPI] Reset register: space=");
                serial_dec(ACPI.reset_reg.address_space as u64);
                serial::write_str(" addr=0x");
                serial_hex(ACPI.reset_reg.address);
                serial::write_str(" val=0x");
                serial_hex(ACPI.reset_val as u64);
                serial::write_str("\r\n");
            }
        }
    }

    // Parse DSDT to find \_S5 SLP_TYP values for shutdown
    let dsdt_phys = if acpi_v2 && fadt.header.length >= 148 {
        // X_DSDT (64-bit) is at offset 140 in FADT
        let x_dsdt_ptr = unsafe {
            let p = (fadt_virt as *const u8).add(140);
            *(p as *const u64)
        };
        if x_dsdt_ptr != 0 { x_dsdt_ptr } else { fadt.dsdt as u64 }
    } else {
        fadt.dsdt as u64
    };

    if dsdt_phys != 0 {
        let dsdt_virt = phys_to_virt(dsdt_phys);
        parse_s5_from_dsdt(dsdt_virt);
        parse_prt(dsdt_virt);
    } else {
        serial::write_str("[ACPI] No DSDT — using default S5 SLP_TYP=5\r\n");
        unsafe {
            ACPI.slp_typa_s5 = 5;
            ACPI.slp_typb_s5 = 5;
        }
    }

    unsafe { ACPI.initialized = true; }
    serial::write_str("[ACPI] Initialization complete\r\n");
    true
}

/// Check if ACPI is available and initialized
pub fn is_available() -> bool {
    unsafe { ACPI.initialized }
}

/// Returns true if the given IRQ number is the ACPI SCI interrupt.
pub fn is_sci_irq(irq: u8) -> bool {
    unsafe { ACPI.initialized && ACPI.sci_irq as u8 == irq }
}

/// Handle an ACPI SCI interrupt.
/// Reads PM1a_STS; if the power-button bit (bit 8) is set, clears it and
/// initiates a graceful ACPI shutdown.
pub fn handle_sci() {
    unsafe {
        if !ACPI.initialized || ACPI.pm1a_evt_blk == 0 { return; }

        let sts_port = ACPI.pm1a_evt_blk as u16;
        let pm1_sts: u16;
        asm!("in ax, dx", in("dx") sts_port, out("ax") pm1_sts, options(nomem, nostack));

        if pm1_sts & (1u16 << 8) != 0 {
            // PWRBTN_STS set — W1C to acknowledge, then shut down gracefully.
            serial::write_str("[ACPI] Power button pressed — shutting down\r\n");
            asm!("out dx, ax", in("dx") sts_port, in("ax") (1u16 << 8), options(nomem, nostack));
            shutdown();
        }
        // If other STS bits are set we leave them for future handlers.
    }
}

// ══════════════════════════════════════════════════════════════════════════════
// RSDP scanning fallback (if Limine doesn't provide it)
// ══════════════════════════════════════════════════════════════════════════════

fn scan_for_rsdp() -> Option<*const u8> {
    // Scan EBDA (Extended BIOS Data Area) — first KiB at segment from 0x040E
    let ebda_seg = unsafe { *(phys_to_virt(0x040E) as *const u16) } as u64;
    let ebda_base = ebda_seg << 4;
    if ebda_base != 0 {
        if let Some(p) = scan_region(ebda_base, 1024) {
            return Some(p);
        }
    }

    // Scan BIOS ROM area: 0xE0000 - 0xFFFFF
    scan_region(0xE0000, 0x20000)
}

fn scan_region(base: u64, length: usize) -> Option<*const u8> {
    let start = phys_to_virt(base);
    let mut offset = 0usize;
    while offset + 20 <= length {
        let ptr = unsafe { start.add(offset) };
        let sig = unsafe { core::slice::from_raw_parts(ptr, 8) };
        if sig == b"RSD PTR " {
            // Validate checksum
            let bytes = unsafe { core::slice::from_raw_parts(ptr, 20) };
            let sum: u8 = bytes.iter().fold(0u8, |a, &b| a.wrapping_add(b));
            if sum == 0 {
                return Some(ptr);
            }
        }
        offset += 16; // RSDP is always 16-byte aligned
    }
    None
}

// ══════════════════════════════════════════════════════════════════════════════
// Table lookup: RSDT (32-bit pointers) and XSDT (64-bit pointers)
// ══════════════════════════════════════════════════════════════════════════════

fn find_table_rsdt(rsdt_phys: u64, signature: &[u8; 4]) -> Option<*const u8> {
    let rsdt_virt = phys_to_virt(rsdt_phys);
    let header = unsafe { &*(rsdt_virt as *const SdtHeader) };

    if &header.signature != b"RSDT" {
        serial::write_str("[ACPI] Invalid RSDT signature\r\n");
        return None;
    }

    let entry_count = (header.length as usize - core::mem::size_of::<SdtHeader>()) / 4;
    let entries_ptr = unsafe { rsdt_virt.add(core::mem::size_of::<SdtHeader>()) as *const u32 };

    for i in 0..entry_count {
        let entry_phys = unsafe { *entries_ptr.add(i) } as u64;
        if entry_phys == 0 { continue; }
        let entry_virt = phys_to_virt(entry_phys);
        let entry_header = unsafe { &*(entry_virt as *const SdtHeader) };
        if &entry_header.signature == signature {
            return Some(entry_virt);
        }
    }
    None
}

fn find_table_xsdt(xsdt_phys: u64, signature: &[u8; 4]) -> Option<*const u8> {
    let xsdt_virt = phys_to_virt(xsdt_phys);
    let header = unsafe { &*(xsdt_virt as *const SdtHeader) };

    if &header.signature != b"XSDT" {
        serial::write_str("[ACPI] Invalid XSDT signature\r\n");
        return None;
    }

    let entry_count = (header.length as usize - core::mem::size_of::<SdtHeader>()) / 8;
    let entries_ptr = unsafe { xsdt_virt.add(core::mem::size_of::<SdtHeader>()) as *const u64 };

    for i in 0..entry_count {
        let entry_phys = unsafe { *entries_ptr.add(i) };
        if entry_phys == 0 { continue; }
        let entry_virt = phys_to_virt(entry_phys);
        let entry_header = unsafe { &*(entry_virt as *const SdtHeader) };
        if &entry_header.signature == signature {
            return Some(entry_virt);
        }
    }
    None
}

// ══════════════════════════════════════════════════════════════════════════════
// DSDT \_S5 object parsing
// ══════════════════════════════════════════════════════════════════════════════

/// Search the DSDT (or SSDT) AML bytecode for the \_S5_ object.
/// The S5 object contains SLP_TYPa and SLP_TYPb values needed for shutdown.
///
/// AML encoding of \_S5_ typically looks like:
///   08 5F53355F 12 ...   (NameOp, "_S5_", PackageOp, ...)
///   The package contains: NumElements, ByteConst(SLP_TYPa), ByteConst(SLP_TYPb), ...
fn parse_s5_from_dsdt(dsdt_virt: *const u8) {
    let header = unsafe { &*(dsdt_virt as *const SdtHeader) };
    let dsdt_len = header.length as usize;

    if dsdt_len < core::mem::size_of::<SdtHeader>() + 8 {
        serial::write_str("[ACPI] DSDT too small\r\n");
        unsafe {
            ACPI.slp_typa_s5 = 5;
            ACPI.slp_typb_s5 = 5;
        }
        return;
    }

    // Search for "_S5_" in AML bytecode after the header
    let aml_start = core::mem::size_of::<SdtHeader>();
    let aml = unsafe { core::slice::from_raw_parts(dsdt_virt.add(aml_start), dsdt_len - aml_start) };

    // Look for the byte sequence: 08 5F 53 35 5F (NameOp followed by "_S5_")
    // then 12 (PackageOp)
    let name_bytes = b"_S5_";

    // The name may carry a root prefix: 08 5C "_S5_" (VMware writes Name (\_S5, ...)).
    for i in 0..aml.len().saturating_sub(20) {
        if aml[i] == 0x08 {
            let name_at = if aml[i + 1] == 0x5C { i + 2 } else { i + 1 };
            // Check for "_S5_" name
            if &aml[name_at..name_at + 4] == name_bytes {
                // Found NameOp "_S5_" — next should be PackageOp (0x12)
                let pkg_start = name_at + 4;
                if pkg_start >= aml.len() { continue; }

                if aml[pkg_start] == 0x12 {
                    // Parse package: skip PkgLength encoding
                    let (pkg_data_start, _pkg_len) = parse_pkg_length(aml, pkg_start + 1);
                    if pkg_data_start >= aml.len() { continue; }

                    // Skip NumElements byte
                    let elem_start = pkg_data_start + 1;
                    if elem_start >= aml.len() { continue; }

                    // Read SLP_TYPa (first element)
                    let (slp_typa, next) = read_aml_integer(aml, elem_start);
                    // Read SLP_TYPb (second element)
                    let (slp_typb, _) = read_aml_integer(aml, next);

                    // SLP_TYP is a 3-bit field
                    unsafe {
                        ACPI.slp_typa_s5 = (slp_typa & 7) as u16;
                        ACPI.slp_typb_s5 = (slp_typb & 7) as u16;
                    }

                    serial::write_str("[ACPI] S5 SLP_TYPa=");
                    serial_dec(slp_typa);
                    serial::write_str(" SLP_TYPb=");
                    serial_dec(slp_typb);
                    serial::write_str("\r\n");
                    return;
                }
            }
        }
    }

    // \_S5_ not found — use common defaults
    serial::write_str("[ACPI] \\_S5_ not found in DSDT, using defaults (SLP_TYP=5)\r\n");
    unsafe {
        ACPI.slp_typa_s5 = 5;
        ACPI.slp_typb_s5 = 5;
    }
}

/// Parse AML PkgLength encoding (1-4 bytes).
/// Returns (offset_after_pkglen, total_package_length).
fn parse_pkg_length(aml: &[u8], offset: usize) -> (usize, usize) {
    if offset >= aml.len() { return (offset, 0); }
    let lead = aml[offset];
    let byte_count = ((lead >> 6) & 0x03) as usize;

    if byte_count == 0 {
        // Single byte: length = lead & 0x3F
        (offset + 1, (lead & 0x3F) as usize)
    } else {
        // Multi-byte: lead provides low 4 bits, following bytes provide rest
        let mut len = (lead & 0x0F) as usize;
        for i in 0..byte_count {
            if offset + 1 + i >= aml.len() { return (offset + 1 + byte_count, len); }
            len |= (aml[offset + 1 + i] as usize) << (4 + 8 * i);
        }
        (offset + 1 + byte_count, len)
    }
}

/// Read an AML integer constant (ByteConst, WordConst, DWordConst, or raw byte).
/// Returns (value, next_offset).
fn read_aml_integer(aml: &[u8], offset: usize) -> (u64, usize) {
    if offset >= aml.len() { return (0, offset); }
    match aml[offset] {
        0x0A => {
            // BytePrefix: next byte is the value
            if offset + 1 < aml.len() {
                (aml[offset + 1] as u64, offset + 2)
            } else {
                (0, offset + 1)
            }
        }
        0x0B => {
            // WordPrefix: next 2 bytes (LE)
            if offset + 2 < aml.len() {
                let val = u16::from_le_bytes([aml[offset + 1], aml[offset + 2]]);
                (val as u64, offset + 3)
            } else {
                (0, offset + 3)
            }
        }
        0x0C => {
            // DWordPrefix: next 4 bytes (LE)
            if offset + 4 < aml.len() {
                let val = u32::from_le_bytes([
                    aml[offset + 1], aml[offset + 2],
                    aml[offset + 3], aml[offset + 4],
                ]);
                (val as u64, offset + 5)
            } else {
                (0, offset + 5)
            }
        }
        0x00 => (0, offset + 1), // ZeroOp
        0x01 => (1, offset + 1), // OneOp
        0xFF => (u64::MAX, offset + 1), // OnesOp
        b => {
            // Direct byte value (0x02..0x09 are reserved but some BIOSes use raw bytes)
            (b as u64, offset + 1)
        }
    }
}

// ══════════════════════════════════════════════════════════════════════════════
// Shutdown (S5 sleep state)
// ══════════════════════════════════════════════════════════════════════════════

/// Switch the chipset from legacy (SMM) mode into ACPI mode: write ACPI_ENABLE to the
/// SMI command port and wait for SCI_EN. Firmware that already handed over ACPI is left alone.
fn enable_acpi_mode() {
    unsafe {
        let cnt_port = ACPI.pm1a_cnt_blk as u16;
        let read_cnt = || -> u16 {
            let v: u16;
            asm!("in ax, dx", in("dx") cnt_port, out("ax") v, options(nomem, nostack));
            v
        };
        if read_cnt() & 1 != 0 {
            serial::write_str("[ACPI] SCI_EN already set\r\n");
            return;
        }
        if ACPI.smi_cmd != 0 && ACPI.acpi_enable_val != 0 {
            asm!("out dx, al", in("dx") ACPI.smi_cmd as u16, in("al") ACPI.acpi_enable_val,
                options(nomem, nostack));
            for _ in 0..3_000_000u32 {
                if read_cnt() & 1 != 0 {
                    serial::write_str("[ACPI] ACPI mode enabled via SMI_CMD\r\n");
                    return;
                }
                asm!("pause");
            }
            serial::write_str("[ACPI] SMI_CMD did not set SCI_EN\r\n");
        }
        // Last resort for firmware without an SMI command port
        asm!("out dx, ax", in("dx") cnt_port, in("ax") read_cnt() | 1, options(nomem, nostack));
        serial::write_str("[ACPI] SCI_EN set directly\r\n");
    }
}

/// Perform ACPI shutdown (S5 sleep state).
/// Falls back to emulator-specific ports if ACPI is not available.
pub fn shutdown() {
    serial::write_str("[ACPI] Shutdown requested\r\n");
    crate::fs::aeternafs::flush_for_power();
    crate::drivers::audio::stop();

    unsafe {
        asm!("cli");

        if ACPI.initialized && ACPI.pm1a_cnt_blk != 0 {
            // Sleep requests are ignored while the chipset is still in legacy (SMM) mode
            enable_acpi_mode();

            // Clear WAK_STS (bit 15 of PM1a_STS, write-1-to-clear)
            if ACPI.pm1a_evt_blk != 0 {
                asm!("out dx, ax", in("dx") ACPI.pm1a_evt_blk as u16, in("ax") 1u16 << 15,
                    options(nomem, nostack));
            }

            // Read-modify-write: keep SCI_EN and the other bits, replace SLP_TYP (bits 10..12),
            // then set SLP_EN (bit 13) in a separate write as the spec recommends.
            let port_a = ACPI.pm1a_cnt_blk as u16;
            let cur: u16;
            asm!("in ax, dx", in("dx") port_a, out("ax") cur, options(nomem, nostack));
            let typ = (cur & !(7 << 10 | 1 << 13)) | (ACPI.slp_typa_s5 & 7) << 10;
            serial::write_str("[ACPI] PM1a_CNT 0x");
            serial_hex(cur as u64);
            serial::write_str(" -> 0x");
            serial_hex((typ | 1 << 13) as u64);
            serial::write_str(" (port 0x");
            serial_hex(port_a as u64);
            serial::write_str(")\r\n");

            let port_b = ACPI.pm1b_cnt_blk as u16;
            let mut typ_b = 0u16;
            if port_b != 0 {
                let cur_b: u16;
                asm!("in ax, dx", in("dx") port_b, out("ax") cur_b, options(nomem, nostack));
                typ_b = (cur_b & !(7 << 10 | 1 << 13)) | (ACPI.slp_typb_s5 & 7) << 10;
                asm!("out dx, ax", in("dx") port_b, in("ax") typ_b, options(nomem, nostack));
            }
            asm!("out dx, ax", in("dx") port_a, in("ax") typ, options(nomem, nostack));
            if port_b != 0 {
                asm!("out dx, ax", in("dx") port_b, in("ax") typ_b | 1 << 13, options(nomem, nostack));
            }
            asm!("out dx, ax", in("dx") port_a, in("ax") typ | 1 << 13, options(nomem, nostack));

            // Wait a bit for the hardware to respond
            for _ in 0..1000000u32 { asm!("pause"); }
        }

        // Fallback: QEMU shutdown port
        serial::write_str("[ACPI] Trying QEMU shutdown port 0x604\r\n");
        asm!("out dx, ax", in("dx") 0x604u16, in("ax") 0x2000u16, options(nomem, nostack));

        // Fallback: Bochs/old QEMU shutdown port
        asm!("out dx, ax", in("dx") 0xB004u16, in("ax") 0x2000u16, options(nomem, nostack));

        // Fallback: VirtualBox shutdown port
        asm!("out dx, ax", in("dx") 0x4004u16, in("ax") 0x3400u16, options(nomem, nostack));
    }
}

// ══════════════════════════════════════════════════════════════════════════════
// Reboot
// ══════════════════════════════════════════════════════════════════════════════

/// Perform ACPI reboot.
/// Tries: FADT reset register → PCI reset (0xCF9) → PS/2 controller → triple fault.
pub fn reboot() {
    serial::write_str("[ACPI] Reboot requested\r\n");
    crate::fs::aeternafs::flush_for_power();
    crate::drivers::audio::stop();

    unsafe {
        asm!("cli");

        // Method 1: FADT reset register (ACPI 2.0+)
        if ACPI.initialized && ACPI.has_reset_reg {
            serial::write_str("[ACPI] Using FADT reset register\r\n");
            match ACPI.reset_reg.address_space {
                1 => {
                    // System I/O space
                    let port = ACPI.reset_reg.address as u16;
                    let val = ACPI.reset_val;
                    asm!("out dx, al",
                        in("dx") port,
                        in("al") val,
                        options(nomem, nostack));
                }
                0 => {
                    // System memory space
                    let addr = phys_to_virt(ACPI.reset_reg.address) as *mut u8;
                    core::ptr::write_volatile(addr, ACPI.reset_val);
                }
                2 => {
                    // PCI Configuration Space
                    // address = bus<<16 | device<<11 | function<<8 | offset
                    let addr = ACPI.reset_reg.address as u32;
                    let pci_addr = 0x80000000 | addr;
                    asm!("out dx, eax",
                        in("dx") 0xCF8u16,
                        in("eax") pci_addr & 0xFFFFFFFC,
                        options(nomem, nostack));
                    let data_port = 0xCFC + (addr & 3);
                    asm!("out dx, al",
                        in("dx") data_port as u16,
                        in("al") ACPI.reset_val,
                        options(nomem, nostack));
                }
                _ => {}
            }
            for _ in 0..1000000u32 { asm!("pause"); }
        }

        // Method 2: PCI reset control register (0xCF9)
        serial::write_str("[ACPI] Trying PCI reset (0xCF9)\r\n");
        // Arm SYS_RST first, then raise RST_CPU: a hard (platform) reset, as Linux does.
        // Raising RST_CPU alone (0x04) is a soft INIT-only reset, which leaves chipset
        // state behind and can hang UEFI firmware (seen in VMware).
        asm!("out dx, al", in("dx") 0xCF9u16, in("al") 0x02u8, options(nomem, nostack)); // SYS_RST
        for _ in 0..10_000u32 { asm!("pause"); }
        asm!("out dx, al", in("dx") 0xCF9u16, in("al") 0x06u8, options(nomem, nostack)); // SYS_RST | RST_CPU
        for _ in 0..1000000u32 { asm!("pause"); }

        // Method 3: PS/2 keyboard controller reset
        serial::write_str("[ACPI] Trying PS/2 keyboard controller reset\r\n");
        let mut timeout = 100000u32;
        loop {
            let status: u8;
            asm!("in al, dx", in("dx") 0x64u16, out("al") status, options(nomem, nostack));
            if status & 0x02 == 0 || timeout == 0 { break; }
            timeout -= 1;
        }
        asm!("out dx, al", in("dx") 0x64u16, in("al") 0xFEu8, options(nomem, nostack));
        for _ in 0..1000000u32 { asm!("pause"); }

        // Method 4: Triple fault (last resort)
        serial::write_str("[ACPI] Triple fault reboot\r\n");
        let null_idt: [u8; 6] = [0; 6];
        asm!("lidt [{}]", in(reg) &null_idt, options(noreturn));
    }
}

// ══════════════════════════════════════════════════════════════════════════════
// Info / diagnostics
// ══════════════════════════════════════════════════════════════════════════════

/// Get PM1a control block port (for diagnostics)
pub fn pm1a_cnt_blk() -> u32 {
    unsafe { ACPI.pm1a_cnt_blk }
}

/// Get SCI interrupt number
pub fn sci_irq() -> u16 {
    unsafe { ACPI.sci_irq }
}

/// Get S5 SLP_TYP values
pub fn s5_slp_typ() -> (u16, u16) {
    unsafe { (ACPI.slp_typa_s5, ACPI.slp_typb_s5) }
}

// ══════════════════════════════════════════════════════════════════════════════
// MADT (interrupt controller description)
// ══════════════════════════════════════════════════════════════════════════════

static mut ROOT_PHYS: u64 = 0;
static mut ROOT_XSDT: bool = false;

pub const MADT_MAX_IOAPICS: usize = 8;
pub const MADT_MAX_OVERRIDES: usize = 32;
pub const MADT_MAX_NMIS: usize = 16;

/// One I/O APIC.
#[derive(Clone, Copy)]
pub struct MadtIoApic {
    pub id: u8,
    pub addr: u32,
    pub gsi_base: u32,
}

/// Interrupt source override: ISA IRQ `source` is wired to global system interrupt `gsi`.
/// `flags` are the MPS INTI flags: bits 0-1 polarity (1 high, 3 low), bits 2-3 trigger
/// (1 edge, 3 level), 0 = bus default.
#[derive(Clone, Copy)]
pub struct MadtOverride {
    pub bus: u8,
    pub source: u8,
    pub gsi: u32,
    pub flags: u16,
}

/// Non-maskable interrupt wired to a local APIC pin (`gsi` unused) or to a GSI (`lint` = 0xFF).
#[derive(Clone, Copy)]
pub struct MadtNmi {
    /// ACPI processor id (0xFF = all processors); 0xFFFF_FFFF for an I/O APIC NMI source.
    pub cpu: u32,
    pub flags: u16,
    pub lint: u8,
    pub gsi: u32,
}

/// One enabled (or online-capable) processor from the MADT.
#[derive(Clone, Copy)]
pub struct MadtCpu {
    pub acpi_id: u32,
    pub apic_id: u32,
    /// Listed through a x2APIC entry (the kernel only drives xAPIC and skips these above 254).
    pub x2apic: bool,
}

pub const MADT_MAX_CPUS: usize = 16;

pub struct Madt {
    pub lapic_addr: u64,
    /// Bit 0: the machine also has dual 8259 PICs.
    pub flags: u32,
    pub cpu_count: u32,
    pub boot_apic_id: u8,
    /// The first `cpu_listed` enabled processors, in MADT order.
    pub cpu_listed: usize,
    pub cpus: [MadtCpu; MADT_MAX_CPUS],
    pub ioapic_count: usize,
    pub ioapics: [MadtIoApic; MADT_MAX_IOAPICS],
    pub override_count: usize,
    pub overrides: [MadtOverride; MADT_MAX_OVERRIDES],
    pub nmi_count: usize,
    pub nmis: [MadtNmi; MADT_MAX_NMIS],
}

static mut MADT: Madt = Madt {
    lapic_addr: 0,
    flags: 0,
    cpu_count: 0,
    boot_apic_id: 0,
    cpu_listed: 0,
    cpus: [MadtCpu { acpi_id: 0, apic_id: 0, x2apic: false }; MADT_MAX_CPUS],
    ioapic_count: 0,
    ioapics: [MadtIoApic { id: 0, addr: 0, gsi_base: 0 }; MADT_MAX_IOAPICS],
    override_count: 0,
    overrides: [MadtOverride { bus: 0, source: 0, gsi: 0, flags: 0 }; MADT_MAX_OVERRIDES],
    nmi_count: 0,
    nmis: [MadtNmi { cpu: 0, flags: 0, lint: 0, gsi: 0 }; MADT_MAX_NMIS],
};
static mut MADT_VALID: bool = false;

/// The parsed MADT, if the firmware has one.
pub fn madt() -> Option<&'static Madt> {
    unsafe {
        if MADT_VALID { Some(&*core::ptr::addr_of!(MADT)) } else { None }
    }
}

/// Find an ACPI table by signature in the RSDT/XSDT (after `init`).
pub fn find_table(signature: &[u8; 4]) -> Option<*const u8> {
    let (root, xsdt) = unsafe { (ROOT_PHYS, ROOT_XSDT) };
    if root == 0 {
        return None;
    }
    if xsdt { find_table_xsdt(root, signature) } else { find_table_rsdt(root, signature) }
}

fn rd8(p: *const u8, off: usize) -> u8 {
    unsafe { core::ptr::read_unaligned(p.add(off)) }
}
fn rd16(p: *const u8, off: usize) -> u16 {
    unsafe { core::ptr::read_unaligned(p.add(off) as *const u16) }
}
fn rd32(p: *const u8, off: usize) -> u32 {
    unsafe { core::ptr::read_unaligned(p.add(off) as *const u32) }
}
fn rd64(p: *const u8, off: usize) -> u64 {
    unsafe { core::ptr::read_unaligned(p.add(off) as *const u64) }
}

fn parse_madt() {
    let t = match find_table(b"APIC") {
        Some(t) => t,
        None => {
            serial::write_str("[ACPI] No MADT: interrupt routing falls back to the 8259 PIC\r\n");
            return;
        }
    };
    let len = rd32(t, 4) as usize;
    if len < 44 || len > 0x10000 {
        serial::write_str("[ACPI] MADT has a bad length\r\n");
        return;
    }
    // SAFETY: single-threaded boot code; MADT is written only here.
    let m = unsafe { &mut *core::ptr::addr_of_mut!(MADT) };
    m.lapic_addr = rd32(t, 36) as u64;
    m.flags = rd32(t, 40);
    let mut off = 44usize;
    while off + 2 <= len {
        let ty = rd8(t, off);
        let el = rd8(t, off + 1) as usize;
        if el < 2 || off + el > len {
            break;
        }
        match ty {
            0 if el >= 8 => {
                // Processor local APIC: bit 0 enabled, bit 1 online-capable
                let flags = rd32(t, off + 4);
                if flags & 3 != 0 {
                    if m.cpu_count == 0 {
                        m.boot_apic_id = rd8(t, off + 3);
                    }
                    m.cpu_count += 1;
                    if m.cpu_listed < MADT_MAX_CPUS {
                        m.cpus[m.cpu_listed] = MadtCpu { acpi_id: rd8(t, off + 2) as u32, apic_id: rd8(t, off + 3) as u32, x2apic: false };
                        m.cpu_listed += 1;
                    }
                }
            }
            1 if el >= 12 => {
                if m.ioapic_count < MADT_MAX_IOAPICS {
                    m.ioapics[m.ioapic_count] = MadtIoApic {
                        id: rd8(t, off + 2),
                        addr: rd32(t, off + 4),
                        gsi_base: rd32(t, off + 8),
                    };
                    m.ioapic_count += 1;
                }
            }
            2 if el >= 10 => {
                if m.override_count < MADT_MAX_OVERRIDES {
                    m.overrides[m.override_count] = MadtOverride {
                        bus: rd8(t, off + 2),
                        source: rd8(t, off + 3),
                        gsi: rd32(t, off + 4),
                        flags: rd16(t, off + 8),
                    };
                    m.override_count += 1;
                }
            }
            3 if el >= 8 => {
                if m.nmi_count < MADT_MAX_NMIS {
                    m.nmis[m.nmi_count] = MadtNmi {
                        cpu: 0xFFFF_FFFF,
                        flags: rd16(t, off + 2),
                        lint: 0xFF,
                        gsi: rd32(t, off + 4),
                    };
                    m.nmi_count += 1;
                }
            }
            4 if el >= 6 => {
                if m.nmi_count < MADT_MAX_NMIS {
                    m.nmis[m.nmi_count] = MadtNmi {
                        cpu: rd8(t, off + 2) as u32,
                        flags: rd16(t, off + 3),
                        lint: rd8(t, off + 5),
                        gsi: 0,
                    };
                    m.nmi_count += 1;
                }
            }
            5 if el >= 12 => {
                m.lapic_addr = rd64(t, off + 4);
            }
            9 if el >= 16 => {
                // Processor local x2APIC
                let flags = rd32(t, off + 8);
                if flags & 3 != 0 {
                    m.cpu_count += 1;
                    if m.cpu_listed < MADT_MAX_CPUS {
                        m.cpus[m.cpu_listed] = MadtCpu { acpi_id: rd32(t, off + 12), apic_id: rd32(t, off + 4), x2apic: true };
                        m.cpu_listed += 1;
                    }
                }
            }
            _ => {}
        }
        off += el;
    }
    unsafe { MADT_VALID = true; }

    serial::write_str("[ACPI] MADT: ");
    serial_dec(m.cpu_count as u64);
    serial::write_str(" CPU(s), ");
    serial_dec(m.ioapic_count as u64);
    serial::write_str(" I/O APIC(s), ");
    serial_dec(m.override_count as u64);
    serial::write_str(" override(s), ");
    serial_dec(m.nmi_count as u64);
    serial::write_str(" NMI(s), LAPIC at 0x");
    serial_hex(m.lapic_addr);
    serial::write_str(if m.flags & 1 != 0 { ", PCAT_COMPAT\r\n" } else { "\r\n" });
    for i in 0..m.ioapic_count {
        serial::write_str("[ACPI]   IOAPIC id=");
        serial_dec(m.ioapics[i].id as u64);
        serial::write_str(" addr=0x");
        serial_hex(m.ioapics[i].addr as u64);
        serial::write_str(" gsi_base=");
        serial_dec(m.ioapics[i].gsi_base as u64);
        serial::write_str("\r\n");
    }
    for i in 0..m.override_count {
        let o = m.overrides[i];
        serial::write_str("[ACPI]   override bus=");
        serial_dec(o.bus as u64);
        serial::write_str(" irq=");
        serial_dec(o.source as u64);
        serial::write_str(" -> gsi=");
        serial_dec(o.gsi as u64);
        serial::write_str(" flags=0x");
        serial_hex(o.flags as u64);
        serial::write_str("\r\n");
    }
}

// ══════════════════════════════════════════════════════════════════════════════
// PCI interrupt routing table (_PRT), static part only
// ══════════════════════════════════════════════════════════════════════════════
//
// There is no AML interpreter. This scans the DSDT for a `Name (PRTA|_PRT, Package ...)` whose
// entries are {address, pin, 0, GSI} constants (the form QEMU uses for APIC mode). Entries
// that name a link device (PRTP form) or come from a Method are skipped, so on most real
// machines the table is empty and INTx falls back to the interrupt line register.

#[derive(Clone, Copy)]
struct PrtEntry {
    slot: u8,
    /// 0-3 = INTA-INTD
    pin: u8,
    gsi: u32,
    /// bit 0: edge, bit 1: active low (default 2 = level, active low)
    flags: u8,
}
const PRT_MAX: usize = 160;
static mut PRT: [PrtEntry; PRT_MAX] = [PrtEntry { slot: 0, pin: 0, gsi: 0, flags: 2 }; PRT_MAX];
static mut PRT_N: usize = 0;

/// GSI for INTx pin `pin` (0 = INTA) of device `slot` on PCI bus 0, if the DSDT has a static entry.
pub fn prt_lookup(slot: u8, pin: u8) -> Option<(u32, u8)> {
    unsafe {
        let p = core::slice::from_raw_parts(core::ptr::addr_of!(PRT) as *const PrtEntry, PRT_N);
        p.iter().find(|e| e.slot == slot && e.pin == pin).map(|e| (e.gsi, e.flags))
    }
}

/// AML integer constant at `off`: (value, next offset).
fn aml_int(a: &[u8], off: usize) -> Option<(u64, usize)> {
    let b = *a.get(off)?;
    match b {
        0x00 => Some((0, off + 1)),
        0x01 => Some((1, off + 1)),
        0xFF => Some((u64::MAX, off + 1)),
        0x0A => Some((*a.get(off + 1)? as u64, off + 2)),
        0x0B => Some((u16::from_le_bytes([*a.get(off + 1)?, *a.get(off + 2)?]) as u64, off + 3)),
        0x0C => {
            let s = a.get(off + 1..off + 5)?;
            Some((u32::from_le_bytes([s[0], s[1], s[2], s[3]]) as u64, off + 5))
        }
        _ => None,
    }
}

/// Skip a NameString at `off`; returns the next offset.
fn aml_skip_name(a: &[u8], mut off: usize) -> Option<usize> {
    while matches!(a.get(off), Some(0x5C) | Some(0x5E)) { off += 1; }
    match *a.get(off)? {
        0x00 => Some(off + 1),
        0x2E => Some(off + 9),
        0x2F => Some(off + 2 + 4 * (*a.get(off + 1)? as usize)),
        _ => Some(off + 4),
    }
}

/// GSI of a link device `Device (name)` whose body holds a single extended interrupt
/// descriptor (tag 0x89, one interrupt), as in QEMU's GSIA-GSIH.
fn link_device_gsi(a: &[u8], name: [u8; 4]) -> Option<(u32, u8)> {
    let mut i = 36;
    while i + 8 < a.len() {
        // ExtOpPrefix DeviceOp PkgLength NameSeg
        if a[i] == 0x5B && a[i + 1] == 0x82 {
            let (p, plen) = parse_pkg_length(a, i + 2);
            if a.get(p..p + 4) == Some(&name[..]) {
                let end = (i + 2 + plen).min(a.len());
                let mut k = p + 4;
                while k + 9 <= end {
                    if a[k] == 0x89 && a[k + 1] == 6 && a[k + 2] == 0 && a[k + 4] == 1 {
                        return Some((u32::from_le_bytes([a[k + 5], a[k + 6], a[k + 7], a[k + 8]]), a[k + 3]));
                    }
                    k += 1;
                }
                return None;
            }
        }
        i += 1;
    }
    None
}

fn parse_prt(dsdt: *const u8) {
    let len = rd32(dsdt, 4) as usize;
    if len < 44 || len > 0x100000 { return; }
    let a = unsafe { core::slice::from_raw_parts(dsdt, len) };
    let mut i = 36;
    let mut found = false;
    while i + 6 < a.len() && !found {
        // NameOp "PRTA" | "_PRT" PackageOp|VarPackageOp
        if a[i] == 0x08 && (&a[i + 1..i + 5] == b"PRTA" || &a[i + 1..i + 5] == b"_PRT")
            && (a[i + 5] == 0x12 || a[i + 5] == 0x13)
        {
            let var = a[i + 5] == 0x13;
            let (mut p, plen) = parse_pkg_length(a, i + 6);
            let end = (i + 6 + plen).min(a.len());
            if var {
                match aml_int(a, p) { Some((_, n)) => p = n, None => { i += 1; continue; } }
            } else {
                p += 1; // NumElements
            }
            let mut n = 0;
            while p < end && a[p] == 0x12 {
                let (q, elen) = parse_pkg_length(a, p + 1);
                let eend = (p + 1 + elen).min(end);
                let mut q = q + 1; // NumElements
                let addr = aml_int(a, q).map(|(v, n)| { q = n; v });
                let pin = aml_int(a, q).map(|(v, n)| { q = n; v });
                // Source: 0 = the next field is the GSI; a NameSeg = link device (QEMU: GSIA-GSIH)
                // whose _PRS holds one extended interrupt descriptor.
                let mut gsi: Option<u64> = None;
                let mut lflags: u8 = 2;
                let mut src_ok = false;
                match a.get(q) {
                    Some(&0x00) => {
                        q += 1;
                        gsi = aml_int(a, q).map(|(v, _)| v);
                        src_ok = true;
                    }
                    Some(&c) if c == b'_' || c.is_ascii_uppercase() => {
                        if let Some(seg) = a.get(q..q + 4) {
                            let r = link_device_gsi(a, [seg[0], seg[1], seg[2], seg[3]]);
                            gsi = r.map(|g| g.0 as u64);
                            if let Some(g) = r { lflags = ((g.1 >> 1) & 1) | (((g.1 >> 2) & 1) << 1); }
                            src_ok = gsi.is_some();
                        }
                    }
                    _ => {}
                }
                if let (Some(addr), Some(pin), true, Some(gsi)) = (addr, pin, src_ok, gsi) {
                    unsafe {
                        if PRT_N < PRT_MAX && pin < 4 && addr & 0xFFFF == 0xFFFF {
                            PRT[PRT_N] = PrtEntry { slot: (addr >> 16) as u8, pin: pin as u8, gsi: gsi as u32, flags: lflags };
                            PRT_N += 1;
                            n += 1;
                        }
                    }
                }
                if eend <= p { break; }
                p = eend;
            }
            if n > 0 { found = true; }
        }
        i += 1;
    }
    unsafe {
        serial::write_str("[ACPI] _PRT: ");
        serial_dec(PRT_N as u64);
        serial::write_str(" static GSI entries from the DSDT\r\n");
    }
}

// ══════════════════════════════════════════════════════════════════════════════
// Serial helpers
// ══════════════════════════════════════════════════════════════════════════════

fn serial_hex(val: u64) {
    const HEX: [u8; 16] = *b"0123456789ABCDEF";
    let mut buf = [0u8; 16];
    let mut v = val;
    for i in (0..16).rev() {
        buf[i] = HEX[(v & 0xF) as usize];
        v >>= 4;
    }
    for b in buf {
        serial::write_byte(b);
    }
}

fn serial_dec(mut val: u64) {
    if val == 0 {
        serial::write_byte(b'0');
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
        serial::write_byte(buf[j]);
    }
}
