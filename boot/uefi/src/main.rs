/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab
ospab-boot, UEFI front-end.

Finds the boot volume (FAT via the firmware, or ISO9660 over BlockIo), reads and checks
ospab.cfg, shows the menu and runs the chosen entry: boot a kernel (load the ELF and
modules, set up GOP, build page tables, leave boot services, jump with a `BootInfo`,
see arch/x86_64/boot/ospab_proto.rs), memory test, EFI chainload, firmware setup,
reboot or power off. Documentation: docs/en/boot.md.
*/
#![no_std]
#![no_main]

extern crate alloc;

#[macro_use]
mod console;
mod diag;
mod efi;
mod fs;
mod memtest_ui;
mod ops;
mod plat;
mod term;
#[allow(dead_code)]
#[path = "../../../arch/x86_64/boot/ospab_proto.rs"]
mod proto;
#[path = "../../common/mem.rs"]
mod mem;
#[path = "../../common/paging.rs"]
mod paging;
#[path = "../../common/elf.rs"]
mod elf;
#[path = "../../common/handoff.rs"]
mod handoff;
#[path = "../../common/config.rs"]
mod config;
#[path = "../../common/memtest.rs"]
mod memtest;
#[path = "../../common/menu.rs"]
mod menu;
#[path = "../../common/update.rs"]
mod update;

use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::ffi::c_void;
use core::ptr;

use config::{Config, EntryType, Resolution};
use console::{alloc_pages, bs, st, PAGE};
use efi::*;
use fs::{Loaded, Volume};
use elf::load_elf;
use handoff::enter_kernel;
use mem::StrArena;
use paging::{PageTables, NX, W};
use proto::*;

const LOADER_NAME: &str = "ospab-boot 0.2 (UEFI)";
/// Which build this is: ISO name, git commit (+dirty), build time UTC. Set by build.sh, so a
/// wrongly written USB stick shows up before anything boots.
const BUILD_ID: &str = match option_env!("OSPAB_BUILD_ID") {
    Some(s) => s,
    None => "dev build",
};
const CONFIG_PATH: &str = "/boot/ospab.cfg";
const DEFAULT_KERNEL: &str = "/boot/KERNEL";
const LOADER_ON_MEDIA: &str = "/EFI/OSPAB/OSPABLDR.EFI";
/// Start of the direct map (shared with the BIOS loader, see ospab_proto.rs).
const HHDM_OFFSET: u64 = 0xFFFF_8000_0000_0000;
const KERNEL_STACK: u64 = 128 * 1024;
const MAX_REGIONS: usize = 512;
const GIB: u64 = 1 << 30;
const MIB2: u64 = 2 << 20;

// ─── Hardware info ──────────────────────────────────────────────────────────

fn find_rsdp() -> u64 {
    let st = st();
    let tables = unsafe { core::slice::from_raw_parts(st.configuration_table, st.number_of_table_entries) };
    for guid in [ACPI20_GUID, ACPI10_GUID] {
        if let Some(t) = tables.iter().find(|t| t.vendor_guid == guid) {
            return t.vendor_table as u64;
        }
    }
    0
}

fn mask_info(mask: u32) -> (u8, u8) {
    if mask == 0 { (0, 0) } else { (mask.count_ones() as u8, mask.trailing_zeros() as u8) }
}

/// Preferred resolution from the first detailed timing descriptor of the EDID.
fn edid_preferred() -> Option<(u32, u32)> {
    unsafe {
        let mut count = 0usize;
        let mut handles: *mut Handle = ptr::null_mut();
        if is_error((bs().locate_handle_buffer)(BY_PROTOCOL, &GOP_GUID, ptr::null_mut(), &mut count, &mut handles)) {
            return None;
        }
        let mut found = None;
        for &h in core::slice::from_raw_parts(handles, count) {
            for guid in [EDID_ACTIVE_GUID, EDID_DISCOVERED_GUID] {
                let mut p: *mut c_void = ptr::null_mut();
                if is_error((bs().handle_protocol)(h, &guid, &mut p)) {
                    continue;
                }
                let e = &*(p as *const Edid);
                if e.size < 128 || e.edid.is_null() {
                    continue;
                }
                let d = core::slice::from_raw_parts(e.edid, 128);
                let w = d[56] as u32 | ((d[58] as u32 & 0xF0) << 4);
                let h = d[59] as u32 | ((d[61] as u32 & 0xF0) << 4);
                if w != 0 && h != 0 {
                    found = Some((w, h));
                    break;
                }
            }
            if found.is_some() {
                break;
            }
        }
        (bs().free_pool)(handles as *mut u8);
        found
    }
}

fn setup_framebuffer(res: Resolution) -> FramebufferInfo {
    let mut fb = FramebufferInfo {
        phys_addr: 0, width: 0, height: 0, pitch: 0, bpp: 0, memory_model: 0,
        red_mask_size: 0, red_mask_shift: 0, green_mask_size: 0, green_mask_shift: 0,
        blue_mask_size: 0, blue_mask_shift: 0, _reserved: [0; 7],
    };
    unsafe {
        let mut gop: *mut c_void = ptr::null_mut();
        if is_error((bs().locate_protocol)(&GOP_GUID, ptr::null_mut(), &mut gop)) {
            println!("GOP: not available, booting without a framebuffer");
            return fb;
        }
        let gop = gop as *mut Gop;
        let usable = |info: &GopModeInfo| info.pixel_format <= PIXEL_BITMASK;

        // Best (largest) usable mode accepted by `fits`.
        let pick = |fits: &dyn Fn(u32, u32) -> bool| -> Option<u32> {
            let mut best: Option<(u32, u64)> = None;
            for m in 0..(*(*gop).mode).max_mode {
                let mut size = 0usize;
                let mut info: *mut GopModeInfo = ptr::null_mut();
                if is_error(((*gop).query_mode)(gop, m, &mut size, &mut info)) {
                    continue;
                }
                let i = &*info;
                let (w, h) = (i.horizontal_resolution, i.vertical_resolution);
                let area = w as u64 * h as u64;
                if usable(i) && fits(w, h) && best.map_or(true, |(_, a)| area > a) {
                    best = Some((m, area));
                }
            }
            best.map(|(m, _)| m)
        };
        let chosen = match res {
            Resolution::Keep => None,
            Resolution::Max => pick(&|_, _| true),
            Resolution::Exact(ew, eh) => pick(&|w, h| w == ew && h == eh),
            // EDID preferred mode; else the firmware's current mode (it already
            // picked the panel's native one); else the largest up to 1920x1200.
            Resolution::Auto => edid_preferred()
                .and_then(|(ew, eh)| pick(&|w, h| w == ew && h == eh))
                .or_else(|| if usable(&*(*(*gop).mode).info) { None } else { pick(&|w, h| w <= 1920 && h <= 1200) }),
        };
        if let Some(m) = chosen {
            if m != (*(*gop).mode).mode {
                ((*gop).set_mode)(gop, m);
            }
        }

        let mode = &*(*gop).mode;
        let info = &*mode.info;
        if !usable(info) {
            println!("GOP: mode has no linear framebuffer");
            return fb;
        }
        let (r, g, b) = match info.pixel_format {
            PIXEL_RGB => ((8, 0), (8, 8), (8, 16)),
            PIXEL_BGR => ((8, 16), (8, 8), (8, 0)),
            _ => {
                let p = &info.pixel_information;
                (mask_info(p.red), mask_info(p.green), mask_info(p.blue))
            }
        };
        fb.phys_addr = mode.frame_buffer_base;
        fb.width = info.horizontal_resolution as u64;
        fb.height = info.vertical_resolution as u64;
        fb.bpp = 32;
        fb.pitch = info.pixels_per_scan_line as u64 * 4;
        fb.memory_model = 1;
        (fb.red_mask_size, fb.red_mask_shift) = r;
        (fb.green_mask_size, fb.green_mask_shift) = g;
        (fb.blue_mask_size, fb.blue_mask_shift) = b;
        println!("GOP: {}x{} @ {:#x}", fb.width, fb.height, fb.phys_addr);
    }
    fb
}

// ─── Memory map ─────────────────────────────────────────────────────────────

struct RawMap {
    buf: u64,
    buf_pages: usize,
    size: usize,
    desc_size: usize,
    key: usize,
}

impl RawMap {
    fn descriptors(&self) -> impl Iterator<Item = MemoryDescriptor> + '_ {
        (0..self.size / self.desc_size)
            .map(move |i| unsafe { ptr::read_unaligned((self.buf as usize + i * self.desc_size) as *const MemoryDescriptor) })
    }
}

/// Buffer big enough for the current map plus slack for the allocations that follow.
fn alloc_map_buffer() -> RawMap {
    let mut size = 0usize;
    let (mut key, mut dsize, mut ver) = (0usize, 0usize, 0u32);
    unsafe { (bs().get_memory_map)(&mut size, ptr::null_mut(), &mut key, &mut dsize, &mut ver) };
    let bytes = size as u64 + 128 * dsize.max(48) as u64 + 4 * PAGE;
    let pages = ((bytes + PAGE - 1) / PAGE) as usize;
    RawMap { buf: alloc_pages(pages, LOADER_DATA), buf_pages: pages, size: 0, desc_size: dsize.max(48), key: 0 }
}

fn get_map(map: &mut RawMap) -> Status {
    let mut ver = 0u32;
    map.size = map.buf_pages * PAGE as usize;
    unsafe {
        (bs().get_memory_map)(&mut map.size, map.buf as *mut MemoryDescriptor, &mut map.key, &mut map.desc_size, &mut ver)
    }
}

/// Memory the HHDM must cover beyond 4 GiB: RAM and firmware tables, not
/// reserved holes or MMIO (OVMF reports a reserved range near 1 TiB).
fn is_ram(typ: u32) -> bool {
    matches!(
        typ,
        LOADER_CODE | LOADER_DATA | BOOT_SERVICES_CODE | BOOT_SERVICES_DATA | RUNTIME_SERVICES_CODE
            | RUNTIME_SERVICES_DATA | CONVENTIONAL_MEMORY | ACPI_RECLAIM_MEMORY | ACPI_MEMORY_NVS
            | PERSISTENT_MEMORY
    ) || typ >= 0x8000_0000
}

fn convert_type(typ: u32) -> Option<u64> {
    Some(match typ {
        CONVENTIONAL_MEMORY | BOOT_SERVICES_CODE | BOOT_SERVICES_DATA => MEM_USABLE,
        LOADER_CODE | LOADER_DATA | OSPAB_RECLAIM_MEMORY => MEM_BOOTLOADER_RECLAIMABLE,
        OSPAB_KERNEL_MEMORY => MEM_KERNEL_AND_MODULES,
        ACPI_RECLAIM_MEMORY => MEM_ACPI_RECLAIMABLE,
        ACPI_MEMORY_NVS => MEM_ACPI_NVS,
        UNUSABLE_MEMORY => MEM_BAD_MEMORY,
        MEMORY_MAPPED_IO | MEMORY_MAPPED_IO_PORT_SPACE => return None,
        _ => MEM_RESERVED,
    })
}

/// Final map in the kernel's format: sorted, framebuffer carved out, neighbours of
/// the same kind merged. Runs after ExitBootServices: no allocation.
fn convert_map(map: &RawMap, fb: &FramebufferInfo, out: &mut [MemoryRegion]) -> usize {
    let mut n = 0;
    let fb_start = fb.phys_addr;
    let fb_end = fb.phys_addr + fb.pitch * fb.height;
    for d in map.descriptors() {
        let Some(kind) = convert_type(d.typ) else { continue };
        let (start, end) = (d.physical_start, d.physical_start + d.number_of_pages * PAGE);
        // The parts outside the framebuffer (the whole region if they don't overlap).
        let pieces = if fb_start != 0 && start < fb_end && fb_start < end {
            [(start, fb_start.max(start)), (fb_end.min(end), end)]
        } else {
            [(start, end), (0, 0)]
        };
        for (s, e) in pieces {
            if s < e && n < out.len() {
                out[n] = MemoryRegion { base: s, length: e - s, kind };
                n += 1;
            }
        }
    }
    if fb_start != 0 && n < out.len() {
        out[n] = MemoryRegion { base: fb_start, length: (fb_end - fb_start + PAGE - 1) & !(PAGE - 1), kind: MEM_FRAMEBUFFER };
        n += 1;
    }
    // Kernel and module pages the firmware only knows as LoaderData (console::alloc_pages):
    // cut them out of the region holding them.
    for &(kb, kl) in console::kernel_ranges() {
        let ke = kb + kl;
        if let Some(i) = (0..n).find(|&i| out[i].base <= kb && ke <= out[i].base + out[i].length) {
            let r = out[i];
            out[i] = MemoryRegion { base: kb, length: kl, kind: MEM_KERNEL_AND_MODULES };
            for (s, e) in [(r.base, kb), (ke, r.base + r.length)] {
                if s < e && n < out.len() {
                    out[n] = MemoryRegion { base: s, length: e - s, kind: r.kind };
                    n += 1;
                }
            }
        }
    }
    // Insertion sort (a few hundred entries at most).
    for i in 1..n {
        let mut j = i;
        while j > 0 && out[j - 1].base > out[j].base {
            out.swap(j - 1, j);
            j -= 1;
        }
    }
    let mut m = 0;
    for i in 0..n {
        if m > 0 && out[m - 1].kind == out[i].kind && out[m - 1].base + out[m - 1].length == out[i].base {
            out[m - 1].length += out[i].length;
        } else {
            out[m] = out[i];
            m += 1;
        }
    }
    m
}

fn halt() -> ! {
    loop {
        unsafe { core::arch::asm!("cli; hlt") };
    }
}

fn fail(msg: &str) -> ! {
    println!("\nospab-boot: {}", msg);
    println!("System halted.");
    halt()
}


/// Boot the kernel of an `ospab` entry. Does not return.
fn boot_kernel(image: Handle, vol: &mut Volume, cfg: &Config, entry: &config::Entry, cmdline: &str) -> ! {
    let mut package_vol = entry.modules.iter()
        .find(|(path, _)| path.starts_with("/packages/"))
        .and_then(|(path, _)| fs::find_volume(image, &[path]));
    let vol = package_vol
        .as_mut()
        .and_then(|v| if v.exists(&entry.kernel) { Some(v) } else { None })
        .unwrap_or(vol);
    println!("Booting '{}' from {} volume", entry.title, vol.kind());
    println!("Build: {}", BUILD_ID);
    let debug = cmdline.split_whitespace().any(|t| t == "debug=1" || t == "debug");
    console::set_ospab_memtypes(cmdline.split_whitespace().any(|t| t == "loader.memtypes=ospab"));

    // Kernel file; it is also a module when the entry lists it (installer).
    let kernel_is_module = entry.modules.iter().any(|(p, _)| *p == entry.kernel);
    let kernel_file = vol
        .load(&entry.kernel, if kernel_is_module { OSPAB_KERNEL_MEMORY } else { OSPAB_RECLAIM_MEMORY })
        .unwrap_or_else(|| fail(&alloc::format!("cannot read the kernel file {}", entry.kernel)));
    println!("Kernel: {} ({} KiB)", entry.kernel, kernel_file.size / 1024);

    let mut pt = PageTables::new();
    let kernel = load_elf(
        unsafe { core::slice::from_raw_parts(kernel_file.addr as *const u8, kernel_file.size as usize) },
        &mut pt,
    )
    .unwrap_or_else(|e| fail(e));

    // Modules.
    let mut loaded: Vec<(Loaded, &str, &str)> = Vec::new();
    for (path, args) in &entry.modules {
        let file = if *path == entry.kernel {
            Some(kernel_file)
        } else {
            vol.load(path, OSPAB_KERNEL_MEMORY)
        };
        match file {
            Some(f) => loaded.push((f, path.as_str(), args.as_str())),
            None => println!("Module {} not found, skipped", path),
        }
    }

    let fb = setup_framebuffer(cfg.resolution);
    let rsdp = find_rsdp();

    // Boot info and everything it points to.
    let strings_len = LOADER_NAME.len() + 1 + cmdline.len() + 1
        + loaded.iter().fold(0usize, |n, (_, path, args)| {
            n.saturating_add(path.len()).saturating_add(args.len()).saturating_add(2)
        });
    let mut strings = StrArena::new(strings_len);
    let info_phys = alloc_pages(1, OSPAB_RECLAIM_MEMORY);
    let mod_pages = (loaded.len() * core::mem::size_of::<Module>()).div_ceil(PAGE as usize).max(1);
    let mods_phys = alloc_pages(mod_pages, OSPAB_RECLAIM_MEMORY);
    let mods = unsafe { core::slice::from_raw_parts_mut(mods_phys as *mut Module, loaded.len()) };
    for (m, (f, path, args)) in mods.iter_mut().zip(loaded.iter()) {
        *m = Module { phys_addr: f.addr, size: f.size, path: strings.push(path), cmdline: strings.push(args) };
    }
    let regions_pages = (MAX_REGIONS * core::mem::size_of::<MemoryRegion>()).div_ceil(PAGE as usize);
    let regions_phys = alloc_pages(regions_pages, OSPAB_RECLAIM_MEMORY);
    let stack_phys = alloc_pages((KERNEL_STACK / PAGE) as usize, OSPAB_RECLAIM_MEMORY);

    let info = unsafe { &mut *(info_phys as *mut BootInfo) };
    *info = BootInfo {
        magic: OSPAB_BOOT_MAGIC,
        version: OSPAB_BOOT_VERSION,
        size: core::mem::size_of::<BootInfo>() as u32,
        firmware: FIRMWARE_UEFI,
        _reserved0: 0,
        loader_name: strings.push(LOADER_NAME),
        hhdm_offset: HHDM_OFFSET,
        kernel_phys_base: kernel.phys_base,
        kernel_virt_base: kernel.virt_base,
        rsdp,
        cmdline: strings.push(cmdline),
        framebuffer: fb,
        memmap: regions_phys,
        memmap_count: 0,
        modules: mods_phys,
        module_count: mods.len() as u64,
        _reserved: [0; 8],
    };

    // HHDM over all RAM-like memory (at least 4 GiB) and the framebuffer.
    let mut map = alloc_map_buffer();
    if is_error(get_map(&mut map)) {
        fail("GetMemoryMap failed");
    }
    let mut top = 4 * GIB;
    for d in map.descriptors().filter(|d| is_ram(d.typ)) {
        top = top.max(d.physical_start + d.number_of_pages * PAGE);
    }
    top = top.next_multiple_of(GIB);
    pt.map_2m_range(HHDM_OFFSET, 0, top, W | NX);
    if fb.phys_addr != 0 {
        let start = fb.phys_addr & !(MIB2 - 1);
        let end = (fb.phys_addr + fb.pitch * fb.height).next_multiple_of(MIB2);
        pt.map_2m_range(HHDM_OFFSET + start, start, end - start, W | NX);
    }
    pt.identity(handoff::ospab_handoff as *const () as u64, 2 * PAGE);
    let trace = setup_trace(&mut pt, &fb);

    let cr4: u64;
    unsafe { core::arch::asm!("mov {}, cr4", out(reg) cr4) };
    if cr4 & (1 << 12) != 0 {
        fail("firmware runs with 5-level paging, not supported yet");
    }

    println!(
        "Boot handoff: pml4 {:#x}, stack {:#x}, info {:#x}, memmap buffer {:#x} ({} bytes)",
        pt.pml4, stack_phys + KERNEL_STACK, info_phys, map.buf, map.size
    );
    println!("Kernel entry {:#x}, phys base {:#x}, HHDM up to {} GiB", kernel.entry, kernel.phys_base, top / GIB);
    if debug {
        diag::print(&fb, cmdline);
        println!(
            "Debug: memory map {} entries ({} bytes, {} per entry), buffer {} bytes",
            map.size / map.desc_size.max(1), map.size, map.desc_size, map.buf_pages * PAGE as usize
        );
        println!(
            "Debug: trampoline {:#x}, trace pages {:#x}, kernel stack top {:#x}",
            handoff::ospab_handoff as *const () as u64, trace, stack_phys + KERNEL_STACK
        );
        println!("Debug: next, squares mid-screen (left to right; the last one shows where it stopped):");
        println!("Debug:   row 1 (32 px) loader: 1 orange start, 2 yellow memory map, 3 green boot services left,");
        println!("Debug:     4 cyan console off, 5 blue map converted, 6 white jump next; small red = failed exit tries");
        println!("Debug:   row 2 (40 px) magenta = jump, white = kernel page tables on");
        println!("Debug:   row 3 (60 px) kernel steps 1-7; red squares + bit rows below = CPU exception");
    }
    println!("Exiting boot services...");

    // This marker must be written while the firmware page tables are still active.
    // After ExitBootServices the physical framebuffer address is not necessarily
    // identity-mapped; the kernel maps it through the HHDM after the handoff.
    if fb.phys_addr != 0 && fb.bpp == 32 {
        println!("Handoff marker: drawing pre-exit framebuffer bar");
        for y in 0..6u64 {
            for x in 0..fb.width.min(320) {
                unsafe { ptr::write_volatile((fb.phys_addr + y * fb.pitch + x * 4) as *mut u32, 0x0000C000) };
            }
        }
    } else {
        println!("Handoff marker: framebuffer bar unavailable");
    }

    // ExitBootServices: the map key must be fresh; retry if it went stale.
    // UEFI spec requirement: do NOT call any UEFI Boot Services functions (including
    // println / OutputString) between GetMemoryMap and ExitBootServices, as doing so
    // alters the memory map and invalidates the map key.
    //
    // Stage squares (loader_mark): the console is gone after the exit, so each step draws a
    // 32x32 square in a row 160 px above the middle of the screen. Failed exit attempts add
    // small red squares below the row.
    loader_mark(&fb, 1, 0x00FF8000);
    // `loader.exit=cli`: interrupts off before ExitBootServices (some firmware has timer
    // handlers that race with its own exit teardown).
    if cmdline.split_whitespace().any(|t| t == "loader.exit=cli") {
        unsafe { core::arch::asm!("cli", options(nomem, nostack)) };
    }
    let mut tries = 0;
    loop {
        let gs = get_map(&mut map);
        if is_error(gs) {
            if tries == 0 {
                fail("GetMemoryMap failed");
            }
            loader_fail(&fb, tries, 0x00FF0000);
        }
        loader_mark(&fb, 2, 0x00FFFF00);
        let s = unsafe { (bs().exit_boot_services)(image, map.key) };
        if !is_error(s) {
            break;
        }
        tries += 1;
        loader_fail(&fb, tries, 0x00FF0000);
        if tries > 4 {
            // Boot services are half torn down now: no console, only the screen.
            loader_fail(&fb, 6, 0x00FFFFFF);
            halt();
        }
    }
    loader_mark(&fb, 3, 0x0000FF00);
    console::boot_services_done();
    println!("Post-exit: firmware services disabled");
    loader_mark(&fb, 4, 0x0000FFFF);

    let regions = unsafe { core::slice::from_raw_parts_mut(regions_phys as *mut MemoryRegion, MAX_REGIONS) };
    info.memmap_count = convert_map(&map, &fb, regions) as u64;
    loader_mark(&fb, 5, 0x004060FF);
    println!("Post-exit: converted {} memory regions", info.memmap_count);
    println!("Post-exit: switching to kernel page tables {:#x}", pt.pml4);
    loader_mark(&fb, 6, 0x00FFFFFF);

    // No console after ExitBootServices: widen the green bar to confirm we
    // successfully exited boot services and are entering the kernel.
    if fb.phys_addr != 0 && fb.bpp == 32 {
        for y in 0..6u64 {
            for x in 0..fb.width.min(640) {
                unsafe { ptr::write_volatile((fb.phys_addr + y * fb.pitch + x * 4) as *mut u32, 0x0000C000) };
            }
        }
    }

    unsafe {
        enter_kernel(
            info_phys,
            OSPAB_BOOT_MAGIC,
            HHDM_OFFSET,
            pt.pml4,
            HHDM_OFFSET + stack_phys + KERNEL_STACK,
            kernel.entry,
            trace,
        )
    }
}

/// Stage square `n` (1-based) of the exit sequence, drawn through the identity-mapped
/// framebuffer (valid until the kernel page tables are loaded).
fn loader_mark(fb: &FramebufferInfo, n: u64, color: u32) {
    if fb.phys_addr == 0 || fb.bpp != 32 || fb.height < 400 || fb.width < 800 {
        return;
    }
    let (x0, y0) = (60 + (n - 1) * 44, fb.height / 2 - 160);
    for y in y0..y0 + 32 {
        for x in x0..x0 + 32 {
            unsafe { ptr::write_volatile((fb.phys_addr + y * fb.pitch + x * 4) as *mut u32, color) };
        }
    }
}

/// Small square `n` in the row below the stage squares: one per failed exit attempt.
fn loader_fail(fb: &FramebufferInfo, n: u64, color: u32) {
    if fb.phys_addr == 0 || fb.bpp != 32 || fb.height < 400 || fb.width < 800 {
        return;
    }
    let (x0, y0) = (60 + (n - 1) * 24, fb.height / 2 - 120);
    for y in y0..y0 + 16 {
        for x in x0..x0 + 16 {
            unsafe { ptr::write_volatile((fb.phys_addr + y * fb.pitch + x * 4) as *mut u32, color) };
        }
    }
}

/// Hand-off trace pages (boot/common/handoff.rs): an IDT whose 32 exception gates paint the
/// fault on the screen, and the screen positions the trampoline draws at. Both pages, the
/// firmware GDT (the gates use its code selector) and the trampoline are identity-mapped in
/// the kernel page tables. Returns 0 without a 32-bit framebuffer.
fn setup_trace(pt: &mut PageTables, fb: &FramebufferInfo) -> u64 {
    if fb.phys_addr == 0 || fb.bpp != 32 || fb.width < 800 || fb.height < 400 {
        return 0;
    }
    let trace = alloc_pages(2, OSPAB_RECLAIM_MEMORY);
    pt.identity(trace, 2 * PAGE);

    let mut gdtr = [0u8; 10];
    let cs: u16;
    unsafe {
        core::arch::asm!("sgdt [{}]", in(reg) gdtr.as_mut_ptr(), options(nostack));
        core::arch::asm!("mov {0:x}, cs", out(reg) cs, options(nomem, nostack));
    }
    let gdt_limit = u16::from_le_bytes([gdtr[0], gdtr[1]]) as u64;
    let gdt_base = u64::from_le_bytes(gdtr[2..10].try_into().unwrap());
    pt.identity(gdt_base, gdt_limit + 1);

    unsafe {
        let idt = trace as *mut u64;
        for (v, &handler) in handoff::ospab_fault_table.iter().enumerate() {
            let lo = (handler & 0xFFFF)
                | ((cs as u64) << 16)
                | (0x8E << 40)
                | ((handler >> 16) & 0xFFFF) << 48;
            idt.add(v * 2).write(lo);
            idt.add(v * 2 + 1).write(handler >> 32);
        }
        // Row above the kernel's progress squares (which start at height / 2), and the fault
        // area below them.
        let mark_row = fb.phys_addr + (fb.height / 2 - 80) * fb.pitch;
        let fault = fb.phys_addr + (fb.height / 2 + 100) * fb.pitch + 60 * 4;
        let put = |off: usize, val: u64| ((trace as usize + off) as *mut u64).write(val);
        put(handoff::TRACE_PRE_MARK, mark_row + 60 * 4);
        put(handoff::TRACE_PITCH, fb.pitch);
        put(handoff::TRACE_POST_MARK, HHDM_OFFSET + mark_row + 120 * 4);
        put(handoff::TRACE_FAULT_HHDM, HHDM_OFFSET + fault);
        put(handoff::TRACE_FAULT_PHYS, fault);
        put(handoff::TRACE_KERNEL_CR3, pt.pml4);
    }
    trace
}


#[no_mangle]
extern "efiapi" fn efi_main(image: Handle, system_table: *mut SystemTable) -> Status {
    unsafe {
        console::init(system_table);
        (bs().set_watchdog_timer)(0, 0, 0, ptr::null());
    }
    println!("{}", LOADER_NAME);
    println!("Build: {}", BUILD_ID);

    // Configuration: next to the loader, then /boot/ospab.cfg, then built-in defaults.
    let mut cfg_candidates: Vec<String> = Vec::new();
    if let Some(d) = fs::loader_dir(image) {
        cfg_candidates.push(alloc::format!("{}/ospab.cfg", d));
    }
    if !cfg_candidates.iter().any(|c| c.eq_ignore_ascii_case(CONFIG_PATH)) {
        cfg_candidates.push(CONFIG_PATH.to_string());
    }
    let probes: Vec<&str> = cfg_candidates.iter().map(|s| s.as_str()).collect();
    let mut vol: Volume = fs::find_volume(image, &probes)
        .or_else(|| fs::find_volume(image, &[DEFAULT_KERNEL]))
        .unwrap_or_else(|| fail("no volume with ospab.cfg or /boot/KERNEL"));

    let mut source = String::from("built-in defaults (no ospab.cfg found)");
    let mut parsed = None;
    for p in &cfg_candidates {
        if let Some(text) = vol.read_small(p) {
            source = p.clone();
            parsed = Some(config::parse(&String::from_utf8_lossy(&text)));
            break;
        }
    }
    let config::Parsed { mut cfg, errors } =
        parsed.unwrap_or_else(|| config::Parsed { cfg: config::builtin(Some(LOADER_ON_MEDIA)), errors: Vec::new() });
    if cfg.entries.is_empty() {
        // Nothing usable in the file: errors say so; boot something rather than nothing.
        cfg = config::builtin(Some(LOADER_ON_MEDIA));
    }
    console::set_serial(cfg.serial);
    for e in &errors {
        println!("ospab.cfg:{}: {}", e.line, e.msg);
    }

    // System update state (UPDATE.ST next to the config): trial boots and fallback to the
    // previous kernel, see common/update.rs.
    let mut notice = String::new();
    let mut force_menu = false;
    let mut recovery = false;
    let mut upd_state: Option<update::State> = None;
    let upd_path = update::state_path(&source);
    if source.starts_with('/') {
        if let Some(st) = vol.read_small(&upd_path).and_then(|raw| update::parse(&raw)) {
            let old_exists = vol.exists(&st.old);
            let out = update::evaluate(&mut cfg, st, old_exists);
            if let Some(b) = out.write.as_ref().and_then(update::encode) {
                if !vol.write_in_place(&upd_path, &b) {
                    println!("update state: cannot write {}", upd_path);
                }
            }
            if let Some(n) = out.notice {
                println!("{}", n);
                notice = n;
            }
            force_menu = out.state.failed || out.recovery;
            recovery = out.recovery;
            upd_state = Some(out.state);
        }
    }

    let pal = menu::Palette::new(cfg.theme);
    let mut tm = term::UefiTerm::new();

    // Preselect: remembered entry, else the configured default (Recovery after failed boots).
    let mut selected = cfg.default.min(cfg.entries.len() - 1);
    if cfg.remember_last && !recovery {
        let remembered = ops::last_choice()
            .and_then(|id| cfg.entries.iter().position(|e| e.id == id && matches!(e.typ, EntryType::Ospab | EntryType::EfiChainload)));
        if let Some(i) = remembered {
            selected = i;
        }
    }

    // One visible entry and no errors: no menu. timeout = 0: no menu unless a key is waiting.
    let visible = cfg.entries.iter().filter(|e| !e.hidden).count();
    let mut skip_menu = errors.is_empty()
        && !force_menu
        && (visible <= 1 || (cfg.timeout == Some(0) && menu::Term::poll_key(&mut tm).is_none()));

    loop {
        let (index, mut cmdline) = if skip_menu {
            (selected, cfg.entries[selected].cmdline.clone())
        } else {
            let loader_line = alloc::format!("{}  build {}", LOADER_NAME, BUILD_ID);
            let info = menu::MenuInfo { loader: &loader_line, source: &source, errors: &errors, selected, notice: &notice };
            let c = menu::run(&mut tm, &pal, &cfg, &info);
            (c.index, c.cmdline)
        };
        skip_menu = false; // after an entry returns (memtest, failed reboot, ...) the menu is shown again
        let entry = &cfg.entries[index];
        match entry.typ {
            EntryType::Ospab => {
                // Recovery is never remembered: the next boot is a normal one again.
                if cfg.remember_last && !entry.cmdline.split_whitespace().any(|w| w == "mode=recovery") {
                    ops::save_choice(&entry.id);
                }
                // Trial boot of an updated kernel uses one try; a normal boot is counted, so that
                // Recovery is chosen after boots that never reach the console.
                if let Some(next) = upd_state.as_ref().and_then(|s| update::before_boot(s, &entry.kernel, &mut cmdline)) {
                    if let Some(b) = update::encode(&next) {
                        if !vol.write_in_place(&upd_path, &b) {
                            println!("update state: cannot write {}", upd_path);
                        }
                    }
                }
                menu::Term::clear(&mut tm, 0x07);
                menu::Term::set_cursor(&mut tm, 0, 0, true);
                boot_kernel(image, &mut vol, &cfg, entry, &cmdline);
            }
            EntryType::Memtest => memtest_ui::run(&mut tm, &pal, &cfg, &cmdline),
            EntryType::Firmware => {
                if let Err(e) = ops::firmware_setup() {
                    menu::message(&mut tm, &pal, &entry.title, &[e]);
                }
            }
            EntryType::Reboot => {
                ops::reset(RESET_COLD);
                menu::message(&mut tm, &pal, &entry.title, &[String::from("The firmware did not reset.")]);
            }
            EntryType::Poweroff => {
                ops::reset(RESET_SHUTDOWN);
                menu::message(&mut tm, &pal, &entry.title, &[String::from("The firmware did not power off.")]);
            }
            EntryType::EfiChainload => {
                if cfg.remember_last {
                    ops::save_choice(&entry.id);
                }
                if let Err(e) = ops::chainload(image, vol.fat_handle(), &entry.path) {
                    menu::message(&mut tm, &pal, &entry.title, &[e]);
                }
            }
        }
        selected = index;
    }
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    println!("\nospab-boot panic: {}", info);
    halt()
}
