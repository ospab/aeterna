/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab
Firmware services used before ExitBootServices: console, page/pool allocation,
the `alloc` heap. Nothing here may be called after ExitBootServices.
*/
use core::alloc::{GlobalAlloc, Layout};
use core::fmt;
use core::ptr;

use crate::efi::*;

static mut ST: *mut SystemTable = ptr::null_mut();
static mut BOOT_SERVICES_ACTIVE: bool = false;
static mut SERIAL_MIRROR: bool = false;

/// Mirror loader messages to COM1 (config `serial = yes`).
pub fn set_serial(on: bool) {
    unsafe { SERIAL_MIRROR = on };
}

pub unsafe fn init(st: *mut SystemTable) {
    ST = st;
    BOOT_SERVICES_ACTIVE = true;
}

pub fn st() -> &'static SystemTable {
    unsafe { &*ST }
}

pub fn bs() -> &'static BootServices {
    unsafe {
        assert!(BOOT_SERVICES_ACTIVE, "boot services used after exit");
        &*(*ST).boot_services
    }
}

/// Called right before ExitBootServices: any later firmware call is a bug.
pub fn boot_services_done() {
    unsafe { BOOT_SERVICES_ACTIVE = false };
}

// ─── Console ────────────────────────────────────────────────────────────────

pub struct Console;

impl fmt::Write for Console {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        unsafe {
            if !BOOT_SERVICES_ACTIVE {
                // After the exit COM1 is the only output, and only with `serial = yes`: no
                // port access at all otherwise.
                if SERIAL_MIRROR {
                    serial_write(s);
                }
                return Ok(());
            }
            if SERIAL_MIRROR {
                serial_write(s);
            }
            let out = (*ST).con_out;
            let mut buf = [0u16; 129];
            let mut n = 0;
            let flush = |buf: &mut [u16; 129], n: &mut usize| {
                buf[*n] = 0;
                ((*out).output_string)(out, buf.as_ptr());
                *n = 0;
            };
            for c in s.chars() {
                if c == '\n' {
                    buf[n] = b'\r' as u16;
                    n += 1;
                }
                buf[n] = if (c as u32) < 0x10000 { c as u16 } else { b'?' as u16 };
                n += 1;
                if n >= 126 {
                    flush(&mut buf, &mut n);
                }
            }
            if n > 0 {
                flush(&mut buf, &mut n);
            }
        }
        Ok(())
    }
}

/// COM1, for the few messages after ExitBootServices (firmware already set it up).
unsafe fn serial_write(s: &str) {
    for b in s.bytes() {
        if b == b'\n' {
            serial_byte(b'\r');
        }
        serial_byte(b);
    }
}

/// COM1 state: 0 not checked yet, 1 a UART answered, 2 none.
static mut UART: u8 = 0;

/// Whether a UART is at COM1 (scratch register and line status, checked once). Laptops
/// usually have none; every poll of a missing port is a slow bus timeout, so writing to it
/// anyway took minutes after ExitBootServices.
unsafe fn uart_present() -> bool {
    if UART == 0 {
        let inb = |port: u16| {
            let v: u8;
            core::arch::asm!("in al, dx", out("al") v, in("dx") port, options(nomem, nostack));
            v
        };
        let outb = |port: u16, v: u8| core::arch::asm!("out dx, al", in("dx") port, in("al") v, options(nomem, nostack));
        let lsr = inb(0x3FD);
        outb(0x3FF, 0xA5);
        let a = inb(0x3FF);
        outb(0x3FF, 0x5A);
        let b = inb(0x3FF);
        UART = if lsr != 0xFF && a == 0xA5 && b == 0x5A { 1 } else { 2 };
    }
    UART == 1
}

unsafe fn serial_byte(b: u8) {
    if !uart_present() {
        return;
    }
    for _ in 0..100_000 {
        let lsr: u8;
        core::arch::asm!("in al, dx", out("al") lsr, in("dx") 0x3FDu16, options(nomem, nostack));
        if lsr & 0x20 != 0 {
            break;
        }
    }
    core::arch::asm!("out dx, al", in("dx") 0x3F8u16, in("al") b, options(nomem, nostack));
}

#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => {{
        let _ = core::fmt::Write::write_fmt(&mut $crate::console::Console, format_args!($($arg)*));
    }};
}

#[macro_export]
macro_rules! println {
    () => { $crate::print!("\n") };
    ($($arg:tt)*) => {{ $crate::print!($($arg)*); $crate::print!("\n"); }};
}

// ─── Memory ─────────────────────────────────────────────────────────────────

pub const PAGE: u64 = 4096;

/// Use the ospab memory types (0x8000_0000+) with the firmware (`loader.memtypes=ospab`).
/// Off by default: some firmware hangs in ExitBootServices on OS-defined memory types, so
/// everything is allocated as LoaderData and the kernel ranges are recorded here instead.
static mut OSPAB_TYPES: bool = false;

const MAX_KERNEL_RANGES: usize = 64;
static mut KERNEL_RANGES: [(u64, u64); MAX_KERNEL_RANGES] = [(0, 0); MAX_KERNEL_RANGES];
static mut KERNEL_RANGE_COUNT: usize = 0;

pub fn set_ospab_memtypes(on: bool) {
    unsafe { OSPAB_TYPES = on };
}

/// Ranges (base, length) allocated as `OSPAB_KERNEL_MEMORY` while the firmware saw them as
/// LoaderData; `convert_map` marks them kernel-and-modules.
pub fn kernel_ranges() -> &'static [(u64, u64)] {
    // SAFETY: written only before ExitBootServices, read after it; one thread.
    unsafe { core::slice::from_raw_parts(core::ptr::addr_of!(KERNEL_RANGES) as *const (u64, u64), KERNEL_RANGE_COUNT) }
}

/// Allocate `pages` zeroed 4 KiB pages anywhere, tagged with `mem_type`.
pub fn alloc_pages(pages: usize, mem_type: u32) -> u64 {
    let mut addr = 0u64;
    let fw_type = if mem_type >= 0x8000_0000 && unsafe { !OSPAB_TYPES } { LOADER_DATA } else { mem_type };
    let s = unsafe { (bs().allocate_pages)(ALLOCATE_ANY_PAGES, fw_type, pages, &mut addr) };
    if is_error(s) {
        panic!("out of memory ({} pages)", pages);
    }
    if mem_type == OSPAB_KERNEL_MEMORY && fw_type != mem_type {
        unsafe {
            if KERNEL_RANGE_COUNT == MAX_KERNEL_RANGES {
                panic!("too many kernel memory ranges");
            }
            KERNEL_RANGES[KERNEL_RANGE_COUNT] = (addr, pages as u64 * PAGE);
            KERNEL_RANGE_COUNT += 1;
        }
    }
    unsafe { ptr::write_bytes(addr as *mut u8, 0, pages * PAGE as usize) };
    addr
}

struct PoolAlloc;

unsafe impl GlobalAlloc for PoolAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        // Pool memory is 8-byte aligned; over-allocate for bigger alignments and
        // keep the original pointer just below the returned one.
        let align = layout.align().max(8);
        let size = layout.size() + align + 8;
        let mut p: *mut u8 = ptr::null_mut();
        if is_error((bs().allocate_pool)(LOADER_DATA, size, &mut p)) {
            return ptr::null_mut();
        }
        let user = ((p as usize + 8 + align - 1) & !(align - 1)) as *mut u8;
        *(user as *mut *mut u8).sub(1) = p;
        user
    }

    unsafe fn dealloc(&self, user: *mut u8, _layout: Layout) {
        let p = *(user as *mut *mut u8).sub(1);
        (bs().free_pool)(p);
    }
}

#[global_allocator]
static HEAP: PoolAlloc = PoolAlloc;
