/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab
COM1 serial for early/debug output (from ospab.os v1).
*/
use core::fmt::{self, Write};

const COM1: u16 = 0x3F8;

fn outb(port: u16, val: u8) {
    unsafe { core::arch::asm!("out dx, al", in("dx") port, in("al") val); }
}

fn inb(port: u16) -> u8 {
    let val: u8;
    unsafe { core::arch::asm!("in al, dx", in("dx") port, out("al") val); }
    val
}

use core::sync::atomic::{AtomicBool, Ordering};

/// COM1 answered the presence check in `init`. Many laptops have no UART at 0x3F8; reads
/// there may return 0x00 or 0xFF, so output must never wait for it without a limit.
static PRESENT: AtomicBool = AtomicBool::new(false);

/// Iterations to wait for "transmit holding register empty" before giving up on a byte.
const TX_SPIN: u32 = 100_000;

/// Whether a UART answered at COM1.
pub fn present() -> bool {
    PRESENT.load(Ordering::Relaxed)
}

/// Init COM1: 38400 8N1, FIFO enabled. Checks first that a UART is there (scratch register
/// and line status); without one, all serial output is dropped.
pub fn init() {
    let lsr = inb(COM1 + 5);
    outb(COM1 + 7, 0xA5);
    let a = inb(COM1 + 7);
    outb(COM1 + 7, 0x5A);
    let b = inb(COM1 + 7);
    if lsr == 0xFF || a != 0xA5 || b != 0x5A {
        PRESENT.store(false, Ordering::Relaxed);
        return;
    }
    PRESENT.store(true, Ordering::Relaxed);
    outb(COM1 + 1, 0x00);
    outb(COM1 + 3, 0x80);
    outb(COM1 + 0, 0x03);
    outb(COM1 + 1, 0x00);
    outb(COM1 + 3, 0x03);
    outb(COM1 + 2, 0xC7);
    outb(COM1 + 4, 0x0B);
}

/// A received byte, if one is waiting (LSR bit 0, polled).
pub fn try_read_byte() -> Option<u8> {
    if !present() {
        return None;
    }
    if inb(COM1 + 5) & 0x01 != 0 { Some(inb(COM1)) } else { None }
}

pub fn write_byte(b: u8) {
    if !present() {
        return;
    }
    for _ in 0..TX_SPIN {
        if inb(COM1 + 5) & 0x20 != 0 {
            outb(COM1, b);
            return;
        }
    }
    // The UART stopped accepting bytes: stop using it rather than stall every log line.
    PRESENT.store(false, Ordering::Relaxed);
}

/// Write a whole string with interrupts held off, so a message is never split by
/// output from an interrupt handler or a task that preempts the writer.
pub fn write_str(s: &str) {
    crate::core::sync::without_interrupts(|| {
        for b in s.bytes() {
            write_byte(b);
        }
    });
}

pub struct SerialWriter;

impl Write for SerialWriter {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        write_str(s);
        Ok(())
    }
}
