// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Shared helper of the ring 3 NIC drivers (included with `#[path]`): one DMA region with the
//! packet ring header (libdriver::netring), a device area, and RX/TX slots.
//!
//!   0x0000 ring header   0x1000..0x4000 device area (descriptors, device rings)
//!   0x4000 RX slots (N x SLOT)   then TX slots (N x SLOT)
#![allow(dead_code)]

use libdriver::liboos::ipc::Notification;
use libdriver::netring as nr;
use libdriver::{Dma, Pci};

pub const N: usize = 64;
pub const SLOT: usize = 2048;
pub const DEV: usize = 0x1000;
pub const RXB: usize = 0x4000;
pub const TXB: usize = RXB + N * SLOT;
pub const REGION: usize = TXB + N * SLOT;

pub fn sleep_ms(ms: u64) {
    unsafe { libdriver::sys::syscall1(21, ms) };
}

pub unsafe fn inb(p: u16) -> u8 {
    let v: u8;
    core::arch::asm!("in al, dx", in("dx") p, out("al") v, options(nomem, nostack, preserves_flags));
    v
}
pub unsafe fn inw(p: u16) -> u16 {
    let v: u16;
    core::arch::asm!("in ax, dx", in("dx") p, out("ax") v, options(nomem, nostack, preserves_flags));
    v
}
pub unsafe fn inl(p: u16) -> u32 {
    let v: u32;
    core::arch::asm!("in eax, dx", in("dx") p, out("eax") v, options(nomem, nostack, preserves_flags));
    v
}
pub unsafe fn outb(p: u16, v: u8) {
    core::arch::asm!("out dx, al", in("dx") p, in("al") v, options(nomem, nostack, preserves_flags));
}
pub unsafe fn outw(p: u16, v: u16) {
    core::arch::asm!("out dx, ax", in("dx") p, in("ax") v, options(nomem, nostack, preserves_flags));
}
pub unsafe fn outl(p: u16, v: u32) {
    core::arch::asm!("out dx, eax", in("dx") p, in("eax") v, options(nomem, nostack, preserves_flags));
}

pub struct Ring {
    pub dma: Dma,
    pub tx_posted: u32,
    pub tx_done: u32,
}

impl Ring {
    pub fn new(pci: &Pci) -> Option<Ring> {
        let dma = pci.dma_alloc(REGION, false).ok()?;
        Some(Ring { dma, tx_posted: 0, tx_done: 0 })
    }
    pub fn phys(&self) -> u64 {
        self.dma.phys()
    }
    pub fn base(&self) -> *mut u8 {
        self.dma.as_ptr()
    }
    pub fn r<T: Copy>(&self, off: usize) -> T {
        self.dma.map.read::<T>(off)
    }
    pub fn w<T: Copy>(&self, off: usize, v: T) {
        self.dma.map.write::<T>(off, v)
    }
    pub fn init_header(&self, mac: &[u8; 6]) {
        self.w::<u32>(nr::O_MAGIC, nr::MAGIC);
        self.w::<u32>(nr::O_VERSION, nr::VERSION);
        for (i, b) in mac.iter().enumerate() {
            self.w::<u8>(nr::O_MAC + i, *b);
        }
        self.w::<u32>(nr::O_NSLOTS, N as u32);
        self.w::<u32>(nr::O_SLOT_SIZE, SLOT as u32);
        self.w::<u32>(nr::O_RX_OFF, RXB as u32);
        self.w::<u32>(nr::O_TX_OFF, TXB as u32);
    }
    pub fn set_link(&self, up: bool) {
        self.w::<u16>(nr::O_FLAGS, 2 | up as u16);
    }
    pub fn rx_slot_phys(&self, i: usize) -> u64 {
        self.phys() + (RXB + (i % N) * SLOT) as u64
    }
    pub fn tx_slot_phys(&self, i: usize) -> u64 {
        self.phys() + (TXB + (i % N) * SLOT) as u64
    }
    pub fn rx_prod(&self) -> u32 {
        self.r::<u32>(nr::O_RX_PROD)
    }
    pub fn rx_cons(&self) -> u32 {
        self.r::<u32>(nr::O_RX_CONS)
    }
    /// Free RX slots (the stack has not consumed them yet when zero).
    pub fn rx_space(&self) -> u32 {
        N as u32 - self.rx_prod().wrapping_sub(self.rx_cons()).min(N as u32)
    }
    /// Publish the slot at rx_prod with `len` bytes (0 = bad frame, the stack skips it).
    pub fn rx_publish(&self, len: usize) {
        let p = self.rx_prod();
        self.w::<u16>(nr::O_RX_LEN + (p as usize % N) * 2, len as u16);
        self.w::<u32>(nr::O_RX_PROD, p.wrapping_add(1));
    }
    /// Copy a received frame into the next RX slot and publish it. False when full.
    pub fn rx_push(&self, data: &[u8]) -> bool {
        if self.rx_space() == 0 || data.len() > SLOT {
            return false;
        }
        let p = self.rx_prod() as usize % N;
        unsafe { core::ptr::copy_nonoverlapping(data.as_ptr(), self.base().add(RXB + p * SLOT), data.len()) };
        self.rx_publish(data.len());
        true
    }
    pub fn tx_prod(&self) -> u32 {
        self.r::<u32>(nr::O_TX_PROD)
    }
    pub fn tx_len(&self, slot: u32) -> usize {
        self.r::<u16>(nr::O_TX_LEN + (slot as usize % N) * 2) as usize
    }
    /// Frames the stack queued and the driver has not posted yet.
    pub fn tx_waiting(&self) -> u32 {
        self.tx_prod().wrapping_sub(self.tx_posted)
    }
    pub fn tx_complete_to(&mut self, done: u32) {
        self.tx_done = done;
        self.w::<u32>(nr::O_TX_CONS, done);
    }
    pub fn attach(&self, pci: &Pci, notif: &Notification) -> bool {
        nr::attach(pci, notif, &self.dma.region).is_ok()
    }
}
