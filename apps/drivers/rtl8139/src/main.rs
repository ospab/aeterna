// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! drv-rtl8139: Realtek RTL8139 network driver in ring 3 (I/O port BAR 0).
//!
//! The receive ring of the chip is one byte ring, so each frame is copied into an RX slot of
//! the shared packet ring. Transmit uses the four hardware descriptors, pointed straight at
//! TX slots of the shared region (no copy in the driver).
#![no_std]
#![no_main]

#[path = "../../common/nicring.rs"]
mod nicring;

use libdriver::{log, Driver, IRQ_BIT};
use nicring::*;

libdriver::driver_entry!("rtl8139", main);

const MAC0: u16 = 0x00;
const TSD0: u16 = 0x10;
const TSAD0: u16 = 0x20;
const RBSTART: u16 = 0x30;
const CMD: u16 = 0x37;
const CMD_RESET: u8 = 0x10;
const CAPR: u16 = 0x38;
const IMR: u16 = 0x3C;
const ISR: u16 = 0x3E;
const TCR: u16 = 0x40;
const RCR: u16 = 0x44;
const CONFIG1: u16 = 0x52;
const MSR: u16 = 0x58;

const RXRING: usize = DEV; // 8 KiB + 16 + 1500, inside the device area
const RING_LEN: usize = 8192;

fn main(d: Driver) -> i32 {
    if !d.has_device() {
        log!("no PCI device handle: started by hand? the device manager starts this driver");
        return 1;
    }
    let pci = d.pci();
    let info = match pci.info() {
        Ok(i) => i,
        Err(_) => {
            d.failed("pci info");
            return 1;
        }
    };
    log!("{:04x}:{:04x} at {:02x}:{:02x}.{}", info.vendor, info.device, info.bdf >> 8, (info.bdf >> 3) & 31, info.bdf & 7);
    if pci.enable_bus_master().is_err() {
        d.failed("bus master");
        return 1;
    }
    let ports = match pci.bar_io(0) {
        Ok(p) => p,
        Err(_) => {
            d.failed("bar0");
            return 1;
        }
    };
    if ports.enable().is_err() {
        d.failed("ioport");
        return 1;
    }
    let io = info.bars[0].base as u16;
    let mut ring = match Ring::new(pci) {
        Some(r) => r,
        None => {
            d.failed("dma");
            return 1;
        }
    };
    let phys = ring.phys();
    if phys + REGION as u64 > 0xFFFF_FFFF {
        log!("DMA region above 4 GiB, the RTL8139 cannot use it");
        d.failed("dma above 4G");
        return 1;
    }

    unsafe {
        outb(io + CONFIG1, 0);
        outb(io + CMD, CMD_RESET);
        let mut n = 0;
        while inb(io + CMD) & CMD_RESET != 0 && n < 1000 {
            sleep_ms(1);
            n += 1;
        }
    }
    // SAFETY: the PCI command port is within the enabled I/O BAR.
    if unsafe { inb(io + CMD) } & CMD_RESET != 0 {
        log!("device reset timed out");
        d.failed("reset timeout");
        return 1;
    }
    let mut mac = [0u8; 6];
    for (i, m) in mac.iter_mut().enumerate() {
        *m = unsafe { inb(io + MAC0 + i as u16) };
    }
    log!("MAC {:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}", mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    ring.init_header(&mac);

    unsafe {
        outl(io + RBSTART, (phys + RXRING as u64) as u32);
        outw(io + IMR, 0x003F);
        outl(io + 0x08, 0xFFFF_FFFF);
        outl(io + 0x0C, 0xFFFF_FFFF);
        outw(io + CAPR, 0xFFF0);
        outl(io + RCR, 0x0000_E78F);
        outl(io + TCR, 0x0300_0600);
        outb(io + CMD, 0x0C);
    }

    let irq = pci.irq().ok();
    let own = if irq.is_none() { libdriver::liboos::ipc::Notification::create().ok() } else { None };
    let notif = match (&irq, &own) {
        (Some(i), _) => i.notification(),
        (None, Some(n)) => n,
        _ => {
            d.failed("notification");
            return 1;
        }
    };
    let link_of = || unsafe { inb(io + MSR) } & 4 == 0;
    let mut last_link = link_of();
    ring.set_link(last_link);
    if !ring.attach(pci, notif) {
        d.failed("attach");
        return 1;
    }
    if let Some(i) = &irq {
        let _ = i.unmask();
    }
    log!("running: link {}, {}", if last_link { "up" } else { "down" }, if irq.is_some() { "interrupts" } else { "polling" });
    d.ready("rtl8139 running");

    let mut rx_off: usize = 0;
    loop {
        let bits = notif.wait(1).unwrap_or(0);
        if bits & IRQ_BIT != 0 {
            unsafe { outw(io + ISR, inw(io + ISR)) };
            if let Some(i) = &irq {
                let _ = i.ack();
            }
        }
        // Receive: copy frames out of the chip's byte ring.
        let mut got = false;
        while unsafe { inb(io + CMD) } & 1 == 0 {
            let hdr = ring.r::<u32>(RXRING + rx_off);
            let status = (hdr & 0xFFFF) as u16;
            let len = (hdr >> 16) as usize;
            if status & 1 == 0 || len < 18 || len > 1522 {
                // Corrupt: restart the receiver.
                unsafe {
                    outb(io + CMD, 0x04);
                    outl(io + RBSTART, (phys + RXRING as u64) as u32);
                    rx_off = 0;
                    outb(io + CMD, 0x0C);
                    outl(io + RCR, 0x0000_E78F);
                    outw(io + CAPR, 0xFFF0);
                    outw(io + ISR, 0xFFFF);
                }
                break;
            }
            let flen = len - 4;
            if ring.rx_space() == 0 {
                break; // stack is behind; leave the frame in the chip ring
            }
            let src = unsafe { core::slice::from_raw_parts(ring.base().add(RXRING + rx_off + 4), flen) };
            ring.rx_push(src);
            got = true;
            rx_off = (rx_off + ((len + 4 + 3) & !3)) % RING_LEN;
            unsafe { outw(io + CAPR, (rx_off as u16).wrapping_sub(16)) };
        }
        if got {
            let _ = libdriver::netring::poll();
        }
        // Transmit: reap finished descriptors, post new ones.
        while ring.tx_done != ring.tx_posted {
            let desc = (ring.tx_done % 4) as u16;
            let st = unsafe { inl(io + TSD0 + desc * 4) };
            if st & ((1 << 13) | (1 << 15) | (1 << 14) | (1 << 30)) == 0 {
                break;
            }
            let done = ring.tx_done.wrapping_add(1);
            ring.tx_complete_to(done);
        }
        while ring.tx_waiting() != 0 && ring.tx_posted.wrapping_sub(ring.tx_done) < 4 {
            let slot = ring.tx_posted;
            let desc = (slot % 4) as u16;
            let len = ring.tx_len(slot).min(1514).max(14);
            unsafe {
                outl(io + TSAD0 + desc * 4, ring.tx_slot_phys(slot as usize) as u32);
                outl(io + TSD0 + desc * 4, len as u32 & 0x1FFF);
            }
            ring.tx_posted = ring.tx_posted.wrapping_add(1);
        }
        let l = link_of();
        if l != last_link {
            last_link = l;
            ring.set_link(l);
            log!("link {}", if l { "up" } else { "down" });
        }
    }
}
