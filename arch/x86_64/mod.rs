/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab
*/
pub mod boot;
pub mod vga;
pub mod panic;
pub mod gdt_simple;
pub mod serial;
pub mod idt;
pub mod pic;
pub mod init;
pub mod framebuffer;
pub mod font;
pub mod fbconsole;
pub mod keyboard;
pub mod mouse;
pub mod mem;
pub mod tsc;
pub mod apic;
pub mod irq;
pub mod percpu;
pub mod smp;
pub mod ring;
pub mod io;
pub use boot::*;
pub use init::init;
