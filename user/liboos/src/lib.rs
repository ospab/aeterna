// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! liboos: the runtime library for ospab.os user programs.
//!
//! It supplies the process entry point (`_start`), system call wrappers, a heap for
//! `alloc`, `print!`/`println!` and a panic handler. A program looks like this:
//!
//! ```ignore
//! #![no_std]
//! #![no_main]
//! liboos::entry!(main);
//! fn main(args: liboos::Args) -> i32 {
//!     liboos::println!("hello");
//!     0
//! }
//! ```
#![no_std]

extern crate alloc;

pub mod sys;
pub mod futex;
pub mod ipc;
pub mod mem;
pub mod hw;
pub mod screen;
pub mod audio;
pub mod http;
pub mod net;
pub mod wifi;
pub mod fs;
pub mod process;
pub mod account;
pub mod rights;
pub mod tty;
mod heap;
mod rt;

pub use rt::Args;

/// Write bytes to a file descriptor (1 = stdout, 2 = stderr). Returns bytes written or a negative error.
pub fn write(fd: u64, bytes: &[u8]) -> i64 {
    unsafe { sys::syscall3(sys::nr::WRITE, fd, bytes.as_ptr() as u64, bytes.len() as u64) }
}

/// `open` flags: read only.
pub const O_READ: u64 = 0;
/// `open` flags: write only; creates the file or empties an existing one.
pub const O_WRITE: u64 = 1;
/// `open` flags: read and write; creates the file if missing and keeps its contents.
pub const O_READ_WRITE: u64 = 2;
/// Add to `O_WRITE` or `O_READ_WRITE`: start at the end and keep the contents.
pub const O_APPEND: u64 = 4;

/// Open a file (flags: `O_READ`, `O_WRITE`, `O_READ_WRITE`, optionally `| O_APPEND`).
/// Returns a descriptor >= 3 or a negative error.
pub fn open(path: &str, flags: u64) -> i64 {
    unsafe { sys::syscall3(sys::nr::OPEN, path.as_ptr() as u64, path.len() as u64, flags) }
}

/// Read from a descriptor (0 = stdin). Returns bytes read or a negative error.
pub fn read(fd: u64, buf: &mut [u8]) -> i64 {
    unsafe { sys::syscall3(sys::nr::READ, fd, buf.as_mut_ptr() as u64, buf.len() as u64) }
}

/// Close a file descriptor (>= 3).
pub fn close(fd: u64) -> i64 {
    unsafe { sys::syscall1(sys::nr::CLOSE, fd) }
}

/// Move the offset of a file descriptor (whence: 0 set, 1 current, 2 end). Returns the new offset.
pub fn seek(fd: u64, offset: i64, whence: u64) -> i64 {
    unsafe { sys::syscall3(sys::nr::SEEK, fd, offset as u64, whence) }
}

/// Terminate the calling process with `code`.
pub fn exit(code: i32) -> ! {
    unsafe {
        sys::syscall1(sys::nr::EXIT, code as u64);
    }
    // exit never returns; if it somehow did, trap.
    loop {
        unsafe { core::arch::asm!("ud2", options(noreturn)) };
    }
}

/// Process id of the caller.
pub fn getpid() -> u32 {
    unsafe { sys::syscall0(sys::nr::GETPID) as u32 }
}

/// Give up the rest of the time slice.
pub fn yield_now() {
    unsafe {
        sys::syscall0(sys::nr::YIELD);
    }
}

/// Timer ticks since boot (100 Hz).
pub fn uptime_ticks() -> u64 {
    unsafe { sys::syscall0(sys::nr::UPTIME) as u64 }
}

/// Map `size` bytes of fresh zeroed memory. Returns the address or a negative error.
pub fn mmap(size: usize) -> Result<*mut u8, i64> {
    let r = unsafe { sys::syscall3(sys::nr::MMAP, 0, size as u64, 0) };
    if r <= 0 { Err(r) } else { Ok(r as *mut u8) }
}

/// Unmap memory returned by `mmap`.
pub fn munmap(ptr: *mut u8, size: usize) -> i64 {
    unsafe { sys::syscall2(sys::nr::MUNMAP, ptr as u64, size as u64) }
}

#[doc(hidden)]
pub struct Stdout;

impl core::fmt::Write for Stdout {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        if write(1, s.as_bytes()) < 0 { Err(core::fmt::Error) } else { Ok(()) }
    }
}

/// Collects the pieces of one `print!`, so that the line reaches the console in one write and
/// the output of another program cannot get into the middle of it.
struct Line {
    buf: [u8; 512],
    len: usize,
}

impl Line {
    fn flush(&mut self) -> core::fmt::Result {
        let n = core::mem::replace(&mut self.len, 0);
        if n > 0 { core::fmt::Write::write_str(&mut Stdout, core::str::from_utf8(&self.buf[..n]).unwrap_or("")) } else { Ok(()) }
    }
}

impl core::fmt::Write for Line {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        if self.len + s.len() > self.buf.len() { self.flush()?; }
        if s.len() > self.buf.len() { return core::fmt::Write::write_str(&mut Stdout, s); }
        self.buf[self.len..self.len + s.len()].copy_from_slice(s.as_bytes());
        self.len += s.len();
        Ok(())
    }
}

#[doc(hidden)]
pub fn _print(args: core::fmt::Arguments) {
    let mut line = Line { buf: [0; 512], len: 0 };
    let _ = core::fmt::Write::write_fmt(&mut line, args);
    let _ = line.flush();
}

/// Print to stdout.
#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => { $crate::_print(format_args!($($arg)*)) };
}

/// Print to stdout with a trailing newline.
#[macro_export]
macro_rules! println {
    () => { $crate::print!("\n") };
    ($($arg:tt)*) => { $crate::_print(format_args!("{}\n", format_args!($($arg)*))) };
}

/// Declare the program's entry function: `fn main(args: liboos::Args) -> i32`.
#[macro_export]
macro_rules! entry {
    ($main:path) => {
        #[no_mangle]
        pub extern "Rust" fn __oos_main(args: $crate::Args) -> i32 {
            $main(args)
        }
    };
}

#[panic_handler]
fn panic(info: &core::panic::PanicInfo) -> ! {
    let _ = core::fmt::Write::write_fmt(&mut Stdout, format_args!("panic: {}\n", info));
    exit(101)
}
