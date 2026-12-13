/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab

The kernel command bridge (syscall 409): runs one of the commands that still live inside the
kernel (ps, kill, free, dmesg, lspci, ip, curl, tomato, mount, ...) on behalf of a ring-3
program and hands the text it printed back to the caller. The program `/bin/kcmd` uses it, so
the ring-3 shell can reach every command the old in-kernel shell had.

  kcmd(req*, req_len) -> exit status of the command, or a negative error

The request is a byte string:
  u64 out_ptr, u64 out_cap     buffer for the output (stdout and stderr together)
  u64 out_len                  filled in by the kernel: bytes written to the buffer
  then the strings, each ended by a NUL byte: the working directory, then argv[0], argv[1]...

Only commands that print text and finish work. Interactive full-screen commands (grape, doom,
top) and commands that read the keyboard do not. One bridge call runs at a time; the commands
share the in-kernel shell state (`plum`), so the call is serialised.
*/

use alloc::string::String;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::mm::usercopy;
use crate::userspace::plum::{self, io};

use super::SyscallError as E;

static BUSY: AtomicBool = AtomicBool::new(false);
static mut CAPTURE: String = String::new();

const MAX_REQ: usize = 64 * 1024;
const HEADER: usize = 24;

fn hook(text: &str, _color: u32) {
    // Only called while the bridge holds BUSY.
    unsafe { (*core::ptr::addr_of_mut!(CAPTURE)).push_str(text) }
}

pub fn kcmd(req_ptr: u64, req_len: u64) -> i64 {
    use crate::core::scheduler::{self, Capability};
    if !scheduler::has_capability(Capability::Spawn) && !scheduler::has_capability(Capability::System) {
        return E::PermissionDenied as i64;
    }
    // The commands run with the rights of the kernel: only for the shell and the desktop.
    if !crate::core::rights::full() {
        return E::PermissionDenied as i64;
    }
    let req_len = req_len as usize;
    if req_len < HEADER {
        return E::InvalidArgument as i64;
    }
    let req = match usercopy::read_user_bytes(req_ptr, req_len, MAX_REQ) {
        Ok(r) => r,
        Err(e) => return E::from(e) as i64,
    };
    let rd = |i: usize| u64::from_le_bytes(req[i..i + 8].try_into().unwrap());
    let (out_ptr, out_cap) = (rd(0), rd(8) as usize);
    if !usercopy::range_ok(out_ptr, out_cap) {
        return E::BadAddress as i64;
    }
    let mut strings: Vec<String> = req[HEADER..]
        .split(|&b| b == 0)
        .map(|s| String::from_utf8_lossy(s).into_owned())
        .collect();
    if strings.last().map_or(false, |s| s.is_empty()) {
        strings.pop();
    }
    if strings.len() < 2 {
        return E::InvalidArgument as i64;
    }
    let cwd = strings.remove(0);

    while BUSY.compare_exchange(false, true, Ordering::Acquire, Ordering::Relaxed).is_err() {
        scheduler::sys_yield();
    }
    // An administrator approves a change of the system for this one command.
    let (status, text) = crate::core::rights::command_scope(|| run_locked(&cwd, &strings));
    BUSY.store(false, Ordering::Release);

    let n = text.len().min(out_cap);
    if n > 0 {
        if let Err(e) = usercopy::copy_to_user(out_ptr, &text.as_bytes()[..n]) {
            return E::from(e) as i64;
        }
    }
    let _ = usercopy::copy_to_user(req_ptr + 16, &(n as u64).to_le_bytes());
    status as i64
}

fn run_locked(cwd: &str, argv: &[String]) -> (i32, String) {
    let name = argv[0].as_str();
    let args = &argv[1..];
    let old_pwd = plum::getenv("PWD").map(String::from);
    let old_home = plum::getenv("HOME").map(String::from);
    plum::setenv("PWD", cwd);
    plum::setenv("HOME", &alloc::format!("/home/{}", plum::account::current_user()));
    crate::arch::x86_64::keyboard::clear_interrupt();

    let depth = io::depth();
    io::push(io::Sink::Capture, io::ErrSink::ToOut, io::Stdin::Data(String::new(), 0));
    unsafe { (*core::ptr::addr_of_mut!(CAPTURE)).clear() };

    let status = if plum::CONSOLE_COMMANDS.contains(&name) || matches!(name, "tomato" | "seed") {
        match plum::external_handler() {
            Some(h) => {
                io::set_screen_hook(Some(hook), 80, 25);
                let ok = h(name, &args.join(" "));
                io::set_screen_hook(None, 80, 25);
                if ok { 0 } else { 1 }
            }
            None => {
                io::err("kcmd: console commands are not available\n");
                126
            }
        }
    } else {
        io::begin_command();
        if crate::userspace::axon::run(name, args) {
            io::end_command()
        } else if let Some(st) = plum::builtins::run(name, args) {
            st
        } else {
            io::err("kcmd: ");
            io::err(name);
            io::err(": no such kernel command\n");
            127
        }
    };

    let (mut out, err) = io::pop();
    out.push_str(&err);
    io::truncate(depth);
    // Text printed through the screen hook comes first-in-time only for console commands,
    // which print nothing else.
    let hooked = unsafe { core::mem::take(&mut *core::ptr::addr_of_mut!(CAPTURE)) };
    let mut text = hooked;
    text.push_str(&out);
    for (name, old) in [("PWD", old_pwd), ("HOME", old_home)] {
        match old {
            Some(v) => plum::setenv(name, &v),
            None => plum::unsetenv(name),
        }
    }
    (status, text)
}
