// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! proctest: boot self-test of the process model (ROADMAP stage 3 item 14, stage 0 item 5).
//!
//! The kernel starts it as `/tmp/proctest` with no arguments. It then starts itself again as
//! the children it needs (`proctest child-... `), checks pipes, dup, close-on-exec, descriptor
//! inheritance, spawn, wait, exit statuses, orphans, `seed`, and exits 0 when all is well, or
//! with the number of the first failed step. The kernel checks afterwards that no frames,
//! objects, pipes or process entries were left over.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use liboos::process::{self, cap, Command, Fd, SpawnOptions};
use liboos::sys::{self, err, nr};
use liboos::{println, O_READ, O_READ_WRITE, O_WRITE};

liboos::entry!(main);

const F_GETFD: u64 = 1;
const F_OOS_KIND: u64 = 1024;
const CAPS: u64 = cap::SERIAL | cap::FS_READ | cap::FS_WRITE | cap::SPAWN | cap::FRAMEBUF;

fn main(args: liboos::Args) -> i32 {
    match args.get(1) {
        None => parent(args.get(0).unwrap_or("/tmp/proctest")),
        Some("child-exit") => {
            let code = args.get(2).and_then(|s| s.parse::<i32>().ok()).unwrap_or(0);
            code
        }
        Some("child-cat") => child_cat(),
        Some("child-fds") => child_fds(),
        Some("child-env") => child_env(&args),
        Some("child-ppid") => say(&format!("{}", process::getppid())),
        Some("child-say") => {
            let text = args.get(2).unwrap_or("");
            say(text)
        }
        Some("child-crash") => {
            // SAFETY: deliberately faults: the kernel must kill this process.
            unsafe { core::ptr::write_volatile(8 as *mut u8, 1) };
            0
        }
        Some("child-spin") => loop {
            liboos::screen::sleep_ms(10);
        },
        Some("child-block") => {
            // Block reading a pipe nobody writes to (killed by the parent).
            let mut b = [0u8; 4];
            let _ = liboos::read(0, &mut b);
            0
        }
        Some("child-orphan") => {
            // Start a grandchild that outlives us, tell the parent its pid, and exit.
            let me = args.get(0).unwrap_or("/tmp/proctest");
            // The grandchild must not hold our stdout (the parent reads it until end of input).
            let r = process::spawn_with(&SpawnOptions {
                path: me,
                args: &[me, "child-spin"],
                env: &[],
                fd_map: &[(2, 2)],
                inherit: false,
                caps: CAPS,
            });
            match r {
                Ok(pid) => say(&format!("{}", pid)),
                Err(e) => say(&format!("err{}", e)),
            };
            0
        }
        Some("child-seedsvc") => {
            // One line per start, in the file given as argument.
            let path = args.get(2).unwrap_or("/tmp/seedsvc.out");
            let fd = liboos::open(path, O_READ_WRITE | 4);
            if fd >= 0 {
                liboos::write(fd as u64, b"run\n");
                liboos::close(fd as u64);
            }
            3
        }
        Some(other) => {
            println!("[proctest] unknown mode {}", other);
            99
        }
    }
}

fn say(text: &str) -> i32 {
    liboos::write(1, text.as_bytes());
    0
}

fn kind_of(fd: i32) -> i64 {
    // SAFETY: plain value arguments.
    unsafe { sys::syscall3(nr::FCNTL, fd as u64, F_OOS_KIND, 0) }
}

fn cloexec_of(fd: i32) -> bool {
    // SAFETY: plain value arguments.
    unsafe { sys::syscall3(nr::FCNTL, fd as u64, F_GETFD, 0) == 1 }
}

fn child_cat() -> i32 {
    let mut buf = [0u8; 700];
    loop {
        let n = liboos::read(0, &mut buf);
        if n < 0 {
            return 2;
        }
        if n == 0 {
            return 0;
        }
        let mut off = 0;
        while off < n as usize {
            let w = liboos::write(1, &buf[off..n as usize]);
            if w <= 0 {
                return 3;
            }
            off += w as usize;
        }
    }
}

/// "fd:kind,fd:kind,..." for every open descriptor below 32.
fn fd_list() -> String {
    let mut s = String::new();
    for fd in 0..32 {
        let k = kind_of(fd);
        if k > 0 {
            if !s.is_empty() {
                s.push(',');
            }
            s.push_str(&format!("{}:{}", fd, k));
        }
    }
    s
}

fn child_fds() -> i32 {
    let list = fd_list();
    say(&list)
}

fn child_env(args: &liboos::Args) -> i32 {
    let foo = args.getenv("FOO").unwrap_or("-");
    let n = args.env().count();
    say(&format!("FOO={} n={}", foo, n))
}

// ─── The test suite ──────────────────────────────────────────────────────────────

struct T {
    me: &'static str,
}

fn read_all(fd: &Fd) -> String {
    String::from_utf8_lossy(&fd.read_to_end().unwrap_or_default()).into_owned()
}

fn parent(me: &'static str) -> i32 {
    let t = T { me };
    let steps: [(&str, fn(&T) -> Result<(), String>); 16] = [
        ("native futex waits", T::futex),
        ("pipe basics and end of input", T::pipe_basics),
        ("write to a pipe without readers", T::pipe_broken),
        ("dup, dup2, dup3, fcntl", T::dups),
        ("shared file offset", T::shared_offset),
        ("spawn: exact descriptor map", T::spawn_map),
        ("spawn: inherit and close-on-exec", T::spawn_inherit),
        ("spawn: arguments and environment", T::spawn_env),
        ("pipe to a child (cat) and back to a file", T::cat),
        ("exit codes, signals, no child", T::statuses),
        ("kill a child asleep in a pipe read", T::kill_blocked),
        ("orphans are adopted and forgotten", T::orphan),
        ("child shares the parent's file offset", T::child_offset),
        ("many spawn/exit cycles", T::cycles),
        ("seed restarts services", T::seed),
        ("sh runs a pipeline of processes", T::shell_pipeline),
    ];
    for (i, (name, f)) in steps.iter().enumerate() {
        match f(&t) {
            Ok(()) => println!("[proctest] {}: ok", name),
            Err(why) => {
                println!("[proctest] {}: FAIL: {}", name, why);
                return i as i32 + 1;
            }
        }
    }
    println!("[proctest] all {} steps passed", steps.len());
    0
}

impl T {
    fn futex(&self) -> Result<(), String> {
        use core::sync::atomic::AtomicU32;
        use liboos::futex;

        // The kernel must clear DF for its own code and restore the caller's flags.
        let flags: u64;
        unsafe {
            core::arch::asm!(
                "std", "syscall", "pushfq", "pop {flags}", "cld",
                flags = lateout(reg) flags,
                inlateout("rax") nr::GETPID => _,
                lateout("rcx") _, lateout("r11") _,
            );
        }
        if flags & (1 << 10) == 0 {
            return Err(String::from("direction flag not restored after syscall"));
        }

        let word = AtomicU32::new(7);
        let mismatch = futex::wait(&word, 8, 0);
        if mismatch != err::WOULD_BLOCK {
            return Err(format!("mismatch returned {}", mismatch));
        }
        let timeout = futex::wait(&word, 7, 20);
        if timeout != err::TIMEOUT {
            return Err(format!("finite wait returned {}", timeout));
        }
        let immediate = futex::wait(&word, 7, 0);
        if immediate != err::TIMEOUT {
            return Err(format!("immediate wait returned {}", immediate));
        }
        // Raw calls exercise addresses that cannot be represented by safe references.
        let addr = &word as *const AtomicU32 as u64;
        let bad = unsafe { sys::syscall3(nr::FUTEX_WAIT, 0, 0, 0) };
        if bad != err::BAD_ADDRESS {
            return Err(format!("invalid address returned {}", bad));
        }
        let unmapped = unsafe { sys::syscall3(nr::FUTEX_WAIT, 0x1000, 0, 0) };
        if unmapped != err::BAD_ADDRESS {
            return Err(format!("unmapped address returned {}", unmapped));
        }
        let unaligned = unsafe { sys::syscall3(nr::FUTEX_WAIT, addr + 1, 0, 0) };
        if unaligned != err::INVALID_ARGUMENT {
            return Err(format!("unaligned address returned {}", unaligned));
        }
        let zero = futex::wake(&word, 0);
        if zero != 0 {
            return Err(format!("zero wake returned {}", zero));
        }
        let empty = futex::wake(&word, 1);
        if empty != 0 {
            return Err(format!("wake without waiters returned {}", empty));
        }
        Ok(())
    }

    fn cmd(&self, mode: &str) -> Command {
        Command::new(self.me).arg(mode).caps(CAPS)
    }

    fn pipe_basics(&self) -> Result<(), String> {
        let (r, w) = process::pipe().map_err(|e| format!("pipe {}", e))?;
        if r.kind() != Ok(3) || w.kind() != Ok(4) {
            return Err(String::from("wrong kinds"));
        }
        w.write_all(b"hello").map_err(|e| format!("write {}", e))?;
        let mut b = [0u8; 16];
        let n = r.read(&mut b).map_err(|e| format!("read {}", e))?;
        if &b[..n] != b"hello" {
            return Err(String::from("data mismatch"));
        }
        // Non-blocking read of an empty pipe.
        r.set_nonblocking(true).map_err(|e| format!("nonblock {}", e))?;
        if r.read(&mut b) != Err(err::WOULD_BLOCK) {
            return Err(String::from("empty non-blocking read did not say would-block"));
        }
        w.write_all(b"xyz").map_err(|e| format!("write {}", e))?;
        drop(w);
        r.set_nonblocking(false).map_err(|e| format!("nonblock {}", e))?;
        let rest = read_all(&r);
        if rest != "xyz" {
            return Err(format!("rest was '{}'", rest));
        }
        if r.read(&mut b) != Ok(0) {
            return Err(String::from("no end of input after the last writer closed"));
        }
        Ok(())
    }

    fn pipe_broken(&self) -> Result<(), String> {
        let (r, w) = process::pipe().map_err(|e| format!("pipe {}", e))?;
        drop(r);
        match w.write(b"x") {
            Err(e) if e == err::PEER_CLOSED => Ok(()),
            other => Err(format!("expected PeerClosed, got {:?}", other)),
        }
    }

    fn dups(&self) -> Result<(), String> {
        let (r, w) = process::pipe().map_err(|e| format!("pipe {}", e))?;
        let w2 = w.try_clone().map_err(|e| format!("dup {}", e))?;
        if w2.as_raw() == w.as_raw() {
            return Err(String::from("dup returned the same number"));
        }
        // dup2 onto a chosen number.
        let n = process::dup2(w.as_raw(), 20).map_err(|e| format!("dup2 {}", e))?;
        let w20 = Fd::from_raw(n);
        if kind_of(20) != 4 {
            return Err(String::from("fd 20 is not the write end"));
        }
        if process::dup2(w.as_raw(), w.as_raw()) != Ok(w.as_raw()) {
            return Err(String::from("dup2 to itself"));
        }
        if process::dup2(99, 21).is_ok() || process::dup2(w.as_raw(), 200).is_ok() {
            return Err(String::from("dup2 accepted a bad number"));
        }
        // dup3 with close-on-exec.
        process::dup3(w.as_raw(), 22, true).map_err(|e| format!("dup3 {}", e))?;
        let w22 = Fd::from_raw(22);
        if !cloexec_of(22) || cloexec_of(20) {
            return Err(String::from("close-on-exec flag wrong after dup3 / dup2"));
        }
        w22.set_cloexec(false).map_err(|e| format!("setfd {}", e))?;
        if cloexec_of(22) {
            return Err(String::from("F_SETFD did not clear the flag"));
        }
        // The pipe ends only when every duplicate of the write end is closed.
        w20.write_all(b"a").map_err(|e| format!("write {}", e))?;
        drop(w);
        drop(w2);
        drop(w20);
        let mut b = [0u8; 4];
        if r.read(&mut b) != Ok(1) {
            return Err(String::from("lost the byte"));
        }
        r.set_nonblocking(true).map_err(|e| format!("nonblock {}", e))?;
        if r.read(&mut b) != Err(err::WOULD_BLOCK) {
            return Err(String::from("a duplicate of the write end was closed too early"));
        }
        drop(w22);
        if r.read(&mut b) != Ok(0) {
            return Err(String::from("no end of input after the last duplicate closed"));
        }
        Ok(())
    }

    fn shared_offset(&self) -> Result<(), String> {
        let path = "/tmp/proctest-offset.txt";
        {
            let f = process::open(path, O_WRITE).map_err(|e| format!("open w {}", e))?;
            f.write_all(b"abcdef").map_err(|e| format!("write {}", e))?;
        }
        let a = process::open(path, O_READ).map_err(|e| format!("open r {}", e))?;
        let b = a.try_clone().map_err(|e| format!("dup {}", e))?;
        let mut x = [0u8; 2];
        let mut y = [0u8; 2];
        a.read(&mut x).map_err(|e| format!("read {}", e))?;
        b.read(&mut y).map_err(|e| format!("read {}", e))?;
        if &x != b"ab" || &y != b"cd" {
            return Err(format!("offsets are not shared: {:?} {:?}", x, y));
        }
        let c = process::open(path, O_READ).map_err(|e| format!("open r {}", e))?;
        let mut z = [0u8; 2];
        c.read(&mut z).map_err(|e| format!("read {}", e))?;
        if &z != b"ab" {
            return Err(String::from("a separate open shares an offset"));
        }
        liboos::fs::remove(path);
        Ok(())
    }

    fn spawn_map(&self) -> Result<(), String> {
        let (ri, wi) = process::pipe().map_err(|e| format!("pipe {}", e))?;
        let (ro, wo) = process::pipe().map_err(|e| format!("pipe {}", e))?;
        // The child gets the read end as 0 and the write end as 1, and nothing else.
        let child = self
            .cmd("child-fds")
            .clear_fds()
            .stdin(&ri)
            .stdout(&wo)
            .spawn()
            .map_err(|e| format!("spawn {}", e))?;
        drop(ri);
        drop(wi);
        drop(wo);
        let list = read_all(&ro);
        let st = child.wait().map_err(|e| format!("wait {}", e))?;
        if !st.success() {
            return Err(format!("child status {:?}", st));
        }
        if list != "0:3,1:4" {
            return Err(format!("child saw '{}', wanted '0:3,1:4'", list));
        }
        Ok(())
    }

    fn spawn_inherit(&self) -> Result<(), String> {
        let (ro, wo) = process::pipe().map_err(|e| format!("pipe {}", e))?;
        let (r1, w1) = process::pipe().map_err(|e| format!("pipe {}", e))?; // inherited
        let (r2, w2) = process::pipe().map_err(|e| format!("pipe {}", e))?; // close-on-exec
        r2.set_cloexec(true).map_err(|e| format!("cloexec {}", e))?;
        w2.set_cloexec(true).map_err(|e| format!("cloexec {}", e))?;
        // What the child must see: our own open, non-close-on-exec descriptors, and fd 1 = wo.
        let mut want = String::new();
        for fd in 0..32 {
            let k = if fd == 1 { 4 } else { kind_of(fd) };
            if k > 0 && (fd == 1 || !cloexec_of(fd)) {
                if !want.is_empty() {
                    want.push(',');
                }
                want.push_str(&format!("{}:{}", fd, k));
            }
        }
        let me = self.me;
        let pid = process::spawn_with(&SpawnOptions {
            path: me,
            args: &[me, "child-fds"],
            env: &[],
            fd_map: &[(1, wo.as_raw())],
            inherit: true,
            caps: CAPS,
        })
        .map_err(|e| format!("spawn {}", e))?;
        drop(wo);
        let got = read_all(&ro);
        let st = process::wait_pid(pid).map_err(|e| format!("wait {}", e))?;
        if !st.success() {
            return Err(format!("child status {:?}", st));
        }
        if got != want {
            return Err(format!("child saw '{}', wanted '{}'", got, want));
        }
        let _ = (r1, w1, r2, w2);
        Ok(())
    }

    fn spawn_env(&self) -> Result<(), String> {
        let (ro, wo) = process::pipe().map_err(|e| format!("pipe {}", e))?;
        let child = self
            .cmd("child-env")
            .env("FOO", "bar")
            .env("BAZ", "1")
            .stdout(&wo)
            .spawn()
            .map_err(|e| format!("spawn {}", e))?;
        drop(wo);
        let got = read_all(&ro);
        child.wait().map_err(|e| format!("wait {}", e))?;
        if got != "FOO=bar n=2" {
            return Err(format!("child printed '{}'", got));
        }
        let (ro, wo) = process::pipe().map_err(|e| format!("pipe {}", e))?;
        let child = self
            .cmd("child-say")
            .arg("two words but one argument")
            .stdout(&wo)
            .spawn()
            .map_err(|e| format!("spawn {}", e))?;
        drop(wo);
        let got = read_all(&ro);
        child.wait().map_err(|e| format!("wait {}", e))?;
        if got != "two words but one argument" {
            return Err(format!("argument arrived as '{}'", got));
        }
        Ok(())
    }

    fn cat(&self) -> Result<(), String> {
        // 100 KB through a 16 KB pipe: both sides must block and wake each other.
        let out_path = "/tmp/proctest-cat.out";
        let (rin, win) = process::pipe().map_err(|e| format!("pipe {}", e))?;
        let out = process::open(out_path, O_WRITE).map_err(|e| format!("open {}", e))?;
        let child = self
            .cmd("child-cat")
            .stdin(&rin)
            .stdout(&out)
            .spawn()
            .map_err(|e| format!("spawn {}", e))?;
        drop(rin);
        drop(out);
        let mut data = Vec::with_capacity(100_000);
        for i in 0..100_000usize {
            data.push((i % 251) as u8);
        }
        win.write_all(&data).map_err(|e| format!("write {}", e))?;
        drop(win);
        let st = child.wait().map_err(|e| format!("wait {}", e))?;
        if !st.success() {
            return Err(format!("cat status {:?}", st));
        }
        let back = liboos::fs::read_file(out_path).ok_or_else(|| String::from("no output file"))?;
        liboos::fs::remove(out_path);
        if back != data {
            return Err(format!("output differs ({} bytes, wanted {})", back.len(), data.len()));
        }
        Ok(())
    }

    fn statuses(&self) -> Result<(), String> {
        let c = self.cmd("child-exit").arg("7").spawn().map_err(|e| format!("spawn {}", e))?;
        let st = c.wait().map_err(|e| format!("wait {}", e))?;
        if st.code() != Some(7) || st.signal().is_some() {
            return Err(format!("exit 7 reported as {:?}", st));
        }
        let c = self.cmd("child-crash").spawn().map_err(|e| format!("spawn {}", e))?;
        let st = c.wait().map_err(|e| format!("wait {}", e))?;
        if st.signal() != Some(9) || st.code().is_some() {
            return Err(format!("crash reported as {:?}", st));
        }
        // No child: error. Not our child: error.
        if process::wait(None, true) != Err(err::NO_CHILD) {
            return Err(String::from("wait without children did not fail"));
        }
        if process::wait(Some(1), false) != Err(err::NO_CHILD) {
            return Err(String::from("wait for a stranger did not fail"));
        }
        // Any child, no-hang: nothing finished yet, then the child that did.
        let a = self.cmd("child-spin").spawn().map_err(|e| format!("spawn {}", e))?;
        if sys::proc_signal(a.pid, 0) != 0 {
            return Err(String::from("signal 0 could not probe child"));
        }
        let b = self.cmd("child-exit").arg("5").spawn().map_err(|e| format!("spawn {}", e))?;
        let (pid, st) = loop {
            match process::wait(None, false).map_err(|e| format!("wait any {}", e))? {
                Some(x) => break x,
                None => {}
            }
        };
        if pid != b.pid || st.code() != Some(5) {
            return Err(format!("wait(any) gave pid {} {:?}", pid, st));
        }
        if process::wait(None, true) != Ok(None) {
            return Err(String::from("no-hang wait with a running child did not return 0"));
        }
        if sys::proc_signal(a.pid, 9) != 0 {
            return Err(String::from("cannot kill the spinner"));
        }
        let st = a.wait().map_err(|e| format!("wait {}", e))?;
        if st.signal() != Some(9) {
            return Err(format!("killed child reported as {:?}", st));
        }
        Ok(())
    }

    fn kill_blocked(&self) -> Result<(), String> {
        let (r, w) = process::pipe().map_err(|e| format!("pipe {}", e))?;
        let c = self.cmd("child-block").stdin(&r).spawn().map_err(|e| format!("spawn {}", e))?;
        drop(r);
        // Let it reach the read, then kill it while it sleeps there.
        liboos::screen::sleep_ms(200);
        if c.try_wait().map_err(|e| format!("wait {}", e))?.is_some() {
            return Err(String::from("child ended before it was killed"));
        }
        if sys::proc_signal(c.pid, 9) != 0 {
            return Err(String::from("cannot kill"));
        }
        let st = c.wait().map_err(|e| format!("wait {}", e))?;
        if st.signal() != Some(9) {
            return Err(format!("reported as {:?}", st));
        }
        // With the child gone, our write end is the only one left and nobody reads: EPIPE.
        match w.write(b"x") {
            Err(e) if e == err::PEER_CLOSED => Ok(()),
            other => Err(format!("the dead child's read end is still open: {:?}", other)),
        }
    }

    fn orphan(&self) -> Result<(), String> {
        let (ro, wo) = process::pipe().map_err(|e| format!("pipe {}", e))?;
        let c = self.cmd("child-orphan").stdout(&wo).spawn().map_err(|e| format!("spawn {}", e))?;
        drop(wo);
        let text = read_all(&ro);
        let st = c.wait().map_err(|e| format!("wait {}", e))?;
        if !st.success() {
            return Err(format!("child status {:?}", st));
        }
        let gpid: u32 = text.parse().map_err(|_| format!("child printed '{}'", text))?;
        // The grandchild is not ours: we cannot wait for it, but we can kill it, and its
        // entry must disappear without anybody collecting it (checked by the kernel).
        if process::wait(Some(gpid), true) != Err(err::NO_CHILD) {
            return Err(String::from("an orphan of ours became our child"));
        }
        if sys::proc_signal(gpid, 9) != 0 {
            return Err(String::from("cannot kill the orphan"));
        }
        Ok(())
    }

    fn child_offset(&self) -> Result<(), String> {
        let path = "/tmp/proctest-shared.txt";
        let f = process::open(path, O_WRITE).map_err(|e| format!("open {}", e))?;
        f.write_all(b"AB").map_err(|e| format!("write {}", e))?;
        let c = self.cmd("child-say").arg("CD").stdout(&f).spawn().map_err(|e| format!("spawn {}", e))?;
        c.wait().map_err(|e| format!("wait {}", e))?;
        f.write_all(b"EF").map_err(|e| format!("write {}", e))?;
        drop(f);
        let back = liboos::fs::read_file(path).unwrap_or_default();
        liboos::fs::remove(path);
        if back != b"ABCDEF" {
            return Err(format!("file holds '{}'", String::from_utf8_lossy(&back)));
        }
        Ok(())
    }

    fn cycles(&self) -> Result<(), String> {
        for i in 0..120 {
            let c = self.cmd("child-exit").arg("0").spawn().map_err(|e| format!("spawn #{}: {}", i, e))?;
            let st = c.wait().map_err(|e| format!("wait #{}: {}", i, e))?;
            if !st.success() {
                return Err(format!("run {} ended with {:?}", i, st));
            }
        }
        // A pipe in every round, and a child that fails to start.
        for i in 0..40 {
            let (r, w) = process::pipe().map_err(|e| format!("pipe #{}: {}", i, e))?;
            drop((r, w));
        }
        match process::spawn("/tmp/no-such-program", &["x"]) {
            Err(e) if e == err::NOT_FOUND => {}
            other => return Err(format!("spawn of a missing file gave {:?}", other)),
        }
        Ok(())
    }

    fn shell_pipeline(&self) -> Result<(), String> {
        // The ring-3 shell and the coreutils are in the image: `echo a | cat | wc -c` is three
        // processes joined by pipes. Without /bin/sh (a kernel built without it) the step passes.
        if liboos::fs::read_file("/bin/sh").is_none() {
            println!("[proctest] /bin/sh not in the image, skipped");
            return Ok(());
        }
        let (ro, wo) = process::pipe().map_err(|e| format!("pipe {}", e))?;
        let child = process::Command::new("/bin/sh")
            .arg("-c")
            .arg("echo a | cat | wc -c")
            .stdout(&wo)
            .caps(CAPS)
            .spawn()
            .map_err(|e| format!("spawn sh {}", e))?;
        drop(wo);
        let got = read_all(&ro);
        let st = child.wait().map_err(|e| format!("wait {}", e))?;
        if !st.success() {
            return Err(format!("sh status {:?}, output '{}'", st, got));
        }
        if got.trim() != "2" {
            return Err(format!("sh printed '{}', wanted '2'", got));
        }
        Ok(())
    }

    fn seed(&self) -> Result<(), String> {
        // A seed.conf with a service that exits at once, restarted twice: three runs.
        let conf = "/tmp/seed-test.conf";
        let out = "/tmp/seedsvc.out";
        liboos::fs::remove(out);
        let text = format!(
            "# test\nflaky restart:2 {} child-seedsvc {}\nonce once {} child-exit 0\n",
            self.me, out, self.me
        );
        if !liboos::fs::write_file(conf, text.as_bytes()) {
            return Err(String::from("cannot write the conf"));
        }
        let seed = "/usr/sbin/seed-test";
        let c = process::Command::new(seed)
            .arg("--conf")
            .arg(conf)
            .arg("--exit-when-idle")
            .arg("--fast")
            .caps(CAPS)
            .spawn()
            .map_err(|e| format!("spawn seed {}", e))?;
        let st = c.wait().map_err(|e| format!("wait seed {}", e))?;
        if !st.success() {
            return Err(format!("seed status {:?}", st));
        }
        let runs = liboos::fs::read_file(out).unwrap_or_default();
        let n = runs.split(|&b| b == b'\n').filter(|l| !l.is_empty()).count();
        liboos::fs::remove(out);
        liboos::fs::remove(conf);
        if n != 3 {
            return Err(format!("the flaky service ran {} times, wanted 3", n));
        }
        Ok(())
    }
}
