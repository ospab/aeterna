// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Processes, pipes and descriptors (system calls 400..=406, docs/en/syscall-abi.md).
//!
//! There is no fork. A program starts another with [`spawn`], naming the descriptors the
//! child gets (child number <- own number) and nothing else, and collects it with [`wait`]:
//!
//! ```ignore
//! let (r, w) = process::pipe()?;                    // r reads what w writes
//! let child = process::Command::new("/bin/c-cat")
//!     .stdin(&r)                                     // child's fd 0 is the read end
//!     .spawn()?;                                     // fds 1 and 2 stay the console
//! drop(r);                                           // the parent keeps only the write end
//! w.write_all(b"hello\n")?;
//! drop(w);                                           // end of input for the child
//! let status = child.wait()?;
//! ```

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use crate::sys::{self, err, nr};

/// Result of a call: the kernel error code (negative, see `sys::err`) on failure.
pub type Result<T> = core::result::Result<T, i64>;

fn check(r: i64) -> Result<i64> {
    if r < 0 { Err(r) } else { Ok(r) }
}

/// Absolute current directory shared by every thread of the process.
pub fn current_dir() -> Result<String> {
    let mut path = [0u8; 255];
    let n = check(unsafe { sys::syscall3(nr::WORKING_DIR, 0, path.as_mut_ptr() as u64, path.len() as u64) })? as usize;
    let bytes = path.get(..n).ok_or(err::IO_ERROR)?;
    let cwd = core::str::from_utf8(bytes).map_err(|_| err::IO_ERROR)?;
    Ok(String::from(cwd))
}

/// Replace the current directory with an existing absolute directory.
pub fn set_current_dir(path: &str) -> Result<()> {
    check(unsafe { sys::syscall3(nr::WORKING_DIR, 1, path.as_ptr() as u64, path.len() as u64) }).map(|_| ())
}

/// A file descriptor owned by this value: closed when dropped.
pub struct Fd(i32);

impl Fd {
    /// Take ownership of descriptor `fd`.
    pub fn from_raw(fd: i32) -> Fd {
        Fd(fd)
    }

    pub fn as_raw(&self) -> i32 {
        self.0
    }

    /// Give up ownership without closing.
    pub fn into_raw(self) -> i32 {
        let fd = self.0;
        core::mem::forget(self);
        fd
    }

    /// Read up to `buf.len()` bytes. Ok(0) is end of input. Sleeps while a pipe is empty.
    pub fn read(&self, buf: &mut [u8]) -> Result<usize> {
        check(crate::read(self.0 as u64, buf)).map(|n| n as usize)
    }

    /// Write some of `buf`; returns how many bytes were taken.
    pub fn write(&self, buf: &[u8]) -> Result<usize> {
        check(crate::write(self.0 as u64, buf)).map(|n| n as usize)
    }

    /// Write all of `buf`.
    pub fn write_all(&self, mut buf: &[u8]) -> Result<()> {
        while !buf.is_empty() {
            let n = self.write(buf)?;
            if n == 0 {
                return Err(err::IO_ERROR);
            }
            buf = &buf[n..];
        }
        Ok(())
    }

    /// Read until end of input.
    pub fn read_to_end(&self) -> Result<Vec<u8>> {
        let mut out = Vec::new();
        let mut chunk = [0u8; 512];
        loop {
            let n = self.read(&mut chunk)?;
            if n == 0 {
                return Ok(out);
            }
            out.extend_from_slice(&chunk[..n]);
        }
    }

    /// A second descriptor for the same open file (shares the offset), without close-on-exec.
    pub fn try_clone(&self) -> Result<Fd> {
        dup(self.0)
    }

    /// Set or clear close-on-exec.
    pub fn set_cloexec(&self, on: bool) -> Result<()> {
        check(unsafe { sys::syscall3(nr::FCNTL, self.0 as u64, F_SETFD, on as u64) }).map(|_| ())
    }

    pub fn cloexec(&self) -> Result<bool> {
        check(unsafe { sys::syscall3(nr::FCNTL, self.0 as u64, F_GETFD, 0) }).map(|v| v & 1 != 0)
    }

    /// Make reads and writes return `err::WOULD_BLOCK` instead of sleeping.
    pub fn set_nonblocking(&self, on: bool) -> Result<()> {
        check(unsafe { sys::syscall3(nr::FCNTL, self.0 as u64, F_SETFL, if on { O_NONBLOCK } else { 0 }) })
            .map(|_| ())
    }

    /// What this descriptor is: 1 console, 2 file, 3 pipe read end, 4 pipe write end.
    pub fn kind(&self) -> Result<i64> {
        check(unsafe { sys::syscall3(nr::FCNTL, self.0 as u64, F_OOS_KIND, 0) })
    }
}

impl Drop for Fd {
    fn drop(&mut self) {
        unsafe { sys::syscall1(nr::CLOSE, self.0 as u64) };
    }
}

const F_GETFD: u64 = 1;
const F_SETFD: u64 = 2;
const F_SETFL: u64 = 4;
const F_OOS_KIND: u64 = 1024;
const O_NONBLOCK: u64 = 0o4000;

/// Open a file as an owned descriptor (flags as for [`crate::open`]).
pub fn open(path: &str, flags: u64) -> Result<Fd> {
    check(crate::open(path, flags)).map(|fd| Fd(fd as i32))
}

/// Make a pipe: (read end, write end). Both are inherited by `spawn` only if named in its map.
pub fn pipe() -> Result<(Fd, Fd)> {
    let mut fds = [0u32; 2];
    check(unsafe { sys::syscall2(nr::PIPE, fds.as_mut_ptr() as u64, 0) })?;
    Ok((Fd(fds[0] as i32), Fd(fds[1] as i32)))
}

/// Duplicate a descriptor into the lowest free number.
pub fn dup(fd: i32) -> Result<Fd> {
    check(unsafe { sys::syscall1(nr::DUP, fd as u64) }).map(|n| Fd(n as i32))
}

/// Make `new` refer to the same open file as `old` (closing what `new` was). `old == new`
/// only checks that `old` is open. Returns `new`; the number stays raw (not owned).
pub fn dup2(old: i32, new: i32) -> Result<i32> {
    if old == new {
        check(unsafe { sys::syscall3(nr::FCNTL, old as u64, F_GETFD, 0) })?;
        return Ok(new);
    }
    check(unsafe { sys::syscall3(nr::DUP3, old as u64, new as u64, 0) }).map(|n| n as i32)
}

/// Like `dup2`, with close-on-exec set on `new` if asked, and `old == new` an error.
pub fn dup3(old: i32, new: i32, cloexec: bool) -> Result<i32> {
    check(unsafe { sys::syscall3(nr::DUP3, old as u64, new as u64, cloexec as u64) }).map(|n| n as i32)
}

/// Process id of the parent, 0 if none.
pub fn getppid() -> u32 {
    unsafe { sys::syscall0(nr::GETPPID) as u32 }
}

/// Capability bits for [`SpawnOptions::caps`].
pub mod cap {
    pub const SERIAL: u64 = 1 << 0;
    pub const FS_READ: u64 = 1 << 1;
    pub const FS_WRITE: u64 = 1 << 2;
    pub const FRAMEBUF: u64 = 1 << 3;
    pub const NET: u64 = 1 << 4;
    pub const SPAWN: u64 = 1 << 5;
    pub const DEVICE: u64 = 1 << 6;
    pub const SYSTEM: u64 = 1 << 7;
}

/// How a child ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status(pub i32);

impl Status {
    /// The exit code, if the child called exit.
    pub fn code(&self) -> Option<i32> {
        if self.0 & 0x7f == 0 { Some((self.0 >> 8) & 0xff) } else { None }
    }

    /// The signal number, if the kernel killed the child (a fault or a kill).
    pub fn signal(&self) -> Option<i32> {
        if self.0 & 0x7f != 0 { Some(self.0 & 0x7f) } else { None }
    }

    pub fn success(&self) -> bool {
        self.code() == Some(0)
    }
}

/// What to start and what it inherits.
pub struct SpawnOptions<'a> {
    pub path: &'a str,
    /// argv, including argv[0].
    pub args: &'a [&'a str],
    /// "NAME=value" strings.
    pub env: &'a [&'a str],
    /// (descriptor in the child, descriptor in the caller). The child has these and nothing
    /// else, unless `inherit` is set.
    pub fd_map: &'a [(i32, i32)],
    /// Also pass every descriptor of the caller that is not close-on-exec, same number.
    pub inherit: bool,
    /// Capability bits (`cap::*`); 0 = the caller's own, minus Device and System.
    pub caps: u64,
}

#[repr(C)]
struct Req {
    path_ptr: u64,
    path_len: u64,
    argv_ptr: u64,
    argv_len: u64,
    argc: u64,
    envp_ptr: u64,
    envp_len: u64,
    envc: u64,
    fdmap_ptr: u64,
    fdmap_count: u64,
    flags: u64,
    caps: u64,
}

fn pack(strs: &[&str]) -> Vec<u8> {
    let mut v = Vec::new();
    for s in strs {
        v.extend_from_slice(s.as_bytes());
        v.push(0);
    }
    v
}

/// Start a program. Returns the child's pid; collect it with [`wait`].
pub fn spawn_with(o: &SpawnOptions) -> Result<u32> {
    spawn_request(o, "")
}

/// Start a boot service as an existing user. Only the system's seed can do this.
pub fn spawn_as_user(o: &SpawnOptions, user: &str) -> Result<u32> {
    if user.is_empty() { return Err(err::INVALID_ARGUMENT); }
    spawn_request(o, user)
}

fn spawn_request(o: &SpawnOptions, user: &str) -> Result<u32> {
    let argv = pack(o.args);
    let envp = pack(o.env);
    let mut map: Vec<i32> = Vec::with_capacity(o.fd_map.len() * 2);
    for &(c, p) in o.fd_map {
        map.push(c);
        map.push(p);
    }
    let req = Req {
        path_ptr: o.path.as_ptr() as u64,
        path_len: o.path.len() as u64,
        argv_ptr: argv.as_ptr() as u64,
        argv_len: argv.len() as u64,
        argc: o.args.len() as u64,
        envp_ptr: envp.as_ptr() as u64,
        envp_len: envp.len() as u64,
        envc: o.env.len() as u64,
        fdmap_ptr: map.as_ptr() as u64,
        fdmap_count: o.fd_map.len() as u64,
        flags: u64::from(o.inherit) | (u64::from(!user.is_empty()) << 1),
        caps: o.caps,
    };
    check(unsafe { sys::syscall3(nr::SPAWN, &req as *const Req as u64, user.as_ptr() as u64, user.len() as u64) }).map(|p| p as u32)
}

/// Start `path` with `args` and the console on 0, 1, 2 (the caller's own 0, 1, 2).
pub fn spawn(path: &str, args: &[&str]) -> Result<u32> {
    spawn_with(&SpawnOptions { path, args, env: &[], fd_map: &[(0, 0), (1, 1), (2, 2)], inherit: false, caps: 0 })
}

/// Collect a finished child: `pid`, or any child (`None`). With `nohang`, Ok(None) when no
/// child has finished yet. `err::NO_CHILD` if there is no such child.
pub fn wait(pid: Option<u32>, nohang: bool) -> Result<Option<(u32, Status)>> {
    let mut status: i32 = 0;
    let want = match pid {
        Some(p) => p as u64,
        None => u64::MAX,
    };
    let r = check(unsafe { sys::syscall3(nr::WAIT, want, &mut status as *mut i32 as u64, nohang as u64) })?;
    if r == 0 { Ok(None) } else { Ok(Some((r as u32, Status(status)))) }
}

/// Wait for one specific child.
pub fn wait_pid(pid: u32) -> Result<Status> {
    match wait(Some(pid), false)? {
        Some((_, s)) => Ok(s),
        None => Err(err::NO_CHILD),
    }
}

/// A running child.
pub struct Child {
    pub pid: u32,
}

impl Child {
    pub fn wait(self) -> Result<Status> {
        wait_pid(self.pid)
    }

    /// Has it finished? Collects it if so.
    pub fn try_wait(&self) -> Result<Option<Status>> {
        Ok(wait(Some(self.pid), true)?.map(|(_, s)| s))
    }
}

/// Builder for [`spawn_with`]: standard streams and extra descriptors by reference.
pub struct Command {
    path: String,
    args: Vec<String>,
    env: Vec<String>,
    map: Vec<(i32, i32)>,
    caps: u64,
}

impl Command {
    /// The program at `path`; argv[0] is the path.
    pub fn new(path: &str) -> Command {
        Command {
            path: String::from(path),
            args: alloc::vec![String::from(path)],
            env: Vec::new(),
            map: alloc::vec![(0, 0), (1, 1), (2, 2)],
            caps: 0,
        }
    }

    pub fn arg(mut self, a: &str) -> Command {
        self.args.push(String::from(a));
        self
    }

    pub fn env(mut self, name: &str, value: &str) -> Command {
        let mut s = String::from(name);
        s.push('=');
        s.push_str(value);
        self.env.push(s);
        self
    }

    fn set(mut self, child_fd: i32, fd: &Fd) -> Command {
        self.map.retain(|&(c, _)| c != child_fd);
        self.map.push((child_fd, fd.as_raw()));
        self
    }

    pub fn stdin(self, fd: &Fd) -> Command {
        self.set(0, fd)
    }

    pub fn stdout(self, fd: &Fd) -> Command {
        self.set(1, fd)
    }

    pub fn stderr(self, fd: &Fd) -> Command {
        self.set(2, fd)
    }

    /// Give the child `fd` as descriptor number `child_fd`.
    pub fn fd(self, child_fd: i32, fd: &Fd) -> Command {
        self.set(child_fd, fd)
    }

    /// Forget the default map (console on 0, 1, 2): the child gets only what is added after.
    pub fn clear_fds(mut self) -> Command {
        self.map.clear();
        self
    }

    pub fn caps(mut self, mask: u64) -> Command {
        self.caps = mask;
        self
    }

    pub fn spawn(&self) -> Result<Child> {
        let args: Vec<&str> = self.args.iter().map(|s| s.as_str()).collect();
        let env: Vec<&str> = self.env.iter().map(|s| s.as_str()).collect();
        let pid = spawn_with(&SpawnOptions {
            path: &self.path,
            args: &args,
            env: &env,
            fd_map: &self.map,
            inherit: false,
            caps: self.caps,
        })?;
        Ok(Child { pid })
    }
}
