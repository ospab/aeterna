/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab

Process relations: parent and child, exit status, wait.

Processes are tasks of the scheduler (core/scheduler). This module adds only what the
scheduler does not keep: who started whom, and the exit status of a child that nobody has
collected yet (a "zombie": its task is already gone, only a small entry remains here).

  spawn      `proc::spawn` loads an ELF from the VFS and starts it with exactly the descriptors
             the caller names; the child's parent is the caller. System call 404.
  wait       `proc::wait` collects a zombie child or sleeps until one exists. System call 405.
  orphans    when a process exits its children get a new parent: the subreaper (`seed`, once it
             has started) or nobody. A child with no parent is forgotten when it exits.
  limits     at most MAX_PROCS entries (running children + uncollected zombies) in all.

Only children started through `proc::spawn` appear here. Processes started by the kernel
(boot tests, drivers, the shell's programs) have no entry and cannot be waited for with
`wait`; they keep using `scheduler::wait_pid`.

Hook: the scheduler calls `task_reaped(pid)` when it removes a dead task from its table.

Lock: PROC, rank 7 (above the pipe lock, below SCHED, so tasks can be woken under it).
*/

use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;

use crate::core::elf::{self, SpawnOpts};
use crate::core::fd::{FdTable, Ofd};
use crate::core::scheduler::{self, Capability, EXIT_KILLED};
use crate::core::sync::IrqSpinLock;

const RANK_PROC: u8 = 7;
/// Most entries the table holds.
pub const MAX_PROCS: usize = 256;
/// Longest sleep in one park, in ticks (100 Hz): a lost wake-up only delays.
const PARK_TICKS: u64 = 50;

#[derive(Clone, Copy, PartialEq, Eq)]
enum St {
    Running,
    Zombie(i64),
}

struct Proc {
    pid: u32,
    ppid: u32,
    st: St,
}

struct Table {
    procs: Vec<Proc>,
    /// Adopts orphans; 0 = nobody.
    subreaper: u32,
}

static TABLE: IrqSpinLock<Table> =
    IrqSpinLock::new("PROC", RANK_PROC, Table { procs: Vec::new(), subreaper: 0 });

/// Errors of `spawn` and `wait`, as the system call result codes of core/syscall.
pub mod err {
    pub const NOT_FOUND: i64 = -4;
    pub const INVALID: i64 = -3;
    pub const NO_MEMORY: i64 = -6;
    pub const BAD_FD: i64 = -11;
    pub const TABLE_FULL: i64 = -14;
    pub const NO_CHILD: i64 = -17;
    pub const IO: i64 = -8;
}

/// Entries in the table (leak checks).
pub fn entries() -> usize {
    TABLE.lock().procs.len()
}

/// Parent of `pid`, 0 if it has none or is not a spawned process.
pub fn parent_of(pid: u32) -> u32 {
    TABLE.lock().procs.iter().find(|p| p.pid == pid).map_or(0, |p| p.ppid)
}

/// Let `pid` adopt the children of exiting processes.
pub fn set_subreaper(pid: u32) {
    TABLE.lock().subreaper = pid;
}

/// Record that `pid` is a child of `ppid`. False if the table is full.
pub fn register(pid: u32, ppid: u32) -> bool {
    let mut g = TABLE.lock();
    if g.procs.len() >= MAX_PROCS {
        return false;
    }
    g.procs.push(Proc { pid, ppid, st: St::Running });
    true
}

/// Is there room for another child?
pub fn has_room() -> bool {
    TABLE.lock().procs.len() < MAX_PROCS
}

/// Wait status as POSIX programs expect it: `(exit code & 0xFF) << 8` for a normal exit,
/// the signal number (9) in the low bits for a process the kernel killed.
pub fn encode_status(code: i64) -> i64 {
    if code == EXIT_KILLED {
        9
    } else {
        (code & 0xFF) << 8
    }
}

/// Scheduler hook: the task `pid` has been removed from the task table.
pub fn task_reaped(pid: u32) {
    // The exit log is under SCHED, which ranks above PROC: read it first.
    let code = scheduler::exit_code(pid).unwrap_or(EXIT_KILLED);
    let wake_parent = {
        let mut g = TABLE.lock();
        let sub = if g.subreaper != pid { g.subreaper } else { 0 };
        // Children of the dead process: uncollected zombies are dropped, the rest is adopted.
        let mut i = 0;
        while i < g.procs.len() {
            if g.procs[i].ppid == pid {
                if g.procs[i].st != St::Running {
                    g.procs.swap_remove(i);
                    continue;
                }
                g.procs[i].ppid = sub;
            }
            i += 1;
        }
        match g.procs.iter().position(|p| p.pid == pid) {
            Some(idx) if g.procs[idx].ppid == 0 => {
                g.procs.swap_remove(idx);
                None
            }
            Some(idx) => {
                g.procs[idx].st = St::Zombie(code);
                Some(g.procs[idx].ppid)
            }
            None => None,
        }
    };
    if let Some(p) = wake_parent {
        scheduler::wake(p);
    }
}

/// Collect a finished child of `parent`: the child `want`, or any child (`None`).
/// Returns (pid, wait status). With `nohang` and no finished child: Ok(None). Blocks otherwise.
/// Err(NO_CHILD) when `parent` has no such child.
pub fn wait(parent: u32, want: Option<u32>, nohang: bool) -> Result<Option<(u32, i64)>, i64> {
    loop {
        let mut g = TABLE.lock();
        let mut any = false;
        let mut found = None;
        for (i, p) in g.procs.iter().enumerate() {
            if p.ppid != parent || want.map_or(false, |w| w != p.pid) {
                continue;
            }
            any = true;
            if let St::Zombie(c) = p.st {
                found = Some((i, c));
                break;
            }
        }
        if let Some((i, c)) = found {
            let p = g.procs.swap_remove(i);
            return Ok(Some((p.pid, encode_status(c))));
        }
        if !any {
            return Err(err::NO_CHILD);
        }
        if nohang {
            return Ok(None);
        }
        let deadline = crate::arch::x86_64::idt::timer_ticks() + PARK_TICKS;
        let (lock, flags) = g.unlock_keep_irq_off();
        scheduler::park(deadline);
        drop(lock.relock_with(flags));
    }
}

/// Capabilities a child may get without the parent being privileged.
const INHERITABLE: [Capability; 6] = [
    Capability::Serial,
    Capability::FsRead,
    Capability::FsWrite,
    Capability::Framebuf,
    Capability::Net,
    Capability::Spawn,
];

/// Capability numbers in the `caps` mask of a spawn request (bit n).
const CAP_BITS: [Capability; 8] = [
    Capability::Serial,
    Capability::FsRead,
    Capability::FsWrite,
    Capability::Framebuf,
    Capability::Net,
    Capability::Spawn,
    Capability::Device,
    Capability::System,
];

/// Capabilities for a child. `mask` 0: the parent's own, minus Device and System. Otherwise
/// the capabilities named in `mask` that the parent holds (System holds everything).
pub fn child_caps(mask: u64) -> Vec<Capability> {
    let parent_system = scheduler::has_capability(Capability::System);
    let held = |c: Capability| parent_system || scheduler::has_capability(c);
    let mut out = Vec::new();
    if mask == 0 {
        for c in INHERITABLE {
            if scheduler::has_capability(c) {
                out.push(c);
            }
        }
    } else {
        for (i, c) in CAP_BITS.iter().enumerate() {
            if mask & (1 << i) != 0 && held(*c) {
                out.push(*c);
            }
        }
    }
    if !out.contains(&Capability::Serial) {
        out.push(Capability::Serial);
    }
    out
}

/// What the caller of `spawn` asks for.
pub struct SpawnSpec {
    pub path: String,
    pub argv: Vec<String>,
    pub envp: Vec<String>,
    /// (descriptor in the child, descriptor in the parent). The child has these and nothing else.
    pub fd_map: Vec<(usize, usize)>,
    /// Also pass every descriptor of the parent without close-on-exec that is not named in
    /// `fd_map`, under the same number.
    pub inherit: bool,
    pub caps: Vec<Capability>,
    pub service_user: Option<crate::core::rights::User>,
    /// An optional absolute child directory; never changes the caller's process state.
    pub child_cwd: Option<String>,
}

/// Canonical VFS directory path, without granting access to its contents.
/// The metadata check has the same visibility as stat. The ordinary checks
/// for rights to read, write and execute still apply to every resolved path.
pub fn directory_path(path: &str) -> Result<Option<Arc<str>>, i64> {
    if !path.starts_with('/') || path.len() > 255 || path.as_bytes().contains(&0) {
        return Err(err::INVALID);
    }
    let path = crate::core::rights::clean(path);
    if path == "/" { return Ok(None); }
    match crate::fs::stat(&path) {
        Some(entry) if entry.node_type == crate::fs::NodeType::Directory => Ok(Some(Arc::from(path))),
        Some(_) => Err(crate::core::syscall::SyscallError::WrongType as i64),
        None => Err(err::NOT_FOUND),
    }
}

/// Start a program as a child of the calling task. Returns the pid.
pub fn spawn(spec: SpawnSpec) -> Result<u32, i64> {
    if !has_room() {
        return Err(err::TABLE_FULL);
    }
    // A service launch must pick the service account's home, not an arbitrary override.
    // Validate the explicit directory in the kernel even if libc already checked it.
    let cwd = match (spec.service_user.as_ref(), spec.child_cwd.as_deref()) {
        (Some(_), Some(_)) => return Err(err::INVALID),
        (Some(user), None) => directory_path(&alloc::format!("/home/{}", user.name)).ok().flatten(),
        (None, Some(path)) => directory_path(path)?,
        (None, None) => scheduler::current_cwd(),
    };
    let image = crate::fs::read_file(&spec.path).ok_or(err::NOT_FOUND)?;
    if !image.starts_with(b"\x7FELF") {
        return Err(err::INVALID);
    }

    // The child's descriptors: the named ones from the caller's table (new references to the
    // same open-file objects), plus the inheritable rest if asked for.
    let mut pairs: Vec<(usize, Arc<Ofd>)> = Vec::new();
    let mut bad = false;
    scheduler::with_current_fds(|t| {
        if spec.inherit {
            pairs = t.inheritable();
        }
        for &(cfd, pfd) in &spec.fd_map {
            match t.get(pfd) {
                Some(o) => {
                    pairs.retain(|(n, _)| *n != cfd);
                    pairs.push((cfd, o));
                }
                None => bad = true,
            }
        }
    });
    if bad {
        return Err(err::BAD_FD); // `pairs` drops here, outside the lock
    }
    let fds = FdTable::from_pairs(pairs);

    let name = spec.path.rsplit('/').next().unwrap_or("program");
    let argv: Vec<&str> = spec.argv.iter().map(|s| s.as_str()).collect();
    let envp: Vec<&str> = spec.envp.iter().map(|s| s.as_str()).collect();
    let me = scheduler::current_process_id();
    let cwd_path = cwd.as_deref().unwrap_or("/");
    let rights = match spec.service_user {
        Some(user) => crate::core::rights::for_service(&spec.path, &argv, &envp, cwd_path, user),
        None => crate::core::rights::for_program(&spec.path, &argv, &envp, cwd_path),
    };
    elf::spawn_ex(SpawnOpts {
        name,
        image: &image,
        args: &argv,
        envp: &envp,
        caps: spec.caps,
        rights,
        handles: &[],
        fds: Some(fds),
        ppid: Some(me),
        cwd,
    })
    .map_err(|e| match e {
        elf::ElfError::OutOfMemory | elf::ElfError::SpawnFailed => err::NO_MEMORY,
        _ => err::INVALID,
    })
}
