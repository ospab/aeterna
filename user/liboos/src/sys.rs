// SPDX-License-Identifier: AGPL-3.0-only
//! Raw system calls. ABI: number in RAX, arguments in RDI, RSI, RDX, R10, R8;
//! result in RAX (negative = error). SYSCALL clobbers RCX and R11.

/// System call numbers. Must match `core/syscall/mod.rs` in the kernel.
pub mod nr {
    pub const EXIT: u64 = 0;
    pub const WRITE: u64 = 1;
    pub const READ: u64 = 2;
    pub const OPEN: u64 = 3;
    pub const CLOSE: u64 = 4;
    pub const SEEK: u64 = 5;
    pub const MKDIR: u64 = 6;
    pub const REMOVE: u64 = 7;
    pub const RENAME: u64 = 8;
    pub const STAT: u64 = 9;
    pub const YIELD: u64 = 20;
    pub const SLEEP: u64 = 21;
    pub const GETPID: u64 = 22;
    pub const WAITPID: u64 = 32;
    pub const MMAP: u64 = 40;
    pub const MUNMAP: u64 = 41;
    pub const UPTIME: u64 = 51;
    pub const HANDLE_CLOSE: u64 = 200;
    pub const HANDLE_DUP: u64 = 201;
    pub const HANDLE_INFO: u64 = 202;
    pub const CHANNEL_CREATE: u64 = 210;
    pub const IPC_CALL: u64 = 211;
    pub const IPC_SEND: u64 = 212;
    pub const IPC_RECV: u64 = 213;
    pub const IPC_REPLY: u64 = 214;
    pub const NOTIFY_CREATE: u64 = 220;
    pub const NOTIFY_SIGNAL: u64 = 221;
    pub const NOTIFY_WAIT: u64 = 222;
    pub const PROCESS_SELF: u64 = 230;
    pub const THREAD_SELF: u64 = 231;
    pub const PROCESS_WAIT: u64 = 232;
    pub const PROCESS_KILL: u64 = 233;
    pub const MEM_CREATE: u64 = 240;
    pub const MEM_MAP: u64 = 241;
    pub const MEM_UNMAP: u64 = 242;
    pub const MEM_CREATE_CONTIG: u64 = 243;
    pub const MEM_PHYS: u64 = 244;
    pub const MEM_SIZE: u64 = 245;
    pub const MEM_MAP_RANGE: u64 = 246;
    pub const MEM_FD_EXPORT: u64 = 247;
    pub const MEM_FD_MAP: u64 = 248;
    pub const IRQ_BIND: u64 = 250;
    pub const IRQ_ACK: u64 = 251;
    pub const IOPORT_ENABLE: u64 = 252;
    pub const IOPORT_DISABLE: u64 = 253;
    pub const SCREEN_ACQUIRE: u64 = 260;
    pub const SCREEN_RELEASE: u64 = 261;
    pub const SCREEN_FLUSH: u64 = 262;
    pub const SCREEN_FLUSH_RECT: u64 = 266;
    pub const SCREEN_WAIT_VBLANK: u64 = 310;
    pub const KBD_MODE: u64 = 263;
    pub const KBD_EVENT: u64 = 264;
    pub const MOUSE_POLL: u64 = 265;
    pub const CLOCK_NS: u64 = 270;
    pub const AUDIO_OPEN: u64 = 271;
    pub const AUDIO_WRITE: u64 = 272;
    pub const AUDIO_QUEUED: u64 = 273;
    pub const AUDIO_CLOSE: u64 = 274;
    pub const AUDIO_VOLUME: u64 = 275;
    pub const HTTP: u64 = 280;
    pub const FS_READDIR: u64 = 297;
    pub const PROC_SIGNAL: u64 = 300;
    pub const SUPERPROGRAM: u64 = 301;
    pub const SOCK_OPEN: u64 = 340;
    pub const SOCK_BIND: u64 = 341;
    pub const SOCK_CONNECT: u64 = 342;
    pub const SOCK_LISTEN: u64 = 343;
    pub const SOCK_ACCEPT: u64 = 344;
    pub const SOCK_SEND: u64 = 345;
    pub const SOCK_SENDTO: u64 = 346;
    pub const SOCK_RECV: u64 = 347;
    pub const SOCK_RECVFROM: u64 = 348;
    pub const SOCK_CLOSE: u64 = 349;
    pub const SOCK_POLL: u64 = 350;
    pub const SOCK_INFO: u64 = 351;
    pub const CLOCK_UNIX: u64 = 352;
    pub const GETRANDOM: u64 = 353;
    pub const NET_RESOLVE: u64 = 354;
    pub const FUTEX_WAIT: u64 = 382;
    pub const FUTEX_WAKE: u64 = 383;
    pub const PIPE: u64 = 400;
    pub const DUP: u64 = 401;
    pub const DUP3: u64 = 402;
    pub const FCNTL: u64 = 403;
    pub const SPAWN: u64 = 404;
    pub const WAIT: u64 = 405;
    pub const GETPPID: u64 = 406;
    pub const WORKING_DIR: u64 = 423;
    pub const TTY_CREATE: u64 = 407;
    pub const TTY_CTL: u64 = 408;
    pub const KCMD: u64 = 409;
    pub const RIGHTS: u64 = 410;
    pub const ACCOUNT: u64 = 411;
}

/// Send `signal` (9 kill, 15 terminate, 19 stop, 18 continue) to the ring-3 process `pid`.
/// Returns 0, or a negative value: -2 no capability, -1 protected or unknown pid.
pub fn proc_signal(pid: u32, signal: u32) -> i64 {
    // SAFETY: plain value arguments, no pointers.
    unsafe { syscall2(nr::PROC_SIGNAL, pid as u64, signal as u64) }
}

/// Kernel error codes (negated in RAX).
pub mod err {
    pub const INVALID_SYSCALL: i64 = -1;
    pub const PERMISSION_DENIED: i64 = -2;
    pub const INVALID_ARGUMENT: i64 = -3;
    pub const NOT_FOUND: i64 = -4;
    pub const BUSY: i64 = -5;
    pub const OUT_OF_MEMORY: i64 = -6;
    pub const NOT_SUPPORTED: i64 = -7;
    pub const IO_ERROR: i64 = -8;
    pub const BAD_ADDRESS: i64 = -10;
    pub const BAD_HANDLE: i64 = -11;
    pub const WRONG_TYPE: i64 = -12;
    pub const PEER_CLOSED: i64 = -13;
    pub const TABLE_FULL: i64 = -14;
    pub const TIMEOUT: i64 = -15;
    /// Non-blocking read or write on an empty or full pipe.
    pub const WOULD_BLOCK: i64 = -16;
    /// `wait`: no such child.
    pub const NO_CHILD: i64 = -17;
}

#[inline(always)]
pub unsafe fn syscall0(n: u64) -> i64 {
    let r: i64;
    core::arch::asm!("syscall", inlateout("rax") n as i64 => r,
        out("rcx") _, out("r11") _, options(nostack));
    r
}

#[inline(always)]
pub unsafe fn syscall1(n: u64, a1: u64) -> i64 {
    let r: i64;
    core::arch::asm!("syscall", inlateout("rax") n as i64 => r, in("rdi") a1,
        out("rcx") _, out("r11") _, options(nostack));
    r
}

#[inline(always)]
pub unsafe fn syscall2(n: u64, a1: u64, a2: u64) -> i64 {
    let r: i64;
    core::arch::asm!("syscall", inlateout("rax") n as i64 => r, in("rdi") a1, in("rsi") a2,
        out("rcx") _, out("r11") _, options(nostack));
    r
}

#[inline(always)]
pub unsafe fn syscall3(n: u64, a1: u64, a2: u64, a3: u64) -> i64 {
    let r: i64;
    core::arch::asm!("syscall", inlateout("rax") n as i64 => r, in("rdi") a1, in("rsi") a2,
        in("rdx") a3, out("rcx") _, out("r11") _, options(nostack));
    r
}

#[inline(always)]
pub unsafe fn syscall4(n: u64, a1: u64, a2: u64, a3: u64, a4: u64) -> i64 {
    let r: i64;
    core::arch::asm!("syscall", inlateout("rax") n as i64 => r, in("rdi") a1, in("rsi") a2,
        in("rdx") a3, in("r10") a4, out("rcx") _, out("r11") _, options(nostack));
    r
}

#[inline(always)]
pub unsafe fn syscall5(n: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
    let r: i64;
    core::arch::asm!("syscall", inlateout("rax") n as i64 => r, in("rdi") a1, in("rsi") a2,
        in("rdx") a3, in("r10") a4, in("r8") a5, out("rcx") _, out("r11") _, options(nostack));
    r
}
