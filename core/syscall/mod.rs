/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab

Syscall interface for AETERNA microkernel (Phase 3).
Provides a real dispatch table with VFS-backed sys_open/read/write/close.

Syscall ABI (x86_64):
  RAX = syscall number
  RDI = arg1,  RSI = arg2,  RDX = arg3,  R10 = arg4,  R8 = arg5
  Return value in RAX.

LSTAR MSR setup is done in init_syscall_msr() — configures the SYSCALL
instruction to jump to our handler entry point.
*/

extern crate alloc;

use crate::core::rights;

pub mod account;
pub mod audio;
pub mod kcmd;
pub mod drv;
pub mod files;
pub mod libc;
pub mod net;
pub mod objects;
pub mod http;
pub mod process;
pub(crate) mod record_locks;
pub mod screen;
pub mod sockfd;

/// Syscall numbers for AETERNA microkernel
/// Follows microkernel philosophy: minimal set, everything else via IPC
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u64)]
pub enum SyscallNumber {
    /// Exit current process
    Exit = 0,
    /// Write to a file descriptor (fd, buf_ptr, len) -> bytes_written
    Write = 1,
    /// Read from a file descriptor (fd, buf_ptr, len) -> bytes_read
    Read = 2,
    /// Open a resource by path -> fd
    Open = 3,
    /// Close a file descriptor
    Close = 4,
    Seek = 5,
    /// Create a directory (path_ptr, path_len)
    Mkdir = 6,
    /// Remove a file or empty directory (path_ptr, path_len)
    Remove = 7,
    /// Rename/move a path (from_ptr, from_len, to_ptr, to_len)
    Rename = 8,
    /// Stat a path (path_ptr, path_len, stat_buf)
    Stat = 9,
    /// Send IPC message (target_pid, msg_ptr, msg_len)
    IpcSend = 10,
    /// Receive IPC message (buf_ptr, buf_len) -> (sender_pid, msg_len)
    IpcRecv = 11,
    /// Create IPC channel -> channel_id
    IpcCreate = 12,
    /// Yield CPU time to scheduler
    Yield = 20,
    /// Sleep for N milliseconds
    Sleep = 21,
    /// Get current process ID
    GetPid = 22,
    /// Spawn a new process/task (name_ptr, name_len, priority)
    Spawn = 23,
    /// Enable/disable preemption for current task (1=disabled, 0=enabled)
    PreemptControl = 24,
    /// Fork current process -> child_pid
    Fork = 30,
    /// Execute a new program (path_ptr, argv_ptr)
    Exec = 31,
    /// Wait for child process
    WaitPid = 32,
    /// Map memory pages (addr_hint, size, flags) -> mapped_addr
    Mmap = 40,
    /// Unmap memory pages (addr, size)
    Munmap = 41,
    /// Get system information (info_type, buf_ptr, buf_len)
    SysInfo = 50,
    /// Get uptime in milliseconds
    Uptime = 51,
    /// Get task list metadata
    GetTasks = 52,
    /// Delegate a capability to another process (target_pid, cap_id)
    CapDelegate = 70,
    /// Bind process to a specific Memory Execution Domain (med_id)
    MedAssign = 80,

    /// Detach kernel driver from a device (dev_id: 0=RTL8139)
    DevDetach = 110,

    /// Kernel objects, IPC, memory regions, interrupts, I/O ports: 200..=253,
    /// see docs/en/syscall-abi.md (dispatched from DISPATCH_TABLE).
    HandleClose = 200,

    /// The kernel's HTTP client (core/syscall/http.rs)
    Http = 280,
}

/// Syscall result codes
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i64)]
pub enum SyscallError {
    /// Success (not an error)
    Success = 0,
    /// Invalid syscall number
    InvalidSyscall = -1,
    /// Permission denied (capability check failed)
    PermissionDenied = -2,
    /// Invalid argument
    InvalidArgument = -3,
    /// Resource not found
    NotFound = -4,
    /// Resource busy
    Busy = -5,
    /// Out of memory
    OutOfMemory = -6,
    /// Operation not supported
    NotSupported = -7,
    /// I/O error
    IoError = -8,
    /// Process not found
    NoSuchProcess = -9,
    /// A pointer argument is outside user space or not mapped
    BadAddress = -10,
    /// Handle value is not in the caller's table (never issued, closed, or stale)
    BadHandle = -11,
    /// Handle refers to an object of the wrong type for this call
    WrongType = -12,
    /// The other side of the IPC is gone (channel closed, reply handle dropped)
    PeerClosed = -13,
    /// Handle table full
    TableFull = -14,
    /// Timed out
    Timeout = -15,
    /// A non-blocking call could not proceed (empty or full pipe)
    WouldBlock = -16,
    /// The caller has no child (or no such child) to wait for
    NoChild = -17,
}

impl From<crate::mm::usercopy::UserCopyError> for SyscallError {
    fn from(e: crate::mm::usercopy::UserCopyError) -> Self {
        match e {
            crate::mm::usercopy::UserCopyError::TooLarge => SyscallError::InvalidArgument,
            _ => SyscallError::BadAddress,
        }
    }
}

/// Largest buffer a single read/write syscall moves (bigger requests are clamped).
const MAX_IO_CHUNK: usize = 64 * 1024;
/// Longest path or name accepted from user space.
const MAX_PATH: usize = 4096;

/// Syscall arguments passed in registers
#[derive(Debug, Clone, Copy)]
pub struct SyscallArgs {
    pub number: u64,     // RAX
    pub arg1: u64,       // RDI
    pub arg2: u64,       // RSI
    pub arg3: u64,       // RDX
    pub arg4: u64,       // R10
    pub arg5: u64,       // R8
}

/// Dispatch table entry type
type SyscallFn = fn(&SyscallArgs) -> i64;

/// Dispatch table: syscall number → handler function.
/// Entries are (number, handler). Searched linearly (small table).
static DISPATCH_TABLE: &[(u64, SyscallFn)] = &[
    (0,  |a| syscall_exit(a.arg1)),
    (1,  |a| syscall_write(a.arg1, a.arg2, a.arg3)),
    (2,  |a| syscall_read(a.arg1, a.arg2, a.arg3)),
    (3,  |a| syscall_open(a.arg1, a.arg2, a.arg3)),
    (4,  |a| syscall_close(a.arg1)),
    (5,  |a| syscall_seek(a.arg1, a.arg2, a.arg3)),
    (6,  |a| syscall_mkdir(a.arg1, a.arg2)),
    (7,  |a| syscall_remove(a.arg1, a.arg2)),
    (8,  |a| syscall_rename(a.arg1, a.arg2, a.arg3, a.arg4)),
    (9,  |a| syscall_stat(a.arg1, a.arg2, a.arg3)),
    (20, |_| syscall_yield()),
    (21, |a| screen::sleep_ms(a.arg1)),
    (22, |_| syscall_getpid()),
    (23, |a| syscall_spawn(a.arg1, a.arg2, a.arg3)),
    (24, |a| syscall_preempt_control(a.arg1)),
    (32, |a| syscall_waitpid(a.arg1)),
    // SyscallNumber::Mmap = 40: map size bytes, flags bit0 = HUGE_PAGE
    (40, |a| syscall_mmap(a.arg1, a.arg2, a.arg3)),
    // SyscallNumber::Munmap = 41: unmap mapped region
    (41, |a| syscall_munmap(a.arg1, a.arg2)),
    (50, |a| syscall_sysinfo(a.arg1, a.arg2, a.arg3)),
    (51, |_| syscall_uptime()),
    (52, |_| syscall_get_tasks()),
    // 60/61/62 (raw port I/O, irq_wait), 100 (vfs_register), 120-122 (SMR with raw
    // physical addresses) and 130 (dma_alloc returning a physical address) are gone:
    // ring 3 gets hardware and shared memory only through handles (240-253 below).
    (70, |a| syscall_cap_delegate(a.arg1, a.arg2)),
    (80, |a| syscall_med_assign(a.arg1)),
    (110, |a| syscall_dev_detach(a.arg1)),
    // Screen, raw keyboard, clock (docs/en/syscall-abi.md)
    (260, |a| screen::screen_acquire(a.arg1)),
    (261, |_| screen::screen_release()),
    (262, |_| screen::screen_flush()),
    (263, |a| screen::kbd_mode(a.arg1)),
    (264, |_| screen::kbd_event()),
    (265, |a| screen::mouse_poll(a.arg1)),
    (266, |a| screen::screen_flush_rect(a.arg1, a.arg2)),
    (270, |_| screen::clock_ns()),
    (310, |_| screen::screen_wait_vblank()),
    // Sound streams (docs/en/syscall-abi.md, "Audio")
    (271, |a| audio::audio_open(a.arg1, a.arg2)),
    (272, |a| audio::audio_write(a.arg1, a.arg2, a.arg3)),
    (273, |a| audio::audio_queued(a.arg1)),
    (274, |a| audio::audio_close(a.arg1)),
    (275, |a| audio::audio_volume(a.arg1, a.arg2)),
    // The kernel's HTTP client
    (280, |a| http::http(a.arg1, a.arg2)),
    // UDP and TCP sockets for ring 3 (docs/en/syscall-abi.md, "Sockets")
    (340, |a| net::sock_open(a.arg1)),
    (341, |a| net::sock_bind(net::plain(a.arg1), a.arg2, a.arg3)),
    (342, |a| net::sock_connect(net::plain(a.arg1), a.arg2, a.arg3)),
    (343, |a| net::sock_listen(net::plain(a.arg1))),
    (344, |a| net::sock_accept(net::plain(a.arg1), a.arg2, a.arg3)),
    (345, |a| net::sock_send(net::plain(a.arg1), a.arg2, a.arg3, a.arg4)),
    (346, |a| net::sock_sendto(net::plain(a.arg1), a.arg2, a.arg3, a.arg4, a.arg5)),
    (347, |a| net::sock_recv(net::plain(a.arg1), a.arg2, a.arg3, a.arg4)),
    (348, |a| net::sock_recvfrom(net::plain(a.arg1), a.arg2, a.arg3, a.arg4, a.arg5)),
    (349, |a| net::sock_close(net::plain(a.arg1))),
    (350, |a| net::sock_poll(a.arg1, a.arg2, a.arg3)),
    (351, |a| net::sock_info(net::plain(a.arg1), a.arg2)),
    (352, |_| net::clock_unix()),
    (353, |a| net::getrandom(a.arg1, a.arg2)),
    (354, |a| net::net_resolve(a.arg1, a.arg2, a.arg3)),
    // Kernel objects and handles (docs/en/syscall-abi.md)
    (200, |a| objects::handle_close(a.arg1)),
    (201, |a| objects::handle_dup(a.arg1, a.arg2)),
    (202, |a| objects::handle_info(a.arg1)),
    (210, |_| objects::channel_create()),
    (211, |a| objects::ipc_call(a.arg1, a.arg2, a.arg3)),
    (212, |a| objects::ipc_send(a.arg1, a.arg2)),
    (213, |a| objects::ipc_recv(a.arg1, a.arg2, a.arg3)),
    (214, |a| objects::ipc_reply(a.arg1, a.arg2)),
    (220, |_| objects::notify_create()),
    (221, |a| objects::notify_signal(a.arg1, a.arg2)),
    (222, |a| objects::notify_wait(a.arg1, a.arg2)),
    // Hidden kernel self-tests, called by the testbox package (360).
    (360, |a| crate::userspace::ivs::selftest(a.arg1, a.arg2)),
    (230, |_| objects::process_self()),
    (231, |_| objects::thread_self()),
    (232, |a| objects::process_wait(a.arg1, a.arg2, a.arg3)),
    (233, |a| objects::process_kill(a.arg1)),
    (240, |a| objects::mem_create(a.arg1)),
    (241, |a| objects::mem_map(a.arg1, a.arg2, a.arg3)),
    (242, |a| objects::mem_unmap(a.arg1)),
    (243, |a| objects::mem_create_contig(a.arg1, a.arg2, a.arg3)),
    (244, |a| objects::mem_phys(a.arg1)),
    (245, |a| objects::mem_size(a.arg1)),
    (246, |a| objects::mem_map_range(a.arg1, a.arg2, a.arg3, a.arg4)),
    (247, |a| objects::mem_fd_export(a.arg1, a.arg2)),
    (248, |a| objects::mem_fd_map(a.arg1, a.arg2, a.arg3, a.arg4)),
    (249, |a| objects::mem_fd_map_posix(a.arg1, a.arg2, a.arg3, a.arg4)),
    (250, |a| objects::irq_bind(a.arg1, a.arg2, a.arg3)),
    (251, |a| objects::irq_ack(a.arg1)),
    (252, |a| objects::ioport_enable(a.arg1)),
    (253, |a| objects::ioport_disable(a.arg1)),
    (254, |a| objects::irq_alloc_msi(a.arg1, a.arg2, a.arg3)),
    // Drivers in ring 3 (docs/en/syscall-abi.md)
    (290, |a| drv::pci_enum(a.arg1, a.arg2, a.arg3)),
    (291, |a| drv::pci_claim(a.arg1, a.arg2, a.arg3)),
    (292, |a| drv::pci_open(a.arg1, a.arg2, a.arg3)),
    (293, |a| drv::pci_cfg_read(a.arg1, a.arg2, a.arg3)),
    (294, |a| drv::pci_cfg_write(a.arg1, a.arg2, a.arg3, a.arg4)),
    (295, |a| drv::pci_info(a.arg1, a.arg2)),
    (296, |a| drv::proc_spawn(a.arg1)),
    (297, |a| drv::fs_readdir(a.arg1, a.arg2, a.arg3, a.arg4)),
    (298, |a| drv::klog_write(a.arg1, a.arg2, a.arg3)),
    (299, |a| drv::netdrv_ctl(a.arg1, a.arg2, a.arg3, a.arg4)),
    // System monitor (docs/en/sysmon.md)
    (300, |a| proc_signal(a.arg1, a.arg2)),
    (301, |a| screen::superprogram(a.arg1)),
    // Pipes, descriptors, processes (docs/en/syscall-abi.md, "Processes and descriptors")
    (400, |a| process::pipe(a.arg1, a.arg2)),
    (401, |a| process::dup(a.arg1)),
    (402, |a| process::dup3(a.arg1, a.arg2, a.arg3)),
    (403, |a| process::fcntl(a.arg1, a.arg2, a.arg3)),
    (404, |a| process::spawn(a.arg1, a.arg2, a.arg3)),
    (405, |a| process::wait(a.arg1, a.arg2, a.arg3)),
    (406, |_| process::getppid()),
    (423, |a| process::working_directory(a.arg1, a.arg2, a.arg3)),
    (424, |a| process::event_counter(a.arg1, a.arg2)),
    // Terminals for the ring-3 console server, and the kernel command bridge
    (407, |a| crate::core::tty::tty_create(a.arg1)),
    (408, |a| crate::core::tty::tty_ctl(a.arg1, a.arg2, a.arg3, a.arg4)),
    (422, |a| crate::core::tty::pty_create(a.arg1)),
    (409, |a| kcmd::kcmd(a.arg1, a.arg2)),
    (410, |a| rights_ctl(a.arg1, a.arg2, a.arg3, a.arg4)),
    (411, |a| account::account(a.arg1, a.arg2, a.arg3, a.arg4, a.arg5)),
    // Sockets as descriptors, waiting for descriptors (docs/en/syscall-abi.md)
    (412, |a| sockfd::socket(a.arg1, a.arg2)),
    (413, |a| sockfd::ctl(a.arg1, a.arg2, a.arg3, a.arg4)),
    (414, |a| sockfd::send(a.arg1, a.arg2, a.arg3, a.arg4, a.arg5)),
    (415, |a| sockfd::recv(a.arg1, a.arg2, a.arg3, a.arg4, a.arg5)),
    (416, |a| sockfd::poll(a.arg1, a.arg2, a.arg3)),
    (420, |a| sockfd::pair(a.arg1, a.arg2)),
    // Size and times of files
    (417, |a| files::truncate(a.arg1, a.arg2, a.arg3)),
    (418, |a| files::info(a.arg1, a.arg2, a.arg3)),
    (419, |a| files::set_times(a.arg1, a.arg2, a.arg3, a.arg4)),
    (421, |a| files::sync(a.arg1, a.arg2)),
    // C library support (docs/en/dev/c-programs.md)
    (380, |a| libc::set_fs_base(a.arg1)),
    (381, |_| libc::clock_real_ns()),
    (382, |a| libc::futex_wait(a.arg1, a.arg2, a.arg3)),
    (383, |a| libc::futex_wake(a.arg1, a.arg2)),
    (384, |a| libc::thread_create(a.arg1, a.arg2, a.arg3, a.arg4)),
    (385, |a| libc::thread_exit(a.arg1)),
    (386, |a| libc::thread_join(a.arg1, a.arg2)),
];

/// 300: proc_signal(pid, signal) -> 0, or -2 without Framebuf/System capability,
/// -1 for a kernel thread, pid 0/1 or an unknown pid. Same effect as the shell's `kill`.
fn proc_signal(pid: u64, signal: u64) -> i64 {
    use crate::core::scheduler::{self, Capability};
    if !scheduler::has_capability(Capability::Framebuf) && !scheduler::has_capability(Capability::System) {
        return -2;
    }
    if pid > u32::MAX as u64 || signal > 64 {
        return -1;
    }
    if !rights::processes(pid as u32) {
        return -2;
    }
    scheduler::signal_user_pid(pid as u32, signal as u32)
}

/// 410: rights(op, a, b, c). Questions of programs to the user (core/rights.rs). Only for a
/// program with the rights of the session: a shell, the desktop.
/// op 0: take a question; `a` is a buffer of `b` bytes for "program\nwhat it wants to do", and
///       for a change of the system a third line: `password <user of the session>` or `confirm`.
///       `c` 1: only of programs the caller started (a shell), 0: what no shell has taken (the
///       desktop), 2: only the system dialog (the console server). A change of the system goes
///       only to the owner of the screen. Returns the number of the question, 0 if there is none.
/// op 1: answer question `a`: `b` 0 = no, 1 = this time, 2 = always. A change of the system takes
///       a yes only on the live system.
/// op 2: 1 if question `a` still waits, else 0.
/// op 3: approve the change of the system of question `a`: `b` points to "name\0password", `c`
///       bytes. PermissionDenied: wrong name or password, the question stays open.
fn rights_ctl(op: u64, a: u64, b: u64, c: u64) -> i64 {
    if !rights::full() {
        return SyscallError::PermissionDenied as i64;
    }
    match op {
        0 => {
            if !crate::mm::usercopy::range_ok(a, b as usize) { return SyscallError::BadAddress as i64; }
            let taker = match c { 1 => rights::Taker::Shell, 2 => rights::Taker::Console, _ => rights::Taker::Desktop };
            let Some(q) = rights::take_question(taker) else { return 0 };
            let kind = match &q.system {
                Some(rights::Approval::Password(u)) => alloc::format!("\npassword {}", u),
                Some(rights::Approval::Confirm) => alloc::string::String::from("\nconfirm"),
                None => alloc::string::String::new(),
            };
            let text = alloc::format!("{}\n{}{}\0", q.prog, q.what, kind);
            if text.len() > b as usize {
                rights::answer(q.id, rights::Answer::No);
                return SyscallError::InvalidArgument as i64;
            }
            match crate::mm::usercopy::copy_to_user(a, text.as_bytes()) {
                Ok(()) => q.id as i64,
                Err(e) => {
                    rights::answer(q.id, rights::Answer::No);
                    SyscallError::from(e) as i64
                }
            }
        }
        1 => {
            let answer = match b { 2 => rights::Answer::Always, 1 => rights::Answer::Once, _ => rights::Answer::No };
            if rights::answer(a as u32, answer) { 0 } else { SyscallError::NotFound as i64 }
        }
        2 => rights::question_open(a as u32) as i64,
        3 => {
            let req = match crate::mm::usercopy::read_user_bytes(b, c as usize, 256) {
                Ok(r) => r,
                Err(e) => return SyscallError::from(e) as i64,
            };
            let Ok(text) = core::str::from_utf8(&req) else { return SyscallError::InvalidArgument as i64 };
            let Some((name, password)) = text.split_once('\0') else { return SyscallError::InvalidArgument as i64 };
            match rights::answer_system(a as u32, name, password) {
                Ok(()) => 0,
                Err(_) => SyscallError::PermissionDenied as i64,
            }
        }
        _ => SyscallError::InvalidArgument as i64,
    }
}

/// Dispatch a syscall by looking up the number in the dispatch table
pub fn dispatch(args: &SyscallArgs) -> i64 {
    for &(num, handler) in DISPATCH_TABLE {
        if num == args.number {
            return handler(args);
        }
    }
    SyscallError::InvalidSyscall as i64
}

// ─── SYSCALL MSR setup ──────────────────────────────────────────────────────

/// IA32_EFER MSR — Extended Feature Enable Register
const MSR_EFER: u32 = 0xC0000080;
/// IA32_STAR MSR — Segment selectors for SYSCALL/SYSRET
const MSR_STAR: u32 = 0xC0000081;
/// IA32_LSTAR MSR — Target RIP for SYSCALL instruction
const MSR_LSTAR: u32 = 0xC0000082;
/// IA32_FMASK MSR — RFLAGS mask during SYSCALL
const MSR_FMASK: u32 = 0xC0000084;
// The syscall entry reads gs:[0] (kernel stack) and gs:[8] (user RSP scratch) of the per-CPU
// block (arch/x86_64/percpu.rs); GS.base is set per CPU there.

static mut SYSCALL_STACK: [u8; 16384] = [0; 16384];

/// Read a Model-Specific Register
unsafe fn rdmsr(msr: u32) -> u64 {
    let lo: u32;
    let hi: u32;
    core::arch::asm!(
        "rdmsr",
        in("ecx") msr,
        out("eax") lo, out("edx") hi,
        options(nomem, nostack)
    );
    (hi as u64) << 32 | lo as u64
}

/// Write a Model-Specific Register
unsafe fn wrmsr(msr: u32, value: u64) {
    let lo = value as u32;
    let hi = (value >> 32) as u32;
    core::arch::asm!(
        "wrmsr",
        in("ecx") msr,
        in("eax") lo, in("edx") hi,
        options(nomem, nostack)
    );
}

/// Initialize SYSCALL/SYSRET MSR registers.
/// After this, executing the SYSCALL instruction in ring 3 will jump
/// to syscall_entry_stub.
///
/// Note: we set up the MSRs even though we don't have ring-3 yet,
/// so the infrastructure is ready when userspace arrives.
pub fn init_syscall_msr() {
    program_syscall_msrs();
    // Boot CPU: until the first ring-3 task is switched in, SYSCALL uses this stack.
    crate::arch::x86_64::percpu::this().kernel_stack.store(
        unsafe { (core::ptr::addr_of!(SYSCALL_STACK) as u64) + 16384 },
        core::sync::atomic::Ordering::Relaxed,
    );
    crate::arch::x86_64::serial::write_str("[SYSCALL] MSR configured (LSTAR, STAR, FMASK, KERN_GS)\r\n");
}

/// SYSCALL/SYSRET MSRs of an application processor (its GS base is set by `percpu::init_cpu`).
pub fn init_syscall_msr_ap() {
    program_syscall_msrs();
}

/// Program EFER.SCE, STAR, LSTAR and FMASK on the executing CPU.
fn program_syscall_msrs() {
    unsafe {
        // 1. Enable SCE (System Call Extensions) bit in EFER
        let efer = rdmsr(MSR_EFER);
        wrmsr(MSR_EFER, efer | 1); // bit 0 = SCE

        // 2. STAR: set kernel/user selectors for SYSCALL/SYSRET.
        // SYSCALL loads CS from STAR[47:32], SS = CS + 8.
        // SYSRETQ loads CS from (STAR[63:48] + 16), SS = (STAR[63:48] + 8).
        // Therefore the upper half stores USER_CS - 16.
        let star = ((crate::arch::x86_64::gdt_simple::KERNEL_CS as u64) << 32)
            | (((crate::arch::x86_64::gdt_simple::USER_CS as u64) - 16) << 48);
        wrmsr(MSR_STAR, star);

        // 3. LSTAR: entry point for SYSCALL instruction
        // For now, point to our minimal handler
        wrmsr(MSR_LSTAR, syscall_entry_stub as *const () as u64);

        // 4. Clear live IF and DF on entry. SYSCALL saves the original RFLAGS in R11.
        wrmsr(MSR_FMASK, (1 << 9) | (1 << 10));

        // GS convention: while in the kernel, GS.base = this CPU's per-CPU block and
        // KERNEL_GS_BASE holds the user value. Every entry from ring 3 (SYSCALL and the
        // interrupt stubs) does swapgs, and every return to ring 3 swaps back
        // (set up by percpu::init_cpu).
    }
}

/// Minimal SYSCALL entry stub.
/// Transition from Ring 3 to Ring 0.
#[no_mangle]
#[unsafe(naked)]
pub unsafe extern "C" fn syscall_entry_stub() {
    core::arch::naked_asm!(
        "swapgs",               // Get kernel GS base (points to PerCpu)
        "mov gs:[8], rsp",      // Stash user RSP (IF is masked, nothing can intervene)
        "mov rsp, gs:[0]",      // Switch to this task's kernel stack
        "push qword ptr gs:[8]", // Keep user RSP on the task's own stack: the per-CPU slot
                                 // is reused by the next task that enters while we block.

        "push r11",             // Save R11 (User RFLAGS)
        "push rcx",             // Save RCX (User RIP)
        
        // Save scratch registers that might be clobbered by Rust
        "push rdi",
        "push rsi",
        "push rdx",
        "push r8",
        "push r9",
        "push r10",
        
        // Pass arguments to syscall_dispatch (RAX=num, RDI=arg1, RSI=arg2, RDX=arg3, R10=arg4, R8=arg5)
        // System V ABI for x86_64 call: RDI, RSI, RDX, RCX, R8, R9
        "mov r9, r8",           // arg5
        "mov r8, r10",          // arg4
        "mov rcx, rdx",         // arg3
        "mov rdx, rsi",         // arg2
        "mov rsi, rdi",         // arg1
        "mov rdi, rax",         // number
        "sub rsp, 8",           // 9 pushes above: realign to 16 bytes for the call
        "call syscall_dispatch",
        "add rsp, 8",
        "cli",                 // A blocking syscall may have enabled interrupts; the
                                // stack/GS switch below must not be interrupted.

        // Restore scratch registers
        "pop r10",
        "pop r9",
        "pop r8",
        "pop rdx",
        "pop rsi",
        "pop rdi",

        "pop rcx",              // Restore RCX (User RIP)
        "pop r11",              // Restore R11 (User RFLAGS)

        "pop rsp",              // Restore user RSP saved on entry
        "swapgs",               // Restore user GS base
        "sysretq"
    );
}

/// Point the SYSCALL entry at the kernel stack of the task being switched in.
pub fn set_kernel_stack(top: u64) {
    // Called from the scheduler with interrupts disabled: the executing CPU's block.
    crate::arch::x86_64::percpu::this().kernel_stack.store(top, core::sync::atomic::Ordering::Relaxed);
}

/// Does this syscall reach a subsystem that is only safe on the boot CPU? Those are the legacy
/// ones (VFS and file descriptors, console and serial, framebuffer, keyboard, audio, drivers,
/// PCI, IRQ routing, the network stack): they use global state that relies on running on one CPU
/// with the interrupt handlers (all routed to the boot CPU). Everything else is safe on any CPU:
/// process control, memory (mmap/munmap), time, kernel objects and IPC (handles, channels,
/// notifications, regions), which take SCHED / OBJ / PMM / VMM only.
fn needs_boot_cpu(num: u64) -> bool {
    !matches!(num,
        0 | 20 | 22 | 24 | 32 | 40 | 41 | 50 | 51 | 52 | 70 | 80 | 270 | 380..=383
        | 200..=245)
}

#[no_mangle]
extern "C" fn syscall_dispatch(num: u64, a1: u64, a2: u64, a3: u64, a4: u64, a5: u64) -> i64 {
    // A CPU that switched tasks releases the old one (see core/scheduler).
    crate::core::scheduler::syscall_entry_hook();
    // Legacy subsystems run on the boot CPU only: move the task there, for good.
    if needs_boot_cpu(num) && crate::arch::x86_64::percpu::online_count() > 1 {
        crate::core::scheduler::migrate_to_bsp();
    }
    let args = SyscallArgs {
        number: num,
        arg1:   a1,
        arg2:   a2,
        arg3:   a3,
        arg4:   a4,
        arg5:   a5,
    };
    dispatch(&args)
}

// ============================================================================
// Syscall implementations — real logic, not stubs
// ============================================================================

fn syscall_exit(code: u64) -> i64 {
    crate::arch::x86_64::serial::write_str("[SYSCALL] exit(");
    serial_dec(code);
    crate::arch::x86_64::serial::write_str(")\r\n");
    // exit(-1) must not look like "killed by the kernel" (EXIT_KILLED is -1) to wait().
    let code = if code as i64 == crate::core::scheduler::EXIT_KILLED { 255 } else { code };
    crate::core::scheduler::exit_current(code);

    // We arrived here via the SYSCALL instruction, so `syscall_entry_stub`
    // already executed `swapgs` (GS now points at the per-CPU kernel area).
    // Crucially, we will NOT return to the caller via `sysretq` — the process
    // is dead. Instead we re-enable interrupts and halt; the next timer IRQ
    // drives `on_timer_irq`, which sees this task as Dead and context-switches
    // (via iretq) into the next ready task, never returning here.
    //
    // GS stays on the kernel base: inside the kernel it always is. Whichever
    // interrupt switches us away swaps to the user base only if it returns to
    // ring 3, based on the frame of the task it resumes.
    unsafe {
        loop {
            core::arch::asm!("sti; hlt", options(nostack));
        }
    }
}

#[inline]
fn has_system_cap() -> bool {
    crate::core::scheduler::has_capability(crate::core::scheduler::Capability::System)
}

#[inline]
fn can_fs_read() -> bool {
    has_system_cap()
        || crate::core::scheduler::has_capability(crate::core::scheduler::Capability::FsRead)
}

#[inline]
fn can_fs_write() -> bool {
    has_system_cap()
        || crate::core::scheduler::has_capability(crate::core::scheduler::Capability::FsWrite)
}

#[inline]
fn can_serial_write() -> bool {
    has_system_cap()
        || crate::core::scheduler::has_capability(crate::core::scheduler::Capability::Serial)
}

/// sys_write(fd, buf_ptr, len) — write bytes to a file descriptor.
/// fd=1 → serial+framebuffer (stdout), fd=2 → serial (stderr).
/// fd≥3 → VFS file write.
/// Set by the console when it starts: from then on fd 1/2 of ring-3 programs also
/// reach the shell's output (before that, e.g. boot self-tests, serial only).
static CONSOLE_STDOUT: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

pub fn set_console_stdout(on: bool) {
    CONSOLE_STDOUT.store(on, core::sync::atomic::Ordering::Relaxed);
}

/// True while the kernel console (plum) owns the screen.
pub fn console_stdout() -> bool {
    CONSOLE_STDOUT.load(core::sync::atomic::Ordering::Relaxed)
}

/// The open-file object behind descriptor `fd` of the calling process.
/// Borrowed, see `fs::OfdRef`: safe to keep across a sleep.
fn current_ofd(fd: u64) -> Option<crate::fs::OfdRef> {
    if fd >= crate::core::fd::MAX_FDS as u64 {
        return None;
    }
    crate::fs::current_ofd_ref(fd as usize)
}

/// Write `len` bytes from user memory into a pipe. Sleeps while it is full; the data is
/// copied in pieces after each wait, so nothing is held while asleep.
pub(crate) fn pipe_write(p: &crate::core::pipe::Pipe, buf_ptr: u64, len: usize, nonblock: bool) -> i64 {
    use crate::core::pipe::PipeError;
    if len == 0 {
        return 0;
    }
    if !crate::mm::usercopy::range_ok(buf_ptr, len) {
        return SyscallError::BadAddress as i64;
    }
    let mut done = 0usize;
    while done < len {
        let step = match p.wait_writable(nonblock) {
            Ok(room) => {
                let n = room.min(len - done);
                match crate::mm::usercopy::read_user_bytes(buf_ptr + done as u64, n, MAX_IO_CHUNK) {
                    Ok(chunk) => p.try_write(&chunk),
                    Err(e) => return if done > 0 { done as i64 } else { SyscallError::from(e) as i64 },
                }
            }
            Err(e) => Err(e),
        };
        match step {
            Ok(n) => done += n,
            Err(e) => {
                if done > 0 {
                    return done as i64;
                }
                return match e {
                    PipeError::WouldBlock => SyscallError::WouldBlock as i64,
                    PipeError::Broken => SyscallError::PeerClosed as i64,
                };
            }
        }
    }
    done as i64
}

/// Read up to `len` bytes from a pipe into user memory. Sleeps while it is empty.
fn pipe_read(p: &crate::core::pipe::Pipe, buf_ptr: u64, len: usize, nonblock: bool) -> i64 {
    if len == 0 {
        return 0;
    }
    if !crate::mm::usercopy::range_ok(buf_ptr, len) {
        return SyscallError::BadAddress as i64;
    }
    loop {
        match p.wait_readable(nonblock) {
            Ok(false) => return 0,
            Ok(true) => {}
            Err(_) => return SyscallError::WouldBlock as i64,
        }
        let mut buf = alloc::vec![0u8; len];
        let n = p.try_read(&mut buf);
        if n == 0 {
            continue; // another reader took it first
        }
        return match crate::mm::usercopy::copy_to_user(buf_ptr, &buf[..n]) {
            Ok(()) => n as i64,
            Err(e) => SyscallError::from(e) as i64,
        };
    }
}

fn syscall_write(fd: u64, buf_ptr: u64, len: u64) -> i64 {
    use crate::core::fd::Kind;
    let ofd = match current_ofd(fd) {
        Some(o) => o,
        None => return SyscallError::BadHandle as i64,
    };
    let len = (len as usize).min(MAX_IO_CHUNK);
    match &ofd.kind {
        Kind::Stdout => console_write(1, buf_ptr, len),
        Kind::Stderr => console_write(2, buf_ptr, len),
        Kind::Stdin | Kind::PipeRead(_) => SyscallError::BadHandle as i64,
        Kind::Tty(t) => crate::core::tty::write(t, buf_ptr, len, ofd.nonblock()),
        Kind::PipeWrite(p) => pipe_write(&p.pipe, buf_ptr, len, ofd.nonblock()),
        Kind::Pair { write, .. } => pipe_write(&write.pipe, buf_ptr, len, ofd.nonblock()),
        Kind::Socket(s) => sockfd::write(s, buf_ptr, len as u64, ofd.nonblock(), 0),
        Kind::EventCounter(counter) => {
            if len != 8 { return SyscallError::InvalidArgument as i64; }
            let mut raw = [0; 8];
            if let Err(e) = crate::mm::usercopy::copy_from_user(&mut raw, buf_ptr) {
                return SyscallError::from(e) as i64;
            }
            let n = u64::from_ne_bytes(raw);
            if n == u64::MAX { return SyscallError::InvalidArgument as i64; }
            if counter.add(n) { 8 } else { SyscallError::WouldBlock as i64 }
        }
        Kind::MemoryData(_) => SyscallError::NotSupported as i64,
        Kind::Null { writable, .. } => {
            if !writable { return SyscallError::BadHandle as i64; }
            if !can_fs_write() { return SyscallError::PermissionDenied as i64; }
            if !crate::mm::usercopy::range_ok(buf_ptr, len) { return SyscallError::BadAddress as i64; }
            len as i64
        }
        Kind::File(f) => {
            if !f.writable {
                return SyscallError::BadHandle as i64;
            }
            if !can_fs_write() {
                return SyscallError::PermissionDenied as i64;
            }
            match crate::mm::usercopy::read_user_bytes(buf_ptr, len, MAX_IO_CHUNK) {
                Ok(buf) => match crate::fs::file_write(f, &buf) {
                    r if r >= 0 => r,
                    _ => SyscallError::IoError as i64,
                },
                Err(e) => SyscallError::from(e) as i64,
            }
        }
    }
}

/// Write to the console: stdout (1) or stderr (2).
fn console_write(fd: u64, buf_ptr: u64, len: usize) -> i64 {
    {
        if !can_serial_write() {
            return SyscallError::PermissionDenied as i64;
        }
        let buf = match crate::mm::usercopy::read_user_bytes(buf_ptr, len, MAX_IO_CHUNK) {
            Ok(b) => b,
            Err(e) => return SyscallError::from(e) as i64,
        };
        crate::arch::x86_64::serial::write_bytes(&buf);
        // Once the console runs, a program's output also goes where the shell's current
        // stdout/stderr goes (screen, pipe or redirect): the shell waits for the program.
        if CONSOLE_STDOUT.load(core::sync::atomic::Ordering::Relaxed) {
            let text = alloc::string::String::from_utf8_lossy(&buf);
            if crate::userspace::plum::io::editing() {
                // The shell is at its prompt, so this program runs in the background.
                crate::userspace::plum::io::notice(&text);
            } else if fd == 1 {
                crate::userspace::plum::io::out(&text);
            } else {
                crate::userspace::plum::io::err(&text);
            }
        }
        return len as i64;
    }
}

/// sys_read(fd, buf_ptr, len) — read bytes from a file descriptor: the console (stdin), a
/// file or a pipe.
fn syscall_read(fd: u64, buf_ptr: u64, len: u64) -> i64 {
    use crate::core::fd::Kind;
    let ofd = match current_ofd(fd) {
        Some(o) => o,
        None => return SyscallError::BadHandle as i64,
    };
    let len = (len as usize).min(MAX_IO_CHUNK);
    match &ofd.kind {
        Kind::Stdin => console_read(buf_ptr, len),
        Kind::Stdout | Kind::Stderr | Kind::PipeWrite(_) => SyscallError::BadHandle as i64,
        Kind::PipeRead(p) => pipe_read(&p.pipe, buf_ptr, len, ofd.nonblock()),
        Kind::Tty(t) => crate::core::tty::read(t, buf_ptr, len, ofd.nonblock()),
        Kind::Pair { read, .. } => pipe_read(&read.pipe, buf_ptr, len, ofd.nonblock()),
        Kind::Socket(s) => sockfd::read(s, buf_ptr, len as u64, ofd.nonblock(), false, 0),
        Kind::EventCounter(counter) => {
            if len < 8 { return SyscallError::InvalidArgument as i64; }
            if !crate::mm::usercopy::range_ok(buf_ptr, 8) { return SyscallError::BadAddress as i64; }
            let n = counter.drain();
            if n == 0 { return SyscallError::WouldBlock as i64; }
            // The drain is one atomic operation. A later fault in copying
            // the result does not roll back concurrent writes by peers.
            match crate::mm::usercopy::copy_to_user(buf_ptr, &n.to_ne_bytes()) {
                Ok(()) => 8,
                Err(e) => SyscallError::from(e) as i64,
            }
        }
        Kind::MemoryData(_) => SyscallError::NotSupported as i64,
        Kind::Null { readable, .. } => {
            if !readable { return SyscallError::BadHandle as i64; }
            if !can_fs_read() { return SyscallError::PermissionDenied as i64; }
            if !crate::mm::usercopy::range_ok(buf_ptr, len) { return SyscallError::BadAddress as i64; }
            0
        }
        Kind::File(f) => {
            if !f.readable {
                return SyscallError::BadHandle as i64;
            }
            if !can_fs_read() {
                return SyscallError::PermissionDenied as i64;
            }
            if !crate::mm::usercopy::range_ok(buf_ptr, len) {
                return SyscallError::BadAddress as i64;
            }
            let mut buf = alloc::vec![0u8; len];
            let n = crate::fs::file_read(f, &mut buf);
            if n < 0 {
                return SyscallError::IoError as i64;
            }
            if n > 0 {
                if let Err(e) = crate::mm::usercopy::copy_to_user(buf_ptr, &buf[..n as usize]) {
                    return SyscallError::from(e) as i64;
                }
            }
            n
        }
    }
}

/// Would `console_read` return without waiting?
fn console_readable() -> bool {
    !console_stdout() || crate::userspace::plum::io::stdin_redirected() || crate::core::stdin::ready()
}

/// Read from the console: a typed line, or what the shell passes as the program's stdin.
fn console_read(buf_ptr: u64, len: usize) -> i64 {
    if CONSOLE_STDOUT.load(core::sync::atomic::Ordering::Relaxed) && len >= 1 {
        // A program run by the shell reads the shell's stdin: piped / redirected data
        // (0 bytes = end of input), or, on the console, a typed line (core/stdin.rs).
        // The shell kills the program on Ctrl+C.
        if let Some(chunk) = crate::userspace::plum::io::read_stdin_bytes(len) {
            return match crate::mm::usercopy::copy_to_user(buf_ptr, &chunk) {
                Ok(()) => chunk.len() as i64,
                Err(e) => SyscallError::from(e) as i64,
            };
        }
        // Console: line discipline with echo, see core/stdin.rs. Blocks for a line.
        let chunk = crate::core::stdin::read_console(len);
        return match crate::mm::usercopy::copy_to_user(buf_ptr, &chunk) {
            Ok(()) => chunk.len() as i64,
            Err(e) => SyscallError::from(e) as i64,
        };
    }
    // The console has not started (boot tests): read one key from the keyboard.
    let key = crate::arch::x86_64::keyboard::poll_key();
    if let Some(ch) = key {
        if len >= 1 {
            return match crate::mm::usercopy::copy_to_user(buf_ptr, &[ch as u8]) {
                Ok(()) => 1,
                Err(e) => SyscallError::from(e) as i64,
            };
        }
    }
    0
}

/// sys_open(path_ptr, path_len, flags) — open a file, returning fd.
/// flags: 0 read, 1 write (create, empty), 2 read+write (create, keep); +4 append for 1 and 2.
fn syscall_open(path_ptr: u64, path_len: u64, flags: u64) -> i64 {
    // +8: close-on-exec on the new descriptor (what spawn leaves out).
    let cloexec = flags & OPEN_CLOEXEC != 0;
    let flags = flags & !OPEN_CLOEXEC;
    if flags & crate::fs::OPEN_APPEND != 0 && flags & 3 == 0 {
        return SyscallError::InvalidArgument as i64;
    }
    match flags & !crate::fs::OPEN_APPEND {
        0 => {
            if !can_fs_read() {
                return SyscallError::PermissionDenied as i64;
            }
        }
        1 => {
            if !can_fs_write() {
                return SyscallError::PermissionDenied as i64;
            }
        }
        2 => {
            if !(can_fs_read() && can_fs_write()) {
                return SyscallError::PermissionDenied as i64;
            }
        }
        _ => return SyscallError::InvalidArgument as i64,
    }

    match crate::mm::usercopy::read_user_str(path_ptr, path_len as usize, MAX_PATH) {
        Ok(path) => {
            let path = rights::clean(&path);
            let allowed = match flags & 3 {
                0 => rights::read(&path),
                1 => rights::write(&path),
                _ => rights::write(&path) && rights::read(&path),
            };
            if !allowed {
                return SyscallError::PermissionDenied as i64;
            }
            match crate::fs::open_into_table(&path, flags, 0, cloexec) {
                Some(fd) => fd as i64,
                None => -1,
            }
        }
        Err(e) => SyscallError::from(e) as i64,
    }
}

/// A path argument of a system call, in the one form that the rights check and the file system
/// both get (`rights::clean`).
fn user_path(ptr: u64, len: u64) -> Result<alloc::string::String, i64> {
    crate::mm::usercopy::read_user_str(ptr, len as usize, 256)
        .map(|p| rights::clean(&p))
        .map_err(|e| SyscallError::from(e) as i64)
}

/// Added to the `open` flags: set close-on-exec on the new descriptor.
const OPEN_CLOEXEC: u64 = 8;

/// sys_seek(fd, offset, whence) — whence 0 = SET, 1 = CUR, 2 = END. Returns the new offset.
/// Only files can seek: a pipe or the console gives NotSupported.
fn syscall_seek(fd: u64, offset: u64, whence: u64) -> i64 {
    use crate::core::fd::Kind;
    if whence > 2 {
        return SyscallError::InvalidArgument as i64;
    }
    let ofd = match current_ofd(fd) {
        Some(o) => o,
        None => return SyscallError::BadHandle as i64,
    };
    match &ofd.kind {
        Kind::Null { .. } => {
            if !can_fs_read() { return SyscallError::PermissionDenied as i64; }
            0
        }
        Kind::File(f) => {
            if !can_fs_read() {
                return SyscallError::PermissionDenied as i64;
            }
            match crate::fs::file_seek(f, offset as i64, whence as i32) {
                r if r >= 0 => r,
                _ => SyscallError::InvalidArgument as i64,
            }
        }
        _ => SyscallError::NotSupported as i64,
    }
}

/// sys_close(fd) — close a file descriptor. 0, or BadHandle if it is not open.
fn syscall_close(fd: u64) -> i64 {
    if fd >= crate::core::fd::MAX_FDS as u64 {
        return SyscallError::BadHandle as i64;
    }
    // Keep the detached sole owner on the stack only while preemption is off.
    // Dropping an OFD may wake peers or release a memory reference: never
    // do it under the descriptor-table lock.
    let socket = match crate::core::sync::without_interrupts(|| {
        let closed = crate::core::scheduler::with_current_fds(|t| t.close(fd as usize))?;
        let socket = matches!(closed.ofd.kind, crate::core::fd::Kind::Socket(_));
        record_locks::close(&closed);
        drop(closed);
        Some(socket)
    }) {
        Some(socket) => socket,
        None => return SyscallError::BadHandle as i64,
    };
    // Send the end of the connection now.
    if socket { net::reap_orphans(); }
    0
}

fn syscall_mkdir(path_ptr: u64, path_len: u64) -> i64 {
    if !can_fs_write() { return SyscallError::PermissionDenied as i64; }
    let path = match user_path(path_ptr, path_len) {
        Ok(p) => p,
        Err(e) => return e,
    };
    // A directory that is there already: programs make sure of theirs this way. Nothing to allow.
    if crate::fs::exists(&path) { return SyscallError::InvalidArgument as i64; }
    if !rights::write(&path) { return SyscallError::PermissionDenied as i64; }
    if crate::fs::mkdir(&path) { 0 } else { SyscallError::InvalidArgument as i64 }
}

fn syscall_remove(path_ptr: u64, path_len: u64) -> i64 {
    if !can_fs_write() { return SyscallError::PermissionDenied as i64; }
    let path = match user_path(path_ptr, path_len) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if !crate::fs::exists(&path) { return SyscallError::NotFound as i64; }
    if !rights::write(&path) { return SyscallError::PermissionDenied as i64; }
    if crate::fs::remove(&path) { 0 } else { SyscallError::NotFound as i64 }
}

fn syscall_rename(from_ptr: u64, from_len: u64, to_ptr: u64, to_len: u64) -> i64 {
    if !can_fs_write() { return SyscallError::PermissionDenied as i64; }
    let from = match user_path(from_ptr, from_len) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let to = match user_path(to_ptr, to_len) {
        Ok(p) => p,
        Err(e) => return e,
    };
    if !rights::write(&from) || !rights::write(&to) { return SyscallError::PermissionDenied as i64; }
    if crate::fs::rename(&from, &to) { 0 } else { SyscallError::InvalidArgument as i64 }
}

fn syscall_stat(path_ptr: u64, path_len: u64, buf_ptr: u64) -> i64 {
    if !can_fs_read() { return SyscallError::PermissionDenied as i64; }
    let path = match user_path(path_ptr, path_len) {
        Ok(p) => p,
        Err(e) => return e,
    };
    let st = match crate::fs::stat(&path) {
        Some(s) => s,
        None => return SyscallError::NotFound as i64,
    };
    let mut out = [0u8; 16];
    let size = if rights::details(&path) { st.size as u64 } else { 0 };
    out[0..8].copy_from_slice(&size.to_le_bytes());
    out[8] = if st.node_type == crate::fs::NodeType::Directory { 1 } else { 0 };
    if let Err(e) = crate::mm::usercopy::copy_to_user(buf_ptr, &out) {
        return SyscallError::from(e) as i64;
    }
    0
}

fn syscall_yield() -> i64 {
    if crate::core::scheduler::is_initialized() {
        crate::core::scheduler::tick();
    }
    SyscallError::Success as i64
}

/// sys_waitpid(pid) — block until the task with `pid` exits.
/// Returns 0 on success, -1 if pid is invalid / never existed.
fn syscall_waitpid(pid: u64) -> i64 {
    let _ = crate::core::scheduler::wait_pid(pid as crate::core::scheduler::TaskId);
    SyscallError::Success as i64
}

fn syscall_getpid() -> i64 {
    crate::core::scheduler::current_process_id() as i64
}

fn syscall_spawn(name_ptr: u64, name_len: u64, priority: u64) -> i64 {
    if !has_system_cap() &&
       !crate::core::scheduler::has_capability(crate::core::scheduler::Capability::Spawn) {
        return SyscallError::PermissionDenied as i64;
    }

    let name = match crate::mm::usercopy::read_user_str(name_ptr, name_len as usize, 64) {
        Ok(s) => s,
        Err(e) => return SyscallError::from(e) as i64,
    };
    let name = name.as_str();

    let prio = match priority {
        0 => crate::core::scheduler::Priority::Idle,
        1 => crate::core::scheduler::Priority::Normal,
        2 => crate::core::scheduler::Priority::System,
        3 => crate::core::scheduler::Priority::RealTime,
        _ => crate::core::scheduler::Priority::Compute,
    };

    match crate::core::scheduler::spawn_named(name, prio, 0, 0, 0, &[]) {
        Some(pid) => pid as i64,
        None => SyscallError::Busy as i64,
    }
}

fn syscall_preempt_control(disable: u64) -> i64 {
    crate::core::scheduler::set_preemption_disabled(disable != 0);
    0
}

fn syscall_sysinfo(info_type: u64, _buf_ptr: u64, _buf_len: u64) -> i64 {
    match info_type {
        0 => crate::mm::physical::total_memory() as i64,
        1 => crate::mm::physical::usable_memory() as i64,
        2 => crate::core::scheduler::task_count() as i64,
        _ => SyscallError::InvalidArgument as i64,
    }
}

fn syscall_uptime() -> i64 {
    crate::arch::x86_64::idt::timer_ticks() as i64
}

fn syscall_get_tasks() -> i64 {
    crate::core::scheduler::task_count() as i64
}

pub type TaskInfo = crate::core::scheduler::TaskSnapshot;

pub fn sys_get_tasks(out: &mut [TaskInfo]) -> usize {
    crate::core::scheduler::get_tasks(out)
}

// ─── sys_mmap (SyscallNumber::Mmap = 40) ────────────────────────────────────
//
// ABI: RDI=addr_hint (ignored), RSI=size, RDX=flags (ignored for now)
// Allocates zeroed read/write data pages in the calling task's address space.
// Pages are non-executable when the CPU supports NX. Returns the user virtual
// address, or a negative SyscallError.
// Only ring-3 tasks with their own address space may call it.

/// Largest single mmap request (64 MiB).
const MAX_MMAP_BYTES: u64 = 64 * 1024 * 1024;

fn syscall_mmap(_addr_hint: u64, size: u64, _flags: u64) -> i64 {
    use crate::mm::{physical, r#virtual as vmm};
    if size == 0 || size > MAX_MMAP_BYTES {
        return SyscallError::InvalidArgument as i64;
    }
    let cr3 = match crate::core::scheduler::current_user_cr3() {
        Some(c) => c,
        None => return SyscallError::NotSupported as i64,
    };
    let pages = (size + physical::FRAME_SIZE - 1) / physical::FRAME_SIZE;
    let base = match crate::core::scheduler::reserve_user_range(pages) {
        Some(b) => b,
        None => return SyscallError::OutOfMemory as i64,
    };

    let flags = vmm::FLAG_USER | vmm::FLAG_WRITABLE | vmm::FLAG_OWNED | vmm::nx_flag();
    for i in 0..pages {
        let va = base + i * physical::FRAME_SIZE;
        let ok = match physical::alloc_frame() {
            Some(phys) => {
                if vmm::map_page(cr3, va, phys, flags) {
                    true
                } else {
                    physical::free_frame(phys);
                    false
                }
            }
            None => false,
        };
        if !ok {
            // Roll back what was mapped so far.
            unmap_user_pages(cr3, base, i);
            return SyscallError::OutOfMemory as i64;
        }
    }

    let pid = crate::core::scheduler::current_pid();
    crate::core::scheduler::add_memory_usage(pid, pages * physical::FRAME_SIZE);
    base as i64
}

/// sys_munmap(addr, size) — unmap and free pages of the caller's address space.
/// Only page-aligned user ranges are accepted; pages that are not mapped are skipped.
fn syscall_munmap(addr: u64, size: u64) -> i64 {
    use crate::mm::physical::FRAME_SIZE;
    if size == 0 || addr % FRAME_SIZE != 0 || !crate::mm::usercopy::range_ok(addr, size as usize) {
        return SyscallError::InvalidArgument as i64;
    }
    let cr3 = match crate::core::scheduler::current_user_cr3() {
        Some(c) => c,
        None => return SyscallError::NotSupported as i64,
    };
    let pages = (size + FRAME_SIZE - 1) / FRAME_SIZE;
    match crate::core::object::posix_unmap_view(addr, pages) {
        Ok(true) => return SyscallError::Success as i64,
        Err(e) => return e,
        Ok(false) => {}
    }
    let freed = unmap_user_pages(cr3, addr, pages);
    let pid = crate::core::scheduler::current_pid();
    crate::core::scheduler::sub_memory_usage(pid, freed * FRAME_SIZE);
    SyscallError::Success as i64
}

/// Unmap `pages` pages starting at `base` in address space `cr3` and free their frames.
/// Returns how many pages were actually mapped (and are now freed).
fn unmap_user_pages(cr3: u64, base: u64, pages: u64) -> u64 {
    use crate::mm::{physical, r#virtual as vmm};
    let current = vmm::read_cr3() & !0xFFF == cr3 & !0xFFF;
    let mut freed = 0;
    // Frames are freed only after every CPU that may have the address space loaded has flushed
    // its TLB (shootdown): a stale entry must not let a task write into a reused frame.
    let mut owned: alloc::vec::Vec<u64> = alloc::vec::Vec::new();
    let batched = owned.try_reserve(pages.min(1 << 16) as usize).is_ok();
    for i in 0..pages {
        let va = base + i * physical::FRAME_SIZE;
        // Check the view tag while holding the PTE lock. If another thread
        // mapped shared backing after the object-table check, this legacy
        // page walk must not detach that tracked view.
        if let Some((phys, flags)) = vmm::unmap_page_outside_posix_view(cr3, va) {
            if current {
                vmm::invlpg(va);
            }
            // As before, only frames owned by the process are freed here.
            if flags & vmm::FLAG_OWNED != 0 {
                if batched && owned.len() < owned.capacity() {
                    owned.push(phys);
                } else {
                    vmm::tlb_shootdown(cr3);
                    physical::free_frame(phys);
                }
                freed += 1;
            }
        }
    }
    vmm::tlb_shootdown(cr3);
    for phys in owned {
        physical::free_frame(phys);
    }
    freed
}

// Helper
fn serial_dec(mut val: u64) {
    if val == 0 {
        crate::arch::x86_64::serial::write_byte(b'0');
        return;
    }
    let mut buf = [0u8; 20];
    let mut i = 0;
    while val > 0 {
        buf[i] = b'0' + (val % 10) as u8;
        val /= 10;
        i += 1;
    }
    for j in (0..i).rev() {
        crate::arch::x86_64::serial::write_byte(buf[j]);
    }
}

fn syscall_cap_delegate(target_pid: u64, cap_id: u64) -> i64 {
    let cap = match cap_id {
        31 => crate::core::scheduler::Capability::FsRead,
        32 => crate::core::scheduler::Capability::FsWrite,
        37 => crate::core::scheduler::Capability::Net,
        38 => crate::core::scheduler::Capability::System,
        39 => crate::core::scheduler::Capability::Device,
        _  => return SyscallError::InvalidArgument as i64,
    };

    if !crate::core::scheduler::has_capability(cap) {
        return SyscallError::PermissionDenied as i64;
    }

    if crate::core::scheduler::grant_capability(target_pid as u32, cap) {
        0
    } else {
        SyscallError::NoSuchProcess as i64
    }
}

fn syscall_med_assign(med_id: u64) -> i64 {
    // Requires CapSystem or CapMemHuge
    if !crate::core::scheduler::has_capability(crate::core::scheduler::Capability::System) &&
       !crate::core::scheduler::has_capability(crate::core::scheduler::Capability::MemHuge) {
        return SyscallError::PermissionDenied as i64;
    }
    
    // Store in TCB for deterministic NUMA/bandwidth enforcement
    crate::core::scheduler::set_med_id(med_id);
    0
}

fn syscall_dev_detach(dev_id: u64) -> i64 {
    if !crate::core::scheduler::has_capability(crate::core::scheduler::Capability::Device) {
        return SyscallError::PermissionDenied as i64;
    }
    if dev_id == 0 {
        crate::userspace::net::rtl8139::detach();
    } else if dev_id == 1 {
        crate::drivers::nvme::detach();
    }
    0
}
