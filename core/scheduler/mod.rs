/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab
Preemptive Task Scheduler for AETERNA microkernel.

Locking: the task table is behind the IRQ-safe spinlock SCHED (lock order and rules:
docs/en/kernel.md). Nothing under SCHED may take OBJ or sleep. The reaper runs without
SCHED: a dead task's control block is removed under the lock, then torn down.

SMP: one global run queue (the task table) under SCHED. Every CPU has a slot of its own for its
idle task (slot == CPU number, slots 0..IDLE_SLOTS); slot 0 is the boot task that also runs the
console. A task runs on one CPU at a time: `on_cpu` is set when a CPU switches to it and cleared
by that CPU at its NEXT scheduler entry (`prev_slot`), because until the interrupt that switched
away has returned, the CPU is still on the old task's kernel stack. `affinity` pins a task to one
CPU: kernel threads and the boot task to the boot CPU (the legacy subsystems are not SMP-safe),
ring-3 tasks run anywhere until they make a syscall that reaches a legacy subsystem
(`migrate_to_bsp`, see core/syscall). Details: docs/en/kernel.md ("SMP").
*/
use crate::arch::x86_64::percpu::{self, MAX_CPUS, NO_SLOT};
use crate::core::sync::IrqSpinLock;
use alloc::sync::Arc;
use core::cell::UnsafeCell;
use core::sync::atomic::Ordering;

/// Task state
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TaskState {
    Ready,
    Running,
    Waiting,
    Dead,
}

/// Task priority levels (Compute-First policy)
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[repr(u8)]
pub enum Priority {
    Idle = 0,
    Normal = 1,
    System = 2,
    RealTime = 3,
    Compute = 4,
}

/// Capabilities for AETERNA security model.
/// Tasks possess a subset of these, verified by the kernel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Capability {
    FsRead,
    FsWrite,
    Framebuf,
    Serial,
    MemHuge,
    Spawn,
    Net,
    System,
    Device,
    VfsServer,
    IoPort,
    /// Permission to revoke capabilities from child processes.
    Revoke,
    /// Start a boot service under an existing local account.
    ServiceLaunch,
}

pub type TaskId = u32;

/// Slots 0..IDLE_SLOTS belong to the idle tasks of the CPUs (slot n = CPU n); ordinary tasks
/// use the slots above.
const IDLE_SLOTS: usize = MAX_CPUS;
const MAX_TASKS: usize = IDLE_SLOTS + 64;
/// Maximum visible tasks: the boot task and every ordinary scheduler slot.
pub const TASK_SNAPSHOT_CAPACITY: usize = MAX_TASKS - IDLE_SLOTS + 1;
const FRAME_WORDS: usize = 21; // r15..rax, err, rip, cs, rflags, rsp, ss

/// `affinity`: the task may run on any CPU.
pub const ANY_CPU: u8 = 0xFF;
/// `on_cpu`: no CPU is running (or still leaving) this task.
const NO_CPU: u8 = 0xFF;

/// Kernel stack given to every ring-3 task (syscalls and interrupts from ring 3 run on it).
const KSTACK_FRAMES: u64 = 4; // 16 KiB

/// Per-task FPU/SIMD image, saved on every context switch: XSAVE (x87 + SSE + AVX) when the
/// CPU has it, else the 512-byte FXSAVE layout. 64-byte aligned as XSAVE requires.
#[derive(Clone)]
#[repr(C, align(64))]
pub struct FxArea([u8; crate::arch::x86_64::init::XSAVE_AREA_MAX]);

impl core::fmt::Debug for FxArea {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("FxArea")
    }
}

impl FxArea {
    /// State after FNINIT with default MXCSR, all vector registers zero. For XSAVE the
    /// header (XSTATE_BV at 512, zero) says every component is in its init state.
    fn initial() -> alloc::boxed::Box<FxArea> {
        let mut a = FxArea([0; crate::arch::x86_64::init::XSAVE_AREA_MAX]);
        a.0[0..2].copy_from_slice(&0x037Fu16.to_le_bytes()); // FCW
        a.0[24..28].copy_from_slice(&0x1F80u32.to_le_bytes()); // MXCSR
        alloc::boxed::Box::new(a)
    }
}

/// Each published TCB owns one reference. Only TCBs retain references so the
/// last reap can take ownership after task cleanup.
#[derive(Debug)]
struct ProcessResources {
    /// Assigned on the first successful insertion and kept across task exits.
    pid: TaskId,
    cr3: u64,
    /// Destroy this address space when the last published TCB is reaped.
    own_cr3: bool,
    /// Always accessed under SCHED after publication.
    state: spin::Mutex<ProcessState>,
    /// Accessed under OBJ. Its address stays stable until the last TCB is reaped.
    handles: UnsafeCell<crate::core::object::HandleTable>,
}

// SAFETY: OBJ serializes handle access. After removing a TCB from SCHED, its
// task_object_cleanup acquires OBJ before its reference can be consumed.
unsafe impl Sync for ProcessResources {}

#[derive(Debug)]
struct ProcessState {
    /// Validated absolute VFS path; None is the root directory.
    cwd: Option<Arc<str>>,
    capabilities: alloc::vec::Vec<Capability>,
    /// Which files, hosts and programs the capabilities may be used on (core/rights.rs).
    rights: alloc::sync::Arc<crate::core::rights::Rights>,
    /// Next free virtual address for mmap in this task's address space (0 = not started).
    mmap_next: u64,
    /// Open files (fd 3 and up); closed at process teardown.
    fds: crate::core::fd::FdTable,
}

#[derive(Debug)]
pub struct TaskControlBlock {
    pub pid: TaskId,
    pub priority: Priority,
    pub state: TaskState,
    resources: Arc<ProcessResources>,
    /// Command-scoped approval must never propagate to another task.
    rights: Arc<crate::core::rights::Rights>,
    pub cpu_ticks: u64,
    pub memory_bytes: u64,
    pub stack_pointer: u64,
    pub instruction_pointer: u64,
    pub frame: [u64; FRAME_WORDS],
    pub has_frame: bool,
    pub name: [u8; 24],
    pub name_len: u8,
    pub preemption_disabled: bool,
    pub med_id: Option<u64>,
    /// Saved x87/SSE state.
    pub fx: alloc::boxed::Box<FxArea>,
    /// Physical base of this task's kernel stack (0 = none: a kernel thread on the stack it was given).
    pub kstack_phys: u64,
    /// Top of the kernel stack (HHDM address), loaded into TSS.RSP0 and the syscall stack on switch-in.
    pub kstack_top: u64,
    /// Reply object (+1) this task is blocked on inside `ipc_call`; 0 = none.
    pub ipc_wait: u32,
    /// Timer tick at which a Waiting task wakes up on its own; 0 = no deadline.
    pub wake_at: u64,
    /// I/O permission bitmap (bit set = denied) for the ports this process enabled through
    /// IoPortRange handles; loaded into the TSS when it is switched in. Empty = no ports.
    pub io_bitmap: alloc::vec::Vec<u8>,
    /// IA32_FS_BASE of a ring-3 task (thread pointer of the C library); loaded on switch-in.
    pub fs_base: u64,
    /// CPU the task is restricted to (`ANY_CPU` = none).
    pub affinity: u8,
    /// The task was created with interrupts off by a CPU that still has to finish setting it up
    /// (handles): it is pinned to that CPU until its first dispatch, then `affinity` is lifted.
    pub pin_until_run: bool,
    /// `wake` found the task awake: the next `park` returns at once (no lost wake-up on SMP).
    pub wake_pending: bool,
    /// User address of the private futex this task is waiting on, or zero.
    futex_addr: u64,
    /// Futex deadline, independent of other scheduler wakeups.
    futex_deadline: u64,
    futex_timed_out: bool,
    /// Available for join until the result has been copied to userspace.
    joinable: bool,
    thread_result: u64,
    /// CPU that is running the task, or is still leaving its kernel stack (`NO_CPU` = none).
    pub on_cpu: u8,
    /// CPU the task ran on last (for ps / statistics).
    pub last_cpu: u8,
}

#[derive(Clone, Copy)]
pub struct TaskSnapshot {
    pub pid: TaskId,
    pub priority: Priority,
    pub state: TaskState,
    pub cr3: u64,
    pub cpu_ticks: u64,
    pub memory_bytes: u64,
    pub name: [u8; 24],
    pub name_len: u8,
}

static EMPTY_NAME: [u8; 24] = [0; 24];

/// Everything the scheduler owns, behind one lock. The slot each CPU is running is
/// `percpu::this().cur_slot` (written under this lock).
struct SchedState {
    tasks: [Option<TaskControlBlock>; MAX_TASKS],
    next_pid: TaskId,
    /// Exit codes of recently finished tasks, so `wait_pid` can report them after the
    /// TCB has been reaped. Small ring; oldest entries are overwritten.
    exit_log: [(TaskId, i64); EXIT_LOG_LEN],
    exit_log_next: usize,
}

const EXIT_LOG_LEN: usize = 32;

static SCHED: IrqSpinLock<SchedState> = IrqSpinLock::new("SCHED", crate::core::sync::rank::SCHED, SchedState {
    tasks: [const { None }; MAX_TASKS],
    next_pid: 1,
    exit_log: [(0, 0); EXIT_LOG_LEN],
    exit_log_next: 0,
});
static SCHEDULER_INITIALIZED: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// Slot the executing CPU is running. Stable while SCHED is held (interrupts are off).
#[inline]
fn cur_slot() -> usize {
    percpu::this().cur_slot.load(Ordering::Relaxed)
}

impl SchedState {
    fn cur(&mut self) -> Option<&mut TaskControlBlock> {
        let c = cur_slot();
        self.tasks[c].as_mut()
    }

    fn find(&mut self, pid: TaskId) -> Option<&mut TaskControlBlock> {
        self.tasks.iter_mut().flatten().find(|t| t.pid == pid)
    }

    fn record_exit(&mut self, pid: TaskId, code: i64) {
        let n = self.exit_log_next;
        self.exit_log[n] = (pid, code);
        self.exit_log_next = (n + 1) % EXIT_LOG_LEN;
    }

    /// Put `tcb` in a free slot (never slot 0) and give it a pid. On failure hands it back.
    fn insert(&mut self, mut tcb: TaskControlBlock) -> Result<TaskId, TaskControlBlock> {
        for i in IDLE_SLOTS..MAX_TASKS {
            if self.tasks[i].is_none() {
                let pid = self.next_pid;
                self.next_pid = self.next_pid.wrapping_add(1).max(1);
                tcb.pid = pid;
                if tcb.resources.pid == 0 {
                    Arc::get_mut(&mut tcb.resources).unwrap().pid = pid;
                }
                self.tasks[i] = Some(tcb);
                return Ok(pid);
            }
        }
        Err(tcb)
    }
}

fn current_cr3() -> u64 {
    let value: u64;
    unsafe {
        core::arch::asm!("mov {}, cr3", out(reg) value, options(nomem, nostack, preserves_flags));
    }
    value
}

fn write_cr3(value: u64) {
    unsafe {
        core::arch::asm!("mov cr3, {}", in(reg) value, options(nostack, preserves_flags));
    }
}

fn fill_name(dst: &mut [u8; 24], src: &str) -> u8 {
    let bytes = src.as_bytes();
    let n = bytes.len().min(dst.len());
    for i in 0..n {
        dst[i] = bytes[i];
    }
    n as u8
}

/// A control block with defaults; callers fill in what differs.
fn new_tcb(name: &str, priority: Priority) -> TaskControlBlock {
    let mut task_name = EMPTY_NAME;
    let name_len = fill_name(&mut task_name, name);
    TaskControlBlock {
        pid: 0,
        priority,
        state: TaskState::Ready,
        resources: Arc::new(ProcessResources {
            pid: 0,
            cr3: 0,
            own_cr3: false,
            state: spin::Mutex::new(ProcessState {
                cwd: None,
                capabilities: alloc::vec::Vec::new(),
                rights: Arc::new(crate::core::rights::Rights::full()),
                mmap_next: 0,
                fds: crate::core::fd::FdTable::new(),
            }),
            handles: UnsafeCell::new(crate::core::object::HandleTable::new()),
        }),
        rights: Arc::new(crate::core::rights::Rights::full()),
        cpu_ticks: 0,
        memory_bytes: 0,
        stack_pointer: 0,
        instruction_pointer: 0,
        frame: [0; FRAME_WORDS],
        has_frame: false,
        name: task_name,
        name_len,
        preemption_disabled: false,
        med_id: None,
        fx: FxArea::initial(),
        kstack_phys: 0,
        kstack_top: 0,
        ipc_wait: 0,
        wake_at: 0,
        io_bitmap: alloc::vec::Vec::new(),
        fs_base: 0,
        affinity: ANY_CPU,
        pin_until_run: false,
        wake_pending: false,
        futex_addr: 0,
        futex_deadline: 0,
        futex_timed_out: false,
        joinable: false,
        thread_result: 0,
        on_cpu: NO_CPU,
        last_cpu: 0,
    }
}

/// Set the FS base of the current task and load it now (syscall 380).
pub fn set_current_fs_base(addr: u64) {
    if let Some(t) = SCHED.lock().cur() {
        t.fs_base = addr;
    }
    // SAFETY: IA32_FS_BASE (0xC0000100) takes a canonical address; the caller checked it.
    unsafe {
        core::arch::asm!("wrmsr", in("ecx") 0xC000_0100u32, in("eax") addr as u32,
            in("edx") (addr >> 32) as u32, options(nomem, nostack, preserves_flags));
    }
}

pub fn init() {
    let mut idle = new_tcb("idle", Priority::Normal);
    idle.state = TaskState::Running;
    let resources = Arc::get_mut(&mut idle.resources).unwrap();
    resources.cr3 = current_cr3();
    resources.state.get_mut().capabilities = alloc::vec![Capability::Serial, Capability::System];
    // The boot task also runs the console and every legacy kernel subsystem: boot CPU only.
    idle.affinity = 0;
    idle.on_cpu = 0;
    {
        let mut s = SCHED.lock();
        s.tasks[0] = Some(idle);
        percpu::cpu(0).cur_slot.store(0, Ordering::Relaxed);
        percpu::cpu(0).cur_cr3.store(current_cr3() & ADDR_MASK, Ordering::Relaxed);
        s.next_pid = 1;
    }
    SCHEDULER_INITIALIZED.store(true, core::sync::atomic::Ordering::Release);
    crate::arch::x86_64::serial::write_str("[SCHED] TCB scheduler initialized\r\n");
}

/// Physical-address bits of a CR3 value.
const ADDR_MASK: u64 = 0x000F_FFFF_FFFF_F000;

/// Create the idle task of application processor `cpu` (slot `cpu`) and make the executing
/// CPU run it. Called by the AP itself, with interrupts off, once its GDT/GS/APIC are set up.
/// The AP's boot stack becomes the idle task's stack; its context is saved on the first tick.
pub fn register_ap_idle(cpu: usize, kernel_cr3: u64) {
    let mut idle = new_tcb("idle", Priority::Idle);
    idle.state = TaskState::Running;
    let resources = Arc::get_mut(&mut idle.resources).unwrap();
    resources.cr3 = kernel_cr3;
    resources.state.get_mut().capabilities = alloc::vec![Capability::Serial, Capability::System];
    idle.affinity = cpu as u8;
    idle.on_cpu = cpu as u8;
    idle.last_cpu = cpu as u8;
    let mut s = SCHED.lock();
    s.tasks[cpu] = Some(idle);
    let p = percpu::cpu(cpu);
    p.cur_slot.store(cpu, Ordering::Relaxed);
    p.prev_slot.store(NO_SLOT, Ordering::Relaxed);
    p.cur_cr3.store(kernel_cr3 & ADDR_MASK, Ordering::Relaxed);
    p.idle.store(true, Ordering::Relaxed);
}

pub fn is_initialized() -> bool {
    SCHEDULER_INITIALIZED.load(core::sync::atomic::Ordering::Acquire)
}

pub fn create_task(priority: Priority, entry_point: u64, stack_pointer: u64) -> Option<TaskId> {
    spawn_named("task", priority, entry_point, stack_pointer, 0, &[])
}

/// Spawn a new kernel thread with an explicit capability manifest.
///
/// **Least-privilege enforcement**: the new task receives only those
/// capabilities that appear in BOTH `manifest` AND the parent task's
/// capability set (intersection). If `manifest` is empty, the task
/// gets only `Capability::Serial` (minimum for debug output).
///
/// This prevents privilege escalation: a parent cannot grant caps
/// it does not itself possess.
pub fn spawn_named(
    name: &str,
    priority: Priority,
    entry_point: u64,
    stack_pointer: u64,
    memory_bytes: u64,
    manifest: &[Capability],
) -> Option<TaskId> {
    use crate::arch::x86_64::gdt_simple;
    if !is_initialized() {
        return None;
    }
    // Everything that allocates is prepared before the table lock is taken, and the
    // control block is complete before it becomes visible to the timer interrupt.
    let mut tcb = new_tcb(name, priority);
    tcb.frame[16] = entry_point; // RIP
    tcb.frame[18] = 0x202; // RFLAGS (IF=1)
    tcb.frame[19] = stack_pointer; // RSP
    // Always a kernel thread: ring-3 tasks are created only by spawn_user_task.
    tcb.frame[17] = gdt_simple::KERNEL_CS as u64;
    tcb.frame[20] = gdt_simple::KERNEL_DS as u64;
    tcb.memory_bytes = memory_bytes;
    tcb.stack_pointer = stack_pointer;
    tcb.instruction_pointer = entry_point;
    tcb.has_frame = entry_point != 0 && stack_pointer != 0;
    // Kernel threads call into the legacy subsystems: they stay on the boot CPU.
    tcb.affinity = 0;

    let own = if crate::mm::r#virtual::is_initialized() {
        crate::mm::r#virtual::create_address_space()
    } else {
        None
    };
    let resources = Arc::get_mut(&mut tcb.resources).unwrap();
    resources.cr3 = own.unwrap_or_else(current_cr3);
    resources.own_cr3 = own.is_some();
    let capabilities = &mut resources.state.get_mut().capabilities;
    capabilities.push(Capability::Serial);

    let mut s = SCHED.lock();
    // Capability manifest enforcement (least-privilege intersection). An empty manifest
    // means minimal rights (Serial only).
    for &requested in manifest {
        if capabilities.contains(&requested) {
            continue;
        }
        let parent_has = s.cur().map_or(false, |p| {
            let state = p.resources.state.lock();
            state.capabilities.contains(&requested)
                || state.capabilities.contains(&Capability::System)
        });
        if parent_has {
            capabilities.push(requested);
        }
    }
    let r = s.insert(tcb);
    drop(s);
    match r {
        Ok(pid) => {
            kick_for_new_task(0);
            Some(pid)
        }
        Err(tcb) => {
            if tcb.resources.own_cr3 {
                crate::mm::r#virtual::destroy_address_space(tcb.resources.cr3);
            }
            None
        }
    }
}

/// A task became runnable: wake an idle CPU that may run it. `affinity` is the task's CPU
/// restriction (`ANY_CPU` = any idle CPU, otherwise only that CPU, and only if it is idle).
fn kick_for_new_task(affinity: u8) {
    if percpu::online_count() < 2 {
        return;
    }
    let me = percpu::cpu_id();
    if affinity == ANY_CPU {
        if let Some(c) = percpu::find_idle_cpu(me) {
            crate::arch::x86_64::smp::kick(c);
        }
    } else {
        let c = affinity as usize;
        if c != me && percpu::cpu(c).online.load(Ordering::Relaxed) && percpu::cpu(c).idle.load(Ordering::Relaxed) {
            crate::arch::x86_64::smp::kick(c);
        }
    }
}

/// Spawn a Ring 3 user task from a *pre-built* address space.
///
/// Unlike [`spawn_named`], this does NOT allocate a fresh address space — the
/// caller has already created `cr3` and mapped the user code + stack pages with
/// `FLAG_USER` into it (see `arch::x86_64::ring`). We only build the iretq frame
/// (with USER_CS/USER_DS so the first scheduler context-switch drops to ring 3)
/// and register the TCB as `Ready`.
///
/// The task starts with the given `capabilities` manifest verbatim (no parent
/// intersection) — callers are kernel code setting up trusted bootstrap tasks.
pub fn spawn_user_task(
    name: &str,
    priority: Priority,
    cr3: u64,
    entry: u64,
    user_stack: u64,
    capabilities: alloc::vec::Vec<Capability>,
) -> Option<TaskId> {
    spawn_user_task_fds(name, priority, cr3, entry, user_stack, capabilities,
        alloc::sync::Arc::new(crate::core::rights::Rights::full()),
        crate::core::fd::FdTable::with_console(), None)
}

/// Like [`spawn_user_task`], and the new task starts with the descriptor table `fds`
/// (installed before the task becomes visible to the timer interrupt). Process model
/// (core/proc.rs, core/fd.rs).
pub fn spawn_user_task_fds(
    name: &str,
    priority: Priority,
    cr3: u64,
    entry: u64,
    user_stack: u64,
    capabilities: alloc::vec::Vec<Capability>,
    rights: alloc::sync::Arc<crate::core::rights::Rights>,
    fds: crate::core::fd::FdTable,
    cwd: Option<Arc<str>>,
) -> Option<TaskId> {
    use crate::arch::x86_64::gdt_simple;
    if !is_initialized() {
        return None;
    }
    // Own kernel stack: syscalls and interrupts from ring 3 land here, so this task
    // can block inside the kernel without trampling anyone else's stack.
    let kstack_phys = crate::mm::physical::alloc_frames(KSTACK_FRAMES)?;
    let hhdm = crate::arch::x86_64::boot::hhdm_offset().unwrap_or(0);
    let kstack_top = kstack_phys + hhdm + KSTACK_FRAMES * crate::mm::physical::FRAME_SIZE;

    let mut tcb = new_tcb(name, priority);
    // Frame layout: [0..14]=r15..rax, 15=err, 16=rip, 17=cs, 18=rflags, 19=rsp, 20=ss.
    tcb.frame[16] = entry;
    tcb.frame[17] = gdt_simple::USER_CS as u64;
    tcb.frame[18] = 0x202; // RFLAGS (IF=1)
    tcb.frame[19] = user_stack;
    tcb.frame[20] = gdt_simple::USER_DS as u64;
    let resources = Arc::get_mut(&mut tcb.resources).unwrap();
    resources.cr3 = cr3;
    resources.own_cr3 = true;
    tcb.stack_pointer = user_stack;
    tcb.instruction_pointer = entry;
    tcb.has_frame = true;
    let state = resources.state.get_mut();
    state.capabilities = capabilities;
    state.rights = rights.clone();
    tcb.rights = rights;
    tcb.kstack_phys = kstack_phys;
    tcb.kstack_top = kstack_top;
    tcb.joinable = true;
    state.fds = fds;
    state.cwd = cwd;
    // A caller that spawns with interrupts off is still setting the task up (handles): no other
    // CPU may start it yet. Pin it to this CPU until it is dispatched for the first time; this
    // CPU cannot run the scheduler before it enables interrupts again.
    let setup_pending = !crate::core::sync::irq_enabled();
    if setup_pending {
        tcb.affinity = percpu::cpu_id() as u8;
        tcb.pin_until_run = true;
    }

    let mut r = SCHED.lock().insert(tcb);
    // Table full: dead tasks are reaped lazily (boot CPU, one tick at a time). Reap here and
    // retry, so a burst of short-lived tasks does not fail to spawn.
    for attempt in 0..100 {
        match r {
            Err(t) if percpu::cpu_id() == 0 => {
                reap_dead();
                if attempt > 0 && crate::core::sync::irq_enabled() && !crate::core::sync::locks_held() {
                    sys_yield();
                }
                r = SCHED.lock().insert(t);
            }
            _ => break,
        }
    }
    match r {
        Ok(pid) => {
            if !setup_pending {
                kick_for_new_task(ANY_CPU);
            }
            Some(pid)
        }
        Err(_) => {
            // The caller still owns cr3 on failure. Dropping the unpublished TCB
            // releases its rights and descriptors without destroying that space.
            crate::mm::physical::free_frames(kstack_phys, KSTACK_FRAMES);
            None
        }
    }
}

/// (busy, idle) timer ticks of all CPUs since the scheduler started, for /proc/stat.
/// Local APIC ticks, 1 kHz per CPU (the boot task counts as idle).
pub fn cpu_ticks_total() -> (u64, u64) {
    let (mut busy, mut idle) = (0u64, 0u64);
    for c in 0..MAX_CPUS {
        let p = percpu::cpu(c);
        busy += p.busy_ticks.load(Ordering::Relaxed);
        idle += p.idle_ticks.load(Ordering::Relaxed);
    }
    (busy, idle)
}

/// Signal a ring-3 process on behalf of another ring-3 process (syscall 300).
/// Kernel threads (no kernel stack of their own) and pid 0/1 are refused.
/// Returns 0 on success, -1 for a protected or unknown pid.
pub fn signal_user_pid(pid: TaskId, signal: u32) -> i64 {
    if pid <= 1 {
        return -1;
    }
    let is_user = {
        let mut s = SCHED.lock();
        s.find(pid).map_or(false, |t| t.kstack_phys != 0)
    };
    if is_user && signal_pid(pid, signal) { 0 } else { -1 }
}

pub fn has_capability(cap: Capability) -> bool {
    SCHED.lock().cur().map_or(false, |t| t.resources.state.lock().capabilities.contains(&cap))
}

/// Grant a capability to a task by PID. (Privileged operation)
pub fn grant_capability(pid: TaskId, cap: Capability) -> bool {
    let mut s = SCHED.lock();
    let allowed = s.cur().map_or(false, |t| t.resources.state.lock().capabilities.contains(&Capability::System));
    if !allowed {
        return false;
    }
    match s.find(pid) {
        Some(t) => {
            let mut state = t.resources.state.lock();
            if !state.capabilities.contains(&cap) {
                state.capabilities.push(cap);
            }
            true
        }
        None => false,
    }
}

pub fn add_memory_usage(pid: TaskId, bytes: u64) {
    if let Some(t) = SCHED.lock().find(pid) {
        t.memory_bytes = t.memory_bytes.saturating_add(bytes);
    }
}

pub fn sub_memory_usage(pid: TaskId, bytes: u64) {
    if let Some(t) = SCHED.lock().find(pid) {
        t.memory_bytes = t.memory_bytes.saturating_sub(bytes);
    }
}

/// Exit code recorded for a task killed by the kernel (fault, signal) rather than exit().
pub const EXIT_KILLED: i64 = -1;

/// Exit code of a finished task, if it is still remembered.
pub fn exit_code(pid: TaskId) -> Option<i64> {
    let s = SCHED.lock();
    // Newest first, so a recycled pid reports its latest run.
    (0..EXIT_LOG_LEN)
        .map(|k| s.exit_log[(s.exit_log_next + EXIT_LOG_LEN - 1 - k) % EXIT_LOG_LEN])
        .find(|&(p, _)| p == pid && pid != 0)
        .map(|(_, c)| c)
}

pub fn exit_current(code: u64) {
    let mut s = SCHED.lock();
    if let Some(pid) = s.cur().filter(|t| t.state != TaskState::Dead).map(|t| t.resources.pid) {
        terminate_process(&mut s, pid, code as i64);
    }
}

fn terminate_process(s: &mut SchedState, pid: TaskId, code: i64) -> bool {
    let mut found = false;
    let mut live = false;
    for t in s.tasks.iter_mut().flatten().filter(|t| t.resources.pid == pid && (pid != 0 || t.pid == 0)) {
        found = true;
        live |= t.state != TaskState::Dead;
        t.state = TaskState::Dead;
        t.joinable = false;
    }
    if live {
        s.record_exit(pid, code);
    }
    found
}

pub fn exit_pid(pid: TaskId) -> bool {
    let mut s = SCHED.lock();
    let process = s.find(pid).map_or(pid, |t| t.resources.pid);
    terminate_process(&mut s, process, EXIT_KILLED)
}

/// Block until the task with the given PID exits (its state becomes Dead or it
/// no longer exists in the table). Yields on each iteration so we don't spin.
/// Returns its exit code (`EXIT_KILLED` if the kernel killed it), or None if unknown.
pub fn wait_pid(pid: TaskId) -> Option<i64> {
    loop {
        if !task_alive(pid) {
            return exit_code(pid);
        }
        sys_yield();
    }
}

pub fn current_task_id() -> TaskId {
    SCHED.lock().cur().map_or(0, |t| t.pid)
}

pub fn current_pid() -> TaskId {
    current_task_id()
}

/// Identity of the process even if its original task has exited.
pub fn current_process_id() -> TaskId {
    SCHED.lock().cur().map_or(0, |t| t.resources.pid)
}

/// Snapshot the process-wide CWD without allocation or VFS operations under SCHED.
pub fn current_cwd() -> Option<Arc<str>> {
    SCHED.lock().cur().and_then(|t| t.resources.state.lock().cwd.clone())
}

/// Install an already validated path. A replaced Arc is dropped after SCHED unlocks.
pub fn set_current_cwd(cwd: Option<Arc<str>>) {
    let old = SCHED.lock().cur().and_then(|t| {
        core::mem::replace(&mut t.resources.state.lock().cwd, cwd)
    });
    drop(old);
}

/// Start a task in the caller's address space, with a private kernel stack and TLS base.
pub fn create_user_thread(entry: u64, stack: u64, arg: u64, fs_base: u64) -> Result<TaskId, crate::core::syscall::SyscallError> {
    use crate::arch::x86_64::gdt_simple;
    use crate::core::syscall::SyscallError;
    let phys = crate::mm::physical::alloc_frames(KSTACK_FRAMES).ok_or(SyscallError::OutOfMemory)?;
    let top = phys + crate::arch::x86_64::boot::hhdm_offset().unwrap_or(0)
        + KSTACK_FRAMES * crate::mm::physical::FRAME_SIZE;
    let mut t = new_tcb("pthread", Priority::Normal);
    t.kstack_phys = phys;
    t.kstack_top = top;
    t.fs_base = fs_base;
    t.joinable = true;
    t.frame[9] = arg;
    t.frame[16] = entry;
    t.frame[17] = gdt_simple::USER_CS as u64;
    t.frame[18] = 0x202;
    t.frame[19] = stack;
    t.frame[20] = gdt_simple::USER_DS as u64;
    t.instruction_pointer = entry;
    t.stack_pointer = stack;
    t.has_frame = true;
    let (result, unused) = {
        let mut s = SCHED.lock();
        if let Some(parent) = s.cur().filter(|p| p.kstack_phys != 0 && p.state != TaskState::Dead) {
            t.priority = parent.priority;
            t.rights = parent.resources.state.lock().rights.clone();
            let unused = core::mem::replace(&mut t.resources, parent.resources.clone());
            (s.insert(t).map_err(|_| SyscallError::TableFull), Some(unused))
        } else {
            (Err(SyscallError::NoSuchProcess), None)
        }
    };
    drop(unused);
    if result.is_err() {
        crate::mm::physical::free_frames(phys, KSTACK_FRAMES);
    } else {
        kick_for_new_task(ANY_CPU);
    }
    result
}

pub fn exit_user_thread(result: u64) {
    let mut s = SCHED.lock();
    let Some(t) = s.cur().filter(|t| t.state != TaskState::Dead) else { return };
    let process = t.resources.pid;
    t.thread_result = result;
    t.state = TaskState::Dead;
    if !s.tasks.iter().flatten().any(|t| t.resources.pid == process && t.state != TaskState::Dead) {
        // A process with no live tasks cannot have a joiner.
        terminate_process(&mut s, process, 0);
        s.record_exit(process, 0);
    }
}

pub fn join_user_thread(tid: TaskId, result: u64) -> Result<(), crate::core::syscall::SyscallError> {
    use crate::core::syscall::SyscallError;
    loop {
        {
            let mut s = SCHED.lock();
            let me = s.cur().ok_or(SyscallError::NoSuchProcess)?;
            if me.pid == tid {
                return Err(SyscallError::InvalidArgument);
            }
            let process = me.resources.pid;
            let t = s.find(tid).filter(|t| t.resources.pid == process && t.joinable)
                .ok_or(SyscallError::NoSuchProcess)?;
            if t.state == TaskState::Dead && t.on_cpu == NO_CPU {
                if result != 0 {
                    crate::mm::usercopy::copy_to_user(result, &t.thread_result.to_ne_bytes())?;
                }
                t.joinable = false;
                return Ok(());
            }
        }
        sys_yield();
    }
}

pub fn task_count() -> usize {
    // The idle tasks of the application processors (slots 1..IDLE_SLOTS) are not listed.
    SCHED.lock().tasks.iter().enumerate()
        .filter(|(i, t)| (*i == 0 || *i >= IDLE_SLOTS) && t.as_ref().map_or(false, |x| x.state != TaskState::Dead))
        .count()
}

/// CPU a task is running on or ran on last, if the task exists.
pub fn task_cpu(pid: TaskId) -> Option<usize> {
    SCHED.lock().tasks.iter().flatten().find(|t| t.pid == pid).map(|t| t.last_cpu as usize)
}

/// CPU restriction of a task (`ANY_CPU` = none), if the task exists.
pub fn task_affinity(pid: TaskId) -> Option<u8> {
    SCHED.lock().tasks.iter().flatten().find(|t| t.pid == pid).map(|t| t.affinity)
}

/// Pin the running task to the boot CPU and, if it is on another CPU, move it there: block
/// (like `sys_yield`) until the boot CPU runs it. Called before a syscall that reaches a
/// subsystem that is only safe on the boot CPU. Returns with interrupts as they were.
pub fn migrate_to_bsp() {
    if percpu::cpu_id() == 0 {
        // Already there: just remember the restriction (a later switch must not move it).
        if let Some(t) = SCHED.lock().cur() {
            t.affinity = 0;
        }
        return;
    }
    {
        let mut s = SCHED.lock();
        if let Some(t) = s.cur() {
            t.affinity = 0;
            if t.state == TaskState::Running {
                t.state = TaskState::Ready;
            }
        }
    }
    // The next tick (or IPI) on this CPU switches the task out; the boot CPU resumes it right
    // after the HLT. Kick the boot CPU if it is idle.
    kick_for_new_task(0);
    let was_enabled = crate::core::sync::irq_enabled();
    while percpu::cpu_id() != 0 {
        // SAFETY: waits for an interrupt; no lock is held (syscall entry).
        unsafe { core::arch::asm!("sti; hlt", options(nostack)) };
    }
    if !was_enabled {
        // SAFETY: restores the interrupt state of the syscall path.
        unsafe { core::arch::asm!("cli", options(nostack)) };
    }
}

pub fn thread_count() -> usize {
    task_count()
}

/// Name of the task in table slot `slot`.
pub fn thread_name(slot: usize) -> alloc::string::String {
    let s = SCHED.lock();
    match s.tasks.get(slot) {
        Some(Some(t)) if t.name_len > 0 => {
            alloc::string::String::from_utf8_lossy(&t.name[..t.name_len as usize]).into_owned()
        }
        Some(Some(_)) => alloc::string::String::from("[task]"),
        _ => alloc::string::String::from("[unknown]"),
    }
}

fn apply_signal(task: &mut TaskControlBlock, signal: u32) {
    match signal {
        0 => {} // Existence and permission probe; do not change the task.
        18 => {
            // SIGCONT: resume a stopped task
            if task.state == TaskState::Waiting {
                task.state = TaskState::Ready;
            }
        }
        19 => task.state = TaskState::Waiting, // SIGSTOP: suspend the task
        _ => task.state = TaskState::Dead,     // SIGKILL (9), SIGTERM (15), and all others
    }
}

pub fn signal_thread(slot: usize, signal: u32) {
    let mut s = SCHED.lock();
    if let Some(Some(task)) = s.tasks.get_mut(slot) {
        if task.pid > 1 {
            apply_signal(task, signal);
        }
    }
}

/// Send `signal` to `pid`. PID 0 is the boot/idle task that runs the console: killing it
/// is allowed here (the shell's `kill 0`), PID 1 stays protected.
pub fn signal_pid(pid: TaskId, signal: u32) -> bool {
    if pid == 1 {
        return false;
    }
    let mut s = SCHED.lock();
    let process = match s.find(pid) {
        Some(t) => t.resources.pid,
        None => return false,
    };
    if signal != 0 && signal != 18 && signal != 19 {
        return terminate_process(&mut s, process, EXIT_KILLED);
    }

    let mut found = false;
    for task in s.tasks.iter_mut().flatten().filter(|t| t.resources.pid == process) {
        apply_signal(task, signal);
        found = true;
    }
    found
}

/// Remove one dead task (not the running one, never the idle task) from the table.
fn take_dead_task() -> Option<TaskControlBlock> {
    let mut s = SCHED.try_lock()?;
    // `on_cpu` is clear only once no CPU runs the task or is still leaving its kernel stack.
    for idx in IDLE_SLOTS..MAX_TASKS {
        if s.tasks[idx].as_ref().is_some_and(|t| t.state == TaskState::Dead && t.on_cpu == NO_CPU && !t.joinable) {
            return s.tasks[idx].take();
        }
    }
    None
}

/// Free task-local state, then release process resources on the final reap.
/// Runs without SCHED after the task has left both the CPU and the task table.
fn teardown(t: TaskControlBlock) {
    let TaskControlBlock { pid, kstack_phys, resources, ipc_wait, .. } = t;
    crate::fs::reap_ofd_refs(pid);
    // Taking OBJ also drains any table access that found this TCB before removal.
    crate::core::object::task_object_cleanup(pid, ipc_wait);
    if kstack_phys != 0 {
        crate::mm::physical::free_frames(kstack_phys, KSTACK_FRAMES);
    }

    let Some(ProcessResources { pid, cr3, own_cr3, handles, state }) = Arc::into_inner(resources) else {
        return;
    };
    crate::core::syscall::record_locks::release_process(pid);
    let ProcessState { fds, .. } = state.into_inner();
    // Close the descriptors first (pipe ends wake their peers), then tell the process table.
    // Never under SCHED: closing a pipe end takes it (this runs on the boot CPU, lock-free).
    drop(fds);
    crate::core::proc::task_reaped(pid);
    // Ring-3 tasks and kernel threads with a private space: page tables and owned pages go
    // back to the allocator (the CR3 is no longer active).
    if own_cr3 {
        crate::mm::r#virtual::destroy_address_space(cr3);
    }
    // Close its handles (frees its kernel objects) and wake waiters. The rest of the block
    // (open files, FPU image, ...) is dropped on return.
    crate::core::syscall::screen::process_gone(pid);
    crate::core::object::process_object_cleanup(pid, handles.into_inner());
}

/// Reap up to a few dead tasks. Called at the start of every preemption pass.
fn reap_dead() {
    for _ in 0..16 {
        match take_dead_task() {
            Some(t) => teardown(t),
            None => break,
        }
    }
}

/// May CPU `cpu` run this task now: not dead, not running or still being left on another CPU,
/// and not restricted to a different CPU.
#[inline]
fn runnable_on(task: &TaskControlBlock, cpu: usize) -> bool {
    task.state != TaskState::Dead
        && (task.affinity == ANY_CPU || task.affinity as usize == cpu)
        && (task.on_cpu == NO_CPU || task.on_cpu as usize == cpu)
}

fn next_ready_slot(s: &SchedState, cpu: usize) -> Option<usize> {
    let mut best: Option<usize> = None;
    let mut best_prio = Priority::Idle;
    let current = percpu::cpu(cpu).cur_slot.load(Ordering::Relaxed);

    for offset in 1..=MAX_TASKS {
        let idx = (current + offset) % MAX_TASKS;
        if let Some(ref task) = s.tasks[idx] {
            if !runnable_on(task, cpu) {
                continue;
            }

            // Skip "phantom" bookkeeping tasks: ones that have never run
            // (`!has_frame`) and carry no entry point (`instruction_pointer == 0`),
            // such as the seed service placeholders. They have no code to
            // execute, so switching to them would resume whatever context was last
            // interrupted. They stay in the table for `ps`/IPC bookkeeping.
            if !task.has_frame && task.instruction_pointer == 0 {
                continue;
            }

            if task.state == TaskState::Ready || task.state == TaskState::Running {
                // Strictly greater: among equal priorities the first one after the
                // current slot wins, which gives round-robin.
                if best.is_none() || task.priority > best_prio {
                    best_prio = task.priority;
                    best = Some(idx);
                }
            }
        }
    }
    best
}

pub fn schedule_next() -> Option<usize> {
    let s = SCHED.lock();
    next_ready_slot(&s, percpu::cpu_id())
}

pub fn tick() {
    if !is_initialized() {
        return;
    }
    if let Some(c) = SCHED.lock().cur() {
        c.cpu_ticks = c.cpu_ticks.saturating_add(1);
    }
}

/// Clear `on_cpu` of the task this CPU switched away from at its previous scheduler entry.
/// Safe now: that interrupt has returned, the CPU is off the old kernel stack.
fn release_prev(s: &mut SchedState, cpu: usize) {
    let p = percpu::cpu(cpu);
    let prev = p.prev_slot.swap(NO_SLOT, Ordering::Relaxed);
    if prev != NO_SLOT {
        if let Some(t) = s.tasks[prev].as_mut() {
            if t.on_cpu as usize == cpu {
                t.on_cpu = NO_CPU;
            }
        }
    }
}

/// Called on syscall entry: a CPU that switched tasks releases the old one without waiting for
/// its next tick, so a task that blocked or yielded can be picked up by other CPUs sooner.
#[inline]
pub fn syscall_entry_hook() {
    if percpu::this().prev_slot.load(Ordering::Relaxed) != NO_SLOT && is_initialized() {
        let mut s = SCHED.lock();
        release_prev(&mut s, percpu::cpu_id());
    }
}

/// Cooperative yield: sets current task to Ready and sleeps until next interrupt.
/// Call from polling loops (ping wait, keyboard read) to avoid busy-spinning.
/// Interrupts are enabled when it returns. No spinlock may be held (checked).
pub fn sys_yield() {
    crate::core::sync::assert_no_locks("sys_yield");
    if is_initialized() {
        if let Some(task) = SCHED.lock().cur() {
            if task.state == TaskState::Running {
                task.state = TaskState::Ready;
            }
        }
    }
    // Sleep until next interrupt (timer, NIC, keyboard, etc.). Not `nomem`: the interrupt
    // that ends the HLT reads and writes memory this function touched.
    unsafe { core::arch::asm!("sti; hlt", options(nostack)) };
}

// ─── Blocking primitives for kernel objects (core/object.rs) ─────────────────────────

/// Run `f` with interrupts disabled, restoring the previous interrupt state afterwards.
pub fn without_interrupts<R>(f: impl FnOnce() -> R) -> R {
    crate::core::sync::without_interrupts(f)
}

/// Put the current task to sleep until `wake(pid)`, a timer deadline (`deadline`, in
/// `timer_ticks`; 0 = none) or any interrupt that ends HLT. Callers loop on their condition.
/// Interrupts must be off on entry and are off again on return. No lock may be held
/// (release it with `IrqSpinLockGuard::unlock_keep_irq_off` and take it again afterwards).
pub fn park(deadline: u64) {
    crate::core::sync::assert_no_locks("park");
    {
        let mut s = SCHED.lock();
        if let Some(t) = s.cur() {
            // A wake-up that arrived since the caller last looked at its condition (another CPU
            // can run between the caller's unlock and this point): do not sleep through it.
            if t.wake_pending {
                t.wake_pending = false;
                return;
            }
            t.state = TaskState::Waiting;
            t.wake_at = deadline;
        }
    }
    // The timer interrupt that follows switches to another task; this one resumes here
    // once it is Ready again. No `nomem`: the interrupt that ends the HLT reads and writes
    // the task table, so the state stores above must not be delayed past it and the loads
    // below must not be hoisted before it.
    unsafe { core::arch::asm!("sti; hlt; cli", options(nostack)) };
    let mut s = SCHED.lock();
    if let Some(t) = s.cur() {
        t.wake_at = 0;
        if t.state == TaskState::Waiting {
            t.state = TaskState::Running;
        }
    }
}

/// Make a Waiting task runnable again.
pub fn wake(pid: TaskId) {
    let mut kick = None;
    {
        let mut s = SCHED.lock();
        if let Some(t) = s.find(pid) {
            if t.state == TaskState::Waiting {
                t.state = TaskState::Ready;
                t.wake_at = 0;
                kick = Some(t.affinity);
            } else if t.state != TaskState::Dead {
                // Not asleep yet (on its way into `park` on another CPU): remember the wake-up.
                t.wake_pending = true;
            }
        }
    }
    if let Some(aff) = kick {
        kick_for_new_task(aff);
    }
}

/// Compare and queue while holding SCHED, so a concurrent store followed by a
/// wake cannot slip between observing the old value and joining the waiters.
pub fn futex_wait(addr: u64, expected: u32, timeout_ms: u64) -> Result<(), crate::core::syscall::SyscallError> {
    use crate::arch::x86_64::idt::timer_ticks;
    use crate::core::syscall::SyscallError;

    let deadline = if timeout_ms == u64::MAX {
        0
    } else {
        // Scheduler ticks are 10 ms. Allow for the partial tick at entry.
        timer_ticks().saturating_add(timeout_ms.div_ceil(10)).saturating_add(1)
    };
    without_interrupts(|| {
        {
            let mut s = SCHED.lock();
            let t = s.cur().ok_or(SyscallError::NoSuchProcess)?;
            if crate::mm::usercopy::read_atomic_u32(addr)? != expected {
                return Err(SyscallError::WouldBlock);
            }
            if timeout_ms == 0 {
                return Err(SyscallError::Timeout);
            }
            t.futex_addr = addr;
            t.futex_deadline = deadline;
            t.futex_timed_out = false;
        }
        loop {
            {
                let mut s = SCHED.lock();
                let t = s.cur().ok_or(SyscallError::NoSuchProcess)?;
                if t.futex_timed_out {
                    t.futex_timed_out = false;
                    t.futex_deadline = 0;
                    t.wake_pending = false;
                    return Err(SyscallError::Timeout);
                }
                if t.futex_addr == 0 {
                    t.futex_deadline = 0;
                    t.wake_pending = false;
                    return Ok(());
                }
                if deadline != 0 && timer_ticks() >= deadline {
                    t.futex_addr = 0;
                    t.futex_deadline = 0;
                    return Err(SyscallError::Timeout);
                }
            }
            park(deadline);
        }
    })
}

/// Wake up to `limit` tasks waiting at this address in the caller's address space.
pub fn futex_wake(addr: u64, limit: u32) -> u32 {
    let mut kicks = [ANY_CPU; MAX_TASKS];
    let mut kick_count = 0;
    let mut woken = 0;
    {
        let mut s = SCHED.lock();
        let Some(cr3) = s.cur().map(|t| t.resources.cr3) else { return 0 };
        for t in s.tasks.iter_mut().flatten() {
            if woken == limit {
                break;
            }
            if t.resources.cr3 != cr3 || t.futex_addr != addr || t.state == TaskState::Dead {
                continue;
            }
            if t.futex_deadline != 0 && crate::arch::x86_64::idt::timer_ticks() >= t.futex_deadline {
                t.futex_addr = 0;
                t.futex_timed_out = true;
                if t.state == TaskState::Waiting {
                    t.state = TaskState::Ready;
                    t.wake_at = 0;
                    kicks[kick_count] = t.affinity;
                    kick_count += 1;
                } else {
                    t.wake_pending = true;
                }
                continue;
            }
            t.futex_addr = 0;
            woken += 1;
            if t.state == TaskState::Waiting {
                t.state = TaskState::Ready;
                t.wake_at = 0;
                kicks[kick_count] = t.affinity;
                kick_count += 1;
            } else {
                t.wake_pending = true;
            }
        }
    }
    for &affinity in &kicks[..kick_count] {
        kick_for_new_task(affinity);
    }
    woken
}

/// Wake tasks whose park deadline has passed. Called from the timer interrupt.
fn wake_expired(s: &mut SchedState) {
    let now = crate::arch::x86_64::idt::timer_ticks();
    for t in s.tasks.iter_mut().flatten() {
        if t.state == TaskState::Waiting && t.wake_at != 0 && now >= t.wake_at {
            t.state = TaskState::Ready;
            t.wake_at = 0;
        }
    }
}

/// Does a task with this pid exist and not yet exited?
pub fn task_alive(pid: TaskId) -> bool {
    SCHED.lock().tasks.iter().flatten().any(|t| t.pid == pid && t.state != TaskState::Dead)
}

/// Scheduler state of a task, if it exists.
pub fn task_state(pid: TaskId) -> Option<TaskState> {
    SCHED.lock().tasks.iter().flatten().find(|t| t.pid == pid).map(|t| t.state)
}

/// Handle table of the running task.
///
/// The object subsystem must hold OBJ for the full borrow.
pub(super) fn current_handles() -> &'static mut crate::core::object::HandleTable {
    let mut s = SCHED.lock();
    let t = s.cur().expect("current task");
    // SAFETY: OBJ serializes the borrow, and the running TCB keeps the Arc alive.
    unsafe { &mut *t.resources.handles.get() }
}

/// Handle table of task `pid`, if it exists. Same rules as `current_handles`.
pub(super) fn handles_of(pid: TaskId) -> Option<&'static mut crate::core::object::HandleTable> {
    let mut s = SCHED.lock();
    let t = s.find(pid)?;
    // SAFETY: OBJ serializes the borrow and the reaper must acquire OBJ after
    // removing this TCB and before consuming its Arc.
    Some(unsafe { &mut *t.resources.handles.get() })
}

/// Run `f` on the running task's file descriptor table. SCHED is held and interrupts are
/// off: `f` must only touch the table (no I/O, no other locks).
pub fn with_current_fds<R>(f: impl FnOnce(&mut crate::core::fd::FdTable) -> R) -> R {
    let mut s = SCHED.lock();
    let t = s.cur().expect("current task");
    let mut state = t.resources.state.lock();
    f(&mut state.fds)
}

/// A task that holds a file open whose path `f` accepts. SCHED is held: `f` only compares.
pub fn who_has_open(f: &dyn Fn(&str) -> bool) -> Option<TaskId> {
    SCHED.lock().tasks.iter().flatten().find(|t| t.resources.state.lock().fds.any_path(f)).map(|t| t.pid)
}

/// Rights of the running task (core/rights.rs). Before the scheduler starts: everything.
pub fn current_rights() -> alloc::sync::Arc<crate::core::rights::Rights> {
    let found = SCHED.lock().cur().map(|t| t.rights.clone());
    found.unwrap_or_else(|| alloc::sync::Arc::new(crate::core::rights::Rights::full()))
}

/// Rights of another task. None: there is no such task.
pub fn rights_of(pid: u32) -> Option<alloc::sync::Arc<crate::core::rights::Rights>> {
    let s = SCHED.lock();
    s.tasks.iter().flatten().find(|t| t.pid == pid)
        .or_else(|| s.tasks.iter().flatten().find(|t| t.resources.pid == pid))
        .map(|t| t.rights.clone())
}

/// Replace the rights of the running task (an answer of the user, a login).
pub fn set_current_rights(r: alloc::sync::Arc<crate::core::rights::Rights>) {
    let old = SCHED.lock().cur().map(|t| core::mem::replace(&mut t.rights, r));
    drop(old); // outside the lock
}

/// Record the Reply object (+1) the running task is blocked on (0 = none), so the reaper
/// can release it if the task dies while waiting.
pub fn set_ipc_wait(v: u32) {
    if let Some(t) = SCHED.lock().cur() {
        t.ipc_wait = v;
    }
}

/// Replace the running task's I/O permission bitmap and load it into the TSS now.
pub fn set_current_io_bitmap(bm: alloc::vec::Vec<u8>) {
    let mut s = SCHED.lock();
    if let Some(t) = s.cur() {
        t.io_bitmap = bm;
        crate::arch::x86_64::gdt_simple::load_io_bitmap(t.pid, &t.io_bitmap, true);
    }
}

/// Like `wait_pid`, but gives up after `ticks` (100 Hz) and kills the task, so a broken
/// test cannot hang the boot. Returns None on timeout.
pub fn wait_pid_timeout(pid: TaskId, ticks: u64) -> Option<i64> {
    let deadline = crate::arch::x86_64::idt::timer_ticks() + ticks;
    loop {
        if !task_alive(pid) {
            return exit_code(pid);
        }
        if crate::arch::x86_64::idt::timer_ticks() >= deadline {
            exit_pid(pid);
            return None;
        }
        sys_yield();
    }
}

/// Preempt the current task. Called from the timer ISRs and from the ring-3 fault path.
///
/// `saved_state` points at the interrupted GPR + iretq frame. `fx_area` points at the
/// XSAVE/FXSAVE image the ISR stub will restore on return, or is null when the stub does not
/// save FPU state (the exception path), in which case the next task's state is loaded here.
pub fn on_timer_irq(saved_state: *mut u8, fx_area: *mut u8) {
    pass(saved_state, fx_area, true);
}

/// Reschedule IPI: another CPU made a task runnable. Same pass as a timer tick, without the
/// tick accounting.
pub fn on_ipi(saved_state: *mut u8, fx_area: *mut u8) {
    pass(saved_state, fx_area, false);
}

fn pass(saved_state: *mut u8, fx_area: *mut u8, tick: bool) {
    if !is_initialized() {
        return;
    }
    let me = percpu::this();
    let cpu = me.cpu_id.load(Ordering::Relaxed) as usize;

    // Dead tasks are torn down before the table lock is taken (teardown takes other locks).
    // Only the boot CPU reaps: teardown calls into the legacy subsystems (screen, keyboard,
    // audio) that must not run on the other CPUs.
    if cpu == 0 {
        reap_dead();
    }

    // A CPU that already holds SCHED (a kernel fault path) must not wait for it; other CPUs
    // hold it only briefly, so wait.
    if me.held.load(Ordering::Relaxed) & (1u64 << crate::core::sync::rank::SCHED) != 0 {
        return;
    }
    let mut guard = SCHED.lock();
    let s = &mut *guard;

    release_prev(s, cpu);
    if tick {
        wake_expired(s);
        me.ticks.fetch_add(1, Ordering::Relaxed);
    }
    let cur_slot = me.cur_slot.load(Ordering::Relaxed);
    if tick {
        if cur_slot < IDLE_SLOTS {
            me.idle_ticks.fetch_add(1, Ordering::Relaxed);
        } else {
            me.busy_ticks.fetch_add(1, Ordering::Relaxed);
        }
    }
    if let Some(cur) = s.tasks[cur_slot].as_mut() {
        if tick {
            cur.cpu_ticks = cur.cpu_ticks.saturating_add(1);
        }

        // Jitter Elimination: Compute tasks are not preempted by timer
        // unless they've exceeded their massive quantum (1000 ticks)
        let is_compute = cur.priority == Priority::Compute;
        let quantum_exceeded = tick && (cur.cpu_ticks % 1000) == 0;
        let force_preempt = !is_compute || quantum_exceeded;
        // A task that has to leave this CPU (killed, or pinned to another CPU) is always switched.
        let must_leave = cur.state == TaskState::Dead
            || !(cur.affinity == ANY_CPU || cur.affinity as usize == cpu);

        if !must_leave && (!force_preempt || cur.preemption_disabled) {
            // Skip context switch: just return and continue execution
            return;
        }

        cur.stack_pointer = saved_state as u64;
        let src = saved_state as *const u64;
        for i in 0..FRAME_WORDS {
            // SAFETY: the ISR stub saved FRAME_WORDS words at saved_state.
            cur.frame[i] = unsafe { *src.add(i) };
        }
        cur.has_frame = true;
        if !fx_area.is_null() {
            // SAFETY: fx_area is the XSAVE image the stub saved; fx is large enough.
            unsafe {
                core::ptr::copy_nonoverlapping(fx_area, cur.fx.0.as_mut_ptr(), crate::arch::x86_64::init::xsave_area_size());
            }
        }
        if cur.state == TaskState::Running {
            cur.state = TaskState::Ready;
        }
    }

    let next_slot = match next_ready_slot(s, cpu) {
        Some(n) => n,
        None => {
            if let Some(cur) = s.tasks[cur_slot].as_mut() {
                cur.state = TaskState::Running;
            }
            return;
        }
    };

    if next_slot == cur_slot {
        if let Some(cur) = s.tasks[cur_slot].as_mut() {
            cur.state = TaskState::Running;
        }
        return;
    }

    let from_user = s.tasks[cur_slot].as_ref().map_or(false, |t| t.kstack_phys != 0);
    me.cur_slot.store(next_slot, Ordering::Relaxed);
    // The old task stays `on_cpu` until this CPU's next scheduler entry (see the header).
    me.prev_slot.store(cur_slot, Ordering::Relaxed);
    me.switches.fetch_add(1, Ordering::Relaxed);
    me.idle.store(next_slot < IDLE_SLOTS, Ordering::Relaxed);
    if let Some(next) = s.tasks[next_slot].as_mut() {
        if from_user && next.kstack_phys != 0 {
            USER_TO_USER_SWITCHES.fetch_add(1, core::sync::atomic::Ordering::Relaxed);
        }
        next.state = TaskState::Running;
        next.on_cpu = cpu as u8;
        next.last_cpu = cpu as u8;
        if next.pin_until_run {
            // First dispatch: the creator has finished setting the task up.
            next.pin_until_run = false;
            next.affinity = ANY_CPU;
        }

        let cr3 = next.resources.cr3;
        if cr3 != 0 && cr3 != current_cr3() {
            // Refresh kernel upper-half entries in the target PML4 so that any dynamic
            // kernel mappings added after this task was spawned are visible immediately.
            // Without this, a stale PML4 causes #PF 0x0 (not-present, kernel).
            if crate::mm::r#virtual::is_initialized() {
                crate::mm::r#virtual::sync_kernel_mappings(cr3);
            }
            // Published before the switch: a TLB shootdown that finds this CPU on the old
            // root only sends a flush too many, one that finds the new root gets its flush.
            me.cur_cr3.store(cr3 & ADDR_MASK, Ordering::SeqCst);
            write_cr3(cr3);
        }

        if next.has_frame {
            let dst = saved_state as *mut u64;
            for i in 0..FRAME_WORDS {
                // SAFETY: same frame the stub will pop on return.
                unsafe { *dst.add(i) = next.frame[i] };
            }
        }

        if next.kstack_top != 0 {
            crate::arch::x86_64::gdt_simple::set_tss_rsp0(next.kstack_top);
            crate::core::syscall::set_kernel_stack(next.kstack_top);
            // Ring-3 task: its own I/O permissions (none for most tasks).
            crate::arch::x86_64::gdt_simple::load_io_bitmap(next.pid, &next.io_bitmap, false);
            // SAFETY: fs_base is 0 or a user address set by syscall 380.
            unsafe {
                core::arch::asm!("wrmsr", in("ecx") 0xC000_0100u32, in("eax") next.fs_base as u32,
                    in("edx") (next.fs_base >> 32) as u32, options(nomem, nostack, preserves_flags));
            }
        }

        if fx_area.is_null() {
            // The exception stub does no restore on the way out: load the state now.
            unsafe { crate::arch::x86_64::init::restore_fpu_state(next.fx.0.as_ptr()) };
        } else {
            // SAFETY: the stub restores this image on return.
            unsafe {
                core::ptr::copy_nonoverlapping(next.fx.0.as_ptr(), fx_area, crate::arch::x86_64::init::xsave_area_size());
            }
        }
    }
}

/// Start of the mmap area in every user address space.
const MMAP_BASE: u64 = 0x0000_1000_0000_0000;
/// mmap area ends here (well below the top of user space, leaving room for stacks).
const MMAP_LIMIT: u64 = 0x0000_7000_0000_0000;

/// The current task's address space, if it is a ring-3 task with its own one.
pub fn current_user_cr3() -> Option<u64> {
    SCHED.lock().cur().filter(|t| t.kstack_phys != 0).map(|t| t.resources.cr3)
}

/// Reserve `pages` pages of virtual address space for mmap in the current ring-3 task.
/// Leaves an unmapped guard page after each reservation.
pub fn reserve_user_range(pages: u64) -> Option<u64> {
    let mut s = SCHED.lock();
    let t = s.cur().filter(|t| t.kstack_phys != 0)?;
    let mut state = t.resources.state.lock();
    if state.mmap_next == 0 {
        state.mmap_next = MMAP_BASE;
    }
    let start = state.mmap_next;
    let end = start.checked_add((pages + 1) * crate::mm::physical::FRAME_SIZE)?;
    if end > MMAP_LIMIT {
        return None;
    }
    state.mmap_next = end;
    Some(start)
}

/// Context switches directly between two ring-3 tasks (for diagnostics and tests).
pub static USER_TO_USER_SWITCHES: core::sync::atomic::AtomicU64 = core::sync::atomic::AtomicU64::new(0);

pub fn set_preemption_disabled(disabled: bool) {
    if let Some(t) = SCHED.lock().cur() {
        t.preemption_disabled = disabled;
    }
}

pub fn set_is_vfs_server(is_server: bool) {
    if !is_server { return; }
    grant_capability(current_pid(), Capability::VfsServer);
}

pub fn set_med_id(med_id: u64) {
    if let Some(t) = SCHED.lock().cur() {
        t.med_id = Some(med_id);
    }
}

pub fn get_tasks(out: &mut [TaskSnapshot]) -> usize {
    let s = SCHED.lock();
    let mut n = 0usize;
    for (slot, task) in s.tasks.iter().enumerate() {
        let task = match task {
            Some(t) if slot == 0 || slot >= IDLE_SLOTS => t,
            _ => continue, // empty slot, or the idle task of an application processor
        };
        if n >= out.len() {
            break;
        }
        if task.state == TaskState::Dead {
            continue;
        }
        out[n] = TaskSnapshot {
            pid: task.pid,
            priority: task.priority,
            state: task.state,
            cr3: task.resources.cr3,
            cpu_ticks: task.cpu_ticks,
            memory_bytes: task.memory_bytes,
            name: task.name,
            name_len: task.name_len,
        };
        n += 1;
    }
    n
}

pub fn name_from_snapshot(s: &TaskSnapshot) -> &str {
    let len = s.name_len as usize;
    if len == 0 {
        "task"
    } else {
        core::str::from_utf8(&s.name[..len]).unwrap_or("task")
    }
}
