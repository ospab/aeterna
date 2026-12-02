# Kernel internals

This page covers how the kernel keeps shared state consistent, and how tasks, handles, file
descriptors and console input work. Source: `core/`, `mm/`, `vfs/`.

## Locks

All primitives are in `core/sync.rs`.

| Type | Use |
|---|---|
| `IrqSpinLock<T>` | Disables interrupts, then takes an atomic lock. Safe to share with interrupt handlers. |
| `Mutex<T>` | Task context only. Yields the CPU while contended, so sections may be long. |
| `OnceCell<T>` | A global written once and read without a lock (heap start, memory info). |
| `IrqCounter` | A counter or index shared with interrupt handlers. A plain relaxed atomic. |
| `irq_save` / `irq_restore` / `without_interrupts` | A bare interrupt-off section, no data attached. |

`static mut` is not used for shared state in `core/`, `mm/` and `vfs/`. What remains
(driver register blocks, NIC rings, the TCP table) is touched only from one context, or
under the `NET_BUSY` rule described below.

### Rules

1. A holder of an `IrqSpinLock` is never interrupted on its own CPU. An interrupt handler may
   therefore take any lock that task code takes. The held ranks are tracked per CPU. A CPU
   that spins on a lock also serves TLB flush requests (see [SMP](#smp)).
2. Keep the section short. No I/O, no waiting, no `sys_yield`, no `park` with a lock held.
   The kernel panics if a task sleeps while holding a spinlock.
3. Locks have a rank. Take them in increasing rank order. The kernel tracks the held ranks and
   panics on a violation, on recursion, and when a lock stays held for about 200 million spins.
4. HEAP is the innermost lock, so allocating while holding any other lock is allowed. Code
   inside the allocator must not take any other lock.
5. `Mutex` is for sections that call into the VFS or a disk. Never use it from an interrupt
   handler, and never wait for the contender inside the section.
6. Use `try_lock` in a handler that can also run from a fault path (panic, page fault).

### Ranks

| Rank | Lock | Protects |
|---|---|---|
| 5 | OBJ | kernel objects and handle tables |
| 10 | SCHED | task table, per-task file descriptor table |
| 15 | VFS | mount table, disk-sync state |
| 20 | DEV | state shared with interrupt handlers: keyboard paste ring, console stdin, ARP and DNS caches, UDP mailboxes |
| 22 | TIME | clock state |
| 25 | NUMA | node table |
| 30 | VMM | page-table edits |
| 35 | PMM | frame bitmap |
| 40 | HEAP | kernel heap |

If you add a lock, pick the rank by what it calls while held. A lock that allocates must be
below HEAP; one that maps pages must be below VMM.

### Network stack

The packet path and the NIC drivers still run lock-free. Their rule is `NET_BUSY`: task code
that touches the rings or the TCP table raises the counter (`BusyGuard`, `poll_rx`,
`send_raw`), and the NIC interrupt handler acknowledges the device but does not drain the
receive ring while the counter is non-zero. Data that both a handler and a task read, such as
the ARP and DNS caches and the UDP mailboxes, are behind `IrqSpinLock`.

## Scheduler

`core/scheduler/mod.rs`. One run queue over a table of task control blocks (16 slots for the idle
tasks of the CPUs, 64 for the others), preemptive, driven by the local APIC timer of each CPU.
Equal priorities are served round-robin. Several CPUs: see [SMP](#smp).

A task is either a kernel thread (ring 0, created by `spawn_named`) or a ring-3 process
(created by `spawn_user_task`). The ring never depends on the priority.

Each task has:

- its own kernel stack (16 KiB), so a blocking system call is safe; the scheduler sets
  `TSS.RSP0` and the SYSCALL stack on every switch;
- an XSAVE (or FXSAVE) area for FPU and SIMD state;
- an address space, for ring-3 processes;
- a handle table and a file descriptor table (below);
- a state: Ready, Running, Waiting, Dead.

`park(deadline)` puts the running task to sleep until `wake(pid)` or the deadline. The idle
loop reaps dead tasks: it takes them off the table and frees the kernel stack, the address
space, owned pages and handles (`teardown`). The file descriptor table is dropped with the
task control block, which closes every descriptor.

`SCHED` is held only while the table is read or changed. Never call into the VFS or the
allocator of another subsystem from inside `with_current_fds`.

## SMP

Every CPU of the MADT runs tasks. Files: `arch/x86_64/smp.rs` (start-up, IPIs, TLB shootdown),
`percpu.rs` (per-CPU block), `core/scheduler/mod.rs`. `smp=off` (or `nosmp`) on the kernel command
line keeps one CPU; `smp=N` limits the count. The boot log shows `CPUs: N online`.

### Start-up

The boot CPU (BSP) starts the application processors (APs) with INIT and two SIPIs, one CPU at a
time, after the scheduler, SYSCALL MSRs and memory protection are set up. Four pages below 1 MiB
are reserved from the boot memory map: the real-mode trampoline (code, GDT, data) and a
temporary PML4, PDPT and PD. The AP goes from real mode to long mode on those tables (identity map
of the first 2 MiB plus the kernel half), copies CR0, CR4 and XCR0 from the BSP, and calls
`ap_main` on its own 64 KiB stack. `ap_main` loads the kernel PML4, its own GDT and TSS, GS,
the shared IDT, the SYSCALL MSRs, starts its local APIC timer (periodic, 1 kHz), creates its
idle task and idles in `hlt`. An AP that does not report within 1.5 s is skipped with a warning
and the boot continues. Only xAPIC is driven; a CPU with an APIC id above 254 is skipped.

### Per-CPU data

`PerCpu` (`percpu.rs`) is reached through GS. The GS rule is unchanged: kernel code runs with
`GS.base` = the block of its CPU, `KERNEL_GS_BASE` holds the user value (0), every entry from
ring 3 does `swapgs` and every return to ring 3 swaps back. Fields at fixed offsets are read by
assembly: kernel stack (gs:0), user RSP scratch (gs:8), self pointer (gs:16), CPU id (gs:24).
The block also holds the held-lock mask of the CPU (the lock rank check is per CPU), the slot of
the running task, the loaded CR3 (for TLB shootdown) and the statistics shown in `/proc/stat`.
Every CPU has its own GDT and TSS (and I/O permission bitmap). The IDT is shared.

Time: the 100 Hz tick counter, the PIT and the audio hook belong to the BSP. The local APIC
timer of the other CPUs only enters the scheduler.

### Scheduling

One run queue: the task table under `SCHED`. Each CPU has its own idle task in the slot that
equals its number (slots 0 to 15; slot 0 is the boot task, which also runs the console); other
tasks use slots 16 and up (64 of them). Rules:

- A task runs on one CPU at a time. `on_cpu` is set when a CPU switches to it. It is cleared
  by that CPU at its next scheduler entry (timer tick, IPI or system call), not at the switch,
  because until the interrupt that switched away has returned, the CPU is still on the old
  task's kernel stack. A dead task is reaped only when `on_cpu` is clear, so its stack is never
  freed under a CPU.
- `affinity` restricts a task to one CPU. Kernel threads and the boot task are pinned to the BSP.
  Ring-3 tasks run anywhere. A task created with interrupts off (`elf::spawn_with_handles`
  installs its handles that way) is pinned to the creating CPU until its first dispatch.
- Waking a task, or creating one, sends a reschedule IPI (vector 0xF0) to an idle CPU that may
  run it. Otherwise it is picked up at the next tick (at most 1 ms).
- Only the BSP reaps dead tasks (teardown calls into legacy subsystems).

### Legacy subsystems stay on the BSP

The shell, VFS, network stack, drivers, framebuffer console, keyboard, audio and the ring-3
driver interfaces use global state (`static mut`, port I/O pairs, rings shared with interrupt
handlers) that is safe only on one CPU. All interrupts are routed to the BSP. Instead of a big
kernel lock, which would not protect against the interrupt handlers, the kernel keeps all of that
code on the BSP, so it sees exactly the concurrency it had on one CPU (preemption by other tasks
and by interrupt handlers, nothing more):

- kernel threads and the boot task are pinned to the BSP;
- a ring-3 task that makes a system call that reaches a legacy subsystem moves itself to the BSP
  first (`needs_boot_cpu` and `migrate_to_bsp`) and stays pinned there. Such calls are read,
  write, open, close, seek, spawn, sleep, screen, keyboard, audio, driver and PCI calls, IRQ and
  I/O port handles, and everything not listed next;
- the calls that run on any CPU are: exit, yield, getpid, waitpid, preempt control, mmap, munmap,
  sysinfo, uptime, get_tasks, capability and MED calls, clock, and the kernel object calls
  (handles, channels, notifications, process and thread, memory regions: 200 to 245). They take
  `SCHED`, `OBJ`, `PMM` and `VMM` only;
- a fault in a ring-3 task on another CPU only logs on serial and kills the task (the screen
  report is drawn by the BSP only).

A program that only computes and uses IPC and shared memory therefore runs on every CPU. A program
that prints runs on the BSP from its first `write`.

### TLB shootdown

A CPU that removes user mappings (`munmap`, `mem_unmap`) calls `vmm::tlb_shootdown(cr3)` before the
frames are reused. Each CPU publishes the root it runs; the CPUs on that root get an IPI (vector
0xF1), flush and acknowledge, and the caller waits. A CPU that spins on a lock with interrupts
off serves pending flush requests in the spin loop, so a sender holding a lock cannot deadlock
with it. Address space teardown needs no shootdown: the task is dead and not on any CPU.

### Panic

A panicking CPU sends a stop IPI (vector 0xF2) to the others before it prints the report. Serial
output is serialized by a flag, so lines from different CPUs do not mix.

### Checks

At boot, with more than one CPU online, the ring-3 self-test runs busy tasks that report the APIC
ids they ran on (`CPUID`), a spawn/exit stress across CPUs, and a TLB shootdown round trip. The
frame and object leak checks at its end cover them. `/proc/stat` shows busy and idle ticks,
switches, IPIs and TLB flushes per CPU, `/proc/cpuinfo` one block per CPU, `/proc/tasks` the CPU
of each task.

### Still single-CPU

Anything under `drivers/`, `net/`, `fs/`, `src/` (terminal, installer, tomato, xhci) and the
framebuffer keeps its `static mut` state and runs on the BSP only. Removing that restriction needs
real locks in those subsystems; it is the rest of ROADMAP item 6. The IRQ handlers are not
spread over CPUs either.

## Interrupts

`arch/x86_64/irq.rs` (routing), `apic.rs` (local APIC), `pic.rs` (8259), `src/acpi/` (MADT, `_PRT`).

- Boot starts on the 8259 PIC (needed for the TSC calibration). After ACPI and PCI,
  `irq::init` reads the MADT. With an I/O APIC it moves every unmasked PIC line to the I/O
  APIC (ISA IRQ n keeps vector 0x20 + n; the MADT source overrides decide the GSI, trigger and
  polarity, for example IRQ 0 on GSI 2), masks both PICs and logs `[IRQ] I/O APIC mode`. With
  no MADT, no I/O APIC or no local APIC it stays on the PIC and logs why.
- The local APIC timer becomes the tick source: periodic, 1 kHz on vector 0x30; every tenth
  tick advances the 100 Hz counter. The PIT is masked then (`PIT_ALIVE` false), as it already
  was on machines without PIT interrupts. A PIT that does not tick through the I/O APIC is
  reported in the log. There is no HPET code.
- Vectors: 0x20 to 0x2F ISA IRQs, 0x30 APIC timer, 0x40 to 0xEF dynamic (one 16-byte stub each,
  all enter `irq_common`, which saves the registers and FPU state like the other IRQ stubs),
  0xFF spurious. A dynamic vector is a GSI above 15, an MSI or an MSI-X vector.
- API: `irq::route_gsi(gsi, trigger, polarity)`, `irq::alloc_msi(bus, dev, func, count)`,
  `irq::register(vector, name, handler, ctx)` (up to four handlers share a vector),
  `irq::unregister`, `irq::mask_gsi/unmask_gsi`, `irq::eoi`. Kernel drivers usually call
  `irq::setup_device_irq(bus, dev, func, name, handler)`: it tries MSI-X, then MSI, then INTx
  and returns the mode. `irq::release_device` undoes it. Handlers run with interrupts off and
  must not block.
- MSI/MSI-X: address `0xFEE00000 | apic_id << 12`, data = vector, edge. The MSI-X table is
  mapped uncached in a kernel window. Ring-3 drivers get vectors through the Interrupt
  objects of `irq_alloc_msi` ([System call ABI](syscall-abi.md)).
- INTx: `irq::attach_pci_intx` takes the GSI from a static scan of the DSDT `_PRT` (QEMU) and
  otherwise from the interrupt line register. The kernel has no AML interpreter, so on most
  real machines the second path is used and may be wrong; then a driver gets no interrupts
  and has to poll. Only PCI bus 0 is covered by the `_PRT` scan.
- Drivers: virtio-net uses MSI-X, e1000, RTL8139, RTL8169 and PCnet use INTx. AHCI, NVMe,
  xHCI and HDA are polled and do not use interrupts. The PS/2 keyboard and mouse and the COM2
  ring-3 demo use ISA IRQs through the I/O APIC.
- `irqstat` (and `/proc/interrupts`) lists vector, source (GSI, MSI or MSIX with the PCI
  address), CPU (always 0: every interrupt is routed to the boot CPU), count and name.

## Objects and handles

`core/object.rs`. Each process has a handle table of up to 256 entries. A handle is
`(generation << 16) | (slot + 1)`, carries rights and refers to an object: Process, Thread,
Channel, Notification, Reply, MemoryRegion, MmioRegion, Interrupt, IoPortRange or Resource.
An object lives while a handle or an in-flight message refers to it. Process exit closes all
its handles. Details and numbers: [System call ABI](syscall-abi.md).

## File descriptors

`core/fd.rs`. Every task has its own table in its control block.

- fd 0, 1, 2 are stdin, stdout and stderr. They always exist, are not stored in the table and
  cannot be closed. The system call layer routes them to the console (or to the shell's pipe
  or redirect).
- fd 3 and up are VFS files. An entry holds the absolute path, the offset and the access mode.
  The table holds at most 64 descriptors including the three standard ones.
- `open`, `read`, `write`, `seek` and `close` in `vfs/mod.rs` look up the descriptor of the
  calling task with `with_current_fds`, copy what they need, and do the file I/O after the
  scheduler lock is released.
- A new process starts with an empty table. A kernel thread has a table as well; DOOM uses
  its own and closes leftovers with `close_all_vfs_fds`.

A descriptor does not survive its process: when the task is reaped, its table is dropped. The
offset is per descriptor, so two processes reading the same file do not disturb each other.

## Console input for ring-3 programs

`read(0, ...)` in a program started by the shell goes through `syscall_read`:

1. If the shell's stdin is a pipe or a here-string, the data comes from there. An exhausted
   source returns 0 (end of input).
2. Otherwise `core/stdin.rs` runs a line discipline over the keyboard. The call sleeps
   (yielding the CPU) until a line is complete, then returns up to `len` bytes of it. The rest
   stays for the next read, so a program may read one byte at a time.

Editing keys while the line is typed:

| Key | Effect |
|---|---|
| Enter | ends the line; the newline is part of the data |
| Backspace | removes the last character |
| Ctrl+U | removes the whole line |
| Ctrl+D | on an empty line: end of input (read returns 0); otherwise ends the line without a newline |
| Ctrl+C | echoes `^C` and drops the line; see below |

Typed characters are echoed straight to the console, not through the shell's stdout, so a
redirect does not swallow the echo. Only printable ASCII is accepted; a line is at most 1024
bytes.

Ctrl+C: the keyboard interrupt handler sets a flag when it sees the key. The shell waits for
its foreground program in a loop (`run_elf` in `src/userspace/plum/exec.rs`), notices the flag
and kills the process with signal 9; the exit status is 130. The blocked `read` never
returns to the program. The stdin state belongs to one pid and is cleared when another process
reads, so leftover input of a killed program is not given to the next one.

When no ring-3 program is in the foreground, the shell reads the keyboard itself with its own
line editor (history, completion, Ctrl+A/E/K/W). The two paths do not share state.

## Boot tests

`core/selftest.rs` runs with the kernel parameter `selftest=sched` (or `selftest=all`). It checks
the lock rules and runs several tasks on their own descriptor tables under preemption. The
ring-3 tests in `src/main.rs` check that no frames stay allocated after the test processes exit.
With more than one CPU online they also run the SMP checks (see [SMP](#smp)).
