# Architecture

ospab.os is moving from a monolithic kernel to a microkernel. This page describes the
system as it is now and marks what is still to move. The plan is in [ROADMAP.md](../../ROADMAP.md).

## Boot flow

1. Firmware to loader. ospab-boot is the only loader. It has a BIOS and a UEFI front-end
   (`boot/bios`, `boot/uefi`, shared code in `boot/common`). It reads its config `ospab.cfg`, shows
   a menu, loads the kernel ELF and modules from FAT or ISO9660 and sets up page tables. It takes
   the memory map and framebuffer (GOP or VBE) from the firmware and jumps to the kernel. See
   [Boot](boot.md).
2. Boot contract. Both front-ends pass a `BootInfo` structure
   (`arch/x86_64/boot/ospab_proto.rs`: physical addresses only, no firmware types) with the magic
   `OSPABOOT` in RSI. The kernel boots only this way. `arch/x86_64/boot/` turns it into the types
   the rest of the kernel uses (`types.rs`).
3. Kernel start (`src/main.rs`), in this order: CPU tables, interrupts, timers and the clock;
   memory (frames, heap, paging); ACPI; PCI; scheduler and system calls; the other CPUs;
   filesystem; storage and
   persistence; USB, GPU, audio, NVMe; network; shell. Then, unless the command line says
   `mode=installer`: ring-3 self-test, `devmgr`, `seed`, console.

## Address space

| Range | Contents |
|---|---|
| `0x0000_0000_0040_0000` | user program image (static ELF linked at 4 MiB) |
| user stack and `mmap` area | per process |
| `0xFFFF_8000_0000_0000` | direct map of physical memory (HHDM) |
| `0xFFFF_FFFF_8020_0000` | kernel image |

Every process has its own page tables. The kernel half is shared and marked supervisor-only.
Pages owned by a process are freed when it exits. SMEP and SMAP are on when the CPU has them. The
kernel touches user memory only through `copy_from_user` and `copy_to_user`, which turn a bad
pointer into an error instead of a crash.

## Rings and entry

- System calls use `SYSCALL`/`SYSRET`. The entry stub switches to the current task's kernel stack
  through GS.
- Interrupts from ring 3 take the kernel stack from `TSS.RSP0`, which the scheduler updates on
  every switch.
- An exception in a ring-3 task kills that task, not the kernel.

## Scheduling

The scheduler is preemptive and runs off the PIT (100 Hz) and the local APIC timer. Each task has
its own kernel stack and FPU/SIMD area. The context switch uses XSAVE when available (with AVX
state) and FXSAVE otherwise. A blocking call parks the task until it is woken or its deadline
passes.

All CPUs of the machine run tasks (SMP). The boot CPU starts the others with INIT and SIPI; each
has its own GDT/TSS, per-CPU block (reached through GS) and local APIC timer, and its own idle
task. There is one run queue under one lock. Kernel threads, the boot task (which runs the
console) and the legacy subsystems stay on the boot CPU, and so do all interrupts. A ring-3 task
that makes a system call into a legacy subsystem moves to the boot CPU; tasks that compute and use
IPC and shared memory run on any CPU. `smp=off` on the kernel command line keeps one CPU. Details:
[Kernel internals](kernel.md#smp).

## Kernel objects, handles and IPC

The objects are Process, Thread, Channel, Notification, Reply, MemoryRegion, MmioRegion,
Interrupt, IoPortRange, Resource and PciDevice. Each process has a handle table.
A handle carries rights (read, write, duplicate, transfer) and a generation, so stale handles are
refused.

- Synchronous IPC: `call` sends a message (up to 128 bytes and 4 handles) and blocks for the
  reply. The server gets the message from `recv` together with a one-shot Reply object.
- One-way send goes into a short queue. Notifications are a 32-bit signal mask.
- Handles move between processes inside messages, and only with the transfer right.

Numbers and registers are in [System call ABI](syscall-abi.md). The safe Rust API is in
`user/liboos/src/ipc.rs`.

Shared memory, interrupts, I/O ports and device memory are handles too. `devmgr` claims PCI
functions and starts driver packages in ring 3 with handles for their own device only
([Drivers in ring 3](dev/drivers.md)). There is no GUI compositor server yet.

## Processes

A process is a task with its own address space, a handle table and a table of file
descriptors. There is no `fork`; a process starts another with `spawn` (call 404): the kernel
loads an ELF file from the VFS and gives the child only the descriptors the caller names,
plus the arguments and environment. `wait` (405) collects the child's exit status. The call
numbers are in [System call ABI](syscall-abi.md); the code is `core/proc.rs`, `core/fd.rs`,
`core/pipe.rs` and `core/syscall/process.rs`.

- File descriptors. A descriptor is a slot that points to a shared open-file object: the
  console, an open VFS file or one end of a pipe. `dup` and `spawn` add slots that point to
  the same object, so the file offset is shared. The close-on-exec flag belongs to the slot.
  The object is closed when its last slot goes away, and a dying process drops its table.
- Pipes. A 16 KiB buffer between a read end and a write end. Readers sleep while it is empty,
  writers while it is full, through the scheduler's park and wake. End of input when every
  write end is closed; a write with no reader fails with PeerClosed.
- Parent and child. `core/proc.rs` keeps (pid, parent, exit status) for every child started
  by `spawn`, up to 256. When a process exits, its children are adopted by `seed` (the
  subreaper) or by nobody; a child with nobody is forgotten at exit.
- Start order. The kernel runs the boot self-tests (including `user/proctest`, which checks
  all of the above and that no frame, object or pipe is left behind), starts `devmgr` and then
  `seed`. `seed` (`user/seed`) reads `/etc/seed.conf`, starts the services listed there with
  the console as stdin, stdout and stderr, and restarts those marked `restart`. If the image
  has no `seed`, the kernel logs a warning and boots as before.
- Not yet: `execve`, signals, a working directory that the kernel knows about. The shell
  `plum` still runs in ring 0 and starts programs itself; moving it and the console into ring 3
  (ROADMAP item 15) builds on `spawn`, pipes and `wait`.

## What still runs in ring 0

The shell and coreutils, `grape`, `tomato`, DOOM, the network stack, the filesystem, the console
and most drivers run inside the kernel today. Ring 3 has `seed`, `devmgr`, the e1000 and
RTL8139 driver packages (the in-kernel drivers are used when no package is installed) and the
programs from packages, which can start other programs themselves (`spawn`). Only one CPU is
used: the ACPI MADT is read for interrupt routing, the other processors are not started.

## Filesystem and persistence

The root is a copy-on-write overlay: a read-only base layer with the system files and a writable
upper layer. With an `AETERNA` partition the upper layer is an AeternaFS v2 volume
([aeternafs.md](aeternafs.md)): a copy-on-write filesystem with checksums and atomic commits, over
the AHCI, NVMe, virtio-blk or ATA driver. Changes are committed a few seconds after the last write,
by `sync`, and before reboot or power-off; after a power cut the volume mounts at the last commit.
Without a disk (live ISO) the upper layer is a RamFS. `/proc` and `/sys` are virtual.

## Time

The system clock is a signed 64-bit count of nanoseconds since 2012-08-09 00:00:00 UTC (the
ospab epoch). It starts from the CMOS RTC, NTP corrects it and the TSC advances it. Unix time
appears only at the edges: NTP, TLS, HTTP and file systems.
