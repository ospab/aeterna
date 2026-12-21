# System call ABI: objects, handles, IPC

Implementation: `core/object.rs` (logic), `core/syscall/objects.rs` (glue); program wrappers are
in `user/liboos/src/ipc.rs` (IPC), `user/liboos/src/mem.rs` (memory regions) and
`user/liboos/src/hw.rs` (interrupts, I/O ports, DMA). Other calls (write, mmap, ...) are in `core/syscall/mod.rs`.

## Convention

`SYSCALL`: number in `RAX`, arguments in `RDI, RSI, RDX, R10, R8`, result in `RAX`.
`RCX` and `R11` are clobbered. A negative result is an error:

| Code | Name | Meaning |
|---|---|---|
| -1 | InvalidSyscall | no such call |
| -2 | PermissionDenied | the handle lacks a required right |
| -3 | InvalidArgument | bad argument (length > 128, duplicate handle, ...) |
| -5 | Busy | the channel queue is full |
| -6 | OutOfMemory | no frames, no free virtual range, object table full |
| -7 | NotSupported | the object cannot do this (e.g. `mem_phys` of anonymous memory) |
| -9 | NoSuchProcess | |
| -10 | BadAddress | pointer outside the process address space |
| -11 | BadHandle | value not in the table (never issued, closed or stale) |
| -12 | WrongType | the handle refers to an object of another type |
| -13 | PeerClosed | the other side is gone (channel closed, Reply dropped) |
| -14 | TableFull | the process handle table is full (256) |
| -15 | Timeout | the wait timed out |
| -16 | WouldBlock | a non-blocking pipe call could not proceed |
| -17 | NoChild | `wait`: the caller has no such child |

## Handles and rights

A handle is a `u32`: `(generation << 16) | (slot + 1)`; 0 is invalid. A closed slot gets a new
generation, so an old value is refused (`BadHandle`) even if the slot is reused. Handles given by
the kernel before a program starts get the values 1, 2, 3... in the order they were granted.

Rights: `READ`=1 (receive, wait), `WRITE`=2 (call, send, signal, reply, kill), `DUP`=4 (may be
duplicated), `TRANSFER`=8 (may be sent in a message). Memory objects add `MAP`=16 (may be
mapped), `EXEC`=32 (may be mapped executable; not handed out by any call yet) and `PHYS`=64 (the
physical address may be read). A duplicate can only lose rights.

Objects: Process, Thread (one thread per process for now), Channel, Notification, Reply (the
right to answer one call; the kernel creates it on `call` and hands it to the receiver in
`recv`), MemoryRegion, MmioRegion, Interrupt, IoPortRange and Resource (see below). An object
lives while at least one handle or in-flight message refers to it. When a process exits, all its
handles are closed, its objects are freed and its waiters are woken.

## Message

160 bytes: `tag: u64`, `len: u32` (≤ 128), `nhandles: u32` (≤ 4), `handles: [u32; 4]`,
`data: [u8; 128]`. Handles in a message are moved: they are removed from the sender, and the
`TRANSFER` right is required. The receiver gets new values, and on return `handles[]` holds the
values in the receiver's table.

## Calls

| No. | Call | Arguments → result |
|---|---|---|
| 200 | handle_close | h → 0 |
| 201 | handle_dup | h, rights → new h (needs DUP) |
| 202 | handle_info | h → type \| rights<<8 (1 Process, 2 Thread, 3 Channel, 4 Notification, 5 Reply, 6 MemoryRegion, 7 MmioRegion, 8 Interrupt, 9 IoPortRange, 10 Resource) |
| 210 | channel_create | → h (all rights) |
| 211 | ipc_call | ch (WRITE), req*, reply* → reply.len; sleeps until the server replies |
| 212 | ipc_send | ch (WRITE), msg* → 0; one-way, does not block |
| 213 | ipc_recv | ch (READ), msg*, timeout → Reply handle (0 for one-way messages); sleeps until a request arrives |
| 214 | ipc_reply | reply_h (WRITE), msg* → 0; the Reply handle is consumed |
| 220 | notify_create | → h |
| 221 | notify_signal | h (WRITE), bits → 0 (OR into a 32-bit word) |
| 222 | notify_wait | h (READ), timeout → bits (≠ 0); the word is cleared |
| 230 / 231 | process_self / thread_self | → h (all rights) |
| 232 | process_wait | h (READ), code*, timeout → 0; the exit code is written to `code*` |
| 233 | process_kill | h (WRITE) → 0 (a process cannot kill itself; use exit) |
| 240 | mem_create | size → h (READ\|WRITE\|MAP\|DUP\|TRANSFER); zeroed pages, size rounded up, ≤ 64 MiB |
| 241 | mem_map | h (MAP+READ, +WRITE, +EXEC), hint, prot → address of the mapping |
| 242 | mem_unmap | addr (exactly what mem_map returned) → 0 |
| 243 | mem_create_contig | resource (DMA, WRITE), size → h (as mem_create + PHYS); contiguous, ≤ 4 MiB |
| 244 | mem_phys | h (PHYS) → physical address (contiguous and MMIO regions) |
| 245 | mem_size | h → size in bytes |
| 246 | mem_map_range | h, byte offset, byte length, READ or READ&#124;WRITE → address (anonymous only, page-aligned, NX) |
| 247 | mem_fd_export | h, READ or READ/WRITE → close-on-exec native data descriptor (requires TRANSFER) |
| 248 | mem_fd_map | fd, byte offset, byte length, READ or READ/WRITE → anonymous data view (page-aligned, NX) |
| 249 | mem_fd_map_posix | memory-data fd, offset, length, READ or READ/WRITE → tracked POSIX shared view (NX) |
| 250 | irq_bind | irq (READ), notification (WRITE), bits → 0 |
| 251 | irq_ack | irq (WRITE) → 0; unmasks the line |
| 252 | ioport_enable | h (READ+WRITE) → 0; the ports become accessible to IN/OUT |
| 253 | ioport_disable | h → 0 |
| 254 | irq_alloc_msi | pci_device (WRITE), count (1 to 8), out → number of vectors; writes one Interrupt handle (u32) per vector to `out` |

`timeout` is in 100 Hz ticks; 0 waits forever. Waiting does not spin: the task becomes Waiting,
the CPU halts, and the other side (or the deadline) wakes it. When no handle with `READ` is left on
a channel, the channel closes and every pending `call` gets `PeerClosed`.

## Files and standard streams

Per-process descriptor table (`core/fd.rs`, see [Kernel internals](kernel.md)). Numbers are
unchanged:

| No. | Call | Arguments → result |
|---|---|---|
| 0 | exit | code |
| 1 | write | fd, buf*, len → bytes written |
| 2 | read | fd, buf*, len → bytes read, 0 at end of input |
| 3 | open | path*, path_len, flags (0 read, 1 write: create or empty, 2 read+write: create, keep; +4 append; +8 close-on-exec) → lowest free fd |
| 4 | close | fd → 0 |
| 5 | seek | fd, offset, whence (0 set, 1 current, 2 end) → new offset; NotSupported for the console and pipes |

Every process has a table of at most 64 descriptors. A descriptor points to an open-file
object; `dup`, `dup3`, `fcntl(F_DUPFD)` and `spawn` make more descriptors that point to the
same object, so they share the file offset (and, for a pipe, the same end). The object goes
away when the last descriptor to it is closed, and a process's descriptors are closed when it
exits. A process that the kernel starts without a descriptor map has the console on 0 (stdin),
1 (stdout) and 2 (stderr); they can be closed and replaced like any other. `read` on the
console blocks for a typed line (echo, Backspace, Ctrl+D = end of input; Ctrl+C makes the
shell kill the program). `open` returns the lowest free number, so after `close(0)` a new file
becomes fd 0. A closed or unknown descriptor gives BadHandle (-11; it was -1 before). Reading
a write end, writing a read end or the console's stdin, and so on, give BadHandle too. The
file calls need the FsRead and FsWrite capabilities; pipes need none.

Size and times (`core/syscall/files.rs`). `path*` 0 means that `length` is a descriptor of an open
file. Times are nanoseconds since 1970-01-01 UTC (i64).

| No. | Call | Arguments → result |
|---|---|---|
| 417 | truncate | path*, length, size → 0. Cuts the file or extends it with zeros. InvalidArgument for a descriptor that is not open for writing, WrongType for a directory |
| 418 | file_info | path*, length, out* → 0; 48 bytes, 8 each: size, kind (1 file, 2 directory, 3 null device), number, time of the last change, of the last access, of the last change of the entry. The number is made of the path: it stays until the file is renamed. Size and times are 0 for a file that the program may see but not read |
| 419 | set_times | path*, length, atime, mtime → 0. The smallest i64 leaves a time as it is. NotSupported where the filesystem keeps no times |

AeternaFS and files in memory keep all three times. FAT keeps the time of the last change in steps
of two seconds. Files of the system image have the time of the boot.

## Paths, tasks, memory and system information

Implementation: `core/syscall/mod.rs`. A path is a pointer and a length (at most 256 bytes).

| No. | Call | Arguments → result |
|---|---|---|
| 6 | mkdir | path*, length → 0 (needs FsWrite) |
| 7 | remove | path*, length → 0, NotFound if it cannot be removed (needs FsWrite) |
| 8 | rename | from*, from length, to*, to length → 0 (needs FsWrite) |
| 9 | stat | path*, length, out* → 0; 16 bytes: size (u64), 1 for a directory else 0 (u8), 7 zero bytes (needs FsRead) |
| 20 | yield | → 0 |
| 22 | getpid | → pid |
| 23 | spawn (legacy) | name*, length, priority → pid of a task with no code. Needs Spawn or System. Use 404 to start programs |
| 24 | preempt_control | disable (0 or 1) → 0; switches preemption off or on for the caller. No capability is checked |
| 32 | waitpid (legacy) | pid → 0 after the task has finished; the exit status is not returned. Use 405 |
| 40 | mmap | hint (ignored), size, flags (ignored) → address of new zeroed, writable pages |
| 41 | munmap | address (page aligned), size → 0 |
| 50 | sysinfo | what → value: 0 total memory, 1 usable memory (bytes), 2 number of tasks |
| 51 | uptime | → 100 Hz ticks since boot |
| 52 | get_tasks | → number of tasks |
| 70 | cap_delegate | pid, capability (31 FsRead, 32 FsWrite, 37 Net, 38 System, 39 Device) → 0. The caller must hold the capability, and only a caller with System can grant it |
| 80 | med_assign | id → 0; stores a number in the task. Needs System or MemHuge. Nothing reads it for scheduling (not tested) |
| 110 | dev_detach | device (0 RTL8139, 1 NVMe) → 0; the in-kernel driver lets go. Needs Device |

The numbers 60 to 62, 100, 120 to 122 and 130 (raw port I/O, `irq_wait`, `vfs_register`, shared
memory by physical address, `dma_alloc`) are removed. Hardware is reached through handles
(240 to 254).

## Processes and descriptors (stage 0 item 5, stage 3 item 14)

There is no `fork`. A process starts another with `spawn`: the kernel loads an ELF file from
the VFS and gives the child exactly the descriptors the caller lists, and nothing else.
Implementation: `core/proc.rs` (parent and child, wait), `core/pipe.rs`, `core/fd.rs`,
`core/syscall/process.rs`. Safe wrappers: `user/liboos/src/process.rs`; the C library builds
`posix_spawn`, `popen`, `pipe`, `dup2` and `waitpid` on them.

| No. | Call | Arguments → result |
|---|---|---|
| 400 | pipe | fds_out* (two u32: read end, write end), flags (1 close-on-exec, 2 non-blocking) → 0 |
| 401 | dup | fd → lowest free descriptor for the same open file (close-on-exec off) |
| 402 | dup3 | old, new, flags (1 close-on-exec) → new. `new` is closed first if it is open. `old == new` is InvalidArgument (the C library's `dup2` handles it) |
| 403 | fcntl | fd, cmd, arg → value. 0 F_DUPFD (arg = lowest number), 1030 F_DUPFD_CLOEXEC, 1 F_GETFD (1 = close-on-exec), 2 F_SETFD, 3 F_GETFL (access mode 0/1/2, plus 04000 if non-blocking), 4 F_SETFL (only 04000 counts), 1024 what the descriptor is: 1 console, 2 file, 3 pipe read end, 4 pipe write end, 5 terminal, 6 socket, 7 one end of a socketpair |
| 404 | spawn | req*, extra_ptr, extra_len → pid of the child. Needs the Spawn (or System) and FsRead capabilities |
| 405 | wait | pid, status*, flags → pid of the child collected. `pid` -1 or 0: any child. flags 1 = WNOHANG (returns 0 if no child has finished). `status*` (0 = not wanted) gets an i32 |
| 406 | getppid | → pid of the parent, 0 if none |
| 423 | working_directory(op, ptr, len) | 0: copy the absolute CWD without NUL and return its byte length. 1: set the CWD from an existing absolute directory path of at most 255 bytes and return 0. No file rights are added. |
| 424 | event_counter(initial, flags) | Return a nonblocking, read/write event counter FD. Initial value is a u32; flags: 1 close-on-exec, 2 nonblocking (required), 4 semaphore (not supported). Duplicate and inherited FDs share the counter. This is not an epoll implementation. |

New error codes: -16 WouldBlock (non-blocking read or write of an empty or full pipe; the
C library maps it to EAGAIN), -17 NoChild (`wait`: the caller has no such child; ECHILD).

### Pipes

A pipe holds 16 KiB. `read` returns what is there (at most the length asked for) and sleeps
while the pipe is empty and some write end is open; it returns 0 (end of input) when it is
empty and every write end is closed, including the write ends of a process that has just
died. `write` copies all the bytes, sleeping while the pipe is full; when every read end is
closed it returns PeerClosed (-13; EPIPE), or the number of bytes already written. There are
no signals, so no SIGPIPE. A process that is killed while it sleeps in a pipe call releases its
descriptors like any other. Rule of thumb: close the ends you do not use, in every process
that holds them, or the other side never sees the end of input.

### spawn

The request is twelve u64 fields (in this order):

| Field | Meaning |
|---|---|
| path_ptr, path_len | absolute path of an ELF file (at most 256 bytes) |
| argv_ptr, argv_len, argc | `argc` strings, each ended by a NUL byte, one after another (at most 16 KiB, 512 strings). They become argv; the program name is argv[0] and is not added |
| envp_ptr, envp_len, envc | the same for the environment ("NAME=value"; at most 32 KiB) |
| fdmap_ptr, fdmap_count | `count` pairs of i32 (descriptor in the child, descriptor in the caller), at most 64. The child gets these and nothing else; close-on-exec flags of the caller do not matter and the child's copies have the flag off |
| flags | bit 0: also pass every descriptor of the caller that is not close-on-exec, under the same number (the map entries win). Bit 1: boot service under a local account, with the account name in the second and third syscall arguments (pointer and length). Bit 2: explicit absolute child working directory using those same arguments. Bits 1 and 2 cannot be combined. |
| caps | capabilities of the child as a bit mask: 1 Serial, 2 FsRead, 4 FsWrite, 8 Framebuf, 16 Net, 32 Spawn, 64 Device, 128 System. The child gets those of the mask the caller holds (a caller with System can give any). 0 = the caller's own, without Device and System. Serial is always there |

Bit 1 requires ServiceLaunch, which only the boot instance of `seed` receives.
The executable must be in `/usr/bin`, descriptor inheritance is disallowed, and
the kernel replaces HOME, PWD, USER and LOGNAME. The child gets the account's
program permissions with the caller's ordinary capabilities apart from Framebuf.

Bit 2 takes an existing absolute directory of at most 255 bytes. It is checked before the
child is started and does not change the caller's directory or grant filesystem rights.
A missing directory returns NotFound; a file returns WrongType. Existing callers without
bit 2 inherit the current directory (services still start in their account's home).
The C SDK uses bit 2 for `posix_spawn_file_actions_addchdir_np`; it handles relative paths
in file actions and executable lookup in action order, with the same lexical path rules
as `chdir`. `addfchdir_np` is still unsupported; no directory resource is pinned.

The child has no handles and starts in a new address space with the stack set up as for a
program the kernel starts: argc, argv, envp, auxv. Errors: NotFound (no such file),
InvalidArgument (not a static x86-64 ELF, or a bad request), BadHandle (a descriptor in the
map is not open), PermissionDenied, OutOfMemory (also: no free task slot), TableFull (the
process table, 256 children and uncollected zombies, is full), BadAddress.

### wait

`wait` collects a child that was started with `spawn` by the calling process. The status is
the one POSIX programs expect: `(exit code & 0xFF) << 8` when the child called `exit`, and
the signal number (9) in the low bits when the kernel ended it (a fault, `proc_signal`,
`kill`). `exit(-1)` is reported as exit code 255. Without `WNOHANG` the call sleeps until a
child has finished. A child that nobody collects stays as a small entry (a zombie) until the
parent exits.

When a process exits, its children get a new parent: `seed` once it runs (it is the
"subreaper"), or nobody. A child without a parent is forgotten when it exits and cannot be
waited for. Processes that the kernel itself starts (boot tests, the shell's programs,
drivers) have no parent entry; use `process_wait` on a Process handle or the old `waitpid`
(32) for those.

### Not done

`execve` (replace the image of the current process): not implemented. The kernel call 404
covers what `fork` plus `exec` is used for. There are no signals; `proc_signal` (300) kills.
The child's working directory is not inherited (the kernel has none; the C library keeps one
per process and the child starts in "/").

## Terminals and the kernel command bridge (stage 3, item 15)

Implementation: `core/tty.rs`, `core/syscall/kcmd.rs`; wrappers in `user/liboos/src/tty.rs`.

| No. | Call | Arguments → result |
|---|---|---|
| 407 | tty_create | fds_out* (three u32) → 0. Needs Framebuf or System. Writes: the slave descriptor (kind Tty), the master read end (what clients wrote), the master write end (what clients read). The caller becomes the console server, unless there is one or the caller is a superprogram |
| 408 | tty_ctl | fd (a Tty descriptor), op, a, b → value |
| 409 | kcmd | req*, req_len → exit status of the command. Needs Spawn or System, and the rights of the session |
| 410 | rights | op, a, b, c → value. Needs the rights of the session ([Rights](rights.md)) |
| 411 | account | op, req*, req_len, out*, out_cap → length of the answer. Operations 0–8 need the rights of the session ([Users and login](accounts.md)) |
| 422 | pty_create | fds_out* (three u32) → 0. Allocates the same descriptors as 407 without registering a console server. The creator can use tty_ctl operations 4, 5 and 7 on this terminal |

`account`: `req` holds the fields, separated by NUL bytes. If the answer is no, the result is -2 and
`out` holds the reason, ended by a NUL byte.

| op | Request | Does |
|---|---|---|
| 0 | | who is logged in: name, `admin` or `user`, `password` or `open`, `locked` or `free`, one per line. Empty: nobody |
| 1 | | all users, one per line: name, `admin` or `user` |
| 2 | name, password | the calling process becomes the session of this user |
| 3 | password | check the password of this session and end the lock |
| 4 | name, own password, new password | set a password |
| 5 | name, `admin` or `user`, own password, password | add a user |
| 6 | name, own password | remove a user |
| 7 | | lock: a shell that gets the console asks for the password |
| 8 | | log in without a password where the settings allow it |
| 9 | | return the current user's name in an ordinary session, including to a restricted program. Writes the name without a NUL terminator and returns its length. Requires enough output space |

The slave works with `read`, `write`, `dup`, `spawn` (fd maps) like any descriptor. `read` sleeps
until the console server has written input; it returns 0 at end of input (a flag set by op 5, or
the server is gone). `write` fails with PeerClosed when the server is gone. `fcntl` kind
(1024) is 5; `isatty` is true. `seek` gives NotSupported.

`tty_ctl` operations: 1 get mode; 2 set mode (bit 0 raw: no line editing and no echo by
the server, keys passed as bytes; bit 1 no echo); 3 set foreground set (a = pointer to u32 pids, b =
count, at most 8, each the caller or a child of the caller; Ctrl+C kills them); 4 interrupt:
kill the foreground set, returns how many (server only); 5 end of input for the next empty read
(server); 6 get size (columns << 16 | rows); 7 set size (server); 8 ready: the first client
runs (server; the kernel keeps its console off); 9 number of pids in the foreground set. "Server"
means the Framebuf or System capability.

`rights` operations: 0 take a question (a, b = buffer for "program\nwhat it wants to do", for a
change of the system a third line "password <user of the session>" or "confirm" on a live system;
c = 1 for a shell: only programs the caller started; c = 2 for the console server; c = 0: what no
shell has taken. Changes of the system go only to the owner of the screen) → number of the
question, 0 if there is none; 1 answer (a = number, b = 0 no, 1 this time, 2 always; a change of
the system takes only "no", and "this time" on a live system); 2 is the question with number a
still open; 3 approve a change of the system (a = number, b, c = "name\0password" of an
administrator) → 0, or PermissionDenied for a wrong name or password, the question stays open. Opening, changing and listing files, starting programs,
signals, `connect`, `listen`, `sendto` and `resolve` check the rights of the program. They can wait
for the answer of the user. A refusal is PermissionDenied (-2).

`kcmd` request: `u64 out_ptr, u64 out_cap, u64 out_len` (filled in: bytes written), then
NUL-terminated strings: the working directory, argv[0], argv[1]... The output (stdout and stderr
together, at most `out_cap` bytes) goes to the buffer. It runs commands of the kernel (`ps`,
`free`, `ip`, `curl`, `tomato`, ...); it does not run interactive full-screen commands. One call
at a time.

Also changed: a process that is the console server is not killed by Ctrl+C in
`screen`/`kbd_event` calls (it sees Ctrl+C as a key). New file kind in `fcntl` 1024: 5 = terminal.

## Shared memory (stage 2, item 12)

A MemoryRegion is a set of physical pages owned by a kernel object. `mem_create` makes an
anonymous region. The handle goes to another process in a message, usually as a duplicate with
fewer rights. Each process maps the region with `mem_map` and sees the other's writes.

- `prot` for `mem_map`: `READ`=1, `WRITE`=2, `EXEC`=4. `READ` is required; `WRITE|EXEC` together
  is refused (W^X) with `InvalidArgument`. Rights needed: `MAP`+`READ`, plus `WRITE` for a
  writable mapping and `EXEC` for an executable one. Pages are no-execute by default, and no call
  grants `EXEC` yet, so shared memory is never executable. A process that writes through
  a read-only mapping gets a page fault and is killed.
- `hint` is reserved (pass 0): the kernel picks the address in the process's mmap area.
- The whole region is mapped; `mem_unmap` takes exactly the address `mem_map` returned (partial
  unmaps are not supported).
- A mapping holds its own reference: closing the handle does not unmap. The pages are freed when
  the last handle is closed and the last mapping is gone. Process exit closes the handles and
  drops the mappings.
- Removed: the old SMR mechanism (calls 120–122, raw physical addresses with no owner),
  `dma_alloc` (130), which returned a physical address to ring 3, raw port I/O (60/61),
  `irq_wait` (62) and `vfs_register` (100).

DMA: `mem_create_contig(resource, size)` allocates physically contiguous pages and the handle
carries `PHYS`. `mem_phys` returns the address to program into a device. Only a process with a
Resource handle of kind DMA (with `WRITE`) can do this. A duplicate without `PHYS` can be handed
to clients so they never learn the address.

## Hardware as handles (stage 2, item 13)

Interrupt, IoPortRange, MmioRegion and Resource objects cannot be created by any system call. They
are made only by the privileged root (today the kernel boot code, `core::object::kernel_new_*`;
later `seed`) and given to a driver as bootstrap handles (`core::elf::spawn_with_handles`).

- Interrupt: either a legacy ISA IRQ line, currently only 3, 6 or 8 (lines no kernel driver
  uses), or an MSI/MSI-X vector. There is one object per line or vector.
  - Legacy line: with the I/O APIC the line is routed through the MADT overrides to vector
    0x20 + IRQ. After `irq_bind` every interrupt masks the line, ORs `bits` into the notification
    and wakes its waiter. The kernel sends EOI. The driver services the device and calls
    `irq_ack`, which unmasks the line. The line is masked from creation until the first
    `irq_ack`, and again when the object goes away.
  - MSI/MSI-X vector (call 254): the caller passes a PciDevice handle (claimed with
    `pci_claim`, WRITE right). The kernel allocates `count` vectors, programs the function's
    MSI-X capability (preferred) or MSI capability with the local APIC address and the
    vectors, enables it and returns one Interrupt handle per vector, in vector order. Errors:
    `NotSupported` (function has neither capability), `Busy` (MSI already enabled, for
    example by a kernel driver), `OutOfMemory` (no free vectors, 0x40 to 0xEF). `irq_bind`
    works as for a line, but an MSI interrupt does not mask anything: each interrupt ORs
    `bits` into the notification, and `irq_ack` does nothing. The driver reads its device to
    find the cause. When the last handle of a vector closes (or the process exits), the vector
    is freed and, with the last vector of the function, MSI is disabled on the device.
- IoPortRange: ports `[base, base+count)`. The mechanism is the I/O permission bitmap in the TSS.
  `IOPL` stays 0. `ioport_enable` builds the process's bitmap (one bit per port, 1 = denied), and
  the scheduler copies it into the TSS on a switch to that process (only the bytes in use, and
  only when another process's bitmap is loaded). For processes without ports the bitmap is
  switched off (`iopb_offset` beyond the TSS limit), so any IN/OUT raises #GP and the process is
  killed. Port access itself costs nothing, since there is no system call per access. Like a
  mapping, an enabled range holds a reference and lasts until `ioport_disable` or exit.
- MmioRegion: a device physical range (for example a PCI BAR). `mem_map` works on it as on a
  MemoryRegion, but the pages are mapped uncached (PCD|PWT) and never freed. RAM managed by the
  frame allocator cannot be wrapped as MMIO.
- Resource: authority to create special objects. Kind DMA allows `mem_create_contig`.

Tests: boot with the kernel parameter `selftest=mem` (`user/memtest`, `user/uartdrv`). The COM2
driver (`uartdrv`) needs a second serial port in QEMU: `-serial file:com1.log -serial file:com2.log`.

## Screen, keyboard, clock (games and emulators)

Implementation: `core/syscall/screen.rs`; wrappers in `user/liboos/src/screen.rs`. The program
needs the Framebuf capability (the shell gives it to every program it starts).

| No. | Call | Arguments → result |
|---|---|---|
| 21 | sleep_ms | ms → 0; the task really sleeps (the shell and other tasks run), at least `ms`, woken by the 100 Hz tick, so up to 10 ms late |
| 260 | screen_acquire | info* → 0 |
| 261 | screen_release | → 0 |
| 262 | screen_flush | → 0; the caller must own the screen |
| 263 | kbd_mode | raw (0 or 1) → 0 |
| 264 | kbd_event | → event, 0 if the queue is empty |
| 265 | mouse_poll | packet* → 1 if a packet was written, 0 if there is no event; the caller must own the screen. The packet is 24 bytes: `dx`, `dy` (i32), `abs_x`, `abs_y` (u32), `buttons`, `is_absolute` (u8), `scroll` (i8), padding |
| 266 | screen_flush_rect | x \| y << 32, w \| h << 32 → 0; as screen_flush, for one rectangle |
| 270 | clock_ns | → monotonic nanoseconds since boot |
| 310 | screen_wait_vblank | → 0 after the start of a vertical blank, -7 if not supported |

screen_acquire: maps the boot framebuffer into the caller (read/write, no-execute,
write-combining: write whole rows, do not read it back) and writes 32 bytes to `info*`: `addr: u64`, `width: u32`,
`height: u32`, `pitch: u32` (bytes per line), `bpp: u32`, `red_shift`, `green_shift`,
`blue_shift` (one byte each), one pad byte. `addr` already includes the offset inside the first
page. From now on the kernel console keeps its text in the shadow buffer but draws no pixels
(`arch/x86_64/framebuffer.rs`, `screen_held`). Only one process can own the screen: a second
caller gets -5 (Busy). -2 without the Framebuf capability, -7 without a framebuffer.
`screen_release` gives it back and the console repaints from its shadow; the mapping then stays
until the process exits but must not be used. When the owner exits or is killed the kernel
releases the screen itself (scheduler teardown, `screen::process_gone`).

screen_flush: on VMware SVGA II a framebuffer write is not shown until an update command is
sent; this call sends one for the whole screen. Call it once per frame. It does nothing on
plain framebuffers.

kbd_mode and kbd_event: in raw mode the program gets PC set-1 scancodes as events instead of
the console line discipline (`core/stdin.rs`). Event value: bits 0..7 the scancode (1..0x7F),
bit 8 set if the key had the 0xE0 prefix, bit 9 set for a release. 0 means no event. Only one
process can be in raw mode (another caller gets -5). The kernel leaves raw mode and flushes the
queue when the owner exits. Ctrl+C still works: the keyboard interrupt sets the interrupt flag
before the scancode is queued. The shell normally does the killing, but a program that never
blocks would starve it. So the kernel itself ends a program that owns the screen or the raw
keyboard at its next `kbd_event`, `screen_flush` or `sleep_ms` call (exit code 130), and releases
the screen and the keyboard. Text pasted with Ctrl+V and serial input are not delivered in raw
mode.

clock_ns: monotonic, from the TSC when it is calibrated (otherwise the 100 Hz tick).

screen_wait_vblank (310): the caller must own the screen (else -3 permission denied). Blocks
(polling, at most 40 ms per phase) until the next vertical blank begins. Returns 0 on success.
Returns -7 when there is no vblank source: every GPU except AMD DCN 2.1 APUs (Renoir, Cezanne,
Lucienne, Barcelo), all virtual machines, and a timeout. On -7 the program keeps its own 60 Hz
pacing. Intended use in the desktop: call it before `screen_flush_rect` in the frame loop and
fall back to software pacing the first time it returns -7. liboos: `screen::wait_vblank()`.

## Audio (sound output)

Implementation: `core/syscall/audio.rs` and the mixer `drivers/audio/mixer.rs`; wrapper
`user/liboos/src/audio.rs` (`Audio::open`, `write`, `queued`, `drain`); example `apps/tone`. The
program needs the Framebuf capability (the same one as for the screen calls).

| No. | Call | Arguments → result |
|---|---|---|
| 271 | audio_open | rate, channels → stream id (1..4) |
| 272 | audio_write | stream, ptr, bytes → bytes accepted (never blocks) |
| 273 | audio_queued | stream → frames still buffered |
| 274 | audio_close | stream → 0 |
| 275 | audio_volume | stream, percent (0..100) → 0 |

audio_open: `rate` is 48000, 44100 or 22050 Hz, `channels` is 1 or 2. Samples are signed
16-bit little endian, interleaved. The kernel resamples to the rate of the sound device (linear
interpolation) and turns mono into stereo. Errors: -2 without the Framebuf capability, -3 for
any other format, -7 if there is no sound device (the program should carry on silently), -14 if
all 4 streams (all processes together) are in use, -6 out of memory.

audio_write: copies whole frames (`channels * 2` bytes) into the stream's kernel ring, which
holds 200 ms (`rate / 5` frames). Returns the bytes accepted, 0 when the ring is full; the rest
must be written again later. A trailing partial frame is ignored. At most 256 KiB are taken per
call. -11 if `stream` is not an open stream of the caller, -10 for a bad pointer.

audio_queued: frames (at the stream's own rate) that the mixer has not consumed yet. Keep it
above about 50 ms worth to avoid gaps; poll it (with `sleep_ms`) to pace a producer. The device
holds up to about 60 ms more after a frame has left the stream. When it reads 0 the stream is
empty; wait about 100 ms more for the tail to be heard (`Audio::drain` does this).

audio_volume: per-stream gain, default 100. The curve is `(percent / 100)^2`. The master volume
of the device (shell `volume`) applies on top.

Mixing: the kernel feeds the device from the 100 Hz audio timer tick
(`audio::timer_tick`): every tick it keeps about 60 ms in the device ring, summing all streams,
and applies a soft knee above 3/4 of full scale (as the DOOM mixer does) before clipping at
16 bits. A program only has to keep its stream buffer topped up. While no stream has data
nothing is written, so the device is silent and other users of `audio::submit` (DOOM,
`soundtest`) are not disturbed. Ring-3 streams and DOOM are not summed with each other, though:
if DOOM keeps the device queue full, the streams wait.

Cleanup: a stream is closed when the program calls `audio_close`, exits or is killed (scheduler
teardown, `screen::process_gone` calls `audio::process_gone`).

Test: `apps/tone` plays 440 Hz (mono, 48000 Hz) and then a C major chord (stereo, 44100 Hz)
and exits. Run QEMU with `-audiodev wav,id=a0,path=out.wav` and `intel-hda`/`hda-duplex`, `AC97` or
`ES1370`, then check the WAV for level and frequency.

## Drivers in ring 3

Implementation: `core/pcidev.rs` (claim table, config space), `core/syscall/drv.rs` (glue), the
object code in `core/object.rs`; wrappers in `user/libdriver`. Guide: [Drivers in ring 3](dev/drivers.md).

New object type 11, `PciDevice`: one claimed PCI function (rights READ, WRITE, DUP, TRANSFER).
New Resource kind `PCI` (2): list and claim PCI functions. Only the kernel creates it
(`devmgr` gets it as bootstrap handle 1).

| No. | Call | Arguments → result |
|---|---|---|
| 290 | pci_enum | resource (PCI, READ), index, out* → 0; fills a 168-byte `PciInfo` (bdf, ids, class, IRQ line and pin, owner 0 free / 1 kernel / 2 ring 3, MSI and MSI-X capability offsets, 6 BARs: base, size, flags 1 present, 2 I/O, 4 64-bit, 8 prefetchable). NotFound past the last function |
| 291 | pci_claim | resource (PCI, WRITE), bdf (bus<<8 \| dev<<3 \| func), flags → PciDevice handle. Flag 1: take the function from an in-kernel driver (it must support release, today the e1000 and the RTL8139). Busy if owned; NotSupported if the kernel driver cannot let go |
| 292 | pci_open | device (WRITE), kind, index → handle. Kind 0: memory BAR `index` as MmioRegion (the BAR must be page aligned, not in RAM); 1: I/O BAR as IoPortRange; 2: the legacy interrupt line as Interrupt (Busy if an in-kernel driver of another function shares the line) |
| 293 | pci_cfg_read | device (READ), offset, size (1, 2, 4) → value |
| 294 | pci_cfg_write | device (WRITE), offset, size, value → 0. Refused (PermissionDenied) for offsets 0..3, the BARs (0x10..0x27) and the ROM base and capability pointer (0x30..0x34) |
| 295 | pci_info | device (READ), out* → 0; same `PciInfo` |
| 296 | proc_spawn | req* → Process handle (READ, WRITE) of the child. `req` is 10 u64 words: path ptr and length, arguments (NUL-separated strings) ptr and length, number of handles (at most 4), 4 handle values, and the child pid written back at offset 72. Needs the Spawn (or System) and FsRead capabilities. The child gets copies of the handles (each needs TRANSFER) as its handles 1, 2, ... and only the Serial capability |
| 297 | fs_readdir | path*, length, buf*, buf length → bytes; names separated by `\n`, `/` after a directory. Needs FsRead |
| 298 | klog_write | level, msg*, length (at most 160) → 0; the line goes to the serial log (`[drv] ...`) and to the kernel event log (`dmesg` and `dmesg -e` show it). Needs Serial |
| 300 | proc_signal | pid, signal. Same effect as the shell's `kill`, for ring-3 processes only. Needs Framebuf or System. 0 = done, -2 = no capability, -1 = kernel thread, pid 0/1 or unknown pid. liboos: `sys::proc_signal` |
| 301 | superprogram | on (1 or 0) → 0. Needs Framebuf or System; -5 if another superprogram is alive. liboos: `screen::superprogram` |

superprogram: the caller is the session, not a program in it (`core/superprogram.rs`). Ctrl+C is an
ordinary key for it; neither the kernel nor the shell that waits for it ends it. There is one at a
time, until it ends or calls `superprogram(0)`. Its children are ordinary programs. `kill` still
ends it, and so does Ctrl+Alt+Backspace (exit code 137 or 130), so that a hanging one can be left.
The desktop is a superprogram.
| 299 | netdrv_ctl | op, a, b, c. Op 0: attach (a device, b notification WRITE, c MemoryRegion that is contiguous DMA memory) the packet ring to the kernel network stack; 1: poll, run the stack's receive path now; 2: detach; 3: status. Ring layout: `net/ext.rs` |

Changed: `mem_create_contig` (243) takes a third argument, `flags` (bit 0: map uncached), and
accepts a `PciDevice` handle with WRITE in place of the DMA resource, so a driver allocates DMA
memory for its own device. `irq_alloc_msi` (254) also takes the `PciDevice` handle.

When the last handle to a `PciDevice` is closed (or its holder exits), the function is
released: bus master is switched off and the owner is "free" again. The claim table marks storage,
display, audio, bridge and USB functions as kernel-owned, and the NIC the kernel network stack uses.

## Sockets

Implementation: `core/syscall/net.rs` over the kernel stack in `net/` (UDP in `net/udp.rs`, TCP in
`net/tcp.rs`); wrapper `user/liboos/src/net.rs` (`Socket`, `Addr`, `poll`, `resolve`); user: the
OSTP client `apps/ostp`. Every call except 352 and 353 needs the Net (or System) capability; the
shell gives it to every program it starts.

IPv4 only. `ip` is the address as a big-endian u32 (`10.0.2.2` = `0x0A000202`), `port` a plain
number. A socket id is a small integer that belongs to the process that opened it; another
process gets BadHandle (-11) for it. An address record (`addr_out`, `from`) is 8 bytes: the IP
address, the port big-endian, 2 zero bytes.

| No. | Call | Arguments → result |
|---|---|---|
| 340 | sock_open | kind (1 UDP, 2 TCP) → socket id. TableFull (-14) when 64 sockets are open in all |
| 341 | sock_bind | id, ip, port → 0. UDP: port 0 picks a free port from 32768..49151; a port another socket has gives Busy (-5). TCP: the port for sock_listen, 0 picks a free one |
| 342 | sock_connect | id, ip, port → 0. UDP: sets the peer (sock_send goes there, datagrams from others are not delivered), binds a port first if needed. TCP: connects, waits up to 10 s; Timeout (-15), PeerClosed (-13) when refused |
| 343 | sock_listen | id → 0. TCP socket bound to a port; Busy if the port has a listener |
| 344 | sock_accept | id, addr_out*, timeout_ms → new socket id; the peer's address to addr_out (0: not wanted). Timeout (-15) if no connection came |
| 345 | sock_send | id, buf*, len, flags → bytes. UDP: one datagram to the peer, at most 1472 bytes (larger: InvalidArgument). TCP: queues all of it, waiting for room; flag 1 (non-blocking): queues what fits, Timeout if nothing does |
| 346 | sock_sendto | id, buf*, len, ip, port → bytes. UDP only |
| 347 | sock_recv | id, buf*, len, timeout_ms → bytes. Waits up to timeout_ms (0: does not wait). UDP: one datagram, cut to len. TCP: what is there; 0 = the peer closed (end of stream); PeerClosed after a reset; Timeout if nothing came |
| 348 | sock_recvfrom | id, buf*, len, timeout_ms, from* → bytes; as sock_recv, and the sender's address to from |
| 349 | sock_close | id → 0. TCP: sends what is queued and a FIN, waits up to 3 s for the peer's ACK |
| 350 | sock_poll | fds*, count (at most 64), timeout_ms → entries with events. Each entry is 8 bytes: id (u32), events (u16), revents (u16, written back). Events: 1 IN (data, a connection to accept, or end of stream), 2 OUT (room to send); always reported: 4 HUP (reset or refused), 8 INVALID (not an open socket of this process) |
| 351 | sock_info | id, out* → 0; 20 bytes: kind (1 UDP, 2 TCP), state (1 open, 2 listening, 3 connected, 4 peer closed, 5 closed, 6 connecting), 2 zero bytes, local ip, local port (u16 LE), remote port (u16 LE), remote ip, 4 zero bytes |
| 352 | clock_unix | → seconds since 1970-01-01 UTC (RTC, or NTP after `ntpdate`). No capability needed |
| 353 | getrandom | buf*, len (at most 4096) → 0; bytes from RDRAND. NotSupported (-7) on a CPU without RDRAND (QEMU: `-cpu max`); there is no weaker fallback. No capability needed |
| 354 | net_resolve | name*, len, out* → 0; the IPv4 address (4 bytes) as the kernel resolves the name: a literal, /etc/hosts, the DNS cache, then the servers of /etc/resolv.conf and DHCP. NotFound (-4) without an answer |

Waiting: sock_recv, sock_recvfrom, sock_accept and sock_poll poll the network card, then sleep
one timer tick (10 ms) at a time until the condition holds or the timeout passes, so a waiting
program leaves the CPU to the shell and other programs. sock_poll is how one loop serves many
sockets: wait on all of them, then call the non-waiting forms (timeout 0, flag 1).

The kernel thread `net-timer` runs the TCP timers once a second, so that retransmissions do not
depend on a program that waits. The kernel has 32 TCP connections in all (a loopback connection uses
two) with 16 KiB buffers each way. Up to 8 connections wait at a listener for sock_accept.

Loopback: packets to 127/8 and to the machine's own address go through a queue that the next
receive poll delivers (before 2026-11 they were handed to the receive path inside the sender,
and packets to 127.0.0.1 were dropped). A program can serve other programs on 127.0.0.1, for
example a local proxy.

Cleanup: when a process exits or is killed, its UDP sockets are freed at once; its TCP
connections are reset (RST) by the next socket call of any program, because the exit path must
not wait on the network.

Example: `apps/ostp` (the OSTP client: a UDP or TCP carrier to the server, a SOCKS5 and HTTP
CONNECT proxy on 127.0.0.1:1088 and a control socket on UDP 127.0.0.1:1089, all in one sock_poll
loop).

### Sockets as descriptors

Implementation: `core/syscall/sockfd.rs`. The same sockets, but with a number from the descriptor
table. `read`, `write`, `close`, `dup` and `fcntl` work on them, and a child can get one through
`spawn`. The socket is closed with its last descriptor. The C library uses these calls (`socket`,
`poll`, `select` and so on are in `libc/overlay/src/oos/oos_net.c`).

| No. | Call | Arguments → result |
|---|---|---|
| 412 | socket | kind (1 UDP, 2 TCP), flags (1 close-on-exec, 2 non-blocking) → fd |
| 413 | sock_ctl | fd, operation, a, b → see below |
| 414 | sock_write | fd, buf*, len, flags (1 do not wait), to* → bytes. `to*` is an address record, 0 for the connected peer |
| 415 | sock_read | fd, buf*, len, flags (1 do not wait, 2 leave the data in the queue), from* → bytes, 0 at the end of the stream |
| 416 | poll | fds*, count (at most 128), timeout_ms (negative: no limit) → entries with events |
| 420 | socketpair | fds_out* (two u32), flags as 412 → 0. Two connected descriptors inside the machine: two pipes, one for each direction |

Operations of sock_ctl:

| Op | Arguments → result |
|---|---|
| 1 bind | ip, port → 0 |
| 2 connect | ip, port → 0. A non-blocking descriptor gets WouldBlock (-16) and connects in the background: poll reports OUT when it is done. Otherwise it waits up to 30 s |
| 3 listen | → 0 |
| 4 accept | addr_out*, flags as 412 → fd |
| 5 shutdown | 0 reading, 1 writing, 2 both → 0 |
| 6 info | out* → 0, the record of sock_info |
| 7 error | → why the connection ended: 0 it did not fail, 1 refused, 2 reset, 3 timed out |
| 8, 9 timeout | ms → 0. Longest wait of reads and accept (8), of writes and connect (9); 0: no limit |

There are no Timeout results here: a wait that ends without data gives WouldBlock. After `close` the
connection sends what is queued and ends in the background.

`poll` (416) waits for descriptors of every kind. An entry is 8 bytes like `struct pollfd` of POSIX:
fd (i32, negative: skipped), events (u16), revents (u16). The bits are those of POSIX: 1 IN, 4 OUT;
always reported: 8 ERR, 0x10 HUP, 0x20 NVAL.

| Descriptor | IN | OUT |
|---|---|---|
| File | always | always |
| Console, terminal | a line was typed (in raw mode a key), or end of input | the output has room |
| Pipe | data; HUP when no writer is left | room; ERR when no reader is left |
| Listening socket | a connection waits | |
| Socket | data, end of stream | connected and room |

## Kernel HTTP client (280)

Implementation: `core/syscall/http.rs`; wrappers `http_get` and `http_fetch` in
`user/liboos/src/http.rs`. Needs Net or System. The operation numbers are historical.

| No. | Call | Arguments → result |
|---|---|---|
| 280 | op 6, http_get | request* (url pointer u64, url length u32, output pointer u64, maximum u32) → body bytes, at most 512 KiB |
| 280 | op 9, http_fetch | request* (the same four fields, then a pointer to the reply record) → body bytes, at most 1 MiB. The record holds status (u32), truncated (u32), content type length, URL length (u32), content type (64 bytes), final URL (512 bytes). If the request fails, the status is 0 and the URL field holds the reason in words |

The first argument is the operation, the second the request. Other operations give
InvalidArgument. The client follows `/etc/proxy.conf` ([Networking](networking.md)).

## Kernel self-tests (360)

`selftest` (id, argument) → 0 pass, 1 fail, -1 unknown id. Ids: 1 memory, 2 scheduler, 3 network,
4 audio, 5 benchmark (argument: iterations), 6 network diagnostics. The output goes to the
console. It is used by the `testbox` package. No capability is checked.

## C library support (380 to 399)

Used by the C library ([C programs](dev/c-programs.md)); the range 380 to 399 is reserved for
such calls. No capability is needed.

| Number | Name | Arguments | Result |
|---|---|---|---|
| 380 | `set_fs_base` | RDI = address | 0, or -3 if the address is not in user space. Sets IA32_FS_BASE of the calling process; the scheduler loads it on every switch to the process. It starts as 0 |
| 381 | `clock_real_ns` | none | Unix time in nanoseconds (wall clock, same source as `date`) |
| 382 | `futex_wait` | `addr, expected, timeout_ms` | Sleep on a 32-bit word if it equals `expected` |
| 383 | `futex_wake` | `addr, limit` | Wake up to `limit` waiters and return the number woken |

Futex addresses must be aligned to four bytes. Wait requires readable user memory.
Wait returns `0` after a wake, `-16` if the initial value differs, and `-15` on timeout.
Timeouts are relative in milliseconds. Use `0` to poll and `u64::MAX` to wait without a deadline.
After a wake, check the condition again. A futex is private to one address space.
Mappings of the same memory in separate processes have separate wait queues.

Start-up: besides `AT_PAGESZ` and `AT_ENTRY`, the auxiliary vector has `AT_PHDR`, `AT_PHENT` and
`AT_PHNUM` when the program headers lie inside a loaded segment (the linker script
`libc/oos.ld` puts them there; `user/link.ld` does not, then the three entries are absent).
Without them the C library does not find the thread-local segment (`PT_TLS`).
