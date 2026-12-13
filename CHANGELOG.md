# Changelog

Notable changes to ospab.os / AETERNA.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.0.0/).

---

Entries after March 2026 are grouped by commit date. Since build 193 the version is 1.1.N, where
N is the build number minus 192 ([Building](docs/en/building.md)).

## 2026-12-13

### Added

- `tcc` 0.9.27: TinyCC, a C compiler that runs in ospab.os, with the headers and the static C
  library. It builds itself from the source in `/usr/share/tcc/src`. The ISO carries it instead of
  `hello-gui`.
- The kernel log of a fault in a program names the instruction, the stack pointer and the error
  code.
- Recovery ([docs](docs/en/recovery.md)): a boot menu entry of an installed system. It resets a
  password, adds an administrator, boots the previous kernel, checks the disk and opens a console.
  The loader selects it by itself after two starts that did not reach the console (`boots=` in
  `UPDATE.ST`). An older installation gets the entry with the next update.

### Changed

- Boot menu of the ISO: the "safe mode" entries are gone. One entry for problems is left:
  "ospab.os (debug)". The ways to boot without the serial port or SMP are written in
  [Boot](docs/en/boot.md), "Troubleshooting".
- Installer: the account page says that a program gets only the rights it is given and that a
  forgotten password is reset in Recovery.
- Administrators ([docs](docs/en/accounts.md), "Changes of the system"): an administrator is a
  person who approves a change of the system, not a session with more rights. Every session has
  the rights of a user. A command that changes the system (`/etc`, `/usr`, packages, disks, time,
  network, accounts, processes of others) asks for the password of an administrator in a system
  dialog: the kernel console, the console server or a form on the desktop. Only that command gets
  the right, until it ends. The homes of other users stay closed to administrators too. The live
  system asks yes or no. `rights log` shows each decision with the session and the administrator.
  System call 410 has a new operation 3 for the dialog.
- `surf` 0.4.1, `desktop` 0.4.2.
- Desktop: a filled window covers the whole screen above the bottom bar. It left a margin on every
  side.
- Surf: CSS selectors for descendants (`a b`) and children (`a > b`). Tables take the `width` of the
  table and of its cells, count fields and buttons in the width of a column, and stand in the middle
  under `<center>`.

### Fixed

- Surf: the search field of the Google start page had no width.

## 2026-12-11

### Added

- `surf` 0.4.0 and `desktop` 0.4.0: the tabs are in the title strip of the window (cross, plus, middle
  click), a toolbar with icons, the zoom in the status line, a start page with tiles.
  See [Surf](docs/en/surf.md).
- Surf: a page that did not open says why and offers another try. A page that only scripts can fill
  says so instead of staying empty.
- Surf: page theme "like the system"; `border`, `border-radius`, `font-size` and simple
  `display: grid` in CSS.
- Toolkit: `WindowSpec::strip`, `Ui::tab_strip`, `Platform::poll_bytes` and `forget`.

### Changed

- Surf in the desktop loads pages and images in processes of their own. The desk does not stand still
  while a page loads, and the reload button stops it.
- `http_fetch` (system call 280) says in words why a request failed. The HTTP client names itself
  `Mozilla/5.0 (compatible; ospab.os)`.
- Surf searches with DuckDuckGo by default: the others do not answer a browser without scripts.
  DuckDuckGo sometimes asks to prove that a person searches.
- The stack of a program is 1 MiB, it was 64 KiB.

### Fixed

- Surf: a page with deeply nested elements used up the stack and ended the whole desktop.
- Network: a packet to a neighbour whose ARP entry was older than 30 seconds stopped the processor
  with interrupts off until the reply came. Keys and mouse movements were lost meanwhile.
- Surf forgot what was typed into the fields of a page when an image arrived or the window changed.
- Surf: text after a block or a table took over its width and alignment; `<center>` centred the text
  inside tables; `display: block` did not undo `display: none`; images did not count in the width of
  table columns.

## 2026-12-10

### Added

- Disks: `parted` (GPT: new table, add, rename and remove partitions) and `umount`. `mount` and `mkfs`
  work with FAT32, FAT16 and (mount only) FAT12 next to AeternaFS, `mount -r` mounts for reading.
  See [Disks](docs/en/disks.md).
- [Porting a program](docs/en/dev/porting.md): what can be ported and how.
- Recipes for programs of others: `ports/port.sh build lua` downloads, checks, builds and packs.
  `scan` lists the functions a program calls that the C library does not have yet. Replaces
  `scripts/build-lua.sh`. See [Port recipes](docs/en/dev/ports.md).
- `lua` 5.4.7-1: `io.popen` works.
- C library: sockets (TCP and UDP over IPv4), `getaddrinfo`, `socketpair`, `poll`, `select`,
  `truncate`, `ftruncate`, times of files, `tcgetattr` and `tcsetattr` in a terminal. Examples
  `c-net` and `c-file` in the package `c-examples` 0.2.0.
- System calls 412 to 420: sockets as descriptors, `poll` for descriptors of every kind, size and
  times of files.

### Changed

- TCP: up to 8 connections wait at a listener, 32 instead of 16 connections, `close` does not wait for
  the other side, retransmissions go on when no program waits.

### Fixed

- `mkfs` formatted a partition with data (also of another system) without asking. Now it names what is
  there and needs `--yes`.
- A partition could be mounted twice or formatted while mounted.
- `mv` between two filesystems renamed the file on the wrong one; now it copies and removes.
- A second disk without a system could hide the installed system at boot.
- In a virtual machine that gets fewer timer interrupts than it asks for, time-outs, `sleep` and network
  retries took up to 15 times longer. The tick counter now follows the processor's clock.
- Names resolved slowly where the network blocks public DNS servers: the server that answered last is
  asked first.
- TCP: a transfer could stop for good after the receiver's buffer had been full.
- C library: a file opened with `O_RDWR | O_TRUNC` (`fopen` mode `w+`) could not be read.

## 2026-12-09

### Added

- `desktop` 0.2.0, rewritten: one prompt instead of a task bar and a launcher, markers for windows
  out of view, an overview of the whole desk, a terminal window that runs `/bin/sh`, settings and
  packages that run the real commands. Changeable style: day or night, accent colour, background.
- Superprograms (system call 301): Ctrl+C does not end the desktop. Ctrl+Alt+Backspace does.
- Rights of programs: a program may use its own files, the files named on its command line, and what
  its package declares. For the rest it asks: this time, always, no. Commands `rights` and `trace`,
  manifest key `rights`, system call 410. Programs of packages without this key ask for the network
  and for files. The desktop needs the package built with this kernel or a later one.
- Users and login: administrators and users, no root. A user changes only their own files and does
  not see those of others. Login in both consoles and a login form on the desktop (`desktop` 0.3.0),
  lock with `Æ + L`. Commands `useradd`, `userdel`, `passwd`, `su`, `lock`, `logout`, system call
  411. Password hashes are in `/etc/shadow` (PBKDF2); old passwords stay valid.
- `build.sh` takes package names without a version and packs the usual set by default.

### Changed

- The style of the desktop, the profile of Surf and the saves of drift are in `~/.config` of each
  user. The old places are still read.
- The framebuffer is mapped write-combining for ring-3 programs.
- System messages (USB network, background programs) appear above the shell prompt. The typed line
  stays.

### Fixed

- The output of network commands (`ip a` and others) goes through pipes and redirections.

## 2026-11-17

### Added

- Process model: a file descriptor table per process, pipes, `dup`, `dup3`, `fcntl`, `spawn` with
  a descriptor map, `wait`, `getppid` (system calls 400 to 406).
- `seed`, the first ring-3 service process: `/etc/seed.conf`, restart policies, orphan adoption.
  Kernel parameter `seed=off`.
- Boot self-test of the process model (`user/proctest`).
- liboos `process` module. C library: `pipe`, `dup`, `posix_spawn`, `waitpid`, `popen`.
  `system` and `popen` need `/bin/sh`, which does not exist yet.

## 2026-11-15

### Added

- Installer mode 4: custom partitioning editor.
- C library based on musl 1.2.5, `scripts/oos-cc`, C examples and a Lua 5.4.7 package.
- Socket system calls for ring 3 (340 to 354) and the `drv-rtl8139` driver package.
- AMD DCN 2.1 driver with a vblank wait (not tested on real hardware).
- surf 0.3.0 features: PNG images, Russian and English, profiles.
- sysmon data module and new `/proc` fields.
- `ostp` 0.2.0: an OSTP client on ring-3 sockets with a SOCKS5 and HTTP CONNECT proxy.

### Changed

- The C library calls the kernel directly. The Linux system call layer is removed.
- Shell: new commands and `&` for package programs (see [Shell](docs/en/shell.md)).
- `kill` may signal pid 0. pid 1 stays protected.

### Removed

- The OSTP client inside the kernel (`net/ostp`) and the `ostp-core` kernel dependency. System
  call 280 keeps only the operations `http_get` (6) and `http_fetch` (9).

## 2026-11-14

- surf 0.2.0: own engine (`apps/surf-engine`) with a text and a desktop front end. It replaces a
  mock-up.

## 2026-11-04

### Added

- `desktop` package: frame pacing at 60 Hz, dirty-rectangle updates (system call 266), keyboard
  navigation and window placement on the endless desk (0.1.1, 0.1.2).
- Packages `sysmon`, `testbox` and `tomato-gui`, and a first AMD GPU driver (a baseline from work
  with another assistant; parts of it were rewritten later).

### Removed

- The kernel splash screen. The desktop opens no windows at start.

## 2026-11-03

### Changed

- The desktop and `oos-ui` moved out of the kernel into a package. The built-in demo is removed.
- The built-in shell command `ostp` is replaced by a package. A progress bar in `tomato`.

## 2026-11-01

### Added

- Installer version 2: a user account, language, time zone, network, packages, upgrade of an
  existing installation.
- System updates with the `ospab-base` package and a boot counter with rollback (the rollback was
  not tested end to end at the time of the commit).
- AeternaFS v2 as the persistent layer of `/`; `df`, `mount`, `mkfs`, `fsck`, `snap`.
- I/O APIC and MSI/MSI-X; drivers in ring 3 as packages (`devmgr`, `libdriver`, `drv-e1000`),
  system calls 254 and 290 to 299.
- `oosfs`: VMware disks, MBR, installed partitions, an interactive shell.
- Developer guide in English and Russian.

### Changed

- The version is 1.1.N and grows with every numbered ISO. GNU nightly on Windows.

### Fixed

- `open` modes: 1 creates or empties, 2 keeps the contents.

## 2026-10-31

- AeternaFS v2, a copy-on-write filesystem (`fs/aeternafs`), and the host tool `oosfs`.

## 2026-10-29

### Added

- ospab-boot for BIOS and an own hybrid ISO. Limine is removed.
- Ring 3: framebuffer, raw keyboard, clock and sound system calls.
- Packages `beeb`, `drift`, `olang`, `gfxtest`, `tone`.
- Display modes at run time, console scale, VMware autofit.
- `tomato` commands in the style of apt. The repository keeps one version per package.

### Changed

- Lock discipline in the kernel, a file descriptor table per process, console input for ring-3
  programs.
- Pasted line breaks act as Enter.

### Fixed

- BIOS loader halting on VMware; sound on ES1371 and HDA.

## 2026-10-11 to 2026-10-13

- A UEFI ISO with ospab-boot and no Limine.
- No more silent hangs on hardware without PIT interrupts.
- The roadmap states the purpose of the system: no root, sandbox by default, zero-copy.

## 2026-10-10

### Added

- Kernel objects, handles, synchronous IPC and notifications; shared memory and hardware handles.
- GUI toolkit `oos-ui` and a desktop session.
- ospab-boot menu, memory test, installation with ospab-boot and alongside other systems.
- NVMe and virtio-blk, USB (xHCI, HID).
- Signed package repository, programs from packages, the SDK in `apps/`.
- OSTP client inside the kernel (removed on 2026-11-15).
- Clipboard paste, serial console input, build number in `uname`.
- Documentation in English and Russian.

## 2026-10-09

### Changed

- The AI-era modules are removed. The license is AGPL-3.0-only.
- Foundation for a microkernel: freeing frame allocator, per-task kernel stacks, SMEP and SMAP,
  checked user pointers, an ELF loader and the first ring-3 program.
- Own UEFI loader, system clock from the ospab epoch, ACPI power-off, the shell rewritten.

## 2026-06-22

- First clean round trip to ring 3 through the scheduler.

## 2026-03-08 to 2026-03-14

- TLS 1.2 client with AES-128-GCM and P-256, `curl` rewritten, `nslookup`, `/etc/resolv.conf`.
- HDA audio, network and VFS work.

---

## [1.1.0] - 2026-03-07 - TCP stack and network fixes

### Added

- TCP stack (`net/tcp.rs`), a full RFC 793 implementation:
  - State machine: Closed, SynSent or Listen, SynReceived, Established, FinWait1/2, TimeWait or CloseWait, LastAck, back to Closed
  - 3-way handshake (SYN, SYN-ACK, ACK) and data transfer with seq/ack tracking
  - FIN teardown (active and passive close), RST handling in every state
  - Retransmit timer (3 s) and an 8 KiB ring-buffer receive queue per connection
  - 16-slot connection table, no heap allocation
  - Public API: `tcp_connect`, `tcp_listen`, `tcp_accept`, `tcp_send`, `tcp_recv`, `tcp_recv_nb`, `tcp_close`
- IPv4 TCP dispatch: protocol 6 goes to `tcp::handle_tcp()` from `ipv4::handle_ipv4()`.
- Hardware link detection that reads real registers instead of returning true:
  - RTL8139: MediaStatusRegister (0x58) bit 2 (clear means link OK)
  - Intel e1000: STATUS register bit 1 (LU, link up)
  - RTL8169: PHY Status register (0x6C) bit 1
- `net::link_up()` asks the active NIC for its hardware link state.
- RX/TX byte counters: `net::rx_bytes()` and `net::tx_bytes()` are atomics updated on every frame.
- `traceroute` (`axon net_tools`): ICMP TTL-based route discovery with `-m` and `-w` flags.

### Fixed

- `ifconfig` and `ip` no longer print a hardcoded `UP BROADCAST RUNNING MULTICAST`:
  - the interface name is the real driver name (RTL8139, Intel e1000, RTL8169/8111);
  - the UP or DOWN flag comes from the hardware link register;
  - when ARP times out, the broadcast-MAC gateway fallback is marked `(broadcast fallback)`;
  - RX/TX packet and byte counters are shown.
- `netstat`: the Status column shows the real hardware link state (it was always "Up").
- `signal_pid` and `signal_thread` dispatch on the signal number: SIGCONT sets Ready, SIGSTOP sets Waiting, anything else sets Dead.
- `env CMD` parses `KEY=VAL` overrides, runs the command and restores the environment.
- `tomato --tmt pack` prints a `[SIMULATION MODE]` warning for empty package manifests.
- Removed fake indicators from `seed log`, `df`, `top` and `netdiag`.

### Changed

- `net/mod.rs`: added `pub mod tcp`, `link_up()`, `rx_bytes()`, `tx_bytes()`.

---

## v1.1.0 (earlier notes) - architecture and installer

- Microkernel separation: network, drivers and the virtual filesystem moved out of ring 0 into userspace domains.
- VirtIO-Net driver: the stub is replaced by a working VirtIO 1.0 driver with PCI probing, BAR parsing and device feature negotiation.
- Copy-on-write VFS: the `FileSystem` trait is implemented for the CoW (overlay) filesystem, with writes kept strictly in the upper layer.
- Installer: the `aeterna-install` disk installer got a new minimalist interface with accurate progress bars.
- Bootloader: the Limine configuration now detects the native display resolution and uses it.

---

## v1.0.0 - initial release

The first stable release of the AETERNA microkernel. It boots from a hybrid BIOS/UEFI live ISO
through Limine. It ships an interactive shell with 30+ commands, a UEFI disk installer, a DOOM
port and the userland tools.

### Kernel and architecture

- x86-64 bare metal: Long Mode, SSE/FPU (CR4 `0x660`), GDT with TSS, IDT with 256 handlers
- PIC: 8259 remapped to IRQ 32–47; PIT IRQ 0 at 100 Hz; PS/2 keyboard on IRQ 1
- Memory: bitmap physical allocator, 128 MiB kernel heap (`linked_list_allocator`), 4-level PML4 page tables
- Boot protocol: Limine 10.8.2, framebuffer via GOP, HHDM, memory map
- Framebuffer: 8×16 VGA bitmap font, 32-bit BGRA pixel format
- Serial: COM1 115200 8N1, structured boot log with `[OK]` and `[FAIL]` markers
- FPU save and restore: `fxsave`/`fxrstor` in all interrupt stubs

### Storage drivers

- ATA PIO: polling, 28-bit LBA, read, write, identify, error recovery
- AHCI SATA: PCI BAR5, HBA reset, NCQ port init, DMA read and write, flush cache command
- NVMe: PCI BAR0, admin queue setup, I/O queue pair, PRP-based transfers, namespace identify, flush

### Audio drivers

- AC97: Intel ICH-compatible, DMA BDL ring, 44100 Hz VRA, mixer volume control
- ES1371: Ensoniq AudioPCI and Creative CT5880 (VMware Workstation native)
- Common API: the `soundtest` command plays a 440 Hz sine wave

### Network stack

- RTL8139: PCI NIC, DMA TX/RX ring buffers, interrupt-driven receive
- Intel e1000: PRO/1000 Gigabit Ethernet, descriptor rings, EEPROM MAC read
- Protocols: Ethernet, ARP (TTL cache), IPv4 (header checksum), ICMP, UDP, SNTP
- `ping -c N <ip>`: round-trip time in microseconds from the TSC
- `ntpdate`: one-shot SNTP sync over UDP/123

### Virtual filesystem

- VFS: POSIX-style trait layer, mount table, path resolution
- RamFS: in-memory `BTreeMap<String, RamNode>` behind a `spin::Mutex`
- Deferred sync: a dirty flag and a 182-tick PIT timer trigger serialisation to LBA 2048 of the boot disk
- Boot recovery: RamFS is deserialised from LBA 2048 if the magic header is present
- Standard directories: `/etc`, `/proc`, `/dev`, `/home`, `/tmp`, `/sys`, `/boot`, `/var`
- 27+ nodes created at boot: `/etc/hosts`, `/etc/motd`, plumrc, seed config and others
- C FFI for DOOM: `rust_vfs_open/read/write/close/seek/rename/access/opendir`

### UEFI disk installer

- GPT: protective MBR, primary and backup GPT headers, CRC32 per spec
- FAT32 ESP: dynamic sectors-per-cluster formula (at least 65525 clusters, EDK2 compatible)
- LFN support: `lfn_checksum()`, `lfn_entry()`, UCS-2LE encoding; short name `LIMINE~1CON`
- Installed files: `/EFI/BOOT/BOOTX64.EFI`, `/boot/KERNEL`, `/limine.conf`
- Multiple controllers: NVMe, then AHCI, then ATA, taken in that order
- Verification: reads back MBR, GPT, VBR, FAT[0..7] and the EFI MZ magic before reporting success
- Disk flush: three explicit `disk_flush()` calls, after GPT, after the ESP files and before verification
- Serial trace: every installer step is logged to COM1 with hex dump helpers

### Userland tools

- plum, a POSIX shell: variables (`$VAR`, `${VAR}`, `$?`), `export`, `alias`, `source`,
  `if/then/else/fi`, `for/while/do/done`, functions, `$(( ))`, `$( )`, `/etc/plum/plumrc`
- grape, a full-screen nano-style editor: title, status and help bars, `Ctrl+O/X/K/U/W/G/T`,
  arrow keys, PgUp/PgDn, search with wrap-around, block cursor, directories created on save
- tomato, the package manager: `-S/-R/-Q/-Qi/-Ss/-Sy/-Syu`; a built-in repository of 10 packages;
  installed packages tracked in `/var/lib/tomato/`
- seed, the init system: 9 services (`kernel`, `vfs`, `scheduler`, `console`, `serial`,
  `keyboard`, `network`, `storage`, `plum`); policies `always`, `once`, `manual`; `/etc/seed/init.conf`
- tutor, an interactive tutorial: `intro`, `fs`, `net`, `mem`, `kernel`, `commands`

### Terminal

- 30+ built-in commands: `ls`, `cat`, `cd`, `pwd`, `mkdir`, `touch`, `rm`, `echo` (`>` and `>>`),
  `ping`, `ifconfig`, `ntpdate`, `free`, `lsmem`, `lspci`, `lsblk`, `fdisk`, `dmesg`,
  `version`, `uname`, `about`, `whoami`, `hostname`, `date`, `uptime`,
  `install`, `reboot`, `shutdown`, `poweroff`, `halt`, `sync`,
  `export`, `alias`, `unalias`, `env`, `set`, `unset`, `type`, `source`
- Command history (16-entry ring, Up and Down), tab completion, Ctrl+C interrupt, Ctrl+L clear
- All output is mirrored to the COM1 serial port

### DOOM

- doomgeneric port: 640×400 rendering on the UEFI framebuffer, 32-bit BGRA
- A freestanding C runtime (`malloc`, `free`, `printf`, `sprintf`, `memcpy`, `memmove`,
  `memset`, `qsort`, `sqrt`, `atan2` and others) tied to the kernel heap through `#[no_mangle]` FFI
- PS/2 keyboard with scancode-to-DOOM translation; F1–F10 menu navigation
- Saves and loads at `/doom/doomsav{0-5}.dsg` through the VFS, persisted by the deferred disk sync

### Build system

- `build.sh` compiles DOOM C (`gcc -nostdlib`), builds the kernel (`cargo build --release`),
  strips debug info (`llvm-objcopy --strip-debug`, output about 6 MB), then builds the hybrid ISO (`xorriso`)
- `bash build.sh kernel` builds only the kernel and skips the ISO
- Zero-warning policy on every commit

---

## [0.x] - pre-release development

Internal development series. Not tagged publicly.
