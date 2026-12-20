<div align="center">

# ospab.os

### A microkernel operating system for x86-64, written in Rust

[![Language](https://img.shields.io/badge/Language-Rust%20%28no__std%29-f74c00?style=flat-square&logo=rust&logoColor=white)](https://www.rust-lang.org/)
[![Architecture](https://img.shields.io/badge/Architecture-x86__64-0366d6?style=flat-square)](#)
[![License](https://img.shields.io/badge/License-AGPL--3.0-2ea44f?style=flat-square)](LICENSE)

[English](README.md) · [Русский](README_ru.md) · [Documentation](docs/en/README.md) · [Документация](docs/ru/README.md)

</div>

ospab.os is a closed, vertically integrated operating system written from scratch in Rust.
Its kernel is called æterna (ÆTERNA). It makes no attempt to run Linux or Windows programs: the
bootloader, kernel, drivers, network stack, shell, package manager and tools are written
together and fit each other. It belongs to the ospab ecosystem and has a client for the
[OSTP](https://github.com/ospab/ostp) transport.

> **Status: research system, mid-redesign.** The kernel is moving from a single-address-space
> monolith to a real microkernel. Ring-3 processes, kernel objects, capabilities, IPC, pipes and
> `spawn`/`wait` work. Most drivers, the network stack, the filesystem and the shell still run
> inside the kernel. Only one CPU is used. The plan is in [ROADMAP.md](ROADMAP.md), the
> unflattering state of the code is in [AUDIT.md](AUDIT.md).

---

## What works today

| Area | State |
|---|---|
| Boot | Own loader ospab-boot for BIOS and UEFI (menu, memory test, FAT and ISO9660 readers); hybrid ISO that boots from CD and USB on both |
| Install | Full-screen installer: erase a disk, install alongside Windows and Linux on the existing ESP, upgrade an installation, or edit the partitions yourself |
| CPU | GDT/TSS, IDT, APIC timer, I/O APIC and MSI/MSI-X, preemptive scheduler, per-task kernel stacks, XSAVE (AVX state); one CPU |
| Memory | Bitmap frame allocator, 4-level paging, per-process address spaces, NX, SMEP/SMAP |
| Processes | ELF programs on the `x86_64-unknown-oos` target; per-process descriptor tables, pipes, `spawn`/`wait`; `seed` starts and restarts services |
| Libraries | liboos (Rust); a C library based on musl 1.2.5 that calls the kernel directly, with `scripts/oos-cc` |
| Microkernel | Kernel objects, per-process handle tables with rights, synchronous IPC, notifications, shared memory; ring-3 drivers for e1000 and RTL8139 as packages |
| Storage | ATA PIO, AHCI, NVMe, virtio-blk; GPT; AeternaFS v2 for the writable filesystem layer |
| Network | e1000, RTL8139/8169, virtio-net, AMD PCnet (VMware vlance), vmxnet3; IPv4, TCP, UDP, DHCP, DNS, NTP, TLS 1.2 client; socket system calls |
| OSTP | Package `ostp`: share links, subscriptions, UDP and UoT, a local SOCKS5 and HTTP CONNECT proxy |
| Audio | Intel HDA, AC97, ES1371/ES1373 (VMware), ES1370 |
| Input / video | PS/2 and USB (xHCI) keyboard and mouse, VMware mouse, UEFI GOP and BIOS VBE framebuffer, VMware SVGA II; AMD DCN 2.1 vblank (not tested on hardware) |
| Host integration | VMware clipboard (Ctrl+V, `clip`), console input over the serial port |
| Shell | `plum`: variables, pipes, redirects, control flow, functions, scripts; coreutils; Ctrl+C; `&` for package programs |
| Packages | `tomato` with the signed repository tmt.ospab.org; system updates with rollback; programs such as the desktop, the web browser `surf`, `sysmon`, Lua 5.4.7 |
| Power and time | ACPI power-off and reset; system clock counts from the ospab epoch, 2012-08-09 |

Programs from packages, `seed`, `devmgr` and the ring-3 drivers run in ring 3. The rest runs in
ring 0 today. Moving the console and the shell into ring 3 is the next roadmap step, together
with SMP.

Not done yet: SMP, `execve`/`fork`, signals, `/bin/sh` for C programs.

## Quick start

1. Download an ISO from the releases or build one (see below).
2. In VMware Workstation create a VM: Other 64-bit, firmware UEFI (Secure Boot off) or BIOS,
   USB controller USB 3.x. Attach the ISO and boot.
3. In the console try `help`, `tutor`, `uname -a`, `tomato update`, `install`.

Full guide: [docs/en/getting-started.md](docs/en/getting-started.md).

## Building

Requirements: Rust nightly with `rust-src`; for the ISO also `xorriso`, `mtools` and
`mkfs.vfat` (on Windows, build the ISO from WSL).

```bash
./build.sh kernel   # kernel only, fast compile check
./build.sh          # bootable hybrid ISO in isos/ospab-os-v2-N.iso
./build.sh image    # GPT disk image with ospab-boot, no WSL needed
```

The build number `N` appears in `uname -a`. By default, all packages from `apps/dist/` go on the ISO.
`ISO_PACKAGES` can select a subset. Details: [docs/en/building.md](docs/en/building.md).

## Documentation

| | |
|---|---|
| [Getting started](docs/en/getting-started.md) | Running in VMware and QEMU, first steps |
| [Building](docs/en/building.md) | Toolchain, build targets, smoke test |
| [Installation](docs/en/installation.md) | Installer modes, dual boot, boot instructions |
| [Architecture](docs/en/architecture.md) | Boot flow, rings, memory, scheduler, kernel objects |
| [Shell and tools](docs/en/shell.md) | plum, coreutils, keys, clipboard |
| [Packages](docs/en/packages.md) | tomato, the `.tmt` format, the repository, the SDK |
| [Networking and OSTP](docs/en/networking.md) | Network stack, `ip`, `curl`, the `ostp` package |
| [Hardware](docs/en/hardware.md) | Supported devices and VM settings |
| [Developing for ospab.os](docs/en/dev/README.md) | Write a program, a game, a driver; liboos API, testing, contributing |

## Project layout

```
arch/x86_64/   CPU setup, interrupts, TSS, framebuffer, serial, keyboard, mouse, boot protocols
boot/          ospab-boot loader (BIOS and UEFI) and its config
core/          scheduler, syscalls, kernel objects, IPC, ELF loader
mm/            frame allocator, page tables, user copies, heap
drivers/       storage, audio, GPU, VMware integration
net/           NIC drivers, the network stack, TLS
vfs/           VFS, RamFS, copy-on-write root, disk sync
fs/            the AeternaFS v2 filesystem crate
src/           kernel entry, console, installer, time, shell and coreutils
userland/      grape, tomato and the seed status command (built into the kernel)
user/          liboos runtime, libdriver and built-in ring-3 programs
apps/          SDK workspace for packaged programs
libc/          C library: files laid over musl and the list of removed musl files
scripts/       build, ISO, libc and test scripts
gui/           software UI toolkit
tools/         mkimage, oosfs, tmt packer and repository tools
docs/          documentation in English (docs/en) and Russian (docs/ru)
```

## License

[GNU Affero General Public License v3.0](LICENSE) (AGPL-3.0-only). Bundled fonts in `gui/fonts`
are under the SIL Open Font License.
