# ospab.os documentation

The documentation is written in English first. The [Russian version](../ru/README.md) is a
translation and can lag behind.

## Using the system

- [Getting started](getting-started.md): run ospab.os in VMware or QEMU, the first commands.
- [Installation](installation.md): install to a disk, install alongside Windows and Linux, boot it.
- [Shell and tools](shell.md): the `plum` shell, coreutils, keys, clipboard, serial console.
- [Disks](disks.md): partitions, `mkfs`, `mount`, FAT32 and AeternaFS.
- [Packages](packages.md): `tomato`, the signed repository, writing and packaging programs.
- [Users and login](accounts.md): administrators and users, passwords, login and lock.
- [Recovery](recovery.md): a forgotten password, a broken update, a disk check.
- [Rights](rights.md): what a program may use, questions, the journal.
- [Networking and OSTP](networking.md): addresses, `curl`, DNS, time, the OSTP client.
- [Desktop and GUI applications](gui.md): the desktop session and its keys; writing a GUI
  application: [gui-apps.md](gui-apps.md).
- [Surf](surf.md): the web browser, text and desktop versions.
- [olang](olang.md): the `ol` interpreter for the olang language, what differs from the original.
- [sysmon](sysmon.md): system monitor, full-screen text version and desktop version.
- [beeb](beeb.md): BBC Micro emulator (bring your own MOS ROM and disc images).
- [drift](drift.md): space trading and combat game with a story campaign.
- [Hardware](hardware.md): supported devices and recommended VM settings.

## Developing for ospab.os

Start with the [developer guide](dev/README.md).

- [Overview](dev/README.md): what you can write, where it lives, how much runs in ring 0.
- [Your first program](dev/first-program.md): create a crate, build, package, install, debug.
- [liboos reference](dev/liboos.md): the API of ring 3 programs, with examples and error codes.
- [C programs](dev/c-programs.md): the C library, `oos-cc`, the C examples, Lua, and `tcc`, the compiler that runs in ospab.os.
- [Porting a program](dev/porting.md): what can be ported, how, and what is missing for Python and Qt.
- [Drivers in ring 3](dev/drivers.md): `devmgr`, `libdriver`, driver packages.
- [Writing a game](dev/games.md): screen, raw keyboard, sound, frame pacing, heap size.
- [Kernel hacking](dev/kernel-hacking.md): code map; add a shell command, a system call, a driver.
- [Testing](dev/testing.md): build targets, smoke test, QEMU command lines, host tests, tools.
- [Contributing](../../CONTRIBUTIONS.md): workflow, commit style, license, bug reports, AI-agent rules.

## Developing the system

- [Building](building.md): toolchain, build targets, ISO and disk images, the smoke test.
- [Architecture](architecture.md): boot flow, rings, memory, scheduler, kernel objects and IPC.
- [Kernel internals](kernel.md): locks, descriptors, processes, interrupts.
- [System call ABI](syscall-abi.md): numbers, registers, objects and rights.
- [GUI](gui.md): the UI toolkit and the plan for the compositor.
- [AeternaFS v2](aeternafs.md): the copy-on-write filesystem and the `oosfs` host tool.
- [Boot](boot.md): the ospab-boot loader, disk and ISO layout, config file, updates.

Project-level documents stay in the repository root: [ROADMAP.md](../../ROADMAP.md) (plan, in
Russian), [AUDIT.md](../../AUDIT.md) (state of the code, also in Russian),
[CONTRIBUTIONS.md](../../CONTRIBUTIONS.md).

## Conventions

- Commands you type in ospab.os are shown after a `#` prompt; commands for your PC are shown
  without one.
- "Ring 0" is the kernel, "ring 3" is user programs. "ISO N" or "build #N" is the number shown
  by `uname -a`.
