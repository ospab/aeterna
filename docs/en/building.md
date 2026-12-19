# Building

## Requirements

- Rust nightly with the `rust-src` component (the kernel and user programs use `build-std` and
  JSON target specifications).
- Stable Rust for the host tools (`tools/tmt`). Its `rust-toolchain.toml` selects it.
- For the ISO: `xorriso`, `mtools` and `mkfs.vfat`. On Windows they come from WSL. The kernel,
  user programs, both loaders and the disk image build natively in Git Bash.
- No assembler. The BIOS loader's real-mode code is `global_asm!` in Rust (see [Boot](boot.md)).
  Only `dd` is used, to place the BIOS stage 2 in `bios.img`.
- For the DOOM build: a C compiler in WSL/Linux. `target/doom/libdoom.a` is reused once built.

## Build targets

```bash
./build.sh kernel   # kernel only: a fast compile check (build number "dev")
./build.sh          # kernel + both loaders + hybrid BIOS+UEFI ISO: isos/ospab-os-v2-N.iso
./build.sh image    # kernel + both loaders + GPT disk image (BIOS boot partition + FAT32 ESP): isos/ospab-os-v2-N.img (no WSL)
```

On Windows run the ISO build through WSL:

```
wsl.exe -d Debian -e bash -lc 'cd /mnt/d/ospab-projects/ospab.os-v2 && ./build.sh'
```

`build.sh` does this, in order:

1. Builds the DOOM library if `target/doom/libdoom.a` is missing.
2. Builds the ring-3 programs in `user/`, without `RUSTFLAGS`, which would override their linker script.
3. For an ISO with packages (`ISO_PACKAGES` not empty): builds the programs in `apps/` and the tool
   `tmt`, and packs every manifest in `apps/pkg/` (except `ospab-base`) into `apps/dist/`. A package
   that cannot be packed gives a warning; the file of an earlier build stays.
4. Builds the kernel for `x86_64-ospab.json`.
5. Builds the ospab-boot UEFI loader in `boot/uefi` and the BIOS loader in `boot/bios`
   (`scripts/bios-image.sh`).
6. Assembles the hybrid ISO with `scripts/mkiso.sh` (xorriso: El Torito for BIOS and UEFI, MBR and
   GPT for USB sticks), or the disk image with `tools/mkimage.rs`.

## Packages on the ISO

`ISO_PACKAGES` is a space-separated list of packages from `apps/dist/`. A name without a version
(`desktop`) means the newest file, a file name (`desktop-0.2.0.tmt`) this one. Without the variable
the list in `build.sh` is used. The live system installs
these packages at boot (log line `Packages: N from the boot medium installed`), and the installer
offers them without a network.

```bash
./build.sh                          # the usual packages
ISO_PACKAGES="desktop testbox ostp" ./build.sh
ISO_PACKAGES="" ./build.sh          # no packages
```

- The ISO carries all selected application packages in one boot module. There is no 13-package
  limit; the size of the boot medium, the EFI image and available RAM still matter.
- The host `tmt` tool compresses that catalog when it helps fit the small EFI image. Package
  bytes and checksums are unchanged after unpacking. This is not package signing.
- A requested package that is not in `apps/dist/` stops the build. System-update packages are
  not boot application packages.
- The EFI image inside the ISO must stay under 31 MiB; `scripts/mkiso.sh` stops otherwise.
- The disk image (`./build.sh image`) contains no packages.
- The packages `c-examples` and `lua` need the C library first
  ([C programs](dev/c-programs.md)).

The ISO boots on BIOS and UEFI machines, from a CD and from a USB stick
(`dd if=ospab-os-v2-N.iso of=/dev/sdX bs=4M`).

## Build number

`N` is the next free number among `isos/ospab-os-v2-*.iso` and `*.img`. It is compiled into the
kernel together with the short git commit (a `+` means uncommitted changes) and the UTC date:

```
# uname -a
ÆTERNA ospab 1.1.3 #195 e8f4f4f+ 2026-10-09 x86_64 ospab.os
```

The version is major.minor from `Cargo.toml` plus the build number minus 192 (build 193 is
1.1.1). Builds up to 192 are 1.1.0. An unnumbered build is `1.1-dev`. The rule is in `build.rs`.

Environment overrides:

| Variable | Effect |
|---|---|
| `ISO_PATH` | write the ISO to this path instead of the numbered name (the build number becomes `dev`) |
| `ISO_ROOT` | staging directory for the ISO tree; parallel builds need different ones |
| `OSPAB_BUILD` | force the build number |

## Other parts

| Part | Command |
|---|---|
| ospab-boot UEFI loader | `cd boot/uefi && cargo build --release` |
| ospab-boot BIOS loader | `scripts/bios-image.sh` (writes `boot/bios/target/bios.img`) |
| ISO from built parts | `scripts/mkiso.sh [OUT.iso]` (in WSL/Linux; env `KERNEL`, `LOADER`, `BIOS`, `CFG`, `ISO_ROOT`) |
| Packaged programs and repository | `bash apps/build.sh [repo DIR]` or `.\apps\build.ps1 [-Repo DIR]` |
| tmt host tool | `bash tools/tmt/build.sh` |
| C library | `scripts/build-libc.sh`, check with `scripts/check-libc.sh` (WSL/Linux) |
| Programs of others (Lua) | `ports/port.sh build all` (WSL/Linux), see [Port recipes](dev/ports.md) |
| GUI mockups (host) | see `gui/` |

## Smoke test

`scripts/smoke-test.ps1` boots an ISO headless in QEMU and waits for the Plum prompt marker or
the ring-3 shell startup marker on serial. Then it types commands, takes a screenshot, and
fails on any `[ FAIL ]`, panic or exception. For ring 3, check the screenshot for actual output:

```powershell
& scripts\smoke-test.ps1 -Firmware uefi -Disk ide -Audio hda -Commands "uname -a","date -e" -Shutdown
```

Parameters: `-Iso`, `-Firmware bios|uefi`, `-Disk none|ide|ahci|nvme`,
`-Nic e1000|pcnet|vmxnet3|virtio`, `-Audio none|hda|ac97|es1370`, `-TimeoutSec`, `-Commands`,
`-Shutdown`.

## Boot-time self-test

Every boot runs ring-3 checks: a process round trip, two tasks with blocking system calls,
user-pointer validation, AVX state, an ELF program, the process model (`user/proctest`: pipes,
`spawn`, `wait`, `seed`) and frame leaks. Other groups run only with the kernel command line
option `selftest=ipc`, `selftest=mem`, `selftest=sched` or `selftest=all`.

## Tips

- If a Windows build and a WSL build share `target/`, WSL may reuse a stale kernel. Check the
  build number in the boot log.
- Some sources use CRLF line endings. Git Bash `sed` and `grep` strip carriage returns, so use an
  editor or `perl` for scripted edits.
