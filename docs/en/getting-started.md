# Getting started

## What you need

- An ISO: `isos/ospab-os-v2-N.iso` from a build (see [Building](building.md)) or from a release.
- VMware Workstation (the main test target) or QEMU.

## VMware Workstation

Create a new virtual machine with these settings:

| Setting | Value | Why |
|---|---|---|
| Guest operating system | Other, version Other 64-bit | Plain "Other" (32-bit) starts 32-bit UEFI firmware, which cannot load a 64-bit loader |
| Firmware | BIOS or UEFI (Secure Boot off) | ospab-boot has a BIOS and a UEFI front-end. It is not signed, so Secure Boot must stay off |
| USB controller | USB 3.x | USB keyboards and mice need the xHCI driver. USB 2 (EHCI/UHCI) is not supported yet |
| Hard disk | NVMe, SATA or IDE, 2 GB or more | All three work |
| Network adapter | NAT | e1000, vlance and vmxnet3 all work |
| Sound card | default | ES1371 |
| Guest isolation | copy and paste enabled | Ctrl+V then pastes the Windows clipboard |
| SCSI controller | none, or LSI Logic | The BusLogic controller is refused for 64-bit guests |

Attach the ISO to the CD/DVD drive and power on. In either firmware mode ospab-boot shows a menu
for 5 seconds:

- ospab.os Live: the full system, running from the CD.
- ospab.os Desktop: the desktop session.
- ospab.os Installer: starts the installer directly.
- ospab.os (debug), Memory test, Reboot, Power off, and on UEFI only, Firmware settings.

The installer's "Erase entire disk" mode makes a disk that boots on both BIOS and UEFI. "Install
alongside other systems" needs UEFI and is refused when the live system runs on BIOS.

## QEMU

```
qemu-system-x86_64 -cdrom isos/ospab-os-v2-N.iso -m 512M -serial stdio
```

This takes the BIOS path (SeaBIOS). To boot from a USB stick instead of a CD, use
`-drive file=isos/ospab-os-v2-N.iso,format=raw,if=none,id=u -device qemu-xhci -device usb-storage,drive=u`.

Extras you may want: `-cpu max` (AVX, SMEP/SMAP, RDRAND), `-device intel-hda -device hda-duplex`
for sound, `-device qemu-xhci -device usb-kbd` for a USB keyboard, and UEFI firmware such as
OVMF via `-drive if=pflash,format=raw,readonly=on,file=OVMF_CODE.fd`.

## The boot log

Every boot step prints one status line, on the screen and on the serial port:

```
[  OK  ] Network: Intel e1000, 10.0.2.15 via DHCP
[  --  ] NVMe: no controller
[ WARN ] ...
[ FAIL ] ...
```

`--` means optional hardware is absent, which is normal. The boot reports
`[  OK  ] Ring 3 self-test: N checks passed` before starting the console. Wait for the prompt
or login screen, not just for a shell startup message.

## First commands

```
# help                 all commands; help <cmd> for details
# tutor                a short guided tour
# uname -a             kernel version and build number
# date                 local time; date -e prints seconds since 2012-08-09
# ip addr              network address
# curl https://ipinfo.io    an HTTPS request
# tomato update           sync the package repository
# install              install to a disk
# shutdown             power off through ACPI
```

Next: [Installation](installation.md), [Shell and tools](shell.md).
