# Hardware

ospab.os is developed and tested in VMware Workstation and QEMU. Real hardware is untested.

| Class | Supported | Notes |
|---|---|---|
| Firmware | UEFI (x86-64) and legacy BIOS, both through ospab-boot | the ISO and an installed disk boot on both; "install alongside" needs UEFI |
| CPU | x86-64; uses SSE2, XSAVE/AVX, NX, SMEP/SMAP, RDRAND when present | one core (no SMP yet) |
| Disks | ATA PIO (IDE), AHCI (SATA), NVMe, virtio-blk | first NVMe controller, namespace 1; 512-byte and 4K sectors |
| Network | Intel e1000 family, RTL8139, RTL8169/8111, virtio-net, AMD PCnet (VMware vlance), VMware vmxnet3; USB RNDIS, CDC-NCM, CDC-ECM (phone tethering, [Networking](networking.md#usb-tethering)) | IPv4 only; no Wi-Fi |
| Audio | Intel HDA, AC97, Ensoniq ES1371/ES1373/CT5880, ES1370 | 16-bit stereo, polled DMA |
| Input | PS/2 keyboard and mouse, USB keyboard and mouse through xHCI (incl. hubs), VMware absolute mouse | no EHCI/UHCI, no hot-plug |
| Video | UEFI GOP and BIOS VBE 2.0 (32-bit linear) framebuffer, VMware SVGA II | software rendering |
| Platform | ACPI (power-off, reset, power button, MADT), PCI, CMOS RTC, I/O APIC, MSI/MSI-X, local APIC timer, PIT, 8259 PIC fallback | one CPU; no AML interpreter |
| Host integration | VMware backdoor: clipboard, absolute mouse, autofit (GuestRPC) | |

## Recommended VMware settings

See the table in [Getting started](getting-started.md#vmware-workstation). In short: Other
64-bit, UEFI without Secure Boot, USB 3.x, copy and paste enabled, no BusLogic SCSI.

## Display modes and autofit

The boot loader sets the first mode (the `resolution` key in its config; on a laptop it takes the
GOP mode, for example 1920x1080). After boot the kernel can change the mode at run time only on
the VMware SVGA II adapter (VMware, and QEMU with `-vga vmware`). Other machines keep the boot
mode, and `display list` shows just that one.

| Item | Behaviour |
|---|---|
| Modes | any WxH from 640x480 up to the device limit and its video memory (32 bpp needs `W*H*4` bytes); the width is rounded down to a multiple of 8 (the adapter shears rows otherwise: 1366 becomes 1360) |
| Presets | 1024x768, 1280x720 (`hd`), 1280x800, 1280x1024, 1366x768, 1600x900, 1920x1080 (`fullhd`), 2560x1440 (`2k`), 3840x2160 (`4k`); only those that fit are listed |
| Switch | `display set fullhd`. The framebuffer address, size and pitch are reprogrammed and the console is redrawn |
| Saved | `/etc/display.conf` (`mode=`, `auto=`, `scale=`), applied after the console starts |
| Console font | 8x16, scaled by an integer: automatically 2x from 2560 px wide (`display scale 1\|2\|auto`) |

Autofit makes the guest follow the VMware window, as VMware Tools does. The kernel opens the
GuestRPC channels over the backdoor (port 0x5658, command 0x1E). On an RPCI channel it tells the
host `tools.capability.resolution_set 1`, and on a TCLO channel it answers `Resolution_Set <w> <h>`
with `OK `. The channels are polled from the console idle loop, at most every
100 ms. Autofit is on by default under VMware. `display set` turns it off and `display auto` turns
it back on. It needs the VMware option View > Autofit Guest and does nothing outside VMware.
Without VMware Tools the host may not send `Resolution_Set` at all. `display set` still works
then. The serial log shows every step with the `[DISPLAY]` tag (channel open, capabilities,
requests, mode changes).

## AMD integrated graphics (DCN 2.1)

Device ids 1002:1636 (Renoir), 1638 (Cezanne), 164C (Lucienne), 15E7 (Barcelo), for example
the Ryzen 7 5825U. The display stays on the UEFI framebuffer; there is no AMD modesetting,
acceleration or power management.

Works (as designed, not yet confirmed on real hardware): the kernel finds the GPU, maps the
register BAR5 uncached, reads the state of the four display timing generators (OTG), picks the
one whose frame counter runs, and `screen_wait_vblank` (syscall 310) waits for the start of
vblank on it. Nothing is written to the GPU.

Untested: everything above on real hardware. Page flip (`amdgpu.flip=1` on the kernel command
line, off by default) only checks the surface layout and prepares a second buffer behind the
framebuffer in VRAM; nothing calls it yet, so it has no visible effect.

Other AMD GPUs are only named in the boot log. Virtual machines have no AMD GPU and the code
never runs there. Disable: kernel command line `amdgpu.off=1` (only the PCI id is read; 310
returns -7 and the desktop keeps software pacing).

Serial log lines start with `[AMDGPU]`. Expected on a working machine: `chip: Barcelo`, four
`OTGn control=... position=...` lines, `OTGn frame counter A -> B in 40 ms` with A different
from B (about 2 frames at 60 Hz) for the active one, then `vblank wait available`. If the
registers read as all-ones or no OTG runs, the log says `vblank disabled` and 310 returns -7.
Report such a log: the register layout would then need fixing for that chip.

## Diagnostics

Every driver logs to the first serial port with a tag such as `[AHCI]`, `[NVME]`, `[XHCI]`,
`[HDA]`, `[e1000]`. In VMware add a serial port that writes to a file to read it; in QEMU use
`-serial stdio` or `-serial file:boot.log`.
