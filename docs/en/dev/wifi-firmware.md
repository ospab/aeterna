# Wi-Fi firmware staging

No Wi-Fi firmware is approved for redistribution or bundled in AETERNA.
PCI detection alone does not establish support. Select the adapter by its
vendor, device and subsystem IDs before choosing a firmware image.

## Redistribution manifest

There are no entries yet. For each reviewed image, record:

- Supported hardware IDs and firmware revision.
- The upstream source URL, exact image filename, byte length and digest.
- The effective license and required notice, with the upstream license source.
- Whether redistribution is allowed for the intended delivery, or the image
  must be obtained by the operator.

Do not add firmware binaries to this repository. Do not select an image based
only on a matching filename. Leave firmware absent when its source or
distribution terms are unverified.

The [Linux AX210 driver configuration](https://github.com/torvalds/linux/blob/master/drivers/net/wireless/intel/iwlwifi/cfg/ax210.c)
lists API 89 for the Ty/Gf profile. Its candidate pair is
`iwlwifi-ty-a0-gf-a0-89.ucode` and `iwlwifi-ty-a0-gf-a0.pnvm`.
This is not a manifest approval. Confirm the adapter profile and pin both
images to one reviewed [Linux Firmware](https://gitlab.com/kernel-firmware/linux-firmware)
revision; confirm the notices in that revision's `WHENCE` and license before
listing any images as redistributable.

The [development identity pin](https://kernel.googlesource.com/pub/scm/linux/kernel/git/firmware/linux-firmware/+/dafb7e8506a72e4436a72ac191d85415e48685b5)
records Intel's core103-40 update to both files. The microcode is 1,678,816
bytes and PNVM is 55,020 bytes. The exact SHA-256 values are in
`ax210_ty_gf_candidate_matches`. The pinned `WHENCE` lists the microcode's
build as `86.735b75a4.0` even though the filename suffix is `-89`; do not
treat the suffix as the build string. The pinned `LICENCE.iwlwifi_firmware`
allows distribution of unmodified binaries under its conditions, including
retaining the notice and disclaimer. This development pin does not bundle
the files. Use independently obtained original files.

## Driver boundary

`drivers::firmware::stage_exact` reads into an existing buffer of the size
specified by the driver. The caller must enforce the device-specific size
limit before allocating, obtain the bytes through an authorized reader, and
check the reviewed image identity and vendor format before any device write.
On read failure or size mismatch the staging buffer is cleared. This helper
does not upload firmware or enable Wi-Fi.

`stage_ax210_pair` checks both lengths through the same bounded API and
requires the driver's identity and compatibility validator to pass before
returning a pair. It erases both staging buffers on either failure. The
transport must implement its own boot and PNVM sequencing.

The VFS provider reads the exact two filenames under
`/usr/lib/firmware/intel/iwlwifi/`. It requires ordinary read access, only
accepts files, and checks both digests before returning. Invoke it from the
authorized process context after matching the hardware profile. The provider
does not search other directories or run automatically at boot.
