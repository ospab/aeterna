# Desktop and Surf preview

This branch is for a disposable AETERNA VM, not an update to an existing
installation. It contains source; no ISO, TMT package, certificates or test
keys are published here.

Do not upload any ISO or TMT produced by this preview to a distribution
repository. Keep Surf and its standalone QuickJS worker in disposable test
machines until the public-site checks and script integration are ready.
Keep the repository signing key on the authorized signing machine.

## Build the two application packages

Run from the checkout in Linux or WSL with the project's nightly Rust
toolchain and `rust-src` installed. Build the host TMT packer first:

```sh
bash tools/tmt/build.sh
cd apps
env -u RUSTFLAGS cargo +nightly build --release -p desktop -p surf
mkdir -p preview-dist
../tools/tmt/bin/tmt pack pkg/desktop.toml -o preview-dist
../tools/tmt/bin/tmt pack pkg/surf.toml -o preview-dist
```

The app workspace still resolves its declared dependencies and may need a
network connection or a populated Cargo cache, even when building two
packages. Do not remove the native target or replace it with a Linux build.

Surf also needs the native `surf-transport` and `ca-certificates`
packages at runtime. Build them from the repository root with
`bash ports/port.sh build surf-transport` after building the native
C SDK. See [Surf's transport notes](../../../apps/surf/transport/README.md)
for the dependencies and isolated HTTPS regression test.

## Check the exact packages in a disposable QEMU ISO

Use the checkout and package hashes recorded by the native build. Obtain those
hashes before assembling the ISO; a hash of whatever happens to be in
`apps/dist` does not identify a build. Return to the root of a clean checkout
and set `PREVIEW_COMMIT`, `DESKTOP_SHA256` and `SURF_SHA256` from that record.
This example checks Desktop and Surf startup offline. It intentionally does
not include the transport packages or JavaScript worker, so it only exercises
browser-internal pages, not networking or JavaScript.

```bash
set -euo pipefail
test "$(git rev-parse HEAD)" = "${PREVIEW_COMMIT:?set the recorded source commit}"
git diff --quiet HEAD
scratch="$(mktemp -d)"
tmt="$PWD/tools/tmt/bin/tmt"
mkdir "$scratch/packages"
cp apps/preview-dist/desktop-0.4.6.tmt apps/preview-dist/surf-0.4.2.tmt "$scratch/packages/"
desktop="$scratch/packages/desktop-0.4.6.tmt"
surf="$scratch/packages/surf-0.4.2.tmt"
printf '%s  %s\n' "${DESKTOP_SHA256:?set the recorded Desktop SHA-256}" "$desktop" \
                  "${SURF_SHA256:?set the recorded Surf SHA-256}" "$surf" \
    > "$scratch/packages.sha256"
sha256sum -c "$scratch/packages.sha256"
"$tmt" verify "$desktop"
"$tmt" verify "$surf"
git rev-parse HEAD HEAD^{tree} > "$scratch/source.txt"

# Build the native boot files without repacking apps or selecting stale packages.
ISO_PACKAGES='' ISO_PATH="$scratch/core.iso" bash build.sh 2>&1 | tee "$scratch/build.log"
ISO_ROOT="$scratch/stage" PKG_DIR="$scratch/packages" TMT_BIN="$tmt" \
    ISO_PACKAGES='desktop-0.4.6.tmt surf-0.4.2.tmt' \
    bash scripts/mkiso.sh "$scratch/preview.iso"

# Verify the ISO carries exactly the selected packages, in that order.
"$tmt" bootset --zlib "$scratch/expected.tpa" "$desktop" "$surf"
xorriso -osirrox on -indev "$scratch/preview.iso" \
    -extract /packages/pkgset.tpa "$scratch/extracted.tpa"
cmp "$scratch/expected.tpa" "$scratch/extracted.tpa"
sha256sum "$scratch/preview.iso" | tee "$scratch/iso.sha256"
```

The package check proves content identity and format integrity, not a signed
release or package update. For a BIOS smoke, boot the checked ISO using the
existing runner, without a network adapter, a writable disk or a monitor port:

```bash
sha256sum -c "$scratch/iso.sha256"
bash scripts/run-qemu.sh --bios --iso "$scratch/preview.iso" \
    --nic none --audio none --disk none --monitor-port 0 --serial stdio \
    2>&1 | tee "$scratch/bios.serial"
```

Select **ospab.os Desktop** in the boot menu. The serial log must report
`Packages: 2 from the boot medium installed`. Open the launcher, select Surf,
and navigate to `surf://about`. Record a real guest screenshot of the rendered
About page together with the serial log and hashes. Reaching the boot menu,
package verification, or a zero QEMU exit status alone is not a pass. A BIOS
pass does not prove UEFI; repeat with the runner's `--uefi` option and configured
OVMF separately if needed. No live sites, TLS or JavaScript are exercised here.

## Replay the Desktop keyboard acceptance in UEFI

This sequence passed on source revision `f43e10a2` in a disposable QEMU
guest. Verify the ISO hash as above and boot it with `--uefi`, OVMF,
`--nic none`, and `--disk none`. Attach no writable firmware variable
store. Select **ospab.os Desktop** and wait for the desktop to finish
loading. Record the source revision, ISO SHA-256, and serial output
showing a UEFI boot and the expected package count. The tested combined
image carried five packages; the minimal example above carries two.

Use the keyboard only:

1. Press **Æ** (the Meta key) to open the launcher. Press **Down** and
   check that the selection moves. Press **Shift+Tab** and check that it
   returns to the original row. Press **Enter** to open Terminal, then
   run `echo 31415926`. Check the shell output below the command.
2. Press **Æ+F** to open Files. Press **Ctrl+L**, enter `/etc`, and check
   that `hostname` appears. Use **Alt+Tab** to return to Terminal and
   run `echo 27182818` to confirm it has focus.
3. Press **Æ** to open the launcher over Terminal. Press and release
   **Alt+F4** once. Only the launcher should close. Run `echo 16180339`
   and confirm the same Terminal still shows its earlier output.
4. Press and release **Alt+F4** again. Terminal should close, leaving
   Files focused at `/etc`. Without clicking, press **Ctrl+L**, enter
   `/`, and check for entries such as `dev`, `tmp`, and `usr`.

Save screenshots of the restored launcher selection, the retained
Terminal, and the final Files view with the serial log. A screenshot
showing only a window or a boot menu does not verify keyboard focus.
The test does not exercise browser networking, installed-system
persistence, or other firmware.

## What this preview includes

- Desktop 0.4.6 adds a real running-window panel, improved pointer ownership,
  Files sorting and refresh, keyboard navigation in Settings, and a rendering
  fix for thin outlines.
- Surf 0.4.2 launches in AETERNA. With the transport packages installed, it
  validates certificates and rejects HTTPS-to-HTTP redirects. This was
  tested against an isolated server; public HTTPS browsing and website
  JavaScript are not confirmed. Do not use this preview to enter credentials
  or handle private browsing data.
- `ports/surf-js` is a separately built and tested worker for controlled
  scripts; installing it alone does not enable JavaScript in the browser.
  To exercise the one built-in demo, build the native C SDK, run
  `bash ports/port.sh build surf-js` at the repository root, and install the
  resulting worker on a disposable VM. Launch Surf from Desktop and open
  `surf://js-fixture`. The two fixed embedded modules should render
  **Module graph loaded: 32**, along with a script-created
  **Script count: 0** button. Two clicks should change it to
  **Script count: 2**; reopening the fixture resets it to zero.
  Surf tracks the count across isolated script invocations. The fixture accepts
  only its built-in dependency; it does not fetch arbitrary imports or
  execute website JavaScript. It is not a React compatibility test.
  The separate `surf://vite-fixture` opens the checked-in Vite-style
  example with its relative module, inline configuration and stylesheet.
  Expect **Surf module ready** and a **Count: 0** button. Two clicks
  should reach **Count: 2**; reopening the fixture resets it to zero.
  This still runs only bundled test code and does not run React or load a site.
- When given the HTML snapshot from `ospab.org` by an isolated test server,
  Surf displayed its script-required notice. That was not a direct HTTPS
  visit in Surf. The test address is local to the test VM.
- The Wayland probe in `tests/wayland` is a compatibility check, not a Wayland
  compositor or announced protocol support.
