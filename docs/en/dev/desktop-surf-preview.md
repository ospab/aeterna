# Desktop and Surf preview

This branch is for a disposable AETERNA VM, not an update to an existing
installation. It contains source; no ISO, TMT package, certificates or test
keys are published here.

Do not mirror this whole preview into a distribution repository. Package
Desktop independently after testing it. Keep the current Surf and its
standalone QuickJS worker in disposable test machines until the browser's
verified HTTPS and script integration are ready. Keep the repository signing
key on the authorized signing machine.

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

- Desktop 0.4.6 adds a real running-window panel, improved pointer ownership,
  Files sorting and refresh, keyboard navigation in Settings, and a rendering
  fix for thin outlines.
- Surf 0.4.2 launches in AETERNA. It does **not** run page JavaScript. The
  existing browser network path is not a verified HTTPS transport. Do not use
  this preview to enter credentials or handle private browsing data.
- `ports/surf-js` is a separately built and tested worker for controlled
  scripts; installing it alone does not enable JavaScript in the browser.
  To exercise the one built-in demo, build the native C SDK, run
  `bash ports/port.sh build surf-js` at the repository root, and install the
  resulting worker on a disposable VM. Launch Surf from Desktop, type
  `surf://js-fixture` in the address bar, and select **Run module click**.
  The demo executes a bundled module only. It does not execute site scripts
  or load imports, and it is not a React compatibility test.
- When given the HTML snapshot from `ospab.org` by an isolated test server,
  Surf displayed its script-required notice. That was not a direct HTTPS
  visit in Surf. The test address is local to the test VM.
- The Wayland probe in `tests/wayland` is a compatibility check, not a Wayland
  compositor or announced protocol support.
