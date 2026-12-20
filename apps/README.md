# ospab.os program SDK (apps/)

Small ring-3 programs built on `../user/liboos` (entry point, syscalls, heap, `print!`).

## Write a program
```
apps/<name>/Cargo.toml   # copy hello-tmt's; depends on liboos = { path = "../../user/liboos" }
apps/<name>/src/main.rs
```
```rust
#![no_std]
#![no_main]
use liboos::println;
liboos::entry!(main);
fn main(args: liboos::Args) -> i32 { println!("hi {}", args.len()); 0 }
```
`alloc` works (`extern crate alloc;`). Return value = exit status (`$?` in plum). Add the crate to `members` in `apps/Cargo.toml`.
liboos also has files and directories, pipes and `spawn`, sockets, screen, input and sound
(docs/en/dev/liboos.md). C programs are built with `scripts/oos-cc` (docs/en/dev/c-programs.md).

## Build and package
```
bash apps/build.sh                 # nightly cargo (GNU nightly on Windows); -> apps/dist/*.tmt via tools/tmt
bash apps/build.sh repo DIR        # also builds a signed repo in DIR (needs ~/.ospab/tmt.key)
```
Package manifest (`apps/pkg/<name>.toml`): name, version, description, arch, depends, and `[[files]]` with `src` (relative to the manifest) and `dest` (absolute path in the OS, e.g. `/usr/bin/<name>`).

Packages in `dist/` are named `<name>-<version>.tmt`. `c-examples` is packed only
after `apps/c-examples/build.sh` has built it. Programs of others (`lua`) come from `ports/`
(docs/en/dev/ports.md). `./build.sh` puts the
files named in `ISO_PACKAGES` on the ISO as one boot module (docs/en/building.md).

## Run
`apps/dist/` is on the build host. Put the `.tmt` on media readable by the guest and run
`tomato install /path/to/x.tmt`, or use `tomato update` and `tomato install x` from a repository.
A recipe in `ports/` is not automatically included in the ISO or published to a repository.
Then type the name: plum
looks in `$PATH` and runs ELF files as ring-3 processes; Ctrl+C kills them. Programs write to the
console, read the keyboard as standard input, and can take over the screen, the raw keyboard and
the sound card (see docs/en/dev/liboos.md).

## GUI programs
GUI apps use the `oos-ui` application API (`gui/`, module `oos_ui::app`), not liboos directly.
The template is `hello-gui`: a library crate with the `Application` impl (also linked into the
`desktop` package) and a ring-3 `main.rs` (feature `ring3`, on by default).
```
apps/<name>/Cargo.toml   # copy hello-gui's: oos-ui + optional liboos, [features] ring3
apps/<name>/src/lib.rs   # impl oos_ui::app::Application
apps/<name>/src/main.rs  # liboos::entry!, hosts the app
```
Build and package like any program (`bash apps/build.sh`, add `pkg/<name>.toml`). Details,
widgets and events: `docs/en/gui-apps.md`; architecture and the ring-3 plan: `docs/en/gui.md`.
Limit: until the compositor has an IPC front end, a separate GUI program cannot open a window
in the desktop. The hello-gui binary renders into memory and prints how many pixels it painted.
