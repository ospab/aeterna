# Porting a program

How to bring an existing program to ospab.os. Read the first table before you start: it tells in a
few minutes whether the port is a day of work or is blocked.

## 1. Can it be ported now?

| The program needs | State | What to do |
|---|---|---|
| C, files, console, memory, math, time | works | [C programs](c-programs.md) |
| Rust with `no_std` and `alloc` | works | [liboos](liboos.md) |
| To start other programs, pipes | works | `posix_spawn`, `popen`. Replace `fork` + `exec` |
| Rust with `std` | no target yet | Port the `no_std` part, put the rest behind a trait |
| Sockets from C, names, `poll`, `select` | works, IPv4 only | [C programs](c-programs.md), "Network" |
| `epoll`, `kqueue` | missing | Most programs can use `poll` or `select` instead |
| Threads, signals | missing | Build without them if the program has such an option |
| `fork` without `exec` | will not come | Change the design: start a second copy with `posix_spawn` |
| `dlopen`, plugins, shared libraries | missing | Link everything statically |
| C++ | no libstdc++ or libc++ yet | Only code that needs neither library nor exceptions |
| A window | own toolkit `oos-ui` | Write the interface again: see "Programs with a window" |
| Qt, GTK, SDL, X11, Wayland | missing | As above |
| OpenGL, Vulkan | missing | Software drawing only |
| A browser engine (Electron, WebView, Qt WebEngine) | missing | Not possible; use the engine of [Surf](../surf.md) for simple pages |

To find out what a program needs, search its source:

```
grep -rlE 'fork\(|pthread_create|dlopen|epoll|sigaction' src/
ldd ./program          # on Linux: which libraries it uses
```

## 2. Choose the way

1. **Build as it is.** For C programs with no missing parts. Lua was ported like this, without one
   changed line.
2. **Split.** For larger programs. The logic (parser, engine, protocol, rules) goes into a library
   that does not know the system. A thin layer connects it to ospab.os. `beeb`, `drift` and `surf` are
   built this way. The library also builds on your PC, so its tests run there.
3. **Rewrite the interface, keep the logic.** For programs with a window. Copy the layout, texts,
   keys and files of the original, not its code.
4. **Do not port.** If the program depends on a large platform (Chromium, Qt, .NET, Java), the
   platform is the port, not the program.

## 3. A C program, step by step

In WSL or Linux:

1. Build the library once: `scripts/build-libc.sh`.
2. Build the program on Linux first, unchanged. Keep the output: you will compare with it.
3. Switch off what is missing. Typical options:

   ```
   ./configure --host=x86_64-unknown-none --disable-shared --enable-static \
               --disable-threads --without-x CC="$PWD/scripts/oos-cc"
   ```

   `configure` cannot run programs built for ospab.os. If it asks for a result, give it on the
   command line (`ac_cv_...=yes`). For small programs skip `configure` and compile the files directly, as
   `ports/lua/recipe.sh` does.
4. Fix what does not compile. Put changes behind `#ifdef __ospab__` and pass `-D__ospab__`.
5. Look for functions that compile and then fail. `pthread_create`, `symlink`, `setitimer`
   and `fork` exist in the library, but return an error. `ports/port.sh scan <name>` lists them.
6. Check the stack. It is 1 MiB and does not grow. Move large local arrays to `malloc`.
7. Write it down as a recipe, `ports/<name>/recipe.sh`: source with its SHA-256, build, files of the
   package. Then anyone can repeat the port with one command. See [Port recipes](ports.md).

## 4. A Rust program, step by step

1. Make a library crate with `#![no_std]` and `extern crate alloc`. Move the logic there.
2. Replace: `std::collections::HashMap` with `BTreeMap` or `hashbrown`; `std::io` with byte slices;
   `println!` with a returned `String`; `std::time` and files with a trait.
3. Dependencies: use `default-features = false`. A crate that needs `std`, threads or C code does not
   work.
4. Make the program crate in `apps/<name>/` as in [Your first program](first-program.md). It
   implements the trait with `liboos`.
5. Run the tests of the library on your PC.

## 5. Programs with a window

The toolkit is `oos-ui` ([Writing a GUI application](../gui-apps.md)).

| In Qt | Here |
|---|---|
| `QMainWindow`, `QDialog` | `cx.open_window`, `cx.alert`, `cx.confirm`, `cx.ask` |
| `QVBoxLayout`, `QHBoxLayout` | `Ui::new(Axis::Column, ..)`, `ui.row` |
| `QPushButton`, `QLineEdit`, `QTabWidget` | `ui.button`, `ui.text_field`, `ui.tabs` |
| Signals and slots | `AppEvent::Action` in `event()` |
| `QTimer` | `cx.set_timer` |
| `QSettings`, SQLite | text files in `~/.config/<name>/` |
| `QThread` | none; do the work in small steps in `tick()` |

Order of work: list the windows, commands and files of the original; move the logic; build the main
window; add the rest. Make a screenshot of the original and compare.

## 6. Package and rights

Write a manifest ([Packages](../packages.md)). Declare only the rights that the program needs
([Rights](../rights.md)). A program gets no access to other files or to the network unless it declares
or asks for them. A port that "cannot open the file" often only lacks a right: `trace <program>`
shows what was refused.

Check the license. Name the original, its version and its license in the manifest or in the page of the
program. Data that may not be passed on (ROMs, game files) is not part of the package.

## 7. Before you call it done

- The output is the same as on Linux for the same input.
- It starts and ends three times in a row, and after Ctrl+C the console works.
- It reports an error when a file is missing, the disk is full or there is no network.
- Its settings are in `~/.config/<name>/` and it runs as a user who is not an administrator.
- The page in `docs/` says what is different from the original.

## Example: Python

What each level of Python needs:

| Level | Missing today |
|---|---|
| CPython: scripts, console, static standard-library modules | No native test yet. See [Runtime port milestones](runtime-ports.md) |
| `threading`, `asyncio`, `subprocess` | Test separately: threads and synchronization, I/O readiness, and process operations, respectively |
| Packages with C extensions | Built-in modules can be linked statically; loading compiled extensions needs a loader and a stable target ABI |
| PyQt6 | all of the above, libstdc++, Qt and its platform plugin for the desktop |
| PyQt6-WebEngine | all of the above and Chromium. Out of reach; use a virtual machine |

A PyQt program is ported today by way 3: its logic and its look move to Rust and `oos-ui`.
[Surf](../surf.md) is the example.
