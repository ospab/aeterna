# Graphical session: architecture

The GUI is the crate `gui/` (`oos-ui`, `no_std` + `alloc`). Everything is drawn in software
into ARGB8888 surfaces. There is no GPU path.

The desktop is the ring-3 package `desktop` (`apps/desktop`, version 0.3.0). Install it with
`tomato install desktop` and run `desktop`. With the kernel parameter `session=desktop`, or the
same line in `/etc/login.conf`, it starts instead of the console. If nobody is logged in, it shows
the login form first ([Users and login](accounts.md)).

![Files, the editor and the terminal on the desk](../../gui/mockups/desk.png)

## The desk

The desk is a plane without an end. Every window has a place on it, and windows do not overlap
(a dialog lies on its window). The screen is a camera over the plane. The desk starts empty.
There is no task bar, no tray and no minimise. What replaces them:

- The prompt (`Æ`, the Windows key): one line that finds programs, settings pages, files
  (`/path`) and session actions. Any other text can be run as a command in a terminal window.
- Markers: a label on the screen edge for each window out of view, on the side where it lies.
  A click goes there.
- The overview (`Æ` + Space): the whole desk at once. Windows are picked and moved there.
- The corner: position and scale (can be switched off) and the clock.

| Key | Action |
|---|---|
| `Æ` | open the prompt |
| Tab / Shift + Tab in the prompt | next / previous result |
| `Æ` + arrow | go to the next window on that side |
| `Æ` + Shift + arrow | move the window to that side |
| an arrow held while a window opens | the window opens on that side of the active one |
| `Æ` + Space | see the whole desk, and back |
| `Æ` + Enter | fill the screen above the bottom bar, or the old size |
| `Æ` + Tab | the window used before |
| `Æ` + Home | the middle of the desk |
| `Æ` + Q, Alt + F4 | dismiss the prompt, or close the focused window if the prompt is closed |
| `Æ` + L | lock the screen |
| `Æ` + T, F, E, W, P, M, S | Terminal, Files, Text Editor, Surf, Packages, System Monitor, Settings |
| wheel on the desk | zoom (with `Æ`: anywhere) |
| drag the desk | look around (middle button: anywhere; a middle click without a drag goes to the window) |
| double click on the desk | open something at that place |
| Ctrl + Alt + Backspace | end a desktop that hangs |

Settings > Keys shows the same list from the same table (`KEYS` in `gui/src/desktop.rs`, `APPS`
in `apps/desktop/src/shell.rs`).

Ctrl+C is an ordinary key in the desktop: it copies, or ends the command in a terminal window.
The desktop is a superprogram ([System calls](syscall-abi.md), `superprogram`).

### Files from the keyboard

Use **Ctrl+L** to select the current path, type a folder and press **Enter**.
**Esc** cancels an unsubmitted path and returns to the file list. From the list,
**Alt+Left** and **Alt+Right** go back and forward through visited folders.
The arrow keys still move the caret while editing an address.
In the file list, **F5** or **Ctrl+R** rereads the folder; **Ctrl+Shift+S**
cycles Name, Kind, and Size, keeping folders first and preserving the selected
entry when it still exists. The footer has the same Sort and Refresh controls.

## Style

Settings > Look changes the style. It applies at once and is saved in
`~/.config/desktop.conf`. Who has no such file gets the style of `/etc/desktop.conf`, which the
login form has too:

| Line | Values |
|---|---|
| `theme=` | `day`, `night` |
| `accent=` | `blue`, `teal`, `orange`, `red`, `violet`, `grey` |
| `background=` | `waves` (default), `clouds`, `contours`, `grid`, `plain` |
| `place=` | `yes`, `no`: position and scale in the corner |

`gui/src/style.rs` reads and writes these lines, `theme.rs` makes the colours from them.
Window greys are neutral. The accent is the only colour; it also picks the colours of the
background.

`waves`, `clouds` and `contours` are computed, not stored (`backdrop.rs`): one tile of the size of
the screen whose edges fit together. Painting copies rows of the tile, shifted by a part of the
camera position, so the background has no end and costs the same as a plain copy.

## Layers

| Layer | Modules | Job |
|---|---|---|
| Pixels | `surface`, `canvas`, `blend`, `shadow`, `damage` | Surfaces, clipping, anti-aliased shapes, damage lists |
| Text | `text`, `fonts` | fontdue rasteriser, glyph cache, kerning, Inter + JetBrains Mono (bundled) |
| Design | `theme`, `style`, `backdrop`, `icons` | Colours, sizes, the style the user chose, backgrounds, vector icons |
| Widgets | `ui`, `menu` | Retained widget tree, layout, input, focus, per-widget damage |
| Application API | `app` | `Application`, `Ctx`, `WindowSpec`, dialogs, timers, clipboard, `Platform` |
| Window | `window` | Client-side window: surface, title strip, protocol glue |
| Protocol | `proto` | Messages between apps and the window manager |
| Window manager | `desktop`, `session` | Places, camera, focus, prompt, markers, compositor |

Apps use only `app` and the widget types it re-exports. The window manager (`desktop`) and the
session loop never appear in app code.

The desk does not know any program. It reports `ShellAction` (the prompt text changed, entry
number n was chosen, a key) and the program `desktop` answers with a list of entries. Every entry
on the screen and the code it runs come from one table, `apps/desktop/src/shell.rs`.

## Processes today

One ring-3 process runs everything: the window manager and all applications
(`apps/desktop/src/`). It owns the screen (`screen_acquire`), the raw keyboard and the mouse.

```
keyboard / mouse ──> Session::input ──> Desktop (WM) ──ToClient──> Bus
                                                                    │
                          AppHost (one per app) <───────────────────┘
                          Application::event / tick
                                   │ ToServer (Create, Damage, ...)
                                   v
                              Bus ──> Desktop::apply ──> composite ──> framebuffer
```

Per frame (`Session::frame`):

1. Device input goes to the window manager. It handles the desk keys itself; everything else
   becomes `ToClient::Input` for the window under the pointer or the focused window.
2. Each `AppHost` takes the messages for its windows, lets the widget tree handle them and calls
   `Application::event` for what the tree did not consume.
3. Timers and `Application::tick` run; every window repaints its damaged rectangles and sends
   `ToServer::Damage`.
4. The window manager applies the requests, composites only the damaged screen rectangles and
   returns them. The program waits for the vertical blank where the display driver can report it
   (`screen_wait_vblank`), copies those rectangles to the framebuffer and calls
   `screen_flush_rect`.

At most one frame per 1/60 s is drawn. When nothing moves, the loop sleeps for one timer tick.

Other programs:

- The terminal window runs `/bin/sh` on a terminal of its own (`tty_create`).
- Settings, Packages and the clock run the same commands a user would (`ip`, `date`, `vol`,
  `tomato`, ...) in the background and read their output (`job.rs`).
- A program that draws on the whole screen (for example `drift`) gets the screen and the keyboard
  until it ends. Ctrl+C ends it and the desktop comes back.

## Window-manager protocol (`gui/src/proto.rs`)

Client to server (`ToServer`):

| Message | Meaning |
|---|---|
| `Create { id, title, icon, size, min, resizable, parent, surface }` | Map a window; with a `parent` it is a dialog. The client allocates the surface and is its only writer |
| `SetTitle { id, title }` | New title |
| `Damage { id, rects }` | These rectangles (window coordinates) changed |
| `BeginMove { id }` | Start an interactive move (title strip press) |
| `ToggleFill { id }` | Give the window the size of the view, or its own size back |
| `SetCursor { id, shape }` | Pointer shape over the client area |
| `Activate { id }` | Focus |
| `Destroy { id }` | The window is gone |

Server to client (`ToClient`):

| Message | Meaning |
|---|---|
| `Configure { id, w, h }` | The server chose a new size. The client resizes its surface, lays out, sends a full `Damage` |
| `Input { id, ev }` | Pointer and key events in window coordinates (`Event`) |
| `Focus { id, focused }` | Keyboard focus changed |
| `CloseRequested { id }` | The user asked to close the window |

Rules that hold for every transport:

* The client owns pixels. The server only reads them, and only the rectangles of the last
  `Damage` are guaranteed up to date.
* The server owns geometry: position, size, focus. A client may only ask.
* The title strip is drawn by the client (`window.rs`).

The transport today is inside one process: `proto::Bus` (two queues), and `SharedSurface` is
`Rc<RefCell<Surface>>`.

## Limits

- The program takes the framebuffer size once, when it starts. Set the mode in the console
  (`display`) before you start the desktop.
- Text and controls have fixed pixel sizes. There is no UI scale.
- The vertical blank is known only to the AMD display driver. Elsewhere the timer sets the pace
  and a fast movement can show a torn frame.

## Frame cost

On the host (native, 1280x800, `gui/examples/mockups.rs`) a full repaint of the desk with five
windows takes less than 1 ms. Real hardware has not been measured.

The framebuffer is mapped write-combining: writing is fast, reading it is very slow. Nothing
reads it: the desktop composites in memory and only copies to the screen.

## One process per application

The compositor runs in ring 3 already. The next step is a process for each application. The
pieces that change:

| Today | With separate processes |
|---|---|
| `Bus` queues | One IPC channel per client plus the server's listening channel (`user/liboos/src/ipc.rs`). Messages are serialised: they are small enums plus a rectangle list |
| `SharedSurface = Rc<RefCell<Surface>>` | A shared-memory region handle (`user/liboos/src/mem.rs`). The client maps it read-write, the server maps a read-only duplicate. `Create` carries the handle |
| `Session::pump` calls `AppHost` in turn | The server waits on its channels; each client process runs its own `AppHost` loop and blocks on its channel |

The client side is already separate: `AppHost` produces only `ToServer` messages and consumes
only `ToClient` messages. An `AppHost` in its own process replaces the in-process `Bus` with a
channel, and nothing else in the app changes. `apps/hello-gui` builds for `x86_64-unknown-oos`
today and runs its app against an in-process session; it is the template for this move.

Open work: message encoding, the surface handle in `Create`, a way to connect two programs
with a channel, and a client library entry (`oos_ui::run(app)`) that connects to the server.

## Build and test

Run the host commands from outside the repository root, or the kernel's `.cargo/config.toml`
forces `build-std`.

| Task | Command |
|---|---|
| Tests of the toolkit | `cargo test --manifest-path <repo>/gui/Cargo.toml --release --features std --lib` |
| Preview and click-through | `cargo run --manifest-path <repo>/gui/Cargo.toml --release --features std --example mockups [outdir]` (default `gui/mockups`) |
| Desktop package | `apps\build.ps1 -Only desktop` or `bash apps/build.sh` |

The preview runs the real desk, shell and applications of `apps/desktop` on a small made-up file
system with recorded command output, clicks through them and writes pictures. The pictures show
sample data, not a running system.
