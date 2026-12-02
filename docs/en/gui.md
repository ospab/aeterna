# Graphical session: architecture

The GUI is the crate `gui/` (`oos-ui`, `no_std` + `alloc`). Everything is drawn in software
into ARGB8888 surfaces. There is no GPU path.

The desktop is the ring-3 package `desktop` (`apps/desktop`, version 0.1.2). Install it with
`tomato install desktop` and run `desktop`. With the kernel parameter `session=desktop` the
console starts `/usr/bin/desktop` if it is installed. Log out (launcher menu) returns to the
console.

## Layers

| Layer | Modules | Job |
|---|---|---|
| Pixels | `surface`, `canvas`, `blend`, `shadow`, `damage` | Surfaces, clipping, anti-aliased shapes, soft shadows, damage lists |
| Text | `text`, `fonts` | fontdue rasteriser, glyph cache, kerning, Inter + JetBrains Mono (bundled) |
| Design | `theme`, `icons` | Tokens (colours, radii, spacing, type scale, motion), vector icons |
| Widgets | `ui`, `menu` | Retained widget tree, layout, input, focus, per-widget damage |
| Application API | `app` | `Application`, `Ctx`, `WindowSpec`, dialogs, timers, clipboard, `Platform` |
| Window | `window` | Client-side window: surface, title bar, chrome buttons, protocol glue |
| Protocol | `proto` | Messages between apps and the window manager |
| Window manager | `desktop`, `session` | Compositor, stacking, focus, taskbar, launcher, flyouts, Alt+Tab |

The split that matters: apps use only `app` and the widget types it re-exports. The window
manager (`desktop`) and the session loop never appear in app code.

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

1. Device input goes to the window manager. It handles chrome, focus and shortcuts itself;
   everything else becomes `ToClient::Input` for the window under the pointer or the focused window.
2. Each `AppHost` takes the messages for its windows, lets the widget tree handle them and calls
   `Application::event` for what the tree did not consume.
3. Timers and `Application::tick` run; every window repaints its damaged rectangles and sends
   `ToServer::Damage`.
4. The window manager applies the requests, composites only the damaged screen rectangles and
   returns them; the program copies those rectangles to the framebuffer and calls
   `screen_flush_rect`.

At most one frame per 1/60 s is drawn. When nothing moves, the loop sleeps for one timer tick.

The terminal window is not `plum`. It knows a few built-in commands: `help`, `clear`, `echo`,
`pwd`, `uname`, `uptime`, `date`, `ls`, `cat`, `ostp`, `sysmon`, `tomato`.

## Window-manager protocol (`gui/src/proto.rs`)

Client to server (`ToServer`):

| Message | Meaning |
|---|---|
| `Create { id, title, icon, size, min, resizable, surface }` | Map a window. The client allocates the surface and is its only writer |
| `SetTitle { id, title }` | New title |
| `Damage { id, rects }` | These rectangles (window coordinates) changed |
| `BeginMove { id }` | Start an interactive move (title-bar press) |
| `Minimize { id }`, `ToggleMaximize { id }` | Ask for a state change |
| `SetCursor { id, shape }` | Pointer shape over the client area |
| `Activate { id }` | Raise and focus |
| `Destroy { id }` | The window is gone |

Server to client (`ToClient`):

| Message | Meaning |
|---|---|
| `Configure { id, w, h }` | The server chose a new size. The client resizes its surface, lays out, sends a full `Damage` |
| `Input { id, ev }` | Pointer and key events in window coordinates (`Event`) |
| `Focus { id, focused }` | Keyboard focus changed |
| `CloseRequested { id }` | Close button, Alt+F4 or the dock asked to close |

Rules that hold for every transport:

* The client owns pixels. The server only reads them, and only the rectangles of the last
  `Damage` are guaranteed up to date.
* The server owns geometry: position, stacking, size, focus. A client may only ask.
* The title bar is drawn by the client (`window.rs`), so the look of a window never depends on
  the server. The server draws the shadow, the border-less compositing and the shell chrome.

The transport today is inside one process: `proto::Bus` (two queues), and `SharedSurface` is
`Rc<RefCell<Surface>>`.

## Window manager (Endless Spatial Desktop)

Implemented in `gui/src/desktop.rs`. The environment is designed around an **infinite 2D canvas** (Endless Desktop), where the screen acts as a moving camera over the world space of windows:

| Feature | Behaviour |
|---|---|
| **Aet** key (`Æ`, Meta / Win) | The system modifier key. Short tap opens/closes the application launcher menu |
| **Aet + Space** | Zoom out to see the whole desk; in that view the arrows pick a window, and Aet + Space or Enter goes back into it |
| **Aet + Arrow keys** | Move to the nearest window in that direction; the camera follows |
| Hold an arrow while opening an app | The new window opens on that side of the focused one (default: to the right). Windows never overlap: if the place is taken, it moves further in that direction |
| **Aet + Ctrl + Up / Down** | Make the focused window fill the view / restore its size |
| **Aet + Ctrl + Left / Right** | Fit the focused window to the left / right half of the view |
| **Aet + Home** | Smoothly recenters camera on canvas origin |
| **Aet + D** | Show / Hide desktop (minimize all windows) |
| **Aet + Q** / **Alt + F4** | Close focused window |
| **Aet + Tab** | Switcher overlay: cycle through running windows |
| **Aet + 1..9** | Focus or launch Dock applications |
| **Aet + S** / **Aet + C** | Quick-open Settings / Calendar |
| **Aet + T** / **Aet + E** / **Aet + B** (or **W**) | Open Terminal / Files / Surf |
| **Aet + A** | Quick settings |
| **Aet + O** | Same as Aet + Space |
| **Mouse Wheel on Canvas** | Smoothly zoom canvas in and out |
| Hold `Aet` + Left drag | Move window anywhere on the infinite canvas |
| Spatial Radar (Minimap) | Bottom-right card: bird's-eye map of all open windows and the active camera viewport |

## Application Standard: GUI and CLI Versions

In ospab.os, any package can provide a CLI binary, a GUI version (`oos-ui` application), or both:

1. **Standard App Structure (`apps/<name>/`)**:
   - `Cargo.toml`: provides a `[lib]` (implementing `oos_ui::app::Application`) and `[[bin]]` (`main.rs`, host/CLI).
   - `src/lib.rs`: GUI version using `oos_ui::app` API.
   - `src/main.rs`: CLI entry point or Ring-3 host.
   - `apps/pkg/<name>.toml`: package manifest with `gui = true` or `dest = "/usr/share/applications/<name>.desktop"`.
2. **Tomato Software Store (`tomato-gui`)**:
   - Queries real installed package records (`/var/lib/tomato/local/`) and synced repository indices (`/var/lib/tomato/sync/index`).
   - By default filters to display **only packages that have a GUI version**.
   - Includes filter tabs for "GUI Apps" (default), "All Packages", and "Installed", with live search and package details.
3. **System Monitor (`sysmon`)**:
   - Available in both versions:
     - CLI: `sysmon`.
     - GUI: System Monitor in the desktop launcher ([sysmon](sysmon.md)). One CPU is shown;
     there is no SMP.
   - Text flags: `--once` and `-h`.
4. **Themes & Customization**:
   - Base themes: Dark Nordic Obsidian (default), Paper Light, Cyberpunk Neon.
   - Accent palette: Cyan (`#00D2FF`), Electric Purple (`#A855F7`), Emerald (`#10B981`), Amber Gold (`#F59E0B`), Coral Crimson (`#EF4444`).
   - Dynamic real-time switching without rebooting via Settings > Appearance.
| Procedural Dot Grid | Background dot matrix with camera motion parallax for tactile spatial orientation |
| Single-layer placement | New windows are automatically allocated dedicated slots without overlapping |
| Move | Drag the title bar (moves window in world coordinates) |
| Resize | Drag any edge or corner (cursor changes); minimum size from `WindowSpec` |
| Minimize / zoom / close | The three round controls on the left of the title bar |
| Focus and raise | Click, dock icon, or `Activate` |
| Alt+Tab | Switcher overlay; hold Alt, press Tab to cycle (Shift reverses), release to switch, Esc cancels |
| Alt+F4 | Sends `CloseRequested` to the focused window |
| Taskbar (bottom) | Start button with the `Æ` icon, search, task view, window tabs, system tray and clock |
| Pinned applications | Terminal, Files, Text Editor, Surf, Tomato Store, System Monitor, Settings; click raises or launches |
| Redraw | Damage rectangles only: windows outside the camera viewport are culled at zero CPU cost |

### Display changes

The program takes the framebuffer size once, when it starts. It does not follow a change of the
display mode while it runs. Set the mode in the console (`display`) before you start the
desktop. On exit the kernel redraws the console.

### Scale

Text and controls use fixed pixel sizes from the theme. A UI scale (1x, 1.25x, 1.5x, 2x) is a
next step: it needs the theme metrics, the type scale, and the pixel constants inside apps to go
through one factor. Until then, at 2560 px and wider the console font is doubled
(`display scale`), while the desktop stays at 1x.

## Frame cost

Software rendering with damage tracking. The numbers below were measured with the earlier
in-kernel version of the desktop and have not been repeated for the ring-3 package. QEMU TCG
without KVM (a slow emulated CPU), 1280x800, five windows:

| Measure | Value |
|---|---|
| Session init (fonts, theme, compositor) | 209 ms |
| First frame | 97 ms |
| Full-screen recomposite | 28 ms |
| Average frame while using the desktop (487 frames) | 10.9 ms |
| Average repainted area | 127k px (12% of the screen) |

On the host (native, `gui/examples/mockups.rs`) the first frame takes 3.2 ms and a full
recomposite 1.7 ms. Real hardware has not been measured.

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
channel, and nothing else in the app changes. `apps/hello-gui` builds for `x86_64-unknown-oos` today and runs
its app against an in-process session; it is the template for this move.

Open work: message encoding, the surface handle in `Create`, a way to connect two programs
with a channel, and a client library entry (`oos_ui::run(app)`) that connects to the server.

## Build and test

| Task | Command |
|---|---|
| Host check of the toolkit | `cargo check --manifest-path gui/Cargo.toml --features std --examples` (run from outside the repository root, or the kernel's `.cargo/config.toml` forces `build-std`) |
| Refresh PNG mockups | `cargo run --manifest-path gui/Cargo.toml --features std --example mockups` (writes `gui/mockups/*.png`) |
| Build for ring 3 | `cd apps && cargo +nightly build --release -p hello-gui` |
| Desktop package | `apps\build.ps1 -Only desktop` or `bash apps/build.sh` |

Mockups are rendered by the same session, window manager and widgets as the desktop.
