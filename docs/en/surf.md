# Surf

Surf is the web browser of ospab.os. Version 0.4.1. It has its own engine (`apps/surf-engine`,
`no_std`) and two front ends: the desktop application (`surf::Surf`, GUI) and the console
program (`surf`, TUI). There is no JavaScript.

The interface follows the owner's PyQt browser (`osas/surf`).

## Python to Rust mapping

| Python Surf | Rust |
|---|---|
| QtWebEngine (Chromium) | `surf-engine`: `url`, `html`, `css`, `layout`, `charset`, `inflate`, `png`. Cannot be ported: JavaScript, WebGL, video, plugins, PDF viewer, camera/microphone/geolocation permission prompts, certificate dialog |
| `main.py` window, toolbar, menus, shortcuts | `apps/surf/src/gui.rs`: tabs in the title strip, toolbar (back, forward, reload or stop, home, address with shield and star, menu), find bar, status line with zoom, popup menu |
| `widgets/tab_bar.py`, tabs, private window | Tabs and private tabs in `gui.rs`. Tab sleep and tear-off are not ported |
| `database.py` (SQLite) | `engine/profile.rs` data model, text files in `~/.config/surf/`: `settings.conf`, `history.tsv`, `bookmarks.tsv`, `session.tsv` |
| `i18n.py` (ru, en) | `engine/i18n.rs`, same key names where they apply |
| `utils/adblock.py` | `profile::BLOCKED_DOMAINS`, `find_blocked_domain` (same list, subdomains included) |
| `utils/internal_pages.py` (`surf://...`) | `Profile::page`: HTML built by the engine, shown by the normal layout |
| `widgets/reader_view.py` | `browser::reader_doc` (Ctrl+Alt+R) |
| view source, zoom per site | `browser::source_doc` (Ctrl+U), `Settings::zoom` per host (Ctrl +, -, 0) |
| speed dial | Tiles on `surf://welcome`: the most visited sites and the bookmarks; a few suggestions while there are none |
| downloads, save as PDF, screenshot, DNT header, proxy, user agent, tab audio, favicon service | Not ported (the kernel fetch call has no such options) |

## Features

- Tabs (Ctrl+T, Ctrl+W, Ctrl+Tab; a middle click closes a tab), private tabs (Ctrl+Shift+P: no
  history). The session is saved and restored when "restore tabs" is on.
- The stop button (the reload button while a page loads) or Esc ends the loading. The page that was
  open stays.
- A page that did not open is replaced by the reason and "Try again". A page with scripts and no
  visible text is replaced by a notice; "Show it as it is" shows it.
- History (Ctrl+H), bookmarks (Ctrl+D), settings, protection, help and about pages:
  `surf://history`, `surf://bookmarks`, `surf://settings`, `surf://protection`, `surf://help`,
  `surf://about`, `surf://welcome`. Links of the form `surf://do/set/<key>/<value>` change settings.
- Settings: language (ru, en), page theme (like the system, light, dark), accent colour, search engine (Google,
  Yandex, DuckDuckGo, Bing), history, session restore, tracker blocking, image loading. DuckDuckGo is the
  default: it has a version for browsers without scripts, but may ask to prove that a person searches.
- Tracker blocking: requests to the listed ad and analytics domains (page loads and images) are
  refused and counted on `surf://protection`. Scripts never run.
- Find in page (Ctrl+F), reader mode, page source, zoom per host.

## Loading

The desktop version does not use the network itself. For every page and image it starts the program
`surf --fetch URL`, which writes the answer to its output: one line (`surf1`, status, cut or not,
length, type, address, separated by tabs) and the body. So the desk keeps running, and only `surf`
needs the right to use the network. "Stop" does not end this process: its answer is thrown away.
The console version fetches in its own process.

## Rendering

- CSS: `margin`, `padding` (all forms), `width`, `max-width`, `line-height`, `margin: 0 auto`,
  `font-size`, `border` (one for all sides), `border-radius`, `display: grid` with
  `grid-template-columns` (lengths, `fr`, `repeat`, `auto-fill` with `minmax`) and `gap`,
  `display: inline`, `inline-block`, `block`, `flex` (row), `flex-direction`, `justify-content:
  center`. Inline padding and margin separate links on one line. A flex row or a list with inline
  items flows along the line and wraps; if its items contain blocks, they become the cells of a
  table row. Selectors: tag, class, id, descendant (`a b`) and child (`a > b`). Sibling combinators,
  attribute selectors, pseudo classes, `@media` and stylesheets in separate files are still ignored.
- Tables: `width` of the table and of its cells (pixels or percent), fields and images count in the
  width of a column, `<center>` and `align=center` centre the table.
- Forms: `<input type=search|text|password>`, `<textarea cols rows>`, placeholder text, CSS
  width. GET forms only.
- Responses: gzip is unpacked when a body starts with the gzip header; the engine has zlib and
  raw inflate (`inflate.rs`). The kernel call does not send `Accept-Encoding`, so servers
  normally send plain bodies.
- Images: PNG (all colour types and bit depths, palette, `tRNS`, Adam7, own inflate), also from
  `data:` URIs. Up to 12 images per page, three at a time after the page is shown. They are scaled
  to the `width`/`height` attributes or CSS width. JPEG, GIF, WebP and SVG show the alt text.

## Tests

```
cargo +stable-x86_64-pc-windows-gnu test --release --manifest-path apps/surf-engine/Cargo.toml
cargo +stable-x86_64-pc-windows-gnu test --release --no-default-features --manifest-path apps/surf/Cargo.toml
```

The second one uses the real window with a made-up web. With `SURF_SHOTS=dir` it saves pictures.

Run them from a directory outside `apps/` (the `apps/.cargo` target would be used otherwise).
