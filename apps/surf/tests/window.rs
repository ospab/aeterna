// SPDX-License-Identifier: AGPL-3.0-only
//! The desktop version of Surf on the host: the real window on a made-up web, used with mouse and
//! keyboard. Run from a directory outside `apps/`:
//!
//!   cargo test --no-default-features --manifest-path .../apps/surf/Cargo.toml
//!
//! With SURF_SHOTS=dir the steps are saved as PPM pictures.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Mutex, MutexGuard};

use oos_ui::app::{set_platform, AppHost, Platform};
use oos_ui::event::{Event, Key, Modifiers, MouseButton};
use oos_ui::fonts::default_text_engine;
use oos_ui::icons::Icon;
use oos_ui::proto::WinId;
use oos_ui::session::Session;
use oos_ui::text::TextEngine;
use oos_ui::theme::{Theme, DAY, NIGHT};
use oos_ui::ui::{NodeId, StripPart, Ui, Widget};
use surf_engine::Response;

#[derive(Default)]
struct World {
    files: BTreeMap<String, Vec<u8>>,
    /// Address: status, type, body. Status 0: the fetch fails with the body as the reason.
    web: BTreeMap<String, (u16, &'static str, Vec<u8>)>,
    /// No answer comes while this is set.
    stuck: bool,
    asked: Vec<String>,
    style_jobs: Vec<u32>,
    styles_stuck: bool,
    final_urls: BTreeMap<String, String>,
    forgotten: Vec<u32>,
    modules: Vec<String>,
    module_reply: Option<Vec<u8>>,
}

static WORLD: Mutex<Option<World>> = Mutex::new(None);
/// The tests share one platform, so they run one after another.
static TURN: Mutex<()> = Mutex::new(());

fn world<R>(f: impl FnOnce(&mut World) -> R) -> R { f(WORLD.lock().unwrap().get_or_insert_with(World::default)) }

struct Fake;
impl Platform for Fake {
    fn read_file(&mut self, path: &str) -> Option<Vec<u8>> { world(|w| w.files.get(path).cloned()) }
    fn write_file(&mut self, path: &str, data: &[u8]) -> bool { world(|w| w.files.insert(path.into(), data.into())); true }
    fn mkdir(&mut self, _: &str) -> bool { true }
    fn home(&mut self) -> String { "/home/me".into() }
    fn run(&mut self, argv: &[&str]) -> Option<u32> {
        assert!(matches!(argv[..2],
            ["surf" | "/usr/bin/surf", "--fetch"] | ["/usr/bin/surf", "--fetch-style"]));
        world(|w| {
            w.asked.push(argv[2].into());
            let job = w.asked.len() as u32;
            if argv[1] == "--fetch-style" { w.style_jobs.push(job); }
            Some(job)
        })
    }
    fn run_surf_fixture_module(&mut self, source: &[u8], vite: bool) -> Option<u32> {
        world(|w| {
            let source = String::from_utf8(source.to_vec()).unwrap();
            assert_eq!(vite, source.contains("from './view.js'"));
            w.modules.push(source);
            Some(1000 + w.modules.len() as u32)
        })
    }
    fn poll_bytes(&mut self, job: u32) -> Option<(i32, Vec<u8>)> {
        world(|w| {
            assert!(!w.forgotten.contains(&job), "a forgotten job is asked for");
            if w.stuck || (w.styles_stuck && w.style_jobs.contains(&job)) { return None; }
            if job > 1000 {
                let source = &w.modules[job as usize - 1001];
                if source.contains("from './view.js'") {
                    let config = source.find("window.OSPAB={title:'Surf module ready'};").unwrap();
                    let call = source.find("mount(document.getElementById('root'), window.OSPAB.title)").unwrap();
                    assert!(config < call, "inline config must run before module entry");
                    let n = source.lines().nth(1).unwrap().strip_prefix("const priorCount = ").unwrap()
                        .trim_end_matches(';').parse::<u8>().unwrap();
                    let reply = if source.starts_with("const click = true;") {
                        format!("vite-click-v1\nCount: {}", n + 1)
                    } else {
                        "vite-mount-v1\nSurf module ready\nCount: 0".into()
                    };
                    return Some((0, reply.into_bytes()));
                }
                assert!(source.contains("export function render("));
                assert!(source.contains("import { renderCount } from \"./counter.js\";"));
                assert!(source.contains("document.createElement(\"button\")"));
                if let Some(reply) = w.module_reply.take() { return Some((0, reply)); }
                let expected = source.lines().nth(1).unwrap().strip_prefix("const priorCount = ").unwrap()
                    .trim_end_matches(';').parse::<u8>().unwrap();
                let text = if source.starts_with("const click = true;") {
                    format!("click-v2\n{}\nTest click output", expected + 1)
                } else {
                    assert_eq!(expected, 0);
                    "mount-v1\nbutton\nScript count: 0\nTest entry output".into()
                };
                return Some((0, text.into_bytes()));
            }
            let url = w.asked[job as usize - 1].clone();
            Some(match w.web.get(&url) {
                Some((0, _, why)) => (1, why.clone()),
                Some((status, kind, body)) => {
                    let final_url = w.final_urls.get(&url).cloned().unwrap_or(url);
                    let r = Response { status: *status, content_type: kind.to_string(), final_url, body: body.clone(), truncated: false };
                    (0, [r.head_line().into_bytes(), r.body].concat())
                }
                None => (1, b"name not found".to_vec()),
            })
        })
    }
    fn forget(&mut self, job: u32) { world(|w| w.forgotten.push(job)); }
}

struct Rig {
    s: Session,
    text: TextEngine,
    theme: Theme,
    now: u64,
    _turn: MutexGuard<'static, ()>,
}

impl Rig {
    fn new(web: &[(&str, u16, &'static str, &str)]) -> Rig {
        let turn = TURN.lock().unwrap_or_else(|e| e.into_inner());
        *WORLD.lock().unwrap_or_else(|e| e.into_inner()) = None;
        world(|w| for (u, s, k, b) in web { w.web.insert(u.to_string(), (*s, k, b.as_bytes().to_vec())); });
        set_platform(Box::new(Fake));
        let mut s = Session::new(1280, 800);
        s.desktop.show_cursor = false;
        let mut r = Rig { s, text: default_text_engine(), theme: DAY, now: 0, _turn: turn };
        r.open();
        r
    }

    fn open(&mut self) {
        self.s.add_app(Box::new(AppHost::new(Box::new(surf::Surf::new()), None)), VecDeque::new());
        self.run(1500);
    }

    fn run(&mut self, ms: u64) {
        let end = self.now + ms;
        while self.now < end {
            self.now += 16;
            self.s.frame(self.now, &mut self.text, &self.theme);
        }
    }

    fn win(&self) -> WinId { self.s.desktop.focused().expect("a focused window") }

    fn ui(&mut self) -> &mut Ui {
        let id = self.win();
        &mut self.s.apps.iter_mut().find_map(|a| a.window_mut(id)).unwrap().ui
    }

    fn find(&mut self, want: impl Fn(&Widget) -> bool) -> NodeId {
        let ui = self.ui();
        let mut todo = vec![ui.root()];
        while let Some(n) = todo.pop() {
            let node = ui.node(n);
            if node.visible { if want(&node.widget) { return n; } todo.extend(&node.children); }
        }
        panic!("no such widget");
    }

    fn click(&mut self, x: i32, y: i32, button: MouseButton) {
        let at = self.s.desktop.window_screen_rect(self.s.desktop.window(self.win()).unwrap());
        let (x, y) = (x + at.x, y + at.y);
        for ev in [Event::PointerMove { x, y }, Event::PointerDown { x, y, button }, Event::PointerUp { x, y, button }] {
            self.s.input(&ev, &mut self.text, &self.theme);
            self.run(16);
        }
        self.run(100);
    }

    fn press(&mut self, icon: Icon) {
        let n = self.find(|w| matches!(w, Widget::IconButton { icon: i } if *i == icon));
        let p = self.ui().node(n).bounds.center();
        self.click(p.x, p.y, MouseButton::Left);
    }

    /// Click on the part of the tab strip.
    fn strip(&mut self, part: StripPart, button: MouseButton) {
        let n = self.find(|w| matches!(w, Widget::TabStrip { .. }));
        let x = (0..1000).find(|&x| self.ui().strip_at(n, x, 18) == Some(part)).expect("part of the strip");
        self.click(x + 4, 18, button);
    }

    fn tabs(&mut self) -> Vec<String> {
        let n = self.find(|w| matches!(w, Widget::TabStrip { .. }));
        match &self.ui().node(n).widget { Widget::TabStrip { tabs, .. } => tabs.iter().map(|t| t.label.clone()).collect(), _ => vec![] }
    }

    /// Lines of text on the page: position and text.
    fn runs(&mut self) -> Vec<(i32, i32, String)> {
        let n = self.find(|w| matches!(w, Widget::Page { .. }));
        let ui = self.ui();
        let (b, y) = (ui.node(n).bounds, ui.page_scroll(n));
        match &ui.node(n).widget { Widget::Page { content, .. } => content.runs.iter().map(|r| (b.x + r.x, b.y + r.y - y, r.text.clone())).collect(), _ => vec![] }
    }

    fn page(&mut self) -> String { self.runs().into_iter().map(|r| r.2 + " ").collect() }

    fn click_text(&mut self, text: &str) {
        let r = self.runs().into_iter().find(|r| r.2.contains(text)).unwrap_or_else(|| panic!("no {text:?} on the page"));
        self.click(r.0 + 3, r.1 + 6, MouseButton::Left);
    }

    fn key(&mut self, key: Key, mods: Modifiers) {
        let text = match key { Key::Char(c) if !mods.ctrl => Some(c), _ => None };
        self.s.input(&Event::KeyDown { key, mods, text }, &mut self.text, &self.theme);
        self.s.input(&Event::KeyUp { key, mods }, &mut self.text, &self.theme);
        self.run(32);
    }

    fn type_text(&mut self, s: &str) { for c in s.chars() { self.key(Key::Char(c), Modifiers::NONE); } }

    fn go(&mut self, url: &str) {
        self.key(Key::Char('l'), Modifiers { ctrl: true, ..Modifiers::NONE });
        self.type_text(url);
        self.key(Key::Enter, Modifiers::NONE);
        self.run(100);
    }

    fn address(&mut self) -> String {
        let n = self.find(|w| matches!(w, Widget::TextField { bare: true, .. }));
        self.ui().text(n).to_string()
    }

    fn shot(&mut self, name: &str) {
        let Ok(dir) = std::env::var("SURF_SHOTS") else { return };
        self.s.desktop.invalidate_all();
        self.run(700);
        let b = &self.s.desktop.back;
        let mut out = format!("P6 {} {} 255\n", b.width, b.height).into_bytes();
        for y in 0..b.height { for x in 0..b.width { let p = b.pixel(x, y); out.extend([(p >> 16) as u8, (p >> 8) as u8, p as u8]); } }
        std::fs::write(format!("{dir}/{name}.ppm"), out).unwrap();
    }
}

const FORM: &str = "<title>Form</title><h1>A form</h1><form action=/find><input name=a> <input name=b><input type=submit value=Go></form><img src=/pic.png>";

#[test]
fn explicit_verified_styles_apply_in_order_and_only_to_their_document() {
    let markup = concat!(
        "<title>Styles</title><style>p{color:#11aa11}</style>",
        "<link rel=stylesheet href=/main.css>",
        "<link rel=stylesheet href=/wrong.css>",
        "<link rel=stylesheet href=/redirect.css>",
        "<link rel=stylesheet href='https://a.test:8443/other.css'>",
        "<template><link rel=stylesheet href=/hidden.css></template>",
        "<style>p{color:#22bb22}</style>",
        "<link rel=stylesheet href='/main.css#duplicate'>",
        "<p>CSS proof paragraph</p>",
    );
    let mut r = Rig::new(&[
        ("https://a.test/", 200, "text/html", markup),
        ("https://a.test/main.css", 200, "text/css",
            "@import url(/nested.css); p{background:url(/pixel); color:#174ca0}"),
        ("https://a.test/wrong.css", 200, "text/plain", "p{display:none}"),
        ("https://a.test/redirect.css", 200, "text/css", "p{display:none}"),
        ("http://a.test/", 200, "text/html", markup),
        ("https://a.test/csp", 200, "text/html; surf-no-external-style", markup),
    ]);
    world(|w| {
        w.final_urls.insert("https://a.test/redirect.css".into(),
            "https://a.test:8443/redirect.css".into());
        w.styles_stuck = true;
    });

    r.go("https://a.test/");
    assert_eq!(world(|w| w.asked.clone()), ["https://a.test/", "https://a.test/wrong.css"]);
    world(|w| w.styles_stuck = false);
    r.run(1000);
    assert_eq!(world(|w| w.asked.clone()), ["https://a.test/", "https://a.test/wrong.css",
        "https://a.test/redirect.css", "https://a.test/main.css"]);
    let node = r.find(|w| matches!(w, Widget::Page { .. }));
    let Widget::Page { content, .. } = &r.ui().node(node).widget else { panic!("missing page"); };
    assert!(content.runs.iter().any(|run| run.text.contains("CSS proof") &&
        (run.color.r(), run.color.g(), run.color.b()) == (0x17, 0x4c, 0xa0)));

    r.go("http://a.test/");
    r.go("https://a.test/csp");
    assert_eq!(world(|w| w.style_jobs.len()), 3, "plain HTTP and CSP must not queue CSS");

    world(|w| w.styles_stuck = true);
    r.go("https://a.test/");
    let job = world(|w| *w.style_jobs.last().unwrap());
    r.go("surf://vite-fixture");
    assert!(world(|w| w.forgotten.contains(&job)));
    assert!(r.page().contains("Surf module ready"));
    assert!(r.page().contains("Count: 0"));
    r.click_text("Count: 0");
    assert!(r.page().contains("Count: 1"));
    assert_eq!(world(|w| w.style_jobs.last().copied()), Some(job));
}

#[test]
fn rejected_styles_leave_the_original_inline_cascade_intact() {
    let bad = concat!("<style>p{color:#224466}</style>",
        "<link rel=stylesheet href=/bad.css><p>Inline proof</p>");
    let unsupported = concat!("<style media='(orientation:landscape)'>p{color:#224466}</style>",
        "<link rel=stylesheet href=/good.css><p>Inline proof</p>");
    let mut r = Rig::new(&[
        ("https://a.test/", 200, "text/html", bad),
        ("https://a.test/bad.css", 200, "text/plain", "p{display:none}"),
        ("https://a.test/unsupported", 200, "text/html", unsupported),
        ("https://a.test/good.css", 200, "text/css", "p{display:none}"),
    ]);
    for page in ["https://a.test/", "https://a.test/unsupported"] {
        r.go(page);
        r.run(1000);
        let node = r.find(|w| matches!(w, Widget::Page { .. }));
        let Widget::Page { content, .. } = &r.ui().node(node).widget else { panic!("missing page"); };
        assert!(content.runs.iter().any(|run| run.text.contains("Inline proof") &&
            (run.color.r(), run.color.g(), run.color.b()) == (0x22, 0x44, 0x66)));
    }
    assert_eq!(world(|w| w.asked.clone()), ["https://a.test/", "https://a.test/bad.css",
        "https://a.test/unsupported"], "unsupported inline cascade must not be reconstructed");
}

#[test]
fn closing_the_style_tab_forgets_its_in_flight_job() {
    let mut r = Rig::new(&[
        ("https://a.test/", 200, "text/html",
            "<link rel=stylesheet href=/main.css><p>Stay here</p>"),
    ]);
    world(|w| w.styles_stuck = true);
    r.strip(StripPart::New, MouseButton::Left);
    r.go("https://a.test/");
    let job = world(|w| *w.style_jobs.last().unwrap());
    r.strip(StripPart::Tab(0), MouseButton::Left);
    r.strip(StripPart::Close(1), MouseButton::Left);
    assert!(world(|w| w.forgotten.contains(&job)));
    assert_eq!(r.tabs().len(), 1);
}

#[test]
fn module_fixture_requires_address_submission_and_forgets_left_jobs() {
    let remote = "<title>Remote</title><p>Remote HTML has enough real prose to display without scripts and allow us to test the link.</p><a href='surf://js-fixture'>Open fixture</a><script>window.fake = 1</script>";
    let mut r = Rig::new(&[("https://a.test/", 200, "text/html", remote)]);
    r.go("https://a.test/");
    r.click_text("Open fixture");
    assert!(world(|w| w.modules.is_empty()));
    r.go("surf://js-fixture");
    assert!(r.page().contains("Test entry output"));
    r.click_text("Script count: 0");
    assert!(r.page().contains("Test click output"));
    r.click_text("Script count: 1");
    assert!(r.page().contains("Script count: 2"), "{}", r.page());
    assert_eq!(world(|w| w.modules.len()), 3);
    world(|w| w.stuck = true);
    r.click_text("Script count: 2");
    r.go("surf://welcome");
    assert!(world(|w| w.forgotten.contains(&1004)));
    world(|w| w.stuck = false);
    r.go("surf://js-fixture");
    assert!(r.page().contains("Script count: 0"));
    r.click_text("Script count: 0");
    assert!(r.page().contains("Script count: 1"));
}

#[test]
fn malformed_module_response_never_mounts_a_click_target() {
    let mut r = Rig::new(&[]);
    for reply in [
        b"mount-v1\na\nScript-created button\nTest entry output".as_slice(),
        b"mount-v1\nbutton\nScript-created button\nTest entry output\nextra",
        b"click-v2\n1\nTest entry output",
    ] {
        world(|w| w.module_reply = Some(reply.to_vec()));
        r.go("surf://js-fixture");
        let page = r.page();
        assert!(page.contains("Waiting for the local module"), "{page}");
        assert!(!page.contains("Script-created button"), "{page}");
    }
}

#[test]
fn module_cannot_forge_the_next_counter() {
    let mut r = Rig::new(&[]);
    r.go("surf://js-fixture");
    world(|w| w.module_reply = Some(b"click-v2\n2\nForged update".to_vec()));
    r.click_text("Script count: 0");
    let page = r.page();
    assert!(page.contains("Script count: 0"));
    assert!(!page.contains("Forged update"));
    r.click_text("Script count: 0");
    assert_eq!(world(|w| w.modules.len()), 2, "invalid response revokes further fixture dispatch");
}

#[test]
fn local_vite_fixture_mounts_ordered_dom_and_styles_and_counts_native_widget_clicks() {
    let remote = "<title>Remote</title><p>Remote HTML has enough real prose to display without scripts and allow us to test the link.</p><a href='surf://vite-fixture'>Open Vite fixture</a>";
    let mut r = Rig::new(&[("https://a.test/", 200, "text/html", remote)]);
    r.go("https://a.test/");
    r.click_text("Open Vite fixture");
    assert!(world(|w| w.modules.is_empty()));
    r.go("surf://vite-fixture");
    let page = r.page();
    assert!(page.find("Surf module ready") < page.find("Count: 0"));
    let node = r.find(|w| matches!(w, Widget::Page { .. }));
    let Widget::Page { content, .. } = &r.ui().node(node).widget else { panic!("missing page"); };
    assert!(content.runs.iter().any(|run| run.text.contains("Surf") && run.color.r() == 0x17
        && run.color.g() == 0x4c && run.color.b() == 0xa0));
    r.click_text("Count: 0");
    r.click_text("Count: 1");
    assert!(r.page().contains("Count: 2"));
    r.go("surf://welcome");
    r.go("surf://vite-fixture");
    assert!(r.page().contains("Count: 0"));
}

#[test]
fn start_page_and_fields() {
    let mut r = Rig::new(&[("http://a.test/", 200, "text/html", FORM)]);
    assert_eq!(r.tabs(), ["New tab"]);
    assert!(r.page().contains("Wikipedia"));
    assert_eq!(r.address(), "");
    r.shot("start");
    r.go("http://a.test/");
    assert_eq!((r.tabs(), r.address()), (vec!["Form".to_string()], "http://a.test/".to_string()));
    // Type into the first field, go to the next one with Tab; spaces are text, not scrolling.
    let y = r.runs().iter().find(|t| t.2 == "Go").unwrap().1;
    r.click(60, y + 6, MouseButton::Left);
    r.type_text("one two");
    r.key(Key::Tab, Modifiers::NONE);
    r.type_text("x");
    assert!(r.page().contains("one two") && r.page().contains("x|"), "{}", r.page());
    r.shot("form");
    // A new layout (here: the dark desk) keeps what was typed.
    let from = std::mem::replace(&mut r.theme, NIGHT);
    r.s.retheme(&from, &NIGHT);
    r.run(100);
    assert!(r.page().contains("one two"));
    r.shot("form-night");
    r.click_text("Go");
    assert_eq!(world(|w| w.asked.last().cloned()).unwrap(), "http://a.test/find?a=one+two&b=x");
}

#[test]
fn settings_change_the_theme() {
    let mut r = Rig::new(&[]);
    r.go("surf://settings");
    r.shot("settings");
    let color = |r: &mut Rig| {
        let at = r.s.desktop.window_screen_rect(r.s.desktop.window(r.win()).unwrap());
        r.s.desktop.back.pixel(at.x + 10, at.y + 300) & 0xFF_FFFF
    };
    assert_eq!(color(&mut r), 0xF9F9FB);
    r.click_text("Dark");
    r.run(700);
    assert_eq!(color(&mut r), 0x1C1B22);
    r.shot("settings-dark");
    r.click_text("Light");
    r.run(700);
    assert_eq!(color(&mut r), 0xF9F9FB);
    let saved = world(|w| String::from_utf8(w.files["/home/me/.config/surf/settings.conf"].clone()).unwrap());
    assert!(saved.contains("theme=light"), "{saved}");
    r.go("surf://help");
    r.shot("help");
}

#[test]
fn stop_back_and_errors() {
    let ctrl = Modifiers { ctrl: true, ..Modifiers::NONE };
    let mut r = Rig::new(&[
        ("http://a.test/", 200, "text/html", "<title>A</title><a href=/b>to b</a>"),
        ("http://a.test/b", 200, "text/html", "<title>B</title>page b"),
        ("http://app.test/", 200, "text/html", "<title>App</title><div id=root></div><script src=x.js></script>"),
        ("http://bad.test/", 0, "", "TLS failed: no certificate"),
    ]);
    r.go("http://a.test/");
    world(|w| w.stuck = true);
    r.click_text("to b");
    // The page is still there and the desk runs; the reload button is a stop button.
    assert!(r.page().contains("to b"));
    assert_eq!(r.address(), "http://a.test/b");
    r.shot("loading");
    r.press(Icon::Close);
    assert_eq!(world(|w| w.forgotten.len()), 1);
    assert_eq!(r.address(), "http://a.test/");
    world(|w| w.stuck = false);
    r.click_text("to b");
    assert!(r.page().contains("page b"));
    // Back, stopped: the history stays at b.
    world(|w| w.stuck = true);
    r.press(Icon::ChevronLeft);
    r.key(Key::Escape, Modifiers::NONE);
    world(|w| w.stuck = false);
    assert_eq!(r.address(), "http://a.test/b");
    r.press(Icon::ChevronLeft);
    assert!(r.page().contains("to b"));

    r.go("http://bad.test/");
    assert!(r.page().contains("TLS failed: no certificate"));
    assert_eq!(r.address(), "http://bad.test/");
    r.shot("error");
    world(|w| w.web.insert("http://bad.test/".into(), (200, "text/html", b"<p>good now".to_vec())));
    r.click_text("Try again");
    assert!(r.page().contains("good now"));

    r.go("http://app.test/");
    assert!(r.page().contains("built by its scripts"));
    r.shot("scripts");
    r.click_text("Show it as it is");
    assert!(!r.page().contains("built by its scripts"));

    // Tabs: the plus, a middle click, the cross.
    r.strip(StripPart::New, MouseButton::Left);
    r.go("http://a.test/b");
    r.key(Key::Char('t'), ctrl);
    assert_eq!(r.tabs(), ["App", "B", "New tab"]);
    assert!(r.page().contains("Most visited"));
    r.shot("tabs");
    r.strip(StripPart::Tab(0), MouseButton::Middle);
    assert_eq!(r.tabs(), ["B", "New tab"]);
    r.strip(StripPart::Close(1), MouseButton::Left);
    assert_eq!(r.tabs(), ["B"]);
    assert!(r.page().contains("page b"));

    // The session comes back.
    r.strip(StripPart::New, MouseButton::Left);
    r.key(Key::Char('w'), ctrl);
    r.open();
    assert_eq!(r.tabs(), ["B"]);
}
