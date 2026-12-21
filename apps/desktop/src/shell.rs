// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! What the prompt can open: one table of applications and the search over it, installed
//! programs, the settings pages, the files and the session actions.
//!
//! Every entry on the screen carries its [`Target`]. There is no second list to keep in step.
//! No system calls here: the module runs on the host too (gui/examples/mockups.rs).

use alloc::collections::BTreeSet;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use liboos::rights::Answer;
use oos_ui::app::Platform;
use oos_ui::desktop::Entry;
use oos_ui::icons::Icon;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum App {
    Terminal,
    Files,
    Editor,
    Surf,
    Store,
    Sysmon,
    Settings,
}

pub struct AppRow {
    pub app: App,
    pub id: &'static str,
    pub name: &'static str,
    pub icon: Icon,
    /// `Æ` + this key opens it.
    pub key: char,
    /// The same program as a file: opening the file opens the window version.
    pub program: &'static str,
    /// More words it is found by.
    pub words: &'static str,
}

pub const APPS: &[AppRow] = &[
    AppRow { app: App::Terminal, id: "org.ospab.terminal", name: "Terminal", icon: Icon::Terminal, key: 't', program: "", words: "shell console sh command" },
    AppRow { app: App::Files, id: "org.ospab.files", name: "Files", icon: Icon::Folder, key: 'f', program: "", words: "folder disk explorer" },
    AppRow { app: App::Editor, id: "org.ospab.editor", name: "Text Editor", icon: Icon::FileCode, key: 'e', program: "", words: "write note document" },
    AppRow { app: App::Surf, id: "org.ospab.surf", name: "Surf", icon: Icon::Network, key: 'w', program: "/usr/bin/surf", words: "web browser internet" },
    AppRow { app: App::Store, id: "org.ospab.tomato-store", name: "Packages", icon: Icon::Store, key: 'p', program: "/usr/bin/tomato-gui", words: "tomato tomato-gui store install software" },
    AppRow { app: App::Sysmon, id: "org.ospab.sysmon", name: "System Monitor", icon: Icon::Activity, key: 'm', program: "/usr/bin/sysmon", words: "sysmon cpu memory process task" },
    AppRow { app: App::Settings, id: "org.ospab.settings", name: "Settings", icon: Icon::Settings, key: 's', program: "", words: "preferences options" },
];

/// Folders that hold programs, in the order a name is looked up. The system's own commands
/// (`ip`, `date`, `tomato`, ...) are in the last one.
pub const PROGRAM_DIRS: &[&str] = &["/usr/bin", "/bin", "/usr/lib/sh/bin"];

/// Is this file a program, so that opening it means running it?
pub fn is_program(path: &str) -> bool { path.rsplit_once('/').is_some_and(|(dir, _)| PROGRAM_DIRS.contains(&dir)) }

/// Programs that draw on the whole screen: the desk steps aside while they run.
const FULL_SCREEN: &[&str] = &["drift", "beeb", "gfxtest"];
/// Not useful from the prompt: the desktop itself and a test of the toolkit.
const HIDDEN: &[&str] = &["desktop", "hello-gui"];
const MAX_PROGRAM_RESULTS: usize = 48;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Act {
    Overview,
    SwitchTheme,
    Restart,
    PowerOff,
    LogOut,
    Lock,
    /// Leave a question unanswered.
    Cancel,
    /// The question was answered with yes.
    Sure(&'static str),
    /// The answer to the program that asks for a right.
    Right(Answer),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Target {
    App(App, Option<String>),
    /// A command line for a terminal window.
    Terminal(String),
    /// A program that takes the whole screen.
    FullScreen(String),
    Do(Act),
}

#[derive(Default)]
pub struct Shell {
    shown: Vec<Target>,
    pub night: bool,
}

impl Shell {
    pub fn new() -> Shell { Shell::default() }

    /// What the entry with this id stands for.
    pub fn target(&self, id: u32) -> Option<Target> { self.shown.get(id as usize).cloned() }

    /// Number the entries; the number is the place in `shown`.
    fn show(&mut self, list: Vec<(String, String, Icon, Target)>) -> Vec<Entry> {
        self.shown.clear();
        list.into_iter().map(|(label, hint, icon, t)| {
            self.shown.push(t);
            Entry { id: self.shown.len() as u32 - 1, label, hint, icon }
        }).collect()
    }

    /// The answers to the question before the session ends. `Sure("")` is a log out.
    pub fn confirm(&mut self, act: Act) -> Vec<Entry> {
        let (label, cmd) = match act {
            Act::Restart => ("Restart now", "reboot"),
            Act::PowerOff => ("Power off now", "poweroff"),
            _ => ("Log out now", ""),
        };
        self.show(alloc::vec![
            ("Go back".into(), String::new(), Icon::Close, Target::Do(Act::Cancel)),
            (label.into(), String::new(), Icon::Power, Target::Do(Act::Sure(cmd))),
        ])
    }

    /// The answers to a program that asks for a right. The first one is what Enter chooses.
    pub fn rights(&mut self) -> Vec<Entry> {
        let a = |label: &str, hint: &str, icon, answer| (label.into(), hint.into(), icon, Target::Do(Act::Right(answer)));
        self.show(alloc::vec![
            a("No", "", Icon::Close, Answer::No),
            a("This time", "Until the program ends", Icon::ChevronRight, Answer::Once),
            a("Always", "Remembered for this program", Icon::Check, Answer::Always),
        ])
    }

    /// The entries for the text in the prompt, best first.
    pub fn query(&mut self, text: &str, fs: &mut dyn Platform) -> Vec<Entry> {
        let t = text.trim();
        if t.starts_with('/') && !t.contains(' ') {
            let list = paths(t, fs);
            if !list.is_empty() { return self.show(list); }
        }
        let mut all: Vec<(String, String, Icon, Target, &str)> = Vec::new();
        for a in APPS {
            all.push((a.name.into(), format!("Æ + {}", a.key.to_ascii_uppercase()), a.icon, Target::App(a.app, None), a.words));
        }
        all.push(("See the whole desk".into(), "Æ + Space".into(), Icon::Grid, Target::Do(Act::Overview), "overview windows zoom"));
        let look = if self.night { "Day colours" } else { "Night colours" };
        all.push((look.into(), String::new(), Icon::Palette, Target::Do(Act::SwitchTheme), "theme dark light look night day"));
        for p in crate::settings::PAGES {
            all.push((p.name.into(), "Settings".into(), p.icon, Target::App(App::Settings, Some(p.id.into())), p.words));
        }
        all.push(("Lock".into(), "Æ + L".into(), Icon::Lock, Target::Do(Act::Lock), "screen password away"));
        all.push(("Log out".into(), String::new(),Icon::ChevronLeft, Target::Do(Act::LogOut), "exit quit leave"));
        all.push(("Restart".into(), String::new(), Icon::Power, Target::Do(Act::Restart), "reboot"));
        all.push(("Power off".into(), String::new(), Icon::Power, Target::Do(Act::PowerOff), "shutdown halt turn"));
        let want = t.to_lowercase();
        all.extend(installed_programs(&want, fs).into_iter().map(|(label, hint, icon, target)| (label, hint, icon, target, "")));
        let mut found: Vec<(usize, _)> = all.into_iter().filter_map(|e| rank(&e.0, e.4, &want).map(|r| (r, e))).collect();
        found.sort_by_key(|f| f.0); // stable: the order of the table within a rank
        let mut list: Vec<_> = found.into_iter().map(|(_, (a, b, c, d, _))| (a, b, c, d)).collect();
        if !t.is_empty() {
            list.push((format!("Run “{}”", t), "In a terminal".into(), Icon::Terminal, Target::Terminal(t.into())));
        }
        self.show(list)
    }
}

/// Bare command names can become a terminal line without quoting. Other file
/// names do not belong in automatic command discovery.
fn command_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    name.len() <= 255
        && bytes.next().is_some_and(|c| c.is_ascii_alphanumeric() || c == b'_')
        && bytes.all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.' | b'+'))
}

fn installed_programs(want: &str, fs: &mut dyn Platform) -> Vec<(String, String, Icon, Target)> {
    // Keep the unfiltered launcher an app menu. Search system commands on
    // demand; leave whole command lines to the explicit Run row.
    let dirs = if want.is_empty() {
        &PROGRAM_DIRS[..1]
    } else if command_name(want) {
        PROGRAM_DIRS
    } else {
        return Vec::new();
    };
    let mut seen = BTreeSet::new();
    let mut found = Vec::new();
    for &dir in dirs {
        let Some(items) = fs.list_dir(dir) else { continue };
        for e in items {
            let name = e.name.as_str();
            if e.is_dir || e.size == 0 || !command_name(name) || HIDDEN.contains(&name)
                || APPS.iter().any(|a| a.program.rsplit('/').next() == Some(name)) {
                continue;
            }
            let Some(r) = rank(name, "", want) else { continue };
            if seen.insert(e.name.clone()) {
                found.push((r, e.name, dir));
            }
        }
    }
    found.sort_unstable(); // rank, then name; the first real path wins a duplicate
    found.into_iter().take(MAX_PROGRAM_RESULTS).map(|(_, name, dir)| {
        let target = program(&format!("{dir}/{name}"));
        let hint = if matches!(target, Target::FullScreen(_)) {
            "Full screen".into()
        } else if want.is_empty() {
            "In a terminal".into()
        } else {
            format!("Terminal · {dir}")
        };
        (name, hint, Icon::File, target)
    }).collect()
}

/// How well an entry fits, 0 = best.
fn rank(label: &str, words: &str, want: &str) -> Option<usize> {
    let l = label.to_lowercase();
    if want.is_empty() || l == want { return Some(0); }
    if l.starts_with(want) { return Some(1); }
    if l.split(' ').any(|w| w.starts_with(want)) { return Some(2); }
    if words.split(' ').any(|w| w.starts_with(want)) { return Some(3); }
    if l.contains(want) { return Some(4); }
    None
}

/// How to run a program file.
pub fn program(path: &str) -> Target {
    if let Some(a) = APPS.iter().find(|a| !a.program.is_empty() && a.program == path) { return Target::App(a.app, None); }
    if path.strip_prefix("/usr/bin/").is_some_and(|n| FULL_SCREEN.contains(&n)) { return Target::FullScreen(path.into()); }
    Target::Terminal(path.into())
}

/// Files and folders that begin with `t`.
fn paths(t: &str, fs: &mut dyn Platform) -> Vec<(String, String, Icon, Target)> {
    let cut = t.rfind('/').unwrap_or(0) + 1;
    let (dir, start) = (&t[..cut], t[cut..].to_lowercase());
    let Some(mut items) = fs.list_dir(dir) else { return Vec::new() };
    items.retain(|e| e.name.to_lowercase().starts_with(&start));
    items.sort_by(|a, b| b.is_dir.cmp(&a.is_dir).then_with(|| a.name.cmp(&b.name)));
    let folder = |p: &str| (String::from(p), String::from("Open in Files"), Icon::Folder, Target::App(App::Files, Some(p.into())));
    let mut out = Vec::new();
    if start.is_empty() { out.push(folder(if dir.len() > 1 { &dir[..dir.len() - 1] } else { dir })); }
    for e in items {
        let p = format!("{}{}", dir, e.name);
        if e.is_dir {
            out.push(folder(&p));
        } else if is_program(&p) {
            let t = program(&p);
            out.push((p, "Run".into(), Icon::Terminal, t));
        } else {
            out.push((p.clone(), "Open in Text Editor".into(), Icon::File, Target::App(App::Editor, Some(p))));
        }
    }
    out
}

/// Check of the search, run by the host preview: every entry opens what its label says.
#[allow(dead_code)]
pub fn self_check(fs: &mut dyn Platform) {
    let mut s = Shell::new();
    for e in s.query("", fs) {
        let t = s.target(e.id).expect("every entry has a target");
        match (&t, e.hint.as_str()) {
            (Target::App(App::Settings, Some(p)), _) => assert!(crate::settings::PAGES.iter().any(|x| x.id == p && x.name == e.label)),
            (Target::App(a, None), _) => assert!(APPS.iter().any(|x| x.app == *a && x.name == e.label)),
            (Target::Terminal(p) | Target::FullScreen(p), _) => assert!(p.ends_with(&e.label)),
            (Target::Do(a), _) => assert_eq!(e.label, match a {
                Act::Overview => "See the whole desk",
                Act::SwitchTheme => "Night colours",
                Act::Restart => "Restart",
                Act::PowerOff => "Power off",
                Act::LogOut => "Log out",
                Act::Lock => "Lock",
                a => panic!("{a:?} is not in the list"),
            }),
            t => panic!("unexpected {t:?}"),
        }
    }
    let first = |s: &mut Shell, q: &str, fs: &mut dyn Platform| { let e = s.query(q, fs); s.target(e[0].id).unwrap() };
    assert_eq!(first(&mut s, "term", fs), Target::App(App::Terminal, None));
    assert_eq!(first(&mut s, "web", fs), Target::App(App::Surf, None));
    assert_eq!(first(&mut s, "ls -l /", fs), Target::Terminal("ls -l /".into()));
    assert_eq!(first(&mut s, "/etc", fs), Target::App(App::Files, Some("/etc".into())));
    let mut keys: Vec<char> = APPS.iter().map(|a| a.key).collect();
    keys.sort();
    keys.dedup();
    assert_eq!(keys.len(), APPS.len());
    assert!(!keys.contains(&'q'), "Æ+Q closes windows");
    assert!(!keys.contains(&'l'), "Æ+L locks");
}

#[cfg(test)]
mod tests {
    use super::*;
    use oos_ui::app::DirItem;

    #[derive(Default)]
    struct Fixture {
        usr: Vec<DirItem>,
        bin: Vec<DirItem>,
        system: Vec<DirItem>,
        reads: Vec<String>,
    }

    fn file(name: &str) -> DirItem { DirItem { name: name.into(), is_dir: false, size: 96 } }

    impl Platform for Fixture {
        fn list_dir(&mut self, path: &str) -> Option<Vec<DirItem>> {
            self.reads.push(path.into());
            match path {
                "/usr/bin" => Some(self.usr.clone()),
                "/bin" => Some(self.bin.clone()),
                "/usr/lib/sh/bin" => Some(self.system.clone()),
                _ => None,
            }
        }
    }

    #[test]
    fn finds_system_tool_without_showing_it_in_the_unfiltered_menu() {
        let mut fs = Fixture { system: alloc::vec![file("ip")], ..Fixture::default() };
        let mut shell = Shell::new();
        assert!(!shell.query("", &mut fs).iter().any(|e| e.label == "ip"));
        assert_eq!(fs.reads, ["/usr/bin"]);
        let hits = shell.query("IP", &mut fs);
        assert_eq!(hits[0].label, "ip");
        assert_eq!(hits[0].hint, "Terminal · /usr/lib/sh/bin");
        assert_eq!(shell.target(hits[0].id), Some(Target::Terminal("/usr/lib/sh/bin/ip".into())));
        fs.system.clear();
        assert!(!shell.query("ip", &mut fs).iter().any(|e| e.label == "ip"));
    }

    #[test]
    fn keeps_one_entry_in_lookup_order_and_prefers_builtin_window() {
        let mut fs = Fixture {
            usr: alloc::vec![file("tally"), file("tomato-gui")],
            bin: alloc::vec![file("tally")],
            system: alloc::vec![file("tally")],
            ..Fixture::default()
        };
        let mut shell = Shell::new();
        let hits = shell.query("tally", &mut fs);
        assert_eq!(hits.iter().filter(|e| e.label == "tally").count(), 1);
        assert_eq!(shell.target(hits[0].id), Some(Target::Terminal("/usr/bin/tally".into())));
        let hits = shell.query("tomato-gui", &mut fs);
        assert_eq!(hits[0].label, "Packages");
        assert_eq!(shell.target(hits[0].id), Some(Target::App(App::Store, None)));
        assert!(!hits.iter().any(|e| e.label == "tomato-gui"));
    }

    #[test]
    fn skips_noncommands_and_keeps_run_for_explicit_arguments() {
        let mut fs = Fixture {
            usr: alloc::vec![
                DirItem { name: "dir".into(), is_dir: true, size: 96 },
                DirItem { name: "empty".into(), is_dir: false, size: 0 },
                file("name with spaces"), file(".hidden"), file("hello-gui"), file("drift"),
            ],
            ..Fixture::default()
        };
        let mut shell = Shell::new();
        let menu = shell.query("", &mut fs);
        for n in ["dir", "empty", "name with spaces", ".hidden", "hello-gui"] {
            assert!(!menu.iter().any(|e| e.label == n));
        }
        let drift = menu.iter().find(|e| e.label == "drift").unwrap();
        assert_eq!(shell.target(drift.id), Some(Target::FullScreen("/usr/bin/drift".into())));
        fs.reads.clear();
        let hits = shell.query("ls -l /", &mut fs);
        assert_eq!(hits.len(), 1);
        assert_eq!(shell.target(hits[0].id), Some(Target::Terminal("ls -l /".into())));
        assert!(fs.reads.is_empty());
    }

    #[test]
    fn caps_results_after_ranking_and_preserves_the_run_row() {
        let mut usr: Vec<_> = (0..100).map(|i| file(&format!("tally-{i:03}"))).collect();
        usr.push(file("tally"));
        let mut fs = Fixture { usr, ..Fixture::default() };
        let mut shell = Shell::new();
        let hits = shell.query("tally", &mut fs);
        assert_eq!(hits.len(), MAX_PROGRAM_RESULTS + 1);
        assert_eq!(shell.target(hits[0].id), Some(Target::Terminal("/usr/bin/tally".into())));
        assert_eq!(shell.target(hits.last().unwrap().id), Some(Target::Terminal("tally".into())));
    }
}
