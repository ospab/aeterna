// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Rights of programs: a program gets what the user gave it, not everything the user can do.
//!
//! Every ring-3 process carries a [`Rights`] object. The shell and the desktop have the rights of
//! the user (`full`). A program they start gets
//!
//! - the system libraries and a few harmless settings to read, and places of its own to write
//!   (`/tmp/<name>`; for installed programs also `~/.config/<name>`, `/etc/<name>`,
//!   `/etc/<name>.conf`);
//! - the files named in its command: `lua a.lua out.txt` may use these two;
//! - what its package declared and the user accepted (`/usr/lib/rights/<name>`);
//! - what the user allowed for good (`/etc/rights/<name>`).
//!
//! For anything else the system call waits while the user is asked ([`ask`]): the shell that
//! waits for the program shows the question, or the desktop. Nobody to ask means no.
//!
//! A child never has more rights than its parent. Descriptors are not checked again: what the
//! shell opened for a redirection was chosen by the user.
//!
//! The coarse capabilities (core/scheduler, `Capability`) are checked as before; rights narrow
//! them down.
//!
//! Rights also say whose session a process belongs to ([`User`]). Administrators may change the
//! system. Other users write in their own home directory, `/tmp` and `/mnt`, and do not see the
//! homes of others ([`allowed`], checked by the file system itself, so commands of the kernel obey
//! it too). Processes of the system, started before anybody logged in, have no user.

use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicBool, Ordering};

use crate::core::scheduler;
use crate::core::sync::IrqSpinLock;

/// Declared by packages, written by `tomato`.
pub const DECLARED_DIR: &str = "/usr/lib/rights";
/// The users' own decisions, a directory for each user.
pub const USER_DIR: &str = "/etc/rights";
/// The password hashes.
pub const SHADOW: &str = "/etc/shadow";
/// Closed to everybody but administrators: passwords and keys.
const SECRETS: [&str; 2] = [SHADOW, "/etc/ostp"];

/// Programs of the system itself: they act for whoever started them, with the same rights.
const SYSTEM_DIRS: [&str; 4] = ["/bin", "/sbin", "/usr/sbin", "/usr/lib/sh"];

/// Readable by every program.
const COMMON: [&str; 11] = [
    "/usr/lib", "/usr/share", "/proc", "/etc/hosts", "/etc/resolv.conf", "/etc/timezone", "/etc/hostname",
    "/etc/os-release", "/etc/proxy.conf", "/etc/locale.conf", "/etc/desktop.conf",
];

/// What the right `files` leaves out: the system, its settings and the secrets in them.
const SYSTEM_FILES: [&str; 9] = ["/etc", "/usr", "/bin", "/sbin", "/boot", "/var", "/proc", "/dev", "/lib"];

/// Only a program with full rights writes here, even if the path was named in its command.
const GUARDED: [&str; 6] = [USER_DIR, DECLARED_DIR, SHADOW, "/etc/passwd", "/etc/login.conf", "/var/lib/tomato"];

/// Whose session it is.
#[derive(Clone, Debug, PartialEq)]
pub struct User {
    pub name: String,
    pub admin: bool,
}

impl User {
    /// May this user touch the path at all, whatever program asks?
    fn may(&self, path: &str, write: bool) -> bool {
        if self.admin { return true; }
        let own = path.strip_prefix("/home/").and_then(|p| p.strip_prefix(self.name.as_str()))
            .is_some_and(|rest| rest.is_empty() || rest.starts_with('/'));
        if write { own || below(path, "/tmp") || below(path, "/mnt") || below(path, "/dev") }
        else { own || !below(path, "/home") && !under_any(path, &SECRETS) }
    }
}

#[derive(Clone, Debug, PartialEq)]
struct Grant {
    path: String,
    write: bool,
    /// Also everything below `path`.
    tree: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Rights {
    full: bool,
    /// None: the system itself.
    user: Option<Arc<User>>,
    /// Key of the files in DECLARED_DIR and USER_DIR.
    prog: String,
    grants: Vec<Grant>,
    /// The whole network.
    net: bool,
    /// Without `net`: only these hosts (`net example.com`; a subdomain counts) and the addresses
    /// they resolved to.
    hosts: Vec<String>,
    processes: bool,
    files: bool,
    /// Not to be asked again: answered with no in this run, or `deny` in USER_DIR.
    denied: Vec<String>,
}

impl Rights {
    /// Everything the user may do: the shell, the desktop, kernel threads.
    pub fn full() -> Rights { Rights { full: true, ..Rights::default() } }

    /// The system itself or an administrator.
    pub fn admin(&self) -> bool { self.user.as_ref().map_or(true, |u| u.admin) }

    fn may(&self, path: &str, write: bool) -> bool {
        if !self.user_may(path, write) { return false; }
        if self.full { return true; }
        if closed(path, write) { return false; }
        self.grants.iter().any(|g| (g.write || !write) && (g.path == path || g.tree && below(path, &g.path)))
            || self.files && !under_any(path, &SYSTEM_FILES)
    }

    fn user_may(&self, path: &str, write: bool) -> bool {
        self.user.as_ref().map_or(true, |u| u.may(path, write))
    }

    fn grant(&mut self, path: String, write: bool, tree: bool) {
        let g = Grant { path, write, tree };
        if !self.grants.contains(&g) { self.grants.push(g); }
    }

    fn host(&self, name: &str) -> bool {
        self.full || self.net || self.hosts.iter().any(|h| h == name
            || name.len() > h.len() && name.ends_with(h.as_str()) && name.as_bytes()[name.len() - h.len() - 1] == b'.')
    }

    /// Lines of a rights file. Unknown lines are ignored: they give nothing.
    fn add_lines(&mut self, text: &str, parent: &Rights, home: &str) {
        for line in text.lines() {
            let line = line.split('#').next().unwrap_or("").trim();
            let (word, rest) = line.split_once(' ').map_or((line, ""), |(a, b)| (a, b.trim()));
            match word {
                "net" if rest.is_empty() => self.net = true,
                "net" => self.hosts.push(rest.to_ascii_lowercase()),
                "processes" => self.processes = true,
                "files" => self.files = true,
                "session" => self.full = parent.full,
                "read" | "write" if rest.starts_with('/') => self.grant(clean(rest), word == "write", true),
                "read" | "write" if rest.starts_with("~/") && !home.is_empty() =>
                    self.grant(clean(&format!("{}{}", home, &rest[1..])), word == "write", true),
                "deny" if !rest.is_empty() => self.denied.push(rest.into()),
                _ => {}
            }
        }
        // A refusal of the user wins over what the package declared.
        if self.denied.iter().any(|d| d == "net") { self.net = false; }
        if self.denied.iter().any(|d| d == "processes") { self.processes = false; }
        if self.denied.iter().any(|d| d == "files") { self.files = false; }
    }

    /// Nothing that `parent` does not have.
    fn limit_to(&mut self, parent: &Rights) {
        if parent.full { return; }
        self.full = false;
        if self.net && !parent.net {
            self.net = false;
            self.hosts = parent.hosts.clone();
        }
        self.hosts.retain(|h| parent.host(h));
        self.processes &= parent.processes;
        self.files &= parent.files;
        self.grants.retain(|g| parent.may(&g.path, g.write)
            && (!g.tree || parent.files || parent.grants.iter().any(|p| p.tree && (p.write || !g.write) && (p.path == g.path || below(&g.path, &p.path)))));
    }
}

// ─── Paths ───────────────────────────────────────────────────────────────────

/// An absolute path without `.`, `..` and double slashes. The checks and the file system both
/// get this form, so `..` cannot lead out of a granted directory.
pub fn clean(path: &str) -> String {
    let mut parts: Vec<&str> = Vec::new();
    for p in path.split('/') {
        match p {
            "" | "." => {}
            ".." => { parts.pop(); }
            _ => parts.push(p),
        }
    }
    let mut out = String::with_capacity(path.len() + 1);
    for p in &parts {
        out.push('/');
        out.push_str(p);
    }
    if out.is_empty() { out.push('/'); }
    out
}

fn below(path: &str, dir: &str) -> bool {
    dir == "/" && path != "/" || path.len() > dir.len() && path.starts_with(dir) && path.as_bytes()[dir.len()] == b'/'
}

fn under_any(path: &str, dirs: &[&str]) -> bool { dirs.iter().any(|d| path == *d || below(path, d)) }

/// Closed to programs without full rights; they cannot ask for it either.
fn closed(path: &str, write: bool) -> bool { path == SHADOW || write && under_any(path, &GUARDED) }

// ─── Users ───────────────────────────────────────────────────────────────────

/// Set once somebody who is not an administrator has logged in. Until then the file system skips
/// the check.
static LIMITED_USERS: AtomicBool = AtomicBool::new(false);

/// The current process becomes the session of this user.
pub fn become_user(name: &str, admin: bool) {
    if !admin { LIMITED_USERS.store(true, Ordering::Relaxed); }
    scheduler::set_current_rights(Arc::new(Rights { user: Some(Arc::new(User { name: name.into(), admin })), ..Rights::full() }));
}

/// The session of the kernel console has ended: nobody is logged in to the current process.
pub fn set_system() { scheduler::set_current_rights(Arc::new(Rights::full())); }

/// The user of the current process; None: the system itself.
pub fn user() -> Option<Arc<User>> { scheduler::current_rights().user.clone() }

/// May the current process change the system?
pub fn admin() -> bool { scheduler::current_rights().admin() }

/// Check of the file system (vfs/mod.rs): may the user of the current process do this?
pub fn allowed(path: &str, write: bool) -> bool {
    !LIMITED_USERS.load(Ordering::Relaxed) || scheduler::current_rights().user_may(&clean(path), write)
}

/// Do something in the name of the system for a user who may not do it: check a password, write
/// down a decision.
pub fn as_system<T>(f: impl FnOnce() -> T) -> T {
    let old = scheduler::current_rights();
    scheduler::set_current_rights(Arc::new(Rights::full()));
    let r = f();
    scheduler::set_current_rights(old);
    r
}

/// Commands of the kernel that change the system without going through the file system.
pub fn command_allowed(name: &str, args: &[&str]) -> bool {
    if admin() { return true; }
    let first = args.first().copied().unwrap_or("");
    match name {
        "mkfs" | "fsck" | "umount" | "unmount" | "install" | "dump_disk" | "netconsole" | "ntpdate" => false,
        "mount" => args.is_empty(),
        "parted" => args.len() < 2 || args[1..] == ["print"],
        "snap" => first == "list",
        "seed" => matches!(first, "" | "status" | "log"),
        "hostname" => args.is_empty(),
        "date" => !args.iter().any(|a| *a == "-s" || *a == "set" || *a == "tz"),
        "ip" => !args.iter().any(|a| matches!(*a, "add" | "del" | "set" | "flush" | "change" | "replace" | "dhcp" | "up" | "down")),
        "tomato" => !args.iter().any(|a| matches!(*a, "install" | "remove" | "update" | "upgrade" | "sync")
            || a.starts_with("-S") && !a.starts_with("-Ss") || a.starts_with("-R") || a.starts_with("-U")),
        _ => true,
    }
}

/// Name of the rights files of the program at `path`: the bare name for installed programs, the
/// whole path with `_` for others, so a program in a home directory cannot pass for an
/// installed one. No two paths share a key.
pub fn key_of(path: &str) -> String {
    match path.strip_prefix("/usr/bin/") {
        Some(n) if !n.contains('/') && !n.starts_with('_') => n.into(),
        _ => path.replace('%', "%25").replace('_', "%5F").replace('/', "_"),
    }
}

/// The way back, for the user: the name, or the path of a program that is not installed.
pub fn title(key: &str) -> String {
    if !key.starts_with('_') { return key.into(); }
    key.replace('_', "/").replace("%5F", "_").replace("%25", "%")
}

// ─── Starting a program ──────────────────────────────────────────────────────

/// Rights of the program at `path` started by the current process with these arguments.
pub fn for_program(path: &str, argv: &[&str], envp: &[&str]) -> Arc<Rights> {
    let parent = scheduler::current_rights();
    let path = clean(path);
    if under_any(&path, &SYSTEM_DIRS) { return parent; }
    let env = |k: &str| envp.iter().find_map(|e| e.strip_prefix(k)?.strip_prefix('='));
    let cwd = env("PWD").unwrap_or("/");
    let name = path.rsplit('/').next().unwrap_or("");

    let mut r = Rights { prog: key_of(&path), user: parent.user.clone(), ..Rights::default() };
    r.grant(path.clone(), false, false);
    for p in COMMON { r.grant(p.into(), false, true); }
    r.grant(format!("/tmp/{}", name), true, true);
    // Settings belong to the installed program of that name, not to any file called like it.
    if path.starts_with("/usr/bin/") {
        r.grant(format!("/etc/{}", name), true, true);
        r.grant(format!("/etc/{}.conf", name), true, false);
        if let Some(h) = env("HOME") { r.grant(clean(&format!("{}/.config/{}", h, name)), true, true); }
    }

    for a in argv.iter().skip(1) {
        // `--out=file` names a file too; a lone option does not.
        let word = match a.split_once('=') {
            Some((_, v)) if a.starts_with('-') => v,
            _ if a.starts_with('-') => continue,
            _ => a,
        };
        if word.is_empty() || word.contains("://") { continue; }
        let p = if word.starts_with('/') { clean(word) } else { clean(&format!("{}/{}", cwd, word)) };
        // A lone `/` may be a division sign: it shows the top directory and nothing in it.
        if p == "/" { r.grant(p, false, false) } else { r.grant(p, true, true) }
    }
    for dir in [DECLARED_DIR, &user_dir()] {
        if let Some(text) = crate::fs::read_file(&format!("{}/{}", dir, r.prog)) {
            r.add_lines(&String::from_utf8_lossy(&text), &parent, env("HOME").unwrap_or(""));
        }
    }
    r.limit_to(&parent);
    Arc::new(r)
}

// ─── Checks of the system calls ──────────────────────────────────────────────

/// Something a program wants to do.
#[derive(Clone, Debug, PartialEq)]
pub enum Want {
    Net,
    /// One host, for a program that may use only some.
    Host(String),
    Processes,
    Read(String),
    Write(String),
}

impl Want {
    /// The line for a rights file.
    fn line(&self) -> String {
        match self {
            Want::Net => "net".into(),
            Want::Host(h) => format!("net {}", h),
            Want::Processes => "processes".into(),
            Want::Read(p) => format!("read {}", p),
            Want::Write(p) => format!("write {}", p),
        }
    }

    pub fn sentence(&self) -> String {
        match self {
            Want::Net => "use the network".into(),
            Want::Host(h) => format!("connect to {}", h),
            Want::Processes => "control other programs".into(),
            Want::Read(p) => format!("read {}", p),
            Want::Write(p) => format!("change {}", p),
        }
    }

    fn held(&self, r: &Rights) -> bool {
        match self {
            Want::Net => r.full || r.net,
            Want::Host(h) => r.host(h),
            Want::Processes => r.full || r.processes,
            Want::Read(p) => r.may(p, false),
            Want::Write(p) => r.may(p, true),
        }
    }
}

/// May the calling process do this? Asks the user if it is not decided yet.
fn require(want: Want) -> bool {
    let r = scheduler::current_rights();
    if r.full { return true; }
    let mut ok = want.held(&r);
    if !ok {
        let line = want.line();
        // What the user may not do, or no program ever, is not asked.
        let guarded = match &want {
            Want::Read(p) => closed(p, false) || !r.user_may(p, false),
            Want::Write(p) => closed(p, true) || !r.user_may(p, true),
            _ => false,
        };
        if !guarded && !r.denied.iter().any(|d| *d == line) {
            let answer = ask(&r.prog, &want);
            ok = matches!(answer, Answer::Once | Answer::Always);
            let mut n = (*r).clone();
            match &want {
                _ if !ok => n.denied.push(line.clone()),
                Want::Net => n.net = true,
                Want::Host(h) => n.hosts.push(h.clone()),
                Want::Processes => n.processes = true,
                Want::Read(p) => n.grant(p.clone(), false, true),
                Want::Write(p) => n.grant(p.clone(), true, true),
            }
            scheduler::set_current_rights(Arc::new(n));
            if answer == Answer::Always { allow(&r.prog, &line); }
        }
    }
    note(&r.prog, &want.sentence(), ok);
    ok
}

/// Use the network at all. A program limited to some hosts passes: [`host`] checks each of them.
pub fn net() -> bool {
    let r = scheduler::current_rights();
    !r.hosts.is_empty() || require(Want::Net)
}

/// Accept connections from anybody.
pub fn serve() -> bool { require(Want::Net) }

/// Reach one host, by name or address. This machine itself is always allowed.
pub fn host(name: &str) -> bool {
    let r = scheduler::current_rights();
    if r.full || name == "localhost" || name.starts_with("127.") { return true; }
    let want = Want::Host(name.to_ascii_lowercase());
    if r.net || r.hosts.is_empty() && require(Want::Net) {
        note(&r.prog, &want.sentence(), true);
        return true;
    }
    !r.hosts.is_empty() && require(want)
}

/// Open a connection to an address.
pub fn connect(ip: [u8; 4]) -> bool { host(&format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])) }

/// One datagram: like [`connect`], but nothing is written to the journal for the usual case.
pub fn send_to(ip: [u8; 4]) -> bool {
    let r = scheduler::current_rights();
    r.full || r.net || connect(ip)
}

/// An allowed name resolved to `ip`: the program may connect there.
pub fn resolved(ip: [u8; 4]) {
    let r = scheduler::current_rights();
    if r.full || r.net { return; }
    let a = format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]);
    if r.hosts.contains(&a) { return; }
    let mut n = (*r).clone();
    n.hosts.push(a);
    scheduler::set_current_rights(Arc::new(n));
}

/// Only for the session: commands of the kernel, questions of other programs.
pub fn full() -> bool { scheduler::current_rights().full }

/// End another program. One's own children are always allowed, processes of other users only to
/// administrators.
pub fn processes(pid: u32) -> bool {
    started_by(pid, scheduler::current_pid()) || own_process(pid) && require(Want::Processes)
}

/// Does the process belong to the user of the current one (or may they touch every process)?
pub fn own_process(pid: u32) -> bool {
    admin() || scheduler::rights_of(pid).is_some_and(|r| r.user == user())
}

/// Did `ancestor` start `pid`, or one of those that led to it? What the kernel's own console
/// started has no entry in the process table and ends at 0.
fn started_by(pid: u32, ancestor: u32) -> bool {
    let mut p = pid;
    for _ in 0..32 {
        p = crate::core::proc::parent_of(p);
        if p == ancestor { return true; }
        if p == 0 { break; }
    }
    false
}

/// Read a file or list a directory. A path that does not exist is let through: the call then
/// reports that, and programs that look for a file in several places cause no questions.
pub fn read(path: &str) -> bool {
    let r = scheduler::current_rights();
    if r.full { return r.user_may(path, false); }
    !r.may(path, false) && !crate::fs::exists(path) || require(Want::Read(path.into()))
}

/// Create, change, remove or rename.
pub fn write(path: &str) -> bool {
    let r = scheduler::current_rights();
    if r.full { return r.user_may(path, true); }
    // A new file in /tmp belongs to the program that makes it.
    if !r.may(path, true) && below(path, "/tmp") && !crate::fs::exists(path) {
        let mut n = (*r).clone();
        n.grant(path.into(), true, true);
        scheduler::set_current_rights(Arc::new(n));
        return true;
    }
    require(Want::Write(path.into()))
}

/// Start a program. Installed programs and those of the system may be started by everyone: the
/// child gets no more rights than its parent.
pub fn run(path: &str) -> bool {
    under_any(path, &SYSTEM_DIRS) || below(path, "/usr/bin") || read(path)
}

/// May the program know more about a path than that it exists? Never asks. C programs look at a
/// file before they open it, so `stat` itself is not refused; the question comes with the use.
pub fn details(path: &str) -> bool { scheduler::current_rights().may(path, false) }

// ─── Questions ───────────────────────────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Answer {
    No,
    Once,
    Always,
}

struct Question {
    id: u32,
    /// The program that waits.
    pid: u32,
    /// Tick of the question.
    since: u64,
    prog: String,
    sentence: String,
    /// The process that shows the question (+1); 0 = nobody took it yet.
    shown_by: u32,
    answer: Option<Answer>,
}

struct State {
    question: Option<Question>,
    next_id: u32,
    /// Tick at which somebody last looked for questions.
    looked: u64,
    log: VecDeque<Event>,
}

const RANK_RIGHTS: u8 = 8;
static STATE: IrqSpinLock<State> = IrqSpinLock::new("RIGHTS", RANK_RIGHTS,
    State { question: None, next_id: 1, looked: 0, log: VecDeque::new() });

/// Somebody who can ask looks for questions many times a second; after this many ticks of
/// silence there is nobody.
const NOBODY_TICKS: u64 = 100;
const SHELL_FIRST_TICKS: u64 = 30;

fn ticks() -> u64 { crate::arch::x86_64::idt::timer_ticks() }

/// Put the question to the user and wait for the answer.
fn ask(prog: &str, want: &Want) -> Answer {
    let me = scheduler::current_pid();
    let start = ticks();
    let id = loop {
        {
            let mut s = STATE.lock();
            if s.question.is_none() {
                let id = s.next_id;
                s.next_id = s.next_id.wrapping_add(1).max(1);
                s.question = Some(Question { id, pid: me, since: ticks(), prog: prog.into(), sentence: want.sentence(), shown_by: 0, answer: None });
                break id;
            }
        }
        scheduler::park(ticks() + 5);
    };
    loop {
        scheduler::park(ticks() + 2);
        let shown_by = {
            let mut s = STATE.lock();
            let looked = s.looked;
            let Some(q) = s.question.as_mut().filter(|q| q.id == id) else { return Answer::No };
            if let Some(a) = q.answer {
                let done = s.question.take();
                drop(s);
                drop(done);
                return a;
            }
            if q.shown_by == 0 && ticks().saturating_sub(looked.max(start)) > NOBODY_TICKS {
                let gone = s.question.take();
                drop(s);
                drop(gone);
                refused_silently(prog, want);
                return Answer::No;
            }
            q.shown_by
        };
        if shown_by > 1 && !scheduler::task_alive(shown_by - 1) {
            withdraw(id);
            return Answer::No;
        }
    }
}

fn withdraw(id: u32) {
    let mut s = STATE.lock();
    let gone = if s.question.as_ref().map_or(false, |q| q.id == id) { s.question.take() } else { None };
    drop(s);
    drop(gone);
}

/// Nobody could be asked: say how to allow it.
fn refused_silently(prog: &str, want: &Want) {
    crate::userspace::plum::io::notice(&format!(
        "{} was not allowed to {}  (rights allow {} {})\n", title(prog), want.sentence(), title(prog), want.line()));
}

/// The next question nobody shows yet: (id, program, what it wants to do). The caller shows it
/// and must answer. A `shell` takes the questions of the programs it started (and of those they
/// started); the desktop takes what no shell has taken for a moment.
pub fn take_question(shell: bool) -> Option<(u32, String, String)> {
    let me = scheduler::current_pid();
    let (asker, since) = {
        let mut s = STATE.lock();
        s.looked = ticks();
        let q = s.question.as_ref().filter(|q| q.shown_by == 0)?;
        (q.pid, q.since)
    };
    if !if shell { started_by(asker, me) } else { ticks().saturating_sub(since) >= SHELL_FIRST_TICKS } { return None; }
    let mut s = STATE.lock();
    let q = s.question.as_mut().filter(|q| q.shown_by == 0)?;
    q.shown_by = me + 1;
    Some((q.id, title(&q.prog), q.sentence.clone()))
}

/// Is the question still waiting (the program may have been ended)?
pub fn question_open(id: u32) -> bool {
    STATE.lock().question.as_ref().map_or(false, |q| q.id == id)
}

pub fn answer(id: u32, a: Answer) -> bool {
    let mut s = STATE.lock();
    match s.question.as_mut() {
        Some(q) if q.id == id => {
            q.answer = Some(a);
            true
        }
        _ => false,
    }
}

/// The process has ended: its question goes with it.
pub fn process_gone(pid: u32) {
    let mut s = STATE.lock();
    let gone = if s.question.as_ref().map_or(false, |q| q.pid == pid) { s.question.take() } else { None };
    drop(s);
    drop(gone);
}

// ─── Decisions that stay ─────────────────────────────────────────────────────

/// A line of a rights file that this module understands.
pub fn valid_line(line: &str) -> bool {
    let (word, rest) = line.split_once(' ').map_or((line, ""), |(a, b)| (a, b.trim()));
    match word {
        "net" => !rest.contains(' '),
        "processes" | "files" | "session" => rest.is_empty(),
        "read" | "write" => rest.starts_with('/') || rest.starts_with("~/"),
        "deny" => valid_line(rest) && !rest.starts_with("deny"),
        _ => false,
    }
}

/// Where the decisions of the current user are.
pub fn user_dir() -> String { format!("{}/{}", USER_DIR, user().map_or("live".into(), |u| u.name.clone())) }

pub fn user_lines(prog: &str) -> Vec<String> { lines_of(&user_dir(), prog) }
pub fn declared_lines(prog: &str) -> Vec<String> { lines_of(DECLARED_DIR, prog) }

fn lines_of(dir: &str, prog: &str) -> Vec<String> {
    let data = crate::fs::read_file(&format!("{}/{}", dir, prog)).unwrap_or_default();
    String::from_utf8_lossy(&data).lines().map(|l| String::from(l.trim())).filter(|l| !l.is_empty() && !l.starts_with('#')).collect()
}

/// Write the user's lines for `prog`; without lines the file goes away.
pub fn set_user_lines(prog: &str, lines: &[String]) -> bool {
    if prog.is_empty() || prog.contains('/') { return false; }
    let dir = user_dir();
    let path = format!("{}/{}", dir, prog);
    as_system(|| {
        if lines.is_empty() { return !crate::fs::exists(&path) || crate::fs::remove(&path); }
        for d in [USER_DIR, &dir] { if !crate::fs::exists(d) { crate::fs::mkdir(d); } }
        let mut text = lines.join("\n");
        text.push('\n');
        crate::fs::write_file(&path, text.as_bytes())
    })
}

/// Allow `line` for good.
pub fn allow(prog: &str, line: &str) -> bool {
    let mut l = user_lines(prog);
    let no = format!("deny {}", line);
    l.retain(|x| *x != no && x != line);
    l.push(line.into());
    set_user_lines(prog, &l)
}

/// Refuse `line` for good, without asking.
pub fn deny(prog: &str, line: &str) -> bool {
    let mut l = user_lines(prog);
    let no = format!("deny {}", line);
    l.retain(|x| *x != no && x != line);
    l.push(no);
    set_user_lines(prog, &l)
}

// ─── Journal ─────────────────────────────────────────────────────────────────

#[derive(Clone)]
pub struct Event {
    /// Seconds since boot.
    pub at: u64,
    pub prog: String,
    pub what: String,
    pub allowed: bool,
    pub times: u32,
}

const LOG_LEN: usize = 256;

fn note(prog: &str, what: &str, allowed: bool) {
    let at = ticks() / 100;
    let mut s = STATE.lock();
    if let Some(i) = s.log.iter().rposition(|e| e.allowed == allowed && e.prog == prog && e.what == what) {
        s.log[i].times += 1;
        s.log[i].at = at;
        return;
    }
    let old = if s.log.len() >= LOG_LEN { s.log.pop_front() } else { None };
    s.log.push_back(Event { at, prog: prog.into(), what: what.into(), allowed, times: 1 });
    drop(s);
    drop(old);
}

/// What programs used and what was refused, oldest first.
pub fn journal() -> Vec<Event> { STATE.lock().log.iter().cloned().collect() }
