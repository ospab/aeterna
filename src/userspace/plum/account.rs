/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab

plum/account — users, passwords, the console login (docs/en/accounts.md).

There is no root. A session has the rights of its user, administrators included: their own files
(core/rights.rs, `User`). A change of the system needs the password of an administrator for that
one command (`rights::elevate`, `approves`). A login makes the calling process the session of the
user; what it starts inherits that.

/etc/passwd, one account per line, readable by everybody:

    name:x:uid:home:shell:admin|user
    anna:x:1000:/home/anna:/bin/plum:admin

/etc/shadow, closed to everybody but administrators:

    name:pbkdf2-sha256$<iterations>$<salt, hex>$<hash, hex>
    bob:                                     (empty = no password)

Systems installed before accounts had classes keep the hash in /etc/passwd and have no sixth
field: those accounts are administrators, and the next change moves the hashes. Their scheme
`sha256$salt$hash` is still accepted: SHA-256 over `salt || password`, then OLD_ROUNDS rounds of
`SHA-256(previous hash || salt || password)`.

/etc/login.conf:

    autologin = yes|no       # yes: log in `user` without asking
    user = anna              # account used by autologin (default: the first one)
    session = desktop        # start the desktop instead of the console

The live system (cmdline `mode=live` / `mode=installer`) starts as `live`, an administrator
without a password. A disk without /etc/passwd also runs as `live`.
*/

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use core::sync::atomic::{AtomicBool, AtomicU32, Ordering};

use crate::arch::x86_64::{framebuffer, keyboard};
use crate::core::{rights, scheduler};
use super::io;

pub const PASSWD_FILE: &str = "/etc/passwd";
pub const LOGIN_CONF: &str = "/etc/login.conf";
pub const LIVE_USER: &str = "live";
const SCHEME: &str = "pbkdf2-sha256";
const ITERATIONS: u32 = 100_000;
const OLD_SCHEME: &str = "sha256";
const OLD_ROUNDS: u32 = 4096;
pub const FIRST_UID: u32 = 1000;
pub const SHELL_PATH: &str = "/bin/plum";

#[derive(Clone)]
pub struct Account {
    pub name: String,
    /// `scheme$...`, or empty for "no password".
    pub hash: String,
    pub uid: u32,
    pub home: String,
    pub shell: String,
    pub admin: bool,
}

/// The user of the current process.
pub fn current_user() -> String { rights::user().map_or(LIVE_USER.into(), |u| u.name.clone()) }

/// 1..=32 characters: a lowercase letter first, then lowercase letters, digits, `_` and `-`.
/// `root` is refused: there is no all-powerful user in ospab.os.
pub fn valid_name(n: &str) -> bool {
    let b = n.as_bytes();
    if b.is_empty() || b.len() > 32 || n == "root" { return false; }
    if !b[0].is_ascii_lowercase() { return false; }
    b.iter().all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_' || c == b'-')
}

// ─── Randomness for salts ────────────────────────────────────────────────────

static mut POOL: [u64; 4] = [0x243F_6A88_85A3_08D3, 0x1319_8A2E_0370_7344, 0xA409_3822_299F_31D0, 0x082E_FA98_EC4E_6C89];

fn rdtsc() -> u64 { unsafe { core::arch::x86_64::_rdtsc() } }

/// Mix a value (a timestamp, a key press time) into the entropy pool.
pub fn entropy_note(v: u64) {
    unsafe {
        let p = &mut *core::ptr::addr_of_mut!(POOL);
        let i = (v ^ rdtsc()) as usize & 3;
        p[i] = (p[i] ^ v ^ rdtsc()).rotate_left(23).wrapping_mul(0x9E37_79B9_7F4A_7C15);
    }
}

#[target_feature(enable = "rdrand")]
unsafe fn rdrand64() -> Option<u64> {
    for _ in 0..10 {
        let mut v = 0u64;
        if core::arch::x86_64::_rdrand64_step(&mut v) == 1 { return Some(v); }
    }
    None
}

fn has_rdrand() -> bool {
    unsafe { core::arch::x86_64::__cpuid(1).ecx & (1 << 30) != 0 }
}

/// Fill `out` with random bytes: RDRAND where the CPU has it, otherwise SHA-256 over the
/// entropy pool, TSC readings spread over a busy loop, and the PIT tick counter.
pub fn random_bytes(out: &mut [u8]) {
    let mut n = 0usize;
    if has_rdrand() {
        while n < out.len() {
            match unsafe { rdrand64() } {
                Some(v) => {
                    for b in v.to_le_bytes() { if n < out.len() { out[n] = b; n += 1; } }
                }
                None => break,
            }
        }
        if n == out.len() { return; }
    }
    let mut seed: Vec<u8> = Vec::new();
    for round in 0..64u64 {
        // Interrupt and memory timing jitter between readings
        for _ in 0..(200 + (rdtsc() & 0x3FF)) { unsafe { core::arch::asm!("pause"); } }
        entropy_note(round);
        seed.extend_from_slice(&rdtsc().to_le_bytes());
    }
    seed.extend_from_slice(&crate::arch::x86_64::idt::timer_ticks().to_le_bytes());
    unsafe {
        let p = &*core::ptr::addr_of!(POOL);
        for w in p { seed.extend_from_slice(&w.to_le_bytes()); }
    }
    let mut block = crate::userspace::tomato::sha256_hash(&seed);
    while n < out.len() {
        for &b in block.iter() { if n < out.len() { out[n] = b; n += 1; } }
        let mut next = block.to_vec();
        next.extend_from_slice(&seed);
        block = crate::userspace::tomato::sha256_hash(&next);
    }
}

// ─── Password hashing ────────────────────────────────────────────────────────

fn hex(b: &[u8]) -> String {
    const H: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(b.len() * 2);
    for &x in b { s.push(H[(x >> 4) as usize] as char); s.push(H[(x & 15) as usize] as char); }
    s
}

fn unhex(s: &str) -> Option<Vec<u8>> {
    if s.len() % 2 != 0 { return None; }
    let v = |c: u8| -> Option<u8> {
        match c { b'0'..=b'9' => Some(c - b'0'), b'a'..=b'f' => Some(c - b'a' + 10), _ => None }
    };
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len() / 2);
    for i in (0..b.len()).step_by(2) { out.push(v(b[i])? << 4 | v(b[i + 1])?); }
    Some(out)
}

/// PBKDF2 with HMAC-SHA-256 (RFC 8018), one block of output.
fn pbkdf2(salt: &[u8], password: &[u8], iterations: u32) -> [u8; 32] {
    use crate::net::tls::hmac::hmac_sha256;
    let mut first = salt.to_vec();
    first.extend_from_slice(&1u32.to_be_bytes());
    let mut u = hmac_sha256(password, &first);
    let mut out = u;
    for _ in 1..iterations {
        u = hmac_sha256(password, &u);
        for i in 0..32 { out[i] ^= u[i]; }
    }
    out
}

fn old_hash(salt: &[u8], password: &[u8]) -> [u8; 32] {
    let sha = crate::userspace::tomato::sha256_hash;
    let mut buf: Vec<u8> = Vec::with_capacity(salt.len() + password.len());
    buf.extend_from_slice(salt);
    buf.extend_from_slice(password);
    let mut h = sha(&buf);
    for _ in 0..OLD_ROUNDS {
        let mut b: Vec<u8> = Vec::with_capacity(32 + buf.len());
        b.extend_from_slice(&h);
        b.extend_from_slice(&buf);
        h = sha(&b);
    }
    h
}

/// The hash field for a new password. An empty password gives an empty field ("no password").
pub fn make_hash_field(password: &str) -> String {
    if password.is_empty() { return String::new(); }
    let mut salt = [0u8; 16];
    random_bytes(&mut salt);
    format!("{}${}${}${}", SCHEME, ITERATIONS, hex(&salt), hex(&pbkdf2(&salt, password.as_bytes(), ITERATIONS)))
}

/// Check a password against a hash field. An empty field accepts only the empty password.
pub fn verify(field: &str, password: &str) -> bool {
    if field.is_empty() { return password.is_empty(); }
    let f: Vec<&str> = field.split('$').collect();
    let (iterations, salt, want) = match f.as_slice() {
        [SCHEME, n, s, h] => (n.parse().unwrap_or(0), unhex(s), unhex(h)),
        [OLD_SCHEME, s, h] => (0, unhex(s), unhex(h)),
        _ => return false,
    };
    let (Some(salt), Some(want)) = (salt, want) else { return false };
    if want.len() != 32 || salt.is_empty() || f[0] == SCHEME && !(1..=10_000_000).contains(&iterations) { return false; }
    let got = if f[0] == SCHEME { pbkdf2(&salt, password.as_bytes(), iterations) } else { old_hash(&salt, password.as_bytes()) };
    let mut diff = 0u8;
    for i in 0..32 { diff |= got[i] ^ want[i]; }
    diff == 0
}

// ─── /etc/passwd and /etc/login.conf ─────────────────────────────────────────

pub fn passwd_line(a: &Account) -> String {
    format!("{}:x:{}:{}:{}:{}\n", a.name, a.uid, a.home, a.shell, if a.admin { "admin" } else { "user" })
}

pub fn shadow_line(a: &Account) -> String { format!("{}:{}\n", a.name, a.hash) }

pub fn parse_passwd(text: &str) -> Vec<Account> {
    let mut v = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') { continue; }
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 5 || !valid_name(f[0]) { continue; }
        v.push(Account {
            name: String::from(f[0]),
            hash: String::from(f[1]),
            uid: f[2].parse().unwrap_or(FIRST_UID),
            home: String::from(f[3]),
            shell: String::from(f[4]),
            admin: f.get(5).map_or(true, |c| *c == "admin"),
        });
    }
    v
}

fn text_of(path: &str) -> String {
    rights::as_system(|| crate::fs::read_file(path)).map_or(String::new(), |d| String::from_utf8_lossy(&d).into_owned())
}

/// The accounts with their hashes.
pub fn users() -> Vec<Account> {
    let mut v = parse_passwd(&text_of(PASSWD_FILE));
    let shadow = text_of(rights::SHADOW);
    for a in v.iter_mut().filter(|a| a.hash == "x") {
        // Without an entry the account is closed: `!` is no scheme, nothing matches it.
        a.hash = shadow.lines().find_map(|l| l.strip_prefix(a.name.as_str())?.strip_prefix(':')).unwrap_or("!").trim().into();
    }
    v
}

/// Write both files. The hashes go first: a stop in between leaves everybody able to log in.
fn save(list: &[Account]) -> Result<(), &'static str> {
    let shadow: String = list.iter().map(shadow_line).collect();
    let passwd: String = list.iter().map(passwd_line).collect();
    let ok = rights::as_system(|| crate::fs::write_file(rights::SHADOW, shadow.as_bytes()) && crate::fs::write_file(PASSWD_FILE, passwd.as_bytes()));
    if ok { Ok(()) } else { Err("the accounts could not be written to /etc") }
}

/// The live system or the installer: changes of the system are confirmed with yes or no.
pub fn live() -> bool {
    matches!(crate::arch::x86_64::boot::cmdline_get("mode"), "live" | "installer")
}

/// Recovery (`mode=recovery`): whoever sits at the machine works as `live`, without a password.
pub fn recovery() -> bool {
    crate::arch::x86_64::boot::cmdline_get("mode") == "recovery"
}

/// The account called `name`. `live` exists without an entry on the live system, in Recovery and
/// on a disk without accounts.
fn find(name: &str) -> Option<Account> {
    let list = users();
    if let Some(a) = list.iter().find(|a| a.name == name) { return Some(a.clone()); }
    (name == LIVE_USER && (live() || recovery() || list.is_empty())).then(|| Account {
        name: LIVE_USER.into(), hash: String::new(), uid: FIRST_UID - 1, home: format!("/home/{}", LIVE_USER),
        shell: SHELL_PATH.into(), admin: true,
    })
}

pub(crate) fn service_user(name: &str) -> Option<rights::User> {
    if !valid_name(name) { return None; }
    let mode = crate::arch::x86_64::boot::cmdline_get("mode");
    if matches!(mode, "installer" | "recovery") { return None; }
    let account = if mode == "live" && name == LIVE_USER {
        find(name)?
    } else {
        users().into_iter().find(|a| a.name == name)?
    };
    Some(rights::User { name: account.name, admin: account.admin })
}

// ─── What the login programs can do (syscall 411, the console) ───────────────

/// The screen is locked: the next one at a console has to give the password.
static LOCKED: AtomicBool = AtomicBool::new(false);

pub fn set_locked(on: bool) { LOCKED.store(on, Ordering::Relaxed); }
pub fn locked() -> bool { LOCKED.load(Ordering::Relaxed) }

/// One process at a time checks a password, and a wrong one costs a second: no guessing in
/// parallel. The pid of that process + 1, 0 = nobody.
static CHECKING: AtomicU32 = AtomicU32::new(0);

/// Is this the password of `name`? An unknown name takes as long as a wrong password.
pub fn check(name: &str, password: &str) -> bool {
    let me = scheduler::current_pid() + 1;
    while let Err(other) = CHECKING.compare_exchange(0, me, Ordering::Acquire, Ordering::Relaxed) {
        // It may have been ended in the middle.
        if other != 0 && !scheduler::task_alive(other - 1) {
            let _ = CHECKING.compare_exchange(other, 0, Ordering::Relaxed, Ordering::Relaxed);
        }
        scheduler::sys_yield();
    }
    let ok = match find(name) {
        Some(a) => verify(&a.hash, password),
        None => { let _ = pbkdf2(b"unknown-user", password.as_bytes(), ITERATIONS); false }
    };
    if !ok { pause(100); }
    CHECKING.store(0, Ordering::Release);
    ok
}

pub fn has_no_password(name: &str) -> bool { find(name).is_some_and(|a| a.hash.is_empty()) }

pub(crate) fn has_password(name: &str) -> bool { find(name).is_some_and(|a| !a.hash.is_empty()) }

/// May `name` with this password approve a change of the system? An administrator only.
pub fn approves(name: &str, password: &str) -> bool {
    let ok = check(name, password);
    if ok && find(name).is_some_and(|a| a.admin) { return true; }
    // The right password of somebody who is not an administrator costs as long as a wrong one.
    if ok { pause(100); }
    false
}

/// The names of the administrators.
pub fn admins() -> Vec<String> { users().into_iter().filter(|a| a.admin).map(|a| a.name).collect() }

/// The system dialog of the kernel console (core/rights.rs, `elevate`): `prog` wants to change
/// the system. Some(who approved; empty on the live system), None: no.
pub fn approve_at_console(prog: &str, what: &str) -> Option<String> {
    let me = current_user();
    out(&format!("\n{} wants to change the system: {}.\n", prog, what));
    if live() {
        out("Allow it? [y/N] ");
        let a = read_line(false);
        return matches!(a.trim(), "y" | "Y" | "yes").then(String::new);
    }
    let mine = admins().contains(&me);
    for _ in 0..3 {
        let name = if mine { me.clone() } else {
            out("Administrator (empty: cancel): ");
            let n = String::from(read_line(false).trim());
            if n.is_empty() { return None; }
            n
        };
        out(&format!("Password of {} (empty: cancel): ", name));
        let p = read_line(true);
        if p.is_empty() && !has_no_password(&name) { return None; }
        if approves(&name, &p) { return Some(name); }
        wrong("Wrong name or password of an administrator.");
    }
    None
}

fn pause(ticks: u64) {
    let end = crate::arch::x86_64::idt::timer_ticks() + ticks;
    while crate::arch::x86_64::idt::timer_ticks() < end { scheduler::sys_yield(); }
}

/// The current process becomes the session of `name` if the password is right.
pub fn login(name: &str, password: &str) -> bool {
    if !check(name, password) { return false; }
    let Some(a) = find(name) else { return false };
    open_session(&a);
    set_locked(false);
    true
}

fn open_session(a: &Account) {
    rights::as_system(|| for d in [a.home.clone(), format!("{}/.config", a.home)] {
        if !crate::fs::exists(&d) { crate::fs::mkdir(&d); }
    });
    // In Recovery physical access stands in for the password: nothing is asked.
    rights::become_user(&a.name, a.admin, recovery());
}

/// The account a start without questions uses: `live`, or the one of `autologin`.
fn automatic() -> Option<Account> {
    let list = users();
    if live() || recovery() || list.is_empty() { return find(LIVE_USER); }
    let (auto, name) = login_conf();
    if !auto { return None; }
    list.iter().find(|a| Some(&a.name) == name.as_ref()).or(list.first()).cloned()
}

/// First start of a session: log in without a question where the settings say so. Only for a
/// process of the system, which nobody has logged in to yet.
pub fn login_automatic() -> bool {
    if rights::user().is_some() { return true; }
    let Some(a) = automatic() else { return false };
    open_session(&a);
    true
}

/// Does the caller know the password of the user of this session?
fn confirmed(password: &str) -> Result<(), &'static str> {
    if check(&current_user(), password) { Ok(()) } else { Err("wrong password") }
}

/// Not approved by an administrator (core/rights.rs, `elevate`).
const NOT_APPROVED: &str = "this changes the system and was not approved by an administrator";

/// Set a password. One's own needs the old one (`confirm`), that of somebody else an
/// administrator who approves it.
pub fn set_password(name: &str, confirm: &str, new: &str) -> Result<(), &'static str> {
    let mut list = users();
    if !list.iter().any(|a| a.name == name) { list.push(find(name).ok_or("no such user")?); }
    if name == current_user() {
        confirmed(confirm)?;
    } else if !rights::elevate(&format!("set the password of {}", name)) {
        return Err(NOT_APPROVED);
    }
    for a in list.iter_mut().filter(|a| a.name == name) { a.hash = make_hash_field(new); }
    save(&list)
}

/// Add an account. An administrator approves it; `_confirm` is no longer used.
pub fn add(name: &str, admin: bool, _confirm: &str, password: &str) -> Result<(), &'static str> {
    if !valid_name(name) { return Err("a name has up to 32 characters a-z 0-9 _ - and begins with a letter; root does not exist here"); }
    if find(name).is_some() { return Err("the user exists already"); }
    let mut list = users();
    // On a disk that ran without accounts the first one must be able to manage it.
    if list.is_empty() && !live() && !admin { return Err("the first user has to be an administrator (useradd -a)"); }
    let kind = if admin { "administrator" } else { "user" };
    if !rights::elevate(&format!("add the {} {}", kind, name)) { return Err(NOT_APPROVED); }
    let uid = list.iter().map(|a| a.uid + 1).max().unwrap_or(0).max(FIRST_UID);
    let a = Account { name: name.into(), hash: make_hash_field(password), uid, home: format!("/home/{}", name), shell: SHELL_PATH.into(), admin };
    let home = a.home.clone();
    list.push(a);
    save(&list)?;
    rights::as_system(|| crate::fs::exists(&home) || crate::fs::mkdir(&home));
    Ok(())
}

// ─── Recovery: physical access stands in for the password ───────────────────

/// Recovery only: a new password for an existing account, without the old one.
pub fn recovery_set_password(name: &str, new: &str) -> Result<(), &'static str> {
    if !recovery() { return Err("only in Recovery"); }
    let mut list = users();
    let a = list.iter_mut().find(|a| a.name == name).ok_or("no such user")?;
    a.hash = make_hash_field(new);
    save(&list)
}

/// Recovery only: a new administrator, for a system whose administrators cannot log in.
pub fn recovery_add_admin(name: &str, password: &str) -> Result<(), &'static str> {
    if !recovery() { return Err("only in Recovery"); }
    if !valid_name(name) { return Err("a name has up to 32 characters a-z 0-9 _ - and begins with a letter; root does not exist here"); }
    let mut list = users();
    if list.iter().any(|a| a.name == name) { return Err("the user exists already"); }
    let uid = list.iter().map(|a| a.uid + 1).max().unwrap_or(0).max(FIRST_UID);
    let home = format!("/home/{}", name);
    list.push(Account { name: name.into(), hash: make_hash_field(password), uid, home: home.clone(), shell: SHELL_PATH.into(), admin: true });
    save(&list)?;
    rights::as_system(|| crate::fs::exists(&home) || crate::fs::mkdir(&home));
    Ok(())
}

/// Remove the account. The home directory stays. An administrator approves it; `_confirm` is no
/// longer used.
pub fn delete(name: &str, _confirm: &str) -> Result<(), &'static str> {
    let mut list = users();
    if !list.iter().any(|a| a.name == name) { return Err("no such user"); }
    if name == current_user() { return Err("this is the user of this session"); }
    list.retain(|a| a.name != name);
    if !list.is_empty() && !live() && !list.iter().any(|a| a.admin) { return Err("this is the last administrator"); }
    if !rights::elevate(&format!("remove the user {}", name)) { return Err(NOT_APPROVED); }
    save(&list)
}

/// (autologin on, account name for it)
pub fn login_conf() -> (bool, Option<String>) {
    let mut auto = false;
    let mut user = None;
    if let Some(d) = crate::fs::read_file(LOGIN_CONF) {
        for line in core::str::from_utf8(&d).unwrap_or("").lines() {
            let line = line.trim();
            if line.starts_with('#') { continue; }
            if let Some((k, v)) = line.split_once('=') {
                match k.trim() {
                    "autologin" => auto = matches!(v.trim(), "yes" | "on" | "true" | "1"),
                    "user" => user = Some(String::from(v.trim())),
                    _ => {}
                }
            }
        }
    }
    (auto, user)
}

/// `session = desktop` in /etc/login.conf.
pub fn session_is_desktop() -> bool {
    text_of(LOGIN_CONF).lines().any(|l| l.split_once('=').is_some_and(|(k, v)| k.trim() == "session" && v.trim() == "desktop"))
}

/// The shell environment of the user of this session.
pub fn user_environment() {
    let name = current_user();
    let home = format!("/home/{}", name);
    super::setenv("USER", &name);
    super::setenv("LOGNAME", &name);
    super::setenv("HOME", &home);
    super::setenv("PS1", "\\u@\\h:\\w$ ");
    super::set_cwd(if crate::fs::stat(&home).is_some_and(|s| s.node_type == crate::fs::NodeType::Directory) { &home } else { "/" });
}

// ─── Console login ───────────────────────────────────────────────────────────

pub(crate) fn out(s: &str) { framebuffer::draw_string(s, io::FG, io::BG); }

/// Read a line from the keyboard with echo (`mask == None`) or `*` per character.
pub(crate) fn read_line(mask: bool) -> String {
    let mut s = String::new();
    let cw = framebuffer::cell_w();
    loop {
        match keyboard::try_read_key() {
            None => unsafe { core::arch::asm!("hlt"); },
            Some(c) => {
                entropy_note(rdtsc());
                match c {
                    '\n' => { out("\n"); return s; }
                    '\x08' => {
                        if s.pop().is_some() {
                            let (x, y) = framebuffer::cursor_pos();
                            if x >= cw {
                                framebuffer::set_cursor_pos(x - cw, y);
                                framebuffer::draw_char(' ', io::FG, io::BG);
                                framebuffer::set_cursor_pos(x - cw, y);
                            }
                        }
                    }
                    c if (c as u32) >= 32 && (c as u32) < 127 && s.len() < 64 => {
                        s.push(c);
                        framebuffer::draw_char(if mask { '*' } else { c }, io::FG, io::BG);
                    }
                    _ => {}
                }
            }
        }
    }
}

pub(crate) fn wrong(msg: &str) { framebuffer::draw_string(&format!("{}\n", msg), io::FG_ERR, io::BG); }

/// Decide who uses the kernel console: log in without a question where that is set up (the live
/// system, autologin), or ask for a name and a password until they match.
pub fn login_console() {
    if login_automatic() { user_environment() } else { log_out() }
}

/// End the session of the console and ask who is next, also where the first login was automatic.
pub fn log_out() {
    rights::set_system();
    out("\n");
    loop {
        out("login: ");
        let name = read_line(false);
        let name = name.trim();
        if name.is_empty() { continue; }
        out("password: ");
        if login(name, &read_line(true)) { break; }
        wrong("Login incorrect\n");
    }
    out("\n");
    user_environment();
}

/// The desktop was ended while its screen was locked: whoever sits here has to give the password.
pub fn unlock_console() {
    while locked() {
        out(&format!("\nThis session is locked. Password of {}: ", current_user()));
        if check(&current_user(), &read_line(true)) { set_locked(false); } else { wrong("Wrong password"); }
    }
}

/// `passwd`, `useradd` and `userdel` at the kernel console. The ring-3 shell has its own
/// (user/sh/src/account.rs).
pub fn console_command(name: &str, args: &str) {
    let mut words: Vec<&str> = args.split_whitespace().collect();
    let admin = words.contains(&"-a");
    words.retain(|w| *w != "-a");
    let me = current_user();
    let target = match (name, words.as_slice()) {
        ("passwd", []) => me.as_str(),
        (_, [n]) if !n.starts_with('-') => n,
        _ => return wrong("usage: passwd [user]  |  useradd [-a] <user>   (-a: an administrator)  |  userdel <user>"),
    };
    // One's own password needs the old one; anything else an administrator approves.
    let mut confirm = String::new();
    if name == "passwd" && target == me && !has_no_password(&me) {
        out(&format!("Your password ({}): ", me));
        confirm = read_line(true);
    }
    let mut new = String::new();
    if name != "userdel" {
        out(&format!("New password for {} (empty: none): ", target));
        new = read_line(true);
        out("Again: ");
        if read_line(true) != new { return wrong("The passwords differ. Nothing was changed."); }
    }
    let r = match name {
        "passwd" => set_password(target, &confirm, &new),
        "useradd" => add(target, admin, &confirm, &new),
        _ => delete(target, &confirm),
    };
    match r {
        Ok(()) => out(match name {
            "passwd" => "The password was changed.\n",
            "useradd" => "The user was added.\n",
            _ => "The user was removed. The home directory stays.\n",
        }),
        Err(e) => wrong(&format!("{}: {}", name, e)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test] fn names() {
        assert!(valid_name("anna"));
        assert!(valid_name("a1_b-c"));
        assert!(!valid_name("root"));
        assert!(!valid_name(""));
        assert!(!valid_name("Anna"));
        assert!(!valid_name("1abc"));
        assert!(!valid_name("a b"));
        assert!(!valid_name("abcdefghijklmnopqrstuvwxyzabcdefg"));
    }
    #[test] fn passwd_parse() {
        let v = parse_passwd("# c\nanna:sha256$00$11:1000:/home/anna:/bin/plum\nbob::1001:/home/bob:/bin/plum:user\nbad line\n");
        assert_eq!(v.len(), 2);
        assert!(v[0].admin && !v[1].admin);
        assert_eq!(v[1].name, "bob");
        assert_eq!(v[1].hash, "");
        assert_eq!(v[0].uid, 1000);
    }
    #[test] fn pbkdf2_vector() {
        // RFC 7914, section 11: first 32 of 64 bytes.
        assert_eq!(hex(&pbkdf2(b"salt", b"passwd", 1)), "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc");
        let f = make_hash_field("secret");
        assert!(verify(&f, "secret") && !verify(&f, "Secret") && !verify(&f, ""));
    }
    #[test] fn empty_password() {
        assert!(verify("", ""));
        assert!(!verify("", "x"));
        assert!(!verify("sha256$zz$00", "x"));
    }
}
