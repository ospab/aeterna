// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! seed: the first process in ring 3 (ROADMAP stage 3, item 14).
//!
//! The kernel starts it at boot, after the boot self-tests, from the boot image
//! (/usr/sbin/seed). It reads the service list /etc/seed.conf, starts every service with the
//! console on descriptors 0, 1 and 2, and starts again the ones marked `restart` when they
//! exit. It also adopts orphans (the kernel makes it the subreaper) and collects them.
//! Everything it does is logged to the serial port and the console as `[seed] ...`.
//!
//! /etc/seed.conf: one service per line, `#` starts a comment.
//!
//! ```text
//! name  policy  path  [arguments...]
//! echo  once    /usr/bin/echo-svc  hello
//! web   restart /usr/bin/httpd     --port 8080
//! net   restart:5 /usr/bin/netd
//! ```
//!
//! `once` runs the program a single time. `restart` starts it again whenever it exits, after
//! a delay that doubles from 1 s up to 30 s (the delay starts over once a run lasted 15 s);
//! `restart:N` gives up after N restarts. The arguments are split at white space (no quotes).
//! `watchdog:N` restarts on exit or after N seconds without a heartbeat.
//! Append `@user` to a policy to run an installed program under that account.
//! The first heartbeat has at least 10 seconds from spawn.
//! A watched service writes heartbeat bytes to the pipe in `SEED_WATCHDOG_FD`.
//! A missing or empty file is fine: seed then only adopts orphans.
//!
//! Options (for tests): `--conf PATH` reads another file; `--exit-when-idle` makes seed exit
//! (code 0) when no service runs or is waiting to be restarted; `--fast` shortens the first
//! restart delay to 20 ms.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::{String, ToString};
use alloc::vec::Vec;

use liboos::process::{self, Fd, SpawnOptions, Status};
use liboos::println;

liboos::entry!(main);

const DEFAULT_CONF: &str = "/etc/seed.conf";
/// Ticks are 100 Hz.
const BACKOFF_MIN: u64 = 100;
const BACKOFF_MAX: u64 = 3000;
const HEALTHY: u64 = 1500;
/// How often the loop looks at its children, in ms.
const POLL_MS: u64 = 50;
const WATCHDOG_FD: i32 = 3;
const WATCHDOG_STARTUP_MIN: u64 = 1000;

struct Watchdog {
    pipe: Fd,
    last_beat: Option<u64>,
    kill_sent: bool,
}

struct Service {
    name: String,
    path: String,
    args: Vec<String>,
    user: Option<String>,
    restart: bool,
    /// Most restarts, None = no limit.
    max_restarts: Option<u32>,
    watchdog_ticks: Option<u64>,
    watchdog: Option<Watchdog>,
    restarts: u32,
    pid: u32,
    started: u64,
    backoff: u64,
    /// Shortest delay before a restart, in ticks.
    min_backoff: u64,
    /// Tick at which to start it (0 = now, when not running).
    due: u64,
    /// Finished for good: ran once, or gave up.
    done: bool,
}

fn parse_conf(text: &str, min_backoff: u64) -> Vec<Service> {
    let mut out = Vec::new();
    for (n, raw) in text.lines().enumerate() {
        let line = raw.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        let mut it = line.split_whitespace();
        let (name, policy, path) = match (it.next(), it.next(), it.next()) {
            (Some(a), Some(b), Some(c)) => (a, b, c),
            _ => {
                println!("[seed] seed.conf line {}: need name, policy and path", n + 1);
                continue;
            }
        };
        let (policy, user) = match policy.split_once('@') {
            Some((_, "")) => {
                println!("[seed] seed.conf line {}: missing account after @", n + 1);
                continue;
            }
            Some((policy, user)) => (policy, Some(user.to_string())),
            None => (policy, None),
        };
        let watchdog_ticks = policy
            .strip_prefix("watchdog:")
            .and_then(|k| k.parse::<u32>().ok())
            .filter(|&seconds| seconds > 0)
            .map(|seconds| u64::from(seconds) * 100);
        let (restart, max_restarts) = if policy == "once" {
            (false, None)
        } else if policy == "restart" || watchdog_ticks.is_some() {
            (true, None)
        } else if let Some(k) = policy.strip_prefix("restart:").and_then(|k| k.parse::<u32>().ok()) {
            (true, Some(k))
        } else {
            println!("[seed] seed.conf line {}: unknown policy '{}' (once, restart, restart:N, watchdog:N)", n + 1, policy);
            continue;
        };
        out.push(Service {
            name: name.to_string(),
            path: path.to_string(),
            args: it.map(|s| s.to_string()).collect(),
            user,
            restart,
            max_restarts,
            watchdog_ticks,
            watchdog: None,
            restarts: 0,
            pid: 0,
            started: 0,
            backoff: min_backoff,
            min_backoff,
            due: 0,
            done: false,
        });
    }
    out
}

fn spawn_service(s: &mut Service, console_watchdog_test: bool) -> process::Result<u32> {
    let mut argv: Vec<&str> = alloc::vec![s.path.as_str()];
    argv.extend(s.args.iter().map(|a| a.as_str()));
    let mut env = alloc::vec!["PATH=/usr/bin:/bin:/usr/sbin", "SEED=1"];
    let mut fd_map = alloc::vec![(0, 0), (1, 1), (2, 2)];
    let watchdog_env = alloc::format!("SEED_WATCHDOG_FD={WATCHDOG_FD}");
    let pipe = if s.watchdog_ticks.is_some() {
        let (read, write) = process::pipe()?;
        read.set_nonblocking(true)?;
        write.set_nonblocking(true)?;
        fd_map.push((WATCHDOG_FD, write.as_raw()));
        env.push(&watchdog_env);
        if console_watchdog_test && s.name == "consoled" && s.restarts == 0 {
            env.push("SEED_CONSOLE_WATCHDOG_TEST=1");
        }
        Some((read, write))
    } else {
        None
    };
    let options = SpawnOptions {
        path: &s.path,
        args: &argv,
        env: &env,
        fd_map: &fd_map,
        inherit: false,
        caps: 0,
    };
    let pid = match &s.user {
        Some(user) => process::spawn_as_user(&options, user)?,
        None => process::spawn_with(&options)?,
    };
    s.watchdog = pipe.map(|(read, _write)| Watchdog {
        pipe: read,
        last_beat: None,
        kill_sent: false,
    });
    Ok(pid)
}

fn start(s: &mut Service, now: u64, console_watchdog_test: bool) {
    match spawn_service(s, console_watchdog_test) {
        Ok(pid) => {
            println!("[seed] {}: started, pid {}", s.name, pid);
            s.pid = pid;
            s.started = liboos::uptime_ticks();
            s.due = 0;
        }
        Err(e) => {
            println!("[seed] {}: cannot start {}: error {}", s.name, s.path, e);
            s.pid = 0;
            schedule_restart(s, now, 0);
        }
    }
}

fn check_watchdog(s: &mut Service) {
    let (Some(timeout), Some(watchdog)) = (s.watchdog_ticks, s.watchdog.as_mut()) else {
        return;
    };
    if watchdog.kill_sent {
        return;
    }
    let now = liboos::uptime_ticks();
    // One bounded read is enough to observe progress without starving other services.
    if matches!(watchdog.pipe.read(&mut [0; 256]), Ok(n) if n > 0) {
        watchdog.last_beat = Some(now);
    }
    let (since, limit) = match watchdog.last_beat {
        Some(beat) => (beat, timeout),
        None => (s.started, timeout.max(WATCHDOG_STARTUP_MIN)),
    };
    if now.saturating_sub(since) >= limit && liboos::sys::proc_signal(s.pid, 9) == 0 {
        watchdog.kill_sent = true;
        println!("[seed] {}: watchdog timed out after {} s, sent SIGKILL to pid {}",
            s.name, limit / 100, s.pid);
    }
}

/// The service ended (or could not start): decide what happens next.
fn schedule_restart(s: &mut Service, now: u64, ran: u64) {
    if !s.restart {
        s.done = true;
        return;
    }
    if let Some(max) = s.max_restarts {
        if s.restarts >= max {
            println!("[seed] {}: giving up after {} restarts", s.name, s.restarts);
            s.done = true;
            return;
        }
    }
    if ran >= HEALTHY {
        s.backoff = s.min_backoff;
    }
    s.due = now + s.backoff;
    println!("[seed] {}: restart in {} ms", s.name, s.backoff * 10);
    s.backoff = (s.backoff * 2).min(BACKOFF_MAX);
    s.restarts += 1;
}

fn describe(st: Status) -> alloc::string::String {
    match (st.code(), st.signal()) {
        (Some(c), _) => alloc::format!("exit code {}", c),
        (_, Some(sig)) => alloc::format!("killed (signal {})", sig),
        _ => alloc::string::String::from("ended"),
    }
}

fn main(args: liboos::Args) -> i32 {
    let mut conf = DEFAULT_CONF;
    let mut exit_when_idle = false;
    let mut min_backoff = BACKOFF_MIN;
    let mut console_watchdog_test = false;
    let mut i = 1;
    while i < args.len() {
        match args.get(i) {
            Some("--conf") => {
                i += 1;
                if let Some(p) = args.get(i) {
                    conf = p;
                }
            }
            Some("--exit-when-idle") => exit_when_idle = true,
            Some("--fast") => min_backoff = 2,
            Some("--console-watchdog-test") => console_watchdog_test = true,
            _ => {}
        }
        i += 1;
    }
    println!("[seed] started, pid {} (parent {})", liboos::getpid(), process::getppid());

    let mut services = match liboos::fs::read_file(conf) {
        Some(data) => parse_conf(&String::from_utf8_lossy(&data), min_backoff),
        None => {
            println!("[seed] {} not found: no services to start", conf);
            Vec::new()
        }
    };
    println!("[seed] {} service(s) in {}", services.len(), conf);

    loop {
        let now = liboos::uptime_ticks();
        for s in services.iter_mut() {
            if s.pid == 0 && !s.done && now >= s.due {
                start(s, now, console_watchdog_test);
            }
        }

        // Collect everything that finished: our services, and orphans we adopted.
        loop {
            match process::wait(None, true) {
                Ok(Some((pid, st))) => {
                    let now = liboos::uptime_ticks();
                    match services.iter_mut().find(|s| s.pid == pid) {
                        Some(s) => {
                            println!("[seed] {}: pid {} {}", s.name, pid, describe(st));
                            let ran = now.saturating_sub(s.started);
                            s.pid = 0;
                            s.watchdog = None;
                            schedule_restart(s, now, ran);
                        }
                        None => println!("[seed] collected orphan pid {} ({})", pid, describe(st)),
                    }
                }
                _ => break,
            }
        }

        for s in &mut services {
            check_watchdog(s);
        }

        if exit_when_idle && services.iter().all(|s| s.done && s.pid == 0) {
            println!("[seed] nothing left to run");
            return 0;
        }
        liboos::screen::sleep_ms(POLL_MS);
    }
}
