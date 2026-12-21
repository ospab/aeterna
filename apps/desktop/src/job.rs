// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Background commands. The system commands (`ip`, `date`, `tomato`, ...) run in the kernel one at
//! a time, so a call from the desktop itself would stop the screen while a package is installed.
//! Every command is a process of its own with a pipe for its output; the frame loop polls it.

use alloc::string::String;
use alloc::vec::Vec;

use liboos::process::{self, Fd, SpawnOptions};

struct Job {
    id: u32,
    pid: u32,
    out: Fd,
    text: Vec<u8>,
    /// Exit status once the process has ended.
    done: Option<i32>,
    dropped: bool,
    max_output: usize,
    overflow: bool,
    deadline_ns: Option<u64>,
}

/// What is kept of the output of a job. A web page is up to 1 MiB.
const MAX_OUTPUT: usize = 2 * 1024 * 1024;

#[derive(Default)]
pub struct Jobs {
    next: u32,
    list: Vec<Job>,
}

/// Children nobody waits for any more (shells of closed terminals).
static mut FORGOTTEN: Vec<u32> = Vec::new();

/// Collect this child when it ends; its status is not needed.
pub fn forget(pid: u32) { unsafe { (*core::ptr::addr_of_mut!(FORGOTTEN)).push(pid); } }

impl Jobs {
    /// Start `argv`. A name without `/` is looked up in the program folders.
    pub fn run(&mut self, argv: &[&str]) -> Option<u32> {
        let name = *argv.first()?;
        let path = if name.contains('/') { String::from(name) } else {
            crate::shell::PROGRAM_DIRS.iter().map(|d| alloc::format!("{}/{}", d, name)).find(|p| liboos::fs::stat(p).is_some_and(|s| !s.is_dir))?
        };
        let env = crate::user::env();
        self.spawn(&path, argv, &env.iter().map(String::as_str).collect::<Vec<_>>(), &[], MAX_OUTPUT, None, 0)
    }

    pub fn run_surf_fixture_module(&mut self, source: &[u8], vite: bool) -> Option<u32> {
        const WORKER: &str = "/usr/bin/surf-js";
        if source.is_empty() || source.len() > 4096
            || self.list.iter().filter(|j| j.deadline_ns.is_some()).count() >= 4
        { return None; }
        // No PATH lookup, content-derived arguments, inherited fds, native
        // application environment, or ambient Desktop capabilities. Spawn
        // mask 0 inherits; select the kernel's existing Serial-only floor.
        let mode = if vite { "--vite-fixture" } else { "--fixture-graph" };
        self.spawn(WORKER, &[WORKER, mode], &[], source, 16 * 1024,
            Some(liboos::screen::clock_ns().saturating_add(4_000_000_000)), process::cap::SERIAL)
    }

    fn spawn(&mut self, path: &str, argv: &[&str], env: &[&str], source: &[u8], max_output: usize, deadline_ns: Option<u64>, caps: u64) -> Option<u32> {
        let next = self.next.checked_add(1)?;
        let (input, writer) = process::pipe().ok()?;
        // The entire fixture fits in the 16 KiB native pipe before spawn.
        // A nonblocking write also fails closed if that capacity changes.
        if !source.is_empty() {
            writer.set_nonblocking(true).ok()?;
            if writer.write(source).ok()? != source.len() { return None; }
        }
        drop(writer);
        let (out, w) = process::pipe().ok()?;
        out.set_nonblocking(true).ok()?;
        let pid = process::spawn_with(&SpawnOptions {
            path,
            args: argv,
            env,
            fd_map: &[(0, input.as_raw()), (1, w.as_raw()), (2, w.as_raw())],
            inherit: false,
            caps,
        }).ok()?;
        self.next = next;
        self.list.push(Job { id: next, pid, out, text: Vec::new(), done: None, dropped: false, max_output, overflow: false, deadline_ns });
        Some(self.next)
    }

    /// Read what the jobs have written and notice which have ended. Once per frame.
    pub fn pump(&mut self) {
        let mut buf = [0u8; 4096];
        let now = liboos::screen::clock_ns();
        for j in self.list.iter_mut().filter(|j| j.done.is_none()) {
            // The status first: what is read after the process ended is all of its output.
            let ended = match process::wait(Some(j.pid), true) {
                Ok(None) => None,
                Ok(Some((_, s))) => Some(s.code().unwrap_or(-1)),
                Err(_) => Some(-1),
            };
            let expired = j.deadline_ns.is_some_and(|t| now >= t);
            if expired || (j.deadline_ns.is_some() && j.dropped) {
                if ended.is_none() { let _ = liboos::sys::proc_signal(j.pid, 9); }
                j.overflow = true;
                j.text.clear();
            }
            let mut chunks = 0;
            while let Ok(n) = j.out.read(&mut buf) {
                if n == 0 { break; }
                if !j.dropped && !j.overflow {
                    if n > j.max_output.saturating_sub(j.text.len()) {
                        j.text.clear();
                        j.overflow = true;
                    } else {
                        j.text.extend_from_slice(&buf[..n]);
                    }
                }
                chunks += 1;
                // The worker can fill at most a 16 KiB native pipe after
                // exit. Until then, never let one producer stall a frame.
                if j.deadline_ns.is_some() && chunks == 8 { break; }
            }
            j.done = ended.map(|code| if j.overflow { -1 } else { code });
            if j.dropped { j.text.clear(); }
        }
        self.list.retain(|j| !(j.dropped && j.done.is_some()));
        unsafe { (*core::ptr::addr_of_mut!(FORGOTTEN)).retain(|&p| matches!(process::wait(Some(p), true), Ok(None))); }
    }

    /// Status and output of a finished job; the job is removed.
    pub fn poll(&mut self, id: u32) -> Option<(i32, Vec<u8>)> {
        let Some(i) = self.list.iter().position(|j| j.id == id) else { return Some((-1, Vec::new())) };
        let st = self.list[i].done?;
        let j = self.list.remove(i);
        Some((st, j.text))
    }

    /// Nobody waits for this job: it ends by itself, its output is thrown away.
    pub fn drop_job(&mut self, id: u32) {
        let Some(i) = self.list.iter().position(|j| j.id == id) else { return };
        if self.list[i].done.is_some() { self.list.remove(i); } else { self.list[i].dropped = true; }
    }

    pub fn busy(&self) -> bool { self.list.iter().any(|j| j.done.is_none() && !j.dropped) }
}
