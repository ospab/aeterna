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
        let (input, no_input) = process::pipe().ok()?;
        drop(no_input); // reading gives an end of input: a question is never waited for
        let (out, w) = process::pipe().ok()?;
        let _ = out.set_nonblocking(true);
        let env = crate::user::env();
        let pid = process::spawn_with(&SpawnOptions {
            path: &path,
            args: argv,
            env: &env.iter().map(String::as_str).collect::<Vec<_>>(),
            fd_map: &[(0, input.as_raw()), (1, w.as_raw()), (2, w.as_raw())],
            inherit: false,
            caps: 0,
        }).ok()?;
        self.next += 1;
        self.list.push(Job { id: self.next, pid, out, text: Vec::new(), done: None, dropped: false });
        Some(self.next)
    }

    /// Read what the jobs have written and notice which have ended. Once per frame.
    pub fn pump(&mut self) {
        let mut buf = [0u8; 4096];
        for j in self.list.iter_mut().filter(|j| j.done.is_none()) {
            // The status first: what is read after the process ended is all of its output.
            let ended = match process::wait(Some(j.pid), true) {
                Ok(None) => None,
                Ok(Some((_, s))) => Some(s.code().unwrap_or(-1)),
                Err(_) => Some(-1),
            };
            while let Ok(n) = j.out.read(&mut buf) {
                if n == 0 { break; }
                if j.text.len() < MAX_OUTPUT { j.text.extend_from_slice(&buf[..n]); }
            }
            j.done = ended;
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
