/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab

Kernel pipes: a bounded byte buffer with a read end and a write end, used through file
descriptors (core/fd.rs).

  read   returns what is there (at most the length asked for); blocks while the pipe is
         empty and a writer exists; returns 0 (end of input) when it is empty and every write
         end is closed.
  write  copies everything, blocking while the buffer is full; fails with Broken when every
         read end is closed (there are no signals yet, so no SIGPIPE).

The system calls use the split form: `wait_readable` / `wait_writable` sleep until the call
can make progress, then `try_read` / `try_write` move the bytes without sleeping. A task that
is killed while asleep never runs again, so it must not hold anything that needs a destructor
(a buffer, a reference) while it waits: the buffers are allocated after the wait.

Blocking uses the scheduler's park/wake. A task registers its pid in the wait list while the
pipe lock is held, then parks with the lock released and interrupts still off (no wake-up can
be lost on one CPU). Every park has a deadline of a few ticks, so a lost wake-up on a
multi-core kernel costs a short delay and not a hang. Callers loop on their condition.

The pipe lock has rank 6 (below SCHED, so the pipe code may wake tasks while holding it;
above OBJ). The only entry from an interrupt handler is `close_end`, which the reaper calls
when a dead process's descriptors are dropped.
*/

use alloc::sync::Arc;
use alloc::vec::Vec;
use core::sync::atomic::{AtomicUsize, Ordering};

use crate::core::scheduler;
use crate::core::sync::IrqSpinLock;

/// Bytes a pipe holds.
pub const PIPE_CAP: usize = 16 * 1024;
/// Rank of the pipe lock (docs/en/kernel.md).
const RANK_PIPE: u8 = 6;
/// Longest sleep in one park, in ticks (100 Hz).
const PARK_TICKS: u64 = 50;

/// Pipes alive right now (leak checks).
static LIVE: AtomicUsize = AtomicUsize::new(0);

pub fn live_pipes() -> usize {
    LIVE.load(Ordering::Relaxed)
}

struct State {
    buf: Vec<u8>,
    head: usize,
    len: usize,
    readers: u32,
    writers: u32,
    /// Tasks waiting for data / for room.
    rwait: Vec<u32>,
    wwait: Vec<u32>,
}

pub struct Pipe {
    st: IrqSpinLock<State>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PipeError {
    /// Non-blocking call and nothing could be done.
    WouldBlock,
    /// Write with no reader left.
    Broken,
}

impl Pipe {
    /// A pipe with one read end and one write end (the counts start at 1 each).
    pub fn new() -> Option<Arc<Pipe>> {
        let mut buf = Vec::new();
        buf.try_reserve_exact(PIPE_CAP).ok()?;
        buf.resize(PIPE_CAP, 0);
        LIVE.fetch_add(1, Ordering::Relaxed);
        Some(Arc::new(Pipe {
            st: IrqSpinLock::new(
                "PIPE",
                RANK_PIPE,
                State { buf, head: 0, len: 0, readers: 1, writers: 1, rwait: Vec::new(), wwait: Vec::new() },
            ),
        }))
    }

    /// (bytes to read, bytes of room, a reader is left, a writer is left)
    pub fn status(&self) -> (usize, usize, bool, bool) {
        let g = self.st.lock();
        (g.len, g.buf.len() - g.len, g.readers > 0, g.writers > 0)
    }

    /// Bytes buffered (diagnostics).
    pub fn buffered(&self) -> usize {
        self.st.lock().len
    }

    /// Sleep until the pipe has data (Ok(true)) or is empty with no writer (Ok(false): end of
    /// input). Non-blocking: Err(WouldBlock) instead of sleeping.
    pub fn wait_readable(&self, nonblock: bool) -> Result<bool, PipeError> {
        self.wait_readable_ex(nonblock, None)
    }

    /// Wake every task sleeping in `wait_readable_ex` (used after setting its extra flag).
    pub fn wake_readers(&self) {
        let waiters = core::mem::take(&mut self.st.lock().rwait);
        wake_all(&waiters);
    }

    /// Like `wait_readable`, but also returns Ok(true) when `extra` is set (the tty uses it for
    /// end of input). The caller checks the flag itself.
    pub fn wait_readable_ex(
        &self,
        nonblock: bool,
        extra: Option<&core::sync::atomic::AtomicBool>,
    ) -> Result<bool, PipeError> {
        loop {
            let mut g = self.st.lock();
            if g.len > 0 {
                return Ok(true);
            }
            if extra.map_or(false, |f| f.load(Ordering::Acquire)) {
                return Ok(true);
            }
            if g.writers == 0 {
                return Ok(false);
            }
            if nonblock {
                return Err(PipeError::WouldBlock);
            }
            let me = scheduler::current_pid();
            if !g.rwait.contains(&me) {
                g.rwait.push(me);
            }
            let (lock, flags) = g.unlock_keep_irq_off();
            scheduler::park(deadline());
            drop(lock.relock_with(flags));
        }
    }

    /// Sleep until there is room (Ok(free bytes)). Err(Broken) when no reader is left.
    /// Non-blocking: Err(WouldBlock) instead of sleeping.
    pub fn wait_writable(&self, nonblock: bool) -> Result<usize, PipeError> {
        loop {
            let mut g = self.st.lock();
            if g.readers == 0 {
                return Err(PipeError::Broken);
            }
            let room = g.buf.len() - g.len;
            if room > 0 {
                return Ok(room);
            }
            if nonblock {
                return Err(PipeError::WouldBlock);
            }
            let me = scheduler::current_pid();
            if !g.wwait.contains(&me) {
                g.wwait.push(me);
            }
            let (lock, flags) = g.unlock_keep_irq_off();
            scheduler::park(deadline());
            drop(lock.relock_with(flags));
        }
    }

    /// Take up to `out.len()` buffered bytes without sleeping. 0 when the pipe is empty.
    pub fn try_read(&self, out: &mut [u8]) -> usize {
        let mut g = self.st.lock();
        let n = out.len().min(g.len);
        if n == 0 {
            return 0;
        }
        let cap = g.buf.len();
        for i in 0..n {
            out[i] = g.buf[(g.head + i) % cap];
        }
        g.head = (g.head + n) % cap;
        g.len -= n;
        let waiters = core::mem::take(&mut g.wwait);
        drop(g);
        wake_all(&waiters);
        n
    }

    /// Store as much of `data` as fits without sleeping. Err(Broken) when no reader is left;
    /// Ok(0) when the pipe is full.
    pub fn try_write(&self, data: &[u8]) -> Result<usize, PipeError> {
        let mut g = self.st.lock();
        if g.readers == 0 {
            return Err(PipeError::Broken);
        }
        let cap = g.buf.len();
        let n = (cap - g.len).min(data.len());
        for i in 0..n {
            let at = (g.head + g.len + i) % cap;
            g.buf[at] = data[i];
        }
        g.len += n;
        let waiters = if n > 0 { core::mem::take(&mut g.rwait) } else { Vec::new() };
        drop(g);
        wake_all(&waiters);
        Ok(n)
    }

    /// Read up to `out.len()` bytes, sleeping while the pipe is empty. Ok(0) is end of input.
    /// For kernel callers: it holds no buffer of its own, but the caller's `out` must not need
    /// a destructor if the task can be killed while it sleeps.
    pub fn read(&self, out: &mut [u8], nonblock: bool) -> Result<usize, PipeError> {
        if out.is_empty() {
            return Ok(0);
        }
        loop {
            if !self.wait_readable(nonblock)? {
                return Ok(0);
            }
            let n = self.try_read(out);
            if n > 0 {
                return Ok(n);
            }
        }
    }

    /// Write all of `data`, sleeping while the pipe is full. Returns the bytes written (fewer
    /// than asked only when the last reader went away or, non-blocking, the pipe filled up).
    /// An error only when nothing was written.
    pub fn write(&self, data: &[u8], nonblock: bool) -> Result<usize, PipeError> {
        let mut done = 0;
        while done < data.len() {
            let step = match self.wait_writable(nonblock) {
                Ok(_) => self.try_write(&data[done..]),
                Err(e) => Err(e),
            };
            match step {
                Ok(n) => done += n,
                Err(e) => return if done > 0 { Ok(done) } else { Err(e) },
            }
        }
        Ok(done)
    }

    /// One end has no more descriptors. Wakes everybody who waits for the other side.
    pub fn close_end(&self, writer: bool) {
        let waiters = {
            let mut g = self.st.lock();
            if writer {
                g.writers = g.writers.saturating_sub(1);
            } else {
                g.readers = g.readers.saturating_sub(1);
            }
            let mut w = core::mem::take(&mut g.rwait);
            w.append(&mut g.wwait);
            w
        };
        wake_all(&waiters);
    }
}

impl Drop for Pipe {
    fn drop(&mut self) {
        LIVE.fetch_sub(1, Ordering::Relaxed);
    }
}

fn deadline() -> u64 {
    crate::arch::x86_64::idt::timer_ticks() + PARK_TICKS
}

fn wake_all(pids: &[u32]) {
    for &p in pids {
        scheduler::wake(p);
    }
}
