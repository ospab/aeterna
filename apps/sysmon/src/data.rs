// SPDX-License-Identifier: AGPL-3.0-only
//! Data model shared by the TUI and the GUI: parsers for the /proc files and a `Monitor` that
//! keeps the previous sample, computes rates and keeps a history for the graphs.
//! Every number comes from /proc; nothing is invented.

use alloc::string::String;
use alloc::vec::Vec;

/// Samples kept for the graphs (one per second).
pub const HISTORY: usize = 60;
/// Kernel timer rate in ticks per second (see `hz` in /proc/stat).
const DEFAULT_HZ: u64 = 100;

#[derive(Clone, Default)]
pub struct Proc {
    pub pid: u32,
    pub state: String,
    pub prio: String,
    pub threads: u32,
    pub cpu_ticks: u64,
    pub mem_kb: u64,
    pub name: String,
    /// CPU use since the previous sample, in tenths of a percent.
    pub cpu_pm: u32,
}

#[derive(Clone, Default)]
pub struct Disk {
    pub name: String,
    pub reads: u64,
    pub sectors_read: u64,
    pub writes: u64,
    pub sectors_written: u64,
    pub size_mb: u64,
    /// Bytes per second since the previous sample.
    pub read_bps: u64,
    pub write_bps: u64,
}

#[derive(Clone, Default)]
pub struct Net {
    pub iface: String,
    pub link_up: bool,
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub rx_bps: u64,
    pub tx_bps: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Sort {
    Cpu,
    Mem,
    Pid,
}

#[derive(Clone, Default)]
struct Raw {
    ms: u64,
    busy: u64,
    idle: u64,
    ticks: u64,
    net_rx: u64,
    net_tx: u64,
    disk_r: u64,
    disk_w: u64,
}

#[derive(Default)]
pub struct Monitor {
    pub cpu_model: String,
    pub cpu_mhz: u64,
    pub mem_total_kb: u64,
    pub mem_used_kb: u64,
    pub heap_used_kb: u64,
    pub heap_total_kb: u64,
    pub uptime_s: u64,
    /// Whole-CPU load in tenths of a percent.
    pub cpu_pm: u32,
    pub procs: Vec<Proc>,
    pub net: Option<Net>,
    pub disks: Vec<Disk>,
    pub cpu_hist: Vec<u32>,
    pub mem_hist: Vec<u32>,
    pub rx_hist: Vec<u64>,
    pub tx_hist: Vec<u64>,
    pub disk_r_hist: Vec<u64>,
    pub disk_w_hist: Vec<u64>,
    /// Number of samples taken.
    pub samples: u64,
    prev: Option<Raw>,
    prev_pid_ticks: Vec<(u32, u64)>,
    prev_disk: Vec<(String, u64, u64)>,
}

fn push_hist<T>(h: &mut Vec<T>, v: T) {
    if h.len() >= HISTORY {
        h.remove(0);
    }
    h.push(v);
}

fn num(s: Option<&str>) -> u64 {
    s.and_then(|v| v.parse().ok()).unwrap_or(0)
}

impl Monitor {
    pub fn new() -> Monitor {
        Monitor::default()
    }

    /// Read all /proc files through `read` and update rates and histories. `now_ms` is a
    /// monotonic clock. Calling it again within 200 ms of the last sample only re-reads
    /// the instantaneous values.
    pub fn update(&mut self, now_ms: u64, read: &mut dyn FnMut(&str) -> Option<Vec<u8>>) {
        let mut raw = Raw { ms: now_ms, ..Raw::default() };
        let mut text = |p: &str| read(p).map(|b| String::from_utf8_lossy(&b).into_owned());

        if self.cpu_model.is_empty() {
            if let Some(t) = text("/proc/cpuinfo") {
                for l in t.lines() {
                    if let Some((k, v)) = l.split_once(':') {
                        match k.trim() {
                            "model name" => self.cpu_model = String::from(v.trim()),
                            "cpu MHz" => self.cpu_mhz = num(v.split_whitespace().next()),
                            _ => {}
                        }
                    }
                }
            }
        }
        let mut hz = DEFAULT_HZ;
        if let Some(t) = text("/proc/stat") {
            for l in t.lines() {
                let mut p = l.split_whitespace();
                match p.next() {
                    Some("cpu") => {
                        raw.busy = num(p.next());
                        raw.idle = num(p.next());
                    }
                    Some("ticks") => raw.ticks = num(p.next()),
                    Some("hz") => hz = num(p.next()).max(1),
                    _ => {}
                }
            }
        }
        self.uptime_s = raw.ticks / hz;
        if let Some(t) = text("/proc/meminfo") {
            for l in t.lines() {
                let mut p = l.split_whitespace();
                let k = p.next().unwrap_or("");
                let v = num(p.next());
                match k {
                    "MemTotal:" => self.mem_total_kb = v,
                    "MemUsed:" => self.mem_used_kb = v,
                    "HeapTotal:" => self.heap_total_kb = v,
                    "HeapUsed:" => self.heap_used_kb = v,
                    _ => {}
                }
            }
        }

        let dticks = self.prev.as_ref().map_or(0, |p| raw.ticks.saturating_sub(p.ticks));
        let dt_ms = self.prev.as_ref().map_or(0, |p| now_ms.saturating_sub(p.ms));

        // Processes.
        let old_ticks = core::mem::take(&mut self.prev_pid_ticks);
        self.procs.clear();
        if let Some(t) = text("/proc/processes") {
            for l in t.lines().skip(1) {
                let f: Vec<&str> = l.splitn(7, ' ').collect();
                if f.len() < 7 {
                    continue;
                }
                let mut p = Proc {
                    pid: num(Some(f[0])) as u32,
                    state: String::from(f[1]),
                    prio: String::from(f[2]),
                    threads: num(Some(f[3])) as u32,
                    cpu_ticks: num(Some(f[4])),
                    mem_kb: num(Some(f[5])),
                    name: String::from(f[6].trim()),
                    cpu_pm: 0,
                };
                if dticks > 0 {
                    if let Some(&(_, o)) = old_ticks.iter().find(|(pid, _)| *pid == p.pid) {
                        p.cpu_pm = (p.cpu_ticks.saturating_sub(o) * 1000 / dticks).min(1000) as u32;
                    }
                }
                self.prev_pid_ticks.push((p.pid, p.cpu_ticks));
                self.procs.push(p);
            }
        }

        // Network.
        self.net = None;
        if let Some(t) = text("/proc/net/dev") {
            for l in t.lines() {
                if l.starts_with('#') {
                    continue;
                }
                if let Some((name, rest)) = l.split_once(':') {
                    let mut p = rest.split_whitespace();
                    let n = Net {
                        iface: String::from(name.trim()),
                        rx_bytes: num(p.next()),
                        rx_packets: num(p.next()),
                        tx_bytes: num(p.next()),
                        tx_packets: num(p.next()),
                        link_up: p.next() == Some("up"),
                        rx_bps: 0,
                        tx_bps: 0,
                    };
                    raw.net_rx = n.rx_bytes;
                    raw.net_tx = n.tx_bytes;
                    self.net = Some(n);
                    break;
                }
            }
        }

        // Disks.
        let old_disk = core::mem::take(&mut self.prev_disk);
        self.disks.clear();
        if let Some(t) = text("/proc/diskstats") {
            for l in t.lines() {
                if l.starts_with('#') {
                    continue;
                }
                let mut p = l.split_whitespace();
                let Some(name) = p.next() else { continue };
                let mut d = Disk { name: String::from(name), ..Disk::default() };
                d.reads = num(p.next());
                d.sectors_read = num(p.next());
                d.writes = num(p.next());
                d.sectors_written = num(p.next());
                d.size_mb = num(p.next());
                if dt_ms > 0 {
                    if let Some((_, r, w)) = old_disk.iter().find(|(n, _, _)| *n == d.name) {
                        d.read_bps = d.sectors_read.saturating_sub(*r) * 512 * 1000 / dt_ms;
                        d.write_bps = d.sectors_written.saturating_sub(*w) * 512 * 1000 / dt_ms;
                    }
                }
                self.prev_disk.push((d.name.clone(), d.sectors_read, d.sectors_written));
                raw.disk_r += d.sectors_read * 512;
                raw.disk_w += d.sectors_written * 512;
                self.disks.push(d);
            }
        }

        // Rates and histories need a previous sample at least 200 ms older.
        if let Some(prev) = &self.prev {
            if dt_ms >= 200 {
                let db = raw.busy.saturating_sub(prev.busy);
                let di = raw.idle.saturating_sub(prev.idle);
                self.cpu_pm = if db + di > 0 { (db * 1000 / (db + di)) as u32 } else { 0 };
                let rx = raw.net_rx.saturating_sub(prev.net_rx) * 1000 / dt_ms;
                let tx = raw.net_tx.saturating_sub(prev.net_tx) * 1000 / dt_ms;
                if let Some(n) = &mut self.net {
                    n.rx_bps = rx;
                    n.tx_bps = tx;
                }
                push_hist(&mut self.cpu_hist, self.cpu_pm);
                let mp = self.mem_pct_pm();
                push_hist(&mut self.mem_hist, mp);
                push_hist(&mut self.rx_hist, rx);
                push_hist(&mut self.tx_hist, tx);
                push_hist(&mut self.disk_r_hist, raw.disk_r.saturating_sub(prev.disk_r) * 1000 / dt_ms);
                push_hist(&mut self.disk_w_hist, raw.disk_w.saturating_sub(prev.disk_w) * 1000 / dt_ms);
            } else {
                return; // keep the older baseline so the next delta is long enough
            }
        }
        self.prev = Some(raw);
        self.samples += 1;
    }

    /// Memory use in tenths of a percent.
    pub fn mem_pct_pm(&self) -> u32 {
        if self.mem_total_kb == 0 { 0 } else { (self.mem_used_kb * 1000 / self.mem_total_kb) as u32 }
    }

    pub fn sort(&mut self, by: Sort) {
        match by {
            Sort::Cpu => self.procs.sort_by(|a, b| b.cpu_pm.cmp(&a.cpu_pm).then(b.cpu_ticks.cmp(&a.cpu_ticks))),
            Sort::Mem => self.procs.sort_by(|a, b| b.mem_kb.cmp(&a.mem_kb)),
            Sort::Pid => self.procs.sort_by(|a, b| a.pid.cmp(&b.pid)),
        }
    }
}

/// Human-readable byte count ("1.5 MiB").
pub fn fmt_bytes(b: u64) -> String {
    use alloc::format;
    if b < 1024 {
        format!("{} B", b)
    } else if b < 1024 * 1024 {
        format!("{}.{} KiB", b / 1024, (b % 1024) * 10 / 1024)
    } else if b < 1024 * 1024 * 1024 {
        format!("{}.{} MiB", b >> 20, ((b & 0xF_FFFF) * 10) >> 20)
    } else {
        format!("{}.{} GiB", b >> 30, ((b & 0x3FFF_FFFF) * 10) >> 30)
    }
}

/// Uptime as "1d 02:03:04" / "02:03:04".
pub fn fmt_uptime(s: u64) -> String {
    use alloc::format;
    let (d, h, m, sec) = (s / 86400, s / 3600 % 24, s / 60 % 60, s % 60);
    if d > 0 { format!("{}d {:02}:{:02}:{:02}", d, h, m, sec) } else { format!("{:02}:{:02}:{:02}", h, m, sec) }
}

/// Send `sig` to ring-3 process `pid` (syscall 300, the kernel's `kill` path). 0 = done.
pub fn kill(pid: u32, sig: u32) -> i64 {
    #[cfg(target_arch = "x86_64")]
    {
        let r: i64;
        // SAFETY: plain-value syscall; SYSCALL clobbers rcx and r11.
        unsafe {
            core::arch::asm!("syscall", inlateout("rax") 300i64 => r, in("rdi") pid as u64,
                in("rsi") sig as u64, lateout("rcx") _, lateout("r11") _, options(nostack));
        }
        r
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        let _ = (pid, sig);
        -1
    }
}
