// SPDX-License-Identifier: AGPL-3.0-only
//! Data model shared by the TUI and the GUI: parsers for the /proc files and a `Monitor` that
//! keeps the previous sample, computes rates and keeps a history for the graphs.
//! Every number comes from /proc; nothing is invented.

use alloc::string::String;
use alloc::vec::Vec;

/// Samples kept for the graphs (one per second).
pub const HISTORY: usize = 60;
#[derive(Clone, Default)]
pub struct Proc {
    pub pid: u32,
    pub state: String,
    pub prio: String,
    pub threads: u32,
    pub cpu_ticks: u64,
    pub mem_kb: u64,
    pub name: String,
    /// Share of all observed scheduler ticks since the previous sample, in tenths of a percent.
    pub cpu_pm: Option<u32>,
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
    pub read_bps: Option<u64>,
    pub write_bps: Option<u64>,
}

#[derive(Clone, Default)]
pub struct Net {
    pub iface: String,
    pub link_up: bool,
    pub rx_bytes: u64,
    pub rx_packets: u64,
    pub tx_bytes: u64,
    pub tx_packets: u64,
    pub rx_bps: Option<u64>,
    pub tx_bps: Option<u64>,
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
    busy_idle: Option<(u64, u64)>,
    scheduler_ticks: Option<u64>,
}

#[derive(Default)]
pub struct Monitor {
    pub cpu_model: String,
    pub cpu_mhz: Option<u64>,
    /// Allocated and total physical memory (KiB).
    pub mem_kb: Option<(u64, u64)>,
    /// Used and total kernel heap (KiB).
    pub heap_kb: Option<(u64, u64)>,
    pub uptime_s: Option<u64>,
    /// Whole-CPU load in tenths of a percent.
    pub cpu_pm: Option<u32>,
    pub procs: Vec<Proc>,
    pub procs_available: bool,
    pub net: Option<Net>,
    pub net_available: bool,
    pub disks: Vec<Disk>,
    pub disks_available: bool,
    pub cpu_hist: Vec<u32>,
    pub mem_hist: Vec<u32>,
    pub rx_hist: Vec<u64>,
    pub tx_hist: Vec<u64>,
    pub disk_r_hist: Vec<u64>,
    pub disk_w_hist: Vec<u64>,
    /// Number of samples taken.
    pub samples: u64,
    prev: Option<Raw>,
}

fn push_hist<T>(h: &mut Vec<T>, v: T) {
    if h.len() >= HISTORY {
        h.remove(0);
    }
    h.push(v);
}

fn num(s: Option<&str>) -> Option<u64> {
    s?.parse().ok()
}

fn ratio(part: u64, total: u64) -> Option<u32> {
    (total > 0 && part <= total).then(|| (u128::from(part) * 1000 / u128::from(total)) as u32)
}

fn rate(old: u64, new: u64, units: u64, elapsed_ms: u64) -> Option<u64> {
    if elapsed_ms == 0 { return None; }
    let delta = u128::from(new.checked_sub(old)?);
    u64::try_from(delta * u128::from(units) * 1000 / u128::from(elapsed_ms)).ok()
}

fn process(line: &str) -> Option<Proc> {
    let mut f = line.splitn(7, ' ');
    Some(Proc {
        pid: f.next()?.parse().ok()?,
        state: String::from(f.next()?),
        prio: String::from(f.next()?),
        threads: f.next()?.parse().ok()?,
        cpu_ticks: num(f.next())?,
        mem_kb: num(f.next())?,
        name: String::from(f.next()?.trim()),
        cpu_pm: None,
    })
}

fn interface(line: &str) -> Option<Net> {
    let (name, rest) = line.split_once(':')?;
    let mut p = rest.split_whitespace();
    Some(Net {
        iface: String::from(name.trim()),
        rx_bytes: num(p.next())?,
        rx_packets: num(p.next())?,
        tx_bytes: num(p.next())?,
        tx_packets: num(p.next())?,
        link_up: match p.next()? { "up" => true, "down" => false, _ => return None },
        rx_bps: None,
        tx_bps: None,
    })
}

fn disk(line: &str) -> Option<Disk> {
    let mut p = line.split_whitespace();
    Some(Disk {
        name: String::from(p.next()?),
        reads: num(p.next())?,
        sectors_read: num(p.next())?,
        writes: num(p.next())?,
        sectors_written: num(p.next())?,
        size_mb: num(p.next())?,
        read_bps: None,
        write_bps: None,
    })
}

impl Monitor {
    pub fn new() -> Monitor {
        Monitor::default()
    }

    /// Read /proc and update rates and histories. Skip samples less than 200 ms apart.
    pub fn update(&mut self, now_ms: u64, read: &mut dyn FnMut(&str) -> Option<Vec<u8>>) {
        let dt_ms = self.prev.as_ref().map_or(0, |p| now_ms.saturating_sub(p.ms));
        if self.prev.is_some() && dt_ms < 200 {
            return;
        }
        let mut raw = Raw { ms: now_ms, ..Raw::default() };
        let mut text = |p: &str| read(p).and_then(|b| String::from_utf8(b).ok());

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
        let mut ticks = None;
        let mut hz = None;
        if let Some(t) = text("/proc/stat") {
            for l in t.lines() {
                let mut p = l.split_whitespace();
                match p.next() {
                    Some("cpu") => {
                        raw.busy_idle = num(p.next()).zip(num(p.next()));
                    }
                    Some("ticks") => ticks = num(p.next()),
                    Some("hz") => hz = num(p.next()).filter(|&hz| hz > 0),
                    Some("scheduler_ticks") => raw.scheduler_ticks = num(p.next()),
                    _ => {}
                }
            }
        }
        self.uptime_s = ticks.zip(hz).map(|(ticks, hz)| ticks / hz);
        let (mut mem_total, mut mem_used, mut heap_total, mut heap_used) = (None, None, None, None);
        if let Some(t) = text("/proc/meminfo") {
            for l in t.lines() {
                let mut p = l.split_whitespace();
                let k = p.next().unwrap_or("");
                let v = num(p.next());
                match k {
                    "MemTotal:" => mem_total = v,
                    "MemUsed:" => mem_used = v,
                    "HeapTotal:" => heap_total = v,
                    "HeapUsed:" => heap_used = v,
                    _ => {}
                }
            }
        }

        self.mem_kb = mem_used.zip(mem_total);
        self.heap_kb = heap_used.zip(heap_total);
        let prev = self.prev.as_ref();
        let dticks = raw.scheduler_ticks
            .zip(prev.and_then(|p| p.scheduler_ticks))
            .and_then(|(now, old)| now.checked_sub(old));
        self.cpu_pm = raw.busy_idle.zip(prev.and_then(|p| p.busy_idle))
            .and_then(|((b, i), (old_b, old_i))| {
                let db = b.checked_sub(old_b)?;
                let di = i.checked_sub(old_i)?;
                ratio(db, db.checked_add(di)?)
            });

        // Processes.
        let processes = text("/proc/processes").and_then(|t| {
            let mut rows = t.lines();
            if rows.next()? != "PID STATE PRIO THREADS CPU_TICKS MEM_KB NAME" { return None; }
            rows.map(process).collect::<Option<Vec<_>>>()
        });
        self.procs_available = processes.is_some();
        let mut procs = processes.unwrap_or_default();
        for p in &mut procs {
            p.cpu_pm = dticks.and_then(|total| {
                let old = self.procs.iter().find(|old| old.pid == p.pid)?;
                ratio(p.cpu_ticks.checked_sub(old.cpu_ticks)?, total)
            });
        }
        self.procs = procs;

        // Network.
        let network = text("/proc/net/dev").and_then(|t| {
            let mut rows = t.lines();
            if !rows.next()?.starts_with("# iface:") { return None; }
            match rows.next() {
                Some(line) => interface(line).map(Some),
                None => Some(None),
            }
        });
        self.net_available = network.is_some();
        let mut net = network.flatten();
        if let (Some(n), Some(old)) = (&mut net, &self.net) {
            if n.iface == old.iface {
                n.rx_bps = rate(old.rx_bytes, n.rx_bytes, 1, dt_ms);
                n.tx_bps = rate(old.tx_bytes, n.tx_bytes, 1, dt_ms);
            } else {
                self.rx_hist.clear();
                self.tx_hist.clear();
            }
        }
        self.net = net;

        // Disks.
        let disks = text("/proc/diskstats").and_then(|t| {
            let mut rows = t.lines();
            if !rows.next()?.starts_with("# name") { return None; }
            rows.map(disk).collect::<Option<Vec<_>>>()
        });
        self.disks_available = disks.is_some();
        let mut disks = disks.unwrap_or_default();
        for d in &mut disks {
            if let Some(old) = self.disks.iter().find(|old| old.name == d.name) {
                d.read_bps = rate(old.sectors_read, d.sectors_read, 512, dt_ms);
                d.write_bps = rate(old.sectors_written, d.sectors_written, 512, dt_ms);
            }
        }
        self.disks = disks;

        if let Some(pm) = self.cpu_pm { push_hist(&mut self.cpu_hist, pm); }
        if let Some(pm) = self.mem_pct_pm() { push_hist(&mut self.mem_hist, pm); }
        if let Some(n) = &self.net {
            if let Some(rx) = n.rx_bps { push_hist(&mut self.rx_hist, rx); }
            if let Some(tx) = n.tx_bps { push_hist(&mut self.tx_hist, tx); }
        }
        let (r, w) = self.disk_rates();
        if let Some(r) = r { push_hist(&mut self.disk_r_hist, r); }
        if let Some(w) = w { push_hist(&mut self.disk_w_hist, w); }
        self.prev = Some(raw);
        self.samples += 1;
    }

    /// Memory use in tenths of a percent.
    pub fn mem_pct_pm(&self) -> Option<u32> {
        let (used, total) = self.mem_kb?;
        ratio(used, total)
    }

    /// Sum current disk rates only when every listed disk has a current sample.
    pub fn disk_rates(&self) -> (Option<u64>, Option<u64>) {
        if !self.disks_available || self.disks.is_empty() { return (None, None); }
        (
            self.disks.iter().try_fold(0u64, |sum, d| sum.checked_add(d.read_bps?)),
            self.disks.iter().try_fold(0u64, |sum, d| sum.checked_add(d.write_bps?)),
        )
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

/// Uptime as "1d 02:03:04" / "02:03:04", or "n/a".
pub fn fmt_uptime(s: Option<u64>) -> String {
    use alloc::format;
    let Some(s) = s else { return String::from("n/a") };
    let (d, h, m, sec) = (s / 86400, s / 3600 % 24, s / 60 % 60, s % 60);
    if d > 0 { format!("{}d {:02}:{:02}:{:02}", d, h, m, sec) } else { format!("{:02}:{:02}:{:02}", h, m, sec) }
}

/// Format an optional measurement in tenths of a percent.
pub fn fmt_pct(pm: Option<u32>) -> String {
    pm.map_or_else(|| String::from("n/a"), |p| alloc::format!("{}.{}%", p / 10, p % 10))
}

/// Format a sampled byte rate, or "n/a" when there is no comparable sample.
pub fn fmt_rate(bps: Option<u64>) -> String {
    bps.map_or_else(|| String::from("n/a"), |b| alloc::format!("{}/s", fmt_bytes(b)))
}

/// Format a used/total pair in the requested units, or "n/a".
pub fn fmt_usage(pair: Option<(u64, u64)>, unit_kib: u64, unit: &str) -> String {
    pair.map_or_else(|| String::from("n/a"), |(used, total)| {
        alloc::format!("{}/{} {}", used / unit_kib, total / unit_kib, unit)
    })
}

/// Format the calibrated TSC reference speed, not the current CPU core clock.
pub fn fmt_tsc(mhz: Option<u64>) -> String {
    mhz.map_or_else(|| String::from("TSC unavailable"), |m| alloc::format!("TSC {} MHz", m))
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

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    fn sample(m: &mut Monitor, now_ms: u64, ticks: u64, scheduler: u64, pid_ticks: u64, rx: u64, disk_sectors: u64) {
        m.update(now_ms, &mut |path| {
            let s = match path {
                "/proc/stat" => format!("cpu {} {}\nticks {ticks}\nhz 100\nscheduler_ticks {scheduler}\n", ticks / 2, ticks / 2),
                "/proc/processes" => format!("PID STATE PRIO THREADS CPU_TICKS MEM_KB NAME\n5 ready norm 1 {pid_ticks} 42 name with spaces\n"),
                "/proc/net/dev" => format!("# iface: rx_bytes rx_packets tx_bytes tx_packets link\neth0: {rx} 1 0 0 up\n"),
                "/proc/diskstats" => format!("# name reads sectors_read writes sectors_written size_mb\nsda 2 {disk_sectors} 0 0 32\n"),
                _ => return None,
            };
            Some(s.into_bytes())
        });
    }

    #[test]
    fn first_sample_has_no_rates_and_second_uses_monotonic_time_and_scheduler_units() {
        let mut m = Monitor::new();
        sample(&mut m, 30_000, 3000, 60_000, 2_000, 100, 8);
        assert_eq!(m.procs[0].cpu_pm, None);
        assert_eq!(m.net.as_ref().unwrap().rx_bps, None);
        assert!(m.cpu_hist.is_empty());
        sample(&mut m, 31_000, 3100, 62_000, 2_500, 300, 10);
        assert_eq!(m.cpu_pm, Some(500));
        assert_eq!(m.procs[0].cpu_pm, Some(250));
        assert_eq!(m.procs[0].mem_kb, 42);
        assert_eq!(m.procs[0].name, "name with spaces");
        assert_eq!(m.net.as_ref().unwrap().rx_bps, Some(200));
        assert_eq!(m.disk_rates(), (Some(1024), Some(0)));
        assert_eq!(m.uptime_s, Some(31));
    }

    #[test]
    fn resets_are_unknown_and_short_sample_keeps_matching_baselines() {
        let mut m = Monitor::new();
        sample(&mut m, 1000, 100, 1000, 500, 500, 20);
        sample(&mut m, 1100, 110, 1100, 550, 550, 20);
        sample(&mut m, 2000, 200, 2000, 600, 400, 10);
        assert_eq!(m.procs[0].cpu_pm, Some(100));
        assert_eq!(m.net.as_ref().unwrap().rx_bps, None);
        assert_eq!(m.disks[0].read_bps, None);
    }

    #[test]
    fn absent_or_malformed_proc_files_are_not_zero_readings() {
        let mut m = Monitor::new();
        sample(&mut m, 3000, 300, 3000, 100, 20, 2);
        m.update(4000, &mut |path| {
            (path == "/proc/processes").then(|| b"PID STATE PRIO THREADS CPU_TICKS MEM_KB NAME\nnope\n".to_vec())
        });
        assert!(m.procs.is_empty());
        assert!(!m.procs_available);
        assert!(!m.net_available);
        assert!(!m.disks_available);
        assert_eq!(m.cpu_pm, None);
        assert_eq!(m.uptime_s, None);
        assert_eq!(m.mem_pct_pm(), None);
        assert_eq!(fmt_pct(m.cpu_pm), "n/a");
    }
}
