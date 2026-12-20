# sysmon

`sysmon` shows CPU load, memory, processes, network and disk traffic. It comes in two versions
from one package: a full-screen text version and a desktop application (System Monitor).
Both read the same `/proc` files once per second. Missing measurements are shown as
`n/a`; zero means a measured zero.

## Text version

```
sysmon            full-screen monitor
sysmon --once     print one report on the console (needs no screen) and exit
```

The screen shows a CPU load graph (last 60 s), memory, network rx/tx rates, disk read/write
rates, uptime, and a process table.

| Key | Action |
| --- | --- |
| Up, Down, PgUp, PgDn | select a process |
| `c`, `m`, `p` | sort by CPU, memory, PID |
| `k` | kill the selected process (asks, `y` confirms) |
| `q`, Esc | quit |

## Desktop version

Open System Monitor from the launcher or run `sysmon` from the desktop terminal. Tabs:
Processes (sort buttons, "End process" with a confirmation), Performance (CPU and memory graphs),
Network (rx/tx graphs and totals), Disks (read/write graphs and per-disk counters).

## Where the numbers come from

| File | Content |
| --- | --- |
| `/proc/stat` | Busy and idle counters, uptime ticks and rate, process count, and `scheduler_ticks` summed across CPUs |
| `/proc/processes` | pid, state, priority, threads, CPU ticks, memory (KiB), name |
| `/proc/meminfo` | physical memory and kernel heap |
| `/proc/net/dev` | bytes and packets of the active network interface, link state |
| `/proc/diskstats` | per disk: read and write operations and 512-byte sectors, size |
| `/proc/cpuinfo`, `/proc/interrupts` | CPU model and frequency, interrupt counters |

CPU load is the share of timer ticks spent outside the boot/idle task (kernel task 0).
Per-process CPU divides the change in task ticks by the change in all-CPU scheduler ticks.
It is a share of the whole machine: one saturated core out of two is about 50%. Rates divide
counter changes by monotonic elapsed time. Every task counts as one thread.
Memory per process is what the kernel charged to the task. Disk counters count requests that
pass through the kernel block layer (`drivers::read` and `drivers::write`). Drivers that run in
ring 3 are not counted.

## Kill

`k` and the End process button use system call 300, `proc_signal(pid, 9)`. It works like the
shell's `kill` but only for ring-3 processes: kernel threads and pid 0 and 1 are refused. The
caller needs the Framebuf capability. See [syscall ABI](syscall-abi.md).
