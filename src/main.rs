/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab
AETERNA Microkernel entry point.
Boot sequence: hardware init → memory → scheduler → terminal.
All events logged to kernel ring buffer (klog) and serial.
*/
#![no_std]
#![no_main]

extern crate alloc;

mod terminal;
mod installer;
use ospab_os::version;

use alloc::boxed::Box;
use ospab_os::arch::x86_64::serial;
use ospab_os::arch::x86_64::framebuffer;
use ospab_os::klog;

// ─── C stdlib stubs (LLVM may emit these via optimisation) ───────────────────
// Only needed when building without the DOOM C library (which normally provides them).
// When doom/libdoom.a is linked, its ospab_libc.c supplies these; this fallback
// prevents link errors on clean/no-doom builds.
#[cfg(not(doom_supported))]
#[no_mangle]
pub unsafe extern "C" fn strlen(s: *const u8) -> usize {
    let mut n = 0;
    while *s.add(n) != 0 { n += 1; }
    n
}

// Boot log types and macros (macro_rules! must precede their use); the
// output format is described with boot_line() at the end of this file.

#[derive(Clone, Copy, PartialEq, Eq)]
enum Status { Ok, Warn, Fail, Absent, Info }

/// Fixed-size line buffer for `format_args!` without the heap. Overflow is truncated.
struct LineBuf { buf: [u8; 160], len: usize }

impl LineBuf {
    const fn new() -> Self { LineBuf { buf: [0; 160], len: 0 } }
    fn as_str(&self) -> &str {
        match core::str::from_utf8(&self.buf[..self.len]) {
            Ok(s) => s,
            // A multi-byte character was cut at the end: drop the partial tail.
            Err(e) => core::str::from_utf8(&self.buf[..e.valid_up_to()]).unwrap_or(""),
        }
    }
}

impl core::fmt::Write for LineBuf {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let n = s.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

/// `boot_log!(Status::Ok, "Subject", "fmt", args..)`
macro_rules! boot_log {
    ($st:expr, $subject:expr) => { boot_line($st, $subject, "") };
    ($st:expr, $subject:expr, $($arg:tt)+) => {{
        let mut l = LineBuf::new();
        let _ = core::fmt::Write::write_fmt(&mut l, format_args!($($arg)+));
        boot_line($st, $subject, l.as_str())
    }};
}

/// Kernel parameter `debug=1`: detail lines (`serial_line!`) also go to the screen.
static DEBUG: core::sync::atomic::AtomicBool = core::sync::atomic::AtomicBool::new(false);

/// A `[TAG] message` detail line on serial (and on screen with `debug=1`).
macro_rules! serial_line {
    ($($arg:tt)+) => {{
        let mut l = LineBuf::new();
        let _ = core::fmt::Write::write_fmt(&mut l, format_args!($($arg)+));
        serial::write_str(l.as_str());
        serial::write_str("\r\n");
        if DEBUG.load(core::sync::atomic::Ordering::Relaxed) && framebuffer::is_initialized() {
            framebuffer::draw_string(l.as_str(), COLOR_DIM, COLOR_BG);
            framebuffer::draw_char('\n', COLOR_WHITE, COLOR_BG);
        }
    }};
}

/// Kernel entry. Limine jumps here with every register zeroed; the ospab loaders
/// pass BootInfo / magic / HHDM in RDI / RSI / RDX (arch/x86_64/boot/ospab_proto.rs).
#[no_mangle]
pub extern "C" fn _start(boot_arg0: u64, boot_arg1: u64, boot_arg2: u64) -> ! {
    // SAFETY: first thing on the boot CPU, before anything reads boot data.
    unsafe { ospab_os::arch::x86_64::boot::early_init(boot_arg0, boot_arg1, boot_arg2) };

    // ══════════════════════════════════════════════
    // Phase 0: CPU and platform (arch/x86_64/init.rs)
    // ══════════════════════════════════════════════
    ospab_os::arch::x86_64::init();
    boot_banner();
    klog::boot("æterna (ÆTERNA) started");
    if ospab_os::arch::x86_64::boot::cmdline_get("debug") == "1" {
        DEBUG.store(true, core::sync::atomic::Ordering::Relaxed);
        serial_line!("[DEBUG] verbose boot log on screen and serial, cmdline: {}",
            ospab_os::arch::x86_64::boot::kernel_cmdline());
    }
    let boot_mode = ospab_os::arch::x86_64::boot::cmdline_get("mode");
    if boot_mode == "installer" {
        ospab_os::fs::disk_sync::set_read_only(true);
        boot_log!(Status::Info, "Persistence", "disabled in installer mode");
    } else if ospab_os::arch::x86_64::boot::cmdline_get("persist") == "ro" {
        ospab_os::fs::disk_sync::set_read_only(true);
        boot_log!(Status::Info, "Persistence", "read-only (persist=ro): nothing is written to disk");
    }

    let mhz = ospab_os::arch::x86_64::tsc::mhz();
    let apic = if ospab_os::arch::x86_64::apic::is_present() { ", APIC timer" } else { "" };
    if mhz > 0 {
        let pit = if ospab_os::arch::x86_64::idt::PIT_ALIVE.load(core::sync::atomic::Ordering::Relaxed) { "PIT 100 Hz" } else { "no PIT (ticks from APIC)" };
        boot_log!(Status::Ok, "CPU", "GDT/TSS, IDT, PIC, {}, TSC {} MHz{}", pit, mhz, apic);
    } else {
        boot_log!(Status::Warn, "CPU", "TSC not calibrated, timing falls back to the 100 Hz PIT");
    }

    // ══════════════════════════════════════════════
    // Phase 1: Boot loader hand-off
    // ══════════════════════════════════════════════
    let boot = &ospab_os::arch::x86_64::boot::loader_name;
    if ospab_os::arch::x86_64::boot::base_revision_supported() {
        boot_log!(Status::Ok, "Boot loader", "{}", boot());
    } else {
        boot_log!(Status::Warn, "Boot loader", "{}: base revision not supported", boot());
    }
    {
        let phys = ospab_os::arch::x86_64::boot::kernel_phys_base();
        let virt = ospab_os::arch::x86_64::boot::kernel_virt_base();
        serial_line!("[BOOT] Kernel at phys {:#x}, virt {:#x}", phys, virt);
    }
    match framebuffer::info() {
        Some(fb) => boot_log!(Status::Ok, "Display", "{}x{}, {} bpp boot framebuffer", fb.width, fb.height, fb.bpp),
        None     => boot_log!(Status::Warn, "Display", "no framebuffer: output on serial only"),
    }

    // ══════════════════════════════════════════════
    // Phase 2: Memory
    // ══════════════════════════════════════════════
    if ospab_os::arch::x86_64::boot::memory_map().is_none() {
        boot_log!(Status::Fail, "Memory map", "boot loader provided none");
    }

    boot_step("Physical memory");
    ospab_os::mm::physical::init();
    let stats = ospab_os::mm::physical::stats();
    boot_step("Kernel heap");
    ospab_os::mm::heap::init();
    let pmm_ok = ospab_os::mm::physical::self_test();
    boot_log!(if pmm_ok { Status::Ok } else { Status::Fail }, "Physical memory",
        "{} MiB usable, {} regions{}", stats.usable_bytes >> 20, stats.region_count,
        if pmm_ok { "" } else { ", SELF-TEST FAILED" });

    if ospab_os::mm::heap::is_initialized() {
        framebuffer::shadow_enable();
        boot_log!(Status::Ok, "Kernel heap", "{} MiB", ospab_os::mm::heap::heap_size() >> 20);
        klog::memory("Heap allocator initialized");
    } else {
        boot_log!(Status::Fail, "Kernel heap", "allocation failed");
        klog::fault("Heap init failed");
    }

    boot_step("Virtual memory");
    ospab_os::mm::r#virtual::init();
    ospab_os::mm::numa::init();
    boot_log!(Status::Ok, "Virtual memory", "4-level paging, {} memory domains",
        ospab_os::mm::numa::get_med_info().len());

    // ACPI tables (FADT, \_S5, reset register): needed for power-off and reboot
    boot_step("ACPI");
    if ospab_os::acpi::init() {
        boot_log!(Status::Ok, "ACPI", "power-off and reset available");
    } else {
        boot_log!(Status::Warn, "ACPI", "tables not found: shutdown and reboot may not work");
    }

    // ══════════════════════════════════════════════
    // Phase 2.8: PCI bus enumeration
    // ══════════════════════════════════════════════
    boot_step("PCI");
    let pci_count = ospab_os::pci::enumerate();
    ospab_os::pci::print_devices();
    if pci_count > 0 {
        boot_log!(Status::Ok, "PCI", "{} devices", pci_count);
    } else {
        boot_log!(Status::Warn, "PCI", "no devices found");
    }

    // Interrupt routing: I/O APIC (MADT) instead of the 8259 PIC; MSI/MSI-X for drivers.
    boot_step("Interrupts");
    ospab_os::arch::x86_64::irq::init();
    if ospab_os::arch::x86_64::irq::ioapic_active() {
        boot_log!(Status::Ok, "Interrupts", "I/O APIC, MSI/MSI-X, LAPIC timer tick");
    } else {
        boot_log!(Status::Warn, "Interrupts", "8259 PIC (no MADT or I/O APIC)");
    }

    // ══════════════════════════════════════════════
    // Phase 3: Kernel services
    // ══════════════════════════════════════════════
    boot_step("Scheduler");
    ospab_os::core::scheduler::init();
    ospab_os::core::syscall::init_syscall_msr();
    let (smep, smap) = ospab_os::mm::usercopy::init();
    let nx = ospab_os::mm::r#virtual::enable_nx();
    boot_log!(Status::Ok, "Scheduler", "preemptive, ring 3 via SYSCALL/SYSRET");
    let on = |b: bool| if b { "on" } else { "off" };
    boot_log!(if nx { Status::Ok } else { Status::Warn }, "Memory protection",
        "NX {}, SMEP {}, SMAP {}", on(nx), on(smep), on(smap));

    // Application processors (smp=off / nosmp keeps one CPU)
    boot_step("CPUs");
    {
        use ospab_os::arch::x86_64::smp;
        let online = smp::init();
        let listed = smp::listed();
        if smp::disabled_by_cmdline() {
            boot_log!(Status::Info, "CPUs", "1 online (smp=off)");
        } else if online >= listed.max(1) {
            boot_log!(Status::Ok, "CPUs", "{} online", online);
        } else {
            boot_log!(Status::Warn, "CPUs", "{} of {} online", online, listed);
        }
    }

    // ══════════════════════════════════════════════
    // Phase 3.2: Virtual Filesystem + RamFS + CowFS
    // ══════════════════════════════════════════════
    boot_step("Root filesystem");
    ospab_os::fs::init();

    // Base layer: read-only system files. Upper layer: writable overlay that is persisted.
    let base_ramfs = Box::leak(Box::new(ospab_os::fs::ramfs::RamFs::with_defaults()));
    base_ramfs.is_readonly = true;
    let upper_ramfs = Box::leak(Box::new(ospab_os::fs::ramfs::RamFs::new()));
    ospab_os::fs::set_syncable_fs(upper_ramfs);
    // The writable layer starts in RAM; with an AETERNA partition it switches to AeternaFS v2.
    let upper_switch = Box::leak(Box::new(ospab_os::fs::persist::SwitchFs::new(upper_ramfs)));

    let cow_root = Box::leak(Box::new(ospab_os::fs::cow::CowFs::new(base_ramfs, upper_switch)));
    ospab_os::fs::mount("/", cow_root);
    ospab_os::fs::mount("/proc", ospab_os::fs::procfs::instance());
    boot_log!(Status::Ok, "Root filesystem", "RAM overlay, {} system files, /proc", base_ramfs.node_count());

    // ══════════════════════════════════════════════
    // Phase 3.5: Storage (ATA PIO + AHCI SATA + NVMe + virtio-blk)
    // ══════════════════════════════════════════════
    boot_step("Storage");
    let disk_count = ospab_os::drivers::init();
    if disk_count > 0 {
        boot_log!(Status::Ok, "Storage", "{} disk(s)", disk_count);
        for i in 0..disk_count {
            if let Some(d) = ospab_os::drivers::disk_info(i) {
                boot_log!(Status::Info, "Disk", "{}: {}, {} MiB", i, ospab_os::drivers::model_str(d), d.size_mb);
            }
        }

        // The installer enumerates disks but leaves their contents alone until confirmation.
        // Normal boot may mount, migrate, or format the persistent AeternaFS writable layer.
        if boot_mode != "installer" {
            boot_step("Persistence");
            let report = ospab_os::fs::persist::init(upper_switch, upper_ramfs);
            let status = match report.level {
                ospab_os::fs::persist::Level::Ok => Status::Ok,
                ospab_os::fs::persist::Level::Info => Status::Info,
                ospab_os::fs::persist::Level::Warn => Status::Warn,
            };
            boot_log!(status, "Persistence", "{}", report.text);
            if ospab_os::fs::persist::is_active() {
                klog::boot("Filesystem mounted from disk");
                ospab_os::fs::persist::start_committer();
            }
        }
    } else {
        boot_log!(Status::Absent, "Storage", "no ATA/AHCI/NVMe/virtio disks");
    }

    // ══════════════════════════════════════════════
    // Phase 3.4: Optional devices
    // ══════════════════════════════════════════════
    boot_step("GPU");
    let mut gpu_found = false;
    if ospab_os::drivers::gpu::amdgpu::probe() {
        if ospab_os::drivers::registry::try_init_driver("GPU (AMD)", || {
            ospab_os::drivers::gpu::amdgpu::init()
        }) {
            boot_log!(Status::Ok, "GPU", "AMD {} (detected; vblank {}; boot framebuffer)",
                ospab_os::drivers::gpu::amdgpu::chip_name(),
                if ospab_os::drivers::gpu::amdgpu::vblank_available() { "on" } else { "off" });
            gpu_found = true;
        }
    }
    if !gpu_found {
        if ospab_os::drivers::registry::try_init_driver("GPU (VMware SVGA II)", || {
            let svga = ospab_os::drivers::gpu::vmware_svga::init();
            if svga {
                ospab_os::drivers::gpu::vmmouse::init();
            }
            svga
        }) {
            boot_log!(Status::Ok, "GPU", "VMware SVGA II, VMMouse");
            gpu_found = true;
        }
    }
    if !gpu_found {
        boot_log!(Status::Absent, "GPU", "no accelerated GPU, using boot framebuffer");
    }

    boot_step("Audio");
    if ospab_os::drivers::registry::try_init_driver("Audio", || {
        ospab_os::drivers::audio::init()
    }) {
        boot_log!(Status::Ok, "Audio", "{}, {} Hz, 16-bit stereo",
            ospab_os::drivers::audio::active_driver_name(), ospab_os::drivers::audio::sample_rate());
    } else {
        boot_log!(Status::Absent, "Audio", "no supported card (HDA, AC97, ES1371/ES1370)");
    }

    // NVMe controllers are probed inside drivers::init() (and show up in the
    // Storage list above); this step only reads the GPT of the NVMe disk.
    boot_step("USB");
    if ospab_os::xhci::init() {
        let (kbd, mouse) = ospab_os::xhci::hid_counts();
        boot_log!(Status::Ok, "USB", "xHCI, {} keyboard(s), {} mouse/mice", kbd, mouse);
    } else {
        boot_log!(Status::Absent, "USB", "no xHCI controller");
    }

    boot_step("NVMe");
    if ospab_os::drivers::nvme::is_initialized() {
        let parts = ospab_os::drivers::parttab::find("nvme0n1")
            .map_or(0, |(disk, _)| ospab_os::drivers::parttab::table(disk).parts.len());
        if parts > 0 {
            boot_log!(Status::Ok, "NVMe", "{} partitions", parts);
        } else {
            boot_log!(Status::Ok, "NVMe", "no partitions (see `parted`)");
        }
    } else {
        boot_log!(Status::Absent, "NVMe", "no controller");
    }
    ospab_os::drivers::block::register_devices();

    // /sys/status: boot-time task snapshot (`ps` refreshes it); /dev/audio: writes go to the sound card
    ospab_os::fs::mkdir("/sys");
    refresh_sys_status();
    ospab_os::fs::mkdir("/dev");
    ospab_os::fs::write_file("/dev/audio", b"");

    // ══════════════════════════════════════════════
    // Phase 4: Network (optional — continues if no NIC)
    // ══════════════════════════════════════════════
    boot_step("Network");
    if ospab_os::net::init() {
        let ip = unsafe { ospab_os::net::OUR_IP };
        let nic = ospab_os::net::nic_name();
        if ip[0] == 169 && ip[1] == 254 {
            boot_log!(Status::Warn, "Network", "{}: DHCP failed, link-local {}.{}.{}.{}", nic, ip[0], ip[1], ip[2], ip[3]);
        } else {
            boot_log!(Status::Ok, "Network", "{}, {}.{}.{}.{} via DHCP", nic, ip[0], ip[1], ip[2], ip[3]);
        }
        klog::boot("Network initialized");
    } else {
        boot_log!(Status::Absent, "Network", "no supported network card");
        // List what is there so an unsupported NIC is visible on serial
        ospab_os::net::diag::dump_pci_nics();
    }
    ospab_os::core::syscall::net::start_timer();

    // ══════════════════════════════════════════════
    // Phase 4.5: Userland
    // ══════════════════════════════════════════════
    // Packages on the boot medium (ISO): usable in the live system right away. The installer
    // entry leaves them to the installer, which copies them to the disk.
    if boot_mode != "installer" {
        let installer::LivePackages { installed: ok, failed: bad, archive_low_memory } = installer::install_bundled_live();
        if archive_low_memory {
            boot_log!(Status::Warn, "Package archive", "not loaded: insufficient available RAM");
        }
        if bad > 0 {
            boot_log!(Status::Warn, "Packages", "{} from the boot medium installed, {} failed", ok, bad);
        } else if ok > 0 {
            boot_log!(Status::Ok, "Packages", "{} from the boot medium installed", ok);
        }
    }
    boot_phase("Shell core");
    ospab_os::userspace::seed::init();
    ospab_os::plum::init();
    boot_log!(Status::Ok, "Shell core", "Plum initialized");

    // ══════════════════════════════════════════════
    // Phase 5: Installer or console (cmdline `mode=`)
    // ══════════════════════════════════════════════
    serial_line!("[BOOT] mode={}", boot_mode);
    let mut ring3_console = false;
    let mut seed_pid: Option<u32> = None;

    if boot_mode == "installer" {
        boot_log!(Status::Ok, "Installer", "starting");
        klog::boot("Entering installer");
        framebuffer::draw_char('\n', COLOR_WHITE, COLOR_BG);
        crate::installer::run();
        // Leaving the installer drops to the normal console.
        framebuffer::clear(COLOR_BG);
    } else if boot_mode == "recovery" {
        // The menu runs before the console stack: it must work when the rest does not.
        boot_log!(Status::Ok, "Recovery", "starting");
        klog::boot("Entering recovery");
        ospab_os::recovery::run();
        // "Console": the plain kernel console, logged in as `live`.
        framebuffer::clear(COLOR_BG);
    } else {
        // The console stack is written first so the process self-test can run /bin/sh.
        boot_phase("Console files");
        ring3_console = install_console_stack();
        boot_log!(Status::Info, "Console target", "{}", if ring3_console { "ring 3" } else { "Plum" });
        ring3_self_test();
        start_devmgr();
        seed_pid = start_seed();
        // Keep the existing update checkpoint here; console startup is checked separately.
        if ospab_os::arch::x86_64::boot::cmdline_get("update_fallback") == "1" {
            boot_log!(Status::Warn, "System update", "the updated kernel failed to start; running the previous kernel");
        }
        if let Some(m) = ospab_os::esp::mark_boot_ok() {
            serial_line!("[UPDATE] {}", m);
        }
    }
    if ring3_console {
        supervise_console(seed_pid);
    }
    boot_phase("Plum console");
    klog::boot("Entering terminal");
    terminal::run();
}

/// Names under which /bin holds a copy of the `coreutils` program (docs/en/shell.md).
#[cfg(all(user_console, user_seed))]
const COREUTILS_NAMES: &[&str] = &[
    "coreutils", "kcmd", "ls", "cat", "echo", "mkdir", "rmdir", "rm", "cp", "mv", "touch", "stat", "head", "tail",
    "wc", "sort", "uniq", "cut", "tr", "grep", "egrep", "tee", "xargs", "seq", "printf", "yes", "sleep", "true",
    "false", "env", "pwd", "basename", "dirname", "rev", "nl", "ps",
    // Commands that run in the kernel and are reached through the bridge.
    "du", "df", "tree", "find", "xxd", "diff", "awk", "kill", "netstat", "clip", "display", "ping",
    "traceroute", "ip", "curl", "nslookup", "lspci", "irqstat", "fdisk", "lsblk", "parted", "mkfs", "fsck", "snap", "mount", "umount", "unmount",
    "help", "version", "uname", "whoami", "hostname", "date", "free", "lsmem", "uptime", "dmesg", "ntpdate", "netconsole",
    "soundtest", "vol", "mute", "sync", "dump_disk", "changelog", "reboot", "shutdown", "poweroff", "halt",
    "tomato", "seed", "rights", "trace", "grape", "doom", "top", "install", "tutor",
];

/// Rewrite the `consoled` line of /etc/seed.conf: `Some(line)` sets it, `None` removes it.
#[cfg(all(user_console, user_seed))]
fn set_console_service(line: Option<&str>) {
    let old = ospab_os::fs::read_file("/etc/seed.conf")
        .map(|d| alloc::string::String::from_utf8_lossy(&d).into_owned())
        .unwrap_or_default();
    let mut text = alloc::string::String::new();
    for l in old.lines() {
        if l.split_whitespace().next() != Some("consoled") {
            text.push_str(l);
            text.push('\n');
        }
    }
    if let Some(l) = line {
        text.push_str(l);
        text.push('\n');
    }
    if text != old {
        ospab_os::fs::write_file("/etc/seed.conf", text.as_bytes());
    }
}

/// Put the ring-3 console in place: install consoled, /bin/sh and the commands, and list
/// consoled in /etc/seed.conf so seed starts and restarts it. Returns false (the kernel
/// console runs, as before) with `shell=kernel` and without these programs or seed in the image.
fn install_console_stack() -> bool {
    #[cfg(all(user_console, user_seed))]
    {
        static CONSOLED: &[u8] = include_bytes!(env!("OOS_USER_CONSOLED"));
        static SH: &[u8] = include_bytes!(env!("OOS_USER_SH"));
        static COREUTILS: &[u8] = include_bytes!(env!("OOS_USER_COREUTILS"));
        for d in ["/usr", "/usr/sbin", "/etc", "/bin", "/tmp"] {
            if !ospab_os::fs::exists(d) {
                ospab_os::fs::mkdir(d);
            }
        }
        let put = |path: &str, data: &[u8]| {
            if ospab_os::fs::read_file(path).map_or(true, |d| d.len() != data.len()) {
                ospab_os::fs::write_file(path, data);
            }
        };
        // /bin/sh and its commands are always there (C system()/popen, Lua os.execute, the
        // boot self-test). The commands go to /usr/lib/sh/bin, which sh searches last, so they
        // do not shadow plum's own commands; the ring-3 console also puts them in /bin.
        put("/bin/sh", SH);
        for d in ["/usr/lib", "/usr/lib/sh", "/usr/lib/sh/bin"] {
            if !ospab_os::fs::exists(d) {
                ospab_os::fs::mkdir(d);
            }
        }
        for n in COREUTILS_NAMES {
            put(&alloc::format!("/usr/lib/sh/bin/{}", n), COREUTILS);
        }
        // The console is plum (kernel) unless `shell=ring3` asks for consoled + /bin/sh.
        let cmd = ospab_os::arch::x86_64::boot::cmdline_get("shell");
        if cmd != "ring3" || ospab_os::arch::x86_64::boot::cmdline_get("seed") == "off" {
            serial_line!("[CONSOLE] kernel console, plum (shell=ring3 selects the ring-3 console)");
            set_console_service(None);
            return false;
        }
        terminal::prepare_ring3_console();
        put("/usr/sbin/consoled", CONSOLED);
        for n in COREUTILS_NAMES {
            put(&alloc::format!("/bin/{}", n), COREUTILS);
        }
        set_console_service(Some("consoled watchdog:5 /usr/sbin/consoled"));
        return true;
    }
    #[allow(unreachable_code)]
    false
}

/// PID 0 does not run the shell when consoled does. It waits for the console to come up and
/// watches it; if consoled or the shell cannot be started, or consoled is gone for good,
/// it returns and the kernel console takes over (with a warning).
fn supervise_console(seed_pid: Option<u32>) {
    use ospab_os::core::{scheduler, tty};
    use ospab_os::arch::x86_64::idt::timer_ticks;
    let wait = |ticks: u64| {
        let end = timer_ticks() + ticks;
        while timer_ticks() < end {
            scheduler::sys_yield();
            unsafe { core::arch::asm!("sti", "hlt") };
        }
    };
    let give_up = |why: &str| {
        serial_line!("[CONSOLE] warning: {}; falling back to the kernel console", why);
        if let Some(p) = seed_pid {
            scheduler::signal_pid(p, 9);
        }
        let c = tty::console_pid();
        if c != 0 {
            scheduler::signal_pid(c, 9);
        }
        tty::reset_console();
        wait(30);
        framebuffer::clear(COLOR_BG);
        framebuffer::set_cursor_pos(0, 0);
        boot_log!(Status::Warn, "Ring-3 console", "{}; falling back to Plum", why);
    };
    // Start-up: the shell must be running within 10 s.
    let start = timer_ticks();
    let mut spinner = BootSpinner::start();
    while !tty::console_ready() {
        let elapsed = timer_ticks() - start;
        if elapsed > 1000 {
            give_up("shell startup timed out after 10 s");
            return;
        }
        spinner.tick(elapsed);
        wait(5);
    }
    // consoled owns the screen and has spawned sh, but sh may still be logging in.
    serial::write_str("[  OK  ] Ring-3 shell: process started\r\n");
    serial_line!("[CONSOLE] ring-3 console is up (consoled pid {})", tty::console_pid());
    // Running: if consoled dies, seed restarts it; give it a few seconds.
    loop {
        wait(20);
        let pid = tty::console_pid();
        if pid != 0 && scheduler::task_alive(pid) {
            continue;
        }
        let gone = timer_ticks();
        loop {
            wait(10);
            let p = tty::console_pid();
            if p != 0 && p != pid && scheduler::task_alive(p) && tty::console_ready() {
                break;
            }
            if timer_ticks() - gone > 1500 {
                give_up("consoled is gone");
                return;
            }
        }
    }
}

/// Start the device manager (user/devmgr): the one process that may list PCI functions and
/// claim them for ring-3 drivers (docs/en/dev/drivers.md). The same program is installed
/// as /usr/bin/devctl. Boot with `devmgr=off` to skip it.
fn start_devmgr() {
    boot_phase("Device manager");
    #[cfg(user_devmgr)]
    {
        use ospab_os::core::object::{self, resource, rights};
        use ospab_os::core::scheduler::Capability;
        static DEVMGR: &[u8] = include_bytes!(env!("OOS_USER_DEVMGR"));
        if ospab_os::arch::x86_64::boot::cmdline_get("devmgr") == "off" {
            serial_line!("[DEVMGR] disabled by devmgr=off");
            boot_log!(Status::Info, "Device manager", "disabled by devmgr=off");
            return;
        }
        for d in ["/usr", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib/drivers", "/run"] {
            if !ospab_os::fs::exists(d) {
                ospab_os::fs::mkdir(d);
            }
        }
        ospab_os::fs::write_file("/usr/bin/devctl", DEVMGR);
        ospab_os::fs::write_file("/usr/sbin/devmgr", DEVMGR);
        let res = match object::kernel_new_resource(resource::PCI) {
            Some(r) => r,
            None => {
                boot_log!(Status::Warn, "Device manager", "could not allocate PCI resource");
                return;
            }
        };
        let caps = alloc::vec![Capability::Serial, Capability::FsRead, Capability::FsWrite, Capability::Spawn];
        match ospab_os::core::elf::spawn_with_handles(
            "devmgr", DEVMGR, &["devmgr"], caps,
            &[(res, rights::READ | rights::WRITE)],
        ) {
            Ok(pid) => {
                serial_line!("[DEVMGR] started, pid {}", pid);
                boot_log!(Status::Ok, "Device manager", "process started (pid {})", pid);
            }
            Err(e) => {
                serial_line!("[DEVMGR] cannot start: {}", e.as_str());
                boot_log!(Status::Warn, "Device manager", "could not start: {}", e.as_str());
            }
        }
    }
    #[cfg(not(user_devmgr))]
    boot_log!(Status::Info, "Device manager", "not in the boot image");
}

/// Start seed (user/seed), the first service process: it reads /etc/seed.conf, starts the
/// services listed there and restarts the ones marked `restart`. It adopts orphans. Started
/// after the boot self-tests. Without seed in the image the system boots as before.
fn start_seed() -> Option<u32> {
    boot_phase("Seed");
    #[cfg(user_seed)]
    {
        use ospab_os::core::scheduler::Capability;
        static SEED: &[u8] = include_bytes!(env!("OOS_USER_SEED"));
        if ospab_os::arch::x86_64::boot::cmdline_get("seed") == "off" {
            serial_line!("[SEED] disabled by seed=off");
            boot_log!(Status::Info, "Seed", "disabled by seed=off");
            return None;
        }
        for d in ["/usr", "/usr/sbin", "/etc"] {
            if !ospab_os::fs::exists(d) {
                ospab_os::fs::mkdir(d);
            }
        }
        ospab_os::fs::write_file("/usr/sbin/seed", SEED);
        if !ospab_os::fs::exists("/etc/seed.conf") {
            ospab_os::fs::write_file(
                "/etc/seed.conf",
                b"# Services started by seed at boot (docs/en/architecture.md, \"Processes\").\n\
# name  policy  path  [arguments...]      policy: once | restart | restart:N | watchdog:N\n",
            );
        }
        let caps = alloc::vec![
            Capability::Serial, Capability::FsRead, Capability::FsWrite,
            Capability::Spawn, Capability::Framebuf, Capability::Net, Capability::ServiceLaunch,
        ];
        let args = ["/usr/sbin/seed", "--console-watchdog-test"];
        let test = ospab_os::arch::x86_64::boot::cmdline_get("shell") == "ring3"
            && ospab_os::arch::x86_64::boot::cmdline_get("selftest") == "console-watchdog";
        match ospab_os::core::elf::spawn("seed", SEED, &args[..if test { 2 } else { 1 }], caps) {
            Ok(pid) => {
                // It adopts the children of processes that exit.
                ospab_os::core::proc::set_subreaper(pid);
                serial_line!("[SEED] started, pid {}", pid);
                boot_log!(Status::Ok, "Seed", "process started (pid {})", pid);
                return Some(pid);
            }
            Err(e) => {
                serial_line!("[SEED] warning: cannot start seed: {}", e.as_str());
                boot_log!(Status::Warn, "Seed", "could not start: {}", e.as_str());
            }
        }
    }
    #[cfg(not(user_seed))]
    {
        serial_line!("[SEED] warning: seed is not in the boot image; booting without it");
        boot_log!(Status::Warn, "Seed", "not in the boot image");
    }
    None
}

/// Boot test of the process model (user/proctest): runs the program, then checks that no
/// frames, kernel objects, pipes or process-table entries were left behind. Returns whether
/// everything passed. Prints the details to serial as [PROC].
#[cfg(user_proctest)]
fn proc_self_test() -> bool {
    use ospab_os::core::scheduler::{self, Capability};
    static PROCTEST: &[u8] = include_bytes!(env!("OOS_USER_PROCTEST"));
    static SEED: &[u8] = include_bytes!(env!("OOS_USER_SEED"));
    if !ospab_os::fs::exists("/tmp") {
        ospab_os::fs::mkdir("/tmp");
    }
    ospab_os::fs::write_file("/tmp/proctest", PROCTEST);
    // In a system directory: there a program has the rights of the one that starts it.
    for d in ["/usr", "/usr/sbin"] {
        if !ospab_os::fs::exists(d) { ospab_os::fs::mkdir(d); }
    }
    ospab_os::fs::write_file("/usr/sbin/seed-test", SEED);
    let settle = || {
        for _ in 0..20 {
            scheduler::sys_yield();
        }
    };
    settle();
    let frames0 = ospab_os::mm::physical::frames_free();
    let objs0 = ospab_os::core::object::live_objects();
    let pipes0 = ospab_os::core::pipe::live_pipes();
    let procs0 = ospab_os::core::proc::entries();
    let caps = alloc::vec![
        Capability::Serial, Capability::FsRead, Capability::FsWrite,
        Capability::Spawn, Capability::Framebuf,
    ];
    // proctest kills a child on purpose ("exit codes, signals"): keep that off the screen.
    ospab_os::arch::x86_64::panic::set_quiet_process_faults(true);
    let code = match ospab_os::core::elf::spawn("proctest", PROCTEST, &["/tmp/proctest"], caps) {
        Ok(pid) => scheduler::wait_pid_timeout(pid, 3000),
        Err(e) => {
            ospab_os::arch::x86_64::panic::set_quiet_process_faults(false);
            serial_line!("[PROC] cannot start proctest: {}", e.as_str());
            return false;
        }
    };
    ospab_os::arch::x86_64::panic::set_quiet_process_faults(false);
    settle();
    ospab_os::fs::remove("/tmp/proctest");
    ospab_os::fs::remove("/usr/sbin/seed-test");
    let frames_lost = frames0 as i64 - ospab_os::mm::physical::frames_free() as i64;
    let objs = ospab_os::core::object::live_objects() as i64 - objs0 as i64;
    let pipes = ospab_os::core::pipe::live_pipes() as i64 - pipes0 as i64;
    let procs = ospab_os::core::proc::entries() as i64 - procs0 as i64;
    serial_line!(
        "[PROC] proctest exit {:?}; left over: {} frames, {} objects, {} pipes, {} process entries",
        code, frames_lost, objs, pipes, procs
    );
    code == Some(0) && frames_lost == 0 && objs == 0 && pipes == 0 && procs == 0
}

/// Boot test of native ring-3 threads: two workers share memory and futexes but use
/// independent FS bases. The worker checks join results before the process exits.
#[cfg(user_threadtest)]
fn thread_self_test() -> bool {
    use ospab_os::core::scheduler::{self, Capability};
    static THREADTEST: &[u8] = include_bytes!(env!("OOS_USER_THREADTEST"));
    let settle = || {
        for _ in 0..20 {
            scheduler::sys_yield();
        }
    };
    settle();
    let frames0 = ospab_os::mm::physical::frames_free();
    let caps = alloc::vec![Capability::Serial];
    let code = match ospab_os::core::elf::spawn("threadtest", THREADTEST, &["threadtest"], caps) {
        Ok(pid) => scheduler::wait_pid_timeout(pid, 3000),
        Err(e) => {
            serial_line!("[THREAD] cannot start threadtest: {}", e.as_str());
            return false;
        }
    };
    settle();
    let frames_lost = frames0 as i64 - ospab_os::mm::physical::frames_free() as i64;
    serial_line!("[THREAD] threadtest exit {:?}; left over: {} frames", code, frames_lost);
    code == Some(0) && frames_lost == 0
}

/// Run the boot-time ring-3 programs and check their exit codes and that every
/// frame they used came back. One status line; details go to serial as [RING3].
fn ring3_self_test() {
    use ospab_os::arch::x86_64::ring;
    use ospab_os::core::scheduler::wait_pid_timeout;
    // Every wait is bounded (10 s of uptime, task killed on expiry): a broken test fails, never hangs the boot.
    let wait_pid = |pid: u32| wait_pid_timeout(pid, 1000);

    // Opt-in groups: kernel parameter selftest=ipc, selftest=mem, selftest=ipc,mem or selftest=all.
    let selftest = |group: &str| {
        ospab_os::arch::x86_64::boot::cmdline_get("selftest")
            .split(',')
            .any(|g| g == group || g == "all")
    };

    boot_phase("Ring 3 self-test");
    let frames_before = ospab_os::mm::physical::frames_free();
    let objects_before = ospab_os::core::object::live_objects();
    let mut passed = 0u32;
    let mut failed: [&str; 9] = [""; 9];
    let mut nfailed = 0usize;
    let mut check = |name: &'static str, ok: bool| {
        serial_line!("[RING3] {}: {}", name, if ok { "pass" } else { "FAIL" });
        if ok { passed += 1 } else if nfailed < failed.len() { failed[nfailed] = name; nfailed += 1; }
    };

    // getpid → exit(pid): the full ring0 → ring3 → syscall → ring0 round trip
    match ring::launch_ring3_smoke_test() {
        Some(pid) => check("smoke", wait_pid(pid) == Some(pid as i64)),
        None => check("smoke", false),
    }
    // Two tasks at once, one blocking in a syscall: per-task kernel stacks, FPU/SSE switching.
    // Each exits with its pid, or 0xBAD.
    match ring::launch_ring3_stress_test() {
        Some((a, b)) => {
            let ok = wait_pid(a) == Some(a as i64) && wait_pid(b) == Some(b as i64);
            serial_line!("[RING3] ring3<->ring3 switches: {}",
                ospab_os::core::scheduler::USER_TO_USER_SWITCHES.load(core::sync::atomic::Ordering::Relaxed));
            check("stress", ok);
        }
        None => check("stress", false),
    }
    // Bad user pointers rejected, mmap/munmap working: exits 0x600D
    match ring::launch_ring3_usercopy_test() {
        Some(pid) => check("usercopy", wait_pid(pid) == Some(0x600D)),
        None => check("usercopy", false),
    }
    // Two tasks keep different 256-bit patterns in ymm0/ymm15 while being preempted:
    // XSAVE must keep the upper halves apart. Skipped on CPUs without AVX.
    match ring::launch_ring3_avx_test() {
        Some((a, b)) => check("avx (XSAVE)", wait_pid(a) == Some(a as i64) && wait_pid(b) == Some(b as i64)),
        None => serial_line!("[RING3] avx (XSAVE): skipped (no AVX)"),
    }
    // SMP (more than one CPU online): busy tasks spread over the CPUs, spawn/exit across CPUs,
    // TLB shootdown IPIs. Skipped with one CPU (smp=off, or a single-CPU machine).
    match ospab_os::core::selftest::smp_busy() {
        Some((ok, _cpus)) => check("smp: busy tasks ran on 2+ CPUs", ok),
        None => serial_line!("[RING3] smp: skipped (one CPU online)"),
    }
    if let Some(ok) = ospab_os::core::selftest::smp_spawn_stress() {
        check("smp: spawn/exit stress", ok);
    }
    if let Some(ok) = ospab_os::core::selftest::smp_tlb() {
        check("smp: TLB shootdown", ok);
    }
    if let Some((ok, _moved)) = ospab_os::core::selftest::smp_migrate() {
        check("smp: legacy calls run on the boot CPU", ok);
    }
    ospab_os::core::selftest::smp_report();
    // First real program: an ELF built with liboos (user/hello), exits 0
    #[cfg(user_hello)]
    {
        static HELLO: &[u8] = include_bytes!(env!("OOS_USER_HELLO"));
        match ospab_os::core::elf::spawn(
            "hello",
            HELLO,
            &["hello", "from", "AETERNA"],
            alloc::vec![ospab_os::core::scheduler::Capability::Serial],
        ) {
            Ok(pid) => check("hello (ELF)", wait_pid(pid) == Some(0)),
            Err(e) => {
                serial_line!("[RING3] ELF load failed: {}", e.as_str());
                check("hello (ELF)", false);
            }
        }
    }

    // Process model: pipes, dup, spawn, wait, inheritance, seed (user/proctest).
    #[cfg(user_proctest)]
    check("process model (pipes, spawn, wait, seed)", proc_self_test());

    // Two native threads share the process address space, synchronize through a futex,
    // and retain independent FS bases until both have joined.
    #[cfg(user_threadtest)]
    check("native threads (shared memory, futex, TLS, join)", thread_self_test());

    // IPC: an echo server and a client, both ELF programs built with liboos. The client
    // checks messages, notifications, handle transfer both ways, rights and error codes,
    // then has the server exit(42). Two more clients block forever inside the kernel
    // (recv / call) and are killed: their handles and objects must be released.
    // Opt-in until the IPC path is proven: a hang here blocks every boot.
    #[cfg(user_ipc)]
    'ipc: {
        if !selftest("ipc") {
            serial_line!("[RING3] ipc tests: skipped (boot with selftest=ipc to run them)");
            break 'ipc;
        }
        use ospab_os::core::object::{self, rights};
        use ospab_os::core::scheduler::{self, Capability, TaskState};
        static SRV: &[u8] = include_bytes!(env!("OOS_USER_IPCSRV"));
        static CLI: &[u8] = include_bytes!(env!("OOS_USER_IPCCLIENT"));
        let serial_cap = || alloc::vec![Capability::Serial];
        let run = || -> Result<(u32, u32), &'static str> {
            let chan = object::kernel_new_channel().ok_or("channel")?;
            let notif = object::kernel_new_notification().ok_or("notification")?;
            let srv = ospab_os::core::elf::spawn_with_handles(
                "ipcsrv", SRV, &["ipcsrv"], serial_cap(),
                &[(chan, rights::READ), (notif, rights::WRITE)],
            ).map_err(|_| "spawn server")?;
            let srv_obj = object::kernel_new_process(srv).ok_or("process object")?;
            let cli = ospab_os::core::elf::spawn_with_handles(
                "ipcclient", CLI, &["ipcclient"], serial_cap(),
                &[(chan, rights::WRITE | rights::DUP), (notif, rights::READ), (srv_obj, rights::READ)],
            ).map_err(|_| "spawn client")?;
            Ok((srv, cli))
        };
        match run() {
            Ok((srv, cli)) => {
                let c = scheduler::wait_pid_timeout(cli, 1500);
                let s = scheduler::wait_pid_timeout(srv, 500);
                serial_line!("[RING3] ipc client exit {:?}, server exit {:?}", c, s);
                check("ipc client/server", c == Some(0) && s == Some(42));
            }
            Err(what) => {
                serial_line!("[RING3] ipc setup failed: {}", what);
                check("ipc client/server", false);
            }
        }

        let mut killed_ok = true;
        for mode in ["block-recv", "block-call"] {
            let spawned = object::kernel_new_channel().and_then(|chan| {
                ospab_os::core::elf::spawn_with_handles(
                    "ipcblock", CLI, &["ipcclient", mode], serial_cap(),
                    &[(chan, rights::ALL)],
                ).ok()
            });
            match spawned {
                Some(pid) => {
                    let until = ospab_os::arch::x86_64::idt::timer_ticks() + 20;
                    while ospab_os::arch::x86_64::idt::timer_ticks() < until {
                        scheduler::sys_yield();
                    }
                    let asleep = scheduler::task_state(pid) == Some(TaskState::Waiting);
                    scheduler::exit_pid(pid);
                    let code = scheduler::wait_pid_timeout(pid, 300);
                    serial_line!("[RING3] ipc {}: asleep={} exit={:?}", mode, asleep, code);
                    killed_ok &= asleep && code == Some(scheduler::EXIT_KILLED);
                }
                None => killed_ok = false,
            }
        }
        check("ipc kill while blocked", killed_ok);
    }

    // Shared memory through handles (ROADMAP 12) and a ring-3 driver (ROADMAP 13).
    // Opt-in: selftest=mem. The COM2 driver needs a second serial port in QEMU
    // (-serial file:com1.log -serial file:com2.log); without one it reports "skipped".
    #[cfg(user_mem)]
    'mem: {
        if !selftest("mem") {
            serial_line!("[RING3] mem/driver tests: skipped (boot with selftest=mem to run them)");
            break 'mem;
        }
        use ospab_os::core::object::{self, rights, resource};
        use ospab_os::core::scheduler::{self, Capability, EXIT_KILLED};
        static MEMTEST: &[u8] = include_bytes!(env!("OOS_USER_MEMTEST"));
        static UARTDRV: &[u8] = include_bytes!(env!("OOS_USER_UARTDRV"));
        let caps = || alloc::vec![Capability::Serial];
        let spawn = |name: &str, image: &[u8], args: &[&str], handles: &[(object::ObjId, u32)]| {
            ospab_os::core::elf::spawn_with_handles(name, image, args, caps(), handles).ok()
        };
        let settle = || {
            for _ in 0..10 {
                scheduler::sys_yield();
            }
        };
        // Reap whatever earlier groups left behind first, so the baseline is exact.
        settle();
        let frames0 = ospab_os::mm::physical::frames_free();

        // (a) Two processes share one region: RW and RO duplicates, live writes both ways.
        let share = object::kernel_new_channel().and_then(|chan| {
            let srv = spawn("memsrv", MEMTEST, &["memtest", "server"], &[(chan, rights::READ)])?;
            // The server's handle keeps the channel alive for the second spawn.
            let cli = spawn("memcli", MEMTEST, &["memtest", "client"], &[(chan, rights::WRITE)]);
            Some((srv, cli))
        });
        match share {
            Some((srv, Some(cli))) => {
                let c = wait_pid_timeout(cli, 1500);
                let s = wait_pid_timeout(srv, 500);
                serial_line!("[RING3] mem share: client exit {:?}, server exit {:?}", c, s);
                check("mem: two processes share a region", c == Some(0) && s == Some(42));
            }
            Some((srv, None)) => {
                scheduler::exit_pid(srv);
                check("mem: two processes share a region", false);
            }
            None => check("mem: two processes share a region", false),
        }

        // A read-only mapping: the write must end in #PF and the kernel killing the writer.
        let ro_killed = object::kernel_new_memory(4096).and_then(|region| {
            let page = object::kernel_memory_page(region, 0)?;
            unsafe { core::ptr::write_volatile(page, 0x5A) };
            let pid = spawn("memro", MEMTEST, &["memtest", "rowrite"], &[(region, rights::READ | rights::MAP)])?;
            Some(wait_pid_timeout(pid, 500))
        });
        serial_line!("[RING3] mem read-only writer: exit {:?} (expected killed = {})", ro_killed, EXIT_KILLED);
        check("mem: write to read-only map killed", ro_killed == Some(Some(EXIT_KILLED)));

        let range_ro_killed = object::kernel_new_memory(8192).and_then(|region| {
            let page = object::kernel_memory_page(region, 1)?;
            unsafe { core::ptr::write_volatile(page, 0x5C) };
            let pid = spawn("memrange", MEMTEST, &["memtest", "range-rowrite"],
                &[(region, rights::READ | rights::MAP)])?;
            Some(wait_pid_timeout(pid, 500))
        });
        serial_line!("[RING3] mem range read-only writer: exit {:?}", range_ro_killed);
        check("mem: write to read-only range killed", range_ro_killed == Some(Some(EXIT_KILLED)));

        // DMA: contiguous region with PHYS, only with a DMA Resource handle.
        let dma = object::kernel_new_resource(resource::DMA).and_then(|res| {
            let pid = spawn("memdma", MEMTEST, &["memtest", "contig"],
                &[(res, rights::READ | rights::WRITE | rights::DUP)])?;
            Some(wait_pid_timeout(pid, 500))
        });
        check("mem: contiguous DMA region + PHYS", dma == Some(Some(0)));

        // MMIO: the local APIC page mapped read-only and uncached; the driver must read the
        // same version register the kernel reads.
        let apic_phys = {
            let (lo, hi): (u32, u32);
            unsafe { core::arch::asm!("rdmsr", in("ecx") 0x1Bu32, out("eax") lo, out("edx") hi, options(nomem, nostack)) };
            (((hi as u64) << 32) | lo as u64) & 0x000F_FFFF_FFFF_F000
        };
        let hhdm = ospab_os::arch::x86_64::boot::hhdm_offset().unwrap_or(0);
        let version = unsafe { core::ptr::read_volatile((hhdm + apic_phys + 0x30) as *const u32) };
        let hex = alloc::format!("{:x}", version);
        let mmio = object::kernel_new_mmio(apic_phys, 4096).and_then(|m| {
            let pid = spawn("memmmio", MEMTEST, &["memtest", "mmio", hex.as_str()], &[(m, rights::READ | rights::MAP)])?;
            Some(wait_pid_timeout(pid, 500))
        });
        check("mem: MMIO region (local APIC) mapped uncached", mmio == Some(Some(0)));

        settle();
        let leaked = frames0 as i64 - ospab_os::mm::physical::frames_free() as i64;
        serial_line!("[RING3] mem frames: {} not returned after the mem tests", leaked);
        check("mem: frames freed after unmap/exit", leaked == 0);

        // (b) Ring-3 driver: COM2 through an IoPortRange and an Interrupt (IRQ 3).
        let io = object::kernel_new_ioports(0x2F8, 8);
        let irq = object::kernel_new_interrupt(3);
        match (io, irq) {
            (Some(io), Some(irq)) => {
                let code = spawn("uartdrv", UARTDRV, &["uartdrv", "run"],
                    &[(io, rights::READ | rights::WRITE), (irq, rights::READ | rights::WRITE)])
                    .and_then(|pid| wait_pid_timeout(pid, 1500));
                serial_line!("[RING3] uartdrv (COM2, IRQ 3): exit {:?}", code);
                if code == Some(77) {
                    serial_line!("[RING3] ring-3 COM2 driver: skipped (no COM2 in this machine)");
                } else {
                    check("ring-3 driver: COM2 I/O + IRQ notification", code == Some(0));
                }
            }
            _ => {
                if let Some(io) = io { object::kernel_release(io) }
                if let Some(irq) = irq { object::kernel_release(irq) }
                check("ring-3 driver: COM2 I/O + IRQ notification", false);
            }
        }
        // I/O permission bitmap: a port next to the granted range, and a granted port that
        // was never enabled, both end in #GP.
        for mode in ["badport", "noperm"] {
            let code = object::kernel_new_ioports(0x2F8, 8).and_then(|io| {
                let pid = spawn("uartbad", UARTDRV, &["uartdrv", mode], &[(io, rights::READ | rights::WRITE)])?;
                wait_pid_timeout(pid, 500)
            });
            serial_line!("[RING3] uartdrv {}: exit {:?}", mode, code);
            check(if mode == "badport" { "ring-3 driver: port outside range killed" }
                  else { "ring-3 driver: port without enable killed" },
                  code == Some(EXIT_KILLED));
        }
    }

    // Synchronization layer: lock behavior, then concurrent spawn/reap with per-task fds.
    if selftest("sched") {
        check("sync", ospab_os::core::selftest::sync_basic());
        check("sched stress", ospab_os::core::selftest::sched_stress());
        check("procfs: complete process snapshot", ospab_os::fs::procfs::selftest_process_capacity());
    } else {
        serial_line!("[RING3] sched tests: skipped (boot with selftest=sched to run them)");
    }

    // Dead tasks are reaped lazily by the scheduler; give it a few ticks, then every
    // frame the tests used (kernel stacks, page tables, stacks, mmap) must be back.
    for _ in 0..10 {
        ospab_os::core::scheduler::sys_yield();
    }
    let leaked = frames_before.saturating_sub(ospab_os::mm::physical::frames_free());
    check("no frame leak", leaked == 0);
    let live = ospab_os::core::object::live_objects();
    serial_line!("[RING3] kernel objects: {} before, {} after", objects_before, live);
    check("no object leak", live == objects_before);

    if nfailed == 0 {
        boot_log!(Status::Ok, "Ring 3 self-test", "{} checks passed", passed);
    } else {
        let mut list = LineBuf::new();
        for (i, name) in failed[..nfailed].iter().enumerate() {
            let _ = core::fmt::Write::write_str(&mut list, if i == 0 { "" } else { ", " });
            let _ = core::fmt::Write::write_str(&mut list, name);
        }
        boot_log!(Status::Fail, "Ring 3 self-test", "failed: {}", list.as_str());
    }
}

// ─── /sys/status: write current task table to VFS ───

/// Build a text snapshot of all live tasks and write it to /sys/status.
/// Call at boot and whenever the task table changes (e.g. from `ps`).
fn refresh_sys_status() {
    use alloc::vec::Vec;

    let mut snapshots = [ospab_os::core::syscall::TaskInfo {
        pid: 0,
        priority: ospab_os::core::scheduler::Priority::Idle,
        state: ospab_os::core::scheduler::TaskState::Dead,
        cr3: 0,
        cpu_ticks: 0,
        memory_bytes: 0,
        name: [0u8; 24],
        name_len: 0,
    }; 64];
    let n = ospab_os::core::syscall::sys_get_tasks(&mut snapshots);

    let mut out: Vec<u8> = Vec::with_capacity(n * 48 + 32);

    // Header
    for &b in b"PID   TICKS      STATE    NAME\n" { out.push(b); }
    for &b in b"---   -----      -----    ----\n" { out.push(b); }

    for snap in snapshots.iter().take(n) {
        // PID (right-pad to 6)
        let pid_s = dec_str(snap.pid as u64);
        for &b in pid_s.as_bytes() { out.push(b); }
        for _ in pid_s.len()..6 { out.push(b' '); }

        // CPU ticks (right-pad to 11)
        let tick_s = dec_str(snap.cpu_ticks);
        for &b in tick_s.as_bytes() { out.push(b); }
        for _ in tick_s.len()..11 { out.push(b' '); }

        // State (fixed 9 chars)
        let state_str: &[u8] = match snap.state {
            ospab_os::core::scheduler::TaskState::Running => b"running  ",
            ospab_os::core::scheduler::TaskState::Ready   => b"ready    ",
            ospab_os::core::scheduler::TaskState::Waiting => b"waiting  ",
            ospab_os::core::scheduler::TaskState::Dead    => b"dead     ",
        };
        for &b in state_str { out.push(b); }

        // Name
        let name_len = snap.name_len as usize;
        for j in 0..name_len { out.push(snap.name[j]); }
        out.push(b'\n');
    }

    ospab_os::fs::write_file("/sys/status", &out);
}

// ─── Boot log ────────────────────────────────────────────────────────────────
//
// Every boot step reports exactly one status line, identical on serial and screen:
//
//   [  OK  ] Subject: detail     the step worked
//   [ WARN ] Subject: detail     works, but degraded
//   [ FAIL ] Subject: detail     broken
//   [  --  ] Subject: detail     optional hardware not present
//   [ INFO ] Subject: detail     a fact worth seeing
//
// Serial also gets `[ .... ] Subject` when a step starts, so a hang shows where it stopped.
// Drivers and subsystems log their own details to serial as `[TAG] message`.
// Formatting uses a stack buffer: the first lines are printed before the heap exists.

const COLOR_OK: u32    = 0x0000D000;
const COLOR_WARN: u32  = 0x00FFD000;
const COLOR_FAIL: u32  = 0x00FF4040;
const COLOR_INFO: u32  = 0x0040C0FF;
const COLOR_DIM: u32   = 0x00888888;
const COLOR_WHITE: u32 = 0x00FFFFFF;
const COLOR_BG: u32    = 0x00000000;


fn boot_banner() {
    serial::write_str("\r\n[BOOT] ospab.os ");
    serial::write_str(version::VERSION_STR);
    serial::write_str(", æterna (ÆTERNA) kernel ");
    serial::write_str(version::KERNEL_BUILD);
    serial::write_str("\r\n");
    if framebuffer::is_initialized() {
        framebuffer::draw_string("ospab.os ", COLOR_WHITE, COLOR_BG);
        framebuffer::draw_string(version::VERSION_STR, COLOR_WHITE, COLOR_BG);
        framebuffer::draw_string("  æterna kernel ", COLOR_DIM, COLOR_BG);
        framebuffer::draw_string(version::KERNEL_BUILD, COLOR_DIM, COLOR_BG);
        framebuffer::draw_string("\n\n", COLOR_DIM, COLOR_BG);
    }
}

fn boot_step(subject: &str) {
    serial::write_str("[ .... ] ");
    serial::write_str(subject);
    serial::write_str("\r\n");
}

/// Make the next phase visible before work that may not return.
fn boot_phase(subject: &str) {
    boot_step(subject);
    if framebuffer::is_initialized() && framebuffer::screen_owner() == 0 {
        framebuffer::draw_string("[ ... ] ", COLOR_DIM, COLOR_BG);
        framebuffer::draw_string(subject, COLOR_WHITE, COLOR_BG);
        framebuffer::draw_char('\n', COLOR_WHITE, COLOR_BG);
    }
}

/// Paint a single character only from the bounded console startup poll.
/// A stopped kernel leaves the phase on screen instead of showing fake progress.
struct BootSpinner {
    origin: Option<(u64, u64)>,
    scrolls: u64,
    cell: (u64, u64),
    frame: usize,
}

impl BootSpinner {
    fn start() -> Self {
        boot_step("Ring-3 shell: waiting for startup");
        let cell = (framebuffer::cell_w(), framebuffer::cell_h());
        let mut origin = None;
        if framebuffer::is_initialized() && framebuffer::screen_owner() == 0 {
            let (x, _) = framebuffer::cursor_pos();
            framebuffer::draw_string("[ | ] Ring-3 shell: waiting for startup", COLOR_DIM, COLOR_BG);
            framebuffer::draw_char('\n', COLOR_WHITE, COLOR_BG);
            let (_, next_y) = framebuffer::cursor_pos();
            if x == 0 {
                // Use the row after the newline, accounting for a scroll at the bottom.
                origin = next_y.checked_sub(cell.1).map(|y| (2 * cell.0, y));
            }
        }
        Self { origin, scrolls: framebuffer::scroll_count(), cell, frame: 0 }
    }

    fn tick(&mut self, elapsed: u64) {
        const FRAMES: [char; 4] = ['|', '/', '-', '\\'];
        // The boot clock is 100 Hz. Do not redraw more than about eight times per second.
        let frame = (elapsed / 12 % FRAMES.len() as u64) as usize;
        if frame == self.frame {
            return;
        }
        self.frame = frame;
        if framebuffer::screen_owner() == 0
            && framebuffer::scroll_count() == self.scrolls
            && (framebuffer::cell_w(), framebuffer::cell_h()) == self.cell
        {
            if let Some((x, y)) = self.origin {
                framebuffer::draw_char_at(x, y, FRAMES[frame], COLOR_DIM, COLOR_BG);
            }
        }
    }
}

fn boot_line(st: Status, subject: &str, detail: &str) {
    let (tag, color) = match st {
        Status::Ok     => ("  OK  ", COLOR_OK),
        Status::Warn   => (" WARN ", COLOR_WARN),
        Status::Fail   => (" FAIL ", COLOR_FAIL),
        Status::Absent => ("  --  ", COLOR_DIM),
        Status::Info   => (" INFO ", COLOR_INFO),
    };

    let mut l = LineBuf::new();
    let _ = core::fmt::Write::write_fmt(&mut l, format_args!("[{}] {}{}{}\r\n",
        tag, subject, if detail.is_empty() { "" } else { ": " }, detail));
    serial::write_str(l.as_str());

    if framebuffer::is_initialized() {
        framebuffer::draw_string("[", COLOR_DIM, COLOR_BG);
        framebuffer::draw_string(tag, color, COLOR_BG);
        framebuffer::draw_string("] ", COLOR_DIM, COLOR_BG);
        framebuffer::draw_string(subject, if st == Status::Absent { COLOR_DIM } else { COLOR_WHITE }, COLOR_BG);
        if !detail.is_empty() {
            framebuffer::draw_string(": ", COLOR_DIM, COLOR_BG);
            let detail_color = match st {
                Status::Warn | Status::Fail => color,
                _ => COLOR_DIM,
            };
            framebuffer::draw_string(detail, detail_color, COLOR_BG);
        }
        framebuffer::draw_char('\n', COLOR_WHITE, COLOR_BG);
    }

    match st {
        Status::Fail => klog::fault(subject),
        Status::Warn => klog::boot(subject),
        _ => {}
    }
}

/// Format a u64 into a decimal string (for /sys/status)
fn dec_str(mut n: u64) -> alloc::string::String {
    if n == 0 { return alloc::string::String::from("0"); }
    let mut buf = [0u8; 20];
    let mut pos = 20;
    while n > 0 {
        pos -= 1;
        buf[pos] = b'0' + (n % 10) as u8;
        n /= 10;
    }
    alloc::string::String::from(core::str::from_utf8(&buf[pos..]).unwrap_or("0"))
}
