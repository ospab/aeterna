# Shell and tools

The default shell is `plum`, which runs in the kernel on the kernel console. Boot with
`shell=ring3` to get `sh` instead: a ring-3 program (`/bin/sh`) with Bourne-style syntax that runs
on the terminal of the console server `consoled`, where every command is a process (see
[Boot](#boot-and-fallback)). `/bin/sh` is installed in both modes, for `system()`, `popen()` and
`os.execute`. Both shells share the syntax below; the differences are listed in the section on
`sh`.

## The ring-3 console and `sh`

- `consoled` (`user/consoled`) owns the keyboard and the framebuffer, draws a text terminal
  (8x16 font, 16 colours, ANSI subset) and runs the line discipline. It starts `/bin/sh` on the
  terminal and starts it again when it exits. Design: [Architecture](architecture.md#console-server).
- `sh` (`user/sh`) uses the parser of plum and its own executor. A pipeline starts all its
  stages as processes joined by kernel pipes, redirections give the child its descriptors,
  `&` leaves the child running (`jobs`, `wait`, `kill`). External commands run with `spawn`
  and `wait`; `$?` is the exit code (130 after Ctrl+C).
- The working directory is the variable `PWD`. The kernel has no working directory: `cd`
  changes `PWD`, `sh` passes it to every child in the environment, and the commands resolve
  relative paths against it. C programs start in `/` (the C library keeps its own directory).
- Builtins: `cd pwd echo export unset set shift exit return break continue local let source .
  eval alias unalias type which command exec history jobs wait kill read test [ help clear`.
  Everything else is a program found in `$PATH` (default `/bin:/usr/bin:/sbin`).
- `help` shows a short topic index. `help TOPIC` describes the local `cd`, `ls`, `ps`, `free`,
  `netstat`, `wc` or `curl` without running it. Unknown topics and extra arguments go to
  stderr and exit 2. `kcmd help` still shows the kernel shell's command list.
- Keys (raw mode, edited by `sh`): Tab completes commands and paths (press twice to list),
  Up/Down history, Left/Right/Home/End/Delete, Ctrl+A/E/U/K/W/L, Ctrl+D at an empty prompt
  ends the shell (consoled starts a new one), Ctrl+C cancels the line or kills the foreground
  processes. A program that reads stdin gets cooked lines: echo, Backspace, Ctrl+U, Ctrl+W,
  Ctrl+D = end of input.
- Not in `sh` yet: `fg`/`bg` and job control, here-documents, arrays. A runaway loop made of
  builtins only (`while true; do :; done`) is stopped by Ctrl+C only because the shell is part
  of the foreground set while a loop runs; the shell is then restarted by `consoled`.
- Piped input is not passed to kernel commands reached through the bridge (`awk`, `xxd`,
  `diff -`), and relative-path state is only `PWD`.

### Native and bridged commands

One program, `/bin/coreutils`, holds the file, text and process listing commands; `/bin` has a copy under
every name and the program runs the command named by argv[0].

| Native (ring 3) | |
|---|---|
| files | `ls cat mkdir rmdir rm cp mv touch stat tee pwd basename dirname` |
| text | `echo printf head tail wc sort uniq cut tr rev nl grep egrep seq yes xargs env sleep true false` |
| system | `ps free uptime` |
| network | `netstat -i` |

Commands that need kernel internals stay in the kernel and are reached through the bridge:
`/bin/<name>` calls `kcmd` (syscall 409), which runs the old implementation, returns its text and
exit status, and the program writes it to stdout (`kcmd NAME ARGS` does the same by hand). The output
arrives when the command has finished.

| Bridged | |
|---|---|
| files | `du df tree find xxd diff awk` |
| system | `kill help version uname whoami hostname date lsmem dmesg sync changelog reboot shutdown` |
| disks, network | `lsblk fdisk parted mkfs mount umount fsck snap ip ping nslookup curl traceroute ntpdate netconsole lspci irqstat`, `netstat` without options |
| apps | `tomato seed clip display soundtest vol mute dump_disk` |

`ls -1` prints one entry per line even on a terminal. `ls -l` shows a directory marker,
size in bytes and name. The file interface does not supply permission bits.

`tee [-a] [--] [FILE ...]` copies stdin to stdout and the named files. `-a` appends.
An output failure goes to stderr and changes the exit status to 1 without stopping
copies to the remaining outputs.

`netstat -i` (or `--interfaces`) reads `/proc/net/dev` directly in ring 3. It shows the
driver, link state and stack packet and byte counters. It does not show IP addresses, ARP
or the gateway; plain `netstat` still gives that full view. See `netstat --help`.

`netstat --wifi` reads one Wi-Fi status snapshot. An unreadable snapshot is an error,
not evidence that there is no hardware. An initialized driver can report zero interfaces.
The command does not scan for networks, connect to one, or read credentials.
The status format is `# aeterna-wifi-status v1` on the first line, followed by
`interface state` rows ending in newlines. States are `unavailable`, `disconnected`,
`connecting` and `connected`. The current system has no Wi-Fi status producer.

`netstat --wifi-scan-results` does not start a scan. It reads `/proc/net/wifi-scan`.
The version 1 header is `# aeterna-wifi-scan v1`. Each newline-terminated row is
`bssid frequency_mhz rssi_dbm security ssid` with single spaces. A BSSID uses six
colon-separated lowercase hex octets. The SSID is lowercase hex (up to 32 bytes)
or `-` for a hidden network. Security classes are `open`, `owe`, `wpa2-personal`,
`wpa3-personal`, `wpa2-wpa3-personal`, `enterprise`, and `other`. This classification
is a display hint, not a basis for negotiating authentication. A producer publishes
one row per BSSID and frequency. The current system has no scan-result producer.

`free` reads one `/proc/meminfo` snapshot directly in ring 3. It reports physical allocator
memory and the kernel heap in binary units. The heap already counts as used physical
memory; do not add the two rows. Unavailable or invalid data is reported as an error.

`uptime` reads one `/proc/stat` snapshot directly in ring 3. It reports elapsed time
since boot in whole seconds, the timer ticks and frequency, and the live scheduler
task count. It does not report load averages or logged-in users.

`df [-h]` reports filesystem usage for mounted volumes that provide it. The virtual root
(`ramfs+cow`) has no capacity of its own, so its figures are marked unknown. If its files are
saved to an AeternaFS volume, that volume has a separate row. Use `du -sh /` for file sizes,
`free` for memory, and `lsblk` for disks that are not mounted.

`grape`, `doom`, `top`, `install` and `tutor` draw on the whole screen or read the keyboard
themselves; under `consoled` they print a message. They run in the default kernel console (plum).

### Boot and fallback

`seed` starts `consoled` (line in `/etc/seed.conf`, policy `restart`), and `consoled` starts
`/bin/sh`. PID 0 does not run a shell in this mode. It waits up to 10 s for the first shell and
then watches `consoled`; if the console cannot start, or `consoled` is gone for 15 s, the kernel
prints a warning and runs its own console (plum). Kernel command line:

| Parameter | Effect |
|---|---|
| (none) | the in-kernel console and plum (`consoled` is not in `seed.conf`) |
| `shell=ring3` | `consoled` and `/bin/sh` |
| `seed=off` | the kernel console even with `shell=ring3` |

Both consoles ask for the login, and both have `passwd`, `useradd`, `userdel`, `su`, `lock` and
`logout`: see [Users and login](accounts.md).

## Syntax

| Feature | Example |
|---|---|
| Variables | `x=5; echo $x ${x:-default} ${#x}` |
| Arithmetic | `echo $((x * 2))`, `((x++))`, `let y=x+1` |
| Command substitution | `echo "today: $(date)"`, backticks |
| Pipes and lists | `ls / \| grep etc`, `a && b`, `a \|\| b`, `a; b` |
| Redirects | `> file`, `>> file`, `< file`, `2> file`, `2>&1`, `&> file` |
| Control flow | `if`, `for`, `while`, `until`, `case`, `break`, `continue` |
| Functions | `greet() { echo "hi $1"; }; greet ospab` |
| Globbing, quoting | `ls /etc/*.conf`, `'single'`, `"double $x"`, `~` |
| Scripts | `bash script.sh args`, `./script.sh`, `source file`, `bash -c '...'` |

Builtins: `cd`, `pwd`, `export`, `unset`, `set`, `env`, `alias`, `source`, `type`/`which`,
`test`/`[`/`[[`, `read`, `eval`, `shift`, `echo`, `exit`.

In `sh`, `&` starts any command in the background and pipeline stages run concurrently. In
plum (the default) `&` works for programs from packages only and pipeline stages run one
after another. Not yet in either: job control (`fg`), here-documents, arrays.

## Commands

- Files: `ls`, `cat`, `touch`, `mkdir`, `rmdir`, `rm`, `cp`, `mv`, `stat`, `du`, `df`, `tree`,
  `find`, `tee`, `write`, `sync`.
- Text: `grep` (regular expressions, `-E -F -i -v -n -c -l -o -w -x -r -q`), `head`, `tail`, `wc`,
  `sort`, `uniq`, `cut`, `tr`, `rev`, `nl`, `xxd`, `diff`, `awk` (subset), `seq`, `printf`,
  `xargs`, `yes`.
- System: `version [-a]`, `uname`, `date`, `uptime`, `hostname`, `free`, `lsmem`, `ps`,
  `top`, `kill`, `dmesg` (the whole kernel log; see [Networking](networking.md#kernel-log-dmesg-and-netconsole)),
  `lspci`, `irqstat`, `shutdown`, `reboot`.
- Disks: `lsblk`, `fdisk -l`, `parted`, `mkfs`, `mount`, `umount`, `fsck`, `snap`, `install`. See
  [Disks](disks.md).
- Network: `ip` (`ip a`, `ip link`, `ip r`), `ping`, `nslookup`, `curl`, `traceroute`,
  `netstat`, `ntpdate`. See [Networking](networking.md).
- Apps: `grape` (text editor), `tomato` (packages), `doom`, `soundtest`, `vol`, `clip`.
- Display: `display` (see below).

One command per job; variants are options. There is no `ifconfig` (use `ip a`), no `ver`
(use `version`), no `about` (use `version -a`) and no `meminfo` (use `free` or
`cat /proc/meminfo`). `poweroff` and `halt`
work as spellings of `shutdown` but are not listed. Tests and benchmarks are not shell
commands: they are in the `testbox` package ([Testing](dev/testing.md)).

`ps` reads one live `/proc/processes` snapshot. In the ring 3 shell it uses the usual file
syscalls, not the command bridge. `ps -A` and `ps -e` give the same visible task list as `ps`.
Use `ps -p 7,12` to select exact PIDs. `--pid 7,12` and `--pid=7,12` are equivalent; the
selector can be repeated, but not combined with `-A` or `-e`. `ps aux` adds priority and memory
charged by the kernel, not Linux RSS. It can be combined with a selector, as in `ps aux -p 7`.
If no requested PID matches, the command prints nothing and exits with status 1. Unsupported
forms such as `ps -ef` and invalid arguments print to stderr and exit with status 2. See `ps --help`.

The built-in `curl` is a small AETERNA HTTP/1.x client, not the upstream curl program.
Run `curl --help` for the supported options. It takes one URL, rejects unknown options,
and reports incomplete or failed transfers as errors. Upstream curl and GNU Wget are
separate packages built from [port recipes](dev/ports.md), not shell built-ins.

`kill [-SIGNAL] <pid>` refuses pid 1. pid 0 is allowed: it is the boot and idle task, which
also runs the console, so killing it stops the console. `seed status` shows the state of the
kernel subsystems; it does not control the services of the ring-3 `seed`
([Architecture](architecture.md), "Processes").

`/etc/seed.conf` lists the services that `seed` starts at boot, one per line:
`name policy path [arguments...]`, with the policy `once`, `restart`, `restart:N` or
`watchdog:N`. Append `@username` to run a program in `/usr/bin` under that existing
account, for example `ssh restart@alice /usr/bin/aeterna-sshd`. The kernel parameter
`seed=off` skips `seed`.

`help` lists the user commands in groups; `help <command>` explains one command.

## Programs from packages

A command that is not built in is looked up as a path or in `$PATH` (default `/bin:/sbin:/usr/bin`).
ELF files start as ring-3 processes: their output goes to the screen or into a pipe, `$?` holds
the exit code, and Ctrl+C asks the kernel to stop them. See [Packages](packages.md).

### Optional terminal welcome

Install `live-welcome` with Tomato and run `live-welcome`. It prints the actual running
kernel version, uptime, and project links. The system does not record previous logins.
It is not in the default image and does not change accounts or prompts.

For startup in interactive ring 3 `sh`, add this line to the existing `/etc/shrc`:

```sh
[ -f /usr/bin/live-welcome ] && /usr/bin/live-welcome
```

The file is not changed by the package. Remove the line to turn the welcome off. In `live@ospab`,
the part on the right is the hostname. To hide it in `sh`, set `PS1='\u:\w$ '` in `/etc/shrc`.

## Keys

| Key | Action |
|---|---|
| Tab | complete commands and paths |
| Up / Down | history |
| Ctrl+A / Ctrl+E | start / end of the line |
| Ctrl+U / Ctrl+K / Ctrl+W | delete to start / to end / previous word |
| Ctrl+L | clear the screen |
| Ctrl+C | cancel the line, or interrupt the running command |
| Ctrl+V | paste the host clipboard (VMware) |

## Clipboard and serial console

In VMware, Ctrl+V pastes the Windows clipboard into the console. Copy and paste must be allowed
in the VM's Guest Isolation settings. A line break in pasted text acts as Enter, so a paste of
several lines runs them one by one. The trailing line break is dropped: a pasted single line
stays in the editor until you press Enter.

```
# clip                          print the host clipboard
# clip set hello                copy text to the host clipboard
# curl $(clip)                  use the clipboard in a command
```

The console also accepts input from the first serial port. In VMware add a serial port using a
named pipe (for example `\\.\pipe\ospab`), connect PuTTY to it as a serial line, and paste with a
right click. In QEMU use `-serial stdio`.

## Display

```
# display                   current mode, console grid, driver, autofit state
# display list              modes that can be set (* marks the current one)
# display set fullhd        also: 1280x720, hd, 2k, 4k, "display set 1920 1080"
# display auto              follow the VMware window size (display auto off to stop)
# display scale 2           console font scale: 1, 2 or auto (2 from 2560 px wide)
```

`display set` switches at once, turns autofit off and saves the mode in `/etc/display.conf`,
which is applied at the next boot. The mode can be changed only on the VMware SVGA II adapter
(VMware, QEMU `-vga vmware`). Elsewhere `display list` shows the boot mode and nothing else. The
console text is redrawn at the new size, and lines longer than the new width are cut. See
[Hardware](hardware.md#display-modes-and-autofit).

## Time

At boot the clock starts from the CMOS RTC. NTP then corrects it, through `ntpdate` and once at
console start if the network is up. If the RTC keeps local time, as Windows and VMware do, the
offset is learned on the first NTP sync and saved to `/etc/rtc_offset`. The time zone for display
comes from `/etc/timezone`, for example `UTC+3`.

`date -e` prints seconds since the ospab epoch, 2012-08-09 00:00:00 UTC; `date --unix` prints
Unix time.
