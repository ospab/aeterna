# Shell and tools

The console runs plum, a shell with Bourne-style syntax. For now the shell and the coreutils run
inside the kernel. Programs installed from packages run as separate ring-3 processes.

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

`&` after a program from a package (an ELF file) starts it in the background; a built-in command
with `&` still runs in the foreground. Not yet: job control (`jobs`, `fg`), here-documents, arrays. Pipeline stages run
one after another, not concurrently.

## Commands

- Files: `ls`, `cat`, `touch`, `mkdir`, `rmdir`, `rm`, `cp`, `mv`, `stat`, `du`, `df`, `tree`,
  `find`, `tee`, `write`, `sync`.
- Text: `grep` (regular expressions, `-E -F -i -v -n -c -l -o -w -x -r -q`), `head`, `tail`, `wc`,
  `sort`, `uniq`, `cut`, `tr`, `rev`, `nl`, `xxd`, `diff`, `awk` (subset), `seq`, `printf`,
  `xargs`, `yes`.
- System: `version [-a]`, `uname`, `date`, `uptime`, `hostname`, `free`, `lsmem`, `ps [aux]`,
  `top`, `kill`, `dmesg`, `lspci`, `irqstat`, `shutdown`, `reboot`.
- Disks: `lsblk`, `fdisk -l`, `mkfs`, `mount`, `fsck`, `snap`, `install`.
- Network: `ip` (`ip a`, `ip link`, `ip r`), `ping`, `nslookup`, `curl`, `traceroute`,
  `netstat`, `ntpdate`. See [Networking](networking.md); `ostp` is a package.
- Apps: `grape` (text editor), `tomato` (packages), `doom`, `soundtest`, `vol`, `clip`.
- Display: `display` (see below).

One command per job; variants are options. There is no `ifconfig` (use `ip a`), no `ver`
(use `version`), no `about` (use `version -a`) and no `meminfo` (use `free` or
`cat /proc/meminfo`). `ps aux` is `ps` with priority and memory columns. `poweroff` and `halt`
work as spellings of `shutdown` but are not listed. Tests and benchmarks are not shell
commands: they are in the `testbox` package ([Testing](dev/testing.md)).

`kill [-SIGNAL] <pid>` refuses pid 1. pid 0 is allowed: it is the boot and idle task, which
also runs the console, so killing it stops the console. `seed status` shows the state of the
kernel subsystems; it does not control the services of the ring-3 `seed`
([Architecture](architecture.md), "Processes").

`/etc/seed.conf` lists the services that `seed` starts at boot, one per line:
`name policy path [arguments...]`, with the policy `once`, `restart` or `restart:N`. The kernel
parameter `seed=off` skips `seed`.

`help` lists the user commands in groups; `help <command>` explains one command.

## Programs from packages

A command that is not built in is looked up as a path or in `$PATH` (default `/bin:/sbin:/usr/bin`).
ELF files start as ring-3 processes: their output goes to the screen or into a pipe, `$?` holds
the exit code, and Ctrl+C asks the kernel to stop them. See [Packages](packages.md).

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
# ostp sub add $(clip)          use the clipboard in a command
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
