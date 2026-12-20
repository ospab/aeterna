# Rights of programs

In most systems a program can do everything that its user can do: a calculator can read your keys
and send them away. In ospab.os a program gets what you gave it. For anything else it has to ask.

The code is `core/rights.rs`. The check is in the system calls, so a program cannot avoid it.

## What a program has without asking

| What | Example |
|---|---|
| The files named in its command | `lua a.lua out.txt` may use `a.lua` and `out.txt` |
| Files that the shell opened for it | `sort < list.txt > sorted.txt` |
| System libraries and shared data, read only | `/usr/lib`, `/usr/share`, `/proc`, `/etc/hosts` |
| Its own places | `/tmp/<name>`; installed programs also `~/.config/<name>`, `/etc/<name>`, `/etc/<name>.conf` |
| New files in `/tmp` | files of other programs stay closed |
| What its package declared | see "Packages" |
| What you allowed for good | `rights allow` |

A directory in the command allows everything below it.

A program started by another program never has more rights than that program.

## Questions

If a program wants something else, its system call waits and you are asked:

```
lua wants to read /home/anna/key.  [o] this time  [a] always  [n] no:
```

- `o`: allowed until the program ends.
- `a`: allowed for good. It is written to `/etc/rights/<user>/<program>`:
  every user decides for themselves.
- `n`, Enter, Esc or Ctrl+C: refused. The program gets error -2 (permission denied) and is not asked
  again in this run.

The terminal in which the program runs shows the question. On the desktop the desk shows it, unless
a shell in a terminal window does. If nobody can be asked (a program in the background, a game
that has the whole screen), the answer is no, and the shell prints how to allow it.

A program may see without a question whether a path exists and whether it is a directory. It does
not see the size of a closed file (it is 0), and it cannot list a closed directory.

What the user may not do either (change `/etc`, write to `/usr`) needs two answers: this question
for the program, then the password of an administrator for the change of the system
([Users and login](accounts.md), "Changes of the system"). The approval lasts until the program
ends. The homes of other users are not asked for: they stay closed.

## The command `rights`

```
rights                          programs that have rights of their own
rights <program>                what one program may do, and who decided it
rights allow <program> <right>  allow for good
rights deny <program> <right>   refuse for good, without a question
rights forget <program> [right] take back one decision, or all of them
rights log [program]            what programs used and what was refused
trace [program]                 the same journal
```

`<program>` is the name of a program in `/usr/bin`, or the path of another one.

| Right | Meaning |
|---|---|
| `net` | use the network |
| `net <host>` | connect only to this host and its subdomains |
| `read <path>` | read a file, or a directory and everything below it |
| `write <path>` | the same, and change it |
| `files` | read and change all files except those of the system |
| `processes` | end other programs |
| `session` | everything you may do (for shells and desktops) |

A path may start with `~/`.

A program with `net <host>` and without `net` is limited: it can look up only these names, connect
only to the addresses they gave, and follow web redirects only to them. For another host you are
asked.

Rights are read when a program starts. A change reaches a running program at its next start.

## Packages

A package declares what its programs need without asking (`docs/en/packages.md`):

```toml
rights = ["net", "write ~/notes"]
```

`tomato install` shows the list. If an update wants more than the installed version had, it asks
first; without a yes nothing is installed.

A package cannot put files into `/bin`, `/sbin`, `/usr/sbin`, `/usr/lib/sh` and `/etc/rights`.

## The journal

The kernel remembers the last 256 different events: which program used what with a right, and what
was refused. `rights log` shows them. Files named in the command are in the list too. Changes of
the system are there as well, with the session that asked and the administrator who approved:

```
[    48s] allowed session: change the system: run hostname box (session of bob, approved by anna)
```

`session` is a command of a shell or of the desktop. The journal is in memory and is empty after a
restart.

## What this does not cover

- The shells, the desktop and the windows that are part of it (Terminal, Files, Editor, Settings,
  Surf) have the rights of the session.
- A program may draw on the whole screen and read the keyboard when nothing else does.
- The files on the disk are not encrypted.
