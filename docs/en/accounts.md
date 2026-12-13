# Users and login

There is no root user in ospab.os. There are two kinds of accounts: administrators and users. A
session has the same rights for both:

| | Every session | With the approval of an administrator |
|---|---|---|
| Own files in `/home/<name>` | yes | yes |
| Files in `/tmp` and `/mnt` | yes | yes |
| Files of other users | no | no |
| Settings in `/etc`, programs in `/usr` | read only | yes |
| Install packages, format disks, set the time, change the network | no | yes |
| Add and remove users, set the password of somebody else | no | yes |
| End processes | own | all |

An administrator is a person who may approve a change of the system, not a session that may do
anything. Their own session works like that of a user.

What a program of the user may do is a second, narrower limit: see [Rights](rights.md).

## Changes of the system

A command that changes the system asks for an administrator in a system dialog:

```
This command wants to change the system: run hostname box.
Password of anna (empty: cancel):
```

- If the user of the session is an administrator, the dialog asks for their password. Otherwise
  it asks for the name of an administrator first: an administrator can type it at the user's
  machine.
- Only this one command gets the right, until it ends: one line of the console, one command of a
  shell, or one program with what it starts. The next command asks again.
- The homes of other users stay closed even then.
- A wrong password is refused after one second. After three wrong ones the console gives up.
- Each decision goes to the journal: `rights log` shows what was changed, in whose session, and
  who approved it.
- The live system asks `Allow it? [y/N]` instead: its user `live` has no password.
- In Recovery nothing is asked: physical access stands in for the password ([Recovery](recovery.md)).

The dialog is shown by whoever owns the screen: the kernel console, the console server, or the
desktop. The desktop shows a form with the administrators and a password field. A command that
waits for the dialog does not go on until it is answered. If nothing can show it (a program that
runs without a console or a desktop), the change is refused.

The shell itself and the desktop itself never get the right, only commands they run. In the shell
of the desktop a redirection such as `echo x > /etc/file` is therefore refused; use a command, for
example `echo x | tee /etc/file`. The kernel console approves the whole line, redirections
included.

## Login

- **Console.** It asks `login:` and `password:`. `logout` or `exit` ends the session, and the
  console asks again.
- **Desktop.** Choose the name with the arrow keys or the mouse, type the password, press Enter.
  Tab goes to the buttons: `Console` leaves the desktop for a text console, `Restart` and
  `Power off` do what they say. `Log out` in the prompt returns to this form. If the desktop was
  started from a shell, it returns to the shell instead.
- **Without a question.** The live system starts as `live`, an administrator without a password. An
  installed system does this for one user if `/etc/login.conf` says so. Changes of the system still
  need the password of an administrator.

After a wrong password the system waits one second. Only one password is checked at a time.

`Æ + L` on the desktop locks the screen. Programs go on running. The password of the same user
opens it. `lock` does this in the console. If a locked desktop is ended by force
(Ctrl+Alt+Backspace), the console asks for the password.

A user without a password can log in by pressing Enter, and cannot lock the screen of the desktop.

## Commands

```
useradd <user>       add a user
useradd -a <user>    add an administrator
userdel <user>       remove an account; the home directory stays
passwd               change your password
passwd <user>        set the password of somebody else
su <user>            a shell as another user; exit returns
lock                 lock this console
logout               end the session
```

`passwd` asks for your old password first, if you have one. `useradd`, `userdel` and
`passwd <user>` ask for an administrator ("Changes of the system").

A name has up to 32 characters: `a-z`, `0-9`, `_` and `-`. It begins with a letter. On a disk
without accounts the first one has to be an administrator. The last administrator cannot be removed.

## Forgotten password

Start "ospab.os Recovery" from the boot menu ([Recovery](recovery.md)). It sets a new password for
any user without the old one, and adds an administrator when none can log in.

## Files

| File | Contents |
|---|---|
| `/etc/passwd` | one line per account: `name:x:uid:home:shell:admin` or `...:user`. Readable by everybody |
| `/etc/shadow` | `name:hash`. An empty hash means no password. Closed to every session; the system reads it to check a password |
| `/etc/login.conf` | `autologin = yes` or `no`, `user = <name>` for it, `session = desktop` to start the desktop |
| `/home/<name>/.config/` | settings of programs for this user |
| `/etc/rights/<name>/` | what this user allowed programs for good |

The hash is PBKDF2 with HMAC-SHA-256, 100000 rounds and a random salt of 16 bytes. Systems installed
before accounts had kinds keep their passwords: those accounts are administrators, and the hashes
move to `/etc/shadow` at the next change of an account.

## Limits

- The disk is not encrypted. Whoever can start another system on this computer can read it.
- Changes on a live system are gone after a restart.
- Accounts are known by name. Files have no owner of their own: the place of a file decides who may
  use it.
- An administrator without a password approves with an empty one. Set a password for every
  administrator of a machine that others use.
- The journal of decisions is kept in memory and is gone after a restart.

For programs: system calls 410 and 411 ([System calls](syscall-abi.md)), `liboos::rights`,
`liboos::account`. Code: `src/userspace/plum/account.rs`, `core/rights.rs`.
