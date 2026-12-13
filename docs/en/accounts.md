# Users and login

There is no root user in ospab.os. There are two kinds of accounts:

| | Administrator | User |
|---|---|---|
| Own files in `/home/<name>` | yes | yes |
| Files in `/tmp` and `/mnt` | yes | yes |
| Files of other users | yes | no |
| Settings in `/etc`, programs in `/usr` | yes | read only |
| Install packages, format disks, set the time, change the network | yes | no |
| Add and remove users | yes | no |
| End processes | all | own |

An administrator is not asked for the password before every such action, only before accounts and
passwords are changed.

What a program of the user may do is a second, narrower limit: see [Rights](rights.md).

## Login

- **Console.** It asks `login:` and `password:`. `logout` or `exit` ends the session, and the
  console asks again.
- **Desktop.** Choose the name with the arrow keys or the mouse, type the password, press Enter.
  Tab goes to the buttons: `Console` leaves the desktop for a text console, `Restart` and
  `Power off` do what they say. `Log out` in the prompt returns to this form. If the desktop was
  started from a shell, it returns to the shell instead.
- **Without a question.** The live system starts as `live`, an administrator without a password. An
  installed system does this for one user if `/etc/login.conf` says so.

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
passwd <user>        set the password of somebody else (administrators)
su <user>            a shell as another user; exit returns
lock                 lock this console
logout               end the session
```

`useradd`, `userdel` and `passwd` ask for your own password first, if you have one.

A name has up to 32 characters: `a-z`, `0-9`, `_` and `-`. It begins with a letter. On a disk
without accounts the first one has to be an administrator. The last administrator cannot be removed.

## Forgotten password

Start "ospab.os Recovery" from the boot menu ([Recovery](recovery.md)). It sets a new password for
any user without the old one, and adds an administrator when none can log in.

## Files

| File | Contents |
|---|---|
| `/etc/passwd` | one line per account: `name:x:uid:home:shell:admin` or `...:user`. Readable by everybody |
| `/etc/shadow` | `name:hash`. An empty hash means no password. Closed to users and to all programs except shells and the desktop |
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

For programs: system call 411 ([System calls](syscall-abi.md)), `liboos::account`. Code:
`src/userspace/plum/account.rs`, `core/rights.rs`.
