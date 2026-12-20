# Recovery

Recovery repairs an installed system: a forgotten password, a system update that broke the
start, a damaged file system. Everything in it works without a password. Physical access to
the machine is the boundary: whoever sits at it may use Recovery.

## Enter Recovery

- **From the boot menu.** Choose "ospab.os Recovery". The loader does not remember this choice:
  the next start is a normal one.
- **By itself.** When two starts in a row did not reach the console (a hang, a crash, a power
  cut), the loader selects Recovery, shows the menu with the reason, and the countdown boots it.
  Details: [Boot](boot.md), "Boot counter and automatic rollback".

The live system and the installer have no Recovery: they do not count failed starts.

## What it can do

```
ospab.os Recovery

  1  Reset the password of a user
  2  Add an administrator
  3  Boot the previous kernel (undo the last system update)
  4  Check the disk
  5  Console (as the administrator `live`, without a password)
  6  Restart
  7  Power off
```

| Item | What happens |
|---|---|
| Reset the password | Lists the users. The new password is typed twice. The old one is not needed |
| Add an administrator | For a system whose administrators cannot log in any more |
| Previous kernel | Writes `failed=1` into `UPDATE.ST`: the loader boots `KERNEL.OLD` from then on, as after a failed update. Refused when the installation was never updated. A new `tomato upgrade` installs a new kernel again |
| Check the disk | `fsck` of the root volume |
| Console | The kernel console as `live`, an administrator without a password, as in the live system |
| Restart, Power off | As in the boot menu |

Entering Recovery resets the count of failed starts: after it the system gets two normal tries
again.

## Limits

- The homes of users are not encrypted yet. Whoever can start Recovery can read them from its
  console. Encryption with the password of the owner is planned.
- Recovery runs the kernel of the installation. If that kernel does not start at all, use
  "ospab.os (previous)" in the boot menu, or the live ISO.
- The menu runs before the console services start. It needs a keyboard and the screen of the
  loader, nothing else.
