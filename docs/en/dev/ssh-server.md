# SSH server

`aeterna-sshd` uses libssh for SSH-2 and starts `/bin/sh` under the AETERNA account
that launched it. The SSH login name must match that account. The server requires
one authorized public key by default. It accepts both remote commands and an interactive
session with a private terminal. It serves one connection at a time.
The package grants access to the account's home. Use a public key from a
client you trust with that account.

Build the kernel and C SDK from the same checkout, then build
`bash ports/port.sh build aeterna-sshd`. The host needs CMake. Install
`aeterna-sshd-0.3.0.tmt` with Tomato on the guest running the new kernel.
The guest needs RDRAND for key generation. For QEMU, use `-cpu max`.

## Configuration and startup

Save this file as `~/.config/aeterna-sshd/config` for the account that will
host the server. Replace the example IPv4 address with the guest's address.

```ini
address = 192.168.56.101
port = 2222
host_key = host_key
authorized_key = authorized_key
password_authentication = no
```

Password sign-in is off by default. To enable it, first set a nonempty password
for the daemon's local account with `passwd`, then set `password_authentication = yes`
and restart the daemon. The SSH login must still match that account. The same
account password is verified by the kernel without changing or unlocking the local
session. Passwords must be valid UTF-8 and at most 256 bytes for SSH. They are
not stored in the SSH configuration. If an authorized
public-key file is present, key sign-in still works; an absent file is allowed
only when password authentication is enabled. A client gets at most three
password attempts on a connection. Prefer key sign-in for exposed listeners.

Omitted settings use these defaults, with `127.0.0.1` for the address.
Relative key paths are relative to the config directory. Absolute paths and
`~/` paths must also stay inside the account's home. Use one setting per line.
Lines starting with `#` are comments. Invalid, unknown and duplicate settings
prevent startup.

Run `aeterna-sshd --keygen` once and put the client's public key at the
configured `authorized_key` path. Create any custom key parent directories
first. Run `aeterna-sshd` to test the settings. Positional address and port
arguments can override the file for a manual run.

To enable startup at boot, add this line to `/etc/seed.conf` as an administrator.
Replace `alice` with the account that owns the config and keys.

```text
ssh restart@alice /usr/bin/aeterna-sshd
```

On reboot, `seed` starts the service before anyone logs in and restarts it
if it exits. The SSH session uses the selected account's program permissions.
Remove the line and reboot to disable startup.

## Test from VMware Workstation

1. Select **Host-only** for the guest's network adapter. Boot AETERNA, sign in,
   and find the guest IPv4 address with `ip`.
2. On the host, create a client key with `ssh-keygen -t ed25519`.
   Copy the public key line into `~/.config/aeterna-sshd/authorized_key` on
   the guest, after running `aeterna-sshd --keygen` there once. The command
   creates the directory and prints the server key fingerprint.
3. In the guest run `aeterna-sshd GUEST_IP 2222`.
4. From the host run `ssh -p 2222 -i KEY USER@GUEST_IP 'echo SSH_OK'`.
   Compare the fingerprint shown at the first connection with the guest's
   fingerprint before accepting it. Use the same command without
   `'echo SSH_OK'` to open an interactive shell.

`KEY` is the path to the host's private client key without the `.pub`
suffix. `USER` is the account name in the guest. The user's SSH host key
is in `~/.config/aeterna-sshd/host_key`. Keep both private keys in their
respective accounts. Other computers cannot reach the guest on a host-only
network unless the host has explicitly enabled routing.

The server runs in the foreground. Stop it with Ctrl+C in the guest console.
The package does not provide forwarding or file-transfer
subsystems.

The remote shell inherits the daemon's limited account permissions. It can
read the running build with `uname -a` or `tomato system`. The latter shows
the installed version and boot counter only when the process already has
read access to the system package record. `tomato -Qi NAME` and
`tomato -Ql NAME` likewise require access to that package's record.
Other commands that use the privileged kernel bridge, including installing
packages and upgrading the system, are not enabled by SSH login.
