# SSH server

`aeterna-sshd` uses libssh for SSH-2 and starts `/bin/sh` under the AETERNA account
that launched it. The SSH login name must match that account. The server requires
one authorized public key. It accepts both remote commands and an interactive
session with a private terminal. It serves one connection at a time.
The package grants access to the account's home. Use a public key from a
client you trust with that account.

Build the kernel and C SDK from the same checkout, then build
`bash ports/port.sh build aeterna-sshd`. The host needs CMake. Install
`aeterna-sshd-0.1.0.tmt` with Tomato on the guest running the new kernel.
The guest needs RDRAND for key generation. For QEMU, use `-cpu max`.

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
The package does not provide password login, forwarding or file-transfer
subsystems.
