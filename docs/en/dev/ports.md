# Port recipes

A recipe describes how to build a program written by others for ospab.os: where its source is, how
to compile it, which files go into the package. The recipes are in `ports/`. The script
`ports/port.sh` does the rest. Read [Porting a program](porting.md) first: it tells whether the
program can be ported at all.

Recipes are for C programs. Programs in Rust are crates in `apps/`.

## Use a recipe

In WSL or Linux, with `clang`, `lld`, `make`, `patch` and `curl`:

```
scripts/build-libc.sh              # once: the C library
ports/port.sh list                 # what there is
ports/port.sh build lua            # -> ports/out/lua-5.4.7-1.tmt
ports/port.sh build all
```

The source is downloaded into `third_party/` and its SHA-256 is checked. A source that is already
there is not downloaded again. The program is compiled in `/tmp/oos-ports`.

`apps/build.sh`, `apps/build.ps1` and `./build.sh` copy the packages from `ports/out/` to
`apps/dist/`. From there they go to the repository and, if `ISO_PACKAGES` names them, to the ISO.

| Port | Version | License |
|---|---|---|
| `lua` | 5.4.7 | MIT |
| `cpython` | 3.14.11-1 | PSF-2.0 |
| `tcc` | 0.9.27 | LGPL-2.1 |
| `openssl` | 3.5.10 | Apache-2.0 |
| `openssh` | 10.6p2 | OpenSSH |
| `aeterna-sshd` | 0.2.0 | AGPL-3.0-only, libssh LGPL-2.1-or-later |
| `zlib` | 1.4 | Zlib |
| `zstd` | 1.6.0 | BSD-3-Clause |
| `libpng` | 1.6.59 | libpng-2.0 |
| `pngcheck` | 4.0.1 | MIT/X11-style |
| `ca-certificates` | 2026.12.3 | MPL-2.0 |
| `curl` | 8.24.0-1 | curl |
| `wget` | 1.25.0-1 | GPL-3.0-or-later |

Build the downloaders and PNG tools. The runner builds each dependency first and only once:

```sh
bash ports/port.sh plan curl wget libpng pngcheck
bash ports/port.sh build curl wget libpng pngcheck
```

Use `/usr/bin/curl --version` to distinguish the port from AETERNA's built-in `curl`.
Both downloaders depend on the separate `ca-certificates` package, which installs the shared
trust store at `/etc/ssl/cert.pem`. For a private CA, specify its public certificate with
`curl --cacert FILE` or `wget --ca-certificate=FILE`.
The current native builds have no IPv6 support. See [Wget port notes](../../../ports/wget/PORT-NOTES.md).

Build the SSH client with `bash ports/port.sh build openssh`. The package installs
`/usr/bin/ssh` and links OpenSSL statically. Boot Live with `shell=ring3` for the
password prompt. In QEMU, use `-cpu max` so the guest can obtain random bytes.
Create `~/.ssh` and populate `~/.ssh/known_hosts` with the server key verified
through a trusted channel. Try `ssh -4 -T -o StrictHostKeyChecking=yes user@host uname -s`.

This port ships the client for IPv4 and password authentication. Private-key
authentication needs file permission reporting that preserves OpenSSH's checks.
The package has no SSH server, file transfer client or agent.

See [SSH server](ssh-server.md) to accept SSH connections into AETERNA.

The `zlib` build stages `libz.a`, headers and `zlib.pc` under `$OOS_WORK/zlib/dest/usr`
(default `/tmp/oos-ports/zlib/dest/usr`). Both `pngcheck` and `libpng` build against this
target stage. A static libpng client links `libpng16.a` before `libz.a`, and includes headers
from `$OOS_WORK/libpng/dest/usr/include/libpng16`.

`ports/port.sh build zstd` stages the single-threaded `libzstd.a`, headers and `libzstd.pc`
under `$OOS_WORK/zstd/dest/usr`. This package is a static SDK; it does not install a CLI or a
shared library. Add `BUILD_DEPENDS=(zstd)` to a recipe that links the archive.

For CPython, set `CPYTHON_FOR_BUILD` to a host CPython 3.14.11 binary, then run
`ports/port.sh build cpython`. The runner builds zlib first and links it into the interpreter.
This is a static bootstrap without thread creation, dynamically loaded extensions or `pip`.
See [the port notes](../../../ports/cpython/PORT-NOTES.md).

## Write a recipe

```
ports/port.sh new hello            # makes ports/hello/recipe.sh
ports/port.sh scan hello           # builds and looks for missing functions
ports/port.sh build hello
```

A recipe is a shell file:

```bash
VERSION=1.0
REV=0
DESCRIPTION="One line for the package list"
LICENSE=MIT
HOMEPAGE=https://example.org/
URL=https://example.org/hello-1.0.tar.gz
SHA256=...
TRY='hello --version'
DEPENDS=()
BUILD_DEPENDS=()
RIGHTS=()

build() {
    oos_configure --disable-threads
    oos_make
    put -x hello /usr/bin/hello
    put LICENSE /usr/share/licenses/hello
}
```

| Setting | Meaning |
|---|---|
| `VERSION` | Version of the program |
| `REV` | Raise it when only the recipe changes. The package is then `VERSION-REV` |
| `URL`, `SHA256` | The official release archive (HTTPS) and its checksum |
| `TRY` | A command that shows in ospab.os that the port works |
| `DEPENDS` | Runtime package dependencies written to the TMT manifest |
| `BUILD_DEPENDS` | Recipes needed only at build time, e.g. a statically linked SDK |
| `RIGHTS` | What it may do without a question ([Rights](../rights.md)) |
| `SOURCE_KIND` | `tar` (default), or `file` for an unchanged input staged under its filename |
| `NEEDS_LIBC` | `1` (default), or `0` for data-only packages |
| `GUI` | `tui` (default), `gui` or `both` |

`build()` runs in the unpacked source. The first command that fails stops it. It has:

| Name | What |
|---|---|
| `$CC`, `$AR`, `$RANLIB`, `$CFLAGS` | The compiler for ospab.os (`scripts/oos-cc`) and its options |
| `$HOST`, `$JOBS` | Target name for `configure`, number of parallel jobs |
| `$PORT` | The folder of the recipe, for files you add |
| `oos_configure ARGS` | `./configure` with the settings for ospab.os |
| `oos_make ARGS` | `make` with the compiler for ospab.os |
| `put [-x] FILE /path` | Put a file into the package. `-x` is for programs |

Small programs need no `configure`: compile the files directly, as `ports/lua/recipe.sh` does.
`build`, `scan`, and `plan` resolve both types of dependency and reject missing recipes or cycles
before any build. `fetch` downloads only the named recipes. Use `TRY` for a program; test an SDK
with a consumer in the guest rather than treating the presence of a static archive as a runtime test.

Patches are `ports/<name>/patches/*.patch`. They are applied in the order of their names with
`patch -p1`. Keep them small and put changes behind `#ifdef __ospab__`.

## Missing functions

Some functions exist in the C library but always return an error, for example `fork` and `symlink`.
A program that calls them compiles and then does not work. `scan` lists them:

```
[hello] scan: these functions exist but always return an error:
    symlink
```

Look at each one in the source. Often it belongs to a part that can be switched off. `scan` reads the
`.o` files, so compile and link in two steps.

## Before you commit a recipe

- Compare the checksum with the one that the project publishes.
- Install the package and run the `TRY` command in ospab.os. A recipe that only compiles is not done.
- Put the text of the license into the package, in `/usr/share/licenses/<name>`.
- Add the program to the table above and to [Packages](../packages.md).
- Commit the recipe and the patches. Sources and packages stay out of git.
