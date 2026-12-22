# External ports for ospab.os

Keep one `recipe.sh` per third-party package in `ports/<name>/`. The recipe pins the upstream
release and checksum, records its license, stages files and sets Tomato dependencies. Keep
port-specific patches under `patches/`. Do not commit downloaded source archives or built `.tmt` files.

```sh
bash ports/port.sh list
bash ports/port.sh plan all
bash ports/port.sh build curl wget libpng pngcheck
```

`plan` shows the order without downloading anything. `build` writes packages to `ports/out/`.
Install the package in ospab.os with `tomato install` and run the recipe's guest check. For a
library, run a consumer or a small test program linked against that library.

### Run port checks separately

Do not stage port-only smoke binaries or scripts in ordinary packages. The
optional Testbox package is for system diagnostics; port-specific checks stay
next to their port recipes. After a successful build, native link checks are
available in the build tree (`OOS_WORK` defaults to `/tmp/oos-ports`):

| Port | Test inputs outside the package |
| --- | --- |
| Expat | `$OOS_WORK/expat/src/expat-smoke` |
| libuv | `$OOS_WORK/libuv/src/libuv-smoke` |
| SDL2 | `$OOS_WORK/sdl2/src/sdl2-smoke` |
| SQLite | `$OOS_WORK/sqlite/src/sdk-smoke` and `ports/sqlite/smoke.sql` |
| CPython | `ports/cpython/*-smoke.py` |

For guest validation, copy only the checks you need into a disposable guest
and run them there against the matching build. Do not copy them into the
release package. The new revisions omit them on fresh install. Tomato
currently does not remove dropped paths during an in-place upgrade; when
replacing an older revision, remove it before installing the new one if
dependencies allow, or use a clean test guest.

Save the guest output of `rights log PROGRAM` and run
`bash ports/rights-audit.sh PROGRAM guest.log /home/live` on the build host.
Review its suggested `RIGHTS` before using them in a recipe. The script reports
refusals separately. It only sees actions and programs recorded in the supplied log.

See the recipe guide and list of ports in [English](../docs/en/dev/ports.md) or
[Russian](../docs/ru/dev/ports.md). Native apps follow [`apps/README.md`](../apps/README.md).
The musl overlay in `libc/` builds the common C SDK, not a standalone app. The optional
in-kernel `doomgeneric` integration is not a Tomato port.
