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

Save the guest output of `rights log PROGRAM` and run
`bash ports/rights-audit.sh PROGRAM guest.log /home/live` on the build host.
Review its suggested `RIGHTS` before using them in a recipe. The script reports
refusals separately. It only sees actions and programs recorded in the supplied log.

See the recipe guide and list of ports in [English](../docs/en/dev/ports.md) or
[Russian](../docs/ru/dev/ports.md). Native apps follow [`apps/README.md`](../apps/README.md).
The musl overlay in `libc/` builds the common C SDK, not a standalone app. The optional
in-kernel `doomgeneric` integration is not a Tomato port.
