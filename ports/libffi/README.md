# libffi for AETERNA

The Tomato package installs the x86-64 static library, public headers and pkg-config metadata.
For build-time consumers, the same files are staged under `$OOS_WORK/libffi/dest/usr` after
`ports/port.sh build libffi`. Use that directory as the SDK prefix when cross-compiling.

The installed headers expose outbound calls and x86-64 closures. Allocate callbacks with
`ffi_closure_alloc`, prepare them with `ffi_prep_closure_loc`, and call the returned code
pointer. The deprecated in-place preparation APIs return `FFI_BAD_ARGTYPE` because those
APIs expect the closure's writable storage to be callable.

The static archive uses 1,024 prelinked trampolines per process. Each trampoline lives in
the ELF RX segment and reads its callback parameters from the RW, non-executable segment.
The AETERNA ELF loader derives permissions from page-aligned segment flags. Closure
allocation fails with `ENOTSUP` on a CPU without NX and with `ENOMEM` when the pool is full.
Freeing a closure releases its slot. The caller must stop executing the callback before
repreparing or freeing it.

The upstream expandable trampoline allocator needs an RX file mapping placed with
`MAP_FIXED` alongside writable parameters. AETERNA's current libc rejects `MAP_FIXED`
and `mprotect` is a no-op. An expandable pool would require a VMM and libc mapping ABI
that supports that placement and enforces the requested page permissions.

Build the guest smoke program against the staged package from the repository root.

```sh
stage="${OOS_WORK:-/tmp/oos-ports}/libffi/dest/usr"
bash scripts/oos-cc -O2 -I"$stage/include" ports/libffi/smoke.c \
    "$stage/lib/libffi.a" -o "${TMPDIR:-/tmp}/libffi-smoke"
```

Stage the resulting ELF at `/usr/bin/libffi-smoke` in the test ISO's package set. In the
guest, run `/usr/bin/libffi-smoke`. Success is exit status 0 with these two lines.

```text
libffi: mixed and variadic ffi_call passed
libffi: SysV and Win64 callbacks, slot exhaustion and reuse passed
```
