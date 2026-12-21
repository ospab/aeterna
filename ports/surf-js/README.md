# Native Surf JavaScript worker

Build the AETERNA C SDK, then run `bash ports/port.sh build surf-js` and install the
resulting package through Tomato. This is the QuickJS core, not the upstream qjs
CLI. It has no additional Tomato rights and no OS, filesystem, network, Worker,
or file/URL module loader exposed to the script. It does not interpret QuickJS
bytecode or accept program-supplied filenames.

The parent must supply separate private pipes for input and output and must not
inherit additional FDs into the worker. Input is a single UTF-8 source up to
65,536 bytes, ended by EOF; output is at most 16,384 UTF-8 bytes from a JS string.
Default mode evaluates a classic script and returns its completion string.
`--module` evaluates one root module without imports or a job pump and reads
the string `globalThis.__surfResult` after synchronous completion. A separate
`--fixture-graph` mode allows exactly one statically built-in dependency:
`./counter.js` from the fixture entry. It performs no file access, URL resolution,
or network requests. There is no async module completion or browser DOM API.
The separate `--vite-fixture` mode allows only the byte-for-byte bundled
`./view.js` from the checked-in Vite-style test. Surf supplies the local HTML
configuration and entry script; other pages and protocols cannot opt in.
0 = success;
1 = internal or I/O error; 2 = JS exception or execution interrupted; 3 = bad
arguments, source/result limits, or result is not a string. The parent must
discard stdout on nonzero exit and enforce its own full-process deadline covering
blocked I/O, parsing, runtime allocation and cleanup; the worker's one-second
interrupt checks only execution checkpoints. The QuickJS allocator limit is
8 MiB and its stack check is 128 KiB. No DOM/browser APIs are installed.

A separate guest smoke driver is available:
`bash scripts/oos-cc ports/surf-js/smoke.c -o surf-js-smoke`.
Run it after installing `surf-js`, on a disposable test guest.
