# GNU Wget on ospab.os

This build uses the upstream GNU Wget source and a native static OpenSSL library.
The upstream certificate and hostname checks remain enabled. OpenSSL uses the
system trust store under `/etc/ssl`. The `ca-certificates` package installs the
shared bundle at `/etc/ssl/cert.pem`. To trust a separate private CA for a specific
server, pass its public certificate with `--ca-certificate=FILE`.
Version output describes the target toolchain and linked libraries without recording host paths.

This build uses IPv4 only. It does not include IRI, PCRE, PSL, zlib or NTLM
support. Leave cookies disabled (`--no-cookies`) where PSL-aware matching is
needed. Wget has signal-based timeouts, while the native C library does not
implement signal delivery or interval timers. Do not rely on every Wget
timeout option on this target yet.
