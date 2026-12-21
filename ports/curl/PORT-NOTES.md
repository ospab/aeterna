# Native static libcurl SDK

The curl recipe stages the upstream public headers, static libcurl archive,
and pkg-config metadata as well as the curl CLI. This is the existing
OpenSSL-backed configuration; no TLS defaults or CA paths change.

For a consumer, make a scratch SDK staging root containing the contents of
both the curl and OpenSSL stages (preserving their `usr/` hierarchy). Point
pkg-config at that root only:

```sh
export PKG_CONFIG_PATH=
export PKG_CONFIG_LIBDIR="$STAGE/usr/lib/pkgconfig"
export PKG_CONFIG_SYSROOT_DIR="$STAGE"
pkg-config --static --cflags --libs libcurl
```

Pass the output to the native compiler/linker, never the host toolchain.
A statically linked consumer still needs `ca-certificates` and the matching
network/read permissions to verify HTTPS connections in the guest. The
first Git smoke test should run read-only `git ls-remote` against an HTTPS
repository with peer and hostname verification intact; that test is not a
substitute for a clone, commit, push and second-clone round trip against an
explicitly designated disposable repository.

Host-only control: run `python3 ports/curl/tests/git-https-loopback.py`.
It uses stock Git and OpenSSL, binds only to loopback, and creates a
temporary CA and disposable Git repository. It must reject both an
untrusted certificate chain and an incorrect hostname, then clone,
commit, push and verify the resulting commit in a second clone.
This does not establish that the Git port runs in AETERNA.
