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

Use the fixture's optional `--trace-client` to see which child commands
stock Git uses. On the tested Git build, clone uses the HTTPS helper,
`index-pack` and `rev-list`; push uses the HTTPS helper, `send-pack` and
`pack-objects`. They inherit the parent's working directory in this test.
Consequently the native port needs working-directory inheritance as well as
pipe actions and wait status; launching the remote helper alone does not
exercise pack processing. The current AETERNA SDK inherits a kernel-validated
working directory and implements child-only `posix_spawn_file_actions_addchdir_np`.
Use an SDK and kernel from the same source revision when testing this.

A small real consumer checks that the staged headers match the linked
library, TLS support uses OpenSSL, and the easy interface can be initialized.
With the combined staging root and pkg-config environment above:

```sh
bash scripts/oos-cc -Wall -Wextra -Werror ports/curl/tests/native-sdk-smoke.c \
  $(pkg-config --static --cflags --libs libcurl) -o curl-sdk-smoke
```

This checks linkage; running `curl-sdk-smoke` in AETERNA tests initialization
only. A real request with a verified certificate is still required.

## Native loopback TLS fixture

On the build host, create disposable test certificates with
`bash ports/curl/tests/make-native-tls-fixture.sh`. With the same target
pkg-config environment, compile the two guest binaries:

```sh
bash scripts/oos-cc -Wall -Wextra -Werror ports/curl/tests/native-tls-server.c \
  $(pkg-config --static --cflags --libs openssl) -o tls-server
bash scripts/oos-cc -Wall -Wextra -Werror ports/curl/tests/native-tls-client.c \
  $(pkg-config --static --cflags --libs libcurl) -o tls-client
```

Mount a disposable fixture disk read-only at `/mnt/probe` in AETERNA with
the two binaries, `ca.pem`, `bad.pem`, `server.pem` and `test-key.pem`.
Run `/mnt/probe/tls-client` and allow only the one-time requests to read
the fixture assets and use networking. It starts the native TLS server
bound exclusively to `127.0.0.1:8443`; no virtual NIC or external service
is needed. The guest clock must agree with the fixture's short validity
window and the guest CPU must provide the OS entropy source.

The client checks a trusted CA and matching name, then a different name
and an unrelated CA. The latter two must return libcurl error 60; the
server must serve exactly one real HTTP request. This checks native TLS
verification, not Git or the physical network.
