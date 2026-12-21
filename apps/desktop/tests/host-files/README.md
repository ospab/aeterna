# Files keyboard regression

Run from outside the AETERNA checkout so Cargo does not pick up its bare-metal target
configuration:

```sh
cargo test --manifest-path /path/to/aeterna/apps/desktop/tests/host-files/Cargo.toml
```

The test drives the actual Files client and text field through window input events.
It supplies a directory-only platform fixture without opening or creating any files.
