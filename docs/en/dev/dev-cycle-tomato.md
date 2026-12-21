# Native development cycle: Tomato application install and update

Run this on a **fresh, disposable AETERNA live guest** with GNU Make,
TinyCC and its native C SDK. Use a kernel and SDK that preserve the native
working directory across child process startup. Attach a read-only copy of
`tests/dev-cycle` as source media. Do not use a production installation or a
real data disk. The test uses no credentials, network, repository signing,
or system update.

## Build both revisions in AETERNA

With the source media mounted at `/mnt/probe`, run:

```sh
cp -r /mnt/probe/dev-cycle /tmp/dev-cycle-tomato
cd /tmp/dev-cycle-tomato
make -C . -j1 CPPFLAGS='-I . -DREQUIRE_AETERNA' test
cp dev-tally native-v1
```

Look for a successful test and `sum=15`. In the guest editor, change only
the output prefix in `main.c` from `sum=` to `total=`. Run the same Make
command again, and save the new executable:

```sh
make -C . -j1 CPPFLAGS='-I . -DREQUIRE_AETERNA' test
cp dev-tally native-v2
```

The second build must recompile `main.o` and relink `dev-tally`. It must not
recompile `parse.o`, `tally.o` or `test.o`. The output is now `total=15`.
`-C .` and `-I .` name only the fixture directory; use the same command for
both builds. Approve only fixture and native SDK paths when prompted.
Do not grant access to all files or to the network.

## Exercise Tomato

Copy this test body to scratch media as `tomato-app-update.sh`. In the same
guest, run `bash /mnt/probe/tomato-app-update.sh /tmp/dev-cycle-tomato/native-v1 /tmp/dev-cycle-tomato/native-v2`.
Approve the guest's request to change the fixture targets only. The body
refuses to proceed if the package or fixture paths already exist.

```sh
#!/bin/sh
if [ "$#" != 2 ]; then
    echo "usage: bash tomato-app-update.sh NATIVE-V1 NATIVE-V2"
    exit 2
fi
root=/var/tmp/tomato-dev-cycle
exe=/usr/bin/dev-tally
data=/usr/share/dev-tally/data
asset=$data/state
record=/var/lib/tomato/local/dev-tally
if [ -e "$root" ] || [ -e "$exe" ] || [ -e /usr/share/dev-tally ] || [ -e "$record" ]; then
    echo "fixture paths are not fresh"
    exit 2
fi

mkdir -p "$root" "$data" || exit 3
cp "$1" "$exe" || exit 4
echo fixture-v1 > "$asset" || exit 4
tomato --tmt pack dev-tally 1 "$root/v1.tmt" "$exe" "$asset" || exit 4
cp "$2" "$exe" || exit 5
echo fixture-v2 > "$asset" || exit 5
tomato --tmt pack dev-tally 2 "$root/v2.tmt" "$exe" "$asset" || exit 5
echo fixture-v3 > "$asset" || exit 6
tomato --tmt pack dev-tally 3 "$root/v3.tmt" "$exe" "$asset" || exit 6
rm "$exe" "$asset" || exit 6

tomato --tmt verify "$root/v1.tmt" || exit 7
tomato -U "$root/v1.tmt" || exit 7
"$exe" 4 2 9 > "$root/v1.run" || exit 7
grep -Fxq sum=15 "$root/v1.run" || exit 7
grep -Fxq fixture-v1 "$asset" || exit 7
grep -Fxq version=1 "$record" || exit 7
tomato -Ql dev-tally || exit 7

tomato --tmt verify "$root/v2.tmt" || exit 8
tomato -U "$root/v2.tmt" || exit 8
"$exe" 4 2 9 > "$root/v2.run" || exit 8
grep -Fxq total=15 "$root/v2.run" || exit 8
grep -Fxq fixture-v2 "$asset" || exit 8
grep -Fxq version=2 "$record" || exit 8
grep -Fxq "file=$exe" "$record" || exit 8
grep -Fxq "file=$asset" "$record" || exit 8
tomato -Ql dev-tally || exit 8
echo TOMATO_APP_UPGRADE_PASS

rm "$asset" || exit 9
rmdir "$data" || exit 9
echo fixture-blocker > "$data" || exit 9
tomato --tmt verify "$root/v3.tmt" || exit 9
if tomato -U "$root/v3.tmt" > "$root/v3.log" 2>&1; then
    echo "unexpected success installing v3"
    exit 10
fi
cat "$root/v3.log"
grep -Fq "failed to write $asset" "$root/v3.log" || exit 10
if grep -Fq "installed dev-tally 3" "$root/v3.log"; then exit 10; fi
if grep -Fq completed "$root/v3.log"; then exit 10; fi
grep -Fxq version=2 "$record" || exit 10
grep -Fxq fixture-blocker "$data" || exit 10
echo TOMATO_APP_PAYLOAD_FAILURE_PASS
```

Save the guest console or serial log with both `PASS` markers, the exact
source revision and the ISO digest. Discard the guest afterwards. The v3 test
deliberately fails on the second file: an earlier payload write may already
have happened. Inventory staying at v2 is **not** evidence of rollback.
This tests local application packaging, not the signed system update path,
Git HTTPS, or persistence after reboot.
