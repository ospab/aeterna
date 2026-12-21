# SPDX-License-Identifier: AGPL-3.0-only
# Run through /bin/sh in the guest. The caller needs no directory write access.
cd / || exit 10
(cd /tmp; pwd) || exit 11
[ "$(pwd)" = / ] || exit 12
sub="$(cd /tmp; pwd)" || exit 13
[ "$sub" = /tmp ] || exit 14
[ "$(pwd)" = / ] || exit 15
echo "PASS: grouped and substituted cd do not leak the working directory"
