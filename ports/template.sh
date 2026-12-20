# Recipe for ports/port.sh. Guide: docs/en/dev/ports.md.

VERSION=1.0
# Raise REV when the recipe changes but the version of the program does not.
REV=0
DESCRIPTION="One line for the package list"
LICENSE=MIT
HOMEPAGE=https://example.org/
# The official release, not a branch. Compare the checksum with the one the project publishes.
URL=https://example.org/program-1.0.tar.gz
SHA256=
# A command that shows in ospab.os that the port works.
TRY='program --version'

# Build-only recipes and runtime package dependencies for Tomato.
BUILD_DEPENDS=()
DEPENDS=()
# What the program may do without a question (docs/en/rights.md).
RIGHTS=()

# Runs in the unpacked source. Files for the package go to put [-x] FILE /path/in/the/system.
build() {
    oos_configure --disable-threads
    oos_make
    put -x program /usr/bin/program
    put LICENSE /usr/share/licenses/program
}
