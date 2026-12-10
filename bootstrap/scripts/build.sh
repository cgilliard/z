#!/bin/sh

# needs: sh (with test -nt), cat, wc, printf, qemu-system-riscv32 (8.2.2 tested)

set -e

# to the repository's root, from wherever this is run
case $0 in */*) cd "${0%/*}/.." ;; *) cd .. ;; esac || exit 1

# the steps, and what they run: fresh, serial, loaded, step, build, famc,
# pack and same
. scripts/steps.sh

build   bin/fam0        fam0.seed       src/fam0.fam0
build   bin/cmp         fam0.seed       src/cmp.fam0
same    bin/fam0        fam0.seed
build   bin/fam         bin/fam0        src/fam.fam0
build   bin/fampack     bin/fam0        src/fampack.fam0

# a program compiled with the stdlib (and its library), as a sample of
# famc; and packed, as a sample of pack (it is no smaller: the unpacker
# is more than packing saves, at this size)
famc    bin/empty       lib/stdlib.fam  tests/empty.fam
pack    bin/empty.packed bin/empty
