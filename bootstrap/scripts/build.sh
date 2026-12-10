#!/bin/sh

set -e

# to the repository's root, from wherever this is run
case $0 in */*) cd "${0%/*}/.." ;; *) cd .. ;; esac || exit 1

# use rv32i with zicsr, and physical memory protection (pmp), which the
# guard pages of lib/base.fam1's init are made with
: "${CPU:=rv32,zicsr=true,pmp=true,m=false,a=false,f=false,d=false,c=false,\
zawrs=false,zfa=false,zfh=false,zfhmin=false,zcb=false,\
zcd=false,zcf=false,zcmp=false,zcmt=false,zifencei=false}"
: "${MEM:=128M}"

# fresh OUT IN... -- is OUT there, not empty, and newer than every IN?
fresh() {
	[ -z "$BUILD_ALL" ] && [ -s "$1" ] || return 1
        f_out=$1; shift
        for f_in; do [ "$f_in" -nt "$f_out" ] && return 1; done
        return 0
}

# run PROGRAM OUT IN... -- run PROGRAM under QEMU with the INs, one after
# another, as what it reads from the serial port; what it writes is OUT.
# $input, if set, is more for QEMU's command line, for this run only.
# Its exit status is the program's.  bin/build.in is where the input is put
# together; it is left there.
run() {
        r_program=$1; r_out=$2; shift 2
        # the input ends with 4 0x04;
        [ -s bin/end.bin ] || printf '\004\004\004\004' > bin/end.bin
        cat "$@" bin/end.bin > bin/build.in
        qemu-system-riscv32 \
                -machine virt -m "$MEM" -cpu "$CPU" \
                -display none -bios none \
                -chardev file,id=ser0,path="$r_out",input-path=bin/build.in \
                -serial chardev:ser0 $input \
                -device loader,file="$r_program",addr=0x80000000
        r_status=$?; input=
        return $r_status
}

# load PROGRAM OUT IN... -- the same, but neither way through the serial
# port, which takes a byte at a time (some 18 microseconds a byte read
# under QEMU, and 2 written).  The INs are loaded into memory with
# PROGRAM: at 0x80100000, and in the 12 bytes under it the mark
# 0x484D4146 ("FAMH"), their length, and the length's complement, as
# src/fam.S looks for them.  The mark says to write the output to the
# host as well, all at once, by QEMU's semihosting: it comes out on
# QEMU's standard output.  OUT is that, and then whatever PROGRAM wrote
# to the serial port (an error, or all of the output of a program that
# does not look for loaded input).  The serial port gives PROGRAM only
# the 4 0x04, so that such a program ends rather than waits.
# bin/build.in is where the input is put together, and bin/build.serial
# what was written to the serial port; they are left there.
load() {
        l_program=$1; l_out=$2; shift 2
        [ -s bin/end.bin ] || printf '\004\004\004\004' > bin/end.bin
        cat "$@" > bin/build.in
        l_len=$(($(wc -c < bin/build.in)))
        qemu-system-riscv32 \
                -machine virt -m "$MEM" -cpu "$CPU" \
                -display none -bios none \
                -chardev file,id=ser0,path=bin/build.serial,input-path=bin/end.bin \
                -serial chardev:ser0 \
                -semihosting-config enable=on,target=native \
                -device loader,file=bin/build.in,addr=0x80100000,force-raw=on \
                -device loader,addr=0x800FFFF4,data=0x484D4146,data-len=4 \
                -device loader,addr=0x800FFFF8,data=$l_len,data-len=4 \
                -device loader,addr=0x800FFFFC,data=$((~l_len & 0xFFFFFFFF)),data-len=4 \
                -device loader,file="$l_program",addr=0x80000000 \
                > "$l_out"
        l_status=$?
        cat bin/build.serial >> "$l_out"
        return $l_status
}

# made COMMAND... -- run COMMAND, which makes $out.  A program that fails
# exits with 1, its message where its output goes.  Show it, empty $out
# so it is not taken for fresh, and stop.
made() {
        if ! "$@"; then
                echo "build.sh: $out: error:" >&2
                cat "$out" >&2
                : > "$out"
                exit 1
        fi
}

# compile OUT PROGRAM IN... -- make OUT by running PROGRAM over the INs.
# Skipped if OUT is fresh.
compile() {
        out=$1; program=$2; shift 2
        if fresh "$out" "$program" "$@"; then return 0; fi
        echo "Building $* → $out" >&2
        made run "$program" "$out" "$@"
}

# fam OUT IN... -- make OUT by compiling the INs, one after another, with
# bin/fam, the INs loaded (see load).  Skipped if OUT is fresh.
fam() {
        out=$1; shift
        if fresh "$out" bin/fam "$@"; then return 0; fi
        echo "Building $* → $out" >&2
        made load bin/fam "$out" "$@"
}

# pack OUT IN -- make OUT, the fam binary IN packed: it unpacks itself and
# runs.  bin/fampack does it; IN must be a binary the core or the linker
# wrote.  Skipped if OUT is fresh.
pack() {
        compile "$1" bin/fampack "$2"
}

# famc OUT IN -- make OUT by compiling the fam program IN with tools/famc:
# the core compiles it, after lib/use.fam1 (and lib/base.fam1, which that
# names) and the files its `use` statements name.  Skipped if OUT is fresh.
famc() {
        fc_files=$(tools/famc --list "$2") || exit 1
        if fresh "$1" bin/fam tools/famc $fc_files; then return 0; fi
        echo "Building $2 → $1" >&2
        if ! tools/famc -o "$1" "$2"; then
                : > "$1"
                exit 1
        fi
}

# same A B -- stop unless files A and B are the same.  bin/cmp says: it
# reads A and B with the 4 0x04 between them (and after, as run puts), and
# exits with 0 if they are the same.  Neither may hold 4 0x04 in a row, or
# end with one.
same() {
        if ! run bin/cmp bin/cmp.out "$1" bin/end.bin "$2"; then
                echo "build.sh: $1 and $2 differ" >&2
                exit 1
        fi
}

compile bin/fam0	fam0.seed	src/fam0.fam0
compile bin/cmp		fam0.seed	src/cmp.fam0
same	bin/fam0	fam0.seed
compile bin/fam		bin/fam0	src/fam.fam0
