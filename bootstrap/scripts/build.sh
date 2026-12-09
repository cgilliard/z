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

# compile OUT PROGRAM IN... -- make OUT by running PROGRAM over the INs.
# Skipped if OUT is fresh.
compile() {
        out=$1; program=$2; shift 2
        if fresh "$out" "$program" "$@"; then return 0; fi
        echo "Building $* → $out" >&2
        # A program that fails exits with 1, its message where its output
        # goes.  Show it, empty OUT so it is not taken for fresh, and stop.
        if ! run "$program" "$out" "$@"; then
                echo "build.sh: $out: error:" >&2
                cat "$out" >&2
                : > "$out"
                exit 1
        fi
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
