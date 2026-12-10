# scripts/steps.sh -- what scripts/build.sh and scripts/test.sh build and
# run with: read by each (`. scripts/steps.sh`), from the repository's
# root.  It needs no more than scripts/build.sh says it does.

# use rv32i with zicsr, and physical memory protection (pmp)
: "${CPU:=rv32,zicsr=true,pmp=true,m=false,a=false,f=false,d=false,c=false,\
zawrs=false,zfa=false,zfh=false,zfhmin=false,zcb=false,\
zcd=false,zcf=false,zcmp=false,zcmt=false,zifencei=false}"
: "${MEM:=128M}"

# fresh OUT IN... -- is OUT there, not empty, and newer than every IN?
# (Never, if BUILD_ALL is set.)
fresh() {
        [ -z "$BUILD_ALL" ] && [ -s "$1" ] || return 1
        f_out=$1; shift
        for f_in; do [ "$f_in" -nt "$f_out" ] && return 1; done
        return 0
}

# serial PROGRAM OUT IN... -- run PROGRAM under QEMU with the INs, one
# after another, as what it reads from the serial port; what it writes is
# OUT.  Its exit status is the program's.  bin/build.in is where the input
# is put together; it is left there.
serial() {
        s_program=$1; s_out=$2; shift 2
        # the input ends with 4 0x04
        [ -s bin/end.bin ] || printf '\004\004\004\004' > bin/end.bin
        cat "$@" bin/end.bin > bin/build.in
        qemu-system-riscv32 \
                -machine virt -m "$MEM" -cpu "$CPU" \
                -display none -bios none \
                -chardev file,id=ser0,path="$s_out",input-path=bin/build.in \
                -serial chardev:ser0 \
                -device loader,file="$s_program",addr=0x80000000
}

# loaded PROGRAM OUT IN... -- the same, but neither way through the serial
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
#
# Each IN after the first has a line before it that names it: a 0x01
# byte, the file's name, and a newline.  The first is the stdlib, when
# PROGRAM is fam, and the others the files of the program: the stdlib's
# reader takes each line as the start of a file, for its errors to say
# where they are (docs/stdlib.md, 4.4).  (fampack is given one IN.)
#
# If FAM_DUMP is set, it is a word that is loaded at 0x800FFFF0 too: the
# stdlib's compiler then writes, as text, and not the program, the
# program's tokens, for 0x534E4B54 ("TKNS"), and its tree, for 0x45455254
# ("TREE") (scripts/test.sh, for NAME.tokens and NAME.tree).  If
# FAM_ISLANDS is set, the word "ISLE" is loaded at 0x800FFFEC: the
# compiler then makes islands of small segments, and relays of each j of
# more than 4 KiB, as it would of a program of megabytes (scripts/test.sh,
# for NAME.islands).
#
# bin/build.in is where the input is put together, and bin/build.serial
# what was written to the serial port; they are left there.
loaded() {
        l_program=$1; l_out=$2; shift 2
        [ -s bin/end.bin ] || printf '\004\004\004\004' > bin/end.bin
        : > bin/build.in
        l_first=1
        for l_in; do
                [ -n "$l_first" ] || printf '\001%s\n' "$l_in" >> bin/build.in
                cat "$l_in" >> bin/build.in
                l_first=
        done
        l_len=$(($(wc -c < bin/build.in)))
        qemu-system-riscv32 \
                -machine virt -m "$MEM" -cpu "$CPU" \
                -display none -bios none \
                -chardev file,id=ser0,path=bin/build.serial,input-path=bin/end.bin \
                -serial chardev:ser0 \
                -semihosting-config enable=on,target=native \
                ${FAM_DUMP:+-device loader,addr=0x800FFFF0,data=$FAM_DUMP,data-len=4} \
                ${FAM_ISLANDS:+-device loader,addr=0x800FFFEC,data=0x454C5349,data-len=4} \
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

# step WAY OUT PROGRAM IN... -- make OUT by running PROGRAM over the INs,
# the way WAY: serial or loaded (see each).  Skipped if OUT is fresh.  A
# program that fails exits with 1, its message where its output goes:
# show it, empty OUT so it is not taken for fresh, and stop.
step() {
        st_way=$1; st_out=$2; st_program=$3; shift 3
        if fresh "$st_out" "$st_program" "$@"; then return 0; fi
        echo "Building $* → $st_out" >&2
        if ! "$st_way" "$st_program" "$st_out" "$@"; then
                echo "build.sh: $st_out: error:" >&2
                cat "$st_out" >&2
                : > "$st_out"
                exit 1
        fi
}

# build OUT PROGRAM IN... -- make OUT by running PROGRAM over the INs,
# through the serial port: for the programs that fam0.seed and fam0 make,
# which know no other way.
build() {
        step serial "$@"
}

# famc OUT STDLIB IN... -- make OUT by compiling the INs, the files of the
# program, with bin/fam and the stdlib STDLIB, all loaded: the library,
# lib/core.fam, after the stdlib and before the INs, as one of the
# program's files, each with the line that names it (see loaded).
famc() {
        c_out=$1; c_stdlib=$2; shift 2
        step loaded "$c_out" bin/fam "$c_stdlib" lib/core.fam "$@"
}

# pack OUT IN -- make OUT, the binary IN packed by bin/fampack, IN loaded:
# a binary that unpacks itself to 0x80001000, and runs there.
pack() {
        step loaded "$1" bin/fampack "$2"
}

# same A B -- stop unless files A and B are the same.  bin/cmp says: it
# reads A and B with the 4 0x04 between them (and after, as serial puts),
# and exits with 0 if they are the same.  Neither may hold 4 0x04 in a
# row, or end with one.
same() {
        if ! serial bin/cmp bin/cmp.out "$1" bin/end.bin "$2"; then
                echo "build.sh: $1 and $2 differ" >&2
                exit 1
        fi
}
