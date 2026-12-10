# fampack -- pack a fam binary into one that unpacks itself and runs.
#
# This is assembly; tools/s2fam0.py makes src/fampack.fam0 from it, and
# scripts/build.sh builds that with fam0 as bin/fampack.
#
# The binary is loaded into memory with it, as src/fam.S's input is: at
# 0x80100000, with the mark LOADED or HOSTED, its length, and the length's
# complement in the 12 bytes under it (scripts/build.sh's loaded, and
# tools/q32 FILE..., put them so).  Then it is any binary, of that length;
# and with HOSTED, the packed binary is written to the host, all at once,
# by QEMU's semihosting, as src/fam.S writes its output.  A message that it
# is refused goes to the serial port still.
#
# Or it reads the binary from the serial port.  A fam binary (one the linker or
# the core wrote) says in its first 24 bytes how long it is: it starts
#     nop ; j +12 ; <two words> ; auipc gp, HI ; addi gp, gp, LO
# where those last two give gp the address just past the binary.  So N, the
# binary's size, is 16 + HI + LO, and nothing has to say where the input
# ends: what comes after those N bytes is not read.  Anything that does not
# start that way is refused, with a message and exit status 1.
#
# It writes the packed binary:
#     16 bytes   a nop (the mark of a fam binary), a jump over the next two
#                words, the size of the packed data, and N
#     296 bytes  the unpacker (at the end of this file)
#     the rest   the packed data
#
# The packed data is groups of eight items, each group after one byte of
# flags, the first item's flag in the top bit:
#     flag 1     one byte, as it is
#     flag 0     two bytes: a copy of 3 to 18 bytes that came 1 to 4096
#                bytes earlier.  The first byte is the low 8 bits of the
#                distance less 1; the second has the other 4 bits of that
#                in its low half and the length less 3 in its high half.
# The last group may have fewer items, its flags padded with zeros.
#
# For each position the packer tries every distance and takes the longest
# copy, the farthest of those: slow, simple, and enough for binaries of a
# few thousand bytes.
#
# Memory: the input is put at 0x80100000, and the packed binary is made
# just after it (at the next address that is a multiple of 4) before any of
# it is written.  No more than MOST is packed, however it comes, so that
# both are in the 128 MiB the machine has.
#
# A trap (an instruction or an address the machine has not) writes "?\n"
# to the serial port and exits with 1: with no trap vector set, it would
# trap to 0, and again there, and never stop.
#
# There are no calls and no jalr: one loop reads, one writes.
#
# Registers:
#   s0  = where the input is          s1  = N, its size (0 until it is known)
#   s2  = where the packed binary is  s3  = where its packed data is
#   s4  = what to tell the test finisher at the end (exit status 0 or 1)
#   s5  = the UART
#   s6  = where the flags of the group being filled go
#   s7  = the input byte being packed ("here")    s8 = the input's end
#   s9  = the flags of the group being filled     s10 = how many it has
#   a5  = where the next byte of packed data goes
#   s11 = whether the packed binary is written to the host (1) or to the
#         serial port (0)
# ---------------------------------------------------------------------------

.option norelax

.equ    UNPACKER_SIZE, 296              # 74 instructions
.equ    HEAD_SIZE, 16 + UNPACKER_SIZE   # what is before the packed data
.equ    LOADED, 0x494D4146              # "FAMI": the input is loaded
.equ    HOSTED, 0x484D4146              # "FAMH": and the output to the host
.equ    MOST, 0x03000000                # the most that is packed
.equ    BLOCK, 0x800FFF00               # where semihosting's arguments go

    .global _start
_start:
    li      s5, 0x10000000              # UART base
    li      s0, 0x80100000              # where the input goes
    lla     t0, fault                   # a trap: "?", exit 1
    csrw    mtvec, t0
    li      s1, 0                       # N is not known yet
    li      s11, 0                      # written to the serial port
    # loaded already?  the mark, the length, and its complement
    lw      t2, -12(s0)
    li      t3, LOADED
    beq     t2, t3, 1f
    li      t3, HOSTED
    bne     t2, t3, serial
1:  lw      t4, -8(s0)
    lw      t5, -4(s0)
    not     t5, t5
    bne     t4, t5, serial
    beqz    t4, refuse                  # nothing to pack
    li      t5, MOST
    bgtu    t4, t5, refuse              # too much
    sw      zero, -12(s0)               # not to be taken again
    li      t3, HOSTED                  # written to the host?
    sub     t3, t2, t3
    seqz    s11, t3
    mv      s1, t4                      # N: the length loaded
    j       pack
serial:
    mv      t0, s0                      # where the next byte goes
    addi    t1, s0, 24                  # read up to here: the first 24 bytes

# read -- bytes from the serial port to [t0, t1).  It is run twice: for the
# first 24 bytes, and then, N known from them, for the rest.
read:
    beq     t0, t1, read_done
1:  lbu     t2, 5(s5)                   # Line Status Register
    andi    t2, t2, 0x01                # a byte to read?
    beqz    t2, 1b
    lbu     t2, 0(s5)
    sb      t2, 0(t0)
    addi    t0, t0, 1
    j       read
read_done:
    bnez    s1, pack                    # N is known: that was the rest

    # the first 24 bytes: is this a fam binary, and how long is it?
    lw      t2, 0(s0)
    li      t3, 0x00000013              # nop
    bne     t2, t3, refuse
    lw      t2, 4(s0)
    li      t3, 0x00C0006F              # j +12
    bne     t2, t3, refuse
    lw      t4, 16(s0)                  # auipc gp, HI
    slli    t2, t4, 20                  # (its low 12 bits ...
    srli    t2, t2, 20
    li      t3, 0x197                   #  ... are auipc and gp)
    bne     t2, t3, refuse
    lw      t5, 20(s0)                  # addi gp, gp, LO
    slli    t2, t5, 12                  # (its low 20 bits ...
    srli    t2, t2, 12
    li      t3, 0x18193                 #  ... are addi, gp and gp)
    bne     t2, t3, refuse
    srli    t4, t4, 12
    slli    t4, t4, 12                  # HI
    srai    t5, t5, 20                  # LO: its twelve bits have a sign
    add     s1, t4, t5
    addi    s1, s1, 16                  # N = 16 + HI + LO
    li      t3, 24
    bltu    s1, t3, refuse
    li      t3, MOST
    bgtu    s1, t3, refuse              # more than is packed
    add     t1, s0, s1                  # read up to the input's end
    j       read

# fault -- a trap: "?\n" to the serial port, and exit with 1.  Straight
# to the port, and from no memory: the trap may be of an address that
# is not there.
fault:
    li      a0, '?'
1:  lbu     t1, 5(s5)                   # Line Status Register
    andi    t1, t1, 0x20                # room to write a byte?
    beqz    t1, 1b
    sb      a0, 0(s5)
    li      t0, '\n'
    beq     a0, t0, 2f
    mv      a0, t0
    j       1b
2:  li      s4, 0x00013333              # fail, with exit status 1
    j       exit

# refuse -- the input is not a fam binary: say so, and exit with 1.  The
# message is put where the input was, for write to write.
refuse:
    li      t0, 0x706D6166              # "famp"
    sw      t0, 0(s0)
    li      t0, 0x3A6B6361              # "ack:"
    sw      t0, 4(s0)
    li      t0, 0x65687420              # " the"
    sw      t0, 8(s0)
    li      t0, 0x706E6920              # " inp"
    sw      t0, 12(s0)
    li      t0, 0x69207475              # "ut i"
    sw      t0, 16(s0)
    li      t0, 0x6F6E2073              # "s no"
    sw      t0, 20(s0)
    li      t0, 0x20612074              # "t a "
    sw      t0, 24(s0)
    li      t0, 0x206D6166              # "fam "
    sw      t0, 28(s0)
    li      t0, 0x616E6962              # "bina"
    sw      t0, 32(s0)
    li      t0, 0x000A7972              # "ry\n"
    sw      t0, 36(s0)
    mv      a0, s0
    addi    a1, s0, 39
    li      s4, 0x00013333              # fail, with exit status 1
    li      s11, 0                      # (to the serial port, always)
    j       write

# pack -- make the packed binary at s2: its 16 bytes, the unpacker, and
# the packed data.
pack:
    add     s2, s0, s1
    addi    s2, s2, 3
    andi    s2, s2, -4                  # just after the input, word aligned
    li      t0, 0x00000013              # nop
    sw      t0, 0(s2)
    li      t0, 0x00C0006F              # j +12
    sw      t0, 4(s2)
    sw      s1, 12(s2)                  # N (the packed size, at 8, comes later)

    # the unpacker, a word at a time
here:
    .equ    UNPACKER_FROM_HERE, unpacker - here
    auipc   t0, %hi(UNPACKER_FROM_HERE) # t0 = the unpacker in this program
    addi    t0, t0, %lo(UNPACKER_FROM_HERE)
    addi    t1, t0, UNPACKER_SIZE
    addi    t2, s2, 16
2:  lw      t3, 0(t0)
    sw      t3, 0(t2)
    addi    t0, t0, 4
    addi    t2, t2, 4
    bne     t0, t1, 2b

    addi    s3, s2, HEAD_SIZE           # the packed data starts here
    mv      a5, s3
    mv      s7, s0                      # here = the input's start
    add     s8, s0, s1                  # the input's end
    li      s9, 0                       # no flags
    li      s10, 0                      # no items in the group

# One item for each time round: the bytes at here (s7) become either a copy
# or one byte as it is.
pack_loop:
    bgeu    s7, s8, pack_done
    bnez    s10, 1f
    mv      s6, a5                      # a new group: its flags go here,
    addi    a5, a5, 1                   # before its items
1:  sub     t0, s8, s7                  # t0 = max, the longest copy possible:
    li      t1, 18                      # what is left of the input, 18 at most
    bgeu    t1, t0, 2f
    mv      t0, t1
2:  mv      t2, s0                      # t2 = there, a place to copy from:
    sub     t4, s7, s0                  # the farthest is the input's start,
    li      t3, 4096                    # or 4096 back if here is farther in
    bgeu    t3, t4, 3f
    sub     t2, s7, t3
3:  li      a0, 0                       # a0 = best, the longest copy found
                                        # a1 = where it is from
try:
    bgeu    t2, s7, tried               # every there before here
    li      t5, 0                       # t5 = how many bytes are the same
4:  bgeu    t5, t0, 5f
    add     t6, t2, t5
    lbu     t6, 0(t6)
    add     a2, s7, t5
    lbu     a2, 0(a2)
    bne     t6, a2, 5f
    addi    t5, t5, 1
    j       4b
5:  bgeu    a0, t5, 6f                  # longer than the best?  (So of the
    mv      a0, t5                      # longest, the first tried is kept:
    mv      a1, t2                      # the farthest.)
6:  addi    t2, t2, 1
    j       try
tried:
    slli    s9, s9, 1                   # room for this item's flag
    li      t3, 3
    bgeu    a0, t3, copy
    ori     s9, s9, 1                   # flag 1: one byte, as it is
    lbu     t3, 0(s7)
    sb      t3, 0(a5)
    addi    a5, a5, 1
    addi    s7, s7, 1
    j       item_done
copy:                                   # flag 0: a copy
    sub     t3, s7, a1
    addi    t3, t3, -1                  # the distance, less 1
    sb      t3, 0(a5)                   # its low 8 bits
    srli    t3, t3, 8
    andi    t3, t3, 15                  # its other 4 bits, in the low half
    addi    t4, a0, -3
    slli    t4, t4, 4                   # the length less 3, in the high half
    or      t3, t3, t4
    sb      t3, 1(a5)
    addi    a5, a5, 2
    add     s7, s7, a0
item_done:
    addi    s10, s10, 1
    li      t3, 8
    bne     s10, t3, pack_loop
    sb      s9, 0(s6)                   # the group is full: its flags
    li      s9, 0
    li      s10, 0
    j       pack_loop
pack_done:
    beqz    s10, 1f                     # a last group that is not full:
    li      t3, 8
    sub     t3, t3, s10
    sll     s9, s9, t3                  # its flags, padded with zeros
    sb      s9, 0(s6)
1:  sub     t3, a5, s3
    sw      t3, 8(s2)                   # the size of the packed data
    mv      a0, s2
    mv      a1, a5
    li      s4, 0x5555                  # shutdown, with exit status 0

# write -- the bytes [a0, a1) to the serial port, or to the host; then
# exit, with s4.
write:
    bnez    s11, host
    beq     a0, a1, exit
1:  lbu     t1, 5(s5)                   # Line Status Register
    andi    t1, t1, 0x20                # room to write a byte?
    beqz    t1, 1b
    lbu     t2, 0(a0)
    sb      t2, 0(s5)
    addi    a0, a0, 1
    j       write
exit:
    li      t0, 0x100000                # SiFive test finisher
    sw      s4, 0(t0)
1:  j       1b                          # spin until QEMU exits

# host -- the bytes [a0, a1) to the host, by semihosting: QEMU's standard
# output opened (SYS_OPEN of ":tt", to write), and all of them written to
# it at once (SYS_WRITE).  Each call is a0 the call, a1 its arguments (at
# BLOCK, with the name), then the three instructions QEMU knows a call by;
# a0 is its answer.  Then exit, with s4; or with 1, if a call failed.
host:
    mv      t3, a0                      # what is written
    mv      t4, a1
    li      t0, BLOCK
    li      t1, 0x0074743A              # ":tt", and its NUL
    sw      t1, 0(t0)
    sw      t0, 4(t0)                   # SYS_OPEN: the name,
    li      t1, 4                       #   "w",
    sw      t1, 8(t0)
    li      t1, 3                       #   the name's length
    sw      t1, 12(t0)
    li      a0, 0x01
    addi    a1, t0, 4
    slli    zero, zero, 0x1f
    ebreak
    srai    zero, zero, 7
    bltz    a0, host_failed             # not opened
    sw      a0, 4(t0)                   # SYS_WRITE: the handle,
    sw      t3, 8(t0)                   #   the bytes,
    sub     t1, t4, t3                  #   how many
    sw      t1, 12(t0)
    li      a0, 0x05
    addi    a1, t0, 4
    slli    zero, zero, 0x1f
    ebreak
    srai    zero, zero, 7
    bnez    a0, host_failed             # not all of them written
    j       exit
host_failed:
    li      s4, 0x00013333              # fail, with exit status 1
    j       exit

# The unpacker: not run here, but copied into every packed binary, where it
# is at 0x80000010 (the addresses beside it are its own, from 0x80000000).
# It copies the packed data out of the way, to just past where the unpacked
# binary and the packed one both end; unpacks it to 0x80001000; clears the
# copy, so the memory after the binary is zero as it would be had the binary
# been loaded as it is; and jumps to 0x80001000.  So what is packed must run
# at that address (a fam binary runs anywhere), and the machine needs little
# more memory than the binary and twice its packed data.  A hart other than
# the first waits for the word "FAM!" in place of the packed size at
# 0x80000008, which the first writes when it is done, and then jumps too.
# Its jumps are relative: like all else here it has no jalr.  It leaves a1
# alone: that is the address of the device tree, which the startup code of
# what is packed sizes memory from.
unpacker:
    csrr    t0, mhartid                 # 010
    beqz    t0, u_first                 # 014
u_wait:
    lui     t0, 0x80000                 # 018
    lw      t1, 8(t0)                   # 01c  the word at 0x80000008
    lui     t2, 0x214d4                 # 020
    addi    t2, t2, 326                 # 024  "FAM!"
    bne     t1, t2, u_wait              # 028
    fence                               # 02c
    j       . + 0xFD0                   # 030  to 0x80001000
u_first:
    lui     t0, 0x80000                 # 034
    lw      t1, 8(t0)                   # 038  the size of the packed data
    lw      t2, 12(t0)                  # 03c  N
    lui     a7, 0x80001                 # 040
    add     a7, a7, t2                  # 044
    add     a7, a7, t1                  # 048
    addi    a7, a7, 3                   # 04c
    andi    a7, a7, -4                  # 050  a7 = where the copy goes
    addi    t2, t0, HEAD_SIZE           # 054  the packed data
    mv      t3, a7                      # 058
    add     t4, t2, t1                  # 05c
u_move:
    beq     t2, t4, u_moved             # 060
    lbu     a0, 0(t2)                   # 064
    sb      a0, 0(t3)                   # 068
    addi    t2, t2, 1                   # 06c
    addi    t3, t3, 1                   # 070
    j       u_move                      # 074
u_moved:
    lw      t1, 12(t0)                  # 078  N
    mv      t2, a7                      # 07c  t2 = where we are in the copy
    lui     t3, 0x80001                 # 080  t3 = and in what is unpacked
    add     t4, t3, t1                  # 084  t4 = where that ends
    li      t5, 0                       # 088  t5 = flags
    li      t6, 0                       # 08c  t6 = flags not used yet
u_item:
    beq     t3, t4, u_clear             # 090
    bnez    t6, u_flag                  # 094
    lbu     t5, 0(t2)                   # 098  a new group's flags
    addi    t2, t2, 1                   # 09c
    li      t6, 8                       # 0a0
u_flag:
    andi    a0, t5, 128                 # 0a4
    slli    t5, t5, 1                   # 0a8
    addi    t6, t6, -1                  # 0ac
    beqz    a0, u_copy                  # 0b0
    lbu     a0, 0(t2)                   # 0b4  flag 1: one byte, as it is
    sb      a0, 0(t3)                   # 0b8
    addi    t2, t2, 1                   # 0bc
    addi    t3, t3, 1                   # 0c0
    j       u_item                      # 0c4
u_copy:
    lbu     a6, 0(t2)                   # 0c8  flag 0: a copy
    lbu     a2, 1(t2)                   # 0cc
    addi    t2, t2, 2                   # 0d0
    andi    a3, a2, 15                  # 0d4
    slli    a3, a3, 8                   # 0d8
    or      a6, a6, a3                  # 0dc
    addi    a6, a6, 1                   # 0e0  a6 = the distance
    srli    a3, a2, 4                   # 0e4
    addi    a3, a3, 3                   # 0e8  a3 = the length
    sub     a4, t3, a6                  # 0ec  a4 = where to copy from
u_byte:
    beqz    a3, u_item                  # 0f0
    lbu     a5, 0(a4)                   # 0f4
    sb      a5, 0(t3)                   # 0f8
    addi    a4, a4, 1                   # 0fc
    addi    t3, t3, 1                   # 100
    addi    a3, a3, -1                  # 104
    j       u_byte                      # 108
u_clear:
    lw      t1, 8(t0)                   # 10c  the size of the packed data
    add     t1, a7, t1                  # 110
u_zero:
    beq     a7, t1, u_done              # 114
    sb      zero, 0(a7)                 # 118
    addi    a7, a7, 1                   # 11c
    j       u_zero                      # 120
u_done:
    fence                               # 124
    lui     t1, 0x214d4                 # 128
    addi    t1, t1, 326                 # 12c  "FAM!"
    sw      t1, 8(t0)                   # 130
    j       . + 0xECC                   # 134  to 0x80001000

# The unpacker is copied as UNPACKER_SIZE bytes, and the packed data
# comes after them: it may be no longer, or the assembler stops here
# ("attempt to move .org backwards").  One that is shorter is made that
# long with zeros, which it never runs.
    .org    unpacker + UNPACKER_SIZE
