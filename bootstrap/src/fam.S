# fam -- the seed compiler.
#
# Reads source from the serial port up to an EOT byte (0x04), compiles it,
# writes the output to the serial port and exits 0.  On any error it
# prints "?\n" and exits 1.
#
# Or the source is loaded into memory with the core, at INPUT, and is
# not read: the 12 bytes before INPUT hold a mark, the source's length,
# and the length's complement (tools/q32 FILE... and scripts/build.sh's
# load put them so).  The mark is LOADED, or HOSTED if the output is to
# be written to the host as well: in one go, by QEMU's semihosting (with
# -semihosting-config enable=on,target=native), to QEMU's own standard
# output.  Under QEMU the serial port takes a byte at a time, some 18
# microseconds a byte read and 2 written; loaded and written to the host,
# a megabyte costs some milliseconds.  Memory that holds other things
# only matches all three by a chance of one in 2^64; the mark is cleared
# once taken.  On an error, "?\n" is written to the serial port still.
# (A core that is not told HOSTED never makes the semihosting call,
# which, where there is no host to take it, traps.)
#
# Tokens are separated by bytes <= 0x20.  The core knows:
#
#   :I name   open an immediate: emits now go to the code area
#   :I        (inside one) close it: append `j main_loop`, define `name`
#   ,         pop a value and emit it (4 bytes) to the current target
#   XXXXXXXX  exactly 8 of 0-9 A-F: push the value -- only until `???`
#             is defined
#
# Any other token runs the immediate of that name -- also inside an `:I`
# body, where it runs while the body is compiled.  A token that names
# nothing runs the handler: the built-in hex parser, or `???` once it is
# defined.  When the input runs out, the handler runs once more with
# a0 = 1; if it moves the input position back before the end, compiling
# continues, otherwise the core finishes.  Redefining a name replaces it.
#
# No jalr, no ret.  The core reaches an immediate by patching one `j`
# (tramp) and running it; every immediate ends with the `j main_loop`
# that closing `:I` appends.  Everything is in jal range of everything
# else: the code area is CODE_AREA..INPUT, under 1 MiB from the core.
#
# Running code it has just written: the core stores immediates' code and
# the tramp `j`, then executes them.  RISC-V only promises that instruction
# fetch sees those stores after `fence.i` (Zifencei, not in rv32i).  The
# core assumes, instead, that stores are visible to fetch after a taken
# jump -- true of cores without an instruction cache, which discard what
# they fetched ahead when they jump.  The one way into written code is the
# `j tramp` in `invoke`.  On a core with an instruction cache, uncomment
# the `fence.i` there (it needs Zifencei; a core without it may trap on
# it), or put the board's own cache flush in its place.
#
# Memory is not assumed to start zeroed: the core sets every field it
# reads.  The exit is the QEMU virt test finisher; on a board, the store
# to FINISHER does whatever that address does, and the core then spins.
#
# A trap -- an instruction the machine does not have, a load or store it
# cannot make, an `ebreak` with no host to take it -- goes to `die`:
# "?\n", exit 1.  So does one in an immediate.  (With no trap vector set,
# the machine would trap to 0, and again there, and never stop.)  Setting
# it takes Zicsr, which the machine fam is run on has.
#
# Every region has a limit.  The input is checked as it is read; the
# output, code area, dictionary and value stack are checked each time
# control comes back to the main loop -- after `,`, `:I`, and every
# immediate, which may move the pointers itself.  Out of room: "?\n",
# exit 1.  (An immediate that writes past a limit has done so by then;
# the core stops before using anything it wrote.)
#
# Immediates run with:
#   a0      0, or 1 for the handler's end-of-input call
#   sp      a stack, for their own use
# They may change any register (the core keeps nothing in registers) and
# must not return: they end by reaching the end of their body.  The
# core's state is the data below, which they may read and write.
#
# What an immediate is to keep to, that the core does not check:
#   - sp is as it found it when it ends.  The core sets sp once, and
#     never again; nothing bounds it.
#   - The input is not written over.  The names in the dictionary are
#     where their tokens are, in the input.
#   - The memory from 0x85000000 up to the stack is the immediates' own:
#     the core never uses it.  A stdlib keeps what it makes there.
# And of the machine: at least 128 MiB of memory at 0x80000000 (the map
# below), and one hart.
#
# ctx, at CTX:
#   +0   target   address of the pointer `,` writes through: ctx+4
#                 (output), or ctx+8 (code area) inside an `:I` body
#   +4   out      next free byte of the output
#   +8   code     next free byte of the code area
#   +12  dsp      value stack: next free slot (grows up from DSTACK)
#   +16  pos      input position
#   +20  end      input end
#   +24  tok      current token: address
#   +28  toklen   current token: length
#   +32  handler  the `j` tramp is patched with to run the handler
#   +36  root     dictionary: root node (0 = empty)
#   +40  dfree    dictionary: next free node
#
# Dictionary node (a binary search tree; names compared bytewise, then
# by length):
#   +0 name  +4 length  +8 left  +12 right  +16 code  +20 its tramp `j`
#
# Memory (MEM=128M):
#   0x80000000  the core           0x83000000  dictionary nodes
#   0x80010000  code area          0x84000000  ctx; 0x84000100 value stack
#   0x80100000  input              0x85000000  the immediates', up to the stack
#               (mark, length, complement just under it, if loaded)
#   0x82000000  output             0x88000000  top of sp

	.equ UART,       0x10000000
	.equ FINISHER,   0x100000          # SiFive test finisher

	.equ CODE_AREA,  0x80010000
	.equ INPUT,      0x80100000        # = end of the code area
	.equ OUTPUT,     0x82000000        # = end of the input
	.equ DICT,       0x83000000        # = end of the output
	.equ CTX,        0x84000000        # = end of the dictionary
	.equ DSTACK,     0x84000100
	.equ DSTACK_END, 0x85000000
	.equ STACK_TOP,  0x88000000
	.equ LOADED,     0x494D4146        # "FAMI": the input is loaded
	.equ HOSTED,     0x484D4146        # "FAMH": and the output to the host

	.equ TARGET,     0
	.equ OUT,        4
	.equ CODE,       8
	.equ DSP,        12
	.equ POS,        16
	.equ END,        20
	.equ TOK,        24
	.equ TOKLEN,     28
	.equ HANDLER,    32
	.equ ROOT,       36
	.equ DFREE,      40
	.equ WANTNAME,   44                # private: the next token names an :I
	.equ ENDED,      48                # private: end-of-input call made
	.equ NAME,       52                # private: the open :I's name,
	.equ NAMELEN,    56                #   its length,
	.equ START,      60                #   and where its code starts
	.equ HOST,       64                # private: the output to the host

	.equ N_NAME,     0
	.equ N_LEN,      4
	.equ N_LEFT,     8
	.equ N_RIGHT,    12
	.equ N_CODE,     16
	.equ N_JUMP,     20
	.equ N_SIZE,     24

	.global _start
_start:
	lla     t0, die                     # a trap: "?", exit 1
	csrw    mtvec, t0
	li      sp, STACK_TOP
	li      s0, CTX
	addi    t0, s0, OUT
	sw      t0, TARGET(s0)
	li      t0, OUTPUT
	sw      t0, OUT(s0)
	li      t0, CODE_AREA
	sw      t0, CODE(s0)
	li      t0, DSTACK
	sw      t0, DSP(s0)
	li      t0, DICT
	sw      t0, DFREE(s0)
	lla     t0, tramp                   # tramp starts as `j builtin_hex`
	lw      t0, 0(t0)
	sw      t0, HANDLER(s0)
	sw      zero, ROOT(s0)
	sw      zero, WANTNAME(s0)
	sw      zero, ENDED(s0)
	sw      zero, HOST(s0)

	li      t0, INPUT
	sw      t0, POS(s0)
	li      t4, OUTPUT                  # the input's limit

	lw      t1, -12(t0)                 # loaded already? the mark,
	li      t2, LOADED
	beq     t1, t2, 4f
	li      t2, HOSTED
	bne     t1, t2, 3f
4:	lw      t3, -8(t0)                  # the length,
	lw      t2, -4(t0)                  # and the length's complement
	not     t2, t2
	bne     t3, t2, 3f
	li      t2, OUTPUT - INPUT
	bgtu    t3, t2, die                 # input too big
	sw      zero, -12(t0)               # not to be taken again
	li      t2, HOSTED                  # the output to the host?
	sub     t1, t1, t2
	seqz    t1, t1
	sw      t1, HOST(s0)
	add     t0, t0, t3
	j       2f

3:	li      t1, UART                    # else read it, up to EOT
	li      t2, 0x04
1:	lbu     t3, 5(t1)                   # LSR: data ready?
	andi    t3, t3, 1
	beqz    t3, 1b
	lbu     t3, 0(t1)
	beq     t3, t2, 2f
	bgeu    t0, t4, die                 # input too big
	sb      t3, 0(t0)
	addi    t0, t0, 1
	j       1b
2:	sw      t0, END(s0)

main_loop:
	li      s0, CTX
	lw      t0, OUT(s0)                 # every region within its limit?
	li      t1, DICT
	bgtu    t0, t1, die
	lw      t0, CODE(s0)
	li      t1, INPUT
	bgtu    t0, t1, die
	lw      t0, DFREE(s0)
	li      t1, CTX
	bgtu    t0, t1, die
	lw      t0, DSP(s0)
	li      t1, DSTACK
	bltu    t0, t1, die
	li      t1, DSTACK_END
	bgtu    t0, t1, die

	lw      t0, POS(s0)
	lw      t1, END(s0)
	li      t2, ' '
1:	bgeu    t0, t1, at_end              # skip separators
	lbu     t3, 0(t0)
	bgtu    t3, t2, 2f
	addi    t0, t0, 1
	j       1b
2:	mv      a0, t0                      # the token: a0, length a1
3:	addi    t0, t0, 1
	bgeu    t0, t1, 4f
	lbu     t3, 0(t0)
	bgtu    t3, t2, 3b
4:	sw      t0, POS(s0)
	sub     a1, t0, a0
	sw      a0, TOK(s0)
	sw      a1, TOKLEN(s0)
	sw      zero, ENDED(s0)

	lw      t0, WANTNAME(s0)            # the name after `:I`?
	beqz    t0, 5f
	sw      zero, WANTNAME(s0)
	sw      a0, NAME(s0)
	sw      a1, NAMELEN(s0)
	lw      t0, CODE(s0)
	sw      t0, START(s0)
	addi    t0, s0, CODE
	sw      t0, TARGET(s0)
	j       main_loop

5:	li      t0, 1                       # ","
	bne     a1, t0, 6f
	lbu     t1, 0(a0)
	li      t2, ','
	beq     t1, t2, comma
	j       lookup
6:	li      t0, 2                       # ":I"
	bne     a1, t0, lookup
	lbu     t1, 0(a0)
	li      t2, ':'
	bne     t1, t2, lookup
	lbu     t1, 1(a0)
	li      t2, 'I'
	bne     t1, t2, lookup
	lw      t0, TARGET(s0)
	addi    t1, s0, CODE
	beq     t0, t1, close
	li      t0, 1                       # open
	sw      t0, WANTNAME(s0)
	j       main_loop

lookup:
	li      s1, 0                       # walk for a token
# walk: find a0/a1 (name) in the tree.  Ends with a5 = the link that
# holds or would hold it, a4 = its node or 0.  Then s1 says where to go:
# 0 = run it (a token), 1 = close_link (closing :I).
walk:
	addi    a5, s0, ROOT
1:	lw      a4, 0(a5)
	beqz    a4, 5f
	lw      a2, N_NAME(a4)
	lw      a3, N_LEN(a4)
	mv      t0, a1                      # compare min(a1, a3) bytes
	bgeu    a3, a1, 2f
	mv      t0, a3
2:	mv      t4, a0
	mv      t5, a2
3:	beqz    t0, 4f
	lbu     t1, 0(t4)
	lbu     t2, 0(t5)
	addi    t4, t4, 1
	addi    t5, t5, 1
	addi    t0, t0, -1
	beq     t1, t2, 3b
	sub     t1, t1, t2
	j       6f
4:	sub     t1, a1, a3                  # equal so far: by length
6:	beqz    t1, 5f
	addi    a5, a4, N_LEFT
	bltz    t1, 1b
	addi    a5, a4, N_RIGHT
	j       1b
5:	bnez    s1, close_link
	lw      t0, HANDLER(s0)             # unknown: the handler
	beqz    a4, 7f
	lw      t0, N_JUMP(a4)              # known: the immediate
7:	li      a0, 0
# invoke: run the immediate whose tramp `j` is in t0, with a0 set.
invoke:
	lla     t1, tramp
	sw      t0, 0(t1)
	# fence.i                           # a core with an instruction cache:
	                                    #   see "Running code it has just
	                                    #   written" at the top
	j       tramp                       # a taken jump: fetch sees the store
tramp:
	j       builtin_hex                 # patched before each use

at_end:
	lw      t0, ENDED(s0)               # the handler has had its call
	bnez    t0, finish
	li      t0, 1
	sw      t0, ENDED(s0)
	lw      t0, HANDLER(s0)
	li      a0, 1
	j       invoke

comma:
	lw      t0, DSP(s0)
	li      t1, DSTACK
	beq     t0, t1, die                 # nothing to emit
	addi    t0, t0, -4
	sw      t0, DSP(s0)
	lw      t2, 0(t0)
	lw      t0, TARGET(s0)
	lw      t1, 0(t0)
	sw      t2, 0(t1)
	addi    t1, t1, 4
	sw      t1, 0(t0)
	j       main_loop

close:
	li      s2, 0                       # append `j main_loop`
	lw      a1, CODE(s0)
	lla     a2, main_loop
	j       enc
enc0:	lw      t1, CODE(s0)
	sw      a0, 0(t1)
	addi    t1, t1, 4
	sw      t1, CODE(s0)
	li      s2, 1                       # the tramp `j` that reaches it
	lla     a1, tramp
	lw      a2, START(s0)
	j       enc
enc1:	mv      s3, a0
	lw      a0, NAME(s0)                # find its place in the tree
	lw      a1, NAMELEN(s0)
	li      s1, 1
	j       walk
close_link:
	bnez    a4, 1f                      # new name: a new node
	lw      a4, DFREE(s0)
	addi    t0, a4, N_SIZE
	sw      t0, DFREE(s0)
	sw      a4, 0(a5)
	sw      a0, N_NAME(a4)
	sw      a1, N_LEN(a4)
	sw      zero, N_LEFT(a4)
	sw      zero, N_RIGHT(a4)
1:	lw      t0, START(s0)
	sw      t0, N_CODE(a4)
	sw      s3, N_JUMP(a4)
	li      t0, 3                       # "???" becomes the handler
	bne     a1, t0, 2f
	li      t1, '?'
	lbu     t0, 0(a0)
	bne     t0, t1, 2f
	lbu     t0, 1(a0)
	bne     t0, t1, 2f
	lbu     t0, 2(a0)
	bne     t0, t1, 2f
	sw      s3, HANDLER(s0)
2:	addi    t0, s0, OUT
	sw      t0, TARGET(s0)
	j       main_loop

# enc: a0 = `jal x0, a2 - a1`.  Back to enc0 or enc1 by s2.
enc:
	sub     t0, a2, a1
	srli    t1, t0, 20                  # imm[20]    -> bit 31
	andi    t1, t1, 1
	slli    a0, t1, 31
	srli    t1, t0, 1                   # imm[10:1]  -> bits 30:21
	andi    t1, t1, 0x3ff
	slli    t1, t1, 21
	or      a0, a0, t1
	srli    t1, t0, 11                  # imm[11]    -> bit 20
	andi    t1, t1, 1
	slli    t1, t1, 20
	or      a0, a0, t1
	srli    t1, t0, 12                  # imm[19:12] -> bits 19:12
	andi    t1, t1, 0xff
	slli    t1, t1, 12
	or      a0, a0, t1
	ori     a0, a0, 0x6f
	beqz    s2, enc0
	j       enc1

# The handler until `???` is defined: push an 8-digit hex token.
builtin_hex:
	bnez    a0, main_loop               # end of input: nothing to do
	li      s0, CTX
	lw      a1, TOK(s0)
	lw      a2, TOKLEN(s0)
	li      t0, 8
	bne     a2, t0, die
	add     t4, a1, a2
	li      t3, 0
1:	lbu     t1, 0(a1)
	addi    t1, t1, -'0'                # 0-9
	li      t2, 10
	bltu    t1, t2, 2f
	addi    t1, t1, '0' - 'A'           # A-F
	li      t2, 6
	bgeu    t1, t2, die
	addi    t1, t1, 10
2:	slli    t3, t3, 4
	or      t3, t3, t1
	addi    a1, a1, 1
	bne     a1, t4, 1b
	lw      t0, DSP(s0)
	sw      t3, 0(t0)
	addi    t0, t0, 4
	sw      t0, DSP(s0)
	j       main_loop

finish:
	lw      t0, WANTNAME(s0)            # an :I left open
	bnez    t0, die
	lw      t0, TARGET(s0)
	addi    t1, s0, CODE
	beq     t0, t1, die
	lw      t0, DSP(s0)                 # a value never emitted
	li      t1, DSTACK
	bne     t0, t1, die
	li      t0, OUTPUT                  # write the output
	lw      t1, OUT(s0)
	lw      t2, HOST(s0)
	bnez    t2, host
	li      t2, UART
1:	bgeu    t0, t1, 3f
	lbu     a0, 0(t0)
2:	lbu     t3, 5(t2)                   # LSR: room to send?
	andi    t3, t3, 0x20
	beqz    t3, 2b
	sb      a0, 0(t2)
	addi    t0, t0, 1
	j       1b
3:	li      t1, 0x5555                  # exit 0
	j       exit

# The output to the host, by semihosting: QEMU's standard output opened
# (SYS_OPEN of ":tt", to write), and all of it written to that at once
# (SYS_WRITE).  Each call is a0 the call, a1 its arguments, then the
# three instructions QEMU knows a call by; a0 is its answer.  The name
# and the arguments are put on the stack, as words: no data in the core.
host:
	addi    sp, sp, -16
	li      t3, 0x0074743A              # ":tt", and its NUL
	sw      t3, 0(sp)
	sw      sp, 4(sp)                   # SYS_OPEN: the name,
	li      t3, 4                       #   "w",
	sw      t3, 8(sp)
	li      t3, 3                       #   the name's length
	sw      t3, 12(sp)
	li      a0, 0x01
	addi    a1, sp, 4
	slli    zero, zero, 0x1f
	ebreak
	srai    zero, zero, 7
	bltz    a0, die                     # not opened
	sw      a0, 4(sp)                   # SYS_WRITE: the handle,
	sw      t0, 8(sp)                   #   the output,
	sub     t3, t1, t0                  #   its length
	sw      t3, 12(sp)
	li      a0, 0x05
	addi    a1, sp, 4
	slli    zero, zero, 0x1f
	ebreak
	srai    zero, zero, 7
	bnez    a0, die                     # not all of it written
	li      t1, 0x5555                  # exit 0
	j       exit

die:
	li      t2, UART
	li      a0, '?'
1:	lbu     t3, 5(t2)
	andi    t3, t3, 0x20
	beqz    t3, 1b
	sb      a0, 0(t2)
	li      t0, '\n'
	beq     a0, t0, 2f
	mv      a0, t0
	j       1b
2:	li      t1, 0x13333                 # exit 1
exit:
	li      t0, FINISHER
	sw      t1, 0(t0)
3:	j       3b
