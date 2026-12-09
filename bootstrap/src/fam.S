# fam -- the seed compiler.
#
# Reads source from the serial port up to an EOT byte (0x04), compiles it,
# writes the output binary to the serial port, and exits.
#
# The compiler knows four things:
#
#   :I name   start an immediate: following emits go to the compile-time
#             code area instead of the output
#   ;         end it: append `ret`, record `name`, emits go to output again
#   ,         pop a value and emit it (4 bytes) to the current target
#   XXXXXXXX  exactly 8 uppercase hex digits: push the value -- but only
#             until `???` is defined (see below)
#
# Any other token is looked up among the immediates and, if found, called.
# If not found, the unknown-token handler is called.  The handler starts as
# the built-in hex parser; finishing `:I ??? ... ;` makes `???` the handler,
# and the built-in hex is never used again.  Redefining `???` replaces it.
#
# Immediates run at compile time and never reach the output.  They follow
# the standard RISC-V calling convention (preserve s0-s11 and sp) and are
# called with:
#
#   a0 = ctx (below)    a1 = token pointer    a2 = token length
#
# ctx, at a fixed address, is the interface immediates use:
#
#   +0   emit      function: a0 = ctx, a1 = value.  Writes 4 bytes at the
#                  current target and advances it.  `,` uses it too.
#   +4   target    address of the pointer emit writes through: ctx+8 when
#                  emitting to output, ctx+12 inside an `:I` definition
#   +8   out       next free byte of the output
#   +12  code      next free byte of the compile-time code area
#   +16  dsp       value stack pointer (grows up, points at next free slot)
#   +20  handler   the unknown-token handler

	.equ UART,       0x10000000
	.equ FINISHER,   0x100000          # SiFive test finisher

	# Memory map (assumes MEM=128M: RAM is 0x80000000-0x88000000)
	.equ INPUT,      0x80100000        # source text
	.equ CODE,       0x81000000        # immediates' code (compile time)
	.equ OUTPUT,     0x82000000        # the output binary
	.equ DICT,       0x83000000        # BST nodes for immediates
	.equ CTX,        0x84000000
	.equ DSTACK,     0x84000100        # value stack
	.equ STACK_TOP,  0x88000000        # call stack

	.equ C_EMIT,     0
	.equ C_TARGET,   4
	.equ C_OUT,      8
	.equ C_CODE,     12
	.equ C_DSP,      16
	.equ C_HANDLER,  20
	.equ C_DFREE,    24                # next free BST node (private)
	.equ C_DROOT,    28                # BST root (private)

	.equ N_NAME,     0                 # BST node
	.equ N_LEN,      4
	.equ N_CODE,     8
	.equ N_LEFT,     12
	.equ N_RIGHT,    16
	.equ N_SIZE,     20

	.equ RET,        0x00008067        # jalr x0, 0(ra)

# Registers held across the main loop (immediates must preserve them):
#   s0 ctx    s1 input position    s2 input end
#   s3/s4 current token (pointer/length), used in error messages
#   s5/s6 name being defined by `:I`, s7 its code address

	.global _start
_start:
	li      sp, STACK_TOP
	li      s0, CTX
	lla     t0, emit
	sw      t0, C_EMIT(s0)
	addi    t0, s0, C_OUT
	sw      t0, C_TARGET(s0)
	li      t0, OUTPUT
	sw      t0, C_OUT(s0)
	li      t0, CODE
	sw      t0, C_CODE(s0)
	li      t0, DSTACK
	sw      t0, C_DSP(s0)
	lla     t0, builtin_hex
	sw      t0, C_HANDLER(s0)
	li      t0, DICT
	sw      t0, C_DFREE(s0)
	sw      zero, C_DROOT(s0)

	li      a0, INPUT
	mv      s1, a0
	call    read_all_bytes
	mv      s2, a0

main_loop:
	call    next_token
	beqz    a1, finish
	mv      s3, a0
	mv      s4, a1

	li      t0, 1                       # ","  or  ";"
	bne     s4, t0, 1f
	lbu     t1, 0(s3)
	li      t2, ','
	beq     t1, t2, do_comma
	li      t2, ';'
	beq     t1, t2, do_end
	j       3f
1:	li      t0, 2                       # ":I"
	bne     s4, t0, 3f
	lbu     t1, 0(s3)
	li      t2, ':'
	bne     t1, t2, 3f
	lbu     t1, 1(s3)
	li      t2, 'I'
	beq     t1, t2, do_start

3:	mv      a0, s3                      # a defined immediate?
	mv      a1, s4
	call    lookup
	beqz    a0, 4f
	lw      t0, N_CODE(a0)
	j       5f
4:	lw      t0, C_HANDLER(s0)           # no: the unknown-token handler
5:	mv      a0, s0
	mv      a1, s3
	mv      a2, s4
	jalr    t0
	j       main_loop

do_comma:
	lw      t0, C_DSP(s0)
	li      t1, DSTACK
	beq     t0, t1, err_underflow
	addi    t0, t0, -4
	sw      t0, C_DSP(s0)
	lw      a1, 0(t0)
	mv      a0, s0
	call    emit
	j       main_loop

do_start:
	lw      t0, C_TARGET(s0)
	addi    t1, s0, C_CODE
	beq     t0, t1, err_nested
	call    next_token
	beqz    a1, err_noname
	mv      s5, a0
	mv      s6, a1
	lw      s7, C_CODE(s0)
	addi    t0, s0, C_CODE
	sw      t0, C_TARGET(s0)
	j       main_loop

do_end:
	lw      t0, C_TARGET(s0)
	addi    t1, s0, C_CODE
	bne     t0, t1, err_stray_end
	mv      a0, s0
	li      a1, RET
	call    emit
	addi    t0, s0, C_OUT
	sw      t0, C_TARGET(s0)
	mv      a0, s5
	mv      a1, s6
	mv      a2, s7
	call    insert
	li      t0, 3                       # was it "???"?
	bne     s6, t0, main_loop
	li      t1, '?'
	lbu     t0, 0(s5)
	bne     t0, t1, main_loop
	lbu     t0, 1(s5)
	bne     t0, t1, main_loop
	lbu     t0, 2(s5)
	bne     t0, t1, main_loop
	sw      s7, C_HANDLER(s0)
	j       main_loop

finish:
	lw      t0, C_TARGET(s0)
	addi    t1, s0, C_CODE
	beq     t0, t1, err_unterminated
	lw      t0, C_DSP(s0)
	li      t1, DSTACK
	bne     t0, t1, err_leftover
	li      s3, OUTPUT
	lw      s4, C_OUT(s0)
1:	bgeu    s3, s4, 2f
	lbu     a0, 0(s3)
	call    write_byte
	addi    s3, s3, 1
	j       1b
2:	li      t0, FINISHER
	li      t1, 0x5555                  # pass: exit 0
	sw      t1, 0(t0)
3:	j       3b

# emit: a0 = ctx, a1 = value.  Write 4 bytes at the current target.
emit:
	lw      t0, C_TARGET(a0)
	lw      t1, 0(t0)
	sw      a1, 0(t1)
	addi    t1, t1, 4
	sw      t1, 0(t0)
	ret

# builtin_hex: the initial unknown-token handler (a0 = ctx, a1/a2 = token).
# Exactly 8 of 0-9 A-F: push the value.  Anything else is an error.
builtin_hex:
	li      t0, 8
	bne     a2, t0, err_unknown
	add     t4, a1, a2
	li      t3, 0
1:	lbu     t1, 0(a1)
	li      t2, '0'
	bltu    t1, t2, err_unknown
	li      t2, '9' + 1
	bltu    t1, t2, 2f
	li      t2, 'A'
	bltu    t1, t2, err_unknown
	li      t2, 'F' + 1
	bgeu    t1, t2, err_unknown
	addi    t1, t1, 10 - 'A'
	j       3f
2:	addi    t1, t1, -'0'
3:	slli    t3, t3, 4
	or      t3, t3, t1
	addi    a1, a1, 1
	bne     a1, t4, 1b
	lw      t0, C_DSP(a0)
	sw      t3, 0(t0)
	addi    t0, t0, 4
	sw      t0, C_DSP(a0)
	ret

# next_token: from s1 (advanced), up to s2.  Bytes <= 0x20 separate tokens.
# Returns a0 = pointer, a1 = length (0 at end of input).
next_token:
	li      t1, ' '
1:	bgeu    s1, s2, 3f
	lbu     t0, 0(s1)
	bgtu    t0, t1, 2f
	addi    s1, s1, 1
	j       1b
2:	mv      a0, s1
4:	addi    s1, s1, 1
	bgeu    s1, s2, 5f
	lbu     t0, 0(s1)
	bgtu    t0, t1, 4b
5:	sub     a1, s1, a0
	ret
3:	li      a1, 0
	ret

# name_cmp: compare (a0, a1) with (a2, a3) as pointer/length.
# Returns a4 <0, 0, >0.  Preserves a0-a3; clobbers t0-t5.
name_cmp:
	mv      t0, a1                      # t0 = min length
	bgeu    a3, a1, 1f
	mv      t0, a3
1:	mv      t4, a0
	mv      t5, a2
2:	beqz    t0, 3f
	lbu     t1, 0(t4)
	lbu     t2, 0(t5)
	bne     t1, t2, 4f
	addi    t4, t4, 1
	addi    t5, t5, 1
	addi    t0, t0, -1
	j       2b
3:	sub     a4, a1, a3
	ret
4:	sub     a4, t1, t2
	ret

# lookup: a0/a1 = name.  Returns a0 = BST node, or 0.
lookup:
	addi    sp, sp, -16
	sw      ra, 12(sp)
	lw      a5, C_DROOT(s0)
1:	beqz    a5, 3f
	lw      a2, N_NAME(a5)
	lw      a3, N_LEN(a5)
	call    name_cmp
	beqz    a4, 3f
	bltz    a4, 2f
	lw      a5, N_RIGHT(a5)
	j       1b
2:	lw      a5, N_LEFT(a5)
	j       1b
3:	mv      a0, a5
	lw      ra, 12(sp)
	addi    sp, sp, 16
	ret

# insert: a0/a1 = name, a2 = code address.  An existing name is replaced.
insert:
	addi    sp, sp, -16
	sw      ra, 12(sp)
	mv      a6, a2
	addi    a5, s0, C_DROOT             # a5 = address of the link to follow
1:	lw      a7, 0(a5)
	beqz    a7, 4f
	lw      a2, N_NAME(a7)
	lw      a3, N_LEN(a7)
	call    name_cmp
	beqz    a4, 3f
	bltz    a4, 2f
	addi    a5, a7, N_RIGHT
	j       1b
2:	addi    a5, a7, N_LEFT
	j       1b
3:	sw      a6, N_CODE(a7)
	j       5f
4:	lw      a7, C_DFREE(s0)
	sw      a0, N_NAME(a7)
	sw      a1, N_LEN(a7)
	sw      a6, N_CODE(a7)
	sw      zero, N_LEFT(a7)
	sw      zero, N_RIGHT(a7)
	addi    t0, a7, N_SIZE
	sw      t0, C_DFREE(s0)
	sw      a7, 0(a5)
5:	lw      ra, 12(sp)
	addi    sp, sp, 16
	ret

# read_all_bytes: a0 = buffer.  Reads up to EOT; returns a0 = end.
read_all_bytes:
	li      t0, UART
	li      t2, 0x04                    # EOT sentinel
1:	lbu     t1, 5(t0)                   # LSR
	andi    t1, t1, 0x01                # DR -- byte available?
	beqz    t1, 1b
	lbu     t1, 0(t0)                   # RBR
	beq     t1, t2, 2f
	sb      t1, 0(a0)
	addi    a0, a0, 1
	j       1b
2:	ret

# write_byte: a0 = byte.
write_byte:
	li      t0, UART
1:	lbu     t1, 5(t0)
	andi    t1, t1, 0x20                # LSR THR-empty
	beqz    t1, 1b
	sb      a0, 0(t0)                   # THR
	ret

# Errors: print "fam: <message>" (and the token, where there is one),
# then exit 1.  Nothing of the output is written.
err_unknown:       lla a0, msg_unknown;      j die_token
err_underflow:     lla a0, msg_underflow;    j die
err_nested:        lla a0, msg_nested;       j die
err_noname:        lla a0, msg_noname;       j die
err_stray_end:     lla a0, msg_stray_end;    j die
err_unterminated:  lla a0, msg_unterminated; j die
err_leftover:      lla a0, msg_leftover;     j die

die_token:
	call    write_string
	li      a0, ' '
	call    write_byte
1:	beqz    s4, die_end
	lbu     a0, 0(s3)
	call    write_byte
	addi    s3, s3, 1
	addi    s4, s4, -1
	j       1b
die:
	call    write_string
die_end:
	li      a0, '\n'
	call    write_byte
	li      t0, FINISHER
	li      t1, 0x13333                 # fail: exit 1
	sw      t1, 0(t0)
1:	j       1b

# write_string: a0 = NUL-terminated string.
write_string:
	addi    sp, sp, -16
	sw      ra, 12(sp)
	sw      s1, 8(sp)
	mv      s1, a0
1:	lbu     a0, 0(s1)
	beqz    a0, 2f
	call    write_byte
	addi    s1, s1, 1
	j       1b
2:	lw      s1, 8(sp)
	lw      ra, 12(sp)
	addi    sp, sp, 16
	ret

msg_unknown:       .asciz "fam: unknown token:"
msg_underflow:     .asciz "fam: , with nothing to emit"
msg_nested:        .asciz "fam: :I inside :I"
msg_noname:        .asciz "fam: :I with no name"
msg_stray_end:     .asciz "fam: ; outside :I"
msg_unterminated:  .asciz "fam: :I without ;"
msg_leftover:      .asciz "fam: values left unemitted at end"
