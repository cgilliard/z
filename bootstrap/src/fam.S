.altmacro

.macro LOAD_ADDRESS reg, label
_base\@:
    .equ _offset\@, (\label - _base\@)
    auipc   \reg, %hi(_offset\@)
    addi    \reg, \reg, %lo(_offset\@)
.endm

.global _start
_start:
	LOAD_ADDRESS gp, data
	mv s3, gp
	call proc_all_bytes
    li a0, 'x'
    call write_byte
    li a0, '\n'
    call write_byte
    j exit

exit:
    li      t0, 0x100000                # SiFive test finisher
    li      t1, 0x5555                  # shutdown
    sw      t1, 0(t0)
1:  j       1b

write_byte:                           # a0 = byte to write
    li t0, 0x10000000
1:  lbu     t1, 5(t0)
    andi    t1, t1, 0x20                # LSR THR-empty
    beqz    t1, 1b
    sb      a0, 0(t0)                   # THR
    ret

proc_all_bytes:
	li      t0, 0x10000000              # UART base
	li      t2, 0x04                    # EOT sentinel
1:	lbu     t1, 5(t0)                   # LSR
	andi    t1, t1, 0x01                # DR bit -- byte available?
	beqz    t1, 1b
	lbu     t1, 0(t0)                   # RBR -- read byte
	beq     t1, t2, 2f                  # EOT -> stop
	sb      t1, 0(s3)                   # store at heap
	addi    s3, s3, 1                   # bump
	j       1b
2:  ret

data:

