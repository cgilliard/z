#!/bin/sh

riscv64-unknown-elf-as -march=rv32i -mabi=ilp32 src/fam.S -o bin/fam.o
riscv64-unknown-elf-ld -m elf32lriscv -Ttext=0x80000000 bin/fam.o -o bin/fam.elf
riscv64-unknown-elf-objcopy -O binary bin/fam.elf bin/fam

