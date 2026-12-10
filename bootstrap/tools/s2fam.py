#!/usr/bin/env python3
# s2fam -- make a stdlib for fam (lib/*.fam) of RISC-V assembly that is
# written as immediates (src/*.S), keeping its comments.
#
# One stdlib is written so: src/stdlib.S, made into lib/stdlib.fam.  Both
# are kept, and the build reads only the .fam: so building needs neither
# this script nor an assembler.  This is for whoever changes the .S, or
# wants to see that the .fam is what the .S says.  (src/*.S that are
# whole programs, as src/fam.S is, are tools/s2fam0.py's.)
#
# In the .S, each immediate begins at a line `#:I name`, and is what is
# between that line and the next one, or the end.  The first is to be `\`,
# a comment to the end of the line: it is written with no comments, for
# there are none until it is defined, and everything after it has them.
# The last is the one the stdlib is run by: its name is the .fam's last
# token.  Each immediate is written as fam reads one:
#     :I name
#     XXXXXXXX ,   \ addi s6,zero,10
#     ...
#     :I
# each word in hex, highest digit first, with its instruction after it,
# and the lines of the .S before it, as comments.
#
# Usage:
#   s2fam.py src/stdlib.S -o lib/stdlib.fam     convert one file
#   s2fam.py src/stdlib.S                       the same, to standard output
#   s2fam.py --all                              src/stdlib.S to lib/stdlib.fam
#   s2fam.py --check                            the same, and say whether
#                                               lib/stdlib.fam is what it
#                                               gives (exit 1 if not)
# It needs python3 and the GNU assembler, linker, objcopy, objdump and nm
# for RISC-V (riscv64-unknown-elf-*).
#
# The .S is linked at 0x80000000 before it is read back, as s2fam0.py
# links one, so that what the assembler leaves to the linker is filled
# in.  An immediate runs wherever fam puts it: it reaches what is its own
# by `lla`, and so is the same wherever it is linked.

import os, re, subprocess, sys

AS      = "riscv64-unknown-elf-as"
LD      = "riscv64-unknown-elf-ld"
OBJCOPY = "riscv64-unknown-elf-objcopy"
ODUMP   = "riscv64-unknown-elf-objdump"
NM      = "riscv64-unknown-elf-nm"

ROOT  = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PAIRS = [("src/stdlib.S", "lib/stdlib.fam")]   # what --all and --check make

USAGE = "usage: s2fam.py INPUT.S [-o OUTPUT.fam] | --all | --check"

MARK = re.compile(r"^#:I\s+(\S+)\s*$")

def convert(inp):
    """The .fam that the .S `inp` gives, as text."""
    src = open(inp).read().split("\n")
    names = []
    marked = []
    for line in src:
        m = MARK.match(line)
        if m:
            marked.append(f"__fam_imm_{len(names)}:")
            names.append(m.group(1))
        else:
            marked.append(line)
    if not names:
        sys.exit(f"s2fam: {inp}: no immediate (a line `#:I name`)")
    if names[0] != "\\":
        sys.exit(f"s2fam: {inp}: the first immediate is to be `\\`, not `{names[0]}`")
    # (Line for line as the .S, so that the lines objdump says are its.)
    marked.append("__fam_imm_end:")
    base = inp + ".s2fam"
    tmp, obj, elf, raw = base + ".S", base + ".o", base + ".elf", base + ".bin"
    try:
        open(tmp, "w").write("\n".join(marked) + "\n")
        run = lambda *cmd: subprocess.run(cmd, check=True, capture_output=True, text=True).stdout
        run(AS, "-g", "-march=rv32i_zicsr", "-mabi=ilp32", "-o", obj, tmp)
        run(LD, "-m", "elf32lriscv", "-Ttext=0x80000000", "-o", elf, obj)
        run(OBJCOPY, "-O", "binary", elf, raw)
        dis = run(ODUMP, "-dlz", elf)
        syms = run(NM, elf)
        image = open(raw, "rb").read()
    except subprocess.CalledProcessError as err:
        sys.exit(f"s2fam: {err.cmd[0]} failed:\n{err.stderr}")
    finally:
        for f in (tmp, obj, elf, raw):
            if os.path.exists(f): os.remove(f)

    at = {}
    for line in syms.split("\n"):
        parts = line.split()
        if len(parts) == 3 and parts[2].startswith("__fam_imm_"):
            at[parts[2]] = int(parts[0], 16)
    bounds = [at[f"__fam_imm_{i}"] for i in range(len(names))] + [at["__fam_imm_end"]]

    # objdump -dl: each instruction, by its address, with the line of the
    # .S it is of.
    line_re = re.compile(r"^\S*:(\d+)( \(discriminator \d+\))?$")
    insn_re = re.compile(r"^\s*([0-9a-f]+):\t([0-9a-f]{8})\s+(.*)$")
    insns = {}
    cur = 0
    for ln in dis.split("\n"):
        m = line_re.match(ln)
        if m:
            cur = int(m.group(1)); continue
        m = insn_re.match(ln)
        if m:
            asm = re.sub(r"\s+", " ", m.group(3)).strip()
            insns[int(m.group(1), 16)] = (cur, asm)

    out = []
    w = out.append
    for i, name in enumerate(names):
        lo, hi = bounds[i], bounds[i + 1]
        if (hi - lo) % 4:
            sys.exit(f"s2fam: {inp}: immediate `{name}` is not a whole number of words")
        commented = i > 0
        if i == 1:
            # The header, now that there are comments.
            w(f"\\ {os.path.relpath(OUT_NAME, ROOT) if OUT_NAME else 'lib/*.fam'} -- made by tools/s2fam.py of {os.path.relpath(os.path.abspath(inp), ROOT)}:")
            w("\\ not to be changed here, but there.")
            w("")
        w(f":I {name}")
        # The lines of the .S that are of this immediate: after its mark.
        mark_line = [n for n, l in enumerate(src, 1) if MARK.match(l)][i]
        last = mark_line
        for a in range(lo - 0x80000000, hi - 0x80000000, 4):
            word = int.from_bytes(image[a:a + 4], "little")
            line, asm = insns.get(a + 0x80000000, (0, None))
            if commented and line > last:
                for k in range(last, line):
                    text = src[k].rstrip()
                    if text.strip():
                        w(f"\\ {text}")
                last = line
            if not commented:
                w(f"{word:08X} ,")
            elif asm is None or asm.startswith(".") or asm.startswith("unknown"):
                data = image[a:a + 4]
                shown = "".join(chr(b) if 32 <= b < 127 and b != 92 else "." for b in data)
                w(f"{word:08X} ,   \\ data {shown}")
            else:
                w(f"{word:08X} ,   \\ {asm}")
        w(":I")
        w("")
    w(names[-1])
    return "\n".join(out) + "\n"

OUT_NAME = None

def every(check):
    """--all / --check: each .S of PAIRS to (or against) its .fam."""
    global OUT_NAME
    bad = 0
    for inp, outp in PAIRS:
        inp, outp = os.path.join(ROOT, inp), os.path.join(ROOT, outp)
        OUT_NAME = outp
        text = convert(inp)
        name = os.path.relpath(outp, ROOT)
        if not check:
            open(outp, "w").write(text); print("wrote", name); continue
        same = os.path.isfile(outp) and open(outp).read() == text
        print(name, "is what its .S gives" if same else "DIFFERS from what its .S gives")
        bad += not same
    return 1 if bad else 0

def main():
    global OUT_NAME
    args = sys.argv[1:]
    if args in (["--all"], ["--check"]):
        return every(args == ["--check"])
    inp, out = None, None
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-o", "--output"): out = args[i + 1]; i += 2
        elif a in ("-h", "--help"): print(USAGE); return 0
        elif a.startswith("-"): sys.exit(f"s2fam: unknown option: {a}")
        else: inp = a; i += 1
    if inp is None: sys.exit(USAGE)
    if not os.path.isfile(inp): sys.exit(f"s2fam: input not found: {inp}")
    OUT_NAME = os.path.abspath(out) if out else None
    text = convert(inp)
    if out: open(out, "w").write(text)
    else: sys.stdout.write(text)
    return 0

if __name__ == "__main__":
    sys.exit(main())
