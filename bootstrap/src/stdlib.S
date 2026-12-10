# stdlib -- the compiler of the language of docs/stdlib.md, as immediates
# for fam (src/fam.S).
#
# This is assembly; tools/s2fam.py makes lib/stdlib.fam of it, and the
# build reads that, compiled by fam ahead of the program:
#     famc bin/prog lib/stdlib.fam src/prog.fam
#
# Each immediate begins at a line `#:I name`, and is what is between that
# line and the next one, or the end; tools/s2fam.py writes each as `:I
# name`, its words, `:I`.  fam puts each in its code area wherever it has
# got to, and adds `j main_loop` after it: so an immediate ends by coming
# to its end, and reaches its own code and data by `lla` only.  Nothing of
# one immediate is reached from another.
#
#   \         a comment: the rest of the line is passed over.  First, so
#             that lib/stdlib.fam may have comments after it.
#   stdlib    the compiler.  The last token of lib/stdlib.fam runs it, and
#             it reads the rest of the input, the program, itself.
#
# Now (docs/stdlib.md, 5.5, 5.6) the compiler reads the program into
# tokens, and the tokens into a tree, and says the first error it finds
# there, as rustc says one; and then writes a program that exits with 0.
# If the word at DUMP is DUMP_TOKENS (scripts/test.sh puts it there, for a
# test's NAME.tokens), it writes the tokens instead, as text: a line for
# each, its kind, which one, and its text; and if it is DUMP_TREE (for a
# NAME.tree), the tree.
#
# fam's rules (src/fam.S): sp as it was found when an immediate ends; the
# input never written over; the memory from 0x85000000 up to the stack
# the immediates' own, which is where the compiler keeps what it makes.
# A trap is fam's "?" and exit 1.
#
# There is no jalr, and no ret.  The compiler's calls are made by the
# macros CALL and RET: CALL pushes the id of its place on the stack of
# return ids and jumps; RET jumps to the dispatch, which pops the id and
# finds the place by a binary search tree, made by the assembler of every
# CALL there is (as the reference does, tmp/fam.S).
#
# Registers:
#   s10 = the stack of return ids: its floor   s11 = its top (grows down)
#   t0, t1  are CALL's and RET's: what a call leaves in them is not kept
#   t2-t6   are anyone's: not kept across a call
#   a0-a7   are what is given to a call, and what it gives back: not kept
#   s0-s9   are the caller's, across the small functions (token, w*,
#           read_escape, which moves s1 as it says) and the parser's parts
#           (which move s1, the token they are at): they keep them as they
#           found them, the parser's on sp.  A stage (read, parse,
#           dump_tokens, dump_tree) uses them as it will,
#           and what calls one keeps nothing in them; and so does an error,
#           which never returns.
# ---------------------------------------------------------------------------

.option norelax
.altmacro

# --- fam's state (src/fam.S) -----------------------------------------------

.equ    CTX,        0x84000000          # fam's context
.equ    OUT,        4                   #   the output's next free byte
.equ    POS,        16                  #   the input's position
.equ    END,        20                  #   the input's end
.equ    OUTPUT_END, 0x83000000          # the end of the output's room

.equ    UART,       0x10000000
.equ    FINISHER,   0x100000            # SiFive test finisher

# A word the test harness may load, to have the tokens written as text
# (and not a program): at the end of fam's code area, under the mark of
# loaded input (src/fam.S).  It is cleared once read.
.equ    DUMP,        0x800FFFF0
.equ    DUMP_TOKENS, 0x534E4B54         # "TKNS"
.equ    DUMP_TREE,   0x45455254         # "TREE": the tree, as text
# And one, under it, to have islands made of small segments, and relays
# for each j of more than a little (as the test harness has it, to try
# them on programs that are not large): SEG_SMALL and REACH_SMALL.
.equ    ISLE,        0x800FFFEC
.equ    ISLE_SMALL,  0x454C5349         # "ISLE"
.equ    SEG_SMALL,   64
.equ    REACH_SMALL, 4096

# --- the compiler's memory: from 0x85000000, fam's rule (docs/stdlib.md 5.9)

.equ    RIDS,       0x85000000          # the stack of return ids: 64 KiB
.equ    RIDS_TOP,   0x85010000
.equ    FILES,      0x85010000          # the table of files: 12 bytes each
.equ    FILES_END,  0x85020000
.equ    STATE,      0x85030000          # the compiler's own words
.equ    TOKENS,     0x85100000          # the tokens: 12 bytes each
.equ    TOKENS_END, 0x85D00000
.equ    MACROS,     0x85020000          # the macros: 8 bytes each
.equ    MACROS_END, 0x85028000
.equ    ARGS,       0x85028000          # a use's arguments: 8 bytes each
.equ    ARGS_END,   0x8502C000
.equ    PARAMS,     0x8502C000          # a macro's parameters: 4 bytes each
.equ    MACRO_DEPTH, 64                 # how deep uses within uses may go
.equ    SCOPES,     0x85031000          # the names in scope: 16 bytes each
.equ    SCOPES_END, 0x850F0000
.equ    LOOPS,      0x850F0000          # the loops being gone through: 8
.equ    LOOPS_END,  0x85100000          #   bytes each
.equ    INITS,      0x85D00000          # what locals have their values
.equ    INITS_END,  0x85F00000          #   (init_check): states, 8 bytes for
                                        #   each 32 of them
.equ    CONSTGEN,   0x40000000          # a FINFO of CONSTGEN and v: the
                                        #   value v of a constant generic
.equ    TREE,       0x85F00000          # the tree: 16 bytes a node
.equ    TREE_END,   0x86B00000
.equ    STRUCTS,    0x86B00000          # the structures: 64 bytes each (its
.equ    STRUCTS_END, 0x86B3FF00         #   node, size, align, 2 if laid out;
                                        #   +16 its generics, as a call's, and
                                        #   the type of each, 0s if it has none)
.equ    PTRS,       0x86B40000          # the pointer types: 8 bytes each
.equ    ARRS,       0x86B44000          # the array types: 8 bytes each
.equ    ARRS_END,   0x86B48000          #   (what of, and how many)
.equ    SLICES,     0x86B48000          # the slice types: 8 bytes each
.equ    SLICES_END, 0x86B4C000          #   (what of, and which)
.equ    PTRS_END,   0x86B42000          #   (which, and the type of what it
                                        #   points to)
.equ    TURBO,      0x86B4C000          # x.f::<T>(..): each N_METHOD so
.equ    TURBO_END,  0x86B50000          #   made, and the path of its types
                                        #   (8 bytes each: turbo_find)
.equ    TESTS,      0x86B42000          # the tests (fns of test { }, each
.equ    TESTS_END,  0x86B44000          #   test*): 4 bytes each, the fn
.equ    ISLANDS,    0x86B50000          # the islands (3.2): 40 bytes each
.equ    ISLANDS_END, 0x86B60000         #   (island_* below)
.equ    RELAYS,     0x86B60000          # the islands' relays: 8 bytes each
.equ    RELAYS_END, 0x86D00000          #   (what it is to, and where it is)
.equ    FTYPES,     0x86D00000          # each node's type: (node - TREE) / 4
.equ    FINFO,      0x87000000          # what each node names, likewise
.equ    TVARS,      0x87300000          # the types not yet known: 8 bytes
.equ    TVARS_END,  0x87500000          #   each (what it is, if known;
                                        #   1 if only a number)
.equ    INSTS,      0x87500000          # the fns to be compiled for types: 64
.equ    INSTS_END,  0x87540000          #   bytes each (as a call's, below,
                                        #   and +48 where its code is)
.equ    GCALLS,     0x87540000          # each call, of the fn being gone
.equ    GCALLS_END, 0x87600000          #   through, of a fn that is generic
                                        #   (or a trait's, or a generic
                                        #   impl's): 64 bytes each: +0 the fn,
                                        #   +4 Self, +8 its generics (0: none),
                                        #   +12 the type of each (up to 4);
                                        #   +28 its impl's generics, +32 the
                                        #   type of each; +52 how many of its
                                        #   own.  +8 to +48 are "generics in
                                        #   scope" (S_GENV): two lists, of 20
                                        #   bytes each
.equ    SITES,      0x87600000          # where each call comes back to
.equ    SITES_END,  0x87800000
.equ    FIXUPS,     0x87800000          # the j's to be made to go where
.equ    FIXUPS_END, 0x87A00000          #   they are to: 8 bytes each
.equ    WORK,       0x87A00000          # the fns and instances to be
.equ    WORK_END,   0x87B00000          #   compiled, as calls of them are
                                        #   found: a word each
.equ    LOCALS,     0x87B00000          # a fn's locals: 8 bytes each (its
.equ    LOCALS_END, 0x87B80000          #   type, and its offset under s0)
.equ    LMARKS,     0x87B80000          # for each local, 1 more than the
.equ    LMARKS_END, 0x87C00000          #   first whose room it may have
                                        #   (frame_layout), or 0: 4 bytes
.equ    FAUX,       0x87C00000          # each node's coercion, if it has one
                                        #   (by (node - TREE) / 4): its place's
                                        #   number and 1, and N << 16

# The compiler's own words, at STATE:
.equ    S_SINK,     0                   # where w* write: 0 the serial port,
                                        #   1 the output
.equ    S_FILES,    4                   # the table of files' end
.equ    S_TOKENS,   8                   # the tokens' end
.equ    S_TREE,     12                  # the tree's end
.equ    S_ROOT,     16                  # the tree's root: N_PROGRAM
.equ    S_MACROS,   20                  # the table of macros' end
.equ    S_DEPTH,    24                  # how deep the macros being read are
.equ    S_FIXUPS,   28                  # the fixups' end
.equ    S_CALLS,    32                  # the next call's id
                                        # (36: not used)
.equ    S_TVARS,    40                  # how many types not yet known
.equ    S_SCOPES,   44                  # the names in scope's end
.equ    S_SLOTS,    48                  # how many locals the fn has
.equ    S_LOOPS,    52                  # the loops' end
.equ    S_RET,      56                  # what the fn gives back: its type
.equ    S_FRAME,    60                  # how large the fn's frame is
.equ    S_RT,       64                  # where the runtime is, in the output
.equ    S_NSTRUCTS, 68                  # how many structures in STRUCTS
.equ    S_NPTRS,    72                  # how many pointer types in PTRS
.equ    S_SELF,     76                  # what Self is (0: in no impl)
.equ    S_NARRS,    80                  # how many array types in ARRS
.equ    S_NSLICES,  84                  # how many slice types in SLICES
.equ    S_GENV,     88                  # what the generics in scope are (a
                                        #   call's or an instance's +8), or 0
.equ    S_NINSTS,   92                  # the instances' end
.equ    S_GCALLS,   96                  # the generic calls' end
.equ    S_WORK_HEAD, 100                # the next of WORK to be compiled
.equ    S_WORK_TAIL, 104                # WORK's end
.equ    S_CHECKING, 108                 # 1 while a fn not reached is gone
                                        #   through (for its errors only)
.equ    S_NISLANDS, 112                 # the islands' end
.equ    S_NRELAYS,  116                 # the relays' end
.equ    S_SEG,      120                 # where the segment being written
                                        #   began
.equ    S_SEG_ID,   124                 # its first call's id
.equ    S_SEG_SIZE, 128                 # SEG_SIZE (or SEG_SMALL: ISLE)
.equ    S_REACH,    132                 # REACH (or REACH_SMALL)
.equ    S_UNINIT,   136                 # how many locals of the fn are
                                        #   declared with no value (each
                                        #   one's number and 1, times 2, and
                                        #   1 if it is a var, at +4 of its
                                        #   entry in LOCALS, until its place
                                        #   is found)
.equ    S_IW,       140                 # init_check: words in a set
.equ    S_ISTACK,   144                 #   the states kept: their end
.equ    S_IBREAK,   148                 #   what the loop's breaks have
.equ    S_IQUIET,   152                 #   not 0: no error said

# The output in segments, each ended by an island (docs/stdlib.md 3.2):
# one when a segment is SEG_SIZE long, after a fn; and a j is to go no
# farther than REACH (a j reaches 1 MiB, less 2 bytes), or by relays.
.equ    SEG_SIZE,   0x40000
.equ    REACH,      0xFF000

# An island's entry in ISLANDS:
.equ    IS_START,   0                   # where it begins (its j over it)
.equ    IS_ENTRY,   4                   # its return entry (an id popped)
.equ    IS_CHECK,   8                   # after it: the id held to its range
.equ    IS_PREV,    12                  # the j to the island before's check
                                        #   (0: none)
.equ    IS_NEXT,    16                  # the j to the next's (0: none)
.equ    S_MENV,     0x120               # what an impl's generics are, as
                                        #   match_impl last found them
.equ    S_TOK_WS,   0x100               # the names that format_args! calls,
.equ    S_TOK_FMT,  0x10C               #   as tokens: write_str, fmt
.equ    S_MTRAIT,   0x140               # find_method: of this trait only
                                        #   (its entry in fmt_traits), or 0
.equ    S_FMT_N,    0x144               # lower_format: the values given to
                                        #   a fmt so far
.equ    S_LMARKS,   0x148               # LMARKS: 1 more than the last that
                                        #   is not 0, or 0
.equ    S_LATE,     0x14C               # the first local made once the fn's
                                        #   types are found (wide_places)
.equ    S_FMT_X,    0x150               # lower_format: 1 if its values are
                                        #   bound first (fmt_bind)
.equ    S_FMT_NA,   0x154               #   and how many they are
.equ    S_FMTARGS,  0x160               #   and each: 12 bytes (fmt_bind),
                                        #   16 of them, to 0x220
.equ    S_NTURBO,   0x220               # TURBO: how many
.equ    S_MSG,      0x300               # fail_after's message (to 0x400)
.equ    S_APASS,    0x230               # the assembler of asm! (asm_assemble):
.equ    S_AEMIT,    0x234               #   its pass (0, 1); 1 if it writes;
.equ    S_AIDX,     0x238               #   the word it is at (from 0);
.equ    S_ACUR,     0x23C               #   where in the text it is, and
.equ    S_AEND,     0x240               #   the text's end; how many labels;
.equ    S_ANLAB,    0x244               #   the text of the last number, and
.equ    S_ANUMP,    0x248               #   of the last label used, and of
.equ    S_ANUML,    0x24C               #   the instruction (for its errors)
.equ    S_ALABP,    0x250
.equ    S_ALABL,    0x254
.equ    S_AMNP,     0x258
.equ    S_AMNL,     0x25C
.equ    S_TESTMODE, 0x260               # 1 if lib/testlib.fam is compiled
                                        #   (its run_tests_end): test { }
                                        #   kept, and main made to run them
.equ    S_NTESTS,   0x264               # how many tests (TESTS)
.equ    S_ALAB,     0x400               #   its labels: 12 bytes each (the
.equ    ALAB_MAX,   64                  #   name, its length, its word), to
                                        #   0x700

# The forms of an instruction of asm!'s text (asm_mnems): how its
# operands are written, and where each goes in the word.
.equ    AF_R,       1
.equ    AF_I,       2
.equ    AF_SH,      3
.equ    AF_LD,      4
.equ    AF_ST,      5
.equ    AF_BR,      6
.equ    AF_U,       7
.equ    AF_JAL,     8
.equ    AF_JALR,    9
.equ    AF_CSR,     10
.equ    AF_CSRI,    11
.equ    AF_NONE,    12
.equ    AF_LI,      13
.equ    AF_RR1,     14
.equ    AF_RR2,     15
.equ    AF_BZ1,     16
.equ    AF_BZ2,     17
.equ    AF_BSW,     18
.equ    AF_J,       19
.equ    AF_JR,      20
.equ    AF_CSRR,    21
.equ    AF_CSRW,    22
.equ    AF_CSRWI,   23
.equ    AF_RDCSR,   24

# What may follow an expression, at a place in the parser (fail_after):
# a bit for each, in the order the message lists them (follow_toks).
.equ    FB_BANG,    1 << 0              # !
.equ    FB_LP,      1 << 1              # (
.equ    FB_RP,      1 << 2              # )
.equ    FB_COMMA,   1 << 3              # ,
.equ    FB_DOT,     1 << 4              # .
.equ    FB_DOTDOT,  1 << 5              # ..
.equ    FB_COLON,   1 << 6              # :
.equ    FB_PATH,    1 << 7              # ::
.equ    FB_SEMI,    1 << 8              # ;
.equ    FB_Q,       1 << 9              # ?
.equ    FB_LB,      1 << 10             # [
.equ    FB_RB,      1 << 11             # ]
.equ    FB_LC,      1 << 12             # {
.equ    FB_RC,      1 << 13             # }
.equ    FB_AS,      1 << 14             # as
.equ    S_FMT_W,    0x224               # lower_format: the value of the
.equ    S_FMT_P,    0x228               #   spec's width, and precision, of
                                        #   1$, name$, .* (fmt_wp), or 0

# A file (at FILES):  +0 where its text begins  +4 its name  +8 the name's
# length.  The first is <input>, from where the reader begins: each
# marker line adds one, so they are in the order they begin in.
#
# A token (at TOKENS):  +0 its kind  +1 which one  +2 (nothing yet)
# +4 where its text begins, in the input  +8 how long its text is.
.equ    T_END,      0
.equ    T_NAME,     1
.equ    T_KEYWORD,  2                   # which: of `keywords`, below
.equ    T_NUMBER,   3                   # which: its suffix, of `suffixes`
                                        #   (0 for none, 1 for u8, ...)
.equ    T_STRING,   4
.equ    T_BYTE,     5
.equ    T_SYMBOL,   6                   # which: of `symbols`, below

# Which symbol a T_SYMBOL is: its place in `symbols`, below.
.equ    SY_SHLEQ, 0
.equ    SY_SHREQ, 1
.equ    SY_DOTS, 2
.equ    SY_PATH, 3                      # ::
.equ    SY_ARROW, 4
.equ    SY_LE, 5
.equ    SY_GE, 6
.equ    SY_EQEQ, 7
.equ    SY_NE, 8
.equ    SY_ANDAND, 9
.equ    SY_OROR, 10
.equ    SY_SHL, 11
.equ    SY_SHR, 12
.equ    SY_LPAREN, 21
.equ    SY_RPAREN, 22
.equ    SY_LBRACE, 23
.equ    SY_RBRACE, 24
.equ    SY_LBRACK, 25
.equ    SY_RBRACK, 26
.equ    SY_COMMA, 27
.equ    SY_SEMI, 28
.equ    SY_COLON, 29
.equ    SY_DOT, 30
.equ    SY_BANG, 31
.equ    SY_QUESTION, 32
.equ    SY_PLUS, 33
.equ    SY_MINUS, 34
.equ    SY_STAR, 35
.equ    SY_SLASH, 36
.equ    SY_PERCENT, 37
.equ    SY_LT, 38
.equ    SY_GT, 39
.equ    SY_EQ, 40
.equ    SY_AMP, 41
.equ    SY_CARET, 42
.equ    SY_PIPE, 43
.equ    SY_TILDE, 44
.equ    SY_AMPMUT, 45                   # (no symbol: &mut, as an N_UNARY)
.equ    SY_DOTDOT, 46                   # .. (not in `symbols`: a . that
                                        #   another follows, read_symbol)

# Which keyword a T_KEYWORD is: its place in `keywords`, below.
.equ    KW_FN, 0
.equ    KW_MACRO, 1
.equ    KW_STRUCT, 2
.equ    KW_TRAIT, 3
.equ    KW_IMPL, 4
.equ    KW_LET, 5
.equ    KW_VAR, 6
.equ    KW_LOOP, 7
.equ    KW_BREAK, 8
.equ    KW_RETURN, 9
.equ    KW_AS, 10
.equ    KW_SELF, 11
.equ    KW_SELFT, 12                    # Self
.equ    KW_TRUE, 13
.equ    KW_FALSE, 14
.equ    KW_MUT, 15
.equ    KW_CONST, 16
.equ    KW_FOR, 17

# The kinds of node (docs/stdlib.md 5.6): byte 0 of a node.  A node is
#   +0 its kind  +1 which one  +2 what more (16 bits)  +4 its token
#   +8 its first child  +12 the next child of its parent (0: none)
# its token, and its children, by their addresses.  What each says of
# which one and what more is where it is made (parse_*).
.equ    N_PROGRAM, 1
.equ    N_FN, 2
.equ    N_STRUCT, 3
.equ    N_FIELD, 4
.equ    N_TRAIT, 5
.equ    N_IMPL, 6
.equ    N_MACRO, 7
.equ    N_MPARAM, 8
.equ    N_BODY, 9
.equ    N_GENERICS, 10
.equ    N_GPARAM, 11
.equ    N_PARAMS, 12
.equ    N_PARAM, 13
.equ    N_SELF, 14
.equ    N_BLOCK, 15
.equ    N_LET, 16
.equ    N_NUMBER, 17
.equ    N_STRING, 18
.equ    N_BYTE, 19
.equ    N_BOOL, 20
.equ    N_UNIT, 21
.equ    N_PATH, 22
.equ    N_SEG, 23
.equ    N_STRUCT_LIT, 24
.equ    N_FIELD_INIT, 25
.equ    N_ARRAY, 26
.equ    N_ARRAY_REP, 27
.equ    N_UNARY, 28
.equ    N_BINARY, 29
.equ    N_ASSIGN, 30
.equ    N_TERNARY, 31
.equ    N_CAST, 32
.equ    N_CALL, 33
.equ    N_METHOD, 34
.equ    N_DOT, 35
.equ    N_INDEX, 36
.equ    N_LOOP, 37
.equ    N_BREAK, 38
.equ    N_RETURN, 39
.equ    N_MACRO_USE, 40
.equ    N_TNAME, 41
.equ    N_TREF, 42
.equ    N_TPTR, 43
.equ    N_TSLICE, 44
.equ    N_TARRAY, 45
.equ    N_TUNIT, 46
.equ    N_ASM, 48                       # asm!: its strings (N_STRING), each
                                        #   in (N_ASMIN), then each out
                                        #   (N_ASSIGN, of an N_ASMREG)
.equ    N_ASMIN, 49                     # in("reg") v: which, the register;
                                        #   v its child
.equ    N_ASMREG, 50                    # what the register (which) had
                                        #   after the words: of an out
.equ    N_REBORROW, 47                  # format_args!'s `out`, given to fmt:
                                        #   itself, if it is a &mut, else
                                        #   &mut of it (which: SY_AMPMUT)

# The types (docs/stdlib.md 5.7): the known, by number; one not yet known
# is TV_BASE and more (TVARS).
.equ    TY_UNIT, 1
.equ    TY_BOOL, 2
.equ    TY_I8, 3
.equ    TY_I16, 4
.equ    TY_I32, 5
.equ    TY_I64, 6
.equ    TY_U8, 7
.equ    TY_U16, 8
.equ    TY_U32, 9
.equ    TY_U64, 10
.equ    TY_NEVER, 11
.equ    TV_BASE, 0x1000
.equ    TY_STRUCT0, 16                  # a structure: TY_STRUCT0 and its
                                        #   place in the table at STRUCTS
.equ    TY_PTR0, 0x800                  # &T, &mut T, *const T, *mut T: and
                                        #   its place in the table at PTRS
.equ    PK_REF, 0                       # which: &
.equ    PK_REFMUT, 1                    #   &mut
.equ    PK_CONST, 2                     #   *const
.equ    PK_MUT, 3                       #   *mut
.equ    TY_ARR0, 0xC00                  # [T; N]: and its place in the table
                                        #   at ARRS
.equ    TY_SLICE0, 0xE00                # &[T], &mut [T], &str: and its place
                                        #   in the table at SLICES
.equ    SK_REF, 0                       # which: &[T]
.equ    SK_REFMUT, 1                    #   &mut [T]
.equ    SK_STR, 2                       #   &str
.equ    SK_STRMUT, 3                    #   &mut str

# The program's runtime (rt_start): where, in it, its call of main is,
# where main comes back to, the j to the return entry that its functions
# end with, and each of its functions; and how many words it is.
.equ    RT_CALL, 32
.equ    RT_BACK, 36
.equ    RT_RET, 80
.equ    RT_DIVU, 84
.equ    RT_REMU, 100
.equ    RT_DIV, 116
.equ    RT_REM, 124
.equ    RT_INDEX, 132
.equ    RT_GUARD_SP, 0x87EFF000         # the guards under the stacks
.equ    RT_GUARD_IDS, 0x87DFF000        #   (rt_init)

# The operations of rt_op64, on 64-bit numbers (by a3).
.equ    OP64_ADD, 0
.equ    OP64_SUB, 1
.equ    OP64_AND, 2
.equ    OP64_OR, 3
.equ    OP64_XOR, 4
.equ    OP64_MUL, 5
.equ    OP64_DIVU, 6
.equ    OP64_REMU, 7
.equ    OP64_DIV, 8
.equ    OP64_REM, 9
.equ    OP64_EQ, 10                     # (these three give a bool)
.equ    OP64_LTU, 11
.equ    OP64_LT, 12
.equ    OP64_NEG, 13
.equ    OP64_NOT, 14
.equ    OP64_SHL, 15                    # (these three: a1 how far)
.equ    OP64_SHR, 16
.equ    OP64_SRA, 17
.equ    RT_OP64, 136
.equ    RT_SLICE, 140
.equ    RT_MUL, 144
.equ    RT_WORDS, 524

.equ    SY_PLUSEQ, 13
.equ    SY_STAREQ, 15
.equ    SY_SLASHEQ, 16
.equ    SY_PERCENTEQ, 17
.equ    SY_OREQ, 20

# Bytes the assembler takes better as numbers.
.equ    C_QUOTE,     34                 # "
.equ    C_APOS,      39                 # '
.equ    C_BACKSLASH, 92                 # \

# --- calls ------------------------------------------------------------------

# PUSH r, POP r -- r kept on sp, fam's stack, and taken back.
.macro PUSH r
    addi    sp, sp, -4
    sw      \r, 0(sp)
.endm

.macro POP r
    lw      \r, 0(sp)
    addi    sp, sp, 4
.endm

.set    N_CALLS, 0

# EMIT_CALL id, target -- push the id of this place, and jump to target;
# a return to it comes back to Lret_<id>, after it.
.macro EMIT_CALL id, target
    addi    s11, s11, -4
    bltu    s11, s10, calls_full        # the stack of return ids is full
    li      t0, \id
    sw      t0, 0(s11)
    j       \target
Lret_\id:
.endm

# CALL target -- call target: each CALL has an id of its own.
.macro CALL target
    EMIT_CALL %N_CALLS, \target
    .set    N_CALLS, N_CALLS + 1
.endm

# RET -- return to the place the last call was made from.
.macro RET
    j       dispatch
.endm

# BST lo, hi -- the search tree of the ids lo to hi: t0 is the id, and
# it jumps to its place.  (A branch that is too far for one is made by the
# assembler into one the other way, over a `j`.)
.macro BST lo, hi
    .if \lo > \hi
        j       dispatch_lost
    .else
        .if \lo == \hi
            j   Lret_\lo
        .else
            BST_NODE %((\lo + \hi) / 2), \lo, \hi
        .endif
    .endif
.endm

.macro BST_NODE mid, lo, hi
    li      t1, \mid
    beq     t0, t1, Lret_\mid
    blt     t0, t1, Lleft_\mid
    BST     %(\mid + 1), \hi
Lleft_\mid:
    BST     \lo, %(\mid - 1)
.endm

# --- writing ----------------------------------------------------------------

# WBYTE r -- the byte in r written where S_SINK says: the serial port, or
# the output.  It changes t2, t3 and t4, and so r is none of them.
.macro WBYTE r
    li      t2, STATE
    lw      t3, S_SINK(t2)
    bnez    t3, .Lwout\@
    li      t2, UART
.Lwuart\@:
    lbu     t3, 5(t2)                   # Line Status Register
    andi    t3, t3, 0x20                # room to write a byte?
    beqz    t3, .Lwuart\@
    sb      \r, 0(t2)
    j       .Lwdone\@
.Lwout\@:
    li      t2, CTX
    lw      t3, OUT(t2)
    li      t4, OUTPUT_END
    bgeu    t3, t4, output_full
    sb      \r, 0(t3)
    addi    t3, t3, 1
    sw      t3, OUT(t2)
.Lwdone\@:
.endm

# --- \ ----------------------------------------------------------------------

    .global _start
_start:
#:I \
    li      t0, CTX
    lw      t1, POS(t0)
    lw      t2, END(t0)
    li      t3, '\n'
1:  bgeu    t1, t2, 2f                  # to the end of the line, or of all
    lbu     t4, 0(t1)
    addi    t1, t1, 1
    bne     t4, t3, 1b
2:  sw      t1, POS(t0)

# --- stdlib -----------------------------------------------------------------

#:I stdlib
    li      s10, RIDS
    li      s11, RIDS_TOP
    li      t2, STATE
    sw      zero, S_SINK(t2)

    CALL    read

    # The tokens, written as text, if the test harness asked for them.
    li      t2, DUMP
    lw      t3, 0(t2)
    li      t4, DUMP_TOKENS
    bne     t3, t4, 1f
    sw      zero, 0(t2)
    CALL    dump_tokens
    j       2f

1:  CALL    parse

    # The tree, written as text, if the test harness asked for it.
    li      t2, DUMP
    lw      t3, 0(t2)
    li      t4, DUMP_TREE
    bne     t3, t4, 3f
    sw      zero, 0(t2)
    CALL    dump_tree
    j       2f

3:  CALL    compile

2:  # All of the input is the compiler's: fam is to read none of it.
    li      t2, CTX
    lw      t3, END(t2)
    sw      t3, POS(t2)
    j       stdlib_done

# emit_word -- a0, written to the output.
emit_word:
    li      t2, CTX
    lw      t3, OUT(t2)
    addi    t4, t3, 4
    li      t5, OUTPUT_END
    bgtu    t4, t5, output_full
    sw      a0, 0(t3)
    sw      t4, OUT(t2)
    RET

# --- the reader (docs/stdlib.md, 5.5) ---------------------------------------

# read -- the input, from fam's position to its end, into tokens at TOKENS,
# ended by one of the kind T_END; and the table of files, at FILES.  The
# first error found is said, and the compiler stops.
#
#   s1 = where the reader is     s2 = the input's end
#   s5 = the byte it is at       s6 = where the token it reads begins
#   s7, s8, s9 = as each part below says
read:
    li      t2, CTX
    lw      s1, POS(t2)
    lw      s2, END(t2)
    li      t2, STATE
    li      t3, TOKENS
    sw      t3, S_TOKENS(t2)
    # The first file, <input>, from here: for input with no marker line.
    li      t3, FILES
    sw      s1, 0(t3)
    lla     t4, name_input
    sw      t4, 4(t3)
    li      t4, 7
    sw      t4, 8(t3)
    addi    t3, t3, 12
    sw      t3, S_FILES(t2)

read_next:
    bgeu    s1, s2, read_end
    lbu     s5, 0(s1)
    li      t2, ' '
    beq     s5, t2, read_space
    li      t2, '\t'
    beq     s5, t2, read_space
    li      t2, '\n'
    beq     s5, t2, read_space
    li      t2, '\r'
    beq     s5, t2, read_space
    li      t2, 1
    beq     s5, t2, read_marker
    li      t2, '/'
    beq     s5, t2, read_slash
    li      t2, C_QUOTE
    beq     s5, t2, read_string
    li      t2, 'b'
    beq     s5, t2, read_b
    li      t2, '_'
    beq     s5, t2, read_name
    ori     t3, s5, 0x20                # a letter, either case?
    addi    t3, t3, -'a'
    li      t2, 26
    bltu    t3, t2, read_name
    addi    t3, s5, -'0'                # a digit?
    li      t2, 10
    bltu    t3, t2, read_number
    j       read_symbol

read_space:
    addi    s1, s1, 1
    j       read_next

# A marker line: 0x01, the file's name, a newline.  Its text is from
# after the newline.
read_marker:
    addi    t3, s1, 1                   # t3 = the name
    mv      t4, t3
1:  bgeu    t4, s2, 2f
    lbu     t5, 0(t4)
    li      t6, '\n'
    beq     t5, t6, 2f
    addi    t4, t4, 1
    j       1b
2:  sub     t5, t4, t3                  # t5 = its length
    addi    t4, t4, 1                   # t4 = where the file's text begins
    bleu    t4, s2, 3f
    mv      t4, s2
3:  li      t2, STATE
    lw      t6, S_FILES(t2)
    addi    a1, t6, 12
    li      a0, FILES_END
    bgtu    a1, a0, files_full
    sw      t4, 0(t6)
    sw      t3, 4(t6)
    sw      t5, 8(t6)
    sw      a1, S_FILES(t2)
    mv      s1, t4
    j       read_next

# A `/`: a comment, or the operator.
read_slash:
    addi    t3, s1, 1
    bgeu    t3, s2, read_symbol
    lbu     t4, 0(t3)
    li      t2, '/'
    beq     t4, t2, read_line_comment
    li      t2, '*'
    beq     t4, t2, read_block_comment
    j       read_symbol

read_line_comment:
1:  bgeu    s1, s2, read_next
    lbu     t4, 0(s1)
    li      t2, '\n'
    beq     t4, t2, read_next
    addi    s1, s1, 1
    j       1b

# /* ... */, counting each /* within it (s7 = how deep).  The end of the
# input, or of the file (a marker), first, is an error at its /*.
read_block_comment:
    mv      s6, s1
    addi    s1, s1, 2
    li      s7, 1
1:  bgeu    s1, s2, read_unended_comment
    lbu     t4, 0(s1)
    li      t2, 1
    beq     t4, t2, read_unended_comment
    addi    t3, s1, 1
    bgeu    t3, s2, 3f
    lbu     t5, 0(t3)
    li      t2, '/'
    bne     t4, t2, 2f
    li      t2, '*'
    bne     t5, t2, 3f
    addi    s7, s7, 1                   # /* within it
    addi    s1, s1, 2
    j       1b
2:  li      t2, '*'
    bne     t4, t2, 3f
    li      t2, '/'
    bne     t5, t2, 3f
    addi    s7, s7, -1                  # */
    addi    s1, s1, 2
    beqz    s7, read_next
    j       1b
3:  addi    s1, s1, 1
    j       1b
read_unended_comment:
    lla     a0, msg_unended_comment
    mv      a1, s6
    li      a2, 2
    li      a4, 0
    li      a5, 0
    j       error_at

# "...": to its own ", on its line, with escapes (read_escape).
read_string:
    mv      s6, s1
    addi    s1, s1, 1
1:  bgeu    s1, s2, read_unended_string
    lbu     t4, 0(s1)
    li      t2, '\n'
    beq     t4, t2, read_unended_string
    li      t2, 1
    beq     t4, t2, read_unended_string
    li      t2, C_QUOTE
    beq     t4, t2, 3f
    li      t2, C_BACKSLASH
    bne     t4, t2, 2f
    CALL    read_escape
    j       1b
2:  addi    s1, s1, 1
    j       1b
3:  addi    s1, s1, 1
    li      a0, T_STRING
    li      a1, 0
    mv      a2, s6
    sub     a3, s1, s6
    CALL    token
    j       read_next
read_unended_string:
    lla     a0, msg_unended_string
    mv      a1, s6
    li      a2, 1
    li      a4, 0
    li      a5, 0
    j       error_at

# read_escape -- s1 is at a \ in a string or a byte: it is moved past the
# escape, if it is one of docs/stdlib.md 4.6's; past the \ only, if the
# line or the input ends there (the string is not ended: the caller says
# so); and if it is none, that is the error.
read_escape:
    addi    t3, s1, 1                   # t3 = what is escaped
    bgeu    t3, s2, 9f
    lbu     t4, 0(t3)
    li      t2, 'n'
    beq     t4, t2, 1f
    li      t2, 't'
    beq     t4, t2, 1f
    li      t2, '0'
    beq     t4, t2, 1f
    li      t2, C_BACKSLASH
    beq     t4, t2, 1f
    li      t2, C_QUOTE
    beq     t4, t2, 1f
    li      t2, C_APOS
    beq     t4, t2, 1f
    li      t2, 'x'
    beq     t4, t2, 2f
    li      t2, '\n'
    beq     t4, t2, 9f
    li      t2, 1
    beq     t4, t2, 9f
    lla     a0, msg_unknown_escape      # none of them
    mv      a1, t3
    li      a2, 1
    mv      a3, t3
    li      a4, 1
    lla     a5, msg_backtick
    j       error_at
1:  addi    s1, s1, 2
    RET
2:  addi    t5, s1, 4                   # \x and two hex digits
    bgtu    t5, s2, 8f
    lbu     t4, 2(s1)
    addi    t6, t4, -'0'
    li      t2, 10
    bltu    t6, t2, 3f
    ori     t6, t4, 0x20
    addi    t6, t6, -'a'
    li      t2, 6
    bgeu    t6, t2, 8f
3:  lbu     t4, 3(s1)
    addi    t6, t4, -'0'
    li      t2, 10
    bltu    t6, t2, 4f
    ori     t6, t4, 0x20
    addi    t6, t6, -'a'
    li      t2, 6
    bgeu    t6, t2, 8f
4:  addi    s1, s1, 4
    RET
8:  lla     a0, msg_short_escape
    mv      a1, s1
    li      a2, 2
    li      a4, 0
    li      a5, 0
    j       error_at
9:  addi    s1, s1, 1
    RET

# A `b`: a byte, b'a', if a ' is after it; else a name.
read_b:
    addi    t3, s1, 1
    bgeu    t3, s2, read_name
    lbu     t4, 0(t3)
    li      t2, C_APOS
    bne     t4, t2, read_name
    mv      s6, s1
    addi    s1, s1, 2
    bgeu    s1, s2, read_unended_byte
    lbu     t4, 0(s1)
    li      t2, '\n'
    beq     t4, t2, read_unended_byte
    li      t2, 1
    beq     t4, t2, read_unended_byte
    li      t2, C_APOS
    beq     t4, t2, read_empty_byte
    li      t2, C_BACKSLASH
    bne     t4, t2, 1f
    CALL    read_escape
    j       2f
1:  addi    s1, s1, 1
2:  bgeu    s1, s2, read_unended_byte
    lbu     t4, 0(s1)
    li      t2, C_APOS
    bne     t4, t2, read_unended_byte
    addi    s1, s1, 1
    li      a0, T_BYTE
    li      a1, 0
    mv      a2, s6
    sub     a3, s1, s6
    CALL    token
    j       read_next
read_unended_byte:
    lla     a0, msg_unended_byte
    mv      a1, s6
    li      a2, 2
    li      a4, 0
    li      a5, 0
    j       error_at
read_empty_byte:
    lla     a0, msg_empty_byte
    mv      a1, s6
    li      a2, 3
    li      a4, 0
    li      a5, 0
    j       error_at

# A name: a letter or _, then letters, digits and _; a keyword, if it is
# one of `keywords` (s7 = its length, s8 = which keyword is looked at).
read_name:
    mv      s6, s1
1:  addi    s1, s1, 1
    bgeu    s1, s2, 2f
    lbu     t4, 0(s1)
    li      t2, '_'
    beq     t4, t2, 1b
    ori     t3, t4, 0x20
    addi    t3, t3, -'a'
    li      t2, 26
    bltu    t3, t2, 1b
    addi    t3, t4, -'0'
    li      t2, 10
    bltu    t3, t2, 1b
2:  sub     s7, s1, s6
    lla     t3, keywords
    li      s8, 0
3:  lbu     t4, 0(t3)                   # its length: 0 ends the table
    beqz    t4, 6f
    bne     t4, s7, 5f
    mv      t5, s6
    addi    t6, t3, 1
    mv      a0, t4
4:  lbu     a1, 0(t5)
    lbu     a2, 0(t6)
    bne     a1, a2, 5f
    addi    t5, t5, 1
    addi    t6, t6, 1
    addi    a0, a0, -1
    bnez    a0, 4b
    li      a0, T_KEYWORD
    mv      a1, s8
    mv      a2, s6
    mv      a3, s7
    CALL    token
    j       read_next
5:  add     t3, t3, t4
    addi    t3, t3, 1
    addi    s8, s8, 1
    j       3b
6:  li      a0, T_NAME
    li      a1, 0
    mv      a2, s6
    mv      a3, s7
    CALL    token
    j       read_next

# A number: a digit, then letters, digits and _.  Its base (s7) by 0x or
# 0b; its digits, and _ among them (s8 = how many digits); and after them
# its suffix, if it has one, which is one of `suffixes` (s8 = which).
read_number:
    mv      s6, s1
1:  addi    s1, s1, 1
    bgeu    s1, s2, 2f
    lbu     t4, 0(s1)
    li      t2, '_'
    beq     t4, t2, 1b
    ori     t3, t4, 0x20
    addi    t3, t3, -'a'
    li      t2, 26
    bltu    t3, t2, 1b
    addi    t3, t4, -'0'
    li      t2, 10
    bltu    t3, t2, 1b
2:  li      s7, 10                      # the base, and t3 its digits
    mv      t3, s6
    addi    t5, s6, 1
    bgeu    t5, s1, 4f
    lbu     t4, 0(s6)
    li      t2, '0'
    bne     t4, t2, 4f
    lbu     t4, 1(s6)
    li      t2, 'x'
    bne     t4, t2, 3f
    li      s7, 16
    addi    t3, s6, 2
    j       4f
3:  li      t2, 'b'
    bne     t4, t2, 4f
    li      s7, 2
    addi    t3, s6, 2
4:  li      s8, 0                       # the digits
5:  bgeu    t3, s1, 9f
    lbu     t4, 0(t3)
    li      t2, '_'
    beq     t4, t2, 8f
    addi    t5, t4, -'0'
    li      t2, 10
    bltu    t5, t2, 6f
    li      t2, 16                      # a letter: a digit only of hex
    bne     s7, t2, 9f
    ori     t5, t4, 0x20
    addi    t5, t5, -'a'
    li      t2, 6
    bgeu    t5, t2, 9f
    j       7f
6:  bgeu    t5, s7, read_bad_digit      # a digit its base has not
7:  addi    s8, s8, 1
8:  addi    t3, t3, 1
    j       5b
9:  beqz    s8, read_no_digits
    sub     s9, s1, t3                  # its suffix: t3, s9 bytes
    li      s8, 0
    beqz    s9, 13f
    lla     a6, suffixes
    li      s8, 1
10: lbu     t4, 0(a6)                   # its length: 0 ends the table
    beqz    t4, read_bad_suffix
    bne     t4, s9, 12f
    mv      t5, t3
    addi    t6, a6, 1
    mv      a0, t4
11: lbu     a1, 0(t5)
    lbu     a2, 0(t6)
    bne     a1, a2, 12f
    addi    t5, t5, 1
    addi    t6, t6, 1
    addi    a0, a0, -1
    bnez    a0, 11b
    j       13f
12: add     a6, a6, t4
    addi    a6, a6, 1
    addi    s8, s8, 1
    j       10b
13: li      a0, T_NUMBER
    mv      a1, s8
    mv      a2, s6
    sub     a3, s1, s6
    CALL    token
    j       read_next
read_bad_digit:
    lla     a0, msg_bad_digit_2         # (only base 2 has a digit it has not)
    mv      a1, t3
    li      a2, 1
    li      a4, 0
    li      a5, 0
    j       error_at
read_no_digits:
    lla     a0, msg_no_digits
    mv      a1, s6
    sub     a2, s1, s6
    li      a4, 0
    li      a5, 0
    j       error_at
read_bad_suffix:
    lla     a0, msg_bad_suffix
    mv      a1, s6
    sub     a2, s1, s6
    mv      a3, t3
    mv      a4, s9
    lla     a5, msg_bad_suffix_end
    j       error_at

# Anything else: the longest of `symbols` that is there; and if none is,
# the error (s8 = which is looked at, s7 = its length).
read_symbol:
    lla     t3, symbols
    li      s8, 0
1:  lbu     t4, 0(t3)                   # its length: 0 ends the table
    beqz    t4, read_unknown
    add     t5, s1, t4
    bgtu    t5, s2, 3f
    mv      t5, s1
    addi    t6, t3, 1
    mv      a0, t4
2:  lbu     a1, 0(t5)
    lbu     a2, 0(t6)
    bne     a1, a2, 3f
    addi    t5, t5, 1
    addi    t6, t6, 1
    addi    a0, a0, -1
    bnez    a0, 2b
    mv      s7, t4
    li      t5, SY_DOT                  # .. : a . and another
    bne     s8, t5, 4f
    addi    t5, s1, 1
    bgeu    t5, s2, 4f
    lbu     t5, 1(s1)
    li      t6, '.'
    bne     t5, t6, 4f
    li      s8, SY_DOTDOT
    li      s7, 2
4:  li      a0, T_SYMBOL
    mv      a1, s8
    mv      a2, s1
    mv      a3, s7
    CALL    token
    add     s1, s1, s7
    j       read_next
3:  addi    t3, t3, 4
    addi    s8, s8, 1
    j       1b
read_unknown:
    lla     a0, msg_unknown_start
    mv      a1, s1
    li      a2, 1
    mv      a3, s1
    li      a4, 1
    lla     a5, msg_backtick
    j       error_at

read_end:
    li      a0, T_END
    li      a1, 0
    mv      a2, s2
    li      a3, 0
    CALL    token
    RET

# token -- a token: a0 its kind, a1 which one, a2 where its text begins,
# a3 how long it is; after the last.
token:
    li      t2, STATE
    lw      t3, S_TOKENS(t2)
    addi    t5, t3, 12
    li      t4, TOKENS_END
    bgtu    t5, t4, tokens_full
    sb      a0, 0(t3)
    sb      a1, 1(t3)
    sh      zero, 2(t3)
    sw      a2, 4(t3)
    sw      a3, 8(t3)
    sw      t5, S_TOKENS(t2)
    RET

# dump_tokens -- the tokens, written to the output as text: a line for
# each, its kind, which one, and its text (if it has any).
dump_tokens:
    li      t2, STATE
    li      t3, 1
    sw      t3, S_SINK(t2)
    li      s1, TOKENS
1:  lbu     s2, 0(s1)
    lla     a1, kind_names
    slli    t3, s2, 3                   # 8 bytes each
    add     a1, a1, t3
    CALL    wz
    lla     a1, msg_space
    CALL    wz
    lbu     a1, 1(s1)
    CALL    wdec
    lw      t3, 8(s1)
    beqz    t3, 2f
    lla     a1, msg_space
    CALL    wz
    lw      a1, 4(s1)
    lw      a2, 8(s1)
    CALL    wstr
2:  lla     a1, msg_nl
    CALL    wz
    beqz    s2, 3f                      # the end
    addi    s1, s1, 12
    j       1b
3:  RET

# --- the parser (docs/stdlib.md, 5.6) ---------------------------------------

# parse -- the tokens, from TOKENS, into the tree, from TREE: the program,
# a node of the kind N_PROGRAM whose children are its items; kept at
# S_ROOT.  The first error found is said, and the compiler stops.
#
# All of the parser reads the tokens by s1, the token it is at, which each
# part moves past what it reads.  Each part gives back the node it made in
# a0, and keeps s2-s9 as it found them (by sp: PUSH, POP).  A node's kind
# is N_*, which one (byte 1) and what more (bytes 2-3) as each says.
parse:
    CALL    find_macros
    li      t2, STATE
    li      t3, TREE
    sw      t3, S_TREE(t2)
    li      s1, TOKENS
    li      a0, N_PROGRAM
    li      a1, 0
    mv      a2, s1
    CALL    node
    mv      s2, a0
    li      t2, STATE
    sw      zero, S_TESTMODE(t2)
    sw      zero, S_NTESTS(t2)
1:  lbu     t2, 0(s1)
    beqz    t2, 9f                      # the end
    CALL    at_test                     # test { .. }
    beqz    a0, 2f
    mv      a0, s2
    CALL    parse_tests
    j       1b
2:  lla     a0, msg_exp_item
    CALL    parse_item
    PUSH    a0
    mv      a1, a0
    mv      a0, s2
    CALL    adopt
    POP     a0                          # (lib/testlib.fam's run_tests_end:
    CALL    is_test_lib                 #   test mode)
    j       1b
9:  sw      s1, 4(s2)                   # (its token: the end)
    li      t2, STATE
    sw      s2, S_ROOT(t2)
    lw      t3, S_TESTMODE(t2)          # test mode: main, made to run them
    beqz    t3, 91f
    mv      a0, s2
    CALL    test_main
91: RET

# parse_item -- a0 = an item, at s1: fn, struct, let, trait, impl, macro;
# or the error a0 (to "found `").
parse_item:
    lbu     t2, 0(s1)
    li      t3, T_KEYWORD
    bne     t2, t3, fail_expected
    lbu     t2, 1(s1)
    li      t3, KW_FN
    beq     t2, t3, parse_fn
    li      t3, KW_STRUCT
    beq     t2, t3, parse_struct
    li      t3, KW_LET
    beq     t2, t3, parse_let
    li      t3, KW_TRAIT
    beq     t2, t3, parse_trait
    li      t3, KW_IMPL
    beq     t2, t3, parse_impl
    li      t3, KW_MACRO
    beq     t2, t3, parse_macro
    j       fail_expected

# at_test -- a0 = 1 if a test block begins at s1: the name `test`, and
# `{` (test is no keyword: a name test elsewhere is as any other).
at_test:
    li      a0, 0
    lbu     t2, 0(s1)
    li      t3, T_NAME
    bne     t2, t3, 9f
    lbu     t2, 12(s1)
    li      t3, T_SYMBOL
    bne     t2, t3, 9f
    lbu     t2, 13(s1)
    li      t3, SY_LBRACE
    bne     t2, t3, 9f
    PUSH    s1
    mv      a0, s1
    lla     a1, text_test
    li      a2, 4
    CALL    text_is
    POP     s1
9:  RET

# parse_tests -- test { items }, at s1, of the program a0: its items, in
# test mode (S_TESTMODE) the program's, and each fn whose name begins
# with test kept as a test (TESTS); else gone past, to its `}`, unread
# (what is in it may be of lib/testlib.fam, which is not there).
#   s2 = the program   s3 = each item
parse_tests:
    PUSH    s2
    PUSH    s3
    mv      s2, a0
    mv      s3, s1                      # (its `test`, for the error)
    addi    s1, s1, 24                  # test {
    li      t2, STATE
    lw      t3, S_TESTMODE(t2)
    bnez    t3, 1f
    li      t4, 1                       # (how deep, in braces)
5:  lbu     t2, 0(s1)
    beqz    t2, 6f
    li      t3, T_SYMBOL
    bne     t2, t3, 7f
    lbu     t2, 1(s1)
    li      t3, SY_LBRACE
    bne     t2, t3, 51f
    addi    t4, t4, 1
51: li      t3, SY_RBRACE
    bne     t2, t3, 7f
    addi    t4, t4, -1
    beqz    t4, 9f
7:  addi    s1, s1, 12
    j       5b
6:  lla     a0, msg_unclosed            # this file contains an unclosed
    lw      a1, 4(s3)                   #   delimiter
    lw      a2, 8(s3)
    li      a4, 0
    li      a5, 0
    j       error_at
1:  li      a0, SY_RBRACE
    CALL    at_sym
    bnez    a0, 9f
    lla     a0, msg_exp_item_rbrace
    CALL    parse_item
    mv      s3, a0
    li      t2, STATE
    lw      t3, S_TESTMODE(t2)
    beqz    t3, 1b
    mv      a0, s2
    mv      a1, s3
    CALL    adopt
    lbu     t2, 0(s3)                   # a fn named test*: a test
    li      t3, N_FN
    bne     t2, t3, 1b
    lw      t2, 4(s3)
    lw      t3, 8(t2)
    li      t4, 4
    bltu    t3, t4, 1b
    lw      a0, 4(t2)
    lla     a1, text_test
    li      a2, 4
    CALL    a_same
    beqz    a0, 1b
    mv      a0, s3                      # (of no parameters)
    CALL    fn_params
    lw      t2, 8(a0)
    beqz    t2, 2f
    lla     a0, msg_test_params
    mv      a1, s3
    j       error_node_msg
2:  li      t2, STATE
    lw      t3, S_NTESTS(t2)
    slli    t4, t3, 2
    li      t5, TESTS
    add     t4, t4, t5
    li      t5, TESTS_END
    bgeu    t4, t5, tvars_full
    sw      s3, 0(t4)
    addi    t3, t3, 1
    sw      t3, S_NTESTS(t2)
    j       1b
9:  addi    s1, s1, 12                  # }
    POP     s3
    POP     s2
    RET

# is_test_lib -- test mode (S_TESTMODE), if the item a0 is the fn
# run_tests_end (lib/testlib.fam's).
is_test_lib:
    lbu     t2, 0(a0)
    li      t3, N_FN
    bne     t2, t3, 9f
    lw      a0, 4(a0)
    lla     a1, text_run_tests_end
    li      a2, 13
    CALL    text_is
    beqz    a0, 9f
    li      t2, STATE
    li      t3, 1
    sw      t3, S_TESTMODE(t2)
9:  RET

# test_main -- of test mode: the program's main, if it has one, renamed
# ({main}: no name of a program's), and a main of the program a0 made to
# run each test, in order, by lib/testlib.fam's fns:
#   fn main() -> i32 {
#       run_tests_start();
#       run_test_begin("test_a"); test_a(); run_test_end();
#       ...
#       run_tests_end()
#   }
#   s2 = the program   s3 = the main   s4 = its body   s5 = each test
test_main:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    PUSH    s5
    mv      s2, a0
    lw      s3, 8(s2)                   # main, renamed
1:  beqz    s3, 2f
    lbu     t2, 0(s3)
    li      t3, N_FN
    bne     t2, t3, 11f
    lw      a0, 4(s3)
    lla     a1, text_main
    li      a2, 4
    CALL    text_is
    beqz    a0, 11f
    lla     a0, text_main_old
    li      a1, 6
    CALL    fmt_tok
    sw      a0, 4(s3)
11: lw      s3, 12(s3)
    j       1b
2:  lla     a0, text_main               # fn main() -> i32 {
    li      a1, 4
    CALL    fmt_tok
    mv      a2, a0
    li      a0, N_FN
    li      a1, 0
    CALL    node
    mv      s3, a0
    li      t2, 3                       # (a type, a body)
    sh      t2, 2(s3)
    li      a0, N_PARAMS
    li      a1, 0
    lw      a2, 4(s3)
    CALL    node
    mv      a1, a0
    mv      a0, s3
    CALL    adopt
    lla     a0, text_i32
    li      a1, 3
    CALL    fmt_tok
    mv      a2, a0
    li      a0, N_TNAME
    li      a1, 0
    CALL    node
    mv      a1, a0
    mv      a0, s3
    CALL    adopt
    li      a0, N_BLOCK
    li      a1, 0
    lw      a2, 4(s3)
    CALL    node
    mv      s4, a0
    li      t2, 1                       # (its last: its value)
    sh      t2, 2(s4)
    lla     a0, text_run_tests_start
    li      a1, 15
    CALL    test_call0
    li      s5, 0                       # each test
3:  li      t2, STATE
    lw      t3, S_NTESTS(t2)
    bgeu    s5, t3, 4f
    slli    t2, s5, 2
    li      t3, TESTS
    add     t2, t2, t3
    lw      t2, 0(t2)
    lw      t2, 4(t2)                   # its name's token
    PUSH    t2
    lla     a0, text_run_test_begin     # run_test_begin("test_a")
    li      a1, 14
    lw      a2, 4(s3)
    CALL    fmt_call
    PUSH    a0
    li      a0, T_STRING                # (its name, a string: the bytes
    li      a1, 0                       #   either side its quotes, as it
    lw      t2, 4(sp)                   #   were)
    lw      a2, 4(t2)
    addi    a2, a2, -1
    lw      a3, 8(t2)
    addi    a3, a3, 2
    CALL    token
    li      t2, STATE
    lw      a2, S_TOKENS(t2)
    addi    a2, a2, -12
    li      a0, N_STRING
    li      a1, 0
    CALL    node
    mv      a1, a0
    lw      a0, 0(sp)
    CALL    adopt
    POP     a1
    mv      a0, s4
    CALL    adopt
    POP     t2                          # test_a()
    lw      a0, 4(t2)
    lw      a1, 8(t2)
    mv      a2, t2
    CALL    fmt_call
    mv      a1, a0
    mv      a0, s4
    CALL    adopt
    lla     a0, text_run_test_end       # run_test_end()
    li      a1, 12
    CALL    test_call0
    addi    s5, s5, 1
    j       3b
4:  lla     a0, text_run_tests_end      # run_tests_end(): its value
    li      a1, 13
    CALL    test_call0
    mv      a0, s3
    mv      a1, s4
    CALL    adopt
    mv      a0, s2
    mv      a1, s3
    CALL    adopt
    POP     s5
    POP     s4
    POP     s3
    POP     s2
    RET

# test_call0 -- of test_main: a call of the fn named by the a1 bytes at
# a0, of no arguments, made the last of the block s4 (its token main's,
# s3's).
test_call0:
    lw      a2, 4(s3)
    CALL    fmt_call
    mv      a1, a0
    mv      a0, s4
    j       adopt

# fn name<generics>(params) -> type { body }, or with `;` for its body
# (in a trait).  Its children: its generics (if any), N_PARAMS, its type
# (if any), its body (if any); what more: 1 if it has a type, 2 a body.
parse_fn:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    addi    s1, s1, 12                  # fn
    CALL    expect_name
    mv      a2, a0
    li      a0, N_FN
    li      a1, 0
    CALL    node
    mv      s2, a0
    li      s4, 0
    li      a0, SY_LT
    CALL    at_sym
    beqz    a0, 1f
    CALL    parse_generics
    mv      a1, a0
    mv      a0, s2
    CALL    adopt
1:  li      a0, N_PARAMS
    li      a1, 0
    mv      a2, s1
    CALL    node
    mv      s3, a0
    mv      a0, s2
    mv      a1, s3
    CALL    adopt
    li      a0, SY_LPAREN
    lla     a1, msg_exp_lparen
    CALL    expect_sym
2:  li      a0, SY_RPAREN
    CALL    at_sym
    bnez    a0, 6f
    CALL    parse_param
    mv      a1, a0
    mv      a0, s3
    CALL    adopt
    li      a0, SY_COMMA
    CALL    at_sym
    beqz    a0, 5f
    addi    s1, s1, 12
    j       2b
5:  li      a0, SY_RPAREN
    lla     a1, msg_exp_comma_rparen
    CALL    expect_sym
    j       7f
6:  addi    s1, s1, 12                  # )
7:  li      a0, SY_ARROW
    CALL    at_sym
    beqz    a0, 8f
    addi    s1, s1, 12
    CALL    parse_type
    mv      a1, a0
    mv      a0, s2
    CALL    adopt
    ori     s4, s4, 1
8:  li      a0, SY_SEMI
    CALL    at_sym
    beqz    a0, 9f
    addi    s1, s1, 12                  # a signature only
    j       10f
9:  li      a0, SY_LBRACE
    CALL    at_sym
    bnez    a0, 11f
    lla     a0, msg_exp_fn_body
    j       fail_expected
11: CALL    parse_block
    mv      a1, a0
    mv      a0, s2
    CALL    adopt
    ori     s4, s4, 2
10: sh      s4, 2(s2)
    mv      a0, s2
    POP     s4
    POP     s3
    POP     s2
    RET

# A parameter: name: type (N_PARAM, its child the type); or self, &self,
# &mut self (N_SELF, which: 0, 1, 2).
parse_param:
    PUSH    s2
    li      a0, KW_SELF
    CALL    at_kw
    beqz    a0, 1f
    li      a0, N_SELF
    li      a1, 0
    mv      a2, s1
    CALL    node
    addi    s1, s1, 12
    j       9f
1:  li      a0, SY_AMP
    CALL    at_sym
    beqz    a0, 3f
    mv      s2, s1
    addi    s1, s1, 12
    li      a0, KW_MUT
    CALL    at_kw
    li      a1, 1
    beqz    a0, 2f
    addi    s1, s1, 12
    li      a1, 2
2:  li      a0, KW_SELF
    CALL    at_kw                       # (which keeps a1)
    beqz    a0, 21f
    li      a0, N_SELF
    mv      a2, s2
    CALL    node
    addi    s1, s1, 12
    j       9f
21: lla     a0, msg_exp_self
    j       fail_expected
3:  CALL    expect_name
    mv      a2, a0
    li      a0, N_PARAM
    li      a1, 0
    CALL    node
    mv      s2, a0
    li      a0, SY_COLON
    lla     a1, msg_exp_colon
    CALL    expect_sym
    CALL    parse_type
    mv      a1, a0
    mv      a0, s2
    CALL    adopt
    mv      a0, s2
9:  POP     s2
    RET

# <T: A + B, U>: N_GENERICS, each N_GPARAM, the types of its bounds its
# children.
parse_generics:
    PUSH    s2
    PUSH    s3
    li      a0, N_GENERICS
    li      a1, 0
    mv      a2, s1
    CALL    node
    mv      s2, a0
    addi    s1, s1, 12                  # <
1:  lbu     t2, 0(s1)                   # const N: u32 (which: 1; its type
    li      t3, T_KEYWORD               #   its child)
    bne     t2, t3, 11f
    lbu     t2, 1(s1)
    li      t3, KW_CONST
    bne     t2, t3, 11f
    addi    s1, s1, 12
    CALL    expect_name
    mv      a2, a0
    li      a0, N_GPARAM
    li      a1, 1
    CALL    node
    mv      s3, a0
    mv      a0, s2
    mv      a1, s3
    CALL    adopt
    li      a0, SY_COLON
    lla     a1, msg_exp_colon
    CALL    expect_sym
    CALL    parse_type
    mv      a1, a0
    mv      a0, s3
    CALL    adopt
    j       3f
11: CALL    expect_name
    mv      a2, a0
    li      a0, N_GPARAM
    li      a1, 0
    CALL    node
    mv      s3, a0
    mv      a0, s2
    mv      a1, s3
    CALL    adopt
    li      a0, SY_COLON
    CALL    at_sym
    beqz    a0, 3f
    addi    s1, s1, 12
2:  CALL    parse_type
    mv      a1, a0
    mv      a0, s3
    CALL    adopt
    li      a0, SY_PLUS
    CALL    at_sym
    beqz    a0, 3f
    addi    s1, s1, 12
    j       2b
3:  li      a0, SY_COMMA
    CALL    at_sym
    beqz    a0, 4f
    addi    s1, s1, 12
    lbu     t2, 0(s1)                   # (a comma after the last)
    li      t3, T_NAME
    beq     t2, t3, 1b
    li      t3, T_KEYWORD
    beq     t2, t3, 1b
4:  CALL    expect_gt
    mv      a0, s2
    POP     s3
    POP     s2
    RET

# struct Name<generics> { field: type, ... }: N_STRUCT, its generics (if
# any), and an N_FIELD for each, its type its child.  Or struct Name;
# (which: 1), of none.
parse_struct:
    PUSH    s2
    PUSH    s3
    addi    s1, s1, 12                  # struct
    CALL    expect_name
    mv      a2, a0
    li      a0, N_STRUCT
    li      a1, 0
    CALL    node
    mv      s2, a0
    li      a0, SY_LT
    CALL    at_sym
    beqz    a0, 1f
    CALL    parse_generics
    mv      a1, a0
    mv      a0, s2
    CALL    adopt
1:  li      a0, SY_SEMI                 # struct Name; (which: 1), of no
    CALL    at_sym                      #   fields, a value by its name
    beqz    a0, 11f
    li      t2, 1
    sb      t2, 1(s2)
    j       8f
11: li      a0, SY_LBRACE
    lla     a1, msg_exp_lbrace
    CALL    expect_sym
2:  li      a0, SY_RBRACE
    CALL    at_sym
    bnez    a0, 8f
    CALL    expect_name
    mv      a2, a0
    li      a0, N_FIELD
    li      a1, 0
    CALL    node
    mv      s3, a0
    mv      a0, s2
    mv      a1, s3
    CALL    adopt
    li      a0, SY_COLON
    lla     a1, msg_exp_colon
    CALL    expect_sym
    CALL    parse_type
    mv      a1, a0
    mv      a0, s3
    CALL    adopt
    li      a0, SY_COMMA
    CALL    at_sym
    beqz    a0, 3f
    addi    s1, s1, 12
    j       2b
3:  li      a0, SY_RBRACE
    lla     a1, msg_exp_comma_rbrace
    CALL    expect_sym
    j       9f
8:  addi    s1, s1, 12                  # }
9:  mv      a0, s2
    POP     s3
    POP     s2
    RET

# trait Name<generics> { fns }: N_TRAIT, its generics (if any), its fns.
parse_trait:
    PUSH    s2
    addi    s1, s1, 12                  # trait
    CALL    expect_name
    mv      a2, a0
    li      a0, N_TRAIT
    li      a1, 0
    CALL    node
    mv      s2, a0
    li      a0, SY_LT
    CALL    at_sym
    beqz    a0, 1f
    CALL    parse_generics
    mv      a1, a0
    mv      a0, s2
    CALL    adopt
1:  mv      a0, s2
    CALL    parse_fns
    mv      a0, s2
    POP     s2
    RET

# impl<generics> Type { fns }, or impl<generics> Trait for Type { fns }:
# N_IMPL, its generics (if any), the type (or the trait, and the type),
# its fns; which: 1 if it is of a trait.
parse_impl:
    PUSH    s2
    li      a0, N_IMPL
    li      a1, 0
    mv      a2, s1
    CALL    node
    mv      s2, a0
    addi    s1, s1, 12                  # impl
    li      a0, SY_LT
    CALL    at_sym
    beqz    a0, 1f
    CALL    parse_generics
    mv      a1, a0
    mv      a0, s2
    CALL    adopt
1:  CALL    parse_type
    mv      a1, a0
    mv      a0, s2
    CALL    adopt
    li      a0, KW_FOR
    CALL    at_kw
    beqz    a0, 2f
    addi    s1, s1, 12
    li      t2, 1
    sb      t2, 1(s2)
    CALL    parse_type
    mv      a1, a0
    mv      a0, s2
    CALL    adopt
2:  mv      a0, s2
    CALL    parse_fns
    mv      a0, s2
    POP     s2
    RET

# parse_fns -- { fn ... fn ... }: each a child of a0.
parse_fns:
    PUSH    s2
    mv      s2, a0
    li      a0, SY_LBRACE
    lla     a1, msg_exp_lbrace
    CALL    expect_sym
1:  li      a0, SY_RBRACE
    CALL    at_sym
    bnez    a0, 8f
    li      a0, KW_FN
    CALL    at_kw
    bnez    a0, 2f
    lla     a0, msg_exp_fn_rbrace
    j       fail_expected
2:  CALL    parse_fn
    mv      a1, a0
    mv      a0, s2
    CALL    adopt
    j       1b
8:  addi    s1, s1, 12                  # }
    POP     s2
    RET

# macro name(a, b, rest...) { body }: N_MACRO, an N_MPARAM for each
# parameter, and N_BODY, whose token is the body's first, and what more
# how many tokens the body is; what more of N_MACRO: 1 if its last
# parameter takes the rest (`...`).  The body is read when it is used.
parse_macro:
    PUSH    s2
    PUSH    s3
    addi    s1, s1, 12                  # macro
    CALL    expect_name
    mv      a2, a0
    li      a0, N_MACRO
    li      a1, 0
    CALL    node
    mv      s2, a0
    li      a0, SY_LPAREN
    lla     a1, msg_exp_lparen
    CALL    expect_sym
1:  li      a0, SY_RPAREN
    CALL    at_sym
    bnez    a0, 5f
    CALL    expect_name
    mv      a2, a0
    li      a0, N_MPARAM
    li      a1, 0
    CALL    node
    mv      a1, a0
    mv      a0, s2
    CALL    adopt
    li      a0, SY_DOTS
    CALL    at_sym
    beqz    a0, 2f
    addi    s1, s1, 12
    li      t2, 1
    sh      t2, 2(s2)
    li      a0, SY_RPAREN
    lla     a1, msg_exp_rparen
    CALL    expect_sym
    j       6f
2:  li      a0, SY_COMMA
    CALL    at_sym
    beqz    a0, 3f
    addi    s1, s1, 12
    j       1b
3:  li      a0, SY_RPAREN
    lla     a1, msg_exp_comma_rparen
    CALL    expect_sym
    j       6f
5:  addi    s1, s1, 12                  # )
6:  li      a0, SY_LBRACE
    CALL    at_sym
    bnez    a0, 7f
    lla     a0, msg_exp_lbrace
    j       fail_expected
7:  mv      s3, s1                      # the {
    addi    s1, s1, 12
    li      a0, N_BODY
    li      a1, 0
    mv      a2, s1
    CALL    node
    mv      a1, a0
    mv      a0, s2
    CALL    adopt
    li      t4, 1                       # how deep, in braces
    li      t5, 0                       # how many tokens
8:  lbu     t2, 0(s1)
    beqz    t2, 12f                     # the end, first
    li      t3, T_SYMBOL
    bne     t2, t3, 11f
    lbu     t2, 1(s1)
    li      t3, SY_LBRACE
    bne     t2, t3, 10f
    addi    t4, t4, 1
    j       11f
10: li      t3, SY_RBRACE
    bne     t2, t3, 11f
    addi    t4, t4, -1
    beqz    t4, 13f
11: addi    t5, t5, 1
    addi    s1, s1, 12
    j       8b
12: lla     a0, msg_unclosed            # the body is not ended
    lw      a1, 4(s3)
    li      a2, 1
    li      a4, 0
    li      a5, 0
    j       error_at
13: li      t2, 0xFFFF
    bgtu    t5, t2, 14f
    lw      t2, 8(s2)                   # its N_BODY: the last child
15: lw      t3, 12(t2)
    beqz    t3, 16f
    mv      t2, t3
    j       15b
16: sh      t5, 2(t2)
    addi    s1, s1, 12                  # }
    mv      a0, s2
    POP     s3
    POP     s2
    RET
14: lla     a0, msg_macro_long
    lw      a1, 4(s3)
    li      a2, 1
    li      a4, 0
    li      a5, 0
    j       error_at

# let or var, name, `:` and a type, `=` and a value, `;`: N_LET, which: 0
# for let, 1 for var; its children its type and its value, as it has
# them; what more: 1 if it has a type, 2 if a value.
parse_let:
    PUSH    s2
    PUSH    s3
    lbu     s3, 1(s1)                   # let, or var
    addi    s1, s1, 12
    CALL    expect_name
    mv      a2, a0
    li      a0, N_LET
    addi    a1, s3, -KW_LET
    CALL    node
    mv      s2, a0
    li      s3, 0
    li      a0, SY_COLON
    CALL    at_sym
    beqz    a0, 1f
    addi    s1, s1, 12
    CALL    parse_type
    mv      a1, a0
    mv      a0, s2
    CALL    adopt
    ori     s3, s3, 1
1:  li      a0, SY_EQ
    CALL    at_sym
    beqz    a0, 2f
    addi    s1, s1, 12
    li      a0, 1
    CALL    parse_expr
    mv      a1, a0
    mv      a0, s2
    CALL    adopt
    ori     s3, s3, 2
2:  sh      s3, 2(s2)
    andi    t2, s3, 2                   # what may follow, by what it has
    beqz    t2, 21f                     #   (after its value: what this
    lw      a2, 8(s2)                   #   parser takes after it)
    andi    t3, s3, 1
    beqz    t3, 22f
    lw      a2, 12(a2)
22: li      a0, SY_SEMI
    li      a1, FB_SEMI
    CALL    expect_after
    j       4f
21:
    lla     a1, msg_exp_let_typed
    bnez    s3, 3f
    lla     a1, msg_exp_let_name
3:  li      a0, SY_SEMI
    CALL    expect_sym
4:  mv      a0, s2
    POP     s3
    POP     s2
    RET

# { statements }: N_BLOCK, each declaration and expression its child;
# what more: 1 if its last is its value (no `;` after it).  A block, or a
# loop, needs no `;` after it, to be a statement.
parse_block:
    PUSH    s2
    PUSH    s3
    li      a0, N_BLOCK
    li      a1, 0
    mv      a2, s1
    CALL    node
    mv      s2, a0
    li      a0, SY_LBRACE
    lla     a1, msg_exp_lbrace
    CALL    expect_sym
1:  li      a0, SY_RBRACE
    CALL    at_sym
    bnez    a0, 8f
    lbu     t2, 0(s1)
    li      t3, T_KEYWORD
    bne     t2, t3, 2f
    lbu     t2, 1(s1)
    li      t3, KW_LET
    beq     t2, t3, 11f
    li      t3, KW_VAR
    bne     t2, t3, 2f
11: CALL    parse_let
    mv      a1, a0
    mv      a0, s2
    CALL    adopt
    j       1b
2:  li      a0, SY_LBRACE               # a statement that begins with a
    CALL    at_sym                      #   block, or a loop, ends with it,
    bnez    a0, 21f                     #   as in Rust: what follows it is
    li      a0, KW_LOOP                 #   another
    CALL    at_kw
    beqz    a0, 22f
21: CALL    parse_primary
    j       23f
22: li      a0, 1
    CALL    parse_expr
23: mv      s3, a0
    mv      a0, s2
    mv      a1, s3
    CALL    adopt
    li      a0, SY_SEMI
    CALL    at_sym
    beqz    a0, 3f
    addi    s1, s1, 12
    j       1b
3:  li      a0, SY_RBRACE
    CALL    at_sym
    beqz    a0, 4f
    li      t2, 1                       # its last is its value
    sh      t2, 2(s2)
    j       8f
4:  lbu     t2, 0(s3)
    li      t3, N_BLOCK
    beq     t2, t3, 1b
    li      t3, N_LOOP
    beq     t2, t3, 1b
    li      a0, FB_SEMI | FB_RC         # what this parser takes after it
    mv      a1, s3
    j       fail_after
8:  addi    s1, s1, 12                  # }
    mv      a0, s2
    POP     s3
    POP     s2
    RET

# parse_expr -- an expression, of operators that bind at least as much as
# a0 (binary_prec): C's order (docs/stdlib.md 4.7).  `as`, 13, binds more
# than any; `? :`, 2, and the assignments, 1, are from the right.  A
# branch of `? :` is any expression, an assignment too, and its second may
# be left out.
#   s2 = the least it takes    s3 = what it has so far    s4, s5, s6 as
#   each part says
parse_expr:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    PUSH    s5
    PUSH    s6
    mv      s2, a0
    CALL    parse_unary
    mv      s3, a0
1:  lbu     t2, 0(s1)
    li      t3, T_KEYWORD
    bne     t2, t3, 2f
    lbu     t2, 1(s1)                   # as Type
    li      t3, KW_AS
    bne     t2, t3, 9f
    li      t3, 13
    bgt     s2, t3, 9f
    li      a0, N_CAST
    li      a1, 0
    mv      a2, s1
    CALL    node
    mv      s4, a0
    addi    s1, s1, 12
    mv      a0, s4
    mv      a1, s3
    CALL    adopt
    CALL    parse_type
    mv      a1, a0
    mv      a0, s4
    CALL    adopt
    mv      s3, s4
    j       1b
2:  li      t3, T_SYMBOL
    bne     t2, t3, 9f
    lbu     t2, 1(s1)
    lla     t3, binary_prec
    add     t3, t3, t2
    lbu     s4, 0(t3)                   # how much it binds
    beqz    s4, 9f
    blt     s4, s2, 9f
    li      t3, 2
    beq     s4, t3, 5f
    mv      s5, s1                      # an operator, or an assignment
    addi    s1, s1, 12
    addi    a0, s4, 1                   # its right: what binds more,
    li      t3, 1                       #   or as much, for an assignment
    bne     s4, t3, 3f
    mv      a0, s4
3:  CALL    parse_expr
    mv      s6, a0
    li      a0, N_BINARY
    li      t3, 1
    bne     s4, t3, 4f
    li      a0, N_ASSIGN
4:  lbu     a1, 1(s5)
    mv      a2, s5
    CALL    node
    mv      s4, a0
    mv      a1, s3
    CALL    adopt
    mv      a0, s4
    mv      a1, s6
    CALL    adopt
    mv      s3, s4
    j       1b
5:  li      a0, N_TERNARY               # c ? a : b, c ? a
    li      a1, 0
    mv      a2, s1
    CALL    node
    mv      s4, a0
    addi    s1, s1, 12
    mv      a1, s3
    CALL    adopt
    li      a0, 1
    CALL    parse_expr
    mv      a1, a0
    mv      a0, s4
    CALL    adopt
    li      a0, SY_COLON
    CALL    at_sym
    beqz    a0, 6f
    addi    s1, s1, 12
    li      a0, 1
    CALL    parse_expr
    mv      a1, a0
    mv      a0, s4
    CALL    adopt
6:  mv      s3, s4
    j       1b
9:  mv      a0, s3
    POP     s6
    POP     s5
    POP     s4
    POP     s3
    POP     s2
    RET

# -x, !x, ~x, *x, &x, &mut x (N_UNARY, which: the operator's symbol, and
# SY_AMPMUT for &mut); or what parse_postfix reads.
parse_unary:
    PUSH    s2
    lbu     t2, 0(s1)
    li      t3, T_SYMBOL
    bne     t2, t3, 5f
    lbu     t2, 1(s1)
    li      t3, SY_MINUS
    beq     t2, t3, 1f
    li      t3, SY_BANG
    beq     t2, t3, 1f
    li      t3, SY_TILDE
    beq     t2, t3, 1f
    li      t3, SY_STAR
    beq     t2, t3, 1f
    li      t3, SY_AMP
    beq     t2, t3, 1f
    j       5f
1:  mv      a1, t2
    li      a0, N_UNARY
    mv      a2, s1
    CALL    node
    mv      s2, a0
    addi    s1, s1, 12
    lbu     t2, 1(s2)
    li      t3, SY_AMP
    bne     t2, t3, 2f
    li      a0, KW_MUT
    CALL    at_kw
    beqz    a0, 2f
    addi    s1, s1, 12
    li      t2, SY_AMPMUT
    sb      t2, 1(s2)
2:  CALL    parse_unary
    mv      a1, a0
    mv      a0, s2
    CALL    adopt
    mv      a0, s2
    j       9f
5:  CALL    parse_postfix
9:  POP     s2
    RET

# What parse_primary reads, and after it, as many as there are of: a
# call (args), N_CALL; .name(args), N_METHOD; .name, N_DOT; [index],
# N_INDEX.  Each has what it is of as its first child.
parse_postfix:
    PUSH    s2
    PUSH    s3
    CALL    parse_primary
    mv      s2, a0
1:  lbu     t2, 0(s1)
    li      t3, T_SYMBOL
    bne     t2, t3, 9f
    lbu     t2, 1(s1)
    li      t3, SY_LPAREN
    beq     t2, t3, 2f
    li      t3, SY_DOT
    beq     t2, t3, 3f
    li      t3, SY_LBRACK
    beq     t2, t3, 4f
    j       9f
2:  li      a0, N_CALL
    li      a1, 0
    mv      a2, s1
    CALL    node
    mv      s3, a0
    mv      a1, s2
    CALL    adopt
    mv      a0, s3
    CALL    parse_args
    mv      s2, s3
    j       1b
3:  addi    s1, s1, 12                  # .
    CALL    expect_name
    mv      s3, a0
    li      a0, SY_PATH                 # .name::<types>(args): its types
    CALL    at_sym                      #   kept (turbo_find), a path of
    beqz    a0, 32f                     #   the name with them
    mv      a0, s3
    CALL    parse_turbofish
    PUSH    a0
    li      a0, SY_LPAREN
    lla     a1, msg_exp_lparen
    CALL    at_sym
    bnez    a0, 33f
    li      a0, SY_LPAREN
    lla     a1, msg_exp_lparen
    CALL    expect_sym
33: li      a0, N_METHOD
    li      a1, 0
    mv      a2, s3
    CALL    node
    mv      s3, a0
    POP     a1
    CALL    turbo_add
    j       34f
32: li      a0, SY_LPAREN
    CALL    at_sym
    beqz    a0, 31f
    li      a0, N_METHOD
    li      a1, 0
    mv      a2, s3
    CALL    node
    mv      s3, a0
34: mv      a0, s3
    mv      a1, s2
    CALL    adopt
    mv      a0, s3
    CALL    parse_args
    mv      s2, s3
    j       1b
31: li      a0, N_DOT
    li      a1, 0
    mv      a2, s3
    CALL    node
    mv      s3, a0
    mv      a1, s2
    CALL    adopt
    mv      s2, s3
    j       1b
4:  li      a0, N_INDEX                 # [i]; or a range, [a..b], [a..],
    li      a1, 0                       #   [..b], [..] (which: 1, and 2 if
    mv      a2, s1                      #   it has a, 4 if b; and they its
    CALL    node                        #   children)
    mv      s3, a0
    addi    s1, s1, 12
    mv      a1, s2
    CALL    adopt
    li      a0, SY_DOTDOT
    CALL    at_sym
    bnez    a0, 41f
    li      a0, 1
    CALL    parse_expr
    mv      a1, a0
    mv      a0, s3
    CALL    adopt
    li      a0, SY_DOTDOT
    CALL    at_sym
    beqz    a0, 43f
    li      t2, 2
    sb      t2, 1(s3)
41: lbu     t2, 1(s3)                   # ..
    ori     t2, t2, 1
    sb      t2, 1(s3)
    addi    s1, s1, 12
    li      a0, SY_RBRACK
    CALL    at_sym
    bnez    a0, 43f
    lbu     t2, 1(s3)
    ori     t2, t2, 4
    sb      t2, 1(s3)
    li      a0, 1
    CALL    parse_expr
    mv      a1, a0
    mv      a0, s3
    CALL    adopt
43: mv      a0, s3                      # (after what is last in it; `..`
    CALL    last_child                  #   too, if it is not a range)
    mv      a2, a0
    li      a1, FB_RB
    lbu     t2, 1(s3)
    andi    t2, t2, 1
    bnez    t2, 44f
    ori     a1, a1, FB_DOTDOT
44: li      a0, SY_RBRACK
    CALL    expect_after
    mv      s2, s3
    j       1b
9:  mv      a0, s2
    POP     s3
    POP     s2
    RET

# parse_args -- (a, b, c): each a child of a0; a comma after the last, or
# none.
parse_args:
    PUSH    s2
    mv      s2, a0
    addi    s1, s1, 12                  # (
1:  li      a0, SY_RPAREN
    CALL    at_sym
    bnez    a0, 8f
    li      a0, 1
    CALL    parse_expr
    mv      a1, a0
    mv      a0, s2
    CALL    adopt
    li      a0, SY_COMMA
    CALL    at_sym
    beqz    a0, 2f
    addi    s1, s1, 12
    j       1b
2:  mv      a0, s2                      # (after the last)
    CALL    last_child
    mv      a2, a0
    li      a0, SY_RPAREN
    li      a1, FB_COMMA | FB_RP
    CALL    expect_after
    j       9f
8:  addi    s1, s1, 12                  # )
9:  POP     s2
    RET

# lower_format -- a0 = what the use of format_args! a0 (its arguments its
# children: out, its string, the values) is: a block of calls, made of
# its string (docs/stdlib.md 4.6), whose value is ():
#   out.write_str("x=");  x.fmt(out');  ...
# each part of the string between its {}s written, and each value given
# to its fmt; out' being out if it is a &mut, and &mut out if not
# (N_REBORROW).  {{ and }} are { and }.  A method so made says, in which
# (its +1), which it calls: 1 write_str, 2 fmt (method_name); its token
# is the string's (for write_str) or the value's, where its errors are.
#   s2 = the use, then the block   s3 = out   s4 = the string
#   s5 = the next value   s6 = where in the string   s7 = the part's start
#   s8 = how many {}s   s9 = 1 if there are more {}s than values
lower_format:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    PUSH    s5
    PUSH    s6
    PUSH    s7
    PUSH    s8
    PUSH    s9
    mv      s2, a0
    lw      s3, 8(s2)
    beqz    s3, 90f
    lw      s4, 12(s3)
    beqz    s4, 90f
    lbu     t2, 0(s4)
    li      t3, N_STRING
    bne     t2, t3, 91f
    lw      s5, 12(s4)
    li      t2, STATE
    sw      zero, S_FMT_N(t2)
    li      a0, N_BLOCK
    li      a1, 0
    lw      a2, 4(s2)
    CALL    node
    mv      s2, a0
    li      s8, 0
    li      s9, 0
    CALL    fmt_bind
    lw      t2, 4(s4)
    lw      s6, 4(t2)
    lw      t3, 8(t2)
    add     t3, s6, t3
    addi    s6, s6, 1                   # (within its quotes)
    mv      s7, s6
1:  lw      t2, 4(s4)                   # its end
    lw      t3, 4(t2)
    lw      t4, 8(t2)
    add     t3, t3, t4
    addi    t3, t3, -1
    bgeu    s6, t3, 8f
    lbu     t2, 0(s6)
    li      t4, C_BACKSLASH
    bne     t2, t4, 2f
    addi    s6, s6, 2                   # an escape: as it is
    j       1b
2:  addi    t5, s6, 1                   # (the next, if there is one)
    li      t6, 0
    bgeu    t5, t3, 21f
    lbu     t6, 1(s6)
21: li      t4, '{'
    bne     t2, t4, 4f
    li      t4, '{'                     # {{: a {
    bne     t6, t4, 3f
    addi    a1, s6, 1
    CALL    fmt_part
    addi    s6, s6, 2
    mv      s7, s6
    j       1b
3:  addi    t5, s6, 1                   # {arg:spec}: the arg's end, at a
31: bgeu    t5, t3, 92f                 #   : or the }
    lbu     t2, 0(t5)
    li      t4, '}'
    beq     t2, t4, 32f
    li      t4, ':'
    beq     t2, t4, 32f
    addi    t5, t5, 1
    j       31b
32: mv      t6, t5                      # the }
33: bgeu    t6, t3, 92f
    lbu     t2, 0(t6)
    li      t4, '}'
    beq     t2, t4, 34f
    addi    t6, t6, 1
    j       33b
34: PUSH    t6
    PUSH    t5
    mv      a1, s6                      # the part before it
    CALL    fmt_part
    lw      t5, 0(sp)                   # its spec: after the :, or none
    lw      a1, 4(sp)
    lbu     t2, 0(t5)
    li      t4, ':'
    bne     t2, t4, 35f
    addi    a1, t5, 1
35: PUSH    a1
    lw      a2, 8(sp)                   # .*: the precision, the next value
    CALL    fmt_wp                      #   (before its own)
    li      t2, STATE
    sw      zero, S_FMT_W(t2)
    sw      zero, S_FMT_P(t2)
    andi    a0, a0, 2
    beqz    a0, 36f
    mv      a1, s6
    mv      a2, s6
    CALL    fmt_arg
    li      t2, STATE
    sw      s5, S_FMT_P(t2)
    bnez    s5, 36f
    li      s9, 1
36: addi    a1, s6, 1                   # its value (s5: fmt_arg)
    lw      a2, 4(sp)
    CALL    fmt_arg
    lw      a1, 0(sp)                   # 1$, name$: their values
    lw      a2, 8(sp)
    CALL    fmt_wp_args
    POP     a1
    POP     t5
    lw      a2, 0(sp)
    CALL    fmt_spec
    POP     s6
    addi    s6, s6, 1
    mv      s7, s6
    j       1b
4:  li      t4, '}'                     # }}: a }
    bne     t2, t4, 5f
    bne     t6, t4, 93f
    addi    a1, s6, 1
    CALL    fmt_part
    addi    s6, s6, 2
    mv      s7, s6
    j       1b
5:  addi    s6, s6, 1
    j       1b
8:  mv      a1, s6                      # the last part
    CALL    fmt_part
    bnez    s9, 94f
    li      t2, STATE                   # (bound: each used?)
    lw      t3, S_FMT_X(t2)
    bnez    t3, 81f
    beqz    s5, 9f
    lla     a0, msg_arg_unused          # argument never used
    mv      a1, s5
    j       error_node_msg
81: lw      t3, S_FMT_NA(t2)
    li      t4, STATE + S_FMTARGS
82: beqz    t3, 9f
    lw      t5, 8(t4)
    bnez    t5, 83f
    lla     a0, msg_arg_unused
    lw      t5, 4(t4)
    beqz    t5, 84f
    lla     a0, msg_named_unused        # named argument never used
84: lw      a1, 0(t4)
    j       error_node_msg
83: addi    t3, t3, -1
    addi    t4, t4, 12
    j       82b
9:  mv      a0, s2
    POP     s9
    POP     s8
    POP     s7
    POP     s6
    POP     s5
    POP     s4
    POP     s3
    POP     s2
    RET
90: lla     a0, msg_fmt_needs           # requires at least a format string
    mv      a1, s2                      #   argument
    j       error_node_msg
91: lla     a0, msg_fmt_literal         # format argument must be a string
    mv      a1, s4                      #   literal
    j       error_node_msg
92: mv      a0, s4                      # (a { not ended: not yet)
    j       not_yet
93: lla     a0, msg_fmt_unmatched       # invalid format string: unmatched
    mv      a1, s4                      #   `}` found
    j       error_node_msg
94: li      t2, STATE                   # 2 positional arguments in format
    sw      zero, S_SINK(t2)            #   string, but there is 1 argument
    lla     a1, msg_error
    CALL    wz
    mv      a1, s8
    CALL    wdec
    lla     a1, msg_positional
    CALL    wz
    li      t2, 1
    beq     s8, t2, 95f
    lla     a1, msg_s
    CALL    wz
95: lla     a1, msg_in_fmt
    CALL    wz
    li      t2, STATE                   # how many values (all given to a
    lw      t3, S_FMT_N(t2)             #   fmt, as there were too few; or
    lw      t4, S_FMT_X(t2)             #   bound)
    beqz    t4, 96f
    lw      t3, S_FMT_NA(t2)
96:
    lla     a1, msg_no_args
    beqz    t3, 98f
    li      t2, 1
    lla     a1, msg_is_one_arg
    beq     t3, t2, 98f
    PUSH    t3
    lla     a1, msg_there_are
    CALL    wz
    POP     a1
    CALL    wdec
    lla     a1, msg_args
98: CALL    wz
    lla     a1, msg_nl
    CALL    wz
    mv      a0, s4
    j       error_node

# error_node_msg -- the error: the message a0, at the node a1.
error_node_msg:
    mv      s2, a0
    mv      s3, a1
    li      t2, STATE
    sw      zero, S_SINK(t2)
    lla     a1, msg_error
    CALL    wz
    mv      a1, s2
    CALL    wz
    lla     a1, msg_nl
    CALL    wz
    mv      a0, s3
    j       error_node

# fmt_part -- of lower_format: the part of the string from s7 to a1, if
# there is any, written: out.write_str("..."), its token a string's (its
# quotes, as it were, the bytes on either side).
fmt_part:
    PUSH    s2
    sub     t2, a1, s7
    beqz    t2, 9f
    li      a0, T_STRING
    li      a1, 0
    addi    a2, s7, -1
    addi    a3, t2, 2
    CALL    token
    li      t2, STATE                   # (the token just made)
    lw      t2, S_TOKENS(t2)
    addi    t2, t2, -12
    PUSH    t2
    li      a0, N_METHOD
    li      a1, 1
    lw      a2, 4(s4)
    CALL    node
    mv      s2, a0
    mv      a0, s3
    CALL    copy_tree
    mv      a1, a0
    mv      a0, s2
    CALL    adopt
    POP     a2
    li      a0, N_STRING
    li      a1, 0
    CALL    node
    mv      a1, a0
    mv      a0, s2
    CALL    adopt
    lw      a0, 0(sp)                   # (the block: lower_format's s2,
    mv      a1, s2                      #   under this one's)
    CALL    adopt
9:  POP     s2
    RET

# fmt_value -- of lower_format: the next value, s5, given to the fmt of
# the trait a0 (2 Display, 3 Debug, ...: fmt_traits): value.fmt(out'),
# the N_METHOD's +1 a0; or, if there is none, s9 = 1.
fmt_value:
    PUSH    s2
    PUSH    s6
    bnez    s5, 1f
    li      s9, 1
    j       9f
1:  li      t2, STATE
    lw      t3, S_FMT_N(t2)
    addi    t3, t3, 1
    sw      t3, S_FMT_N(t2)
    mv      a1, a0
    li      a0, N_METHOD
    lw      a2, 4(s5)
    CALL    node
    mv      s2, a0
    lw      s6, 12(s5)                  # the value, on its own
    sw      zero, 12(s5)
    mv      a0, s2
    mv      a1, s5
    CALL    adopt
    mv      s5, s6
    li      a0, N_REBORROW
    li      a1, SY_AMPMUT
    lw      a2, 4(s3)
    CALL    node
    mv      s6, a0
    mv      a0, s3
    CALL    copy_tree
    mv      a1, a0
    mv      a0, s6
    CALL    adopt
    mv      a0, s2
    mv      a1, s6
    CALL    adopt
    lw      a0, 4(sp)                   # (the block: lower_format's s2,
                                        #   under s6)
    mv      a1, s2
    CALL    adopt
9:  POP     s6
    POP     s2
    RET

# fmt_bind -- of lower_format: if its string s4 names its values ({0},
# {x}), or one of them is named (x = 5): S_FMT_X = 1, and each value
# bound, in order, before all else, as Rust's are worked out:
#   let {00} = &value;
# its entry at S_FMTARGS: +0 the value, +4 its name's token (or 0), +8 1
# once used; S_FMT_NA how many; and s5 = 0.  A value after a named one:
# rustc's error.  Else S_FMT_X = 0.
#   s6 = how many   s7 = each entry   s8 = the next value   s9 = 1 after
#   a named one
fmt_bind:
    PUSH    s6
    PUSH    s7
    PUSH    s8
    PUSH    s9
    li      t2, STATE
    sw      zero, S_FMT_X(t2)
    sw      zero, S_FMT_NA(t2)
    mv      t2, s5                      # a value named?
1:  beqz    t2, 2f
    lbu     t3, 0(t2)
    li      t4, N_ASSIGN
    beq     t3, t4, 5f
    lw      t2, 12(t2)
    j       1b
2:  lw      t2, 4(s4)                   # a { of more than : or }, and not
    lw      t3, 4(t2)                   #   {{?
    lw      t4, 8(t2)
    add     t4, t3, t4
    addi    t4, t4, -1                  # (t3 each byte, t4 the end quote)
    addi    t3, t3, 1
3:  addi    t5, t3, 1
    bgeu    t5, t4, 9f
    lbu     t6, 0(t3)
    li      t2, C_BACKSLASH
    bne     t6, t2, 31f
    addi    t3, t3, 2
    j       3b
31: li      t2, '{'
    bne     t6, t2, 32f
    lbu     t6, 1(t3)
    beq     t6, t2, 33f
    li      t2, '}'
    beq     t6, t2, 32f
    li      t2, ':'
    bne     t6, t2, 5f
    addi    a1, t3, 2                   # {:spec}: of a value's width or
    mv      a2, a1                      #   precision?
34: bgeu    a2, t4, 32f
    lbu     t6, 0(a2)
    li      t2, '}'
    beq     t6, t2, 35f
    addi    a2, a2, 1
    j       34b
35: PUSH    t3
    PUSH    t4
    CALL    fmt_wp
    POP     t4
    POP     t3
    bnez    a0, 5f
32: addi    t3, t3, 1
    j       3b
33: addi    t3, t3, 2
    j       3b
5:  li      t2, STATE                   # bound, each
    li      t3, 1
    sw      t3, S_FMT_X(t2)
    li      s6, 0
    li      s7, STATE + S_FMTARGS
    li      s9, 0
6:  beqz    s5, 8f
    li      t2, 16                      # (more than 16: not yet)
    bltu    s6, t2, 61f
    mv      a0, s5
    j       not_yet
61: lw      s8, 12(s5)
    sw      zero, 12(s5)
    sw      zero, 4(s7)
    sw      zero, 8(s7)
    mv      a0, s5
    lbu     t2, 0(s5)                   # name = value: of a name alone
    li      t3, N_ASSIGN
    bne     t2, t3, 62f
    lbu     t2, 1(s5)
    li      t3, SY_EQ
    bne     t2, t3, 62f
    lw      t2, 8(s5)
    lbu     t3, 0(t2)
    li      t4, N_PATH
    bne     t3, t4, 62f
    lw      t3, 8(t2)
    lw      t4, 12(t3)
    bnez    t4, 62f
    lw      t4, 8(t3)
    bnez    t4, 62f
    lw      t4, 4(t3)
    sw      t4, 4(s7)
    lw      a0, 12(t2)
    li      s9, 1
    j       63f
62: beqz    s9, 63f                     # positional arguments cannot
    lla     a0, msg_fmt_after_named     #   follow named arguments
    mv      a1, s5
    j       error_node_msg
63: sw      a0, 0(s7)
    lw      a2, 4(a0)                   # let {00} = &value;
    mv      a1, a0
    li      a0, SY_AMP
    CALL    fmt_ref
    mv      a2, a0
    li      a0, 0
    lla     a1, fmt_arg_names
    slli    t2, s6, 2
    add     a1, a1, t2
    mv      a3, s2
    li      a4, 4
    CALL    fmt_let
    addi    s6, s6, 1
    addi    s7, s7, 12
    mv      s5, s8
    j       6b
8:  li      t2, STATE
    sw      s6, S_FMT_NA(t2)
9:  POP     s9
    POP     s8
    POP     s7
    POP     s6
    RET

# fmt_arg -- of lower_format: s5 = the value of a {} whose argument is
# the text a1 to a2 (between the { and the : or }).  Of none: the next
# (s8 counts them; as it is, s5, if the values are not bound; 0 if there
# is no more).  Of a number, that one; of a name, the one so named, or
# else the local of that name, as Rust's takes it.  One bound is *{00}.
#   s6, s7 = the text
fmt_arg:
    PUSH    s6
    PUSH    s7
    mv      s6, a1
    mv      s7, a2
    li      t2, STATE
    lw      t3, S_FMT_X(t2)
    bne     s6, s7, 2f
    mv      a0, s8                      # none: the next
    addi    s8, s8, 1
    beqz    t3, 9f
    lw      t4, S_FMT_NA(t2)
    bltu    a0, t4, 5f
    li      s5, 0
    j       9f
2:  lbu     t4, 0(s6)                   # a number
    addi    t4, t4, -'0'
    li      t5, 10
    bgeu    t4, t5, 3f
    li      a0, 0
21: bgeu    s6, s7, 22f
    lbu     t4, 0(s6)
    addi    t4, t4, -'0'
    bgeu    t4, t5, 92f
    slli    t6, a0, 3
    slli    a0, a0, 1
    add     a0, a0, t6
    add     a0, a0, t4
    addi    s6, s6, 1
    j       21b
22: lw      t4, S_FMT_NA(t2)
    bltu    a0, t4, 5f
    j       fmt_badref
3:  PUSH    s8                          # a name: of a value?
    PUSH    s9
    li      s8, 0
    li      s9, STATE + S_FMTARGS
31: li      t2, STATE
    lw      t2, S_FMT_NA(t2)
    bgeu    s8, t2, 4f
    lw      a0, 4(s9)
    beqz    a0, 32f
    mv      a1, s6
    sub     a2, s7, s6
    CALL    text_is
    bnez    a0, 33f
32: addi    s8, s8, 1
    addi    s9, s9, 12
    j       31b
33: mv      a0, s8
    POP     s9
    POP     s8
    j       5f
4:  POP     s9                          # else the local
    POP     s8
    mv      a0, s6
    sub     a1, s7, s6
    CALL    fmt_path
    mv      s5, a0
    j       9f
5:  slli    t2, a0, 3                   # the one bound: *{00}, used
    slli    t3, a0, 2
    add     t2, t2, t3
    li      t3, STATE + S_FMTARGS
    add     s6, t2, t3
    li      t2, 1
    sw      t2, 8(s6)
    lla     t2, fmt_arg_names
    slli    a0, a0, 2
    add     a0, a0, t2
    li      a1, 4
    CALL    fmt_path
    mv      a1, a0
    li      a0, SY_STAR
    lw      t2, 0(s6)
    lw      a2, 4(t2)
    CALL    fmt_ref
    mv      s5, a0
9:  POP     s7
    POP     s6
    RET
92: mv      a0, s4                      # (1x: not yet)
    j       not_yet

# fmt_wp -- a0 = what the spec a1 to a2 (of {:spec}) takes of values, its
# fill (a byte before < ^ >) aside: 1 for a `$` (1$, name$: a width or a
# precision), and 2 for a `.*` (a precision); or 0.
fmt_wp:
    li      a0, 0
    sub     t2, a2, a1
    li      t3, 2
    bltu    t2, t3, 1f
    lbu     t2, 1(a1)
    li      t3, '<'
    beq     t2, t3, 11f
    li      t3, '^'
    beq     t2, t3, 11f
    li      t3, '>'
    bne     t2, t3, 1f
11: addi    a1, a1, 2
1:  bgeu    a1, a2, 9f
    lbu     t2, 0(a1)
    li      t3, '$'
    bne     t2, t3, 2f
    ori     a0, a0, 1
2:  li      t3, '.'
    bne     t2, t3, 3f
    addi    t4, a1, 1
    bgeu    t4, a2, 3f
    lbu     t4, 1(a1)
    li      t3, '*'
    bne     t4, t3, 3f
    ori     a0, a0, 2
3:  addi    a1, a1, 1
    j       1b
9:  RET

# fmt_wp_args -- of lower_format: the values of the spec a1 to a2's
# width and precision given by a `$` (1$, name$: the name or place before
# it, a precision's after a `.`), each as fmt_arg finds it, at S_FMT_W and
# S_FMT_P.  It keeps s5.
#   s6 = each byte   s7 = the spec's end   s8 = its start (after a fill)
fmt_wp_args:
    PUSH    s5
    PUSH    s6
    PUSH    s7
    PUSH    s8
    mv      s6, a1
    mv      s7, a2
    sub     t2, a2, a1                  # (its fill, if it has one, aside)
    li      t3, 2
    bltu    t2, t3, 1f
    lbu     t2, 1(s6)
    li      t3, '<'
    beq     t2, t3, 11f
    li      t3, '^'
    beq     t2, t3, 11f
    li      t3, '>'
    bne     t2, t3, 1f
11: addi    s6, s6, 2
1:  mv      s8, s6
2:  bgeu    s6, s7, 9f
    lbu     t2, 0(s6)
    li      t3, '$'
    bne     t2, t3, 5f
    mv      a1, s6                      # a $: what is before it, a name
3:  bleu    a1, s8, 4f                  #   or a number
    lbu     t2, -1(a1)
    li      t3, '_'
    beq     t2, t3, 31f
    addi    t3, t2, -'0'
    li      t4, 10
    bltu    t3, t4, 31f
    ori     t3, t2, 0x20
    addi    t3, t3, -'a'
    li      t4, 26
    bgeu    t3, t4, 4f
31: addi    a1, a1, -1
    j       3b
4:  PUSH    a1                          # (a name begins with no digit: 0w$
    mv      t2, a1                      #   is 0, and w$; and 01$ is 0, 1$)
    li      t6, 1
42: bgeu    t2, s6, 43f
    lbu     t3, 0(t2)
    addi    t3, t3, -'0'
    li      t4, 10
    addi    t2, t2, 1
    bltu    t3, t4, 42b
    li      t6, 0
43: POP     a1
    beqz    t6, 44f
    sub     t2, s6, a1                  # all digits: 0 then more, 0 aside
    li      t3, 2
    bltu    t2, t3, 45f
    lbu     t2, 0(a1)
    li      t3, '0'
    bne     t2, t3, 45f
    addi    a1, a1, 1
    j       45f
44: lbu     t2, 0(a1)                   # a name: its digits before it aside
    addi    t2, t2, -'0'
    li      t3, 10
    bgeu    t2, t3, 45f
    addi    a1, a1, 1
    j       44b
45: li      t5, S_FMT_W                 # of the precision, after a `.`
    bleu    a1, s8, 41f
    lbu     t2, -1(a1)
    li      t3, '.'
    bne     t2, t3, 41f
    li      t5, S_FMT_P
41: PUSH    t5
    mv      a2, s6
    CALL    fmt_arg
    POP     t5
    li      t2, STATE
    add     t2, t2, t5
    sw      s5, 0(t2)
5:  addi    s6, s6, 1
    j       2b
9:  POP     s8
    POP     s7
    POP     s6
    POP     s5
    RET

# fmt_badref -- of fmt_arg: invalid reference to positional argument 2
# (there is 1 argument), a0 the number, at the string s4.
fmt_badref:
    mv      s6, a0
    li      t2, STATE
    sw      zero, S_SINK(t2)
    lla     a1, msg_error
    CALL    wz
    lla     a1, msg_bad_ref
    CALL    wz
    mv      a1, s6
    CALL    wdec
    li      t2, STATE
    lw      s6, S_FMT_NA(t2)
    lla     a1, msg_ref_none
    beqz    s6, 2f
    lla     a1, msg_ref_one
    li      t2, 1
    beq     s6, t2, 2f
    lla     a1, msg_ref_are
    CALL    wz
    mv      a1, s6
    CALL    wdec
    lla     a1, msg_ref_args
2:  CALL    wz
    lla     a1, msg_nl
    CALL    wz
    mv      a0, s4
    j       error_node

# fmt_spec -- of lower_format: the next value, s5, of the spec from a1 to
# a2 (what is after the `:` of {:spec}).  Its trait is by its last byte
# (? x X o b: Debug, LowerHex, UpperHex, Octal, Binary), or Display; a
# spec of that alone, or none, is as {} (fmt_value).  Else the value is
# written by the library (lib/core.fam), in two passes, the first to
# count what it writes, the second to write it, padded, as the spec says:
#   { let {v} = &value;
#     var {c} = fmt_count("spec");
#     {v}.fmt(&mut {c});
#     var {p} = fmt_pad(out', &{c});
#     {v}.fmt(&mut {p});
#     {p}.end(); }
# each fmt of the trait (its N_METHOD's +1), with the value's token.  If
# there is no value, s9 = 1.
#   s2 = the block   s6 = the value   s7 = the spec, a string   s8 = the
#   trait
fmt_spec:
    PUSH    s2
    PUSH    s6
    PUSH    s7
    PUSH    s8
    mv      s6, a1
    mv      s7, a2
    li      s8, 2                       # the trait: by its last byte
    beq     s6, s7, 2f
    lbu     t2, -1(s7)
    lla     t3, fmt_kinds
    li      t4, 3
1:  lbu     t5, 0(t3)
    beqz    t5, 2f
    beq     t5, t2, 11f
    addi    t3, t3, 1
    addi    t4, t4, 1
    j       1b
11: mv      s8, t4
2:  sub     t2, s7, s6                  # that alone, or none: as {}
    beqz    t2, 21f
    li      t3, 1
    bne     t2, t3, 3f
    li      t3, 2
    beq     s8, t3, 3f
21: mv      a0, s8
    CALL    fmt_value
    j       9f
3:  bnez    s5, 4f                      # no value
    li      s9, 1
    j       9f
4:  li      t2, STATE
    lw      t3, S_FMT_N(t2)
    addi    t3, t3, 1
    sw      t3, S_FMT_N(t2)
    li      a0, T_STRING                # the spec, a string (the bytes on
    li      a1, 0                       #   either side its quotes, as it
    addi    a2, s6, -1                  #   were)
    sub     a3, s7, s6
    addi    a3, a3, 2
    CALL    token
    li      t2, STATE
    lw      a2, S_TOKENS(t2)
    addi    a2, a2, -12
    li      a0, N_STRING
    li      a1, 0
    CALL    node
    mv      s7, a0
    mv      s6, s5                      # the value, on its own
    lw      s5, 12(s6)
    sw      zero, 12(s6)
    li      a0, N_BLOCK                 # (its locals let go at its end)
    li      a1, 0
    lw      a2, 4(s6)
    CALL    node
    mv      s2, a0
    li      t2, 2
    sh      t2, 2(s2)
    li      a0, SY_AMP                  # let {v} = &value;
    mv      a1, s6
    lw      a2, 4(s6)
    CALL    fmt_ref
    mv      a2, a0
    li      a0, 0
    lla     a1, text_fmt_v
    mv      a3, s2
    li      a4, 3
    CALL    fmt_let
    lla     a0, text_fmt_count          # var {c} = fmt_count("spec", w, p);
    li      a1, 9                       #   (w, p: S_FMT_W, S_FMT_P, or 0)
    lw      a2, 4(s6)
    CALL    fmt_call
    PUSH    a0
    mv      a1, s7
    CALL    adopt
    li      t2, STATE
    lw      a0, S_FMT_W(t2)
    CALL    fmt_or_zero
    mv      a1, a0
    lw      a0, 0(sp)
    CALL    adopt
    li      t2, STATE
    lw      a0, S_FMT_P(t2)
    CALL    fmt_or_zero
    mv      a1, a0
    lw      a0, 0(sp)
    CALL    adopt
    POP     a2
    li      a0, 1
    lla     a1, text_fmt_c
    mv      a3, s2
    li      a4, 3
    CALL    fmt_let
    lla     a0, text_fmt_c              # {v}.fmt(&mut {c});
    li      a1, SY_AMPMUT
    CALL    fmt_vcall
    lla     a0, text_fmt_pad            # var {p} = fmt_pad(out', &{c});
    li      a1, 7
    lw      a2, 4(s6)
    CALL    fmt_call
    mv      s7, a0
    li      a0, N_REBORROW
    li      a1, SY_AMPMUT
    lw      a2, 4(s3)
    CALL    node
    PUSH    a0
    mv      a1, a0
    mv      a0, s7
    CALL    adopt
    mv      a0, s3
    CALL    copy_tree
    mv      a1, a0
    POP     a0
    CALL    adopt
    lla     a0, text_fmt_c
    li      a1, 3
    CALL    fmt_path
    mv      a1, a0
    li      a0, SY_AMP
    lw      a2, 4(s6)
    CALL    fmt_ref
    mv      a1, a0
    mv      a0, s7
    CALL    adopt
    li      a0, 1
    lla     a1, text_fmt_p
    mv      a2, s7
    mv      a3, s2
    li      a4, 3
    CALL    fmt_let
    lla     a0, text_fmt_p              # {v}.fmt(&mut {p});
    li      a1, SY_AMPMUT
    CALL    fmt_vcall
    lla     a0, text_end                # {p}.end();
    li      a1, 3
    CALL    fmt_tok
    mv      a2, a0
    li      a0, N_METHOD
    li      a1, 0
    CALL    node
    mv      s7, a0
    lla     a0, text_fmt_p
    li      a1, 3
    CALL    fmt_path
    mv      a1, a0
    mv      a0, s7
    CALL    adopt
    mv      a0, s2
    mv      a1, s7
    CALL    adopt
    lw      a0, 12(sp)                  # the block, under lower_format's
    mv      a1, s2                      #   (its s2, pushed first)
    CALL    adopt
9:  POP     s8
    POP     s7
    POP     s6
    POP     s2
    RET

# fmt_or_zero -- a0 = the node a0; or, if it is 0, a number 0.
fmt_or_zero:
    bnez    a0, 9f
    li      a0, T_NUMBER
    li      a1, 0
    lla     a2, text_zero
    li      a3, 1
    CALL    token
    li      t2, STATE
    lw      a2, S_TOKENS(t2)
    addi    a2, a2, -12
    li      a0, N_NUMBER
    li      a1, 0
    CALL    node
9:  RET

# fmt_vcall -- of fmt_spec: {v}.fmt(&x), &mut if a1 is SY_AMPMUT, x the
# local named by the 3 bytes at a0; of the trait s8, with the value's
# token (s6), in the block s2.
fmt_vcall:
    PUSH    s3
    PUSH    s4
    mv      s4, a1
    li      a1, 3
    CALL    fmt_path
    mv      a1, a0
    mv      a0, s4
    lw      a2, 4(s6)
    CALL    fmt_ref
    mv      s4, a0
    li      a0, N_METHOD
    mv      a1, s8
    lw      a2, 4(s6)
    CALL    node
    mv      s3, a0
    lla     a0, text_fmt_v
    li      a1, 3
    CALL    fmt_path
    mv      a1, a0
    mv      a0, s3
    CALL    adopt
    mv      a0, s3
    mv      a1, s4
    CALL    adopt
    mv      a0, s2
    mv      a1, s3
    CALL    adopt
    POP     s4
    POP     s3
    RET

# fmt_tok -- a0 = a token that is a name: the a1 bytes at a0 (made, after
# the last).
fmt_tok:
    mv      a2, a0
    mv      a3, a1
    li      a0, T_NAME
    li      a1, 0
    CALL    token
    li      t2, STATE
    lw      a0, S_TOKENS(t2)
    addi    a0, a0, -12
    RET

# fmt_path -- a0 = a path of one segment: the name of the a1 bytes at a0.
fmt_path:
    PUSH    s2
    PUSH    s3
    CALL    fmt_tok
    mv      s3, a0
    li      a0, N_PATH
    li      a1, 0
    mv      a2, s3
    CALL    node
    mv      s2, a0
    li      a0, N_SEG
    li      a1, 0
    mv      a2, s3
    CALL    node
    mv      a1, a0
    mv      a0, s2
    CALL    adopt
    mv      a0, s2
    POP     s3
    POP     s2
    RET

# fmt_ref -- a0 = &x (a0 SY_AMP), or &mut x (SY_AMPMUT), x the node a1, its
# token a2.
fmt_ref:
    PUSH    s2
    PUSH    s3
    mv      s3, a1
    mv      a1, a0
    li      a0, N_UNARY
    CALL    node
    mv      s2, a0
    mv      a1, s3
    CALL    adopt
    mv      a0, s2
    POP     s3
    POP     s2
    RET

# fmt_call -- a0 = a call of the fn named by the a1 bytes at a0, of no
# arguments yet, its token a2.
fmt_call:
    PUSH    s2
    PUSH    s3
    mv      s3, a2
    CALL    fmt_path
    mv      s2, a0
    li      a0, N_CALL
    li      a1, 0
    mv      a2, s3
    CALL    node
    mv      s3, a0
    mv      a1, s2
    CALL    adopt
    mv      a0, s3
    POP     s3
    POP     s2
    RET

# fmt_let -- let (a0 0), or var (1), the local named by the a4 bytes at
# a1, its value a2: made the last of the block a3.
fmt_let:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    mv      s2, a0
    mv      s3, a2
    mv      s4, a3
    mv      a0, a1
    mv      a1, a4
    CALL    fmt_tok
    mv      a2, a0
    mv      a1, s2
    li      a0, N_LET
    CALL    node
    li      t2, 2                       # (it has a value)
    sh      t2, 2(a0)
    mv      s2, a0
    mv      a1, s3
    CALL    adopt
    mv      a0, s4
    mv      a1, s2
    CALL    adopt
    POP     s4
    POP     s3
    POP     s2
    RET

# copy_tree -- a0 = a copy of the node a0, and of all under it.
copy_tree:
    PUSH    s2
    PUSH    s3
    mv      s2, a0
    lbu     a0, 0(s2)
    lbu     a1, 1(s2)
    lw      a2, 4(s2)
    CALL    node
    mv      s3, a0
    lhu     t2, 2(s2)
    sh      t2, 2(s3)
    lw      s2, 8(s2)
1:  beqz    s2, 2f
    mv      a0, s2
    CALL    copy_tree
    mv      a1, a0
    mv      a0, s3
    CALL    adopt
    lw      s2, 12(s2)
    j       1b
2:  mv      a0, s3
    POP     s3
    POP     s2
    RET

# What an expression begins with (docs/stdlib.md 5.6): a number, a
# string, a byte (N_NUMBER, N_STRING, N_BYTE); true, false (N_BOOL, which:
# 1 for true); a path (N_PATH, its N_SEGs: a name, self, Self, each with
# the types after `::<` its children); a use of a macro, name!(args)
# (N_MACRO_USE, its arguments its children); a structure, Path { f: v }
# (N_STRUCT_LIT: the path, and an N_FIELD_INIT for each); (e), which is e;
# () (N_UNIT); [a, b] (N_ARRAY), [v; n] (N_ARRAY_REP); a block; loop
# (N_LOOP, its block); break, return (N_BREAK, N_RETURN, and what they
# give, if anything).
parse_primary:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    lbu     t2, 0(s1)
    li      t3, T_NUMBER
    li      a0, N_NUMBER
    beq     t2, t3, pp_literal
    li      t3, T_STRING
    li      a0, N_STRING
    beq     t2, t3, pp_literal
    li      t3, T_BYTE
    li      a0, N_BYTE
    beq     t2, t3, pp_literal
    li      t3, T_NAME
    beq     t2, t3, pp_path
    li      t3, T_KEYWORD
    beq     t2, t3, pp_keyword
    li      t3, T_SYMBOL
    beq     t2, t3, pp_symbol
    j       pp_bad

pp_literal:
    li      a1, 0
    mv      a2, s1
    CALL    node
    addi    s1, s1, 12
    j       pp_done

pp_keyword:
    lbu     t2, 1(s1)
    li      t3, KW_TRUE
    li      a1, 1
    beq     t2, t3, 1f
    li      t3, KW_FALSE
    li      a1, 0
    beq     t2, t3, 1f
    li      t3, KW_SELF
    beq     t2, t3, pp_path
    li      t3, KW_SELFT
    beq     t2, t3, pp_path
    li      t3, KW_LOOP
    beq     t2, t3, 2f
    li      t3, KW_BREAK
    li      a0, N_BREAK
    beq     t2, t3, 3f
    li      t3, KW_RETURN
    li      a0, N_RETURN
    beq     t2, t3, 3f
    j       pp_bad
1:  li      a0, N_BOOL
    mv      a2, s1
    CALL    node
    addi    s1, s1, 12
    j       pp_done
2:  li      a0, N_LOOP
    li      a1, 0
    mv      a2, s1
    CALL    node
    mv      s2, a0
    addi    s1, s1, 12
    CALL    parse_block
    mv      a1, a0
    mv      a0, s2
    CALL    adopt
    mv      a0, s2
    j       pp_done
3:  li      a1, 0                       # break, return: and what they give
    mv      a2, s1
    CALL    node
    mv      s2, a0
    addi    s1, s1, 12
    CALL    starts_expr
    beqz    a0, 4f
    li      a0, 1
    CALL    parse_expr
    mv      a1, a0
    mv      a0, s2
    CALL    adopt
4:  mv      a0, s2
    j       pp_done

pp_path:
    li      a0, N_PATH
    li      a1, 0
    mv      a2, s1
    CALL    node
    mv      s2, a0
1:  li      a0, N_SEG                   # a segment
    li      a1, 0
    mv      a2, s1
    CALL    node
    mv      s3, a0
    addi    s1, s1, 12
    mv      a0, s2
    mv      a1, s3
    CALL    adopt
    li      a0, SY_PATH
    CALL    at_sym
    beqz    a0, 5f
    addi    s1, s1, 12
    li      a0, SY_LT
    CALL    at_sym
    beqz    a0, 3f
    addi    s1, s1, 12                  # ::<types>, of the segment before
2:  CALL    parse_type
    mv      a1, a0
    mv      a0, s3
    CALL    adopt
    li      a0, SY_COMMA
    CALL    at_sym
    beqz    a0, 21f
    addi    s1, s1, 12
    j       2b
21: CALL    expect_gt
    li      a0, SY_PATH
    CALL    at_sym
    beqz    a0, 5f
    addi    s1, s1, 12
3:  lbu     t2, 0(s1)                   # the next segment
    li      t3, T_NAME
    beq     t2, t3, 1b
    li      t3, T_KEYWORD
    bne     t2, t3, 4f
    lbu     t2, 1(s1)
    li      t3, KW_SELFT
    beq     t2, t3, 1b
4:  lla     a0, msg_exp_ident
    j       fail_expected
5:  li      a0, SY_BANG                 # name!(args)
    CALL    at_sym
    beqz    a0, 6f
    lw      a0, 4(s2)                   # a macro: put in place, but
    lla     a1, text_format_args        #   format_args!, which is the
    li      a2, 11                      #   compiler's own; and asm!
    CALL    text_is
    bnez    a0, 50f
    lw      a0, 4(s2)
    lla     a1, text_asm
    li      a2, 3
    CALL    text_is
    beqz    a0, 49f
    lw      a2, 4(s2)
    li      a0, N_ASM
    li      a1, 0
    CALL    node
    mv      s2, a0
    addi    s1, s1, 12                  # !
    li      a0, SY_LPAREN
    lla     a1, msg_exp_lparen
    CALL    expect_sym
    mv      a0, s2
    CALL    parse_asm
    j       pp_done
49:
    lw      a0, 4(s2)
    CALL    expand_macro
    j       pp_done
50: lw      a2, 4(s2)
    li      a0, N_MACRO_USE
    li      a1, 0
    CALL    node
    mv      s2, a0
    addi    s1, s1, 12
    li      a0, SY_LPAREN
    CALL    at_sym
    bnez    a0, 51f
    lla     a0, msg_exp_lparen
    j       fail_expected
51: mv      a0, s2
    CALL    parse_args
    mv      a0, s2
    CALL    lower_format
    j       pp_done
6:  li      a0, SY_LBRACE               # Path { field: value, ... }
    CALL    at_sym
    beqz    a0, 9f
    li      a0, N_STRUCT_LIT
    li      a1, 0
    mv      a2, s1
    CALL    node
    mv      s3, a0
    mv      a1, s2
    CALL    adopt
    addi    s1, s1, 12
7:  li      a0, SY_RBRACE
    CALL    at_sym
    bnez    a0, 8f
    CALL    expect_name
    mv      a2, a0
    li      a0, N_FIELD_INIT
    li      a1, 0
    CALL    node
    mv      s4, a0
    mv      a0, s3
    mv      a1, s4
    CALL    adopt
    li      a0, SY_COLON
    lla     a1, msg_exp_colon
    CALL    expect_sym
    li      a0, 1
    CALL    parse_expr
    mv      a1, a0
    mv      a0, s4
    CALL    adopt
    li      a0, SY_COMMA
    CALL    at_sym
    beqz    a0, 71f
    addi    s1, s1, 12
    j       7b
71: li      a0, SY_RBRACE
    li      a1, FB_COMMA | FB_RC
    lw      a2, 8(s4)                   # (after its value)
    CALL    expect_after
    mv      s2, s3
    j       9f
8:  addi    s1, s1, 12                  # }
    mv      s2, s3
9:  mv      a0, s2
    j       pp_done

pp_symbol:
    lbu     t2, 1(s1)
    li      t3, SY_LPAREN
    beq     t2, t3, 1f
    li      t3, SY_LBRACK
    beq     t2, t3, 3f
    li      t3, SY_LBRACE
    beq     t2, t3, 8f
    j       pp_bad
1:  mv      s3, s1                      # (e), or ()
    addi    s1, s1, 12
    li      a0, SY_RPAREN
    CALL    at_sym
    beqz    a0, 2f
    li      a0, N_UNIT
    li      a1, 0
    mv      a2, s3
    CALL    node
    addi    s1, s1, 12
    j       pp_done
2:  li      a0, 1
    CALL    parse_expr
    mv      s2, a0
    li      a0, SY_RPAREN
    li      a1, FB_RP
    mv      a2, s2
    CALL    expect_after
    mv      a0, s2
    j       pp_done
3:  li      a0, N_ARRAY                 # [a, b, c], [v; n]
    li      a1, 0
    mv      a2, s1
    CALL    node
    mv      s2, a0
    addi    s1, s1, 12
    li      a0, SY_RBRACK
    CALL    at_sym
    bnez    a0, 6f
    li      a0, 1
    CALL    parse_expr
    mv      a1, a0
    mv      a0, s2
    CALL    adopt
    li      a0, SY_SEMI
    CALL    at_sym
    beqz    a0, 4f
    addi    s1, s1, 12
    li      t2, N_ARRAY_REP
    sb      t2, 0(s2)
    li      a0, 1
    CALL    parse_expr
    mv      a1, a0
    mv      a0, s2
    CALL    adopt
    mv      a2, a1
    li      a0, SY_RBRACK
    li      a1, FB_RB
    CALL    expect_after
    j       7f
4:  li      a0, SY_COMMA
    CALL    at_sym
    beqz    a0, 5f
    addi    s1, s1, 12
    li      a0, SY_RBRACK
    CALL    at_sym
    bnez    a0, 6f
    li      a0, 1
    CALL    parse_expr
    mv      a1, a0
    mv      a0, s2
    CALL    adopt
    j       4b
5:  mv      a0, s2                      # (after the last: and after the
    CALL    last_child                  #   first alone, `;` too)
    mv      a2, a0
    li      a1, FB_COMMA | FB_RB
    lw      t2, 8(s2)
    bne     t2, a0, 51f
    ori     a1, a1, FB_SEMI
51: li      a0, SY_RBRACK
    CALL    expect_after
    j       7f
6:  addi    s1, s1, 12                  # ]
7:  mv      a0, s2
    j       pp_done
8:  CALL    parse_block
    j       pp_done

pp_bad:
    lla     a0, msg_exp_expr
    j       fail_expected

pp_done:
    POP     s4
    POP     s3
    POP     s2
    RET

# starts_expr -- a0 = 1 if an expression may begin at s1: not at the end,
# and not at what ends one (; } ) ] , :).
starts_expr:
    lbu     t2, 0(s1)
    beqz    t2, 2f
    li      t3, T_SYMBOL
    bne     t2, t3, 1f
    lbu     t2, 1(s1)
    li      t3, SY_SEMI
    beq     t2, t3, 2f
    li      t3, SY_RBRACE
    beq     t2, t3, 2f
    li      t3, SY_RPAREN
    beq     t2, t3, 2f
    li      t3, SY_RBRACK
    beq     t2, t3, 2f
    li      t3, SY_COMMA
    beq     t2, t3, 2f
    li      t3, SY_COLON
    beq     t2, t3, 2f
1:  li      a0, 1
    RET
2:  li      a0, 0
    RET

# A type: &T, &mut T (N_TREF, which: 1 for mut); *const T, *mut T (N_TPTR,
# which: 1 for mut); [T] (N_TSLICE), [T; N] (N_TARRAY, its children T and
# N); () (N_TUNIT); a name, or Self, and its types after <, if any
# (N_TNAME).
parse_type:
    PUSH    s2
    PUSH    s3
    lbu     t2, 0(s1)
    li      t3, T_SYMBOL
    bne     t2, t3, 5f
    lbu     t2, 1(s1)
    li      t3, SY_AMP
    beq     t2, t3, 1f
    li      t3, SY_STAR
    beq     t2, t3, 2f
    li      t3, SY_LBRACK
    beq     t2, t3, 3f
    li      t3, SY_LPAREN
    beq     t2, t3, 4f
    j       9f
1:  li      a0, N_TREF                  # &T, &mut T
    li      a1, 0
    mv      a2, s1
    CALL    node
    mv      s2, a0
    addi    s1, s1, 12
    li      a0, KW_MUT
    CALL    at_kw
    beqz    a0, 11f
    addi    s1, s1, 12
    li      t2, 1
    sb      t2, 1(s2)
11: CALL    parse_type
    mv      a1, a0
    mv      a0, s2
    CALL    adopt
    j       8f
2:  li      a0, N_TPTR                  # *const T, *mut T
    li      a1, 0
    mv      a2, s1
    CALL    node
    mv      s2, a0
    addi    s1, s1, 12
    li      a0, KW_MUT
    CALL    at_kw
    beqz    a0, 21f
    li      t2, 1
    sb      t2, 1(s2)
    j       22f
21: li      a0, KW_CONST
    CALL    at_kw
    bnez    a0, 22f
    lla     a0, msg_exp_ptr
    j       fail_expected
22: addi    s1, s1, 12
    CALL    parse_type
    mv      a1, a0
    mv      a0, s2
    CALL    adopt
    j       8f
3:  mv      s3, s1                      # [T], [T; N]
    addi    s1, s1, 12
    CALL    parse_type
    mv      s2, a0
    li      a0, SY_SEMI
    CALL    at_sym
    beqz    a0, 31f
    addi    s1, s1, 12
    li      a0, N_TARRAY
    li      a1, 0
    mv      a2, s3
    CALL    node
    mv      s3, a0
    mv      a1, s2
    CALL    adopt
    li      a0, 1
    CALL    parse_expr
    mv      a1, a0
    mv      a0, s3
    CALL    adopt
    mv      a2, a1
    li      a0, SY_RBRACK
    li      a1, FB_RB
    CALL    expect_after
    mv      s2, s3
    j       8f
31: li      a0, N_TSLICE
    li      a1, 0
    mv      a2, s3
    CALL    node
    mv      s3, a0
    mv      a1, s2
    CALL    adopt
    li      a0, SY_RBRACK
    lla     a1, msg_exp_semi_rbrack
    CALL    expect_sym
    mv      s2, s3
    j       8f
4:  li      a0, N_TUNIT                 # ()
    li      a1, 0
    mv      a2, s1
    CALL    node
    mv      s2, a0
    addi    s1, s1, 12
    li      a0, SY_RPAREN
    lla     a1, msg_exp_rparen
    CALL    expect_sym
    j       8f
5:  li      t3, T_NUMBER                # a number: a constant generic's
    bne     t2, t3, 51f                 #   value (f::<3>)
    li      a0, N_NUMBER
    li      a1, 0
    mv      a2, s1
    CALL    node
    mv      s2, a0
    addi    s1, s1, 12
    j       8f
51: li      t3, T_NAME                  # a name, or Self
    beq     t2, t3, 6f
    li      t3, T_KEYWORD
    bne     t2, t3, 9f
    lbu     t2, 1(s1)
    li      t3, KW_SELFT
    bne     t2, t3, 9f
6:  li      a0, N_TNAME
    li      a1, 0
    mv      a2, s1
    CALL    node
    mv      s2, a0
    addi    s1, s1, 12
    li      a0, SY_LT
    CALL    at_sym
    beqz    a0, 8f
    addi    s1, s1, 12
7:  CALL    parse_type
    mv      a1, a0
    mv      a0, s2
    CALL    adopt
    li      a0, SY_COMMA
    CALL    at_sym
    beqz    a0, 71f
    addi    s1, s1, 12
    j       7b
71: CALL    expect_gt
8:  mv      a0, s2
    POP     s3
    POP     s2
    RET
9:  lla     a0, msg_exp_type
    j       fail_expected

# --- the parser's small parts ---

# node -- a node: a0 its kind, a1 which one, a2 its token; with no
# children, and nothing more.  a0 = it.
node:
    li      t2, STATE
    lw      t3, S_TREE(t2)
    addi    t4, t3, 16
    li      t5, TREE_END
    bgtu    t4, t5, tree_full
    sb      a0, 0(t3)
    sb      a1, 1(t3)
    sh      zero, 2(t3)
    sw      a2, 4(t3)
    sw      zero, 8(t3)
    sw      zero, 12(t3)
    sw      t4, S_TREE(t2)
    mv      a0, t3
    RET

# adopt -- the node a1, made the last child of the node a0.
adopt:
    addi    t2, a0, 8                   # where the first child is
1:  lw      t3, 0(t2)
    beqz    t3, 2f
    addi    t2, t3, 12                  # where the next one is
    j       1b
2:  sw      a1, 0(t2)
    RET

# at_sym, at_kw -- a0 = 1 if the token at s1 is the symbol a0, the
# keyword a0; else 0.  They keep a1.
at_sym:
    li      t3, T_SYMBOL
    j       1f
at_kw:
    li      t3, T_KEYWORD
1:  lbu     t2, 0(s1)
    bne     t2, t3, 2f
    lbu     t2, 1(s1)
    bne     t2, a0, 2f
    li      a0, 1
    RET
2:  li      a0, 0
    RET

# expect_sym -- past the symbol a0, at s1; and if it is not there, the
# error, whose message is a1 (to "found `").
expect_sym:
    lbu     t2, 0(s1)
    li      t3, T_SYMBOL
    bne     t2, t3, 1f
    lbu     t2, 1(s1)
    bne     t2, a0, 1f
    addi    s1, s1, 12
    RET
1:  mv      a0, a1
    j       fail_expected

# expect_name -- past a name, at s1: a0 = its token; and if it is not
# there, the error.
expect_name:
    lbu     t2, 0(s1)
    li      t3, T_NAME
    bne     t2, t3, 1f
    mv      a0, s1
    addi    s1, s1, 12
    RET
1:  lla     a0, msg_exp_ident
    j       fail_expected

# parse_asm -- of asm!(..), at s1 after its `(`: its words and operands,
# the children of the N_ASM a0, to its `)`: each word (a number), and in
# ("reg") v (N_ASMIN), in the order given; then each out("reg") p, as
# p = the register (N_ASSIGN of an N_ASMREG); inout("reg") p, both; out
# ("reg") _, none.
#   s2 = the N_ASM   s3 = the outs, till the end (an N_BLOCK's)
#   s4 = in 1, out 2, inout 3   s5 = the register's token   s6 = the
#   last operand's value, or 0 (after a word, or out(..) _)
parse_asm:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    PUSH    s5
    PUSH    s6
    mv      s2, a0
    li      a0, N_BLOCK
    li      a1, 0
    mv      a2, s1
    CALL    node
    mv      s3, a0
1:  li      a0, SY_RPAREN
    CALL    at_sym
    bnez    a0, 9f
    lbu     t2, 0(s1)
    li      t3, T_STRING                # a string (its instructions)
    bne     t2, t3, 2f
    li      a0, N_STRING
    li      a1, 0
    mv      a2, s1
    CALL    node
    mv      a1, a0
    mv      a0, s2
    CALL    adopt
    addi    s1, s1, 12
    li      s6, 0
    j       7f
2:  li      t3, T_NAME                  # in, out, inout
    bne     t2, t3, 8f
    mv      a0, s1
    lla     a1, text_in
    li      a2, 2
    li      s4, 1
    CALL    text_is
    bnez    a0, 3f
    mv      a0, s1
    lla     a1, text_out
    li      a2, 3
    li      s4, 2
    CALL    text_is
    bnez    a0, 3f
    mv      a0, s1
    lla     a1, text_in
    li      a2, 5
    li      s4, 3
    CALL    text_is
    beqz    a0, 8f
3:  addi    s1, s1, 12                  # ("reg")
    li      a0, SY_LPAREN
    lla     a1, msg_exp_lparen
    CALL    expect_sym
    lbu     t2, 0(s1)
    li      t3, T_STRING
    lla     a0, msg_exp_reg
    bne     t2, t3, fail_expected
    mv      s5, s1
    mv      a0, s1
    CALL    asm_reg                     # (its number: an error if none)
    sb      a0, 1(s5)                   # (kept in the token's which)
    addi    s1, s1, 12
    li      a0, SY_RPAREN
    lla     a1, msg_exp_rparen
    CALL    expect_sym
    li      t2, 2                       # out("reg") _: none
    bne     s4, t2, 4f
    lbu     t2, 0(s1)
    li      t3, T_NAME
    bne     t2, t3, 4f
    lw      t2, 8(s1)
    li      t3, 1
    bne     t2, t3, 4f
    lw      t2, 4(s1)
    lbu     t2, 0(t2)
    li      t3, '_'
    bne     t2, t3, 4f
    addi    s1, s1, 12
    li      s6, 0
    j       7f
4:  li      a0, 1                       # v, or p
    CALL    parse_expr
    mv      s6, a0
    PUSH    a0
    andi    t2, s4, 1                   # in, inout: in("reg") v
    beqz    t2, 5f
    li      t2, 3                       # (inout: a copy, for the in)
    bne     s4, t2, 41f
    CALL    copy_tree
    PUSH    a0
    j       42f
41: PUSH    a0
42: li      a0, N_ASMIN
    lbu     a1, 1(s5)
    mv      a2, s5
    CALL    node
    POP     a1
    PUSH    a0
    CALL    adopt
    POP     a1
    mv      a0, s2
    CALL    adopt
    li      t2, 1
    bne     s4, t2, 5f
    POP     a0
    j       7f
5:  li      a0, N_ASMREG                # out, inout: p = the register
    lbu     a1, 1(s5)
    mv      a2, s5
    CALL    node
    PUSH    a0
    li      a0, N_ASSIGN
    li      a1, SY_EQ
    mv      a2, s5
    CALL    node
    mv      s4, a0
    POP     t2
    POP     a1
    PUSH    t2
    CALL    adopt
    POP     a1
    mv      a0, s4
    CALL    adopt
    mv      a0, s3
    mv      a1, s4
    CALL    adopt
7:  li      a0, SY_COMMA
    CALL    at_sym
    beqz    a0, 71f
    addi    s1, s1, 12
    j       1b
71: li      a0, SY_RPAREN                # (after an operand's value: what
    CALL    at_sym                      #   this parser takes after it; after
    bnez    a0, 9f                      #   a word, `,` or `)`)
    lla     a0, msg_exp_comma_rparen
    beqz    s6, fail_expected
    li      a0, FB_COMMA | FB_RP
    mv      a1, s6
    j       fail_after
8:  lla     a0, msg_exp_asm
    j       fail_expected
9:  addi    s1, s1, 12                  # )
    lw      a1, 8(s3)                   # the outs, after
    beqz    a1, 91f
    mv      a0, s2
    CALL    adopt
91: mv      a0, s2
    POP     s6
    POP     s5
    POP     s4
    POP     s3
    POP     s2
    RET

# asm_reg -- a0 = the number of the register that the string token a0
# names ("a0", "x10"); or the error: none, or one an operand may not be
# (zero, sp, s0, s10, s11: the compiler's own).
#   s2 = the token   s3 = its name   s4 = its length   s5 = each
asm_reg:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    PUSH    s5
    mv      s2, a0
    lw      s3, 4(s2)
    addi    s3, s3, 1
    lw      s4, 8(s2)
    addi    s4, s4, -2
    mv      a0, s3
    mv      a1, s4
    CALL    reg_find
    bltz    a0, 7f
6:  beqz    a0, 8f                      # the compiler's own?
    li      t2, 2
    beq     a0, t2, 8f
    li      t2, 8
    beq     a0, t2, 8f
    li      t2, 26
    beq     a0, t2, 8f
    li      t2, 27
    beq     a0, t2, 8f
    POP     s5
    POP     s4
    POP     s3
    POP     s2
    RET
7:  lla     a5, msg_reg_unknown         # invalid register `r`: unknown
    j       81f                         #   register
8:  lla     a5, msg_reg_own             # (or: the compiler's own)
81: lla     a0, msg_reg_invalid
    mv      a1, s3
    mv      a2, s4
    mv      a3, s3
    mv      a4, s4
    j       error_at

# expr_tail -- a0 = how the expression a0 ends, for what this parser
# takes after it: 2 a path (which `!`, `::`, `{` may go on with, and
# `(`, `.`, `[`); 1 what `(`, `.`, `[` may go on with (a postfix: a call,
# a method, a field, an index); 0 neither (a cast, a break or a return of
# no value).  Of its rightmost part: the right of an operator, the last
# of `? :`, what one of - ! ~ * & is of, what a break or a return gives.
expr_tail:
1:  lbu     t2, 0(a0)
    li      t3, N_BINARY
    beq     t2, t3, 2f
    li      t3, N_ASSIGN
    beq     t2, t3, 2f
    li      t3, N_UNARY
    beq     t2, t3, 3f
    li      t3, N_BREAK
    beq     t2, t3, 4f
    li      t3, N_RETURN
    beq     t2, t3, 4f
    li      t3, N_TERNARY
    beq     t2, t3, 5f
    li      t3, N_CAST
    beq     t2, t3, 8f
    li      t3, N_PATH
    li      a0, 2
    beq     t2, t3, 9f
    li      a0, 1
    RET
2:  lw      a0, 8(a0)                   # its right
    lw      a0, 12(a0)
    j       1b
3:  lw      a0, 8(a0)                   # what it is of
    j       1b
4:  lw      a0, 8(a0)                   # what it gives, if anything
    beqz    a0, 8f
    j       1b
5:  lw      a0, 8(a0)                   # its last
51: lw      t2, 12(a0)
    beqz    t2, 1b
    mv      a0, t2
    j       51b
8:  li      a0, 0
9:  RET

# expect_after -- past the symbol a0, at s1, which is after the
# expression a2; and if it is not there, fail_after's error, of the
# symbols a1 (FB_*: the symbol, and what else this place takes).
expect_after:
    PUSH    a1
    PUSH    a2
    CALL    at_sym
    POP     a2
    POP     a1
    beqz    a0, 1f
    addi    s1, s1, 12
    RET
1:  mv      a0, a1
    mv      a1, a2
    j       fail_after

# fail_after -- the error at the token at s1, after the expression a1, at
# a place that takes the symbols a0 (FB_*): what this parser takes
# there, of them and of what the expression may go on with (expr_tail:
# `?`, `as` and an operator always; `(`, `.`, `[` after what a postfix
# may follow; `!`, `::`, `{` after a path), in follow_toks' order:
#   expected one of `(`, `,`, `.`, ..., or an operator, found `b`
# made at S_MSG.  It never returns.
#   s6 = the symbols   s7 = where it writes   s8 = each   s9 = which
fail_after:
    mv      s6, a0
    li      t2, FB_Q | FB_AS
    or      s6, s6, t2
    mv      a0, a1
    CALL    expr_tail
    beqz    a0, 1f
    li      t2, FB_LP | FB_DOT | FB_LB
    or      s6, s6, t2
    li      t2, 1
    beq     a0, t2, 1f
    li      t2, FB_BANG | FB_PATH | FB_LC
    or      s6, s6, t2
1:  li      s7, STATE + S_MSG
    lla     a1, msg_exp_one_of
    CALL    fa_copy
    lla     s8, follow_toks
    li      s9, 0
2:  li      t2, 15
    bgeu    s9, t2, 3f
    srl     t2, s6, s9
    andi    t2, t2, 1
    beqz    t2, 21f
    li      t2, '`'
    sb      t2, 0(s7)
    addi    s7, s7, 1
    lbu     t3, 0(s8)                   # its bytes (as many as its first
    addi    t4, s8, 1                   #   byte says)
22: beqz    t3, 23f
    lbu     t2, 0(t4)
    sb      t2, 0(s7)
    addi    s7, s7, 1
    addi    t4, t4, 1
    addi    t3, t3, -1
    j       22b
23: lla     a1, msg_tok_sep
    CALL    fa_copy
21: addi    s8, s8, 4
    addi    s9, s9, 1
    j       2b
3:  lla     a1, msg_exp_or_op
    CALL    fa_copy
    sb      zero, 0(s7)
    li      a0, STATE + S_MSG
    j       fail_expected

# fa_copy -- of fail_after: the text a1 (to its 0) written at s7, and s7
# past it.
fa_copy:
1:  lbu     t2, 0(a1)
    beqz    t2, 2f
    sb      t2, 0(s7)
    addi    s7, s7, 1
    addi    a1, a1, 1
    j       1b
2:  RET

# last_child -- a0 = the last child of the node a0 (or 0).
last_child:
    lw      a0, 8(a0)
    beqz    a0, 2f
1:  lw      t2, 12(a0)
    beqz    t2, 2f
    mv      a0, t2
    j       1b
2:  RET

# --- asm!'s assembler ---
#
# asm!'s text (each string of it) is assembled as it is compiled: RV32I
# and Zicsr, and the pseudo-instructions of asm_mnems; registers by name
# (zero, ra, ..., a0, ..., fp) or x0 to x31; numbers in decimal, 0x or
# 0b, and -; CSRs by name (asm_csrs) or number; off(reg); and labels,
# name: or 1: (1f, 1b: the next 1:, the last), in that asm! only.  Each
# instruction ends at a `;`, a \n, or the string's end; a # is a comment,
# to the end of the line.  Two passes: the first finds the labels, the
# second each word.

# asm_assemble -- the words of the asm! a0, of its strings, in order:
# written (emit_word) if a1 is 1; else only held to its rules (an error,
# if one is broken).
asm_assemble:
    PUSH    s2
    PUSH    s3
    mv      s2, a0
    li      t2, STATE
    sw      a1, S_AEMIT(t2)
    sw      zero, S_ANLAB(t2)
    sw      zero, S_APASS(t2)
1:  li      t2, STATE                   # each pass
    sw      zero, S_AIDX(t2)
    lw      s3, 8(s2)
2:  beqz    s3, 5f
    lbu     t2, 0(s3)
    li      t3, N_STRING                # a string: its text, within its
    bne     t2, t3, 4f                  #   quotes
    lw      t2, 4(s3)
    lw      a0, 4(t2)
    lw      a1, 8(t2)
    add     a1, a0, a1
    addi    a0, a0, 1
    addi    a1, a1, -1
    CALL    asm_string
4:  lw      s3, 12(s3)
    j       2b
5:  li      t2, STATE
    lw      t3, S_APASS(t2)
    bnez    t3, 9f
    li      t3, 1
    sw      t3, S_APASS(t2)
    j       1b
9:  POP     s3
    POP     s2
    RET

# asm_string -- the instructions of the text a0 to a1 (a string's, within
# its quotes), in this pass, and its labels.
#   s2, s3 = a word's text (where, how long)
asm_string:
    PUSH    s2
    PUSH    s3
    li      t2, STATE
    sw      a0, S_ACUR(t2)
    sw      a1, S_AEND(t2)
1:  CALL    a_skip
    CALL    a_peek
    bltz    a0, 9f
    li      t2, ';'                     # between instructions
    bne     a0, t2, 2f
    CALL    a_adv
    j       1b
2:  li      t2, '#'                     # a comment
    bne     a0, t2, 3f
    CALL    a_comment
    j       1b
3:  li      t2, '\\'                    # \n
    bne     a0, t2, 4f
    CALL    a_newline
    j       1b
4:  CALL    a_word                      # an instruction, or a label
    bnez    a1, 41f
    lla     a0, msg_a_inst
    j       a_err_here
41: mv      s2, a0
    mv      s3, a1
    CALL    a_skip
    CALL    a_peek
    li      t2, ':'
    bne     a0, t2, 5f
    CALL    a_adv                       # name: or 1:
    mv      a0, s2
    mv      a1, s3
    CALL    a_label_def
    j       1b
5:  li      t2, STATE
    sw      s2, S_AMNP(t2)
    sw      s3, S_AMNL(t2)
    mv      a0, s2
    mv      a1, s3
    lla     a2, asm_mnems
    li      a3, 20
    CALL    tab_find
    bnez    a0, 6f
    lla     a0, msg_a_unknown           # unknown instruction `x`
    mv      a1, s2
    mv      a2, s3
    mv      a3, s2
    mv      a4, s3
    lla     a5, msg_backtick
    j       error_at
6:  CALL    a_inst
    CALL    a_skip                      # and its end
    CALL    a_peek
    bltz    a0, 1b
    li      t2, ';'
    beq     a0, t2, 1b
    li      t2, '#'
    beq     a0, t2, 1b
    li      t2, '\\'
    beq     a0, t2, 1b
    lla     a0, msg_a_end
    j       a_err_here
9:  POP     s3
    POP     s2
    RET

# a_peek, a_adv, a_skip, a_comment, a_newline -- of the text at S_ACUR:
# a0 = its next byte (-1 at its end); past it; past spaces and tabs (and
# \t); past a comment, to the end of its line; past a \n, or the error.
a_peek:
    li      t2, STATE
    lw      t3, S_ACUR(t2)
    lw      t4, S_AEND(t2)
    li      a0, -1
    bgeu    t3, t4, 1f
    lbu     a0, 0(t3)
1:  RET
a_adv:
    li      t2, STATE
    lw      t3, S_ACUR(t2)
    addi    t3, t3, 1
    sw      t3, S_ACUR(t2)
    RET
a_skip:
    li      t2, STATE
1:  lw      t3, S_ACUR(t2)
    lw      t4, S_AEND(t2)
    bgeu    t3, t4, 9f
    lbu     t5, 0(t3)
    li      t6, ' '
    beq     t5, t6, 2f
    li      t6, 9                       # (a tab)
    beq     t5, t6, 2f
    li      t6, '\\'
    bne     t5, t6, 9f
    addi    t6, t3, 1
    bgeu    t6, t4, 9f
    lbu     t6, 1(t3)
    li      t5, 't'
    bne     t6, t5, 9f
    addi    t3, t3, 1
2:  addi    t3, t3, 1
    sw      t3, S_ACUR(t2)
    j       1b
9:  RET
a_comment:
    li      t2, STATE
1:  lw      t3, S_ACUR(t2)
    lw      t4, S_AEND(t2)
    bgeu    t3, t4, 9f
    lbu     t5, 0(t3)
    li      t6, '\\'
    bne     t5, t6, 2f
    addi    t6, t3, 1
    bgeu    t6, t4, 2f
    lbu     t6, 1(t3)
    li      t5, 'n'
    beq     t6, t5, 9f
2:  addi    t3, t3, 1
    sw      t3, S_ACUR(t2)
    j       1b
9:  RET
a_newline:
    li      t2, STATE
    lw      t3, S_ACUR(t2)
    lw      t4, S_AEND(t2)
    addi    t5, t3, 1
    bgeu    t5, t4, 8f
    lbu     t5, 1(t3)
    li      t6, 'n'
    bne     t5, t6, 8f
    addi    t3, t3, 2
    sw      t3, S_ACUR(t2)
    RET
8:  lla     a0, msg_a_escape
    j       a_err_here

# a_word -- past a word of the text (its letters, digits, _ and .): a0 =
# where it is, a1 = how long (0 for none).
a_word:
    li      t2, STATE
    lw      a0, S_ACUR(t2)
    lw      t4, S_AEND(t2)
    mv      t3, a0
1:  bgeu    t3, t4, 2f
    lbu     t5, 0(t3)
    li      t6, '_'
    beq     t5, t6, 11f
    li      t6, '.'
    beq     t5, t6, 11f
    addi    t6, t5, -'0'
    sltiu   t6, t6, 10
    bnez    t6, 11f
    ori     t6, t5, 0x20
    addi    t6, t6, -'a'
    sltiu   t6, t6, 26
    beqz    t6, 2f
11: addi    t3, t3, 1
    j       1b
2:  sw      t3, S_ACUR(t2)
    sub     a1, t3, a0
    RET

# a_err_here -- the error a0 (to "found `"), of the byte at S_ACUR.
a_err_here:
    li      t2, STATE
    lw      a1, S_ACUR(t2)
    li      a2, 1
    mv      a3, a1
    li      a4, 1
    lla     a5, msg_backtick
    j       error_at

# a_expect -- past the byte a0, after spaces; or the error a1 (to "found
# `").
a_expect:
    PUSH    a0
    PUSH    a1
    CALL    a_skip
    CALL    a_peek
    POP     a1
    POP     t2
    bne     a0, t2, 1f
    j       a_adv
1:  mv      a0, a1
    j       a_err_here

a_comma:
    li      a0, ','
    lla     a1, msg_a_comma
    j       a_expect

# a_reg -- a0 = the register named next; or the error.
a_reg:
    CALL    a_skip
    CALL    a_word
    beqz    a1, 8f
    PUSH    a0
    PUSH    a1
    CALL    reg_find
    POP     a2
    POP     a1
    bltz    a0, 7f
    RET
7:  lla     a0, msg_a_reg               # expected a register, found `x`
    mv      a3, a1
    mv      a4, a2
    lla     a5, msg_backtick
    j       error_at
8:  lla     a0, msg_a_reg
    j       a_err_here

# a_num -- a0 = the number next (decimal, 0x, 0b; - before it), of 32
# bits; its text kept (S_ANUMP, S_ANUML), for a_range's error.
#   s2 = its start   s3 = its value   s4 = 1 if it is less than 0
#   s5 = its base
a_num:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    PUSH    s5
    CALL    a_skip
    li      t2, STATE
    lw      s2, S_ACUR(t2)
    li      s4, 0
    CALL    a_peek
    li      t2, '-'
    bne     a0, t2, 1f
    li      s4, 1
    CALL    a_adv
1:  CALL    a_word
    li      t2, STATE
    sw      s2, S_ANUMP(t2)
    lw      t3, S_ACUR(t2)
    sub     t3, t3, s2
    sw      t3, S_ANUML(t2)
    beqz    a1, 80f
    lbu     t2, 0(a0)                   # its digits: where, how many
    addi    t2, t2, -'0'
    li      t3, 10
    bgeu    t2, t3, 81f
    add     t4, a0, a1                  # (t4: their end)
    li      s5, 10
    li      t2, 3
    bltu    a1, t2, 2f
    lbu     t2, 0(a0)
    li      t3, '0'
    bne     t2, t3, 2f
    lbu     t2, 1(a0)
    ori     t2, t2, 0x20
    li      t3, 'x'
    li      s5, 16
    beq     t2, t3, 11f
    li      t3, 'b'
    li      s5, 2
    beq     t2, t3, 11f
    li      s5, 10
    j       2f
11: addi    a0, a0, 2
2:  li      s3, 0
3:  bgeu    a0, t4, 5f
    lbu     t2, 0(a0)
    addi    a0, a0, 1
    li      t3, '_'
    beq     t2, t3, 3b
    addi    t5, t2, -'0'                # its value: 0-9, a-f
    li      t3, 10
    bltu    t5, t3, 4f
    ori     t5, t2, 0x20
    addi    t5, t5, -'a' + 10
    li      t3, 10
    bltu    t5, t3, 81f
4:  bgeu    t5, s5, 81f
    li      t3, 16                      # value * base + it: no more than
    bne     s5, t3, 41f                 #   32 bits
    srli    t3, s3, 28
    bnez    t3, 82f
    slli    s3, s3, 4
    j       44f
41: li      t3, 2
    bne     s5, t3, 42f
    srli    t3, s3, 31
    bnez    t3, 82f
    slli    s3, s3, 1
    j       44f
42: li      t3, 429496729
    bltu    s3, t3, 43f
    bne     s3, t3, 82f
    li      t3, 5
    bgtu    t5, t3, 82f
43: slli    t3, s3, 3
    slli    s3, s3, 1
    add     s3, s3, t3
44: add     s3, s3, t5
    j       3b
5:  mv      a0, s3
    beqz    s4, 6f
    neg     a0, a0
6:  POP     s5
    POP     s4
    POP     s3
    POP     s2
    RET
80: lla     a0, msg_a_num               # expected a number, found `x`
    j       a_err_here
81: lla     a0, msg_a_badnum            # invalid number `x`
    j       a_err_num
82: lla     a0, msg_a_bignum            # number out of range: `x` (more
    j       a_err_num                   #   than 32 bits)

# a_err_num -- the error a0 (to "`"), of the last number's text.
a_err_num:
    li      t2, STATE
    lw      a1, S_ANUMP(t2)
    lw      a2, S_ANUML(t2)
    mv      a3, a1
    mv      a4, a2
    lla     a5, msg_backtick
    j       error_at

# a_range -- a0 = the number a0, if it is from a1 to a2 (signed); or the
# error, at its text.
a_range:
    blt     a0, a1, 1f
    bgt     a0, a2, 1f
    RET
1:  lla     a0, msg_a_range             # immediate out of range: `x`
    j       a_err_num

# a_imm12 -- a0 = a number next, of 12 bits, signed.
a_imm12:
    CALL    a_num
    li      a1, -2048
    li      a2, 2047
    j       a_range

# a_uimm -- a0 = a number next, from 0 to a0.
a_uimm:
    PUSH    a0
    CALL    a_num
    POP     a2
    li      a1, 0
    j       a_range

# a_mem -- off(reg) next (off may be left out: 0): a0 = off, a1 = reg.
a_mem:
    PUSH    s2
    li      s2, 0
    CALL    a_skip
    CALL    a_peek
    li      t2, '('
    beq     a0, t2, 1f
    CALL    a_imm12
    mv      s2, a0
1:  li      a0, '('
    lla     a1, msg_a_lparen
    CALL    a_expect
    CALL    a_reg
    PUSH    a0
    li      a0, ')'
    lla     a1, msg_a_rparen
    CALL    a_expect
    POP     a1
    mv      a0, s2
    POP     s2
    RET

# a_csr -- a0 = the CSR next: by its name (asm_csrs), or its number.
a_csr:
    CALL    a_skip
    CALL    a_peek
    addi    a0, a0, -'0'
    li      t2, 10
    bgeu    a0, t2, 1f
    li      a0, 0xFFF
    j       a_uimm
1:  CALL    a_word
    beqz    a1, 8f
    PUSH    a0
    PUSH    a1
    lla     a2, asm_csrs
    li      a3, 16
    CALL    tab_find
    POP     a2
    POP     a1
    beqz    a0, 7f
    lhu     a0, 12(a0)
    RET
7:  lla     a0, msg_a_csr               # unknown CSR `x`
    mv      a3, a1
    mv      a4, a2
    lla     a5, msg_backtick
    j       error_at
8:  lla     a0, msg_a_csr_exp
    j       a_err_here

# a_label_def -- the label named by the a1 bytes at a0, where the next
# word is: kept, in the first pass (a name only once).
a_label_def:
    li      t2, STATE
    lw      t3, S_APASS(t2)
    bnez    t3, 9f
    PUSH    s2
    PUSH    s3
    mv      s2, a0
    mv      s3, a1
    lbu     t2, 0(s2)                   # (1: may be again; a name not)
    addi    t2, t2, -'0'
    li      t3, 10
    bltu    t2, t3, 3f
    li      t2, STATE
    lw      t3, S_ANLAB(t2)
    li      t4, STATE + S_ALAB
1:  beqz    t3, 3f
    lw      t5, 4(t4)
    bne     t5, s3, 2f
    lw      a0, 0(t4)
    mv      a1, s2
    mv      a2, s3
    PUSH    t3
    PUSH    t4
    CALL    a_same
    POP     t4
    POP     t3
    beqz    a0, 2f
    lla     a0, msg_a_label_twice       # label `x` is defined twice
    lla     a5, msg_a_label_twice_end
    j       71f
2:  addi    t3, t3, -1
    addi    t4, t4, 12
    j       1b
3:  li      t2, STATE
    lw      t3, S_ANLAB(t2)
    li      t4, ALAB_MAX
    bgeu    t3, t4, 7f
    slli    t5, t3, 3                   # (12 bytes each)
    slli    t4, t3, 2
    add     t5, t5, t4
    li      t4, STATE + S_ALAB
    add     t4, t4, t5
    sw      s2, 0(t4)
    sw      s3, 4(t4)
    lw      t5, S_AIDX(t2)
    sw      t5, 8(t4)
    addi    t3, t3, 1
    sw      t3, S_ANLAB(t2)
    POP     s3
    POP     s2
9:  RET
7:  lla     a0, msg_a_labels            # more than 64 labels
    li      a5, 0
71: mv      a1, s2
    mv      a2, s3
    mv      a3, s2
    mv      a4, s3
    j       error_at

# a_same -- a0 = 1 if the a2 bytes at a0 and at a1 are the same.
a_same:
1:  beqz    a2, 2f
    lbu     t2, 0(a0)
    lbu     t3, 0(a1)
    bne     t2, t3, 3f
    addi    a0, a0, 1
    addi    a1, a1, 1
    addi    a2, a2, -1
    j       1b
2:  li      a0, 1
    RET
3:  li      a0, 0
    RET

# a_target -- a0 = how far (in bytes) the label named next is from the
# word now (0 in the first pass): name, or 1f (the next 1:), 1b (the
# last, this word's among them).
#   s2, s3 = the name   s4 = f, b, or 0   s5 = each label   s6 = the
#   word now
a_target:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    PUSH    s5
    PUSH    s6
    CALL    a_skip
    CALL    a_word
    bnez    a1, 1f
    lla     a0, msg_a_label
    j       a_err_here
1:  mv      s2, a0
    mv      s3, a1
    li      t2, STATE
    sw      s2, S_ALABP(t2)
    sw      s3, S_ALABL(t2)
    lw      t3, S_APASS(t2)
    li      a0, 0
    beqz    t3, 9f
    lw      s6, S_AIDX(t2)
    li      s4, 0                       # 1f, 1b: digits, and f or b
    li      t2, 2
    bltu    s3, t2, 3f
    add     t2, s2, s3
    lbu     t3, -1(t2)
    li      t4, 'f'
    beq     t3, t4, 2f
    li      t4, 'b'
    bne     t3, t4, 3f
2:  lbu     t2, 0(s2)
    addi    t2, t2, -'0'
    li      t4, 10
    bgeu    t2, t4, 3f
    mv      s4, t3
    addi    s3, s3, -1
3:  li      t2, STATE                   # each label, from the first
    lw      t3, S_ANLAB(t2)
    li      s5, STATE + S_ALAB
    li      a3, -1                      # (a3: what is found)
4:  beqz    t3, 6f
    lw      t4, 4(s5)
    bne     t4, s3, 5f
    PUSH    t3
    PUSH    a3
    lw      a0, 0(s5)
    mv      a1, s2
    mv      a2, s3
    CALL    a_same
    POP     a3
    POP     t3
    beqz    a0, 5f
    lw      t4, 8(s5)
    li      t2, 'b'                     # 1b: the last at or before it
    bne     s4, t2, 41f
    bgtu    t4, s6, 5f
    mv      a3, t4
    j       5f
41: li      t2, 'f'                     # 1f: the first after it
    bne     s4, t2, 42f
    bleu    t4, s6, 5f
42: mv      a3, t4                      # (a name: the one)
    j       6f
5:  addi    t3, t3, -1
    addi    s5, s5, 12
    j       4b
6:  bltz    a3, 8f
    sub     a0, a3, s6
    slli    a0, a0, 2
9:  POP     s6
    POP     s5
    POP     s4
    POP     s3
    POP     s2
    RET
8:  lla     a0, msg_a_no_label          # label `x` is not defined
    lla     a5, msg_a_no_label_end
    li      t2, STATE
    lw      a1, S_ALABP(t2)
    lw      a2, S_ALABL(t2)
    mv      a3, a1
    mv      a4, a2
    j       error_at

# a_far -- the error: label `x` is too far for this instruction.
a_far:
    lla     a0, msg_a_no_label
    lla     a5, msg_a_far_end
    li      t2, STATE
    lw      a1, S_ALABP(t2)
    lw      a2, S_ALABL(t2)
    mv      a3, a1
    mv      a4, a2
    j       error_at

# a_benc -- a0 = the branch a0 (its opcode and funct3), of a1 and a2, to
# a3 bytes from it (or the error, a_far: more than 4 KiB).
a_benc:
    li      t2, -4096
    blt     a3, t2, a_far
    li      t2, 4094
    bgt     a3, t2, a_far
    slli    t2, a1, 15
    or      a0, a0, t2
    slli    t2, a2, 20
    or      a0, a0, t2
    srli    t2, a3, 11
    andi    t2, t2, 1
    slli    t2, t2, 7
    or      a0, a0, t2
    srli    t2, a3, 1
    andi    t2, t2, 0xF
    slli    t2, t2, 8
    or      a0, a0, t2
    srli    t2, a3, 5
    andi    t2, t2, 0x3F
    slli    t2, t2, 25
    or      a0, a0, t2
    srli    t2, a3, 12
    andi    t2, t2, 1
    slli    t2, t2, 31
    or      a0, a0, t2
    RET

# a_jenc -- a0 = jal a1 of a0, to a3 bytes from it.
a_jenc:
    slli    t2, a1, 7
    or      a0, a0, t2
    srli    t2, a3, 12
    andi    t2, t2, 0xFF
    slli    t2, t2, 12
    or      a0, a0, t2
    srli    t2, a3, 11
    andi    t2, t2, 1
    slli    t2, t2, 20
    or      a0, a0, t2
    srli    t2, a3, 1
    andi    t2, t2, 0x3FF
    slli    t2, t2, 21
    or      a0, a0, t2
    srli    t2, a3, 20
    andi    t2, t2, 1
    slli    t2, t2, 31
    or      a0, a0, t2
    RET

# a_put -- the word a0, written if this is the second pass and words are
# written; and the next word's place.
a_put:
    li      t2, STATE
    lw      t3, S_APASS(t2)
    beqz    t3, 1f
    lw      t3, S_AEMIT(t2)
    beqz    t3, 1f
    CALL    emit_word
1:  li      t2, STATE
    lw      t3, S_AIDX(t2)
    addi    t3, t3, 1
    sw      t3, S_AIDX(t2)
    RET

# tab_find -- a0 = the entry, of the table a2 (entries of a3 bytes, each
# a name of 12 bytes first; the last, of none), named by the a1 bytes at
# a0; or 0.
tab_find:
    li      t2, 12
    bgtu    a1, t2, 8f
1:  lbu     t2, 0(a2)
    beqz    t2, 8f
    li      t3, 0
2:  beq     t3, a1, 3f
    add     t4, a2, t3
    lbu     t4, 0(t4)
    add     t5, a0, t3
    lbu     t5, 0(t5)
    bne     t4, t5, 4f
    addi    t3, t3, 1
    j       2b
3:  li      t4, 12
    beq     a1, t4, 5f
    add     t4, a2, a1
    lbu     t4, 0(t4)
    bnez    t4, 4f
5:  mv      a0, a2
    RET
4:  add     a2, a2, a3
    j       1b
8:  li      a0, 0
    RET

# a_inst -- the instruction of the entry a0 of asm_mnems, its operands
# next: its word (or words), put (a_put).
#   s2 = its form   s3 = its word, of no operands   s4, s5, s6 = its
#   operands, as each form has them
a_inst:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    PUSH    s5
    PUSH    s6
    lbu     s2, 12(a0)
    lw      s3, 16(a0)
    li      t2, AF_R
    beq     s2, t2, 10f
    li      t2, AF_I
    beq     s2, t2, 11f
    li      t2, AF_SH
    beq     s2, t2, 12f
    li      t2, AF_LD
    beq     s2, t2, 13f
    li      t2, AF_ST
    beq     s2, t2, 14f
    li      t2, AF_BR
    beq     s2, t2, 15f
    li      t2, AF_U
    beq     s2, t2, 16f
    li      t2, AF_JAL
    beq     s2, t2, 17f
    li      t2, AF_JALR
    beq     s2, t2, 18f
    li      t2, AF_CSR
    beq     s2, t2, 19f
    li      t2, AF_CSRI
    beq     s2, t2, 20f
    li      t2, AF_LI
    beq     s2, t2, 22f
    li      t2, AF_RR1
    beq     s2, t2, 23f
    li      t2, AF_RR2
    beq     s2, t2, 24f
    li      t2, AF_BZ1
    beq     s2, t2, 25f
    li      t2, AF_BZ2
    beq     s2, t2, 26f
    li      t2, AF_BSW
    beq     s2, t2, 27f
    li      t2, AF_J
    beq     s2, t2, 28f
    li      t2, AF_JR
    beq     s2, t2, 29f
    li      t2, AF_CSRR
    beq     s2, t2, 30f
    li      t2, AF_CSRW
    beq     s2, t2, 31f
    li      t2, AF_CSRWI
    beq     s2, t2, 32f
    li      t2, AF_RDCSR
    beq     s2, t2, 33f
    mv      a0, s3                      # none (AF_NONE)
    j       98f
10: CALL    a_reg                       # rd, rs1, rs2
    mv      s4, a0
    CALL    a_comma
    CALL    a_reg
    mv      s5, a0
    CALL    a_comma
    CALL    a_reg
    mv      s6, a0
    j       90f
11: CALL    a_reg                       # rd, rs1, imm
    mv      s4, a0
    CALL    a_comma
    CALL    a_reg
    mv      s5, a0
    CALL    a_comma
    CALL    a_imm12
    j       91f
12: CALL    a_reg                       # rd, rs1, shamt
    mv      s4, a0
    CALL    a_comma
    CALL    a_reg
    mv      s5, a0
    CALL    a_comma
    li      a0, 31
    CALL    a_uimm
    j       91f
13: CALL    a_reg                       # rd, off(rs1)
    mv      s4, a0
    CALL    a_comma
    CALL    a_mem
    mv      s5, a1
    j       91f
14: CALL    a_reg                       # rs2, off(rs1)
    mv      s6, a0
    CALL    a_comma
    CALL    a_mem
    slli    t2, a1, 15
    or      s3, s3, t2
    slli    t2, s6, 20
    or      s3, s3, t2
    andi    t2, a0, 0x1F
    slli    t2, t2, 7
    or      s3, s3, t2
    srli    t2, a0, 5
    andi    t2, t2, 0x7F
    slli    t2, t2, 25
    or      a0, s3, t2
    j       98f
15: CALL    a_reg                       # rs1, rs2, label
    mv      s4, a0
    CALL    a_comma
    CALL    a_reg
    mv      s5, a0
    CALL    a_comma
    j       95f
16: CALL    a_reg                       # rd, imm20
    mv      s4, a0
    CALL    a_comma
    li      a0, 0xFFFFF
    CALL    a_uimm
    slli    a0, a0, 12
    slli    t2, s4, 7
    or      a0, a0, t2
    or      a0, a0, s3
    j       98f
17: CALL    a_skip                      # [rd,] label (rd: ra, if not)
    li      t2, STATE
    lw      s6, S_ACUR(t2)
    CALL    a_word
    CALL    reg_find
    bltz    a0, 171f
    mv      s4, a0
    CALL    a_skip
    CALL    a_peek
    li      t2, ','
    bne     a0, t2, 171f
    CALL    a_adv
    j       172f
171: li     t2, STATE
    sw      s6, S_ACUR(t2)
    li      s4, 1
172: CALL   a_target
    mv      a3, a0
    mv      a0, s3
    mv      a1, s4
    CALL    a_jenc
    j       98f
18: CALL    a_reg                       # jalr rs; jalr rd, off(rs1);
    mv      s4, a0                      #   jalr rd, rs1[, off]
    CALL    a_skip
    CALL    a_peek
    li      t2, ','
    beq     a0, t2, 181f
    mv      s5, s4
    li      s4, 1
    li      a0, 0
    j       91f
181: CALL   a_adv
    CALL    a_skip
    CALL    a_peek
    li      t2, '('
    beq     a0, t2, 182f
    li      t2, '-'
    beq     a0, t2, 182f
    addi    a0, a0, -'0'
    li      t2, 10
    bltu    a0, t2, 182f
    CALL    a_reg
    mv      s5, a0
    CALL    a_skip
    CALL    a_peek
    li      t2, ','
    beq     a0, t2, 183f
    li      a0, 0
    j       91f
183: CALL   a_adv
    CALL    a_imm12
    j       91f
182: CALL   a_mem
    mv      s5, a1
    j       91f
19: CALL    a_reg                       # rd, csr, rs1
    mv      s4, a0
    CALL    a_comma
    CALL    a_csr
    mv      s6, a0
    CALL    a_comma
    CALL    a_reg
    mv      s5, a0
    j       92f
20: CALL    a_reg                       # rd, csr, uimm
    mv      s4, a0
    CALL    a_comma
    CALL    a_csr
    mv      s6, a0
    CALL    a_comma
    li      a0, 31
    CALL    a_uimm
    mv      s5, a0
    j       92f
22: CALL    a_reg                       # li rd, imm: addi; or lui, and
    mv      s4, a0                      #   addi if what is left is not 0
    CALL    a_comma
    CALL    a_num
    mv      s5, a0
    li      t2, -2048
    blt     s5, t2, 221f
    li      t2, 2047
    bgt     s5, t2, 221f
    li      s3, 0x13                    #   addi rd, zero, imm
    li      s5, 0
    j       91f
221: li     t2, 0x800
    add     t2, s5, t2
    srli    t2, t2, 12
    slli    s6, t2, 12                  # (lui's part)
    li      a0, 0x37
    or      a0, a0, s6
    slli    t2, s4, 7
    or      a0, a0, t2
    CALL    a_put
    sub     a0, s5, s6                  # (what is left: addi rd, rd, it)
    beqz    a0, 99f
    li      s3, 0x13
    mv      s5, s4
    j       91f
23: CALL    a_reg                       # rd, rs: rs as rs1
    mv      s4, a0
    CALL    a_comma
    CALL    a_reg
    mv      s5, a0
    li      s6, 0
    j       90f
24: CALL    a_reg                       # rd, rs: rs as rs2
    mv      s4, a0
    CALL    a_comma
    CALL    a_reg
    mv      s6, a0
    li      s5, 0
    j       90f
25: CALL    a_reg                       # rs, label: rs, zero
    mv      s4, a0
    li      s5, 0
    CALL    a_comma
    j       95f
26: CALL    a_reg                       # rs, label: zero, rs
    mv      s5, a0
    li      s4, 0
    CALL    a_comma
    j       95f
27: CALL    a_reg                       # a, b, label: b, a
    mv      s5, a0
    CALL    a_comma
    CALL    a_reg
    mv      s4, a0
    CALL    a_comma
    j       95f
28: CALL    a_target                    # j label: jal zero
    mv      a3, a0
    mv      a0, s3
    li      a1, 0
    CALL    a_jenc
    j       98f
29: CALL    a_reg                       # jr rs: jalr zero, 0(rs)
    slli    a0, a0, 15
    or      a0, a0, s3
    j       98f
30: CALL    a_reg                       # csrr rd, csr: csrrs rd, csr, zero
    mv      s4, a0
    CALL    a_comma
    CALL    a_csr
    mv      s6, a0
    li      s5, 0
    j       92f
31: CALL    a_csr                       # csrw csr, rs: csrrw zero, csr, rs
    mv      s6, a0
    CALL    a_comma
    CALL    a_reg
    mv      s5, a0
    li      s4, 0
    j       92f
32: CALL    a_csr                       # csrwi csr, uimm
    mv      s6, a0
    CALL    a_comma
    li      a0, 31
    CALL    a_uimm
    mv      s5, a0
    li      s4, 0
    j       92f
33: CALL    a_reg                       # rdcycle rd (and the like)
    slli    a0, a0, 7
    or      a0, a0, s3
    j       98f
90: slli    t2, s4, 7                   # R: rd, rs1, rs2
    or      s3, s3, t2
    slli    t2, s5, 15
    or      s3, s3, t2
    slli    t2, s6, 20
    or      a0, s3, t2
    j       98f
91: slli    a0, a0, 20                  # I: rd, rs1, imm (a0)
    or      a0, a0, s3
    slli    t2, s4, 7
    or      a0, a0, t2
    slli    t2, s5, 15
    or      a0, a0, t2
    j       98f
92: slli    a0, s6, 20                  # CSR: rd, rs1 (or uimm), csr
    or      a0, a0, s3
    slli    t2, s4, 7
    or      a0, a0, t2
    slli    t2, s5, 15
    or      a0, a0, t2
    j       98f
95: CALL    a_target                    # B: rs1, rs2, label
    mv      a3, a0
    mv      a0, s3
    mv      a1, s4
    mv      a2, s5
    CALL    a_benc
98: CALL    a_put
99: POP     s6
    POP     s5
    POP     s4
    POP     s3
    POP     s2
    RET

# reg_find -- a0 = the number of the register named by the a1 bytes at
# a0 (x0 to x31, or a name of asm_regs; fp, s0), or -1.
reg_find:
    lbu     t2, 0(a0)                   # x0 to x31
    li      t3, 'x'
    bne     t2, t3, 3f
    li      t3, 2
    bltu    a1, t3, 3f
    li      t3, 3
    bgtu    a1, t3, 3f
    li      t6, 0
    li      t4, 1
1:  bgeu    t4, a1, 2f
    add     t2, a0, t4
    lbu     t2, 0(t2)
    addi    t2, t2, -'0'
    li      t3, 10
    bgeu    t2, t3, 3f
    slli    t3, t6, 3
    slli    t6, t6, 1
    add     t6, t6, t3
    add     t6, t6, t2
    addi    t4, t4, 1
    j       1b
2:  li      t3, 32
    bgeu    t6, t3, 3f
    mv      a0, t6
    RET
3:  li      t6, 0                       # a name, of asm_regs
4:  li      t2, 33
    bgeu    t6, t2, 8f
    lla     t2, asm_regs
    slli    t3, t6, 2
    add     t2, t2, t3
    li      t4, 0                       # each byte, to its 0
41: li      t5, 4
    beq     t4, t5, 43f
    add     t5, t2, t4
    lbu     t5, 0(t5)
    beqz    t5, 43f
    bgeu    t4, a1, 44f
    add     t3, a0, t4
    lbu     t3, 0(t3)
    bne     t5, t3, 44f
    addi    t4, t4, 1
    j       41b
43: beq     t4, a1, 45f
44: addi    t6, t6, 1
    j       4b
45: mv      a0, t6
    li      t2, 32                      # (fp: s0)
    bne     a0, t2, 9f
    li      a0, 8
9:  RET
8:  li      a0, -1
    RET

# parse_turbofish -- a0 = a path of the name that is the token a0, with
# the types of the `::<types>` at s1 its segment's children (as pp_path
# makes them).
parse_turbofish:
    PUSH    s2
    PUSH    s3
    mv      a2, a0
    PUSH    a2
    li      a0, N_PATH
    li      a1, 0
    CALL    node
    mv      s2, a0
    POP     a2
    li      a0, N_SEG
    li      a1, 0
    CALL    node
    mv      s3, a0
    mv      a1, s3
    mv      a0, s2
    CALL    adopt
    addi    s1, s1, 12                  # ::
    li      a0, SY_LT
    lla     a1, msg_exp_lt
    CALL    expect_sym
1:  CALL    parse_type
    mv      a1, a0
    mv      a0, s3
    CALL    adopt
    li      a0, SY_COMMA
    CALL    at_sym
    beqz    a0, 2f
    addi    s1, s1, 12
    j       1b
2:  CALL    expect_gt
    mv      a0, s2
    POP     s3
    POP     s2
    RET

# turbo_add, turbo_find -- TURBO: the N_METHOD a0 kept, with the path a1
# (parse_turbofish's); a0 = the path kept with the N_METHOD a0, or 0.
turbo_add:
    li      t2, STATE
    lw      t3, S_NTURBO(t2)
    slli    t4, t3, 3
    li      t5, TURBO
    add     t4, t4, t5
    li      t5, TURBO_END
    bgeu    t4, t5, tvars_full
    sw      a0, 0(t4)
    sw      a1, 4(t4)
    addi    t3, t3, 1
    sw      t3, S_NTURBO(t2)
    RET
turbo_find:
    li      t2, STATE
    lw      t3, S_NTURBO(t2)
    li      t4, TURBO
1:  beqz    t3, 2f
    lw      t5, 0(t4)
    beq     t5, a0, 3f
    addi    t4, t4, 8
    addi    t3, t3, -1
    j       1b
2:  li      a0, 0
    RET
3:  lw      a0, 4(t4)
    RET

# check_given -- the types given after the `::<` of the last segment of
# the path a1 (none if a1 is 0), to the fn a0: none, or as many as its
# own generics; else rustc's error (function takes 1 generic argument
# but 2 generic arguments were supplied; method, associated function).
#   s2 = the fn   s3 = the segment   s4 = how many given   s5 = how
#   many it takes
check_given:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    PUSH    s5
    mv      s2, a0
    beqz    a1, 9f
    lbu     t2, 0(a1)
    li      t3, N_PATH
    bne     t2, t3, 9f
    lw      s3, 8(a1)                   # its last segment
1:  lw      t2, 12(s3)
    beqz    t2, 2f
    mv      s3, t2
    j       1b
2:  lw      t2, 8(s3)                   # how many given
    li      s4, 0
3:  beqz    t2, 4f
    addi    s4, s4, 1
    lw      t2, 12(t2)
    j       3b
4:  beqz    s4, 9f
    mv      a0, s2                      # how many it takes
    CALL    generics_of
    li      s5, 0
    beqz    a0, 6f
    lw      t2, 8(a0)
5:  beqz    t2, 6f
    addi    s5, s5, 1
    lw      t2, 12(t2)
    j       5b
6:  beq     s4, s5, 9f
    li      t2, STATE
    sw      zero, S_SINK(t2)
    lla     a1, msg_error
    CALL    wz
    mv      a0, s2                      # what it is
    CALL    fn_impl
    lla     a1, msg_fn_takes
    beqz    a0, 7f
    mv      a0, s2
    CALL    fn_params
    lw      t2, 8(a0)
    lla     a1, msg_assoc_takes
    beqz    t2, 7f
    lbu     t2, 0(t2)
    li      t3, N_SELF
    bne     t2, t3, 7f
    lla     a1, msg_method_takes
7:  CALL    wz
    mv      a1, s5
    CALL    wdec
    lla     a1, msg_generic_arg
    CALL    wz
    li      t2, 1
    beq     s5, t2, 71f
    lla     a1, msg_s
    CALL    wz
71: lla     a1, msg_but
    CALL    wz
    mv      a1, s4
    CALL    wdec
    lla     a1, msg_generic_arg
    CALL    wz
    li      t2, 1
    lla     a1, msg_was_supplied
    beq     s4, t2, 72f
    lla     a1, msg_s
    CALL    wz
    lla     a1, msg_were_supplied
72: CALL    wz
    lla     a1, msg_nl
    CALL    wz
    mv      a0, s3
    j       error_node
9:  POP     s5
    POP     s4
    POP     s3
    POP     s2
    RET

# expect_gt -- past a `>` that ends a generic's types.  A `>>` is two of
# them, as in Pair<Vec<u32>>: its first is taken, and what is left of it,
# a `>`, is the token at s1.
expect_gt:
    lbu     t2, 0(s1)
    li      t3, T_SYMBOL
    bne     t2, t3, 3f
    lbu     t2, 1(s1)
    li      t3, SY_GT
    bne     t2, t3, 1f
    addi    s1, s1, 12
    RET
1:  li      t3, SY_SHR
    bne     t2, t3, 3f
    li      t3, SY_GT
    sb      t3, 1(s1)
    lw      t3, 4(s1)
    addi    t3, t3, 1
    sw      t3, 4(s1)
    li      t3, 1
    sw      t3, 8(s1)
    RET
3:  lla     a0, msg_exp_gt
    j       fail_expected

# fail_expected -- the error, at the token at s1: a0 its message, to
# "found `", then the token, and "`".  The end is `<eof>`.
fail_expected:
    lw      a1, 4(s1)
    lw      a2, 8(s1)
    mv      a3, a1
    mv      a4, a2
    lbu     t2, 0(s1)
    bnez    t2, 1f
    lla     a3, text_eof
    li      a4, 5
1:  lla     a5, msg_backtick
    j       error_at

tree_full:
    lla     a0, msg_tree_full
    j       error_plain

# dump_tree -- the tree, written to the output as text: each node as
# (kind text /which !more, and its children, each on a line of its own,
# two spaces further in).
dump_tree:
    li      t2, STATE
    li      t3, 1
    sw      t3, S_SINK(t2)
    lw      a0, S_ROOT(t2)
    li      a1, 0
    CALL    dump_node
    lla     a1, msg_nl
    CALL    wz
    RET

# dump_node -- the node a0, a1 deep, and its children.
dump_node:
    PUSH    s2
    PUSH    s3
    mv      s2, a0
    mv      s3, a1
    slli    a2, s3, 1
    CALL    wspaces
    lla     a1, msg_lparen
    CALL    wz
    lbu     t2, 0(s2)
    lla     a1, node_names
    slli    t2, t2, 4                   # 16 bytes each
    add     a1, a1, t2
    CALL    wz
    lw      t2, 4(s2)                   # its token's text
    lw      a2, 8(t2)
    beqz    a2, 1f
    lla     a1, msg_space
    CALL    wz
    lw      t2, 4(s2)
    lw      a1, 4(t2)
    lw      a2, 8(t2)
    CALL    wstr
1:  lbu     a1, 1(s2)                   # which one
    beqz    a1, 2f
    lla     a1, msg_slash
    CALL    wz
    lbu     a1, 1(s2)
    CALL    wdec
2:  lhu     a1, 2(s2)                   # what more
    beqz    a1, 3f
    lla     a1, msg_bang
    CALL    wz
    lhu     a1, 2(s2)
    CALL    wdec
3:  lw      s2, 8(s2)                   # its children
4:  beqz    s2, 5f
    lla     a1, msg_nl
    CALL    wz
    mv      a0, s2
    addi    a1, s3, 1
    CALL    dump_node
    lw      s2, 12(s2)
    j       4b
5:  lla     a1, msg_rparen
    CALL    wz
    POP     s3
    POP     s2
    RET

# --- macros (docs/stdlib.md, 3.3, 5.6) ---------------------------------------

# find_macros -- each `macro` of the program's items (at no depth of
# braces), into the table at MACROS: its name's token, and its `macro`'s.
# So a macro may be used before it is written.
find_macros:
    li      t2, STATE
    li      t3, MACROS
    sw      t3, S_MACROS(t2)
    sw      zero, S_DEPTH(t2)
    li      t4, TOKENS
    li      t5, 0                       # how deep, in braces
1:  lbu     t6, 0(t4)
    beqz    t6, 9f                      # the end
    li      a0, T_SYMBOL
    bne     t6, a0, 3f
    lbu     t6, 1(t4)
    li      a0, SY_LBRACE
    bne     t6, a0, 2f
    addi    t5, t5, 1
    j       8f
2:  li      a0, SY_RBRACE
    bne     t6, a0, 8f
    addi    t5, t5, -1
    j       8f
3:  li      a0, T_KEYWORD
    bne     t6, a0, 8f
    bnez    t5, 8f
    lbu     t6, 1(t4)
    li      a0, KW_MACRO
    bne     t6, a0, 8f
    lbu     t6, 12(t4)                  # its name
    li      a0, T_NAME
    bne     t6, a0, 8f
    lw      t6, S_MACROS(t2)
    addi    a0, t6, 8
    li      a1, MACROS_END
    bgtu    a0, a1, macros_full
    addi    a1, t4, 12
    sw      a1, 0(t6)
    sw      t4, 4(t6)
    sw      a0, S_MACROS(t2)
8:  addi    t4, t4, 12
    j       1b
9:  RET

# same_text -- a0 = 1 if the tokens a0 and a1 have the same text; else 0.
same_text:
    lw      t2, 8(a0)
    lw      t3, 8(a1)
    bne     t2, t3, 3f
    lw      t4, 4(a0)
    lw      t5, 4(a1)
1:  beqz    t2, 2f
    lbu     t3, 0(t4)
    lbu     t6, 0(t5)
    bne     t3, t6, 3f
    addi    t4, t4, 1
    addi    t5, t5, 1
    addi    t2, t2, -1
    j       1b
2:  li      a0, 1
    RET
3:  li      a0, 0
    RET

# text_is -- a0 = 1 if the token a0's text is the a2 bytes at a1; else 0.
text_is:
    lw      t2, 8(a0)
    bne     t2, a2, 3f
    lw      t4, 4(a0)
1:  beqz    t2, 2f
    lbu     t3, 0(t4)
    lbu     t6, 0(a1)
    bne     t3, t6, 3f
    addi    t4, t4, 1
    addi    a1, a1, 1
    addi    t2, t2, -1
    j       1b
2:  li      a0, 1
    RET
3:  li      a0, 0
    RET

# copy_tokens -- the tokens from a0 up to a1 (not it), after the last.
copy_tokens:
1:  bgeu    a0, a1, 2f
    li      t2, STATE
    lw      t3, S_TOKENS(t2)
    addi    t5, t3, 12
    li      t4, TOKENS_END
    bgtu    t5, t4, tokens_full
    lw      t4, 0(a0)
    sw      t4, 0(t3)
    lw      t4, 4(a0)
    sw      t4, 4(t3)
    lw      t4, 8(a0)
    sw      t4, 8(t3)
    sw      t5, S_TOKENS(t2)
    addi    a0, a0, 12
    j       1b
2:  RET

# expand_macro -- the use of a macro, name!(args), whose name is the token
# a0, s1 at its `!`: a0 = the block it is (3.3).  Its body is copied after
# the last token, as `{ body }`, each parameter in it as `(` its argument
# `)`, and a last that takes the rest (`args...`) as the rest of the
# arguments, with their commas; and that is read as a block, as though it
# were where the use is.  Then s1 is after the use.  The copies keep where
# they are in the input: an error in them is said where it is in the
# macro.  A use within a use is put in place as the outer one is read, to
# a depth of MACRO_DEPTH.
#   s2 = the name   s3 = the macro's `macro`   s4 = how many arguments
#   s5 = after the use   s6 = the body's `{`   s7 = the body's `}`
#   s8 = how many parameters   s9 = 1 if the last takes the rest
expand_macro:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    PUSH    s5
    PUSH    s6
    PUSH    s7
    PUSH    s8
    PUSH    s9
    mv      s2, a0
    # the macro, of its name
    li      t2, STATE
    lw      s4, S_MACROS(t2)
    li      s3, MACROS
1:  bgeu    s3, s4, macro_unknown
    lw      a0, 0(s3)
    mv      a1, s2
    CALL    same_text
    bnez    a0, 2f
    addi    s3, s3, 8
    j       1b
2:  lw      s3, 4(s3)
    li      t2, STATE                   # how deep
    lw      t3, S_DEPTH(t2)
    li      t4, MACRO_DEPTH
    bgeu    t3, t4, macro_deep
    # its arguments: where each begins and ends, at ARGS
    addi    s1, s1, 12                  # !
    li      a0, SY_LPAREN
    lla     a1, msg_exp_lparen
    CALL    expect_sym
    li      s4, 0
    mv      t4, s1                      # where this one begins
    li      t5, 0                       # how deep, in brackets
    li      t6, ARGS
3:  lbu     t2, 0(s1)
    beqz    t2, macro_unclosed
    li      t3, T_SYMBOL
    bne     t2, t3, 7f
    lbu     t2, 1(s1)
    li      t3, SY_LPAREN
    beq     t2, t3, 5f
    li      t3, SY_LBRACK
    beq     t2, t3, 5f
    li      t3, SY_LBRACE
    beq     t2, t3, 5f
    li      t3, SY_RPAREN
    beq     t2, t3, 4f
    li      t3, SY_RBRACK
    beq     t2, t3, 6f
    li      t3, SY_RBRACE
    beq     t2, t3, 6f
    li      t3, SY_COMMA
    bne     t2, t3, 7f
    bnez    t5, 7f
    jal     zero, 41f                   # a comma between two
4:  bnez    t5, 6f                      # the `)` of the use: the last one,
    beq     t4, s1, 42f                 #   if there is one
41: li      t2, ARGS_END
    bgeu    t6, t2, macro_args_full
    sw      t4, 0(t6)
    sw      s1, 4(t6)
    addi    t6, t6, 8
    addi    s4, s4, 1
    addi    t4, s1, 12
    lbu     t2, 1(s1)
    li      t3, SY_RPAREN
    bne     t2, t3, 7f
42: addi    s5, s1, 12                  # after the use
    j       8f
5:  addi    t5, t5, 1
    j       7f
6:  addi    t5, t5, -1
7:  addi    s1, s1, 12
    j       3b
8:  # its parameters, at PARAMS
    addi    t4, s3, 36                  # after macro, name, (
    li      s8, 0
    li      s9, 0
    li      t6, PARAMS
9:  lbu     t2, 0(t4)
    li      t3, T_NAME
    bne     t2, t3, 11f
    sw      t4, 0(t6)
    addi    t6, t6, 4
    addi    s8, s8, 1
    addi    t4, t4, 12
    lbu     t2, 0(t4)
    li      t3, T_SYMBOL
    bne     t2, t3, 11f
    lbu     t2, 1(t4)
    li      t3, SY_DOTS
    bne     t2, t3, 10f
    li      s9, 1
    addi    t4, t4, 12
    j       11f
10: li      t3, SY_COMMA
    bne     t2, t3, 11f
    addi    t4, t4, 12
    j       9b
11: addi    s6, t4, 12                  # past the `)`: the body's `{`
    lbu     t2, 0(s6)
    li      t3, T_SYMBOL
    bne     t2, t3, macro_bad_body
    lbu     t2, 1(s6)
    li      t3, SY_LBRACE
    bne     t2, t3, macro_bad_body
    addi    s7, s6, 12                  # its `}`
    li      t5, 1
12: lbu     t2, 0(s7)
    beqz    t2, macro_bad_body
    li      t3, T_SYMBOL
    bne     t2, t3, 14f
    lbu     t2, 1(s7)
    li      t3, SY_LBRACE
    bne     t2, t3, 13f
    addi    t5, t5, 1
    j       14f
13: li      t3, SY_RBRACE
    bne     t2, t3, 14f
    addi    t5, t5, -1
    beqz    t5, 15f
14: addi    s7, s7, 12
    j       12b
15: # as many arguments as it takes?
    beqz    s9, 16f
    addi    t2, s8, -1
    bltu    s4, t2, macro_count
    j       17f
16: bne     s4, s8, macro_count
17: # the copy: { body }, and the end
    li      t2, STATE
    lw      s3, S_TOKENS(t2)            # (s3: where the copy begins)
    mv      a0, s6
    addi    a1, s6, 12
    CALL    copy_tokens
    addi    s6, s6, 12
18: bgeu    s6, s7, 25f                 # each token of the body
    lbu     t2, 0(s6)
    li      t3, T_NAME
    bne     t2, t3, 24f
    li      a2, 0                       # a parameter?
19: bgeu    a2, s8, 24f
    PUSH    a2
    slli    t2, a2, 2
    li      t3, PARAMS
    add     t3, t3, t2
    lw      a1, 0(t3)
    mv      a0, s6
    CALL    same_text
    POP     a2
    bnez    a0, 20f
    addi    a2, a2, 1
    j       19b
20: addi    t2, s8, -1                  # the last, and it takes the rest?
    bne     a2, t2, 22f
    beqz    s9, 22f
    bgeu    a2, s4, 21f                 # (none left: nothing)
    slli    t2, a2, 3
    li      t3, ARGS
    add     t3, t3, t2
    lw      a0, 0(t3)
    addi    t2, s4, -1
    slli    t2, t2, 3
    li      t3, ARGS
    add     t3, t3, t2
    lw      a1, 4(t3)
    CALL    copy_tokens
21: addi    s6, s6, 12                  # and the `...` after it, if any
    lbu     t2, 0(s6)
    li      t3, T_SYMBOL
    bne     t2, t3, 18b
    lbu     t2, 1(s6)
    li      t3, SY_DOTS
    bne     t2, t3, 18b
    addi    s6, s6, 12
    j       18b
22: slli    t2, a2, 3                   # ( its argument )
    li      t3, ARGS
    add     t3, t3, t2
    lw      a0, 0(t3)
    lw      a1, 4(t3)
    PUSH    a0
    PUSH    a1
    li      a0, T_SYMBOL
    li      a1, SY_LPAREN
    lw      a2, 4(sp)                   # (where it is: at the argument's
    lw      a2, 4(a2)                   #   first token)
    li      a3, 0
    CALL    token
    POP     a1
    POP     a0
    PUSH    a1
    CALL    copy_tokens
    POP     a1
    li      a0, T_SYMBOL
    li      a1, SY_RPAREN
    lw      a2, 4(s6)
    li      a3, 0
    CALL    token
    addi    s6, s6, 12
    j       18b
24: mv      a0, s6                      # any other token, as it is
    addi    a1, s6, 12
    CALL    copy_tokens
    addi    s6, s6, 12
    j       18b
25: mv      a0, s7                      # the `}`
    addi    a1, s7, 12
    CALL    copy_tokens
    li      a0, T_END                   # and the end of the copy
    li      a1, 0
    lw      a2, 4(s7)
    li      a3, 0
    CALL    token
    # read, as a block
    li      t2, STATE
    lw      t3, S_DEPTH(t2)
    addi    t3, t3, 1
    sw      t3, S_DEPTH(t2)
    mv      s1, s3
    CALL    parse_block
    li      t2, STATE
    lw      t3, S_DEPTH(t2)
    addi    t3, t3, -1
    sw      t3, S_DEPTH(t2)
    mv      s1, s5
    POP     s9
    POP     s8
    POP     s7
    POP     s6
    POP     s5
    POP     s4
    POP     s3
    POP     s2
    RET

macro_unknown:
    lla     a0, msg_macro_unknown
    lw      a1, 4(s2)
    lw      a2, 8(s2)
    mv      a3, a1
    mv      a4, a2
    lla     a5, msg_macro_scope
    j       error_at
macro_deep:
    lla     a0, msg_macro_deep
    lw      a1, 4(s2)
    lw      a2, 8(s2)
    mv      a3, a1
    mv      a4, a2
    lla     a5, msg_macro_deep_end
    j       error_at
macro_unclosed:
    lla     a0, msg_unclosed
    lw      a1, 4(s2)
    lw      a2, 8(s2)
    li      a4, 0
    li      a5, 0
    j       error_at
macro_bad_body:
    lla     a0, msg_macro_bad
    lw      a1, 4(s2)
    lw      a2, 8(s2)
    li      a4, 0
    li      a5, 0
    j       error_at
macro_args_full:
    lla     a0, msg_macro_args_full
    j       error_plain
macros_full:
    lla     a0, msg_macros_full
    j       error_plain

# The use has not as many arguments as the macro takes:
#   this macro takes [at least] N argument[s] but M argument[s] [was|were]
#   supplied
macro_count:
    mv      s7, s2                      # (the use's name: where it is)
    li      t2, STATE
    sw      zero, S_SINK(t2)
    lla     a1, msg_error
    CALL    wz
    lla     a1, msg_takes
    CALL    wz
    beqz    s9, 1f
    lla     a1, msg_at_least
    CALL    wz
    addi    s8, s8, -1
1:  mv      a1, s8
    CALL    wdec
    lla     a1, msg_argument
    CALL    wz
    li      t2, 1
    beq     s8, t2, 2f
    lla     a1, msg_s
    CALL    wz
2:  lla     a1, msg_but
    CALL    wz
    mv      a1, s4
    CALL    wdec
    lla     a1, msg_arg_was
    li      t2, 1
    beq     s4, t2, 3f
    lla     a1, msg_args_were
3:  CALL    wz
    lla     a1, msg_nl
    CALL    wz
    lw      s1, 4(s7)
    lw      s2, 8(s7)
    j       error_location

# --- the types, and the code (docs/stdlib.md, 5.7, 5.8) ----------------------
#
# A part of them, as yet: the numbers (all but u64 and i64), bool and ();
# fns, their parameters and what they give back; let and var; the
# operators but * / %; assignments; ? :; loop, break, return; blocks;
# calls; as.  What is not yet compiled is an error that says so.
#
# Each fn is gone through twice: first for its types (ty_*), which are
# found as Rust finds them (5.7), by unknowns that are unified; then for
# its code (gen_*).  What is found of a node is kept beside it, by where
# it is in the tree: its type at FTYPES, and what it names (a local's
# slot, a call's fn) at FINFO, each (node - TREE) / 4 bytes in.
#
# The program's code (5.8): the runtime's start (rt_start), which calls
# main and exits with what it gives back; each fn; and the return entry,
# which finds where a return goes by a search tree of the calls' ids.

# compile -- the program, from the tree, to the output.
compile:
    li      t2, STATE
    li      t3, T_NAME                  # the names format_args! calls
    sw      t3, S_TOK_WS(t2)
    sw      t3, S_TOK_FMT(t2)
    lla     t3, text_write_str
    sw      t3, S_TOK_WS+4(t2)
    li      t3, 9
    sw      t3, S_TOK_WS+8(t2)
    lla     t3, text_fmt
    sw      t3, S_TOK_FMT+4(t2)
    li      t3, 3
    sw      t3, S_TOK_FMT+8(t2)
    sw      zero, S_NSTRUCTS(t2)
    sw      zero, S_NPTRS(t2)
    sw      zero, S_NARRS(t2)
    sw      zero, S_NSLICES(t2)
    sw      zero, S_GENV(t2)
    sw      zero, S_CHECKING(t2)
    li      t3, ISLANDS
    sw      t3, S_NISLANDS(t2)
    li      t3, RELAYS
    sw      t3, S_NRELAYS(t2)
    sw      zero, S_SEG_ID(t2)
    li      t3, SEG_SIZE                # (or small, as ISLE says)
    li      t4, REACH
    li      t5, ISLE
    lw      t6, 0(t5)
    sw      zero, 0(t5)
    li      t5, ISLE_SMALL
    bne     t6, t5, 0f
    li      t3, SEG_SMALL
    li      t4, REACH_SMALL
0:  sw      t3, S_SEG_SIZE(t2)
    sw      t4, S_REACH(t2)
    li      t3, WORK
    sw      t3, S_WORK_HEAD(t2)
    sw      t3, S_WORK_TAIL(t2)
    li      t3, INSTS
    sw      t3, S_NINSTS(t2)
    li      t3, GCALLS
    sw      t3, S_GCALLS(t2)
    li      t3, FIXUPS
    sw      t3, S_FIXUPS(t2)
    li      t3, 1                       # (id 0 is the start's call of main)
    sw      t3, S_CALLS(t2)
    # main
    lla     a1, text_main
    li      a2, 4
    CALL    find_fn
    bnez    a0, 1f
    lla     a0, msg_no_main
    j       error_plain
1:  mv      s2, a0
    # the start, with the call of main
    li      t2, CTX
    lw      s3, OUT(t2)                 # where it begins
    li      t2, STATE
    sw      s3, S_SEG(t2)
    lla     a1, rt_start
    li      a2, RT_WORDS
    CALL    emit_tpl
    li      t2, STATE
    sw      s3, S_RT(t2)
    addi    a0, s3, RT_RET
    li      a1, 0
    CALL    add_fixup
    addi    a0, s3, RT_CALL
    mv      a1, s2
    CALL    add_fixup
    li      t2, SITES
    addi    t3, s3, RT_BACK
    sw      t3, 0(t2)
    # each constant of the program: its type (each is checked, used or not)
    li      t2, STATE
    lw      t2, S_ROOT(t2)
    lw      s4, 8(t2)
21: beqz    s4, 23f
    lbu     t2, 0(s4)
    li      t3, N_LET
    bne     t2, t3, 22f
    li      t2, STATE
    sw      zero, S_TVARS(t2)
    li      t3, SCOPES
    sw      t3, S_SCOPES(t2)
    li      t3, LOOPS
    sw      t3, S_LOOPS(t2)
    mv      a0, s4
    CALL    ty_const
22: lw      s4, 12(s4)
    j       21b
23: # what is to be compiled, as it is found: main first, and each fn,
    #   and each instance (of a generic fn, for its types), that a call
    #   in what is compiled is to (add_fixup)
24: li      t2, STATE
    lw      t3, S_WORK_HEAD(t2)
    lw      t4, S_WORK_TAIL(t2)
    bgeu    t3, t4, 28f
    lw      s4, 0(t3)
    addi    t3, t3, 4
    sw      t3, S_WORK_HEAD(t2)
    li      t3, INSTS
    bltu    s4, t3, 25f
    li      t3, INSTS_END
    bgeu    s4, t3, 25f
    lw      t3, 4(s4)                   # an instance: Self, and its
    sw      t3, S_SELF(t2)              #   generics, its own
    addi    t3, s4, 8
    sw      t3, S_GENV(t2)
    lw      a0, 0(s4)
    CALL    ty_fn
    lw      a0, 0(s4)
    CALL    gen_fn
    lw      a0, 0(s4)
    CALL    info_of
    lw      t2, 0(a0)
    sw      t2, 48(s4)
    j       29f
25: sw      zero, S_GENV(t2)            # a fn: Self, its impl's type
    sw      zero, S_SELF(t2)
    mv      a0, s4
    CALL    fn_impl
    beqz    a0, 26f
    CALL    impl_type
    li      t2, STATE
    sw      a0, S_SELF(t2)
26: mv      a0, s4
    CALL    compile_fn
29: li      t2, CTX                     # the segment long enough: its
    lw      t3, OUT(t2)                 #   island
    li      t2, STATE
    lw      t4, S_SEG(t2)
    sub     t3, t3, t4
    lw      t4, S_SEG_SIZE(t2)
    bltu    t3, t4, 24b
    li      a0, 0
    CALL    emit_island
    j       24b
28: # each fn not reached, and each of each impl that is not generic: gone
    #   through all the same, for its errors (as rustc finds them); what
    #   is written of it let go
    li      t2, STATE
    li      t3, 1
    sw      t3, S_CHECKING(t2)
    sw      zero, S_GENV(t2)
    lw      t3, S_FIXUPS(t2)
    PUSH    t3
    lw      t3, S_CALLS(t2)
    PUSH    t3
    li      t2, CTX
    lw      t3, OUT(t2)
    PUSH    t3
    li      t2, STATE
    lw      t2, S_ROOT(t2)
    lw      s4, 8(t2)
2:  beqz    s4, 4f
    li      t2, STATE
    sw      zero, S_SELF(t2)
    lbu     t2, 0(s4)
    li      t3, N_IMPL
    beq     t2, t3, 25f
    li      t3, N_FN
    bne     t2, t3, 3f
    mv      a0, s4
    CALL    check_fn
3:  lw      s4, 12(s4)
    j       2b
25: lw      t2, 8(s4)                   # an impl, not generic: Self its type
    lbu     t3, 0(t2)
    li      t4, N_GENERICS
    beq     t3, t4, 3b
    mv      a0, s4
    CALL    impl_type
    li      t2, STATE
    sw      a0, S_SELF(t2)
    lw      s5, 8(s4)
26: beqz    s5, 3b
    lbu     t2, 0(s5)
    li      t3, N_FN
    bne     t2, t3, 27f
    mv      a0, s5
    CALL    check_fn
27: lw      s5, 12(s5)
    j       26b
4:  POP     t3
    li      t2, CTX
    sw      t3, OUT(t2)
    li      t2, STATE
    POP     t3
    sw      t3, S_CALLS(t2)
    POP     t3
    sw      t3, S_FIXUPS(t2)
    sw      zero, S_CHECKING(t2)
42: # the last island: its return entry; then each j to where it is to
    #   go, or to a relay that is on the way
    li      a0, 1
    CALL    emit_island
    li      s4, FIXUPS
5:  li      t2, STATE
    lw      t3, S_FIXUPS(t2)
    bgeu    s4, t3, 6f
    lw      a0, 0(s4)
    lw      a1, 4(s4)
    CALL    jump_to
    addi    s4, s4, 8
    j       5b
6:  li      s4, RELAYS                  # each relay: likewise
7:  li      t2, STATE
    lw      t3, S_NRELAYS(t2)
    bgeu    s4, t3, 8f
    lw      a0, 4(s4)
    lw      a1, 0(s4)
    CALL    jump_to
    addi    s4, s4, 8
    j       7b
8:  li      s4, ISLANDS                 # each island's j to the island
9:  li      t2, STATE                   #   before's check, and the next's
    lw      t3, S_NISLANDS(t2)
    bgeu    s4, t3, 10f
    lw      a0, IS_PREV(s4)
    beqz    a0, 91f
    lw      a1, IS_CHECK - 40(s4)
    CALL    patch_j
91: lw      a0, IS_NEXT(s4)
    beqz    a0, 92f
    lw      a1, IS_CHECK + 40(s4)
    CALL    patch_j
92: addi    s4, s4, 40
    j       9b
10: RET

# emit_island -- the island that ends the segment being written (a0 1 if
# it is the last): docs/stdlib.md 3.2.
#     j over                        (if it is not the last)
#   entry: lw t0, 0(s11); addi s11, s11, 4
#   check: li t1, first; bge t0, t1, +8; j <the island before's check>
#          li t1, last; bge t1, t0, +8; j <the next's check>
#          the search tree of first to last (the segment's calls' ids)
#          a relay (j) to each fn and instance known, and to each of the
#          runtime's functions        (if there is more than one island)
#   over:
# An id below the segment's is of an earlier one's call, and above it of a
# later one's: each island passes it on, until it comes to its own.
#   s2 = the island's entry in ISLANDS   s3 = 1 if it is the last
#   s4 = the first id, s5 the last   s6 = the j over
emit_island:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    PUSH    s5
    PUSH    s6
    mv      s3, a0
    li      t2, STATE
    lw      s2, S_NISLANDS(t2)
    addi    t3, s2, 40
    li      t4, ISLANDS_END
    bgtu    t3, t4, fixups_full
    sw      t3, S_NISLANDS(t2)
    lw      s4, S_SEG_ID(t2)
    lw      s5, S_CALLS(t2)
    addi    s5, s5, -1
    li      t2, CTX
    lw      t3, OUT(t2)
    sw      t3, IS_START(s2)
    sw      zero, IS_PREV(s2)
    sw      zero, IS_NEXT(s2)
    li      s6, 0
    bnez    s3, 1f
    mv      s6, t3                      # j over
    li      a0, 0x6F
    CALL    emit_word
1:  li      t2, CTX
    lw      t3, OUT(t2)
    sw      t3, IS_ENTRY(s2)
    lla     a1, tpl_ret_entry
    li      a2, 2
    CALL    emit_tpl
    li      t2, CTX
    lw      t3, OUT(t2)
    sw      t3, IS_CHECK(s2)
    li      t2, ISLANDS                 # the first: nothing before it
    beq     s2, t2, 2f
    mv      a0, s4
    li      a1, 6                       # t1
    CALL    emit_li
    lla     a1, tpl_bge_t0t1_8
    li      a2, 1
    CALL    emit_tpl
    li      t2, CTX
    lw      t3, OUT(t2)
    sw      t3, IS_PREV(s2)
    li      a0, 0x6F
    CALL    emit_word
2:  bnez    s3, 3f                      # the last: nothing after it
    mv      a0, s5
    li      a1, 6
    CALL    emit_li
    lla     a1, tpl_bge_t1t0_8
    li      a2, 1
    CALL    emit_tpl
    li      t2, CTX
    lw      t3, OUT(t2)
    sw      t3, IS_NEXT(s2)
    li      a0, 0x6F
    CALL    emit_word
3:  mv      a0, s4
    mv      a1, s5
    CALL    gen_bst
    beqz    s3, 4f                      # relays: not for one island alone
    li      t2, ISLANDS
    beq     s2, t2, 6f
4:  li      t2, STATE                   # the runtime's functions
    lw      s4, S_RT(t2)
    addi    a0, s4, RT_DIVU
    CALL    emit_relay
    addi    a0, s4, RT_REMU
    CALL    emit_relay
    addi    a0, s4, RT_DIV
    CALL    emit_relay
    addi    a0, s4, RT_REM
    CALL    emit_relay
    addi    a0, s4, RT_INDEX
    CALL    emit_relay
    addi    a0, s4, RT_OP64
    CALL    emit_relay
    addi    a0, s4, RT_SLICE
    CALL    emit_relay
    addi    a0, s4, RT_MUL
    CALL    emit_relay
    li      s4, WORK                    # each fn and instance known
5:  li      t2, STATE
    lw      t3, S_WORK_TAIL(t2)
    bgeu    s4, t3, 6f
    lw      a0, 0(s4)
    CALL    emit_relay
    addi    s4, s4, 4
    j       5b
6:  beqz    s6, 7f                      # over
    li      t2, CTX
    lw      a1, OUT(t2)
    mv      a0, s6
    CALL    patch_j
7:  li      t2, CTX                     # the next segment
    lw      t3, OUT(t2)
    li      t2, STATE
    sw      t3, S_SEG(t2)
    lw      t3, S_CALLS(t2)
    sw      t3, S_SEG_ID(t2)
    POP     s6
    POP     s5
    POP     s4
    POP     s3
    POP     s2
    RET

# emit_relay -- a relay, a j to what a0 is (as a fixup's is), written; and
# noted in RELAYS.
emit_relay:
    li      t2, STATE
    lw      t3, S_NRELAYS(t2)
    addi    t4, t3, 8
    li      t5, RELAYS_END
    bgtu    t4, t5, fixups_full
    sw      t4, S_NRELAYS(t2)
    sw      a0, 0(t3)
    li      t2, CTX
    lw      t4, OUT(t2)
    sw      t4, 4(t3)
    li      a0, 0x6F
    j       emit_word

# target_of -- a0 = where what a0 is (a fixup's) is, for a j at a1: the
# return entry of a1's island, if a0 is 0; an instance's code; a fn's
# code; or, a place in the output (the runtime's functions), a0.
target_of:
    bnez    a0, 2f
    li      t2, ISLANDS                 # the first island after a1
1:  lw      t3, IS_START(t2)
    bgtu    t3, a1, 11f
    addi    t2, t2, 40
    j       1b
11: lw      a0, IS_ENTRY(t2)
    RET
2:  li      t3, INSTS
    bltu    a0, t3, 3f
    li      t3, INSTS_END
    bgeu    a0, t3, 3f
    lw      a0, 48(a0)
    RET
3:  li      t3, TREE
    bltu    a0, t3, 9f
    li      t3, TREE_END
    bgeu    a0, t3, 9f
    li      t3, TREE
    sub     a0, a0, t3
    srli    a0, a0, 2
    li      t3, FINFO
    add     a0, a0, t3
    lw      a0, 0(a0)
9:  RET

# jump_to -- the j at a0 made to go to what a1 is (a fixup's): there, if
# it is in reach; else to the relay of it that is in reach, and nearest
# to it (a relay nearer to it than a0 is): or the error, if there is none.
#   s2 = the j   s3 = what it is to   s4 = where that is   s5 = the best
#   s6 = how far the best is from s4
jump_to:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    PUSH    s5
    PUSH    s6
    mv      s2, a0
    mv      s3, a1
    mv      a0, a1
    mv      a1, s2
    CALL    target_of
    mv      s4, a0
    sub     t2, s4, s2                  # in reach?
    srai    t3, t2, 31
    xor     t2, t2, t3
    sub     t2, t2, t3
    li      t3, STATE
    lw      t3, S_REACH(t3)
    bltu    t2, t3, 8f
    mv      s6, t2                      # (no nearer than a0 itself)
    li      s5, 0
    li      t5, RELAYS
1:  li      t2, STATE
    lw      t3, S_NRELAYS(t2)
    bgeu    t5, t3, 3f
    lw      t2, 0(t5)
    bne     t2, s3, 2f
    lw      t4, 4(t5)
    sub     t2, t4, s2                  # in reach of the j?
    srai    t3, t2, 31
    xor     t2, t2, t3
    sub     t2, t2, t3
    li      t3, STATE
    lw      t3, S_REACH(t3)
    bgeu    t2, t3, 2f
    sub     t2, t4, s4                  # nearer to where it goes?
    srai    t3, t2, 31
    xor     t2, t2, t3
    sub     t2, t2, t3
    bgeu    t2, s6, 2f
    mv      s6, t2
    mv      s5, t4
2:  addi    t5, t5, 8
    j       1b
3:  beqz    s5, 9f
    mv      s4, s5
8:  mv      a0, s2
    mv      a1, s4
    CALL    patch_j
    POP     s6
    POP     s5
    POP     s4
    POP     s3
    POP     s2
    RET
9:  lla     a0, msg_too_far
    j       error_plain

# check_fn -- compile_fn of the fn a0, if it has not been compiled (it
# is not reached): for its errors (compile's).
check_fn:
    PUSH    a0
    CALL    faux_of
    lw      t2, 0(a0)
    POP     a0
    bnez    t2, 1f
    j       compile_fn
1:  RET

# compile_fn -- the fn a0, its types and its code: if it is not generic,
# and has a body.
compile_fn:
    PUSH    s2
    mv      s2, a0
    lw      t2, 8(s2)
    lbu     t2, 0(t2)
    li      t3, N_GENERICS
    beq     t2, t3, 1f
    lhu     t2, 2(s2)
    andi    t2, t2, 2
    beqz    t2, 1f
    mv      a0, s2
    CALL    ty_fn
    mv      a0, s2
    CALL    gen_fn
1:  POP     s2
    RET

# impl_type -- a0 = the type that the impl a0 is of (its Self).
impl_type:
    lbu     t3, 1(a0)                   # of a trait: the type after it
    lw      a0, 8(a0)
    lbu     t2, 0(a0)
    li      t4, N_GENERICS
    bne     t2, t4, 1f
    lw      a0, 12(a0)
1:  beqz    t3, 2f
    lw      a0, 12(a0)
2:  li      a1, 0                       # (of no Self, and no generics)
    li      a2, 0
    j       resolve_in

# find_method -- the fn named by the token a1 in an impl of the type a0
# (an impl that matches it: match_impl): a0 = it, or 0.
#   s2 = each impl   s3 = the type   s4 = the name
find_method:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    PUSH    s5
    mv      s3, a0
    mv      s4, a1
    li      t2, STATE
    lw      t2, S_ROOT(t2)
    lw      s2, 8(t2)
1:  beqz    s2, 8f
    lbu     t2, 0(s2)
    li      t3, N_IMPL
    bne     t2, t3, 4f
    mv      a0, s2                      # of the type (its generics as the
    mv      a1, s3                      #   type has them), and their traits
    li      a2, STATE + S_MENV
    CALL    match_impl
    beqz    a0, 4f
    mv      a0, s2
    li      a1, STATE + S_MENV
    CALL    impl_bounds_ok
    beqz    a0, 4f
    li      t2, STATE                   # of the trait S_MTRAIT, if it says
    lw      t2, S_MTRAIT(t2)            #   one (its name, and its length
    beqz    t2, 11f                     #   at +15)
    lbu     t3, 1(s2)
    beqz    t3, 4f
    mv      a0, s2
    CALL    impl_trait
    lw      a0, 4(a0)
    li      t2, STATE
    lw      a1, S_MTRAIT(t2)
    lbu     a2, 15(a1)
    CALL    text_is
    beqz    a0, 4f
11: lw      s5, 8(s2)                   # its fns
2:  beqz    s5, 4f
    lbu     t2, 0(s5)
    li      t3, N_FN
    bne     t2, t3, 3f
    lw      a0, 4(s5)
    mv      a1, s4
    CALL    same_text
    bnez    a0, 9f
3:  lw      s5, 12(s5)
    j       2b
4:  lw      s2, 12(s2)
    j       1b
8:  li      s5, 0
9:  mv      a0, s5
    POP     s5
    POP     s4
    POP     s3
    POP     s2
    RET

# resolve_in, fn_ret_in -- resolve_type of the node a0, fn_ret of the fn
# a0, Self being the type a1, and the generics a2 (as they are in the fn,
# not the caller: a call's +8, or 0).
resolve_in:
    lla     t3, resolve_type
    j       1f
fn_ret_in:
    lla     t3, fn_ret
1:  PUSH    s2
    PUSH    s3
    li      t2, STATE
    lw      s2, S_SELF(t2)
    lw      s3, S_GENV(t2)
    sw      a1, S_SELF(t2)
    sw      a2, S_GENV(t2)
    lla     t4, resolve_type
    bne     t3, t4, 2f
    CALL    resolve_type
    j       3f
2:  CALL    fn_ret
3:  li      t2, STATE
    sw      s2, S_SELF(t2)
    sw      s3, S_GENV(t2)
    POP     s3
    POP     s2
    RET

# const_gen -- a0 = 1 more than the value of the constant generic (const
# N: u32) that the token a0 names, of the generics in scope (its type
# [(); N], found); a1 = its N_GPARAM.  Or 0, if it names none, or if its
# value is not yet known.
const_gen:
    PUSH    s2
    PUSH    s3
    mv      s3, a0
    li      t2, STATE
    lw      s2, S_GENV(t2)
    li      a0, 0
    beqz    s2, 9f
    mv      a0, s2                      # the fn's own, then its impl's
    mv      a1, s3
    CALL    list_const
    bnez    a0, 9f
    addi    a0, s2, 20
    mv      a1, s3
    CALL    list_const
9:  POP     s3
    POP     s2
    RET

# list_const -- const_gen, of the list a0 (an N_GENERICS, and the type of
# each), and the token a1.
list_const:
    PUSH    s2
    PUSH    s3
    mv      s2, a0
    lw      a0, 0(s2)
    beqz    a0, 8f
    CALL    gparam_index
    bltz    a0, 8f
    lw      t2, 0(s2)                   # its N_GPARAM: a constant?
    lw      s3, 8(t2)
    mv      t3, a0
1:  beqz    t3, 2f
    lw      s3, 12(s3)
    addi    t3, t3, -1
    j       1b
2:  lbu     t2, 1(s3)
    beqz    t2, 8f
    slli    a0, a0, 2
    add     a0, a0, s2
    lw      a0, 4(a0)
    beqz    a0, 8f
    CALL    find
    PUSH    a0
    CALL    is_array
    POP     t2
    beqz    a0, 8f
    mv      a0, t2
    CALL    arr_entry
    lw      a0, 4(a0)
    addi    a0, a0, 1
    mv      a1, s3
    j       9f
8:  li      a0, 0
9:  POP     s3
    POP     s2
    RET

# genv_find -- a0 = the type that the name (the token a0) is, of the
# generics in scope; or 0.
genv_find:
    PUSH    s2
    PUSH    s3
    mv      s3, a0
    li      t2, STATE
    lw      s2, S_GENV(t2)
    li      a0, 0
    beqz    s2, 9f
    mv      a0, s2                      # the fn's own, then its impl's
    mv      a1, s3
    CALL    gen_list_find
    bnez    a0, 9f
    addi    a0, s2, 20
    mv      a1, s3
    CALL    gen_list_find
9:  POP     s3
    POP     s2
    RET

# gen_list_find -- a0 = the type of the generic named by the token a1, of
# the list a0 (its N_GENERICS, and the type of each); or 0.
gen_list_find:
    PUSH    s2
    mv      s2, a0
    lw      a0, 0(s2)
    beqz    a0, 9f
    CALL    gparam_index
    bltz    a0, 8f
    slli    a0, a0, 2
    add     a0, a0, s2
    lw      a0, 4(a0)
    j       9f
8:  li      a0, 0
9:  POP     s2
    RET

# gparam_index -- a0 = which of the generics a0 (an N_GENERICS) the token
# a1 names (0 the first), or -1.
gparam_index:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    lw      s2, 8(a0)
    mv      s3, a1
    li      s4, 0
1:  beqz    s2, 8f
    lw      a0, 4(s2)
    mv      a1, s3
    CALL    same_text
    bnez    a0, 2f
    lw      s2, 12(s2)
    addi    s4, s4, 1
    j       1b
2:  mv      a0, s4
    j       9f
8:  li      a0, -1
9:  POP     s4
    POP     s3
    POP     s2
    RET

# fn_impl -- a0 = the impl that the fn a0 is of, or 0.
fn_impl:
    li      t2, STATE
    lw      t2, S_ROOT(t2)
    lw      t2, 8(t2)
1:  beqz    t2, 8f
    lbu     t3, 0(t2)
    li      t4, N_IMPL
    bne     t3, t4, 3f
    lw      t3, 8(t2)
2:  beqz    t3, 3f
    beq     t3, a0, 9f
    lw      t3, 12(t3)
    j       2b
3:  lw      t2, 12(t2)
    j       1b
8:  li      t2, 0
9:  mv      a0, t2
    RET

# impl_pattern -- a0 = the type node that the impl a0 is of (after its
# generics, and its trait).
impl_pattern:
    lbu     t3, 1(a0)
    lw      a0, 8(a0)
    lbu     t2, 0(a0)
    li      t4, N_GENERICS
    bne     t2, t4, 1f
    lw      a0, 12(a0)
1:  beqz    t3, 2f
    lw      a0, 12(a0)
2:  RET

# impl_trait -- a0 = the trait (a type node: its name) that the impl a0 is
# of (after its generics).
impl_trait:
    lw      a0, 8(a0)
    lbu     t2, 0(a0)
    li      t4, N_GENERICS
    bne     t2, t4, 1f
    lw      a0, 12(a0)
1:  RET

# match_impl -- a0 = 1 if the impl a0 is of the type a1: its generics (an
# N_GENERICS, or 0, and the type of each) put at a2 (20 bytes), as the
# type has them.  Else 0.
match_impl:
    PUSH    s2
    PUSH    s3
    mv      s2, a2
    mv      s3, a1
    sw      zero, 4(s2)
    sw      zero, 8(s2)
    sw      zero, 12(s2)
    sw      zero, 16(s2)
    PUSH    a0
    CALL    generics_of
    sw      a0, 0(s2)
    POP     a0
    CALL    impl_pattern
    mv      a1, s3
    mv      a2, s2
    CALL    match_type
    POP     s3
    POP     s2
    RET

# match_type -- a0 = 1 if the type node a0, whose generics are as at a2
# (match_impl's), is the type a1: each generic it names, not yet known,
# taken to be what it is there.  Else 0.
#   s2 = the node   s3 = the type   s4 = the generics   s5 = as each says
match_type:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    PUSH    s5
    mv      s2, a0
    mv      s4, a2
    mv      a0, a1
    CALL    find
    mv      s3, a0
    lbu     t2, 0(s2)
    li      t3, N_TNAME
    bne     t2, t3, 20f
    lw      t2, 8(s2)
    bnez    t2, 10f
    lw      a0, 0(s4)                   # T, one of the impl's generics
    beqz    a0, 30f
    lw      a1, 4(s2)
    CALL    gparam_index
    bltz    a0, 30f
    slli    t2, a0, 2
    add     a0, s4, t2
    addi    a0, a0, 4
    mv      a1, s3
    mv      a2, s2
    CALL    bind_slot
    j       99f
10: lw      a0, 4(s2)                   # Name<..>: a structure of that
    CALL    find_struct                 #   name, each of its types as
    beqz    a0, 98f                     #   each of these is
    mv      s5, a0
    mv      a0, s3
    CALL    is_struct
    beqz    a0, 98f
    mv      a0, s3
    CALL    struct_entry
    lw      t2, 0(a0)
    bne     t2, s5, 98f
    addi    s5, a0, 20
    lw      s2, 8(s2)
12: beqz    s2, 97f
    mv      a0, s2
    lw      a1, 0(s5)
    mv      a2, s4
    CALL    match_type
    beqz    a0, 98f
    lw      s2, 12(s2)
    addi    s5, s5, 4
    j       12b
20: li      t3, N_TARRAY                # [T; N]: an array of N, of what T
    bne     t2, t3, 23f                 #   is
    mv      a0, s3
    CALL    is_array
    beqz    a0, 98f
    lw      a0, 8(s2)                   # N a constant generic: taken to
    lw      a0, 12(a0)                  #   be its length ([(); N])
    lw      a1, 0(s4)
    CALL    const_param
    bltz    a0, 25f
    slli    t2, a0, 2
    add     s5, s4, t2
    addi    s5, s5, 4
    mv      a0, s3
    CALL    arr_entry
    lw      a1, 4(a0)
    li      a0, TY_UNIT
    CALL    intern_arr
    mv      a1, a0
    mv      a0, s5
    mv      a2, s2
    CALL    bind_slot
    beqz    a0, 98f
    j       26f
25: lw      a0, 8(s2)
    lw      a0, 12(a0)
    CALL    literal_count
    mv      s5, a0
    mv      a0, s3
    CALL    arr_entry
    lw      t2, 4(a0)
    bne     t2, s5, 98f
26: mv      a0, s3
    CALL    arr_entry
    lw      a1, 0(a0)
    lw      a0, 8(s2)
    mv      a2, s4
    CALL    match_type
    j       99f
23: li      t3, N_TREF                  # &T, &mut T, *const T, *mut T:
    li      t4, 0                       #   a pointer of that kind, to what
    beq     t2, t3, 21f                 #   T is
    li      t3, N_TPTR
    li      t4, 2
    bne     t2, t3, 30f
21: lw      t5, 8(s2)                   # (&str: as it is)
    lbu     t6, 0(t5)
    li      t3, N_TSLICE                # &[T], &mut [T]: a slice of that
    bne     t6, t3, 24f                 #   kind, of what T is
    bnez    t4, 24f
    lbu     s5, 1(s2)
    mv      a0, s3
    CALL    is_slice
    beqz    a0, 98f
    mv      a0, s3
    CALL    slice_entry
    lw      t2, 4(a0)
    bne     t2, s5, 98f
    lw      a1, 0(a0)
    lw      a0, 8(s2)
    lw      a0, 8(a0)
    mv      a2, s4
    CALL    match_type
    j       99f
24: li      t3, N_TSLICE
    beq     t6, t3, 30f
    li      t3, N_TNAME
    bne     t6, t3, 22f
    lw      t6, 8(t5)
    bnez    t6, 22f
    PUSH    t4
    lw      a0, 4(t5)
    lla     a1, text_str_type + 1
    li      a2, 3
    CALL    text_is
    POP     t4
    bnez    a0, 30f
22: lbu     t3, 1(s2)
    add     s5, t4, t3                  # which
    mv      a0, s3
    CALL    is_ptr
    beqz    a0, 98f
    mv      a0, s3
    CALL    ptr_entry
    lw      t2, 0(a0)
    bne     t2, s5, 98f
    lw      a1, 4(a0)
    lw      a0, 8(s2)
    mv      a2, s4
    CALL    match_type
    j       99f
30: mv      a0, s2                      # else: as it is
    li      a1, 0
    li      a2, 0
    CALL    resolve_in
    CALL    find
    sub     a0, a0, s3
    seqz    a0, a0
    j       99f
97: li      a0, 1
    j       99f
98: li      a0, 0
99: POP     s5
    POP     s4
    POP     s3
    POP     s2
    RET

# bind_slot -- a0 = 1 if the generic's slot a0 (of match_impl's) may be
# the type a1 (found): it is taken to be, if it is 0, or a type not yet
# known (unified, an error at the node a2); or it is already.  Else 0.
bind_slot:
    lw      t2, 0(a0)
    bnez    t2, 1f
    sw      a1, 0(a0)
    li      a0, 1
    RET
1:  PUSH    a1
    PUSH    a2
    mv      a0, t2
    CALL    find
    POP     a2
    POP     a1
    li      t2, TV_BASE
    bltu    a0, t2, 2f
    CALL    unify
    li      a0, 1
    RET
2:  sub     a0, a0, a1
    seqz    a0, a0
    RET

# field_const -- of a structure literal of the type a0: a0 = 1 if its
# field named by the token a1 is of [T; N] (or &, &mut of one), N a
# constant generic of the structure: its value a2's type found (ty_expr),
# and N, T taken from it (match_type).  Else 0.
#   s2 = the entry   s3 = the field   s4 = the value
field_const:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    mv      s3, a1
    mv      s4, a2
    CALL    struct_entry
    mv      s2, a0
    lw      t2, 16(s2)
    beqz    t2, 8f
    lw      t2, 0(s2)                   # the field, of that name
    lw      t2, 8(t2)
1:  beqz    t2, 8f
    lbu     t3, 0(t2)
    li      t4, N_FIELD
    bne     t3, t4, 2f
    PUSH    t2
    lw      a0, 4(t2)
    mv      a1, s3
    CALL    same_text
    POP     t2
    bnez    a0, 3f
2:  lw      t2, 12(t2)
    j       1b
3:  lw      s3, 8(t2)                   # its type
    mv      a0, s3
    lw      a1, 16(s2)
    CALL    const_arr
    beqz    a0, 9f
    mv      a0, s4
    li      a1, 0
    CALL    ty_expr
    mv      a1, a0
    mv      a0, s3
    addi    a2, s2, 16
    CALL    match_type
    li      a0, 1
    j       9f
8:  li      a0, 0
9:  POP     s4
    POP     s3
    POP     s2
    RET

# const_arr -- a0 = 1 if the type node a0 is [T; N] (or &, &mut of one),
# N a constant generic of the generics a1 (an N_GENERICS, or 0).
const_arr:
    lbu     t2, 0(a0)
    li      t3, N_TREF
    bne     t2, t3, 1f
    lw      a0, 8(a0)
    lbu     t2, 0(a0)
1:  li      t3, N_TARRAY
    bne     t2, t3, 8f
    lw      a0, 8(a0)
    lw      a0, 12(a0)
    PUSH    a0
    CALL    const_param
    POP     t2
    slti    a0, a0, 0
    xori    a0, a0, 1
    RET
8:  li      a0, 0
    RET

# const_param -- a0 = which of the generics a1 (an N_GENERICS, or 0) the
# count node a0 names, if it is a path of one name, and that a constant
# generic (const N: u32); or -1.
const_param:
    PUSH    s2
    PUSH    s3
    mv      s3, a1
    beqz    s3, 8f
    lbu     t2, 0(a0)
    li      t3, N_PATH
    bne     t2, t3, 8f
    lw      t2, 8(a0)
    lw      t3, 12(t2)
    bnez    t3, 8f
    mv      a0, s3
    lw      a1, 4(t2)
    CALL    gparam_index
    bltz    a0, 9f
    mv      s2, a0
    lw      t2, 8(s3)
    mv      t3, a0
1:  beqz    t3, 2f
    lw      t2, 12(t2)
    addi    t3, t3, -1
    j       1b
2:  lbu     t2, 1(t2)
    mv      a0, s2
    bnez    t2, 9f
8:  li      a0, -1
9:  POP     s3
    POP     s2
    RET

# impl_bounds_ok -- a0 = 1 if each of the generics of the impl a0, as they
# are at a1 (match_impl's), has the traits its bounds name (those not yet
# known: taken to).  Else 0.
#   s2 = each N_GPARAM   s3 = each bound   s4 = each type (a copy, on the
#   stack, as has_impl's own matching may change a1's)
impl_bounds_ok:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    addi    sp, sp, -20
    lw      t2, 0(a1)
    sw      t2, 0(sp)
    lw      t2, 4(a1)
    sw      t2, 4(sp)
    lw      t2, 8(a1)
    sw      t2, 8(sp)
    lw      t2, 12(a1)
    sw      t2, 12(sp)
    lw      t2, 16(a1)
    sw      t2, 16(sp)
    lw      t2, 0(sp)
    li      a0, 1
    beqz    t2, 9f
    lw      s2, 8(t2)
    addi    s4, sp, 4
1:  li      a0, 1
    beqz    s2, 9f
    lw      a0, 0(s4)
    beqz    a0, 4f
    CALL    find
    li      t2, TV_BASE
    bgeu    a0, t2, 4f
    lbu     t2, 1(s2)                   # (a constant's child is its type)
    bnez    t2, 4f
    lw      s3, 8(s2)
2:  beqz    s3, 4f
    lw      a0, 0(s4)
    lw      a1, 4(s3)
    CALL    has_impl
    beqz    a0, 9f
    lw      s3, 12(s3)
    j       2b
4:  lw      s2, 12(s2)
    addi    s4, s4, 4
    j       1b
9:  addi    sp, sp, 20
    POP     s4
    POP     s3
    POP     s2
    RET

# call_env -- a0 = the generics of the call a0 as its fn has them (its
# entry in GCALLS, +8), or 0 if its fn is not generic.
call_env:
    CALL    info_of
    lw      a0, 0(a0)
    li      t2, GCALLS
    bltu    a0, t2, 1f
    li      t2, GCALLS_END
    bgeu    a0, t2, 1f
    addi    a0, a0, 8
    RET
1:  li      a0, 0
    RET

# needs_inst -- a0 = 1 if the fn a0 is compiled for each use: if it is
# generic, or a trait's (a body that a type takes, 3.5).
needs_inst:
    PUSH    s2
    mv      s2, a0
    lw      t2, 8(s2)
    li      a0, 1
    lbu     t2, 0(t2)
    li      t3, N_GENERICS
    beq     t2, t3, 9f
    mv      a0, s2                      # a generic impl's?
    CALL    fn_impl
    beqz    a0, 94f
    CALL    generics_of
    snez    a0, a0
    j       9f
94: li      t2, STATE                   # a trait's?
    lw      t2, S_ROOT(t2)
    lw      t2, 8(t2)
1:  li      a0, 0
    beqz    t2, 9f
    lbu     t3, 0(t2)
    li      t4, N_TRAIT
    bne     t3, t4, 3f
    lw      t3, 8(t2)
2:  beqz    t3, 3f
    li      a0, 1
    beq     t3, s2, 9f
    lw      t3, 12(t3)
    j       2b
3:  lw      t2, 12(t2)
    j       1b
9:  POP     s2
    RET

# new_gcall -- a0 = an entry in GCALLS for a call of the fn a0, Self being
# a1: a type not yet known for each of its generics, and each the type
# given after `::<`, if a2 (the path called) gives them.
#   s2 = the entry   s3 = each type   s4 = each   s5 = the path
new_gcall:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    PUSH    s5
    li      t2, STATE
    lw      s2, S_GCALLS(t2)
    addi    t3, s2, 64
    li      t4, GCALLS_END
    bgtu    t3, t4, tvars_full
    sw      t3, S_GCALLS(t2)
    li      t2, 0
90: add     t3, s2, t2
    sw      zero, 0(t3)
    addi    t2, t2, 4
    li      t3, 64
    bltu    t2, t3, 90b
    sw      a0, 0(s2)
    sw      a1, 4(s2)
    mv      s5, a2
    PUSH    a0                          # the generics of its impl, if it is
    CALL    fn_impl                     #   generic: as the impl matches Self
    beqz    a0, 91f
    mv      t2, a0
    PUSH    t2
    CALL    generics_of
    POP     t2
    beqz    a0, 91f
    mv      a0, t2
    lw      a1, 4(s2)
    addi    a2, s2, 28
    CALL    match_impl
91: POP     a0
    lw      t2, 8(a0)
    lbu     t3, 0(t2)
    li      t4, N_GENERICS
    beq     t3, t4, 1f
    li      t2, 0
1:  sw      t2, 8(s2)
    beqz    t2, 8f
    lw      s4, 8(t2)
    addi    s3, s2, 12
2:  beqz    s4, 3f
    addi    t2, s2, 28                  # more than 4: not yet
    bltu    s3, t2, 21f
    mv      a0, s4
    j       not_yet
21: li      a0, 0
    CALL    new_var
    sw      a0, 0(s3)
    addi    s3, s3, 4
    lw      t2, 52(s2)
    addi    t2, t2, 1
    sw      t2, 52(s2)
    lw      s4, 12(s4)
    j       2b
3:  beqz    s5, 8f                      # f::<T>: as given
    lbu     t2, 0(s5)
    li      t3, N_PATH
    bne     t2, t3, 8f
    lw      t2, 8(s5)
4:  lw      t3, 12(t2)
    beqz    t3, 5f
    mv      t2, t3
    j       4b
5:  lw      s4, 8(t2)
    addi    s3, s2, 12
6:  beqz    s4, 8f
    lw      t2, 52(s2)
    slli    t2, t2, 2
    addi    t2, t2, 12
    add     t2, t2, s2
    bltu    s3, t2, 61f
    j       too_many_generics
61: mv      a0, s4
    CALL    resolve_type
    mv      a1, a0
    lw      a0, 0(s3)
    mv      a2, s4
    CALL    unify
    addi    s3, s3, 4
    lw      s4, 12(s4)
    j       6b
8:  mv      a0, s2
    POP     s5
    POP     s4
    POP     s3
    POP     s2
    RET

# make_instance -- a0 = the instance (its entry in INSTS) that the entry
# in GCALLS a0 is to be, its types found; of the call a1 (where an error
# is said).  Each type is to be known, and to have its traits (3.5).
#   s2 = the call's entry   s3 = each type   s4 = each N_GPARAM
#   s5 = the call
make_instance:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    PUSH    s5
    mv      s2, a0
    mv      s5, a1
    lw      a0, 4(s2)                   # Self
    beqz    a0, 1f
    CALL    final_type
    sw      a0, 4(s2)
    lw      t2, 28(s2)                  # its impl's generics: as the impl
    beqz    t2, 1f                      #   matches Self, now found; and
    lw      a0, 0(s2)                   #   each of their traits
    CALL    fn_impl
    lw      a1, 4(s2)
    addi    a2, s2, 28
    CALL    match_impl
    addi    s3, s2, 32
    lw      s4, 28(s2)
    lw      s4, 8(s4)
92: beqz    s4, 1f
    lw      a0, 0(s3)
    beqz    a0, 93f
    CALL    final_type
    sw      a0, 0(s3)
    mv      a1, s4
    mv      a2, s5
    CALL    check_bounds
93: addi    s3, s3, 4
    lw      s4, 12(s4)
    j       92b
1:  addi    s3, s2, 12
    lw      s4, 8(s2)
    beqz    s4, 4f
    lw      s4, 8(s4)
2:  beqz    s4, 4f
    lw      a0, 0(s3)
    CALL    find
    li      t2, TV_BASE
    bltu    a0, t2, 3f
    CALL    var_entry                   # not known (and not a number)
    lw      t2, 4(a0)
    bnez    t2, 3f
    mv      a0, s5
    j       type_annot
3:  lw      a0, 0(s3)
    CALL    final_type
    sw      a0, 0(s3)
    mv      a1, s4
    mv      a2, s5
    CALL    check_bounds
    addi    s3, s3, 4
    lw      s4, 12(s4)
    j       2b
4:  sw      zero, 48(s2)
    li      s3, INSTS                   # one already, of these?
    li      t2, STATE
    lw      s4, S_NINSTS(t2)
5:  bgeu    s3, s4, 7f
    li      t2, 0
51: add     t3, s3, t2
    lw      t3, 0(t3)
    add     t4, s2, t2
    lw      t4, 0(t4)
    bne     t3, t4, 6f
    addi    t2, t2, 4
    li      t5, 28
    bltu    t2, t5, 51b
    mv      a0, s3
    j       9f
6:  addi    s3, s3, 64
    j       5b
7:  li      t2, INSTS_END               # a new one
    bgeu    s3, t2, fixups_full
    li      t2, 0
71: add     t3, s2, t2
    lw      t3, 0(t3)
    add     t4, s3, t2
    sw      t3, 0(t4)
    addi    t2, t2, 4
    li      t5, 64
    bltu    t2, t5, 71b
    addi    t3, s3, 64
    li      t2, STATE
    sw      t3, S_NINSTS(t2)
    mv      a0, s3
9:  POP     s5
    POP     s4
    POP     s3
    POP     s2
    RET

# too_many_generics -- the error, of new_gcall (s2 its entry, s4 the
# first type given that it has no generic for, s5 the path): function
# takes 1 generic argument but 2 generic arguments were supplied.
too_many_generics:
    lw      s3, 52(s2)                  # how many given: those, and the rest
    mv      t2, s4
1:  beqz    t2, 2f
    addi    s3, s3, 1
    lw      t2, 12(t2)
    j       1b
2:  li      t2, STATE
    sw      zero, S_SINK(t2)
    lla     a1, msg_error
    CALL    wz
    lla     a1, msg_fn_takes
    CALL    wz
    lw      a1, 52(s2)
    CALL    wdec
    lla     a1, msg_generic_arg
    CALL    wz
    lw      t2, 52(s2)
    li      t3, 1
    beq     t2, t3, 3f
    lla     a1, msg_s
    CALL    wz
3:  lla     a1, msg_but
    CALL    wz
    mv      a1, s3
    CALL    wdec
    lla     a1, msg_generic_args_given
    CALL    wz
    lla     a1, msg_nl
    CALL    wz
    mv      a0, s4
    j       error_node

# type_annot -- the error: type annotations needed, at the node a0.
type_annot:
    mv      s2, a0
    li      t2, STATE
    sw      zero, S_SINK(t2)
    lla     a1, msg_error
    CALL    wz
    lla     a1, msg_annot
    CALL    wz
    lla     a1, msg_nl
    CALL    wz
    mv      a0, s2
    j       error_node

# check_bounds -- the type a0 has each trait that the N_GPARAM a1 names;
# or the error, at the node a2: the trait bound `T: Trait` is not
# satisfied.
check_bounds:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    mv      s2, a0
    lw      s3, 8(a1)
    mv      s4, a2
    lbu     t2, 1(a1)                   # (a constant's child is its type)
    beqz    t2, 1f
    li      s3, 0
1:  beqz    s3, 9f
    mv      a0, s2
    lw      a1, 4(s3)
    CALL    has_impl
    beqz    a0, 2f
    lw      s3, 12(s3)
    j       1b
2:  li      t2, STATE
    sw      zero, S_SINK(t2)
    lla     a1, msg_error
    CALL    wz
    lla     a1, msg_bound
    CALL    wz
    mv      a0, s2
    CALL    wtype
    lla     a1, msg_colon_sp
    CALL    wz
    lw      t2, 4(s3)
    lw      a1, 4(t2)
    lw      a2, 8(t2)
    CALL    wstr
    lla     a1, msg_bound_end
    CALL    wz
    lla     a1, msg_nl
    CALL    wz
    mv      a0, s4
    j       error_node
9:  POP     s4
    POP     s3
    POP     s2
    RET

# trait_impls -- for has_impl and find_default: a0 = the next impl after
# a0 (0: from the first) that is of a trait, and of the type a1 (it
# matches it, and its generics have their traits); or 0.
trait_impls:
    PUSH    s2
    PUSH    s3
    mv      s3, a1
    mv      s2, a0
    bnez    s2, 2f
    li      t2, STATE
    lw      t2, S_ROOT(t2)
    lw      s2, 8(t2)
    j       3f
2:  lw      s2, 12(s2)
3:  beqz    s2, 9f
    lbu     t2, 0(s2)
    li      t3, N_IMPL
    bne     t2, t3, 2b
    lbu     t2, 1(s2)
    beqz    t2, 2b
    mv      a0, s2
    mv      a1, s3
    li      a2, STATE + S_MENV
    CALL    match_impl
    beqz    a0, 2b
    mv      a0, s2
    li      a1, STATE + S_MENV
    CALL    impl_bounds_ok
    beqz    a0, 2b
9:  mv      a0, s2
    POP     s3
    POP     s2
    RET

# has_impl -- a0 = 1 if the type a0 has the trait named by the token a1:
# an impl of it for the type.
has_impl:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    mv      s3, a0
    mv      s4, a1
    li      s2, 0
1:  mv      a0, s2
    mv      a1, s3
    CALL    trait_impls
    beqz    a0, 9f
    mv      s2, a0
    CALL    impl_trait                  # the trait
    lw      a0, 4(a0)
    mv      a1, s4
    CALL    same_text
    beqz    a0, 1b
    li      a0, 1
9:  POP     s4
    POP     s3
    POP     s2
    RET

# find_default -- the fn named by the token a1, with a body, of a trait
# that the type a0 has an impl of: a0 = it, or 0.
find_default:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    PUSH    s5
    mv      s3, a0
    mv      s4, a1
    li      s2, 0
1:  mv      a0, s2
    mv      a1, s3
    CALL    trait_impls
    beqz    a0, 9f
    mv      s2, a0
    CALL    impl_trait                  # the trait, by its name
    lw      a0, 4(a0)
    CALL    find_trait
    beqz    a0, 1b
    lw      s5, 8(a0)                   # its fns
2:  beqz    s5, 1b
    lbu     t2, 0(s5)
    li      t3, N_FN
    bne     t2, t3, 3f
    lhu     t2, 2(s5)
    andi    t2, t2, 2
    beqz    t2, 3f
    lw      a0, 4(s5)
    mv      a1, s4
    CALL    same_text
    beqz    a0, 3f
    mv      a0, s5
    j       9f
3:  lw      s5, 12(s5)
    j       2b
9:  POP     s5
    POP     s4
    POP     s3
    POP     s2
    RET

# find_trait -- a0 = the trait of the program named by the token a0, or 0.
find_trait:
    PUSH    s2
    PUSH    s3
    mv      s3, a0
    li      t2, STATE
    lw      t2, S_ROOT(t2)
    lw      s2, 8(t2)
1:  beqz    s2, 3f
    lbu     t2, 0(s2)
    li      t3, N_TRAIT
    bne     t2, t3, 2f
    lw      a0, 4(s2)
    mv      a1, s3
    CALL    same_text
    bnez    a0, 3f
2:  lw      s2, 12(s2)
    j       1b
3:  mv      a0, s2
    POP     s3
    POP     s2
    RET

# self_type -- a0 = the type of self that the N_SELF a0 says (self, &self,
# &mut self), Self being a1.
self_type:
    lbu     t2, 1(a0)
    mv      a0, a1
    beqz    t2, 1f
    addi    a0, t2, -1                  # (1: &, PK_REF; 2: &mut, PK_REFMUT)
    j       intern_ptr
1:  RET

# find_fn -- a0 = the fn of the program named by the a2 bytes at a1, or 0.
find_fn:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    mv      s3, a1
    mv      s4, a2
    li      t2, STATE
    lw      t2, S_ROOT(t2)
    lw      s2, 8(t2)
1:  beqz    s2, 3f
    lbu     t2, 0(s2)
    li      t3, N_FN
    bne     t2, t3, 2f
    lw      a0, 4(s2)
    mv      a1, s3
    mv      a2, s4
    CALL    text_is
    bnez    a0, 3f
2:  lw      s2, 12(s2)
    j       1b
3:  mv      a0, s2
    POP     s4
    POP     s3
    POP     s2
    RET

# find_const -- a0 = the constant of the program (a `let` at the top)
# named by the token a0, or 0.
find_const:
    PUSH    s2
    PUSH    s3
    mv      s3, a0
    li      t2, STATE
    lw      t2, S_ROOT(t2)
    lw      s2, 8(t2)
1:  beqz    s2, 3f
    lbu     t2, 0(s2)
    li      t3, N_LET
    bne     t2, t3, 2f
    lw      a0, 4(s2)
    mv      a1, s3
    CALL    same_text
    bnez    a0, 3f
2:  lw      s2, 12(s2)
    j       1b
3:  mv      a0, s2
    POP     s3
    POP     s2
    RET

# const_value -- a0 = the value of the constant a0 (its last child).
const_value:
    lw      a0, 8(a0)
1:  lw      t2, 12(a0)
    beqz    t2, 2f
    mv      a0, t2
    j       1b
2:  RET

# ty_const -- the type of the constant a0 (docs/stdlib.md 3.1), found once:
# of its own, seeing no local of whatever fn it is used in; and every type
# in it found as far as it is to be (final_type), so that its value may be
# compiled wherever it is used.  Its FINFO: 0 before, 1 while, 2 after.
ty_const:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    PUSH    s5
    mv      s2, a0
    CALL    info_of
    lw      t2, 0(a0)
    li      t3, 2
    beq     t2, t3, 9f                  # found already
    bnez    t2, const_cycle
    li      t2, 1
    sw      t2, 0(a0)
    li      t2, STATE                   # no local, no loop, of the fn
    lw      s4, S_SCOPES(t2)
    lw      s5, S_LOOPS(t2)
    li      t3, SCOPES
    sw      t3, S_SCOPES(t2)
    li      t3, LOOPS
    sw      t3, S_LOOPS(t2)
    lhu     t2, 2(s2)                   # its value: it is to have one
    andi    t2, t2, 2
    bnez    t2, 1f
    lla     a0, msg_const_value
    lw      t2, 4(s2)
    lw      a1, 4(t2)
    lw      a2, 8(t2)
    li      a4, 0
    li      a5, 0
    j       error_at
1:  lhu     t2, 2(s2)
    andi    t2, t2, 1
    beqz    t2, 2f
    lw      a0, 8(s2)
    CALL    resolve_type
    j       3f
2:  li      a0, 0
    CALL    new_var
3:  mv      s3, a0
    mv      a0, s2
    CALL    const_value
    mv      a1, s3
    CALL    ty_expr
    mv      a0, s3
    CALL    final_type
    mv      s3, a0
    mv      a0, s2
    CALL    type_of
    sw      s3, 0(a0)
    mv      a0, s2
    CALL    const_value
    CALL    finalize
    mv      a0, s2
    CALL    const_value
    CALL    check_numbers
    mv      a0, s2
    CALL    info_of
    li      t2, 2
    sw      t2, 0(a0)
    li      t2, STATE
    sw      s4, S_SCOPES(t2)
    sw      s5, S_LOOPS(t2)
9:  POP     s5
    POP     s4
    POP     s3
    POP     s2
    RET

const_cycle:
    lla     a0, msg_const_cycle
    lw      t2, 4(s2)
    lw      a1, 4(t2)
    lw      a2, 8(t2)
    mv      a3, a1
    mv      a4, a2
    lla     a5, msg_backtick
    j       error_at

# check_numbers -- each number under the node a0, its types found, held to
# its type: the error, if it is more than it holds (as -n may be one more).
check_numbers:
    PUSH    s2
    mv      s2, a0
    lbu     t2, 0(s2)
    li      t3, N_NUMBER
    bne     t2, t3, 1f
    li      a1, 0
    CALL    number_value
    j       9f
1:  li      t3, N_UNARY                 # -n
    bne     t2, t3, 2f
    lbu     t2, 1(s2)
    li      t3, SY_MINUS
    bne     t2, t3, 2f
    lw      a0, 8(s2)
    lbu     t2, 0(a0)
    li      t3, N_NUMBER
    bne     t2, t3, 2f
    li      a1, 1
    CALL    number_value
    j       9f
2:  lw      s2, 8(s2)
3:  beqz    s2, 9f
    mv      a0, s2
    CALL    check_numbers
    lw      s2, 12(s2)
    j       3b
9:  POP     s2
    RET

# finalize -- the type of the node a0, and of each node under it, found as
# far as it is to be (final_type).
finalize:
    PUSH    s2
    mv      s2, a0
    CALL    type_of
    PUSH    a0
    lw      a0, 0(a0)
    CALL    final_type
    POP     t2
    sw      a0, 0(t2)
    lw      s2, 8(s2)
1:  beqz    s2, 2f
    mv      a0, s2
    CALL    finalize
    lw      s2, 12(s2)
    j       1b
2:  POP     s2
    RET

# find_fn_tok -- the same, of the name that is the token a0.
find_fn_tok:
    lw      a1, 4(a0)
    lw      a2, 8(a0)
    j       find_fn

# info_of, type_of -- a0 = where a node's FINFO, FTYPES is (of the node a0).
info_of:
    li      t2, TREE
    sub     a0, a0, t2
    srli    a0, a0, 2
    li      t2, FINFO
    add     a0, a0, t2
    RET
type_of:
    li      t2, TREE
    sub     a0, a0, t2
    srli    a0, a0, 2
    li      t2, FTYPES
    add     a0, a0, t2
    RET

# --- types ---

# new_var -- a0 = a type not yet known, a new one; only a number, if a0 is
# 1.
new_var:
    li      t2, STATE
    lw      t3, S_TVARS(t2)
    slli    t4, t3, 3
    li      t5, TVARS
    add     t4, t4, t5
    li      t5, TVARS_END
    bgeu    t4, t5, tvars_full
    sw      zero, 0(t4)
    sw      a0, 4(t4)
    addi    t4, t3, 1
    sw      t4, S_TVARS(t2)
    li      a0, TV_BASE
    add     a0, a0, t3
    RET

# find -- a0 = what the type a0 is, as far as it is known.
find:
1:  li      t2, TV_BASE
    bltu    a0, t2, 2f
    sub     t3, a0, t2
    slli    t3, t3, 3
    li      t4, TVARS
    add     t3, t3, t4
    lw      t4, 0(t3)
    beqz    t4, 2f
    mv      a0, t4
    j       1b
2:  RET

# var_entry -- a0 = where the unknown a0 is kept.
var_entry:
    li      t2, TV_BASE
    sub     a0, a0, t2
    slli    a0, a0, 3
    li      t2, TVARS
    add     a0, a0, t2
    RET

# is_int -- a0 = 1 if the type a0 (as found) is a number, or may be one.
is_int:
    li      t2, TV_BASE
    bgeu    a0, t2, 1f
    addi    t2, a0, -TY_I8
    li      t3, TY_U64 - TY_I8 + 1
    sltu    a0, t2, t3
    RET
1:  li      a0, 1
    RET

# unify -- the types a0 (as it is to be) and a1 (as it was found) made
# one, or the error at the node a2: a0 = what they are.  Never is any
# type.
unify:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    mv      s4, a2
    CALL    find
    mv      s2, a0
    mv      a0, a1
    CALL    find
    mv      s3, a0
    beq     s2, s3, 8f
    li      t2, TY_NEVER
    beq     s2, t2, 9f
    beq     s3, t2, 8f
    li      t2, TV_BASE
    bgeu    s2, t2, 1f
    bgeu    s3, t2, 2f
    mv      a0, s2                      # two of one generic structure: each
    CALL    is_struct                   #   of their types, one
    beqz    a0, 170f
    mv      a0, s3
    CALL    is_struct
    beqz    a0, mismatch
    mv      a0, s2
    CALL    struct_entry
    mv      t5, a0
    mv      a0, s3
    CALL    struct_entry
    lw      t2, 0(t5)
    lw      t3, 0(a0)
    bne     t2, t3, mismatch
    lw      t2, 16(t5)
    beqz    t2, mismatch
    PUSH    t5
    PUSH    a0
    PUSH    zero
171: lw     t6, 0(sp)
    li      t2, 16
    bgeu    t6, t2, 172f
    lw      t5, 8(sp)
    lw      t4, 4(sp)
    add     t2, t5, t6
    lw      a0, 20(t2)
    add     t2, t4, t6
    lw      a1, 20(t2)
    beqz    a0, 173f
    mv      a2, s4
    CALL    unify
173: lw     t6, 0(sp)
    addi    t6, t6, 4
    sw      t6, 0(sp)
    j       171b
172: addi   sp, sp, 12
    j       8f
170: mv     a0, s2                      # two slices: of one kind (or &mut
    CALL    is_slice                    #   [T] as &[T]), of one type
    beqz    a0, 6f
    mv      a0, s3
    CALL    is_slice
    beqz    a0, mismatch
    mv      a0, s2
    CALL    slice_entry
    mv      t5, a0
    mv      a0, s3
    CALL    slice_entry
    lw      t2, 4(t5)
    lw      t3, 4(a0)
    beq     t2, t3, 61f
    addi    t4, t2, 1                   # (s2 &[T], s3 &mut [T]: as it; and
    bne     t3, t4, mismatch            #   s2 &str, s3 &mut str)
    andi    t4, t2, 1
    bnez    t4, mismatch
61: lw      a1, 0(a0)
    lw      a0, 0(t5)
    mv      a2, s4
    CALL    unify
    j       8f
6:  mv      a0, s2                      # two arrays: of one length, of one
    CALL    is_array                    #   type
    beqz    a0, 5f
    mv      a0, s3
    CALL    is_array
    beqz    a0, mismatch
    mv      a0, s2
    CALL    arr_entry
    mv      t5, a0
    mv      a0, s3
    CALL    arr_entry
    lw      t2, 4(t5)
    lw      t3, 4(a0)
    bne     t2, t3, mismatch
    lw      a1, 0(a0)
    lw      a0, 0(t5)
    mv      a2, s4
    CALL    unify
    j       8f
5:  mv      a0, s2                      # two pointers: of one kind (or &mut
    CALL    is_ptr                      #   as &, *mut as *const), and to
    beqz    a0, mismatch                #   one type
    mv      a0, s3
    CALL    is_ptr
    beqz    a0, mismatch
    mv      a0, s2
    CALL    ptr_entry
    mv      t5, a0
    mv      a0, s3
    CALL    ptr_entry
    lw      t2, 0(t5)
    lw      t3, 0(a0)
    beq     t2, t3, 4f
    addi    t4, t2, 1                   # the one as it is to be, & or
    bne     t3, t4, mismatch            #   *const: the other &mut, *mut
    andi    t4, t2, 1
    bnez    t4, mismatch
4:  lw      a1, 4(a0)                   # (s3's: what it points to)
    lw      a0, 4(t5)                   # (s2's)
    mv      a2, s4
    CALL    unify
    j       8f
1:  bgeu    s3, t2, 3f                  # s2 unknown, s3 known
    mv      a0, s2
    CALL    var_entry
    lw      t2, 4(a0)
    beqz    t2, 11f
    mv      t5, a0
    mv      a0, s3
    CALL    is_int
    beqz    a0, mismatch
    mv      a0, t5
11: sw      s3, 0(a0)
    j       9f
2:  mv      a0, s3                      # s3 unknown, s2 known
    CALL    var_entry
    lw      t2, 4(a0)
    beqz    t2, 21f
    mv      t5, a0
    mv      a0, s2
    CALL    is_int
    beqz    a0, mismatch
    mv      a0, t5
21: sw      s2, 0(a0)
    j       8f
3:  mv      a0, s2                      # both unknown: s2 is s3
    CALL    var_entry
    lw      t2, 4(a0)
    sw      s3, 0(a0)
    beqz    t2, 9f
    mv      a0, s3
    CALL    var_entry
    li      t2, 1
    sw      t2, 4(a0)
    j       9f
8:  mv      a0, s2
    j       10f
9:  mv      a0, s3
10: POP     s4
    POP     s3
    POP     s2
    RET

# mismatch -- the error: mismatched types: expected `s2`, found `s3`, at
# the node s4.
mismatch:
    li      t2, STATE
    sw      zero, S_SINK(t2)
    lla     a1, msg_error
    CALL    wz
    lla     a1, msg_mismatch
    CALL    wz
    mv      a0, s2
    CALL    wtype
    lla     a1, msg_found
    CALL    wz
    mv      a0, s3
    CALL    wtype
    lla     a1, msg_backtick
    CALL    wz
    lla     a1, msg_nl
    CALL    wz
    mv      a0, s4
    j       error_node

# error_node -- the rest of an error whose first line is written: at the
# node a0, its token.
error_node:
    lw      t2, 4(a0)
    lw      s1, 4(t2)
    lw      s2, 8(t2)
    j       error_location

# wtype -- the name of the type a0, written.
wtype:
    PUSH    s2
    CALL    find
    li      t2, TV_BASE
    bgeu    a0, t2, 1f
    li      t2, TY_SLICE0
    bltu    a0, t2, 39f
    CALL    slice_entry                 # a slice: &[T], &mut [T], &str
    mv      s2, a0
    lw      t2, 4(s2)
    lla     a1, text_str_type
    li      t3, SK_STR
    beq     t2, t3, 38f
    lla     a1, msg_mut_str
    li      t3, SK_STRMUT
    beq     t2, t3, 38f
    lla     a1, msg_slice_ref
    beqz    t2, 37f
    lla     a1, msg_slice_mut
37: CALL    wz
    lw      a0, 0(s2)
    CALL    wtype
    lla     a1, msg_rbrack
38: CALL    wz
    j       3f
39: li      t2, TY_ARR0
    bltu    a0, t2, 40f
    CALL    arr_entry                   # an array: [T; N]
    mv      s2, a0
    lla     a1, msg_lbrack
    CALL    wz
    lw      a0, 0(s2)
    CALL    wtype
    lla     a1, msg_semi_sp
    CALL    wz
    lw      a1, 4(s2)
    CALL    wdec
    lla     a1, msg_rbrack
    CALL    wz
    j       3f
40: li      t2, TY_PTR0
    bltu    a0, t2, 41f
    CALL    ptr_entry                   # a pointer: &, &mut, ... and what
    mv      s2, a0                      #   it points to
    lw      t2, 0(s2)
    lla     a1, ptr_names
    slli    t2, t2, 3
    add     a1, a1, t2
    CALL    wz
    lw      a0, 4(s2)
    CALL    wtype
    j       3f
41: li      t2, TY_STRUCT0
    bltu    a0, t2, 0f
    CALL    struct_entry                # a structure: its name (and its
    mv      s2, a0                      #   types, if it is generic)
    lw      t2, 0(s2)
    lw      t2, 4(t2)
    lw      a1, 4(t2)
    lw      a2, 8(t2)
    CALL    wstr
    lw      t2, 16(s2)
    beqz    t2, 3f
    lla     a1, msg_langle
    CALL    wz
    addi    s2, s2, 20
    PUSH    s2
    lw      a0, 0(s2)
    CALL    wtype
    POP     s2
42: addi    s2, s2, 4
    lw      a0, 0(s2)
    beqz    a0, 43f
    PUSH    s2
    lla     a1, msg_sep
    CALL    wz
    lw      a0, 0(s2)
    CALL    wtype
    POP     s2
    andi    t2, s2, 63                  # (the last: at +32)
    li      t3, 32
    bltu    t2, t3, 42b
43: lla     a1, msg_rangle
    CALL    wz
    j       3f
0:  lla     a1, type_names
    slli    t2, a0, 3                   # 8 bytes each
    add     a1, a1, t2
    CALL    wz
    j       3f
1:  CALL    var_entry
    lw      t2, 4(a0)
    lla     a1, text_integer
    bnez    t2, 2f
    lla     a1, text_unknown
2:  CALL    wz
3:  POP     s2
    RET

# final_type -- a0 = the type a0, found: a number that nothing has said
# the type of is an i32; anything else not known, ().
final_type:
    CALL    find
    li      t2, TV_BASE
    bgeu    a0, t2, 1f
    li      t2, TY_SLICE0               # a slice: of what is found
    bltu    a0, t2, 6f
    PUSH    s2
    PUSH    s3
    CALL    slice_entry
    lw      s2, 4(a0)
    lw      a0, 0(a0)
    CALL    final_type
    mv      a1, s2
    CALL    intern_slice
    POP     s3
    POP     s2
    RET
6:  li      t2, TY_ARR0                 # an array: of what is found
    bltu    a0, t2, 5f
    PUSH    s2
    PUSH    s3
    CALL    arr_entry
    lw      s2, 4(a0)
    lw      a0, 0(a0)
    CALL    final_type
    mv      a1, s2
    CALL    intern_arr
    POP     s3
    POP     s2
    RET
5:  li      t2, TY_PTR0                 # a pointer: to what it points to,
    bltu    a0, t2, 7f                  #   found
    PUSH    s2
    PUSH    s3
    CALL    ptr_entry
    lw      s2, 0(a0)
    lw      a0, 4(a0)
    mv      s3, a0
    CALL    final_type
    mv      a1, a0
    mv      a0, s2
    CALL    intern_ptr
    POP     s3
    POP     s2
    RET
1:
    CALL    var_entry
    lw      t2, 4(a0)
    li      a0, TY_I32
    bnez    t2, 2f
    li      a0, TY_UNIT
2:  RET
7:  li      t2, TY_STRUCT0              # a generic structure: of its types,
    bltu    a0, t2, 2b                  #   found
    PUSH    s2
    PUSH    s3
    mv      s3, a0
    CALL    struct_entry
    mv      s2, a0
    lw      t2, 16(s2)
    mv      a0, s3
    beqz    t2, 79f
    addi    sp, sp, -16
    lw      a0, 20(s2)
    CALL    final_type
    sw      a0, 0(sp)
    lw      a0, 24(s2)
    CALL    final_type
    sw      a0, 4(sp)
    lw      a0, 28(s2)
    CALL    final_type
    sw      a0, 8(sp)
    lw      a0, 32(s2)
    CALL    final_type
    sw      a0, 12(sp)
    lw      a0, 0(s2)
    mv      a1, sp
    CALL    struct_type_args
    addi    sp, sp, 16
79: POP     s3
    POP     s2
    RET

# resolve_type -- a0 = the type that the type node a0 is.
resolve_type:
    PUSH    s2
    mv      s2, a0
    lbu     t2, 0(s2)
    li      t3, N_NUMBER                # a constant generic's value, n: as
    bne     t2, t3, 1f                  #   the type [(); n] (const_gen)
    CALL    literal_count
    mv      a1, a0
    li      a0, TY_UNIT
    CALL    intern_arr
    j       9f
1:  lbu     t2, 0(s2)
    li      t3, N_TUNIT
    li      a0, TY_UNIT
    beq     t2, t3, 9f
    li      t3, N_TREF                  # &T, &mut T: which 0, 1
    li      t4, PK_REF
    beq     t2, t3, 40f
    li      t3, N_TPTR                  # *const T, *mut T: 2, 3
    li      t4, PK_CONST
    bne     t2, t3, 41f
40: lbu     t3, 1(s2)
    add     t4, t4, t3
    li      t3, N_TREF                  # &[T], &mut [T]: a slice
    lbu     t2, 0(s2)
    bne     t2, t3, 44f
    lw      t2, 8(s2)
    lbu     t5, 0(t2)
    li      t6, N_TSLICE
    bne     t5, t6, 45f
    PUSH    t4
    lw      a0, 8(t2)
    CALL    resolve_type
    POP     a1
    CALL    intern_slice
    j       9f
45: li      t6, N_TNAME                 # &str
    bne     t5, t6, 44f
    lw      t5, 8(t2)
    bnez    t5, 44f
    PUSH    t4
    lw      a0, 4(t2)
    lla     a1, text_str_type + 1
    li      a2, 3
    CALL    text_is
    POP     t4
    beqz    a0, 44f
    li      a0, TY_U8                   # &str, &mut str
    li      a1, SK_STR
    add     a1, a1, t4
    CALL    intern_slice
    j       9f
44: PUSH    t4
    lw      a0, 8(s2)
    CALL    resolve_type
    mv      a1, a0
    POP     a0
    CALL    intern_ptr
    j       9f
41: li      t3, N_TARRAY                # [T; N]: N a number written
    bne     t2, t3, 43f
    lw      a0, 8(s2)
    lw      a0, 12(a0)
    CALL    literal_count
    PUSH    a0
    lw      a0, 8(s2)
    CALL    resolve_type
    POP     a1
    CALL    intern_arr
    j       9f
43:
    li      t3, N_TNAME
    bne     t2, t3, 8f
    lw      t2, 4(s2)                   # Self: the impl's type
    lbu     t3, 0(t2)
    li      t4, T_KEYWORD
    bne     t3, t4, 42f
    li      t2, STATE
    lw      a0, S_SELF(t2)
    bnez    a0, 9f
    mv      a0, s2
    j       no_self
42: lw      t2, 8(s2)                   # with types: a generic structure
    bnez    t2, 47f
    lw      a0, 4(s2)                   # a generic in scope: its type
    CALL    genv_find
    bnez    a0, 9f
    PUSH    s3
    li      s3, 0                       # each of type_names, by name
1:  li      t2, TY_NEVER
    bgeu    s3, t2, 7f
    lw      a0, 4(s2)
    lla     a1, type_names
    slli    t2, s3, 3
    add     a1, a1, t2
    lbu     a2, 7(a1)                   # its length, in its 8th byte
    CALL    text_is
    bnez    a0, 6f
    addi    s3, s3, 1
    j       1b
6:  mv      a0, s3
    POP     s3
    j       9f
7:  POP     s3
    lw      a0, 4(s2)                   # a structure? (if generic, with
    CALL    find_struct                 #   its types)
    beqz    a0, 71f
    PUSH    a0
    CALL    generics_of
    POP     t2
    bnez    a0, 72f
    mv      a0, t2
    CALL    struct_type
    j       9f
72: lla     a0, msg_missing_generics
    lw      t2, 4(s2)
    lw      a1, 4(t2)
    lw      a2, 8(t2)
    mv      a3, a1
    mv      a4, a2
    lla     a5, msg_backtick
    j       error_at
47: PUSH    s3                          # Name<A, B>: each resolved, on the
    PUSH    s4                          #   stack; as many as it has
    PUSH    s5
    lw      a0, 4(s2)
    CALL    find_struct
    beqz    a0, 49f
    mv      s5, a0
    CALL    generics_of
    beqz    a0, 49f
    addi    sp, sp, -16
    sw      zero, 0(sp)
    sw      zero, 4(sp)
    sw      zero, 8(sp)
    sw      zero, 12(sp)
    li      s4, 0
    lw      s3, 8(s2)
48: beqz    s3, 481f
    li      t2, 4
    bgeu    s4, t2, 49f
    mv      a0, s3
    CALL    resolve_type
    slli    t2, s4, 2
    add     t2, t2, sp
    sw      a0, 0(t2)
    addi    s4, s4, 1
    lw      s3, 12(s3)
    j       48b
481: mv     a0, s5                      # as many?
    CALL    generics_of
    lw      t2, 8(a0)
    li      t3, 0
482: beqz   t2, 483f
    addi    t3, t3, 1
    lw      t2, 12(t2)
    j       482b
483: bne    t3, s4, 484f
    mv      a0, s5
    mv      a1, sp
    CALL    struct_type_args
    addi    sp, sp, 16
    POP     s5
    POP     s4
    POP     s3
    j       9f
struct_takes_error:                     # (s2 the node, t3 how many it
                                        #   takes, s4 how many given)
484: mv     s5, t3                      # struct takes 1 generic argument but
    li      t2, STATE                   #   2 generic arguments were supplied
    sw      zero, S_SINK(t2)
    lla     a1, msg_error
    CALL    wz
    lla     a1, msg_struct_takes
    CALL    wz
    mv      a1, s5
    CALL    wdec
    lla     a1, msg_generic_arg
    CALL    wz
    li      t2, 1
    beq     s5, t2, 485f
    lla     a1, msg_s
    CALL    wz
485: lla    a1, msg_but
    CALL    wz
    mv      a1, s4
    CALL    wdec
    lla     a1, msg_generic_arg
    CALL    wz
    li      t2, 1
    beq     s4, t2, 486f
    lla     a1, msg_s
    CALL    wz
486: li     t2, 1
    lla     a1, msg_was_supplied
    beq     s4, t2, 487f
    lla     a1, msg_were_supplied
487: CALL   wz
    lla     a1, msg_nl
    CALL    wz
    mv      a0, s2
    j       error_node
49: mv      a0, s2
    j       not_yet
71: lla     a0, msg_no_type
    lw      t2, 4(s2)
    lw      a1, 4(t2)
    lw      a2, 8(t2)
    mv      a3, a1
    mv      a4, a2
    lla     a5, msg_in_scope
    j       error_at
8:  mv      a0, s2
    j       not_yet
9:  POP     s2
    RET

# no_self -- the error: Self, at the node a0, is in no impl.
no_self:
    lla     t2, msg_no_self
    lw      t3, 4(a0)
    mv      a0, t2
    lw      a1, 4(t3)
    lw      a2, 8(t3)
    li      a4, 0
    li      a5, 0
    j       error_at

# --- names in scope ---

# declare -- a local: the name a0 (its token), of the type a1, mutable if
# a2 is 1: a0 = its slot.
declare:
    li      t2, STATE
    lw      t3, S_SCOPES(t2)
    addi    t4, t3, 16
    li      t5, SCOPES_END
    bgtu    t4, t5, scopes_full
    lw      t5, S_SLOTS(t2)
    sw      a0, 0(t3)
    sw      t5, 4(t3)
    sw      a1, 8(t3)
    sw      a2, 12(t3)
    sw      t4, S_SCOPES(t2)
    mv      a0, a1
    j       new_local

# new_local -- a local of the type a0, of no name (and declare's, of its
# name): a0 = its number, of the fn's locals (LOCALS).
new_local:
    li      t2, STATE
    lw      t5, S_SLOTS(t2)
    slli    t3, t5, 3
    li      t4, LOCALS
    add     t3, t3, t4
    li      t4, LOCALS_END
    bgeu    t3, t4, scopes_full
    sw      a0, 0(t3)
    sw      zero, 4(t3)
    addi    t6, t5, 1
    sw      t6, S_SLOTS(t2)
    mv      a0, t5
    RET

# lookup -- a0 = the local of the name that is the token a0, as it is in
# scope (its entry: +0 its name, +4 its slot, +8 its type, +12 mutable),
# or 0.  The last declared is found first.
lookup:
    PUSH    s2
    PUSH    s3
    mv      s3, a0
    li      t2, STATE
    lw      s2, S_SCOPES(t2)
1:  li      t2, SCOPES
    bleu    s2, t2, 3f
    addi    s2, s2, -16
    lw      a0, 0(s2)
    mv      a1, s3
    CALL    same_text
    beqz    a0, 1b
    mv      a0, s2
    j       4f
3:  li      a0, 0
4:  POP     s3
    POP     s2
    RET

# --- the types of a fn ---

# ty_fn -- the types of the fn a0: its locals' slots, and how large its
# frame is (S_FRAME).
ty_fn:
    PUSH    s2
    PUSH    s3
    mv      s2, a0
    li      t2, STATE
    sw      zero, S_TVARS(t2)
    li      t3, GCALLS
    sw      t3, S_GCALLS(t2)
    sw      zero, S_UNINIT(t2)
    li      t3, SCOPES
    sw      t3, S_SCOPES(t2)
    sw      zero, S_SLOTS(t2)
    li      t3, LOOPS
    sw      t3, S_LOOPS(t2)
    lw      t3, S_LMARKS(t2)            # LMARKS: all 0 again
    sw      zero, S_LMARKS(t2)
    li      t4, LMARKS
1:  beqz    t3, 2f
    sw      zero, 0(t4)
    addi    t4, t4, 4
    addi    t3, t3, -1
    j       1b
2:  mv      a0, s2
    CALL    fn_ret
    li      t2, STATE
    sw      a0, S_RET(t2)
    mv      a0, s2                      # its parameters
    CALL    fn_params
    lw      s3, 8(a0)
1:  beqz    s3, 2f
    lbu     t2, 0(s3)
    li      t3, N_PARAM
    beq     t2, t3, 11f
    li      t2, STATE                   # self, &self, &mut self: named by
    lw      a1, S_SELF(t2)              #   its `self`
    bnez    a1, 12f
    mv      a0, s3
    j       no_self
12: mv      a0, s3
    CALL    self_type
    mv      a1, a0
    lbu     t2, 1(s3)
    lw      a0, 4(s3)
    li      t3, 12
    beqz    t2, 13f
    add     a0, a0, t3
    li      t4, 1
    beq     t2, t4, 13f
    add     a0, a0, t3
13: li      a2, 0
    CALL    declare
    lw      s3, 12(s3)
    j       1b
11: lw      a0, 8(s3)
    CALL    resolve_type
    mv      a1, a0
    lw      a0, 4(s3)
    li      a2, 0
    CALL    declare
    lw      s3, 12(s3)
    j       1b
2:  lhu     t2, 2(s2)                   # its body
    andi    t2, t2, 2
    beqz    t2, 3f
    mv      a0, s2
    CALL    fn_body
    li      t2, STATE
    lw      a1, S_RET(t2)
    CALL    ty_expr
    li      t2, STATE                   # the places of 64-bit numbers (each
    lw      t3, S_SLOTS(t2)             #   after all that may be let go:
    sw      t3, S_LATE(t2)              #   S_LATE)
    mv      a0, s2
    CALL    fn_body
    CALL    wide_places
    mv      a0, s2                      # each local used with its value
    CALL    fn_body
    CALL    init_check
3:  POP     s3
    POP     s2
    RET

# fn_ret -- a0 = what the fn a0 gives back: its type, or ().
fn_ret:
    PUSH    s2
    lhu     t2, 2(a0)
    andi    t2, t2, 1
    li      s2, TY_UNIT
    beqz    t2, 2f
    lw      a0, 8(a0)                   # its children: params, then its
1:  lbu     t2, 0(a0)                   #   type
    li      t3, N_PARAMS
    lw      t4, 12(a0)
    mv      a0, t4
    bne     t2, t3, 1b
    CALL    resolve_type
    mv      s2, a0
2:  mv      a0, s2
    POP     s2
    RET

# fn_body -- a0 = the body of the fn a0 (its last child).
fn_body:
    lw      a0, 8(a0)
1:  lw      t2, 12(a0)
    beqz    t2, 2f
    mv      a0, t2
    j       1b
2:  RET

# fn_params -- a0 = the N_PARAMS of the fn a0.
fn_params:
    lw      a0, 8(a0)
1:  lbu     t2, 0(a0)
    li      t3, N_PARAMS
    beq     t2, t3, 2f
    lw      a0, 12(a0)
    j       1b
2:  RET

# ty_expr -- a0 = the type of the expression a0, which is to be of the
# type a1 (0: of any); kept at its FTYPES.
#   s2 = the node   s3 = what it is to be   s4, s5, s6: as each says
ty_expr:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    PUSH    s5
    PUSH    s6
    PUSH    s7
    mv      s2, a0
    mv      s3, a1
    CALL    faux_of                     # (what an instance before put here,
    sw      zero, 0(a0)                 #   cleared)
    lbu     t2, 0(s2)
    li      t3, N_CALL
    beq     t2, t3, 1f
    li      t3, N_REBORROW
    beq     t2, t3, 1f
    li      t3, N_UNARY
    bne     t2, t3, 2f
1:  sh      zero, 2(s2)
2:  lbu     t2, 0(s2)
    li      t3, N_NUMBER
    beq     t2, t3, ty_number
    li      t3, N_BOOL
    li      a0, TY_BOOL
    beq     t2, t3, ty_done
    li      t3, N_UNIT
    li      a0, TY_UNIT
    beq     t2, t3, ty_done
    li      t3, N_PATH
    beq     t2, t3, ty_path
    li      t3, N_BLOCK
    beq     t2, t3, ty_block
    li      t3, N_UNARY
    beq     t2, t3, ty_unary
    li      t3, N_BINARY
    beq     t2, t3, ty_binary
    li      t3, N_ASSIGN
    beq     t2, t3, ty_assign
    li      t3, N_TERNARY
    beq     t2, t3, ty_ternary
    li      t3, N_LOOP
    beq     t2, t3, ty_loop
    li      t3, N_BREAK
    beq     t2, t3, ty_break
    li      t3, N_RETURN
    beq     t2, t3, ty_return
    li      t3, N_CALL
    beq     t2, t3, ty_call
    li      t3, N_CAST
    beq     t2, t3, ty_cast
    li      t3, N_DOT
    beq     t2, t3, ty_dot
    li      t3, N_STRUCT_LIT
    beq     t2, t3, ty_struct_lit
    li      t3, N_METHOD
    beq     t2, t3, ty_method
    li      t3, N_ARRAY
    beq     t2, t3, ty_array
    li      t3, N_ARRAY_REP
    beq     t2, t3, ty_array_rep
    li      t3, N_INDEX
    beq     t2, t3, ty_index
    li      t3, N_STRING
    beq     t2, t3, ty_string
    li      t3, N_REBORROW
    beq     t2, t3, ty_reborrow
    li      t3, N_ASM
    beq     t2, t3, ty_asm
    li      t3, N_ASMREG                # (of an out: the place's type)
    mv      a0, s3
    bne     t2, t3, 1f
    bnez    a0, ty_done
    li      a0, TY_U32
    j       ty_done
1:  li      t3, N_BYTE                  # b'a': a u8
    li      a0, TY_U8
    beq     t2, t3, ty_done
    mv      a0, s2
    j       not_yet

# asm!: its strings assembled (asm_assemble), and so held to their
# rules; each in's value, and each out's place, of a word (a number of no
# more than 32 bits, a bool, a pointer).  Of the type (); but one of
# assembly alone, where a word is to be (as a fn's body: fn f(x: u32) ->
# u32 { asm!(..) }), of that type, its value what a0 has after it.
#   s4 = each child   s5 = how many operands
ty_asm:
    lw      s4, 8(s2)
    li      s5, 0
1:  beqz    s4, 9f
    lbu     t2, 0(s4)
    li      t3, N_STRING                # (a string: asm_assemble, below)
    beq     t2, t3, 8f
    addi    s5, s5, 1
    li      t3, N_ASMIN                 # in: its value
    bne     t2, t3, 3f
    lw      a0, 8(s4)
    li      a1, 0
    CALL    ty_expr
    lw      a1, 8(s4)
    CALL    asm_word
    j       8f
3:  mv      a0, s4                      # out: p = the register
    li      a1, 0
    CALL    ty_expr
    lw      a1, 8(s4)
    CALL    asm_word
8:  lw      s4, 12(s4)
    j       1b
9:  mv      a0, s2                      # its instructions: held to their
    li      a1, 0                       #   rules
    CALL    asm_assemble
    li      a0, TY_UNIT                 # (assembly alone, where a word is to
    bnez    s5, ty_done                 #   be: of its type)
    beqz    s3, ty_done
    mv      a0, s3
    CALL    find
    li      t2, TY_UNIT
    beq     a0, t2, ty_done
    li      t2, TV_BASE
    bgeu    a0, t2, 91f
    mv      a1, s2
    CALL    asm_word
91: mv      a0, s3
    j       ty_done

# asm_word -- the type a0, of the node a1, is a word (a number of no more
# than 32 bits, one not yet known, a bool, a pointer); or rustc's error:
# cannot use value of type `u64` for inline assembly.
asm_word:
    PUSH    s2
    PUSH    s3
    mv      s3, a1
    CALL    find
    mv      s2, a0
    li      t2, TV_BASE
    bgeu    a0, t2, 9f
    li      t2, TY_BOOL
    beq     a0, t2, 9f
    CALL    is_ptr
    bnez    a0, 9f
    mv      a0, s2
    CALL    is_int
    beqz    a0, 8f
    mv      a0, s2
    CALL    is_wide
    beqz    a0, 9f
8:  li      t2, STATE
    sw      zero, S_SINK(t2)
    lla     a1, msg_error
    CALL    wz
    lla     a1, msg_asm_type
    CALL    wz
    mv      a0, s2
    CALL    wtype
    lla     a1, msg_asm_type_end
    CALL    wz
    lla     a1, msg_nl
    CALL    wz
    mv      a0, s3
    j       error_node
9:  POP     s3
    POP     s2
    RET

# out, of format_args!, given to fmt: itself, a &mut; else &mut out, as
# ty_unary has it (its which is SY_AMPMUT).
ty_reborrow:
    lw      a0, 8(s2)
    li      a1, 0
    CALL    ty_expr
    CALL    find
    mv      s4, a0
    CALL    is_ptr
    li      t2, 1
    bne     a0, t2, ty_unary
    mv      a0, s4
    CALL    ptr_entry
    lw      t2, 0(a0)
    li      t3, PK_REFMUT
    bne     t2, t3, ty_unary
    mv      a0, s4
    j       ty_done

# "...": a &str, and a place of its own for it.
ty_string:
    li      a0, TY_U8
    li      a1, SK_STR
    CALL    intern_slice
    mv      s4, a0
    CALL    new_local
    addi    a0, a0, 1
    sh      a0, 2(s2)
    mv      a0, s4
    j       ty_done

# [a, b, c]: each of one type; and a place of its own (what more: its
# number and 1).
ty_array:
    li      a0, 0
    CALL    new_var
    mv      s4, a0                      # what it is of
    mv      a0, s3                      # (what it is to be: of what?)
    beqz    a0, 1f
    CALL    elem_of
    beqz    a0, 1f
    mv      a1, a0
    mv      a0, s4
    mv      a2, s2
    CALL    unify
1:  li      s5, 0                       # how many
    lw      s6, 8(s2)
2:  beqz    s6, 3f
    mv      a0, s6
    mv      a1, s4
    CALL    ty_expr
    addi    s5, s5, 1
    lw      s6, 12(s6)
    j       2b
3:  mv      a0, s4
    mv      a1, s5
    CALL    intern_arr
    mv      s4, a0
    CALL    new_local
    addi    a0, a0, 1
    sh      a0, 2(s2)
    mv      a0, s4
    j       ty_done

# [v; n]: n a number written; a place of its own.
ty_array_rep:
    lw      s4, 8(s2)
    lw      a0, 12(s4)
    CALL    literal_count
    mv      s5, a0
    li      a1, 0
    mv      a0, s3
    beqz    a0, 1f
    CALL    elem_of
    mv      a1, a0
1:  mv      a0, s4
    CALL    ty_expr
    mv      a1, s5
    CALL    intern_arr
    mv      s4, a0
    CALL    new_local
    addi    a0, a0, 1
    sh      a0, 2(s2)
    mv      a0, s4
    j       ty_done

# a[i]: a an array, or a reference to one; i a u32.
ty_index:
    lbu     t2, 1(s2)                   # a range, not under & or &mut: of
    andi    t2, t2, 1                   #   no size that is known, as rustc
    beqz    t2, 0f                      #   says
    lw      a0, 8(s2)
    li      a1, 0
    CALL    ty_expr
    CALL    find
    mv      s5, a0
    CALL    elem_of
    mv      s4, a0
    bnez    s4, 61f
    mv      a0, s5
    CALL    is_slice
    bnez    a0, 61f
    mv      a0, s5
    mv      a1, s2
    j       cannot_index
61: li      t2, STATE
    sw      zero, S_SINK(t2)
    lla     a1, msg_error
    CALL    wz
    lla     a1, msg_unsized
    CALL    wz
    lla     a1, text_str_type + 1
    beqz    s4, 62f
    lla     a1, msg_lbrack
    CALL    wz
    mv      a0, s4
    CALL    wtype
    lla     a1, msg_rbrack
62: CALL    wz
    lla     a1, msg_unsized_end
    CALL    wz
    lla     a1, msg_nl
    CALL    wz
    mv      a0, s2
    j       error_node
0:  lw      s4, 8(s2)
    mv      a0, s4
    li      a1, 0
    CALL    ty_expr
    mv      s5, a0
    CALL    elem_of
    bnez    a0, 1f
    mv      a0, s5
    mv      a1, s2
    j       cannot_index
1:  mv      s5, a0
    lw      a0, 12(s4)
    li      a1, TY_U32
    CALL    ty_expr
    mv      a0, s5
    j       ty_done

# cannot_index -- the error: cannot index into a value of type `a0`, at
# the node a1.
cannot_index:
    mv      s2, a0
    mv      s3, a1
    li      t2, STATE
    sw      zero, S_SINK(t2)
    lla     a1, msg_error
    CALL    wz
    lla     a1, msg_no_index
    CALL    wz
    mv      a0, s2
    CALL    wtype
    lla     a1, msg_backtick
    CALL    wz
    lla     a1, msg_nl
    CALL    wz
    mv      a0, s3
    j       error_node

# x.f(args): f a method of x's type, or of what x refers to; x given as
# self, as its self is: its value, a reference to it (`&x`), or what it
# refers to (`*x`), which the node's what more says (its lowest 2 bits:
# 0, 1, 2), and its place for a structure given back (its number and 1,
# in the rest).
#   s4 = x, then each argument   s5 = the fn   s6 = x's type, then each
#   parameter   s7 = the type the method is of
ty_method:
    lw      s4, 8(s2)
    mv      a0, s4
    li      a1, 0
    CALL    ty_expr
    CALL    find
    mv      s6, a0
    mv      s7, a0
    CALL    is_ptr                      # a reference: what it refers to
    li      t2, 1
    bne     a0, t2, 1f
    mv      a0, s6
    CALL    ptr_entry
    lw      a0, 4(a0)
    CALL    find
    mv      s7, a0
1:  mv      a0, s7                      # a &str: as_bytes() and len(); a
    CALL    is_slice                    #   slice: len()
    beqz    a0, 10f
    mv      a0, s2
    CALL    method_name
    lla     a1, text_as_bytes
    li      a2, 8
    CALL    text_is
    bnez    a0, 13f
    mv      a0, s2                      # (as_bytes_mut(), of a &mut str:
    CALL    method_name                 #   a &mut [u8])
    lla     a1, text_as_bytes
    li      a2, 12
    CALL    text_is
    beqz    a0, 12f
    mv      a0, s7
    CALL    slice_entry
    lw      t2, 4(a0)
    li      t3, SK_STRMUT
    bne     t2, t3, method_none
    li      s6, SK_REFMUT
    j       14f
13: mv      a0, s7
    CALL    slice_entry
    lw      t2, 4(a0)
    li      t3, SK_STR
    bltu    t2, t3, method_none
    li      s6, SK_REF
14: lw      a0, 12(s4)
    bnez    a0, count_args
    mv      a0, s2
    CALL    info_of
    sw      zero, 0(a0)
    li      a0, TY_U8
    mv      a1, s6
    CALL    intern_slice
    j       ty_done
12: mv      a0, s2
    CALL    method_name
    lla     a1, text_len
    li      a2, 3
    CALL    text_is
    beqz    a0, 11f
    lw      a0, 12(s4)
    bnez    a0, count_args
    mv      a0, s2
    CALL    info_of
    sw      zero, 0(a0)
    li      a0, TY_U32
    j       ty_done
10: mv      a0, s7                      # an array: len(), the compiler's own
    CALL    is_array
    beqz    a0, 11f
    mv      a0, s2
    CALL    method_name
    lla     a1, text_len
    li      a2, 3
    CALL    text_is
    beqz    a0, 11f
    lw      a0, 12(s4)
    bnez    a0, count_args
    mv      a0, s2
    CALL    info_of
    sw      zero, 0(a0)                 # (its fn: none)
    li      a0, TY_U32
    j       ty_done
11: mv      a0, s7                      # not yet known: a number is taken
    li      t2, TV_BASE                 #   for an i32, as it would be at
    bltu    a0, t2, 13f                 #   the end; else the error
    CALL    var_entry
    lw      t2, 4(a0)
    bnez    t2, 111f
    mv      a0, s4
    j       type_annot
111: li     s7, TY_I32
13: lbu     t2, 1(s2)                   # (format_args!'s fmt: of its trait
    li      t3, STATE                   #   only, S_MTRAIT)
    sw      zero, S_MTRAIT(t3)
    addi    t2, t2, -2
    bltz    t2, 131f
    slli    t2, t2, 4
    lla     t4, fmt_traits
    add     t4, t4, t2
    sw      t4, S_MTRAIT(t3)
131: mv     a0, s2                      # in an impl of its type; or a
    CALL    method_name                 #   trait's body, of a trait it has
    mv      a1, a0
    mv      a0, s7
    CALL    find_method
    li      t2, STATE
    sw      zero, S_MTRAIT(t2)
    bnez    a0, 14f
    mv      a0, s2
    CALL    method_name
    mv      a1, a0
    mv      a0, s7
    CALL    find_default
    beqz    a0, method_none
14: mv      s5, a0
    li      t2, TV_BASE                 # (a number not yet known: an i32,
    bltu    s6, t2, 141f                #   now that it has the method)
    mv      a0, s6
    li      a1, TY_I32
    mv      a2, s4
    CALL    unify
    li      s6, TY_I32
141:
    mv      a0, s2
    CALL    info_of
    sw      s5, 0(a0)
    mv      a0, s2                      # (x.f::<T>(): its types, as many
    CALL    turbo_find                  #   as f has)
    PUSH    a0
    mv      a1, a0
    mv      a0, s5
    CALL    check_given
    mv      a0, s5                      # generic (or a trait's): its call,
    CALL    needs_inst                  #   in GCALLS
    POP     a2
    beqz    a0, 15f
    mv      a0, s5
    mv      a1, s7
    CALL    new_gcall
    PUSH    a0
    mv      a0, s2
    CALL    info_of
    POP     t2
    sw      t2, 0(a0)
15: mv      a0, s5                      # its first parameter: self
    CALL    fn_params
    lw      t2, 8(a0)
    beqz    t2, method_not
    lbu     t3, 0(t2)
    li      t4, N_SELF
    bne     t3, t4, method_not
    lbu     t3, 1(t2)                   # self: 0, &self: 1, &mut self: 2
    PUSH    t2
    li      t5, 0                       # x's type a reference?
    beq     s6, s7, 2f
    li      t5, 1
    mv      a0, s6
    PUSH    t3
    PUSH    t5
    CALL    ptr_entry
    POP     t5
    POP     t3
    lw      t6, 0(a0)                   # (& or &mut)
2:  # how x is given: s6 = 0, 1, 2
    bnez    t3, 3f
    slli    s6, t5, 1                   # self: x (0), or *x (2)
    j       5f
3:  bnez    t5, 4f
    li      s6, 1                       # &self, &mut self, of x: &x
    li      t2, 2
    bne     t3, t2, 5f
    mv      a0, s4                      # &mut self: x may be changed?
    CALL    is_place_like
    beqz    a0, 5f
    mv      a0, s4
    CALL    ty_place
    bnez    a1, 5f
    mv      t3, a2
    lw      t2, 4(s4)
    lw      a1, 4(t2)
    lw      a2, 8(t2)
    li      a4, 0
    li      a5, 0
    lla     a0, msg_borrow_ref
    beqz    t3, 31f
    lla     a0, msg_borrow_mut
    lw      a3, 4(t3)
    lw      a4, 8(t3)
    lla     a5, msg_borrow_mut_end
31: j       error_at
4:  li      s6, 0                       # of a reference: x; &mut self of a
    li      t2, 2                       #   & reference: the error
    bne     t3, t2, 5f
    bnez    t6, 5f
    lla     a0, msg_borrow_ref
    lw      t2, 4(s4)
    lw      a1, 4(t2)
    lw      a2, 8(t2)
    li      a4, 0
    li      a5, 0
    j       error_at
5:  sh      s6, 2(s2)
    POP     t2                          # the other parameters, and the
    lw      s6, 12(t2)                  #   arguments
    lw      s4, 12(s4)
6:  beqz    s6, 7f
    beqz    s4, count_args
    lbu     t2, 0(s6)
    li      t3, N_PARAM
    beq     t2, t3, 61f
    mv      a0, s2
    j       not_yet
61: mv      a0, s2
    CALL    call_env
    mv      a2, a0
    lw      a0, 8(s6)
    mv      a1, s7
    CALL    resolve_in
    mv      a1, a0
    mv      a0, s4
    CALL    ty_expr
    lw      s6, 12(s6)
    lw      s4, 12(s4)
    j       6b
7:  bnez    s4, count_args
    mv      a0, s2
    CALL    call_env
    mv      a2, a0
    mv      a0, s5
    mv      a1, s7
    CALL    fn_ret_in
    mv      s6, a0
    CALL    find                        # (not yet known: it may be one)
    li      t2, TV_BASE
    bgeu    a0, t2, 72f
    CALL    is_agg
    beqz    a0, 71f
72:
    mv      a0, s6                      # a structure: its place
    CALL    new_local
    addi    a0, a0, 1
    slli    a0, a0, 2
    lhu     t2, 2(s2)
    or      a0, a0, t2
    sh      a0, 2(s2)
71: mv      a0, s6
    j       ty_done

# The errors: no method named `f` found for `T`; `f` is not a method.
method_none:
    li      t2, STATE
    sw      zero, S_SINK(t2)
    lla     a1, msg_error
    CALL    wz
    lbu     t2, 1(s2)                   # format_args!'s: as rustc says it
    beqz    t2, 1f
    li      t3, 2                       # (a fmt's: of the type it was
    bltu    t2, t3, 6f                  #   looked for in, not &T of {v})
    mv      s6, s7
6:  li      t3, 4                       # {:x} {:X} {:o} {:b}: the trait
    bgeu    t2, t3, 4f                  #   bound `T: LowerHex` is not
    lla     a1, msg_cannot_write        #   satisfied
    li      t3, 1
    beq     t2, t3, 2f
    lla     a1, msg_backtick_only
2:  CALL    wz
    mv      a0, s6
    CALL    wtype
    lla     a1, msg_backtick
    lbu     t2, 1(s2)
    li      t3, 1
    beq     t2, t3, 3f
    CALL    wz                          # `T` doesn't implement `Debug`
    lla     a1, msg_not_impl
    CALL    wz
    CALL    5f
    lla     a1, msg_backtick
3:  CALL    wz
    lla     a1, msg_nl
    CALL    wz
    mv      a0, s2
    j       error_node
4:  lla     a1, msg_trait_bound
    CALL    wz
    mv      a0, s6
    CALL    wtype
    lla     a1, msg_colon_sp
    CALL    wz
    CALL    5f
    lla     a1, msg_not_satisfied
    j       3b
5:  lbu     t2, 1(s2)                   # (the trait's name)
    addi    t2, t2, -2
    slli    t2, t2, 4
    lla     a1, fmt_traits
    add     a1, a1, t2
    lbu     a2, 15(a1)
    j       wstr
1:
    lla     a1, msg_no_method
    CALL    wz
    mv      a0, s2
    CALL    method_name
    mv      t2, a0
    lw      a1, 4(t2)
    lw      a2, 8(t2)
    CALL    wstr
    lla     a1, msg_found_for
    CALL    wz
    mv      a0, s6
    CALL    wtype
    lla     a1, msg_backtick
    CALL    wz
    lla     a1, msg_nl
    CALL    wz
    mv      a0, s2
    j       error_node
method_not:
    lla     a0, msg_not_method
    lw      t2, 4(s2)
    lw      a1, 4(t2)
    lw      a2, 8(t2)
    mv      a3, a1
    mv      a4, a2
    lla     a5, msg_not_method_end
    j       error_at

# x.f: x a structure, and f a field of it.
ty_dot:
    lw      a0, 8(s2)
    li      a1, 0
    CALL    ty_expr
    mv      a1, s2
    CALL    dot_field
    j       ty_done

# Name { field: value, ... }: each field, once, of its type; and a place
# for it, a local of no name (its number and 1, in what more of the node).
#   s4 = the path, then each field   s5 = the structure   s6 = which
#   fields are given (a bit for each)
ty_struct_lit:
    lw      s4, 8(s2)
    lw      t2, 8(s4)
    lw      t3, 12(t2)
    beqz    t3, 1f
    mv      a0, s4
    j       not_yet
1:  lw      a0, 4(t2)
    mv      s5, a0
    lbu     t3, 0(a0)                   # Self: the impl's type
    li      t4, T_KEYWORD
    bne     t3, t4, 11f
    li      t2, STATE
    lw      a0, S_SELF(t2)
    beqz    a0, 12f
    mv      s5, a0
    CALL    is_struct
    bnez    a0, 21f
12: mv      a0, s4
    j       no_self
11: CALL    find_struct
    bnez    a0, 2f
    lla     a0, msg_no_struct
    lw      a1, 4(s5)
    lw      a2, 8(s5)
    mv      a3, a1
    mv      a4, a2
    lla     a5, msg_in_scope
    j       error_at
2:  lw      a1, 8(s4)                   # (of the types given: Pair::<u8>)
    CALL    struct_given
    mv      s5, a0
    beqz    s3, 21f                     # (what it is to be, first: so that
    mv      a0, s3                      #   its fields are held to it)
    CALL    find
    CALL    is_struct
    beqz    a0, 21f
    mv      a0, s3
    mv      a1, s5
    mv      a2, s2
    CALL    unify
21: li      s6, 0
    lw      s4, 12(s4)
3:  beqz    s4, 5f
    mv      a0, s5                      # (of [T; N], N a constant generic:
    lw      a1, 4(s4)                   #   its value's type first)
    lw      a2, 8(s4)
    CALL    field_const
    PUSH    a0
    mv      a0, s5
    lw      a1, 4(s4)
    CALL    field_info
    bgez    a0, 4f
    lla     a0, msg_no_field_named      # no such field
    lw      t2, 4(s4)
    lw      a1, 4(t2)
    lw      a2, 8(t2)
    mv      a3, a1
    mv      a4, a2
    lla     a5, msg_backtick
    j       error_at
4:  li      t2, 32
    bltu    a2, t2, 41f
    mv      a0, s2
    j       not_yet
41: li      t2, 1
    sll     t2, t2, a2
    and     t3, s6, t2
    beqz    t3, 42f
    lla     a0, msg_field_twice         # given twice
    lw      t2, 4(s4)
    lw      a1, 4(t2)
    lw      a2, 8(t2)
    mv      a3, a1
    mv      a4, a2
    lla     a5, msg_field_twice_end
    j       error_at
42: or      s6, s6, t2
    PUSH    a1
    PUSH    a0
    mv      a0, s4
    CALL    info_of
    POP     t2
    sw      t2, 0(a0)                   # (its offset, at its FINFO)
    POP     a1
    POP     t2
    bnez    t2, 43f
    lw      a0, 8(s4)
    CALL    ty_expr
    j       44f
43: PUSH    a1                          # (its type found: held to it)
    lw      a0, 8(s4)
    CALL    type_of
    lw      a1, 0(a0)
    POP     a0
    lw      a2, 8(s4)
    CALL    unify
44: lw      s4, 12(s4)
    j       3b
5:  mv      a0, s5                      # each field given?
    CALL    struct_entry
    lw      a0, 0(a0)
    CALL    struct_fields
    li      t2, 1
    sll     t2, t2, a0
    addi    t2, t2, -1
    beq     s6, t2, 6f
    li      a1, 0                       # the first that is not
51: srl     t2, s6, a1
    andi    t2, t2, 1
    beqz    t2, 52f
    addi    a1, a1, 1
    j       51b
52: mv      a0, s5
    CALL    field_name
    mv      s4, a0
    li      t2, STATE
    sw      zero, S_SINK(t2)
    lla     a1, msg_error
    CALL    wz
    lla     a1, msg_missing_field
    CALL    wz
    lw      a1, 4(s4)
    lw      a2, 8(s4)
    CALL    wstr
    lla     a1, msg_missing_field_of
    CALL    wz
    mv      a0, s5
    CALL    wtype
    lla     a1, msg_backtick
    CALL    wz
    lla     a1, msg_nl
    CALL    wz
    mv      a0, s2
    j       error_node
6:  mv      a0, s5                      # its place
    CALL    new_local
    addi    a0, a0, 1
    sh      a0, 2(s2)
    mv      a0, s5
    j       ty_done

ty_number:
    lw      t2, 4(s2)                   # its suffix: u8 u16 u32 u64 i8 ...
    lbu     t2, 1(t2)
    beqz    t2, 1f
    lla     t3, suffix_types
    add     t3, t3, t2
    lbu     a0, 0(t3)
    j       ty_done
1:  li      a0, 1                       # a number: of a type to be found
    CALL    new_var
    j       ty_done

ty_path:
    lw      t2, 8(s2)                   # its one segment
    lw      t3, 12(t2)
    beqz    t3, 1f
    mv      a0, s2
    j       not_yet
1:  lw      s4, 4(t2)                   # the name
    mv      a0, s4
    CALL    lookup
    beqz    a0, 2f
    lw      s5, 4(a0)                   # a local: its slot, and type
    lw      s6, 8(a0)
    mv      a0, s2
    CALL    info_of
    addi    s5, s5, 1
    sw      s5, 0(a0)
    mv      a0, s6
    j       ty_done
2:  mv      a0, s4                      # a constant generic (N, of const
    CALL    const_gen                   #   N: u32): its value, at its
    beqz    a0, 20f                     #   FINFO (CONSTGEN and it)
    addi    a0, a0, -1
    li      t2, CONSTGEN
    add     s5, a0, t2
    PUSH    a1
    mv      a0, s2
    CALL    info_of
    sw      s5, 0(a0)
    POP     a0
    lw      a0, 8(a0)                   # of its type
    CALL    resolve_type
    j       ty_done
20: mv      a0, s4                      # a constant
    CALL    find_const
    beqz    a0, 21f
    mv      s5, a0
    CALL    ty_const
    mv      a0, s2
    CALL    info_of
    sw      s5, 0(a0)                   # (its FINFO: the constant)
    mv      a0, s5
    CALL    type_of
    lw      a0, 0(a0)
    j       ty_done
21: mv      a0, s4                      # a structure of no fields (struct
    CALL    find_struct                 #   Name;): as Name {}, which the
    beqz    a0, 22f                     #   node is made, once
    lbu     t2, 1(a0)
    beqz    t2, 22f
    mv      a0, s2
    CALL    copy_tree
    li      t2, N_STRUCT_LIT
    sb      t2, 0(s2)
    sw      a0, 8(s2)
    j       ty_struct_lit
22: mv      a0, s4                      # a fn is not a value
    CALL    find_fn_tok
    mv      t2, a0
    lla     a0, msg_no_value
    lla     a5, msg_in_scope
    beqz    t2, 3f
    lla     a0, msg_fn_value
    lla     a5, msg_backtick
3:  lw      a1, 4(s4)
    lw      a2, 8(s4)
    mv      a3, a1
    mv      a4, a2
    j       error_at

ty_block:
    li      t2, STATE                   # its scope: what is declared in it
    lw      s4, S_SCOPES(t2)            #   is let go at its end
    lw      t3, S_SLOTS(t2)             # (its first local, kept)
    PUSH    t3
    lw      s5, 8(s2)                   # each statement
    li      s6, TY_UNIT                 # the last one's type
1:  beqz    s5, 4f
    lbu     t2, 0(s5)
    li      t3, N_LET
    bne     t2, t3, 2f
    mv      a0, s5
    CALL    ty_let
    li      s6, TY_UNIT
    j       3f
2:  li      a1, 0
    lw      t2, 12(s5)                  # the last, and the block's value?
    bnez    t2, 21f
    lhu     t2, 2(s2)
    andi    t2, t2, 1
    beqz    t2, 21f
    mv      a1, s3
21: mv      a0, s5
    CALL    ty_expr
    mv      s6, a0
3:  lw      s5, 12(s5)
    j       1b
4:  li      t2, STATE
    sw      s4, S_SCOPES(t2)
    POP     t3                          # format_args!'s (fmt_spec): the room
    lhu     t4, 2(s2)                   #   of its locals let go, for those
    andi    t4, t4, 2                   #   after it to have (LMARKS)
    beqz    t4, 5f
    lw      t4, S_SLOTS(t2)
    beq     t4, t3, 5f
    slli    t5, t4, 2
    li      t6, LMARKS
    add     t5, t5, t6
    li      t6, LMARKS_END
    bgeu    t5, t6, scopes_full
    addi    t3, t3, 1
    lw      t6, 0(t5)
    beqz    t6, 41f
    bleu    t6, t3, 5f
41: sw      t3, 0(t5)
    lw      t6, S_LMARKS(t2)
    addi    t4, t4, 1
    bleu    t4, t6, 5f
    sw      t4, S_LMARKS(t2)
5:  lhu     t2, 2(s2)
    andi    t2, t2, 1
    mv      a0, s6
    bnez    t2, ty_done                 # its value: its last expression's
    mv      a0, s6
    CALL    find
    li      t2, TY_NEVER
    beq     a0, t2, ty_done             # one that does not end: never
    li      a0, TY_UNIT
    j       ty_done

ty_unary:
    lbu     s4, 1(s2)
    lw      s5, 8(s2)                   # what it is of
    li      t2, SY_BANG
    bne     s4, t2, 1f
    mv      a0, s5
    li      a1, TY_BOOL
    CALL    ty_expr
    li      a0, TY_BOOL
    j       ty_done
1:  li      t2, SY_MINUS
    beq     s4, t2, 2f
    li      t2, SY_TILDE
    beq     s4, t2, 2f
    li      t2, SY_STAR
    beq     s4, t2, 4f
    lbu     t2, 0(s5)                   # & &mut of a range: a slice
    li      t3, N_INDEX
    bne     t2, t3, 0f
    lbu     t2, 1(s5)
    andi    t2, t2, 1
    bnez    t2, ty_range
0:  mv      a0, s5                      # & &mut: of a place, or of a value
    CALL    is_place_like               #   in a place of its own
    beqz    a0, 5f
    mv      a0, s5
    CALL    ty_place
    mv      s6, a0
    li      t2, SY_AMPMUT
    bne     s4, t2, 6f
    bnez    a1, 6f
    mv      t3, a2                      # &mut of what may not be changed
    lw      t2, 4(s5)
    lw      a1, 4(t2)
    lw      a2, 8(t2)
    li      a4, 0
    li      a5, 0
    lla     a0, msg_borrow_ref
    beqz    t3, 31f
    lla     a0, msg_borrow_mut
    lw      a3, 4(t3)
    lw      a4, 8(t3)
    lla     a5, msg_borrow_mut_end
31: j       error_at
5:  mv      a0, s5
    li      a1, 0
    CALL    ty_expr
    mv      s6, a0
    CALL    find
    CALL    is_agg
    bnez    a0, 6f
    mv      a0, s6                      # (a number, or the like: its place)
    CALL    new_local
    addi    a0, a0, 1
    sh      a0, 2(s2)
6:  li      a0, PK_REF
    li      t2, SY_AMPMUT
    bne     s4, t2, 61f
    li      a0, PK_REFMUT
61: mv      a1, s6
    CALL    intern_ptr
    j       ty_done
4:  mv      a0, s5                      # *p
    li      a1, 0
    CALL    ty_expr
    mv      a1, s2
    CALL    deref_type
    j       ty_done
2:  mv      a0, s5
    mv      a1, s3
    CALL    ty_expr
    mv      s6, a0
    mv      a1, s2
    CALL    need_int
    mv      a0, s6
    j       ty_done

# &a[i..j] (s5 the range, s4 & or &mut): a slice of what a is (an
# array, or a reference to one, or a slice, or a &str: a &str), i and j
# u32s; in a place of its own (in what more of the &).
#   s6 = a   s7 = may it be changed
ty_range:
    lw      s6, 8(s5)
    mv      a0, s6
    CALL    is_place_like
    beqz    a0, 1f
    mv      a0, s6
    CALL    ty_place
    j       2f
1:  mv      a0, s6
    li      a1, 0
    CALL    ty_expr
    li      a1, 1
2:  mv      s7, a1
    CALL    find
    PUSH    a0
    CALL    is_ptr                      # a reference: what it refers to
    POP     t2
    li      t3, 1
    bne     a0, t3, 3f
    mv      a0, t2
    CALL    ptr_entry
    lw      s7, 0(a0)                   # (&mut: may be changed)
    lw      a0, 4(a0)
    CALL    find
    mv      t2, a0
3:  PUSH    t2
    mv      a0, t2
    CALL    is_array
    POP     t2
    beqz    a0, 4f
    mv      a0, t2
    CALL    arr_entry
    lw      a0, 0(a0)
    li      a1, SK_REF
    j       6f
4:  PUSH    t2
    mv      a0, t2
    CALL    is_slice
    POP     t2
    bnez    a0, 5f
    mv      a0, t2
    mv      a1, s5
    j       cannot_index
5:  mv      a0, t2                      # a slice: of its kind (&mut: may be
    CALL    slice_entry                 #   changed; &str: a &str)
    lw      a1, 4(a0)
    lw      a0, 0(a0)
    li      t3, SK_REFMUT
    sub     t3, a1, t3
    seqz    s7, t3
    li      t3, SK_STR                  # of a &str, a &mut str: a &str;
    bltu    a1, t3, 6f                  #   and &mut of a &mut str, a &mut
    mv      t4, a1                      #   str (of a &str: the error)
    li      a1, SK_STR
    li      t3, SY_AMPMUT
    bne     s4, t3, 7f
    li      a1, SK_STRMUT
    beq     t4, a1, 7f
    j       69f
6:  li      a1, SK_REF                  # & or &mut
    li      t3, SY_AMPMUT
    bne     s4, t3, 7f
    li      a1, SK_REFMUT
    bnez    s7, 7f
    lbu     t2, 0(s6)                   # &mut of what may not be changed:
    li      t3, N_PATH                  #   a local array not declared
    bne     t2, t3, 69f                 #   mutable; or behind a &
    mv      a0, s6
    CALL    type_of
    lw      a0, 0(a0)
    CALL    find
    CALL    is_array
    beqz    a0, 69f
    lw      t2, 4(s6)
    lw      a1, 4(t2)
    lw      a2, 8(t2)
    mv      a3, a1
    mv      a4, a2
    lla     a0, msg_borrow_mut
    lla     a5, msg_borrow_mut_end
    j       error_at
69: lla     a0, msg_borrow_ref
    lw      t2, 4(s6)
    lw      a1, 4(t2)
    lw      a2, 8(t2)
    li      a4, 0
    li      a5, 0
    j       error_at
7:  CALL    intern_slice
    mv      s7, a0
    mv      a0, s5
    CALL    type_of
    sw      s7, 0(a0)
    lw      s6, 12(s6)                  # i and j: u32s
71: beqz    s6, 72f
    mv      a0, s6
    li      a1, TY_U32
    CALL    ty_expr
    lw      s6, 12(s6)
    j       71b
72: mv      a0, s7                      # its place
    CALL    new_local
    addi    a0, a0, 1
    sh      a0, 2(s2)
    mv      a0, s7
    j       ty_done

ty_binary:
    lbu     s4, 1(s2)                   # the operator
    lw      s5, 8(s2)                   # its left, and its right after
    li      t2, SY_ANDAND
    beq     s4, t2, 5f
    li      t2, SY_OROR
    beq     s4, t2, 5f
    li      t2, SY_EQEQ
    beq     s4, t2, 4f
    li      t2, SY_NE
    beq     s4, t2, 4f
    li      t2, SY_LT
    beq     s4, t2, 3f
    li      t2, SY_GT
    beq     s4, t2, 3f
    li      t2, SY_LE
    beq     s4, t2, 3f
    li      t2, SY_GE
    beq     s4, t2, 3f
    li      t2, SY_SHL
    beq     s4, t2, 2f
    li      t2, SY_SHR
    beq     s4, t2, 2f
    mv      a0, s5                      # + - * / % & | ^: one type, a number
    mv      a1, s3
    CALL    ty_expr
    mv      s6, a0
    lw      a0, 12(s5)
    mv      a1, s6
    CALL    ty_expr
    mv      s6, a0
    mv      a1, s2
    CALL    need_int
    mv      a0, s6
    j       ty_done
2:  mv      a0, s5                      # << >>: a number, by a number
    mv      a1, s3
    CALL    ty_expr
    mv      s6, a0
    mv      a1, s2
    CALL    need_int
    lw      a0, 12(s5)
    li      a1, 0
    CALL    ty_expr
    lw      a1, 12(s5)
    CALL    need_int
    mv      a0, s6
    j       ty_done
3:  mv      a0, s5                      # < > <= >=: of two numbers
    li      a1, 0
    CALL    ty_expr
    mv      s6, a0
    mv      a1, s2
    CALL    need_int
    lw      a0, 12(s5)
    mv      a1, s6
    CALL    ty_expr
    li      a0, TY_BOOL
    j       ty_done
4:  mv      a0, s5                      # == !=: of two of one type, a
    li      a1, 0                       #   number or a bool
    CALL    ty_expr
    mv      s6, a0
    lw      a0, 12(s5)
    mv      a1, s6
    CALL    ty_expr
    mv      a0, s6
    CALL    find
    mv      s6, a0
    li      t2, TY_BOOL
    beq     s6, t2, 41f
    CALL    is_int
    bnez    a0, 41f
    mv      a0, s6
    CALL    is_ptr
    li      t2, 2
    beq     a0, t2, 41f
    li      t2, STATE
    sw      zero, S_SINK(t2)
    lla     a1, msg_error
    CALL    wz
    lla     a1, msg_binop
    CALL    wz
    lw      t2, 4(s2)
    lw      a1, 4(t2)
    lw      a2, 8(t2)
    CALL    wstr
    lla     a1, msg_binop_type
    CALL    wz
    mv      a0, s6
    CALL    wtype
    lla     a1, msg_backtick
    CALL    wz
    lla     a1, msg_nl
    CALL    wz
    mv      a0, s2
    j       error_node
41: li      a0, TY_BOOL
    j       ty_done
5:  mv      a0, s5                      # && ||: of two bools
    li      a1, TY_BOOL
    CALL    ty_expr
    lw      a0, 12(s5)
    li      a1, TY_BOOL
    CALL    ty_expr
    li      a0, TY_BOOL
    j       ty_done

ty_assign:
    lbu     s4, 1(s2)                   # = += ...
    lw      s5, 8(s2)                   # what is assigned to: a place
    mv      a0, s5
    CALL    ty_place
    mv      s6, a0
    bnez    a1, 3f                      # may it be changed?
    li      t2, SY_EQ                   # (= to a let of no value: given it;
    bne     s4, t2, 0f                  #   once, as init_check sees)
    mv      a0, s5
    CALL    tracked_local
    bgez    a0, 3f
0:  mv      t3, a2                      # (the local that keeps it from it)
    lw      t2, 4(s5)                   # (where: the place)
    lw      a1, 4(t2)
    lw      a2, 8(t2)
    li      a4, 0
    li      a5, 0
    lla     a0, msg_assign_ref          # behind a &
    beqz    t3, 2f
    lla     a0, msg_assign_twice
    lla     a5, msg_backtick
    lbu     t2, 0(s5)
    li      t4, N_PATH
    beq     t2, t4, 1f
    lla     a0, msg_assign_field
    lla     a5, msg_assign_field_end
    li      t4, N_INDEX
    bne     t2, t4, 1f
    lla     a0, msg_assign_elem
1:  lw      a3, 4(t3)
    lw      a4, 8(t3)
2:  j       error_at
3:
    li      t2, SY_EQ
    beq     s4, t2, 5f
    mv      a0, s6                      # an operator and =: a number
    mv      a1, s2
    CALL    need_int
    li      t2, SY_SHLEQ
    beq     s4, t2, 4f
    li      t2, SY_SHREQ
    beq     s4, t2, 4f
    j       5f
4:  lw      a0, 12(s5)                  # <<= >>=: by any number
    li      a1, 0
    CALL    ty_expr
    lw      a1, 12(s5)
    CALL    need_int
    mv      a0, s6
    j       ty_done
5:  lw      a0, 12(s5)
    mv      a1, s6
    CALL    ty_expr
    mv      a0, s6
    j       ty_done

ty_ternary:
    lw      s4, 8(s2)                   # the condition
    mv      a0, s4
    li      a1, TY_BOOL
    CALL    ty_expr
    lw      s4, 12(s4)                  # the first branch
    mv      a0, s4
    mv      a1, s3
    CALL    ty_expr
    mv      s5, a0
    lw      s4, 12(s4)                  # the second, if any
    beqz    s4, 1f
    mv      a0, s4
    mv      a1, s5
    CALL    ty_expr
    j       ty_done
1:  mv      a0, s5                      # none: the first's type, and its 0
    CALL    find
    li      t2, TY_NEVER
    bne     a0, t2, 2f
    li      a0, TY_UNIT
    j       ty_done
2:  mv      a0, s5
    j       ty_done

ty_loop:
    li      a0, 0                       # what break gives: a type to find
    CALL    new_var
    li      t2, STATE
    lw      t3, S_LOOPS(t2)
    addi    t4, t3, 8
    li      t5, LOOPS_END
    bgtu    t4, t5, loops_full
    sw      a0, 0(t3)
    sw      zero, 4(t3)                 # broken out of, yet?
    sw      t4, S_LOOPS(t2)
    mv      s4, t3
    lw      a0, 8(s2)
    li      a1, 0
    CALL    ty_expr
    li      t2, STATE
    sw      s4, S_LOOPS(t2)
    lw      t2, 4(s4)
    lw      a0, 0(s4)
    bnez    t2, ty_done
    li      a0, TY_NEVER                # none: it does not end
    j       ty_done

ty_break:
    li      t2, STATE
    lw      t3, S_LOOPS(t2)
    li      t4, LOOPS
    bne     t3, t4, 1f
    lla     a0, msg_break_outside
    lw      t2, 4(s2)
    lw      a1, 4(t2)
    lw      a2, 8(t2)
    li      a4, 0
    li      a5, 0
    j       error_at
1:  addi    s4, t3, -8                  # the loop it is in
    li      t2, 1
    sw      t2, 4(s4)
    lw      a0, 8(s2)
    beqz    a0, 2f
    lw      a1, 0(s4)
    CALL    ty_expr
2:  li      a0, TY_NEVER
    j       ty_done

ty_return:
    lw      a0, 8(s2)
    beqz    a0, 1f
    li      t2, STATE
    lw      a1, S_RET(t2)
    CALL    ty_expr
    j       2f
1:  li      t2, STATE
    lw      a0, S_RET(t2)
    li      a1, TY_UNIT
    mv      a2, s2
    CALL    unify
2:  li      a0, TY_NEVER
    j       ty_done

ty_call:
    lw      s4, 8(s2)                   # what is called: a fn, by its name;
    lbu     t2, 0(s4)                   #   or of an impl, T::f
    li      t3, N_PATH
    bne     t2, t3, 9f
    li      s7, 0                       # (Self, as the fn has it)
    lw      t2, 8(s4)
    lw      t3, 12(t2)
    beqz    t3, 12f
    lw      t4, 12(t3)                  # T::f
    bnez    t4, 9f
    PUSH    t3
    PUSH    t2
    lw      a0, 4(t2)                   # T: Self, or a structure (of the
    lbu     t4, 0(a0)                   #   types given, Pair::<u8>::f)
    li      t5, T_KEYWORD
    bne     t4, t5, 13f
    lw      t4, 8(t2)                   # (Self::<..>: rustc's error, type
    lla     a0, msg_targs_self          #   arguments are not allowed on
    mv      a1, t4                      #   self type)
    bnez    t4, error_node_msg
    li      t2, STATE
    lw      a0, S_SELF(t2)
    bnez    a0, 14f
    mv      a0, s4
    j       no_self
13: mv      s5, a0                      # (a generic in scope: its type;
    CALL    genv_find                   #   T::<..>, rustc's error, type
    beqz    a0, 132f                    #   arguments are not allowed on
    lw      t2, 0(sp)                   #   type parameter `T`)
    lw      t4, 8(t2)
    beqz    t4, 14f
    li      t2, STATE
    sw      zero, S_SINK(t2)
    lla     a1, msg_error
    CALL    wz
    lla     a1, msg_targs_param
    CALL    wz
    lw      a1, 4(s5)
    lw      a2, 8(s5)
    CALL    wstr
    lla     a1, msg_backtick
    CALL    wz
    lla     a1, msg_nl
    CALL    wz
    lw      t2, 0(sp)
    lw      a0, 8(t2)
    j       error_node
132: mv     a0, s5
    CALL    find_struct
    bnez    a0, 131f
    lla     a0, msg_no_type
    lw      a1, 4(s5)
    lw      a2, 8(s5)
    mv      a3, a1
    mv      a4, a2
    lla     a5, msg_in_scope
    j       error_at
131: lw     a1, 0(sp)
    CALL    struct_given
14: mv      s7, a0
    POP     t2
    POP     t3
    lw      s5, 4(t3)                   # f
    mv      a0, s7
    mv      a1, s5
    CALL    find_method
    bnez    a0, 1f
    li      t2, STATE                   # no function or associated item
    sw      zero, S_SINK(t2)            #   named `f` found for `T`
    lla     a1, msg_error
    CALL    wz
    lla     a1, msg_no_assoc
    CALL    wz
    lw      a1, 4(s5)
    lw      a2, 8(s5)
    CALL    wstr
    lla     a1, msg_found_for
    CALL    wz
    mv      a0, s7
    CALL    wtype
    lla     a1, msg_backtick
    CALL    wz
    lla     a1, msg_nl
    CALL    wz
    mv      a0, s2
    j       error_node
12: lw      s5, 4(t2)                   # the name
    mv      a0, s5
    CALL    find_fn_tok
    bnez    a0, 1f
    lla     a0, msg_no_fn
    lw      a1, 4(s5)
    lw      a2, 8(s5)
    mv      a3, a1
    mv      a4, a2
    lla     a5, msg_in_scope
    j       error_at
1:  mv      s5, a0                      # the fn
    mv      a0, s2
    CALL    info_of
    sw      s5, 0(a0)
    mv      a0, s5                      # (f::<T>: as many as f has)
    mv      a1, s4
    CALL    check_given
    mv      a0, s5                      # generic (or a trait's): its call,
    CALL    needs_inst                  #   in GCALLS
    beqz    a0, 11f
    mv      a0, s5
    mv      a1, s7
    mv      a2, s4
    CALL    new_gcall
    PUSH    a0
    mv      a0, s2
    CALL    info_of
    POP     t2
    sw      t2, 0(a0)
11: mv      a0, s5                      # its parameters, and the arguments
    CALL    fn_params
    lw      s6, 8(a0)
    lw      s4, 12(s4)
2:  beqz    s6, 3f
    beqz    s4, count_args
    lbu     t2, 0(s6)
    li      t3, N_PARAM
    beq     t2, t3, 21f
    mv      a0, s6                      # self, given as it is: T::f(x)
    mv      a1, s7
    CALL    self_type
    j       22f
21: mv      a0, s2
    CALL    call_env
    beqz    a0, 23f
    PUSH    a0                          # of [T; N], N a constant generic:
    lw      a1, 0(a0)                   #   the argument's type first, and
    lw      a0, 8(s6)                   #   N, T, taken from it
    CALL    const_arr
    beqz    a0, 24f
    mv      a0, s4
    li      a1, 0
    CALL    ty_expr
    mv      a1, a0
    lw      a0, 8(s6)
    lw      a2, 0(sp)
    CALL    match_type
    POP     a2
    lw      a0, 8(s6)
    mv      a1, s7
    CALL    resolve_in
    PUSH    a0
    mv      a0, s4
    CALL    type_of
    lw      a1, 0(a0)
    POP     a0
    mv      a2, s4
    CALL    unify
    j       25f
24: POP     a0
23: mv      a2, a0
    lw      a0, 8(s6)
    mv      a1, s7
    CALL    resolve_in
22: mv      a1, a0
    mv      a0, s4
    CALL    ty_expr
25: lw      s6, 12(s6)
    lw      s4, 12(s4)
    j       2b
3:  bnez    s4, count_args
    mv      a0, s2
    CALL    call_env
    mv      a2, a0
    mv      a0, s5
    mv      a1, s7
    CALL    fn_ret_in
    mv      s6, a0
    CALL    find                        # (not yet known: it may be one)
    li      t2, TV_BASE
    bgeu    a0, t2, 32f
    CALL    is_agg
    beqz    a0, 31f
32:
    mv      a0, s6                      # a structure: its place
    CALL    new_local
    addi    a0, a0, 1
    sh      a0, 2(s2)
31: mv      a0, s6
    j       ty_done
9:  mv      a0, s2
    j       not_yet

ty_cast:
    lw      s4, 8(s2)
    mv      a0, s4
    li      a1, 0
    CALL    ty_expr
    CALL    find
    mv      s6, a0                      # from s6
    lw      a0, 12(s4)
    CALL    resolve_type
    mv      s5, a0                      # to s5
    CALL    is_ptr
    beqz    a0, 2f
    mv      a0, s6                      # to a pointer: from a pointer, or a
    CALL    is_ptr                      #   number
    bnez    a0, 9f
    mv      a0, s6
    CALL    is_int
    bnez    a0, 9f
    j       8f
2:  mv      a0, s5                      # to a number: from a number, a
    CALL    is_int                      #   bool, or a raw pointer
    beqz    a0, 8f
    mv      a0, s6
    CALL    is_int
    bnez    a0, 9f
    li      t2, TY_BOOL
    beq     s6, t2, 9f
    mv      a0, s6
    CALL    is_ptr
    li      t2, 2
    beq     a0, t2, 9f
8:  li      t2, STATE                   # non-primitive cast: `A` as `B`
    sw      zero, S_SINK(t2)
    lla     a1, msg_error
    CALL    wz
    lla     a1, msg_cast
    CALL    wz
    mv      a0, s6
    CALL    wtype
    lla     a1, msg_cast_as
    CALL    wz
    mv      a0, s5
    CALL    wtype
    lla     a1, msg_backtick
    CALL    wz
    lla     a1, msg_nl
    CALL    wz
    mv      a0, s2
    j       error_node
9:  mv      a0, s6                      # (a number not yet known: a number;
    li      t2, TV_BASE                 #   to a pointer, an address: a u32)
    bltu    a0, t2, 91f
    mv      a1, s4
    CALL    need_int
    mv      a0, s5
    CALL    is_ptr
    beqz    a0, 91f
    mv      a0, s6
    li      a1, TY_U32
    mv      a2, s4
    CALL    unify
91: mv      a0, s5
    j       ty_done

ty_done:
    beqz    s3, 1f
    PUSH    a0                          # a slice to be, of a reference to
    CALL    try_coerce                  #   an array: made one
    POP     t2
    bnez    a0, 1f
    mv      a0, t2
    mv      a1, a0
    mv      a0, s3
    mv      a2, s2
    CALL    unify
1:  mv      s4, a0
    mv      a0, s2
    CALL    type_of
    sw      s4, 0(a0)
    mv      a0, s4
    POP     s7
    POP     s6
    POP     s5
    POP     s4
    POP     s3
    POP     s2
    RET

# ty_place -- the place that the node a0 is: a local, x.f, *p: a0 = its
# type; a1 = 1 if it may be changed; a2 = the name (its token) of the local
# that, not being mutable, keeps it from being changed (0 if it is behind a
# & or a *const that does).
ty_place:
    PUSH    s2
    PUSH    s3
    mv      s2, a0
    lbu     t2, 0(s2)
    li      t3, N_PATH
    beq     t2, t3, 1f
    li      t3, N_DOT
    beq     t2, t3, 2f
    li      t3, N_INDEX
    beq     t2, t3, 5f
    li      t3, N_UNARY
    bne     t2, t3, 8f
    lbu     t2, 1(s2)
    li      t3, SY_STAR
    beq     t2, t3, 4f
8:  mv      a0, s2
    j       not_yet
5:  lw      a0, 8(s2)                   # a[i]: of a's place, or through a
    CALL    is_place_like               #   reference
    beqz    a0, 51f
    lw      a0, 8(s2)
    CALL    ty_place
    j       52f
51: lw      a0, 8(s2)
    li      a1, 0
    CALL    ty_expr
    li      a1, 1
    li      a2, 0
52: PUSH    a1
    PUSH    a2
    mv      s3, a0
    CALL    find
    CALL    is_ptr
    POP     a2
    POP     a1
    li      t2, 1
    bne     a0, t2, 53f
    mv      a0, s3
    CALL    find
    CALL    ptr_entry
    lw      a1, 0(a0)
    li      a2, 0
53: PUSH    a1
    PUSH    a2
    mv      a0, s3
    CALL    elem_of
    bnez    a0, 54f
    mv      a0, s3
    mv      a1, s2
    j       cannot_index
54: PUSH    a0
    mv      a0, s3                      # a slice: &mut [T] may be changed
    CALL    find
    mv      s3, a0
    CALL    is_slice
    beqz    a0, 55f
    mv      a0, s3
    CALL    slice_entry
    lw      t2, 4(a0)
    POP     a0
    POP     t3
    POP     t4
    li      t3, SK_REFMUT
    sub     t2, t2, t3
    seqz    t2, t2
    PUSH    t2                          # (as a1)
    PUSH    zero                        # (as a2)
    j       56f
55: POP     a0
56: mv      s3, a0
    lw      a0, 8(s2)                   # i: a u32
    lw      a0, 12(a0)
    li      a1, TY_U32
    CALL    ty_expr
    mv      a0, s2
    CALL    type_of
    sw      s3, 0(a0)
    mv      a0, s3
    POP     a2
    POP     a1
    j       9f
1:  lw      t2, 8(s2)
    lw      t3, 12(t2)
    beqz    t3, 11f
    mv      a0, s2
    j       not_yet
11: lw      s3, 4(t2)                   # the name
    mv      a0, s3
    CALL    lookup
    bnez    a0, 12f
    lla     a0, msg_no_value
    lw      a1, 4(s3)
    lw      a2, 8(s3)
    mv      a3, a1
    mv      a4, a2
    lla     a5, msg_in_scope
    j       error_at
12: mv      s3, a0
    mv      a0, s2
    CALL    info_of
    lw      t2, 4(s3)
    addi    t2, t2, 1
    sw      t2, 0(a0)
    mv      a0, s2
    CALL    type_of
    lw      t2, 8(s3)
    sw      t2, 0(a0)
    lw      a0, 8(s3)
    lw      a1, 12(s3)
    lw      a2, 0(s3)
    j       9f
2:  lw      a0, 8(s2)                   # x.f: of x's place, or through a
    CALL    is_place_like               #   reference
    beqz    a0, 21f
    lw      a0, 8(s2)
    CALL    ty_place
    j       22f
21: lw      a0, 8(s2)                   # (x a value: a place of its own)
    li      a1, 0
    CALL    ty_expr
    li      a1, 1
    li      a2, 0
22: PUSH    a1
    PUSH    a2
    mv      s3, a0
    CALL    find
    CALL    is_ptr
    POP     a2
    POP     a1
    li      t2, 1
    bne     a0, t2, 23f
    mv      a0, s3                      # through a reference: & or &mut
    CALL    find
    CALL    ptr_entry
    lw      a1, 0(a0)
    li      a2, 0
23: PUSH    a1
    PUSH    a2
    mv      a0, s3
    mv      a1, s2
    CALL    dot_field
    POP     a2
    POP     a1
    j       9f
4:  lw      a0, 8(s2)                   # *p: p a pointer
    li      a1, 0
    CALL    ty_expr
    mv      a1, s2
    CALL    deref_type
    mv      s3, a0
    mv      a0, s2
    CALL    type_of
    sw      s3, 0(a0)
    lw      a0, 8(s2)                   # (may be changed through &mut and
    CALL    type_of                     #   *mut)
    lw      a0, 0(a0)
    CALL    find
    CALL    ptr_entry
    lw      a1, 0(a0)
    andi    a1, a1, 1
    li      a2, 0
    mv      a0, s3
9:  POP     s3
    POP     s2
    RET

# deref_type -- a0 = what the type a0 points to; or the error, at the node
# a1, if it is no pointer.
deref_type:
    PUSH    s2
    PUSH    s3
    mv      s3, a1
    CALL    find
    mv      s2, a0
    CALL    is_ptr
    beqz    a0, 1f
    mv      a0, s2
    CALL    ptr_entry
    lw      a0, 4(a0)
    POP     s3
    POP     s2
    RET
1:  li      t2, STATE
    sw      zero, S_SINK(t2)
    lla     a1, msg_error
    CALL    wz
    lla     a1, msg_type_q
    CALL    wz
    mv      a0, s2
    CALL    wtype
    lla     a1, msg_no_deref
    CALL    wz
    lla     a1, msg_nl
    CALL    wz
    mv      a0, s3
    j       error_node

# dot_field -- the field that the node a1 (x.f) names, of the type a0
# (x's): a0 = its type; its offset at the node's FINFO, its type at its
# FTYPES.  Or the error.
dot_field:
    PUSH    s2
    PUSH    s3
    mv      s3, a1
    CALL    find
    mv      s2, a0
    CALL    is_ptr                      # a reference: to what it refers to
    li      t2, 1
    bne     a0, t2, 0f
    mv      a0, s2
    CALL    ptr_entry
    lw      a0, 4(a0)
    CALL    find
    mv      s2, a0
0:  mv      a0, s2
    CALL    is_struct
    beqz    a0, 1f
    mv      a0, s2
    lw      a1, 4(s3)
    CALL    field_info
    bltz    a0, 1f
    PUSH    a1
    PUSH    a0
    mv      a0, s3
    CALL    info_of
    POP     t2
    sw      t2, 0(a0)
    mv      a0, s3
    CALL    type_of
    POP     a1
    sw      a1, 0(a0)
    mv      a0, a1
    POP     s3
    POP     s2
    RET
1:  li      t2, STATE                   # no field f on type T
    sw      zero, S_SINK(t2)
    lla     a1, msg_error
    CALL    wz
    lla     a1, msg_no_field
    CALL    wz
    lw      t2, 4(s3)
    lw      a1, 4(t2)
    lw      a2, 8(t2)
    CALL    wstr
    lla     a1, msg_on_type
    CALL    wz
    mv      a0, s2
    CALL    wtype
    lla     a1, msg_backtick
    CALL    wz
    lla     a1, msg_nl
    CALL    wz
    mv      a0, s3
    j       error_node

# --- pointers ---

# is_ptr -- a0 = 1 if the type a0 (as found) is a pointer: 2 if a raw one.
is_ptr:
    li      t2, TY_PTR0
    bltu    a0, t2, 1f
    li      t2, TY_ARR0
    bgeu    a0, t2, 1f
    addi    a0, a0, -TY_PTR0
    slli    a0, a0, 3
    li      t2, PTRS
    add     a0, a0, t2
    lw      a0, 0(a0)
    srli    a0, a0, 1                   # (& &mut: 0; *const *mut: 1)
    addi    a0, a0, 1
    RET
1:  li      a0, 0
    RET

# ptr_entry -- a0 = the entry in PTRS of the pointer type a0: +0 which,
# +4 what it points to.  (It changes t2 only.)
ptr_entry:
    addi    a0, a0, -TY_PTR0
    slli    a0, a0, 3
    li      t2, PTRS
    add     a0, a0, t2
    RET

# intern_ptr -- a0 = the pointer type of the kind a0 (PK_*) to the type a1:
# each held once.
intern_ptr:
    li      t2, STATE
    lw      t3, S_NPTRS(t2)
    li      t4, PTRS
    li      t5, 0
1:  bgeu    t5, t3, 2f
    lw      t6, 0(t4)
    bne     t6, a0, 11f
    lw      t6, 4(t4)
    beq     t6, a1, 3f
11: addi    t4, t4, 8
    addi    t5, t5, 1
    j       1b
2:  li      t6, PTRS_END
    bgeu    t4, t6, tvars_full
    sw      a0, 0(t4)
    sw      a1, 4(t4)
    addi    t3, t3, 1
    sw      t3, S_NPTRS(t2)
3:  li      a0, TY_PTR0
    add     a0, a0, t5
    RET

# --- arrays ---

# is_array -- a0 = 1 if the type a0 (as found) is an array.
is_array:
    li      t2, TY_ARR0
    bltu    a0, t2, 1f
    li      t2, TY_SLICE0
    bgeu    a0, t2, 1f
    li      a0, 1
    RET
1:  li      a0, 0
    RET

# is_agg -- a0 = 1 if a value of the type a0 is worked out to its place,
# and copied where it is kept: a structure, an array.
is_agg:
    PUSH    s2
    mv      s2, a0
    CALL    is_struct
    bnez    a0, 1f
    mv      a0, s2
    CALL    is_array
    bnez    a0, 1f
    mv      a0, s2
    CALL    is_slice
    bnez    a0, 1f
    mv      a0, s2
    CALL    is_wide
1:  POP     s2
    RET

# is_wide -- a0 = 1 if the type a0 (as found) is of 64 bits: held, as a
# structure is, at its place (docs/stdlib.md 4.2).
is_wide:
    li      t2, TY_I64
    beq     a0, t2, 1f
    li      t2, TY_U64
    beq     a0, t2, 1f
    li      a0, 0
    RET
1:  li      a0, 1
    RET

# node_wide -- a0 = 1 if the node a0's type, found, is of 64 bits.
node_wide:
    CALL    type_of
    lw      a0, 0(a0)
    CALL    final_type
    j       is_wide

# wide_places -- each node under the node a0 that makes a 64-bit number
# (a number written, + and the like, - and ~ of one, as): a place of its
# own, for it (its number and 1, in what more of the node; 0 if it is not
# of 64 bits).  And each field's offset (x.f, Name { f: v }), at its
# FINFO.  Once the fn's types are found.
wide_places:
    PUSH    s2
    PUSH    s3
    mv      s2, a0
    lbu     t2, 0(s2)
    li      t3, N_DOT                   # x.f: f's offset, now that x's type
    bne     t2, t3, 2f                  #   is found (of a generic one, it
    lw      a0, 8(s2)                   #   may not have been before)
    CALL    type_of
    lw      a0, 0(a0)
    CALL    final_type
    mv      s3, a0
    CALL    is_ptr
    li      t2, 1
    bne     a0, t2, 11f
    mv      a0, s3
    CALL    ptr_entry
    lw      a0, 4(a0)
    CALL    final_type
    mv      s3, a0
11: mv      a0, s3
    CALL    is_struct
    beqz    a0, 5f
    mv      a0, s3
    lw      a1, 4(s2)
    CALL    field_info
    bltz    a0, 5f
    PUSH    a0
    mv      a0, s2
    CALL    info_of
    POP     t2
    sw      t2, 0(a0)
    j       5f
2:  li      t3, N_STRUCT_LIT            # Name { f: v }: each f's offset,
    bne     t2, t3, 3f                  #   likewise
    mv      a0, s2
    CALL    type_of
    lw      a0, 0(a0)
    CALL    final_type
    PUSH    a0
    lw      s3, 8(s2)
    lw      s3, 12(s3)
21: beqz    s3, 22f
    lw      a0, 0(sp)
    lw      a1, 4(s3)
    CALL    field_info
    PUSH    a0
    mv      a0, s3
    CALL    info_of
    POP     t2
    sw      t2, 0(a0)
    lw      s3, 12(s3)
    j       21b
22: POP     t2
    j       5f
3:  lbu     t2, 0(s2)
    li      t3, N_NUMBER
    beq     t2, t3, 1f
    li      t3, N_CAST
    beq     t2, t3, 1f
    li      t3, N_BINARY
    beq     t2, t3, 1f
    li      t3, N_UNARY
    bne     t2, t3, 5f
    lbu     t2, 1(s2)
    li      t3, SY_MINUS
    beq     t2, t3, 1f
    li      t3, SY_TILDE
    bne     t2, t3, 5f
1:  sh      zero, 2(s2)
    mv      a0, s2
    CALL    type_of
    lw      a0, 0(a0)
    CALL    final_type
    PUSH    a0
    CALL    is_wide
    POP     t2
    beqz    a0, 5f
    mv      a0, t2
    CALL    new_local
    addi    a0, a0, 1
    sh      a0, 2(s2)
5:  lw      s2, 8(s2)
6:  beqz    s2, 9f
    mv      a0, s2
    CALL    wide_places
    lw      s2, 12(s2)
    j       6b
9:  POP     s3
    POP     s2
    RET

# is_slice -- a0 = 1 if the type a0 (as found) is a slice: &[T], &mut [T],
# &str.
is_slice:
    li      t2, TY_SLICE0
    bltu    a0, t2, 1f
    li      t2, TV_BASE
    bgeu    a0, t2, 1f
    li      a0, 1
    RET
1:  li      a0, 0
    RET

# slice_entry -- a0 = the entry in SLICES of the slice type a0: +0 what it
# is of, +4 which.  (It changes t2 only.)
slice_entry:
    li      t2, TY_SLICE0
    sub     a0, a0, t2
    slli    a0, a0, 3
    li      t2, SLICES
    add     a0, a0, t2
    RET

# intern_slice -- a0 = the slice type of a0, which a1 (SK_*): each held
# once.
intern_slice:
    li      t2, STATE
    lw      t3, S_NSLICES(t2)
    li      t4, SLICES
    li      t5, 0
1:  bgeu    t5, t3, 2f
    lw      t6, 0(t4)
    bne     t6, a0, 11f
    lw      t6, 4(t4)
    beq     t6, a1, 3f
11: addi    t4, t4, 8
    addi    t5, t5, 1
    j       1b
2:  li      t6, SLICES_END
    bgeu    t4, t6, tvars_full
    sw      a0, 0(t4)
    sw      a1, 4(t4)
    addi    t3, t3, 1
    sw      t3, S_NSLICES(t2)
3:  li      a0, TY_SLICE0
    add     a0, a0, t5
    RET

# arr_entry -- a0 = the entry in ARRS of the array type a0: +0 what it is
# of, +4 how many.  (It changes t2 only.)
arr_entry:
    li      t2, TY_ARR0
    sub     a0, a0, t2
    slli    a0, a0, 3
    li      t2, ARRS
    add     a0, a0, t2
    RET

# intern_arr -- a0 = the type [a0; a1]: each held once.
intern_arr:
    li      t2, STATE
    lw      t3, S_NARRS(t2)
    li      t4, ARRS
    li      t5, 0
1:  bgeu    t5, t3, 2f
    lw      t6, 0(t4)
    bne     t6, a0, 11f
    lw      t6, 4(t4)
    beq     t6, a1, 3f
11: addi    t4, t4, 8
    addi    t5, t5, 1
    j       1b
2:  li      t6, ARRS_END
    bgeu    t4, t6, tvars_full
    sw      a0, 0(t4)
    sw      a1, 4(t4)
    addi    t3, t3, 1
    sw      t3, S_NARRS(t2)
3:  li      a0, TY_ARR0
    add     a0, a0, t5
    RET

# literal_count -- a0 = the count that the node a0 is: a number written
# (as a u32); or an expression of constants, a u32, worked out
# (const_num), its types found as a constant's are (a local is found, for
# const_num to say it is not a constant, as rustc does); or the error.
literal_count:
    PUSH    s2
    mv      s2, a0
    lbu     t2, 0(s2)
    li      t3, N_NUMBER
    beq     t2, t3, 1f
    li      a1, TY_U32
    CALL    ty_expr
    mv      a0, s2
    CALL    finalize
    mv      a0, s2
    CALL    check_numbers
    mv      a0, s2
    CALL    const_num
    POP     s2
    RET
1:  CALL    type_of
    li      t2, TY_U32
    sw      t2, 0(a0)
    mv      a0, s2
    li      a1, 0
    CALL    number_value
    POP     s2
    RET

# mul32 -- a0 = a0 * a1 (the machine has no multiply).
mul32:
    mv      t2, a0
    li      a0, 0
1:  beqz    a1, 2f
    andi    t3, a1, 1
    beqz    t3, 3f
    add     a0, a0, t2
3:  slli    t2, t2, 1
    srli    a1, a1, 1
    j       1b
2:  RET

# elem_of -- a0 = what the array type a0 is of, or what a reference to
# an array refers to is of; 0 if it is neither.  a1 = how many.
elem_of:
    PUSH    s2
    CALL    find
    mv      s2, a0
    CALL    is_ptr
    li      t2, 1
    bne     a0, t2, 1f
    mv      a0, s2
    CALL    ptr_entry
    lw      a0, 4(a0)
    CALL    find
    mv      s2, a0
1:  mv      a0, s2
    CALL    is_slice                    # a slice: what of (not &str); its
    beqz    a0, 3f                      #   length not known: 0
    mv      a0, s2
    CALL    slice_entry
    lw      t2, 4(a0)
    li      t3, SK_STR
    li      a1, 0
    lw      a0, 0(a0)
    bltu    t2, t3, 2f
    li      a0, 0
    j       2f
3:  mv      a0, s2
    CALL    is_array
    beqz    a0, 2f
    mv      a0, s2
    CALL    arr_entry
    lw      a1, 4(a0)
    lw      a0, 0(a0)
2:  POP     s2
    RET

# is_place_like -- a0 = 1 if the node a0 is what has a place: a local, x.f,
# a[i], *p.
is_place_like:
    lbu     t2, 0(a0)
    li      t3, N_DOT
    beq     t2, t3, 1f
    li      t3, N_INDEX
    beq     t2, t3, 1f
    li      t3, N_UNARY
    bne     t2, t3, 2f
    lbu     t2, 1(a0)
    li      t3, SY_STAR
    beq     t2, t3, 1f
    j       3f
2:  li      t3, N_PATH
    bne     t2, t3, 3f
    lw      t2, 8(a0)                   # a local: one segment, in scope
    lw      t3, 12(t2)
    bnez    t3, 3f
    lw      a0, 4(t2)
    PUSH    s2
    CALL    lookup
    POP     s2
    snez    a0, a0
    RET
1:  li      a0, 1
    RET
3:  li      a0, 0
    RET

# --- structures ---

# find_struct -- a0 = the structure of the program named by the token a0,
# or 0.
find_struct:
    PUSH    s2
    PUSH    s3
    mv      s3, a0
    li      t2, STATE
    lw      t2, S_ROOT(t2)
    lw      s2, 8(t2)
1:  beqz    s2, 3f
    lbu     t2, 0(s2)
    li      t3, N_STRUCT
    bne     t2, t3, 2f
    lw      a0, 4(s2)
    mv      a1, s3
    CALL    same_text
    bnez    a0, 3f
2:  lw      s2, 12(s2)
    j       1b
3:  mv      a0, s2
    POP     s3
    POP     s2
    RET

# struct_type -- a0 = the type of the structure a0 (its node): its entry
# in STRUCTS, made if there is none.  A generic one: of types not yet
# known, new ones (Pair { .. }, Pair::new: found as Rust finds them).
struct_type:
    PUSH    s2
    PUSH    s3
    mv      s2, a0
    addi    sp, sp, -16
    sw      zero, 0(sp)
    sw      zero, 4(sp)
    sw      zero, 8(sp)
    sw      zero, 12(sp)
    CALL    generics_of
    beqz    a0, 2f
    lw      s3, 8(a0)                   # each N_GPARAM: a type not yet known
    li      t2, 0
1:  beqz    s3, 2f
    PUSH    t2
    li      a0, 0
    CALL    new_var
    POP     t2
    li      t3, 16
    bgeu    t2, t3, 11f
    add     t3, sp, t2
    sw      a0, 0(t3)
11: addi    t2, t2, 4
    lw      s3, 12(s3)
    j       1b
2:  mv      a0, s2
    mv      a1, sp
    CALL    struct_type_args
    addi    sp, sp, 16
    POP     s3
    POP     s2
    RET

# struct_given -- a0 = the type of the structure a0 (its node), named by
# the segment a1: of the types given after its `::<` (Pair::<u8>::new,
# Pair::<u8> { .. }), each held to its generic, if it gives them; as
# many as it has, or rustc's error.  Else as struct_type.
#   s2 = the segment   s3 = the type   s4 = each given   s5 = each of
#   the entry's types
struct_given:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    PUSH    s5
    mv      s2, a1
    mv      s5, a0
    CALL    struct_type
    mv      s3, a0
    lw      s4, 8(s2)
    beqz    s4, 9f
    mv      a0, s5                      # as many as it takes?
    CALL    generics_of
    li      t3, 0
    beqz    a0, 2f
    lw      t2, 8(a0)
1:  beqz    t2, 2f
    addi    t3, t3, 1
    lw      t2, 12(t2)
    j       1b
2:  li      t4, 0
    mv      t2, s4
3:  beqz    t2, 4f
    addi    t4, t4, 1
    lw      t2, 12(t2)
    j       3b
4:  mv      s4, t4
    bne     t3, t4, struct_takes_error
    lw      s4, 8(s2)
    li      t2, TY_STRUCT0              # its entry's types: each held to
    sub     t2, s3, t2                  #   what is given
    slli    t2, t2, 6
    li      s5, STRUCTS + 20
    add     s5, s5, t2
5:  beqz    s4, 9f
    mv      a0, s4
    CALL    resolve_type
    mv      a1, a0
    lw      a0, 0(s5)
    mv      a2, s4
    CALL    unify
    addi    s5, s5, 4
    lw      s4, 12(s4)
    j       5b
9:  mv      a0, s3
    POP     s5
    POP     s4
    POP     s3
    POP     s2
    RET

# generics_of -- a0 = the N_GENERICS of the item (fn, struct, impl,
# trait) a0, or 0.
generics_of:
    lw      a0, 8(a0)
    beqz    a0, 1f
    lbu     t2, 0(a0)
    li      t3, N_GENERICS
    beq     t2, t3, 1f
    li      a0, 0
1:  RET

# struct_type_args -- a0 = the type of the structure a0 (its node), of the
# types at a1 (4 words: one for each of its generics, 0 after): its entry
# in STRUCTS, made if there is none.
#   s2 = the node   s3 = the types   s4 = each entry   s5 = which
struct_type_args:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    PUSH    s5
    mv      s2, a0
    mv      s3, a1
    li      t2, STATE
    lw      t6, S_NSTRUCTS(t2)
    li      s4, STRUCTS
    li      s5, 0
1:  bgeu    s5, t6, 3f
    lw      t2, 0(s4)
    bne     t2, s2, 2f
    lw      t2, 20(s4)
    lw      t3, 0(s3)
    bne     t2, t3, 2f
    lw      t2, 24(s4)
    lw      t3, 4(s3)
    bne     t2, t3, 2f
    lw      t2, 28(s4)
    lw      t3, 8(s3)
    bne     t2, t3, 2f
    lw      t2, 32(s4)
    lw      t3, 12(s3)
    beq     t2, t3, 4f
2:  addi    s4, s4, 64
    addi    s5, s5, 1
    j       1b
3:  li      t2, TY_PTR0 - TY_STRUCT0    # a new one
    bgeu    s5, t2, tvars_full
    li      t2, STRUCTS_END
    bgeu    s4, t2, tvars_full
    li      t2, 0
31: add     t3, s4, t2
    sw      zero, 0(t3)
    addi    t2, t2, 4
    li      t3, 64
    bltu    t2, t3, 31b
    sw      s2, 0(s4)
    mv      a0, s2
    CALL    generics_of
    sw      a0, 16(s4)
    lw      t2, 0(s3)
    sw      t2, 20(s4)
    lw      t2, 4(s3)
    sw      t2, 24(s4)
    lw      t2, 8(s3)
    sw      t2, 28(s4)
    lw      t2, 12(s3)
    sw      t2, 32(s4)
    li      t2, STATE
    addi    t3, s5, 1
    sw      t3, S_NSTRUCTS(t2)
4:  li      a0, TY_STRUCT0
    add     a0, a0, s5
    POP     s5
    POP     s4
    POP     s3
    POP     s2
    RET

# struct_entry -- a0 = the entry in STRUCTS of the structure type a0.
struct_entry:
    addi    a0, a0, -TY_STRUCT0
    slli    a0, a0, 6
    li      t2, STRUCTS
    add     a0, a0, t2
    RET

# is_struct -- a0 = 1 if the type a0 (as found) is a structure.
is_struct:
    li      t2, TY_STRUCT0
    bltu    a0, t2, 1f
    li      t2, TY_PTR0
    bgeu    a0, t2, 1f
    li      a0, 1
    RET
1:  li      a0, 0
    RET

# struct_fields -- a0 = how many fields the structure a0 (its node) has.
struct_fields:
    lw      t2, 8(a0)
    li      a0, 0
1:  beqz    t2, 2f
    lbu     t3, 0(t2)
    li      t4, N_FIELD
    bne     t3, t4, 11f
    addi    a0, a0, 1
11: lw      t2, 12(t2)
    j       1b
2:  RET

# field_name -- a0 = the name (its token) of the field a1 (0 the first) of
# the structure type a0.
field_name:
    CALL    struct_entry
    lw      t2, 0(a0)
    lw      t2, 8(t2)
1:  lbu     t3, 0(t2)
    li      t4, N_FIELD
    bne     t3, t4, 2f
    beqz    a1, 3f
    addi    a1, a1, -1
2:  lw      t2, 12(t2)
    j       1b
3:  lw      a0, 4(t2)
    RET

# field_info -- the field of the structure type a0 that the token a1
# names: a0 = its offset (-1: none), a1 = its type, a2 = which field it
# is (0 the first).  Each at a multiple of its alignment, in order
# (docs/stdlib.md 3.4).
#   s2 = the next field   s3 = the name   s4 = the offset   s5 = which
field_info:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    PUSH    s5
    PUSH    s6
    mv      s3, a1
    PUSH    a0
    CALL    final_type                  # (that it does not hold itself)
    CALL    layout
    POP     a0
    CALL    struct_entry
    mv      s6, a0
    lw      s2, 0(a0)
    lw      s2, 8(s2)
    li      s4, 0
    li      s5, 0
1:  beqz    s2, 8f
    lbu     t2, 0(s2)
    li      t3, N_FIELD
    bne     t2, t3, 3f
    lw      a0, 8(s2)                   # (of its generics' types)
    li      a1, 0
    addi    a2, s6, 16
    CALL    resolve_in
    PUSH    a0
    CALL    align_of
    addi    t2, a0, -1                  # the offset, aligned
    add     s4, s4, t2
    not     t2, t2
    and     s4, s4, t2
    lw      a0, 4(s2)
    mv      a1, s3
    CALL    same_text
    POP     a1
    bnez    a0, 7f
    mv      a0, a1
    CALL    size_of
    add     s4, s4, a0
    addi    s5, s5, 1
3:  lw      s2, 12(s2)
    j       1b
7:  mv      a0, s4
    mv      a2, s5
    j       9f
8:  li      a0, -1
9:  POP     s6
    POP     s5
    POP     s4
    POP     s3
    POP     s2
    RET

# layout -- the size and the alignment of the structure type a0, found
# once: or the error, if it holds itself.
layout:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    PUSH    s5
    CALL    struct_entry
    mv      s2, a0
    lw      t2, 12(s2)
    li      t3, 2
    beq     t2, t3, 9f
    beqz    t2, 1f
    lla     a0, msg_recursive           # it holds itself
    lw      t2, 0(s2)
    lw      t2, 4(t2)
    lw      a1, 4(t2)
    lw      a2, 8(t2)
    mv      a3, a1
    mv      a4, a2
    lla     a5, msg_recursive_end
    j       error_at
1:  li      t2, 1
    sw      t2, 12(s2)
    lw      s3, 0(s2)
    lw      s3, 8(s3)
    li      s4, 0                       # the offset
    li      s5, 1                       # the alignment: the most of any
2:  beqz    s3, 4f
    lbu     t2, 0(s3)
    li      t3, N_FIELD
    bne     t2, t3, 3f
    lw      a0, 8(s3)                   # (of its generics' types)
    li      a1, 0
    addi    a2, s2, 16
    CALL    resolve_in
    PUSH    a0
    CALL    align_of
    bleu    a0, s5, 21f
    mv      s5, a0
21: addi    t2, a0, -1
    add     s4, s4, t2
    not     t2, t2
    and     s4, s4, t2
    POP     a0
    CALL    size_of
    add     s4, s4, a0
3:  lw      s3, 12(s3)
    j       2b
4:  addi    t2, s5, -1                  # its size: a multiple of it
    add     s4, s4, t2
    not     t2, t2
    and     s4, s4, t2
    sw      s4, 4(s2)
    sw      s5, 8(s2)
    li      t2, 2
    sw      t2, 12(s2)
9:  POP     s5
    POP     s4
    POP     s3
    POP     s2
    RET

# size_of, align_of -- a0 = the size, the alignment, of the type a0 (as
# found to be).
size_of:
    PUSH    s2
    CALL    final_type
    mv      s2, a0
    li      t2, TY_SLICE0               # a slice: two words
    li      a0, 8
    bgeu    s2, t2, 2f
    li      t2, TY_ARR0                 # an array: N of what it is of
    mv      a0, s2
    bltu    s2, t2, 3f
    CALL    arr_entry
    lw      t2, 4(a0)
    PUSH    t2
    lw      a0, 0(a0)
    CALL    size_of
    POP     a1
    CALL    mul32
    j       2f
3:  li      t2, TY_PTR0                 # a pointer: a word
    li      a0, 4
    bgeu    s2, t2, 2f
    mv      a0, s2
    CALL    is_struct
    beqz    a0, 1f
    mv      a0, s2
    CALL    layout
    mv      a0, s2
    CALL    struct_entry
    lw      a0, 4(a0)
    j       2f
1:  lla     t2, type_size
    add     t2, t2, s2
    lbu     a0, 0(t2)
2:  POP     s2
    RET

align_of:
    PUSH    s2
    CALL    final_type
    mv      s2, a0
    li      t2, TY_SLICE0               # a slice: a word
    li      a0, 4
    bgeu    s2, t2, 2f
    li      t2, TY_ARR0                 # an array: as what it is of
    mv      a0, s2
    bltu    s2, t2, 3f
    CALL    arr_entry
    lw      a0, 0(a0)
    CALL    align_of
    j       2f
3:  li      t2, TY_PTR0                 # a pointer: a word
    li      a0, 4
    bgeu    s2, t2, 2f
    mv      a0, s2
    CALL    is_struct
    beqz    a0, 1f
    mv      a0, s2
    CALL    layout
    mv      a0, s2
    CALL    struct_entry
    lw      a0, 8(a0)
    j       2f
1:  lla     t2, type_size
    add     t2, t2, s2
    lbu     a0, 0(t2)
    bnez    a0, 2f
    li      a0, 1
2:  POP     s2
    RET

# try_coerce -- the node s2, of the type a0, is to be of the type s3: if
# that is a slice, and a0 a reference to an array (of one kind, or &mut as
# &), it is made one (its place and its length kept at its FAUX): a0 = s3.
# Else a0 = 0.
try_coerce:
    PUSH    s4
    PUSH    s5
    mv      s4, a0
    mv      a0, s3
    CALL    find
    mv      s5, a0
    CALL    is_slice
    beqz    a0, 8f
    mv      a0, s4
    CALL    find
    mv      s4, a0
    CALL    is_ptr
    li      t2, 1
    bne     a0, t2, 8f
    mv      a0, s4
    CALL    ptr_entry
    lw      t3, 0(a0)                   # & (0), &mut (1)
    lw      a0, 4(a0)
    PUSH    t3
    CALL    find
    mv      s4, a0
    CALL    is_array
    POP     t3
    beqz    a0, 8f
    mv      a0, s5
    CALL    slice_entry
    lw      t2, 4(a0)                   # &[T] of &, &mut; &mut [T] of &mut
    li      t4, SK_STR                  #   (not &str, &mut str)
    bgeu    t2, t4, 8f
    bltu    t3, t2, 8f
    lw      a1, 0(a0)                   # of one type
    mv      a0, s4
    CALL    arr_entry
    lw      t2, 4(a0)
    li      t3, 0xFFFF
    bgtu    t2, t3, 8f
    PUSH    t2
    lw      a0, 0(a0)
    mv      t3, a1
    mv      a1, a0
    mv      a0, t3
    mv      a2, s2
    CALL    unify
    mv      a0, s5                      # its place, and its length
    CALL    new_local
    addi    a0, a0, 1
    POP     t2
    slli    t2, t2, 16
    or      t2, t2, a0
    mv      a0, s2
    PUSH    t2
    CALL    faux_of
    POP     t2
    sw      t2, 0(a0)
    mv      a0, s5
    j       9f
8:  li      a0, 0
9:  POP     s5
    POP     s4
    RET

# faux_of -- a0 = where the node a0's FAUX is.
faux_of:
    li      t2, TREE
    sub     a0, a0, t2
    srli    a0, a0, 2
    li      t2, FAUX
    add     a0, a0, t2
    RET

# ty_let -- let or var: its value's type, as it is to be of its own; and
# it, declared, after its value is gone through (so that `let x = x + 1`
# is of the x before).
ty_let:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    mv      s2, a0
    lhu     s4, 2(s2)                   # 1: a type, 2: a value
    lw      s3, 8(s2)
    andi    t2, s4, 1
    beqz    t2, 1f
    mv      a0, s3
    CALL    resolve_type
    lw      s3, 12(s3)
    j       2f
1:  li      a0, 0
    CALL    new_var
2:  mv      t2, a0
    PUSH    t2
    andi    t3, s4, 2
    beqz    t3, 3f
    mv      a0, s3
    mv      a1, t2
    CALL    ty_expr
3:  POP     a1                          # its type
    mv      a0, s2
    PUSH    a1
    CALL    type_of
    POP     a1
    sw      a1, 0(a0)
    lw      a0, 4(s2)
    lbu     a2, 1(s2)                   # var: mutable
    CALL    declare
    mv      s3, a0
    mv      a0, s2
    CALL    info_of
    sw      s3, 0(a0)
    andi    t2, s4, 2                   # no value: its number, for
    bnez    t2, 4f                      #   init_check
    li      t2, STATE
    lw      t3, S_UNINIT(t2)
    addi    t3, t3, 1
    sw      t3, S_UNINIT(t2)
    slli    t4, s3, 3
    li      t5, LOCALS
    add     t4, t4, t5
    slli    t3, t3, 1                   # (its number and 1, times 2; and 1
    lbu     t5, 1(s2)                   #   if it is a var)
    or      t3, t3, t5
    sw      t3, 4(t4)
4:
    POP     s4
    POP     s3
    POP     s2
    RET

# --- each local given its value before it is used (docs/stdlib.md 4.5) ---

# tracked_local -- a0 = which of the locals declared with no value the
# node a0 is (a path to it: 0 the first), or -1.
tracked_local:
    lbu     t2, 0(a0)
    li      t3, N_PATH
    bne     t2, t3, 8f
    li      t2, TREE
    sub     a0, a0, t2
    srli    a0, a0, 2
    li      t2, FINFO
    add     a0, a0, t2
    lw      a0, 0(a0)                   # its slot and 1 (or a constant, or 0)
    beqz    a0, 8f
    li      t2, STATE
    lw      t2, S_SLOTS(t2)
    bgtu    a0, t2, 8f
    addi    a0, a0, -1
    slli    a0, a0, 3
    li      t2, LOCALS
    add     a0, a0, t2
    lw      a0, 4(a0)
    srli    a0, a0, 1
    addi    a0, a0, -1
    RET
8:  li      a0, -1
    RET

# init_check -- each local declared with no value, held to be given one
# before it is used on every way to the use, and a let given one once
# (on no way twice), as rustc finds it: in the body a0.  The state at a
# point: two sets of them (bits), D those that have their value on every
# way to it, M those that may have it (on some way); at INITS, and those
# kept, after it (S_ISTACK).  A point no way comes to (after break,
# return): D all, M none.
init_check:
    li      t2, STATE
    lw      t3, S_UNINIT(t2)
    beqz    t3, 9f
    addi    t3, t3, 31
    srli    t3, t3, 5
    sw      t3, S_IW(t2)
    slli    t4, t3, 3
    li      t5, INITS
    add     t5, t5, t4
    sw      t5, S_ISTACK(t2)
    sw      zero, S_IBREAK(t2)
    sw      zero, S_IQUIET(t2)
    PUSH    a0
    li      a0, INITS                   # none, yet
    CALL    st_clear
    POP     a0
    j       ic
9:  RET

# st_clear, st_unreach -- the state a0: none; D all, M none.
st_clear:
    li      t4, 0
    j       1f
st_unreach:
    li      t4, -1
1:  li      t2, STATE
    lw      t3, S_IW(t2)
    slli    t5, t3, 2
    add     t5, t5, a0                  # (M)
2:  beqz    t3, 3f
    sw      t4, 0(a0)
    sw      zero, 0(t5)
    addi    a0, a0, 4
    addi    t5, t5, 4
    addi    t3, t3, -1
    j       2b
3:  RET

# st_copy -- the state a1, copied to a0.  st_merge -- the state a1 merged
# into a0 (D of both, M of either).  st_or_m -- a1's M put in a0's.
st_copy:
    li      t6, 0
    j       1f
st_merge:
    li      t6, 1
    j       1f
st_or_m:
    li      t6, 2
1:  li      t2, STATE
    lw      t3, S_IW(t2)
    slli    t5, t3, 2                   # (the offset of M)
2:  beqz    t3, 9f
    add     t2, a0, t5
    add     a2, a1, t5
    lw      a3, 0(a1)                   # D
    lw      a4, 0(a0)
    lw      a5, 0(a2)                   # M
    lw      a6, 0(t2)
    bnez    t6, 3f
    sw      a3, 0(a0)
    sw      a5, 0(t2)
    j       5f
3:  li      a7, 2
    beq     t6, a7, 4f
    and     a4, a4, a3
    sw      a4, 0(a0)
4:  or      a6, a6, a5
    sw      a6, 0(t2)
5:  addi    a0, a0, 4
    addi    a1, a1, 4
    addi    t3, t3, -1
    j       2b
9:  RET

# st_push -- a0 = a state kept, a copy of the one now (INITS).  st_pop --
# the last kept, let go.
st_push:
    li      t2, STATE
    lw      a0, S_ISTACK(t2)
    lw      t3, S_IW(t2)
    slli    t3, t3, 3
    add     t4, a0, t3
    li      t5, INITS_END
    bgtu    t4, t5, scopes_full
    sw      t4, S_ISTACK(t2)
    PUSH    a0
    li      a1, INITS
    CALL    st_copy
    POP     a0
    RET
st_pop:
    li      t2, STATE
    lw      t3, S_ISTACK(t2)
    lw      t4, S_IW(t2)
    slli    t4, t4, 3
    sub     t3, t3, t4
    sw      t3, S_ISTACK(t2)
    RET

# st_bit -- a0 = where the bit of the local a0 is in the state now's D
# (+ S_IW * 4: in M), a1 = its mask.
st_bit:
    li      a1, 1
    andi    t2, a0, 31
    sll     a1, a1, t2
    srli    a0, a0, 5
    slli    a0, a0, 2
    li      t2, INITS
    add     a0, a0, t2
    RET

# ic -- init_check of the node a0, from the state now (INITS) to the
# state after it.
#   s2 = the node   s3, s4, s5: as each says
ic:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    PUSH    s5
    mv      s2, a0
    lbu     t2, 0(s2)
    li      t3, N_PATH
    beq     t2, t3, ic_path
    li      t3, N_LET
    beq     t2, t3, ic_let
    li      t3, N_ASSIGN
    beq     t2, t3, ic_assign
    li      t3, N_TERNARY
    beq     t2, t3, ic_ternary
    li      t3, N_LOOP
    beq     t2, t3, ic_loop
    li      t3, N_BREAK
    beq     t2, t3, ic_break
    li      t3, N_RETURN
    beq     t2, t3, ic_return
    li      t3, N_BINARY
    bne     t2, t3, ic_each
    lbu     t2, 1(s2)                   # && ||: the right, on one way
    li      t3, SY_ANDAND
    beq     t2, t3, 1f
    li      t3, SY_OROR
    bne     t2, t3, ic_each
1:  lw      s3, 8(s2)
    mv      a0, s3
    CALL    ic
    CALL    st_push
    mv      s4, a0
    lw      a0, 12(s3)
    CALL    ic
    li      a0, INITS
    mv      a1, s4
    CALL    st_merge
    CALL    st_pop
    j       ic_done

# each child, in order
ic_each:
    lw      s3, 8(s2)
1:  beqz    s3, ic_done
    mv      a0, s3
    CALL    ic
    lw      s3, 12(s3)
    j       1b

ic_done:
    POP     s5
    POP     s4
    POP     s3
    POP     s2
    RET

# x: if it is one of them, it is to have its value
ic_path:
    mv      a0, s2
    CALL    tracked_local
    bltz    a0, ic_done
    CALL    st_bit
    lw      t2, 0(a0)
    and     t2, t2, a1
    bnez    t2, ic_done
    li      t2, STATE
    lw      t3, S_IQUIET(t2)
    bnez    t3, ic_done
    lw      t3, S_IW(t2)                # may it have it? (on some way)
    slli    t3, t3, 2
    add     a0, a0, t3
    lw      t2, 0(a0)
    and     t2, t2, a1
    lla     a5, msg_uninit_end
    beqz    t2, 1f
    lla     a5, msg_maybe_uninit_end
1:  lla     a0, msg_used_binding
    j       ic_error

# ic_error -- the error a0, the name of the path s2, a5: at s2.
ic_error:
    lw      t2, 8(s2)                   # (its segment: the name)
    lw      t2, 4(t2)
    lw      a3, 4(t2)
    lw      a4, 8(t2)
    lw      t2, 4(s2)
    lw      a1, 4(t2)
    lw      a2, 8(t2)
    j       error_at

# let x = v: v; let x: a new x, with no value (as in a loop, again)
ic_let:
    lhu     t2, 2(s2)
    andi    t3, t2, 2
    beqz    t3, 2f
    lw      a0, 8(s2)                   # its value: after its type
    andi    t3, t2, 1
    beqz    t3, 1f
    lw      a0, 12(a0)
1:  CALL    ic
    j       ic_done
2:  mv      a0, s2
    CALL    info_of
    lw      a0, 0(a0)
    slli    a0, a0, 3
    li      t2, LOCALS
    add     a0, a0, t2
    lw      a0, 4(a0)
    srli    a0, a0, 1
    addi    a0, a0, -1
    bltz    a0, ic_done
    CALL    st_bit
    not     a1, a1
    lw      t2, 0(a0)
    and     t2, t2, a1
    sw      t2, 0(a0)
    li      t2, STATE
    lw      t3, S_IW(t2)
    slli    t3, t3, 2
    add     a0, a0, t3
    lw      t2, 0(a0)
    and     t2, t2, a1
    sw      t2, 0(a0)
    j       ic_done

# x = v, x op= v: of one of them, v and then x has it (x op= v: x is used
# first); a let that may have it already: the error.  Else as each child.
ic_assign:
    lw      s3, 8(s2)
    mv      a0, s3
    CALL    tracked_local
    bltz    a0, ic_each
    mv      s4, a0
    lbu     t2, 1(s2)
    li      t3, SY_EQ
    beq     t2, t3, 1f
    mv      a0, s3
    CALL    ic
1:  lw      a0, 12(s3)
    CALL    ic
    mv      a0, s3                      # a let: none before?
    CALL    info_of
    lw      a0, 0(a0)
    addi    a0, a0, -1
    slli    a0, a0, 3
    li      t2, LOCALS
    add     a0, a0, t2
    lw      a0, 4(a0)
    andi    a0, a0, 1
    bnez    a0, 2f
    mv      a0, s4
    CALL    st_bit
    li      t2, STATE
    lw      t3, S_IW(t2)
    slli    t3, t3, 2
    add     t4, a0, t3
    lw      t2, 0(t4)
    and     t2, t2, a1
    beqz    t2, 2f
    li      t2, STATE
    lw      t3, S_IQUIET(t2)
    bnez    t3, 2f
    mv      s2, s3
    lla     a0, msg_assign_twice
    lla     a5, msg_backtick
    j       ic_error
2:  mv      a0, s4                      # it has it, now
    CALL    st_bit
    lw      t2, 0(a0)
    or      t2, t2, a1
    sw      t2, 0(a0)
    li      t2, STATE
    lw      t3, S_IW(t2)
    slli    t3, t3, 2
    add     a0, a0, t3
    lw      t2, 0(a0)
    or      t2, t2, a1
    sw      t2, 0(a0)
    j       ic_done

# c ? a : b: c; then a, and b, each from there, merged
ic_ternary:
    lw      s3, 8(s2)
    mv      a0, s3
    CALL    ic
    CALL    st_push
    mv      s4, a0
    lw      s3, 12(s3)
    mv      a0, s3
    CALL    ic
    CALL    st_push
    mv      s5, a0
    li      a0, INITS
    mv      a1, s4
    CALL    st_copy
    lw      a0, 12(s3)
    beqz    a0, 1f
    CALL    ic
1:  li      a0, INITS
    mv      a1, s5
    CALL    st_merge
    CALL    st_pop
    CALL    st_pop
    j       ic_done

# loop { body }: the body once, quietly, for what it gives a value to (as
# a second time round has them: M); then again, from there; after it,
# what its breaks have.
ic_loop:
    CALL    st_push                     # s3: the state before it
    mv      s3, a0
    CALL    st_push                     # s4: what its breaks have
    mv      s4, a0
    mv      a0, s4
    CALL    st_unreach
    li      t2, STATE
    lw      s5, S_IBREAK(t2)
    sw      s4, S_IBREAK(t2)
    lw      t3, S_IQUIET(t2)
    addi    t3, t3, 1
    sw      t3, S_IQUIET(t2)
    lw      a0, 8(s2)
    CALL    ic
    li      t2, STATE
    lw      t3, S_IQUIET(t2)
    addi    t3, t3, -1
    sw      t3, S_IQUIET(t2)
    mv      a0, s3                      # round again: as before, and what
    li      a1, INITS                   #   the first time gave values to
    CALL    st_or_m
    li      a0, INITS
    mv      a1, s3
    CALL    st_copy
    mv      a0, s4
    CALL    st_unreach
    lw      a0, 8(s2)
    CALL    ic
    li      a0, INITS
    mv      a1, s4
    CALL    st_copy
    li      t2, STATE
    sw      s5, S_IBREAK(t2)
    CALL    st_pop
    CALL    st_pop
    j       ic_done

# break v: v; what it has, to its loop's; after it, no way comes
ic_break:
    lw      a0, 8(s2)
    beqz    a0, 1f
    CALL    ic
1:  li      t2, STATE
    lw      a0, S_IBREAK(t2)
    beqz    a0, 2f
    li      a1, INITS
    CALL    st_merge
2:  li      a0, INITS
    CALL    st_unreach
    j       ic_done

# return v: v; after it, no way comes
ic_return:
    lw      a0, 8(s2)
    beqz    a0, 1f
    CALL    ic
1:  li      a0, INITS
    CALL    st_unreach
    j       ic_done

# need_int -- the type a0 is to be a number: or the error, at the node a1.
need_int:
    PUSH    s2
    PUSH    s3
    mv      s3, a1
    CALL    find
    mv      s2, a0
    li      t2, TV_BASE
    bltu    s2, t2, 1f
    mv      a0, s2                      # unknown: a number, then
    CALL    var_entry
    li      t2, 1
    sw      t2, 4(a0)
    j       2f
1:  mv      a0, s2
    CALL    is_int
    bnez    a0, 2f
    li      t2, STATE
    sw      zero, S_SINK(t2)
    lla     a1, msg_error
    CALL    wz
    lla     a1, msg_not_int
    CALL    wz
    mv      a0, s2
    CALL    wtype
    lla     a1, msg_backtick
    CALL    wz
    lla     a1, msg_nl
    CALL    wz
    mv      a0, s3
    j       error_node
2:  POP     s3
    POP     s2
    RET

count_args:
    lla     a0, msg_args_count
    lw      t2, 4(s2)
    lw      a1, 4(t2)
    lw      a2, 8(t2)
    li      a4, 0
    li      a5, 0
    j       error_at

# not_yet -- the error: what the node a0 is, is not yet compiled.
not_yet:
    lla     t2, msg_not_yet
    lw      t3, 4(a0)
    mv      a0, t2
    lw      a1, 4(t3)
    lw      a2, 8(t3)
    mv      a3, a1
    mv      a4, a2
    lla     a5, msg_not_yet_end
    j       error_at

tvars_full:
    lla     a0, msg_fn_large
    j       error_plain
scopes_full:
    lla     a0, msg_fn_large
    j       error_plain
loops_full:
    lla     a0, msg_fn_large
    j       error_plain
fixups_full:
    lla     a0, msg_fixups_full
    j       error_plain

# --- the code of a fn ---

# gen_fn -- the code of the fn a0, whose types are found: where it begins
# is kept at its FINFO, for the calls of it.
gen_fn:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    PUSH    s5
    mv      s2, a0
    CALL    frame_layout
    mv      a0, s2
    CALL    info_of
    li      t2, CTX
    lw      t3, OUT(t2)
    sw      t3, 0(a0)
    lla     a1, tpl_prologue            # s0 pushed, s0 = sp,
    li      a2, 3
    CALL    emit_tpl
    li      t2, STATE                   #   and room for the locals
    lw      a1, S_FRAME(t2)
    li      t3, 2040
    bgtu    a1, t3, 9f
    neg     a1, a1
    lla     t2, tpl_addi_sp
    lw      a0, 0(t2)
    CALL    emit_imm_i
    mv      a0, s2                      # each parameter, to its place:
    CALL    fn_params                   #   from a0 on, a register each,
    lw      s3, 8(a0)                   #   or two, for a structure of
    li      s4, 0                       #   two words (s4: the next one;
    li      s5, 0                       #   s5: the parameter's local)
1:  beqz    s3, 2f
    mv      a0, s5
    CALL    local_type
    CALL    size_of
    li      t2, 8                       # (more than two words: its place,
    bleu    a0, t2, 10f                 #   for now; copied, below)
    li      a0, 4
10: PUSH    a0
    li      a0, 0                       # its first word
    CALL    store_param
    POP     t2
    li      t3, 4
    bleu    t2, t3, 11f
    li      a0, 4                       # and its second
    CALL    store_param
    addi    s4, s4, 1
11: addi    s4, s4, 1
    addi    s5, s5, 1
    lw      s3, 12(s3)
    j       1b
2:  li      s4, 0                       # each of more than two words, from
21: bgeu    s4, s5, 3f                  #   its place (in its local's first
    mv      a0, s4                      #   word), into its local
    CALL    local_type
    CALL    size_of
    li      t2, 8
    bleu    a0, t2, 22f
    mv      s3, a0
    mv      a0, s4
    CALL    local_off
    neg     a1, a0
    PUSH    a1
    lla     t2, tpl_lw_s0
    lw      a0, 0(t2)
    CALL    emit_imm_i
    POP     a1
    lla     t2, tpl_addi_a1_s0
    lw      a0, 0(t2)
    CALL    emit_imm_i
    mv      a0, s3
    CALL    emit_copy
22: addi    s4, s4, 1
    j       21b
3:  mv      a0, s2
    CALL    fn_body
    CALL    gen_expr
    CALL    gen_return
    POP     s5
    POP     s4
    POP     s3
    POP     s2
    RET
9:  lla     a0, msg_fn_large
    j       error_plain

# store_param -- (gen_fn's) sw a<s4>, a0 + the local s5's place: or, if
# the word is the second of two, sw a<s4 + 1>.
store_param:
    PUSH    a0
    mv      a0, s5
    CALL    local_off
    POP     t2
    sub     a1, t2, a0
    mv      t3, s4
    beqz    t2, 1f
    addi    t3, t3, 1
1:  li      t4, 8
    bgeu    t3, t4, 2f
    lla     t2, tpl_sw_s0
    lw      a0, 0(t2)
    slli    t3, t3, 20
    add     a0, a0, t3
    CALL    emit_imm_s
    RET
2:  mv      a0, s2
    j       not_yet

# frame_layout -- each local of the fn its place under s0, as large as its
# type (in words), and S_FRAME how large they all are.  A local after a
# block whose locals are let go (LMARKS) has the room they had; but not
# one made once the fn's types are found (S_LATE on), which may be of a
# node in such a block: after all of them.
#   s2 = each local   s3 = where its place ends   s4 = the most
frame_layout:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    li      s2, 0
    li      s3, 0
    li      s4, 0
1:  li      t2, STATE
    lw      t2, S_SLOTS(t2)
    bgeu    s2, t2, 3f
    li      t2, STATE
    lw      t2, S_LATE(t2)
    bne     s2, t2, 10f
    mv      s3, s4
    j       11f
10: slli    t2, s2, 2                   # after such a block: where its
    li      t3, LMARKS                  #   first began
    add     t2, t2, t3
    lw      t3, 0(t2)
    beqz    t3, 11f
    addi    a0, t3, -1
    PUSH    a0
    CALL    local_type
    CALL    words_of
    POP     a1
    PUSH    a0
    mv      a0, a1
    CALL    local_off
    POP     t2
    sub     s3, a0, t2
11: mv      a0, s2
    CALL    local_type
    CALL    words_of
    add     s3, s3, a0
    bleu    s3, s4, 2f
    mv      s4, s3
2:  slli    t2, s2, 3
    li      t3, LOCALS
    add     t2, t2, t3
    sw      s3, 4(t2)
    addi    s2, s2, 1
    j       1b
3:  li      t2, STATE
    sw      s4, S_FRAME(t2)
    POP     s4
    POP     s3
    POP     s2
    RET

# words_of -- a0 = the bytes of a local of the type a0: its size, in
# words (at the least one).
words_of:
    CALL    size_of
    addi    a0, a0, 3
    andi    a0, a0, -4
    bnez    a0, 1f
    li      a0, 4
1:  RET

# local_type, local_off -- a0 = the type, the offset under s0 (its place
# is s0 - it), of the local a0.
local_type:
    slli    a0, a0, 3
    li      t2, LOCALS
    add     a0, a0, t2
    lw      a0, 0(a0)
    RET
local_off:
    slli    a0, a0, 3
    li      t2, LOCALS
    add     a0, a0, t2
    lw      a0, 4(a0)
    RET

# gen_return -- a return, a0 what it gives: sp and s0 back, and to the
# return entry.  A structure of no more than two words is given back in
# a0 and a1; a larger one, by its place (a0), whose room is let go, but
# is not written to before the caller has copied it (gen_call), as no
# store or push comes between.
gen_return:
    li      t2, STATE                   # a structure: its words, from
    lw      a0, S_RET(t2)               #   where a0 is, into a0 and a1
    CALL    final_type
    PUSH    a0
    CALL    is_agg
    POP     t2
    beqz    a0, 2f
    mv      a0, t2
    CALL    size_of
    li      t2, 8                       # (more than two words: its place,
    bgtu    a0, t2, 2f                  #   which the caller copies at once)
1:  li      t2, 4
    bleu    a0, t2, 11f
    lla     t2, tpl_lw_a1_a0
    lw      a0, 0(t2)
    li      a1, 4
    CALL    emit_imm_i
11: lla     t2, tpl_lw
    lw      a0, 0(t2)
    li      a1, 0
    CALL    emit_imm_i
2:  lla     a1, tpl_epilogue
    li      a2, 3
    CALL    emit_tpl
    li      t2, CTX
    lw      a0, OUT(t2)
    li      a1, 0
    CALL    add_fixup
    li      a0, 0x6F
    CALL    emit_word
    RET

# gen_expr -- the code of the expression a0: its value, in a0.
#   s2 = the node   s3, s4, s5: as each says
gen_expr:
    PUSH    s2
    mv      s2, a0
    CALL    faux_of
    lw      t2, 0(a0)
    bnez    t2, 1f
    mv      a0, s2                      # no coercion: as it is
    POP     s2
    j       gen_expr_raw
1:  mv      a0, s2                      # &[T; N] as &[T]: the address, and
    CALL    gen_expr_raw                #   N, in its place
    mv      a0, s2
    CALL    faux_of
    lw      a0, 0(a0)
    PUSH    a0
    slli    a0, a0, 16
    srli    a0, a0, 16
    addi    a0, a0, -1
    CALL    local_off
    neg     s2, a0
    lla     t2, tpl_sw_s0
    lw      a0, 0(t2)
    mv      a1, s2
    CALL    emit_imm_s
    POP     a0
    srli    a0, a0, 16
    CALL    emit_li_a0
    lla     t2, tpl_sw_s0
    lw      a0, 0(t2)
    addi    a1, s2, 4
    CALL    emit_imm_s
    lla     t2, tpl_addi_a0_s0
    lw      a0, 0(t2)
    mv      a1, s2
    CALL    emit_imm_i
    POP     s2
    RET

gen_expr_raw:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    PUSH    s5
    mv      s2, a0
    lbu     t2, 0(s2)
    li      t3, N_NUMBER
    beq     t2, t3, gen_number
    li      t3, N_BOOL
    beq     t2, t3, gen_bool
    li      t3, N_UNIT
    beq     t2, t3, gen_zero
    li      t3, N_PATH
    beq     t2, t3, gen_path
    li      t3, N_BLOCK
    beq     t2, t3, gen_block
    li      t3, N_UNARY
    beq     t2, t3, gen_unary
    li      t3, N_BINARY
    beq     t2, t3, gen_binary
    li      t3, N_ASSIGN
    beq     t2, t3, gen_assign
    li      t3, N_TERNARY
    beq     t2, t3, gen_ternary
    li      t3, N_LOOP
    beq     t2, t3, gen_loop
    li      t3, N_BREAK
    beq     t2, t3, gen_break
    li      t3, N_RETURN
    beq     t2, t3, gen_ret
    li      t3, N_CALL
    beq     t2, t3, gen_call
    li      t3, N_CAST
    beq     t2, t3, gen_cast
    li      t3, N_DOT
    beq     t2, t3, gen_dot
    li      t3, N_STRUCT_LIT
    beq     t2, t3, gen_struct_lit
    li      t3, N_METHOD
    beq     t2, t3, gen_method
    li      t3, N_ARRAY
    beq     t2, t3, gen_array
    li      t3, N_ARRAY_REP
    beq     t2, t3, gen_array_rep
    li      t3, N_INDEX
    beq     t2, t3, gen_index
    li      t3, N_STRING
    beq     t2, t3, gen_string
    li      t3, N_REBORROW
    beq     t2, t3, gen_reborrow
    li      t3, N_BYTE
    beq     t2, t3, gen_byte
    li      t3, N_ASM
    beq     t2, t3, gen_asm
    li      t3, N_ASMREG
    beq     t2, t3, gen_asmreg
    mv      a0, s2
    j       not_yet

# asm!: each in's value pushed, then each put in its register (lw from
# where it was pushed); the words; each out's register pushed, the first
# on top; each out, p = its register, popped (gen_asmreg).
#   s3 = how many   s4 = each child   s5 = which
gen_asm:
    li      s3, 0                       # the ins' values, pushed
    lw      s4, 8(s2)
1:  beqz    s4, 2f
    lbu     t2, 0(s4)
    li      t3, N_ASMIN
    bne     t2, t3, 11f
    lw      a0, 8(s4)
    CALL    gen_expr
    lla     a1, tpl_push
    li      a2, 2
    CALL    emit_tpl
    addi    s3, s3, 1
11: lw      s4, 12(s4)
    j       1b
2:  li      s5, 0                       # each to its register: lw x, its
    lw      s4, 8(s2)                   #   place (the last, 0(sp))
21: beqz    s4, 3f
    lbu     t2, 0(s4)
    li      t3, N_ASMIN
    bne     t2, t3, 22f
    lbu     t2, 1(s4)
    slli    t2, t2, 7
    li      a0, 0x12003                 # lw x0, 0(sp)
    or      a0, a0, t2
    sub     a1, s3, s5
    addi    a1, a1, -1
    slli    a1, a1, 2
    CALL    emit_imm_i
    addi    s5, s5, 1
22: lw      s4, 12(s4)
    j       21b
3:  beqz    s3, 31f                     # their room let go
    lla     t2, tpl_addi_sp
    lw      a0, 0(t2)
    slli    a1, s3, 2
    CALL    emit_imm_i
31: mv      a0, s2                      # the words, of its strings,
    li      a1, 1                       #   assembled
    CALL    asm_assemble
4:  li      s3, 0                       # the outs: how many
    lw      s4, 8(s2)
41: beqz    s4, 42f
    lbu     t2, 0(s4)
    li      t3, N_ASSIGN
    bne     t2, t3, 43f
    addi    s3, s3, 1
43: lw      s4, 12(s4)
    j       41b
42: beqz    s3, 9f                      # their registers pushed: the k-th
    lla     t2, tpl_addi_sp             #   at 4k(sp)
    lw      a0, 0(t2)
    slli    a1, s3, 2
    neg     a1, a1
    CALL    emit_imm_i
    li      s5, 0
    lw      s4, 8(s2)
5:  beqz    s4, 6f
    lbu     t2, 0(s4)
    li      t3, N_ASSIGN
    bne     t2, t3, 51f
    lw      t2, 8(s4)                   # (its value: the N_ASMREG)
    lw      t2, 12(t2)
    lbu     t2, 1(t2)
    slli    t2, t2, 20
    li      a0, 0x12023                 # sw x0, 0(sp)
    or      a0, a0, t2
    slli    a1, s5, 2
    CALL    emit_imm_s
    addi    s5, s5, 1
51: lw      s4, 12(s4)
    j       5b
6:  lw      s4, 8(s2)                   # each out: p = its register
61: beqz    s4, 9f
    lbu     t2, 0(s4)
    li      t3, N_ASSIGN
    bne     t2, t3, 62f
    mv      a0, s4
    CALL    gen_expr
62: lw      s4, 12(s4)
    j       61b
9:  j       gen_done

# an out's register, pushed by gen_asm: popped.
gen_asmreg:
    lla     a1, tpl_lw_sp
    li      a2, 1
    CALL    emit_tpl
    lla     a1, tpl_pop_sp
    li      a2, 1
    CALL    emit_tpl
    j       gen_done

# b'a': its byte, its escape made what it is.
gen_byte:
    lw      t2, 4(s2)
    lw      a0, 4(t2)
    addi    a0, a0, 2                   # (after b')
    CALL    escaped_byte
    CALL    emit_li_a0
    j       gen_done

# escaped_byte -- a0 = the byte that the text at a0 is: itself, or an
# escape (\n \r \t \0 \xHH; and \\ \' \" themselves); a1 = how
# many bytes of text it is.
escaped_byte:
    mv      t2, a0
    lbu     a0, 0(t2)
    li      a1, 1
    li      t3, C_BACKSLASH
    bne     a0, t3, 9f
    lbu     a0, 1(t2)
    li      a1, 2
    li      t3, 'n'
    li      t4, 10
    beq     a0, t3, 8f
    li      t3, 'r'
    li      t4, 13
    beq     a0, t3, 8f
    li      t3, 't'
    li      t4, 9
    beq     a0, t3, 8f
    li      t3, '0'
    li      t4, 0
    beq     a0, t3, 8f
    li      t3, 'x'
    bne     a0, t3, 9f
    li      a1, 4                       # \xHH
    li      t4, 0
    addi    t2, t2, 2
    li      t6, 2
1:  lbu     a0, 0(t2)
    addi    t5, a0, -'0'
    li      t3, 10
    bltu    t5, t3, 2f
    ori     t5, a0, 0x20
    addi    t5, t5, -'a' + 10
2:  slli    t4, t4, 4
    or      t4, t4, t5
    addi    t2, t2, 1
    addi    t6, t6, -1
    bnez    t6, 1b
8:  mv      a0, t4
9:  RET

# out, of format_args!, given to fmt: as ty_reborrow found it.
gen_reborrow:
    lw      a0, 8(s2)
    CALL    type_of
    lw      a0, 0(a0)
    CALL    final_type
    mv      s3, a0
    CALL    is_ptr
    li      t2, 1
    bne     a0, t2, gen_unary
    mv      a0, s3
    CALL    ptr_entry
    lw      t2, 0(a0)
    li      t3, PK_REFMUT
    bne     t2, t3, gen_unary
    lw      a0, 8(s2)
    CALL    gen_expr
    j       gen_done

# "...": its bytes, its escapes made what they are, written where it is,
# and gone around (j L; the bytes; L:); then its place: their address (by
# auipc, as all else is reached), and how many.
#   s3 = the j   s4 = where the bytes begin   s5 = how many
gen_string:
    li      t2, CTX
    lw      s3, OUT(t2)
    li      a0, 0x6F
    CALL    emit_word
    li      t2, CTX
    lw      s4, OUT(t2)
    mv      a0, s2
    CALL    string_bytes
    mv      s5, a0
    li      t2, CTX                     # L
    lw      a1, OUT(t2)
    mv      a0, s3
    PUSH    a1
    CALL    patch_j
    POP     t2                          # a0 = the bytes: auipc a0, hi; addi
    sub     t2, s4, t2                  #   a0, a0, lo
    li      t3, 0x800
    add     t3, t2, t3
    srai    t3, t3, 12
    slli    t4, t3, 12
    sub     t2, t2, t4
    PUSH    t2
    lla     t2, tpl_auipc_a0
    lw      a0, 0(t2)
    or      a0, a0, t4
    CALL    emit_word
    lla     t2, tpl_addi_a0_a0
    lw      a0, 0(t2)
    POP     a1
    CALL    emit_imm_i
    lhu     a0, 2(s2)                   # its place: the address, and how
    addi    a0, a0, -1                  #   many
    CALL    local_off
    neg     s3, a0
    lla     t2, tpl_sw_s0
    lw      a0, 0(t2)
    mv      a1, s3
    CALL    emit_imm_s
    mv      a0, s5
    CALL    emit_li_a0
    lla     t2, tpl_sw_s0
    lw      a0, 0(t2)
    addi    a1, s3, 4
    CALL    emit_imm_s
    lla     t2, tpl_addi_a0_s0
    lw      a0, 0(t2)
    mv      a1, s3
    CALL    emit_imm_i
    j       gen_done

# string_bytes -- the bytes of the string that is the node a0, its escapes
# made what they are, written, a word at a time (with 0s after the last):
# a0 = how many.
#   s2 = where it is   s3 = its end   s4 = how many   s5 = the word
string_bytes:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    PUSH    s5
    lw      t2, 4(a0)
    lw      s2, 4(t2)
    lw      s3, 8(t2)
    add     s3, s2, s3
    addi    s2, s2, 1                   # (within the quotes)
    addi    s3, s3, -1
    li      s4, 0
    li      s5, 0
1:  bgeu    s2, s3, 8f
    mv      a0, s2                      # a byte, or an escape
    CALL    escaped_byte
    add     s2, s2, a1
5:  andi    t2, s4, 3                   # the byte, into the word
    slli    t2, t2, 3
    sll     a0, a0, t2
    or      s5, s5, a0
    addi    s4, s4, 1
    andi    t2, s4, 3
    bnez    t2, 1b
    mv      a0, s5
    CALL    emit_word
    li      s5, 0
    j       1b
8:  andi    t2, s4, 3                   # what is left of the last word
    beqz    t2, 9f
    mv      a0, s5
    CALL    emit_word
9:  mv      a0, s4
    POP     s5
    POP     s4
    POP     s3
    POP     s2
    RET

# [a, b, c]: each in its place's element; a0 its place.
#   s3 = each   s4 = where the array is, under s0   s5 = the element's
gen_array:
    lhu     a0, 2(s2)
    addi    a0, a0, -1
    CALL    local_off
    mv      s4, a0
    neg     s5, a0
    lw      s3, 8(s2)
1:  beqz    s3, 3f
    mv      a0, s3
    CALL    gen_expr
    mv      a0, s3
    CALL    gen_store_at
    mv      a0, s3
    CALL    type_of
    lw      a0, 0(a0)
    CALL    size_of
    add     s5, s5, a0
    lw      s3, 12(s3)
    j       1b
3:  lla     t2, tpl_addi_a0_s0
    lw      a0, 0(t2)
    neg     a1, s4
    CALL    emit_imm_i
    j       gen_done

# gen_store_at -- the value of the node a0 (in a0), to s5(s0): stored, or
# a structure or an array copied.
gen_store_at:
    PUSH    s2
    mv      s2, a0
    CALL    node_struct
    beqz    a0, 1f
    lla     t2, tpl_addi_a1_s0
    lw      a0, 0(t2)
    mv      a1, s5
    CALL    emit_imm_i
    mv      a0, s2
    CALL    node_struct
    CALL    emit_copy
    j       2f
1:  mv      a0, s2
    CALL    type_of
    lw      a0, 0(a0)
    mv      a1, s5
    CALL    emit_store_s0
2:  POP     s2
    RET

# [v; n]: v, then n times put in the array, by a loop at run time:
#     a1 = the place; t3 = n
#   L: bnez t3, +8; j E; (store, or copy, to a1); addi a1, a1, size;
#     addi t3, t3, -1; j L
#   E: a0 = the place
gen_array_rep:
    lw      a0, 8(s2)
    CALL    gen_expr
    lhu     a0, 2(s2)
    addi    a0, a0, -1
    CALL    local_off
    mv      s4, a0
    lla     t2, tpl_addi_a1_s0
    lw      a0, 0(t2)
    neg     a1, s4
    CALL    emit_imm_i
    mv      a0, s2                      # n
    CALL    type_of
    lw      a0, 0(a0)
    CALL    final_type
    CALL    arr_entry
    lw      a0, 4(a0)
    li      a1, 28                      # t3
    CALL    emit_li
    li      t2, CTX
    lw      s3, OUT(t2)                 # L
    lla     a1, tpl_bnez_t3_8
    li      a2, 1
    CALL    emit_tpl
    li      t2, CTX
    lw      s5, OUT(t2)                 # the j to E
    li      a0, 0x6F
    CALL    emit_word
    lw      a0, 8(s2)                   # the element: stored, or copied
    CALL    node_struct
    beqz    a0, 1f
    CALL    emit_copy
    j       2f
1:  lw      a0, 8(s2)
    CALL    type_of
    lw      a0, 0(a0)
    li      a1, 0
    CALL    emit_store_a1
2:  lw      a0, 8(s2)
    CALL    type_of
    lw      a0, 0(a0)
    CALL    size_of
    mv      a1, a0
    lla     t2, tpl_addi_a1_a1
    lw      a0, 0(t2)
    CALL    emit_imm_i
    lla     a1, tpl_dec_t3
    li      a2, 1
    CALL    emit_tpl
    li      t2, CTX                     # j L
    lw      a0, OUT(t2)
    PUSH    a0
    li      a0, 0x6F
    CALL    emit_word
    POP     a0
    mv      a1, s3
    CALL    patch_j
    mv      a0, s5                      # E
    li      t2, CTX
    lw      a1, OUT(t2)
    CALL    patch_j
    lla     t2, tpl_addi_a0_s0
    lw      a0, 0(t2)
    neg     a1, s4
    CALL    emit_imm_i
    j       gen_done

# a[i]: the element's place, and its value (a structure's, an array's:
# the place).
gen_index:
    mv      a0, s2
    CALL    gen_index_addr
    mv      a0, s2
    CALL    node_struct
    bnez    a0, gen_done
    mv      a0, s2
    CALL    type_of
    lw      a0, 0(a0)
    li      a1, 0
    CALL    emit_load
    j       gen_done

# gen_index_addr -- a0 = the place of a[i], the node a0: a's place (or
# what a refers to), i checked against its length (a panic, if it is not
# less: the runtime's rt_index, a0 i and t3 the length), and i times the
# element's size added.
gen_index_addr:
    PUSH    s2
    PUSH    s3
    mv      s2, a0
    lw      a0, 8(s2)
    CALL    gen_place_or_value
    lla     a1, tpl_push
    li      a2, 2
    CALL    emit_tpl
    lw      a0, 8(s2)
    lw      a0, 12(a0)
    CALL    gen_expr
    lla     a1, tpl_pop_a1x
    li      a2, 2
    CALL    emit_tpl
    lw      a0, 8(s2)                   # the length
    CALL    type_of
    lw      a0, 0(a0)
    CALL    final_type
    PUSH    a0
    CALL    elem_of
    mv      s3, a0
    POP     a0
    PUSH    a1
    CALL    is_slice
    POP     a1
    beqz    a0, 1f
    lla     a1, tpl_slice_parts         # a slice: lw t3, 4(a1); lw a1, 0(a1)
    li      a2, 2
    CALL    emit_tpl
    j       2f
1:  mv      a0, a1
    li      a1, 28                      # li t3, the length
    CALL    emit_li
2:
    lla     a1, tpl_bltu_a0t3_8
    li      a2, 1
    CALL    emit_tpl
    li      t2, CTX                     # j rt_index
    lw      a0, OUT(t2)
    li      t2, STATE
    lw      a1, S_RT(t2)
    addi    a1, a1, RT_INDEX
    CALL    add_fixup
    li      a0, 0x6F
    CALL    emit_word
    mv      a0, s3                      # i, times the element's size
    CALL    size_of
    CALL    emit_mul_const
    lla     a1, tpl_add_a1
    li      a2, 1
    CALL    emit_tpl
    POP     s3
    POP     s2
    RET

# emit_mul_const -- a0 = a0 * the number a0: by shifts and adds (t4, t2).
emit_mul_const:
    PUSH    s2
    PUSH    s3
    mv      s2, a0
    li      t2, 1
    beq     s2, t2, 9f
    addi    t2, s2, -1                  # a power of two: one shift
    and     t2, t2, s2
    bnez    t2, 3f
    li      s3, 0
1:  srli    s2, s2, 1
    beqz    s2, 2f
    addi    s3, s3, 1
    j       1b
2:  lla     t2, tpl_slli_a0
    lw      a0, 0(t2)
    mv      a1, s3
    CALL    emit_imm_i
    j       9f
3:  lla     a1, tpl_mul_begin           # t4 = a0, a0 = 0; and for each bit
    li      a2, 2                       #   of it that is 1: a0 += t4 << it
    CALL    emit_tpl
    li      s3, 0
4:  beqz    s2, 9f
    andi    t2, s2, 1
    beqz    t2, 5f
    lla     t2, tpl_slli_t2_t4
    lw      a0, 0(t2)
    mv      a1, s3
    CALL    emit_imm_i
    lla     a1, tpl_add_t2
    li      a2, 1
    CALL    emit_tpl
5:  srli    s2, s2, 1
    addi    s3, s3, 1
    j       4b
9:  POP     s3
    POP     s2
    RET

# x.f(args): x pushed as self is (ty_method): its value, &x, or *x; then
# as a call is.
gen_method:
    lw      s3, 8(s2)
    mv      a0, s2                      # len(), of an array: its length
    CALL    info_of
    lw      t2, 0(a0)
    bnez    t2, 6f
    mv      a0, s3
    CALL    gen_expr
    mv      a0, s3
    CALL    type_of
    lw      a0, 0(a0)
    CALL    final_type
    mv      s4, a0
    CALL    is_ptr                      # (of a &x: of x, whose value is
    li      t2, 1                       #   its place, as &x's is)
    bne     a0, t2, 5f
    mv      a0, s4
    CALL    ptr_entry
    lw      a0, 4(a0)
    CALL    final_type
    mv      s4, a0
5:  mv      a0, s4
    CALL    is_slice
    beqz    a0, 7f
    mv      a0, s2                      # of a slice: as_bytes(): itself;
    CALL    method_name                 #   len(): its second word
    lla     a1, text_len
    li      a2, 3
    CALL    text_is
    beqz    a0, gen_done
    lla     t2, tpl_lw
    lw      a0, 0(t2)
    li      a1, 4
    CALL    emit_imm_i
    j       gen_done
7:  mv      a0, s4
    CALL    elem_of
    mv      a0, a1
    CALL    emit_li_a0
    j       gen_done
6:  lhu     s4, 2(s2)
    andi    s4, s4, 3
    li      t2, 1
    bne     s4, t2, 2f
    mv      a0, s3                      # &x: its place, or a structure's
    CALL    has_place
    beqz    a0, 1f
    mv      a0, s3
    CALL    gen_place
    j       4f
1:  mv      a0, s3
    CALL    gen_expr
    mv      a0, s2
    CALL    recv_temp
    beqz    a0, 4f
    lla     a1, tpl_push                # a value: put on the stack, for
    li      a2, 2                       #   the call (and let go after)
    CALL    emit_tpl
    lla     a1, tpl_mv_a0_sp
    li      a2, 1
    CALL    emit_tpl
4:  li      a0, 0
    CALL    push_words
    j       5f
2:  mv      a0, s3
    CALL    gen_expr
    bnez    s4, 3f
    mv      a0, s3                      # x: as it is
    CALL    node_struct
    CALL    push_words
    j       5f
3:  mv      a0, s3                      # *x: the structure x refers to
    CALL    type_of
    lw      a0, 0(a0)
    CALL    final_type
    CALL    ptr_entry
    lw      a0, 4(a0)
    CALL    size_of
    CALL    push_words
5:  mv      s4, a0
    lw      s3, 12(s3)
    j       gen_call_args

# method_name -- a0 = the token that names the method of the N_METHOD a0:
# its own; or, made by format_args!, write_str's or fmt's (lower_format).
method_name:
    lbu     t2, 1(a0)
    bnez    t2, 1f
    lw      a0, 4(a0)
    RET
1:  li      a0, STATE + S_TOK_WS
    li      t3, 1
    beq     t2, t3, 2f
    li      a0, STATE + S_TOK_FMT
2:  RET

# recv_temp -- a0 = 1 if the call a0 is of a method, given &x, x a value
# with no place (not a structure's): x put on the stack.
recv_temp:
    PUSH    s2
    mv      s2, a0
    lbu     t2, 0(s2)
    li      t3, N_METHOD
    bne     t2, t3, 8f
    CALL    info_of
    lw      t2, 0(a0)
    beqz    t2, 8f
    lhu     t2, 2(s2)
    andi    t2, t2, 3
    li      t3, 1
    bne     t2, t3, 8f
    lw      a0, 8(s2)
    CALL    has_place
    bnez    a0, 8f
    lw      a0, 8(s2)
    CALL    node_struct
    bnez    a0, 8f
    li      a0, 1
    j       9f
8:  li      a0, 0
9:  POP     s2
    RET

# push_words -- the value in a0, pushed: if a0 is 0, a0 itself; else the
# words of the a0 bytes at a0, if they are no more than 8, or a0 (their
# place: the fn copies them, gen_fn) if they are more.  a0 = how many
# words.
push_words:
    PUSH    s2
    mv      s2, a0
    beqz    s2, 3f
    li      t2, 8                       # more than two words: its place
    bgtu    s2, t2, 3f
    li      t2, 4
    bleu    s2, t2, 1f
    lla     t2, tpl_lw_a1_a0
    lw      a0, 0(t2)
    li      a1, 4
    CALL    emit_imm_i
1:  lla     t2, tpl_lw
    lw      a0, 0(t2)
    li      a1, 0
    CALL    emit_imm_i
    lla     a1, tpl_push
    li      a2, 2
    CALL    emit_tpl
    li      a0, 1
    li      t2, 4
    bleu    s2, t2, 8f
    lla     a1, tpl_mv_a0_a1
    li      a2, 1
    CALL    emit_tpl
    lla     a1, tpl_push
    li      a2, 2
    CALL    emit_tpl
    li      a0, 2
    j       8f
3:  lla     a1, tpl_push
    li      a2, 2
    CALL    emit_tpl
    li      a0, 1
8:  POP     s2
    RET

# x.f: x's place, and f in it: its value, or, a structure, its place.
gen_dot:
    lw      a0, 8(s2)
    CALL    gen_expr
    mv      a0, s2
    CALL    info_of
    lw      s3, 0(a0)                   # its offset
    mv      a0, s2
    CALL    node_struct
    beqz    a0, 1f
    beqz    s3, gen_done
    lla     t2, tpl_addi_a0_a0
    lw      a0, 0(t2)
    mv      a1, s3
    CALL    emit_imm_i
    j       gen_done
1:  mv      a0, s2
    CALL    type_of
    lw      a0, 0(a0)
    mv      a1, s3
    CALL    emit_load
    j       gen_done

# Name { f: v, ... }: each value, in its place's field; a0 its place.
gen_struct_lit:
    lhu     a0, 2(s2)
    addi    a0, a0, -1
    CALL    local_off
    mv      s4, a0                      # its place: s0 - s4
    lw      s3, 8(s2)                   # each field
    lw      s3, 12(s3)
1:  beqz    s3, 3f
    lw      a0, 8(s3)
    CALL    gen_expr
    mv      a0, s3
    CALL    info_of
    lw      s5, 0(a0)                   # the field's offset
    sub     s5, s5, s4
    lw      a0, 8(s3)
    CALL    node_struct
    beqz    a0, 2f
    lla     t2, tpl_addi_a1_s0          # a structure: copied there
    lw      a0, 0(t2)
    mv      a1, s5
    CALL    emit_imm_i
    lw      a0, 8(s3)
    CALL    node_struct
    CALL    emit_copy
    j       21f
2:  lw      a0, 8(s3)
    CALL    type_of
    lw      a0, 0(a0)
    mv      a1, s5
    CALL    emit_store_s0
21: lw      s3, 12(s3)
    j       1b
3:  lla     t2, tpl_addi_a0_s0
    lw      a0, 0(t2)
    neg     a1, s4
    CALL    emit_imm_i
    j       gen_done

gen_number:
    mv      a0, s2
    li      a1, 0
    CALL    number_value
    lhu     t2, 2(s2)                   # of 64 bits: in its place
    beqz    t2, 1f
    mv      a2, a1
    mv      a1, a0
    mv      a0, s2
    CALL    emit_wide_const
    j       gen_done
1:  CALL    emit_li_a0
    j       gen_done

# emit_wide_const -- the 64-bit number a1 (low), a2 (high), put in the
# place of the node a0: a0 = the place.
emit_wide_const:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    mv      s3, a1
    mv      s4, a2
    lhu     a0, 2(a0)
    addi    a0, a0, -1
    CALL    local_off
    neg     s2, a0
    mv      a0, s3
    CALL    emit_li_a0
    lla     t2, tpl_sw_s0
    lw      a0, 0(t2)
    mv      a1, s2
    CALL    emit_imm_s
    mv      a0, s4
    CALL    emit_li_a0
    lla     t2, tpl_sw_s0
    lw      a0, 0(t2)
    addi    a1, s2, 4
    CALL    emit_imm_s
    lla     t2, tpl_addi_a0_s0
    lw      a0, 0(t2)
    mv      a1, s2
    CALL    emit_imm_i
    POP     s4
    POP     s3
    POP     s2
    RET

# emit_place_a2 -- a2 = the place of the node a0 (wide_places'), written.
emit_place_a2:
    lhu     a0, 2(a0)
    addi    a0, a0, -1
    CALL    local_off
    neg     a1, a0
    lla     t2, tpl_addi_a2_s0
    lw      a0, 0(t2)
    j       emit_imm_i

# emit_op64 -- a call of rt_op64, a3 the operation a0.
emit_op64:
    li      a1, 13                      # a3
    CALL    emit_li
    li      a0, RT_OP64
    j       gen_rt_call

# op64_of -- a0 = the operation of rt_op64 that the operator a0 (an
# assignment's, as its own) is, of signed operands if a1 is 1; or -1 (a
# comparison).
op64_of:
    PUSH    s2
    mv      s2, a1
    CALL    plain_op
    lla     t2, op64_table
1:  lbu     t3, 0(t2)
    beqz    t3, 8f
    addi    t2, t2, 3
    bne     t3, a0, 1b
    add     t2, t2, s2
    lbu     a0, -2(t2)
    j       9f
8:  li      a0, -1
9:  POP     s2
    RET

# fix_wide_rhs -- if the operator a1 is << or >> (or <<= >>=), whose
# right may be of another type, and the node a0, its right, is of 64
# bits: a1 = its low word, by lw a1, 0(a1).
fix_wide_rhs:
    PUSH    a0
    mv      a0, a1
    CALL    plain_op
    mv      t4, a0
    POP     a0
    li      t2, SY_SHL
    beq     t4, t2, 2f
    li      t2, SY_SHR
    bne     t4, t2, 1f
2:  CALL    node_wide
    beqz    a0, 1f
    lla     a1, tpl_lw_a1_a1
    li      a2, 1
    j       emit_tpl
1:  RET

gen_bool:
    lbu     a0, 1(s2)
    CALL    emit_li_a0
    j       gen_done

gen_zero:
    li      a0, 0
    CALL    emit_li_a0
    j       gen_done

gen_path:
    mv      a0, s2
    CALL    info_of
    lw      a1, 0(a0)                   # its slot, and 1; or a constant
    li      t2, TREE
    bgeu    a1, t2, 6f
    li      t2, CONSTGEN                # (a constant generic's value)
    bltu    a1, t2, 1f
    sub     a0, a1, t2
    CALL    emit_li_a0
    j       gen_done
6:
    mv      s3, a1                      # a constant: its value, in place;
    mv      a0, s2                      #   one held at its place (a
    CALL    node_struct                 #   structure, an array, 64 bits):
    bnez    a0, 2f                      #   its bytes; a number or a bool,
    mv      a0, s2                      #   worked out (const_num); else
    CALL    type_of                     #   its code
    lw      a0, 0(a0)
    CALL    final_type
    addi    a0, a0, -TY_BOOL
    li      t2, TY_U64 - TY_BOOL + 1
    bgeu    a0, t2, 5f
    mv      a0, s2
    CALL    const_num
    CALL    emit_li_a0
    j       gen_done
5:  mv      a0, s3
    CALL    const_value
    CALL    gen_expr
    j       gen_done
2:  mv      s4, a0                      # j over; its bytes; over: a0 =
    li      t2, CTX                     #   where they are (by auipc, as a
    lw      s5, OUT(t2)                 #   string's)
    li      a0, 0x6F
    CALL    emit_word
    li      t2, CTX
    lw      a0, OUT(t2)
    PUSH    a0
    addi    s4, s4, 3                   # (words, of 0, to be filled)
    srli    s4, s4, 2
3:  beqz    s4, 4f
    li      a0, 0
    CALL    emit_word
    addi    s4, s4, -1
    j       3b
4:  mv      a0, s3                      # filled
    CALL    const_value
    lw      a1, 0(sp)
    PUSH    a0
    mv      a0, s2
    CALL    type_of
    lw      a2, 0(a0)
    POP     a0
    PUSH    a2
    mv      a0, a2
    CALL    final_type
    mv      a2, a0
    POP     t2
    mv      a0, s3
    CALL    const_value
    lw      a1, 0(sp)
    CALL    const_eval
    li      t2, CTX                     # over
    lw      a1, OUT(t2)
    mv      a0, s5
    PUSH    a1
    CALL    patch_j
    POP     t2                          # a0 = the bytes: auipc a0, hi; addi
    POP     t3                          #   a0, a0, lo
    sub     t2, t3, t2
    li      t3, 0x800
    add     t3, t2, t3
    srai    t3, t3, 12
    slli    t4, t3, 12
    sub     t2, t2, t4
    PUSH    t2
    lla     t2, tpl_auipc_a0
    lw      a0, 0(t2)
    or      a0, a0, t4
    CALL    emit_word
    lla     t2, tpl_addi_a0_a0
    lw      a0, 0(t2)
    POP     a1
    CALL    emit_imm_i
    j       gen_done
1:  addi    a0, a1, -1
    CALL    local_off
    neg     s3, a0
    mv      a0, s2
    CALL    node_struct
    lla     t2, tpl_lw_s0               # a value; or, a structure, its place
    beqz    a0, 2f
    lla     t2, tpl_addi_a0_s0
2:  lw      a0, 0(t2)
    mv      a1, s3
    CALL    emit_imm_i
    j       gen_done

gen_block:
    lw      s3, 8(s2)
    li      s4, 0                       # a value, yet?
1:  beqz    s3, 3f
    lbu     t2, 0(s3)
    li      t3, N_LET
    bne     t2, t3, 2f
    lhu     t2, 2(s3)                   # let: its value, to its slot
    andi    t2, t2, 2
    beqz    t2, 21f
    lw      a0, 8(s3)
    lhu     t2, 2(s3)
    andi    t2, t2, 1
    beqz    t2, 11f
    lw      a0, 12(a0)                  # (after its type)
11: CALL    gen_expr
    mv      a0, s3
    CALL    info_of
    lw      a0, 0(a0)
    CALL    local_off
    neg     s5, a0
    mv      a0, s3
    CALL    node_struct
    beqz    a0, 12f
    lla     t2, tpl_addi_a1_s0          # a structure: copied there
    lw      a0, 0(t2)
    mv      a1, s5
    CALL    emit_imm_i
    mv      a0, s3
    CALL    node_struct
    CALL    emit_copy
    j       21f
12: lla     t2, tpl_sw_s0
    lw      a0, 0(t2)
    mv      a1, s5
    CALL    emit_imm_s
21: li      s4, 0
    j       22f
2:  mv      a0, s3
    CALL    gen_expr
    li      s4, 1
22: lw      s3, 12(s3)
    j       1b
3:  lhu     t2, 2(s2)                   # no value: ()
    andi    t2, t2, 1
    bnez    t2, gen_done
    li      a0, 0
    CALL    emit_li_a0
    j       gen_done

gen_unary:
    lbu     s3, 1(s2)
    lw      s4, 8(s2)
    li      t2, SY_MINUS                # - ~ of 64 bits: in its place
    beq     s3, t2, 70f
    li      t2, SY_TILDE
    bne     s3, t2, 72f
70: lhu     t2, 2(s2)
    beqz    t2, 72f
    lbu     t2, 0(s4)
    li      t3, N_NUMBER
    bne     t2, t3, 71f
    li      t2, SY_MINUS
    bne     s3, t2, 71f
    mv      a0, s4                      # -number: the number, made less
    li      a1, 1
    CALL    number_value
    not     a0, a0
    not     a1, a1
    addi    a0, a0, 1
    seqz    t2, a0
    add     a2, a1, t2
    mv      a1, a0
    mv      a0, s2
    CALL    emit_wide_const
    j       gen_done
71: mv      a0, s4
    CALL    gen_expr
    lla     a1, tpl_mv_a1               # (a1: anything it may read)
    li      a2, 1
    CALL    emit_tpl
    mv      a0, s2
    CALL    emit_place_a2
    li      a0, OP64_NEG
    li      t2, SY_MINUS
    beq     s3, t2, 73f
    li      a0, OP64_NOT
73: CALL    emit_op64
    j       gen_done
72: li      t2, SY_MINUS                # -number: the number, made less
    bne     s3, t2, 1f
    lbu     t2, 0(s4)
    li      t3, N_NUMBER
    bne     t2, t3, 1f
    mv      a0, s4
    li      a1, 1
    CALL    number_value
    neg     a0, a0
    CALL    emit_li_a0
    mv      a0, s2
    CALL    gen_wrap
    j       gen_done
1:  li      t2, SY_STAR                 # *p: what is at p; a structure, its
    bne     s3, t2, 3f                  #   place
    mv      a0, s4
    CALL    gen_expr
    mv      a0, s2
    CALL    node_struct
    bnez    a0, gen_done
    mv      a0, s2
    CALL    type_of
    lw      a0, 0(a0)
    li      a1, 0
    CALL    emit_load
    j       gen_done
3:  li      t2, SY_AMP                  # &x, &mut x: x's place
    beq     s3, t2, 4f
    li      t2, SY_AMPMUT
    bne     s3, t2, 6f
4:  lbu     t2, 0(s4)                   # (of a range: a slice)
    li      t3, N_INDEX
    bne     t2, t3, 40f
    lbu     t2, 1(s4)
    andi    t2, t2, 1
    bnez    t2, gen_range
40: lhu     t2, 2(s2)
    bnez    t2, 5f
    mv      a0, s4                      # a place: its own (even of a
    CALL    has_place                   #   reference); a structure's value:
    beqz    a0, 41f                     #   its place
    mv      a0, s4
    CALL    gen_place
    j       gen_done
41: mv      a0, s4
    CALL    gen_expr
    j       gen_done
5:  mv      a0, s4                      # a value: in its own place
    CALL    gen_expr
    lhu     a0, 2(s2)
    addi    a0, a0, -1
    CALL    local_off
    neg     s5, a0
    mv      a0, s4
    CALL    type_of
    lw      a0, 0(a0)
    mv      a1, s5
    CALL    emit_store_s0
    lla     t2, tpl_addi_a0_s0
    lw      a0, 0(t2)
    mv      a1, s5
    CALL    emit_imm_i
    j       gen_done
6:  mv      a0, s4
    CALL    gen_expr
    li      t2, SY_BANG
    lla     a1, tpl_not
    beq     s3, t2, 2f
    li      t2, SY_TILDE
    lla     a1, tpl_bnot
    beq     s3, t2, 2f
    lla     a1, tpl_neg
2:  li      a2, 1
    CALL    emit_tpl
    mv      a0, s2
    CALL    gen_wrap
    j       gen_done

# &a[i..j] (s4 the range): a's place (or what a refers to); i (or 0); j
# (or a's length); then
#   a1 = where a's elements are, t3 = how many; a2 = i, a0 = j
#   j no more than a's length, i no more than j: else rt_slice
#   the slice: a1 + i * the size of each, and j - i; in its place
#   s3 = a   s5 = its type, found (what a reference refers to)
gen_range:
    lw      s3, 8(s4)
    mv      a0, s3
    CALL    gen_place_or_value
    lla     a1, tpl_push
    li      a2, 2
    CALL    emit_tpl
    lbu     t2, 1(s4)                   # i
    andi    t2, t2, 2
    bnez    t2, 1f
    li      a0, 0
    CALL    emit_li_a0
    j       2f
1:  lw      a0, 12(s3)
    CALL    gen_expr
2:  lla     a1, tpl_push
    li      a2, 2
    CALL    emit_tpl
    lbu     t2, 1(s4)                   # j
    andi    t3, t2, 4
    beqz    t3, 3f
    lw      a0, 12(s3)
    andi    t2, t2, 2
    beqz    t2, 21f
    lw      a0, 12(a0)
21: CALL    gen_expr
3:  lla     a1, tpl_range_pop
    li      a2, 3
    CALL    emit_tpl
    mv      a0, s3                      # a's elements, and how many
    CALL    type_of
    lw      a0, 0(a0)
    CALL    final_type
    mv      s5, a0
    CALL    is_ptr
    li      t2, 1
    bne     a0, t2, 4f
    mv      a0, s5
    CALL    ptr_entry
    lw      a0, 4(a0)
    CALL    final_type
    mv      s5, a0
4:  mv      a0, s5
    CALL    is_array
    beqz    a0, 5f
    mv      a0, s5
    CALL    arr_entry
    lw      a0, 4(a0)
    li      a1, 28                      # li t3, the length
    CALL    emit_li
    mv      a0, s5
    CALL    arr_entry
    lw      s5, 0(a0)                   # (s5: what it is of)
    j       6f
5:  lla     a1, tpl_slice_parts
    li      a2, 2
    CALL    emit_tpl
    mv      a0, s5
    CALL    slice_entry
    lw      s5, 0(a0)
6:  lbu     t2, 1(s4)                   # (no j: the length)
    andi    t2, t2, 4
    bnez    t2, 7f
    lla     a1, tpl_mv_a0_t3
    li      a2, 1
    CALL    emit_tpl
7:  lla     a1, tpl_range_end           # j <= the length; i <= j
    li      a2, 1
    CALL    emit_tpl
    CALL    emit_j_slice
    lla     a1, tpl_range_order
    li      a2, 1
    CALL    emit_tpl
    CALL    emit_j_slice
    lla     a1, tpl_range_len
    li      a2, 2
    CALL    emit_tpl
    mv      a0, s5
    CALL    size_of
    CALL    emit_mul_const
    lla     a1, tpl_add_a1_a0
    li      a2, 1
    CALL    emit_tpl
    lhu     a0, 2(s2)                   # its place
    addi    a0, a0, -1
    CALL    local_off
    neg     s3, a0
    lla     t2, tpl_sw_a1_s0
    lw      a0, 0(t2)
    mv      a1, s3
    CALL    emit_imm_s
    lla     t2, tpl_sw_a3_s0
    lw      a0, 0(t2)
    addi    a1, s3, 4
    CALL    emit_imm_s
    lla     t2, tpl_addi_a0_s0
    lw      a0, 0(t2)
    mv      a1, s3
    CALL    emit_imm_i
    j       gen_done

# emit_j_slice -- a j to the runtime's rt_slice.
emit_j_slice:
    li      t2, CTX
    lw      a0, OUT(t2)
    li      t2, STATE
    lw      a1, S_RT(t2)
    addi    a1, a1, RT_SLICE
    CALL    add_fixup
    li      a0, 0x6F
    j       emit_word

gen_binary:
    lbu     s3, 1(s2)
    lw      s4, 8(s2)                   # its left
    li      t2, SY_ANDAND
    beq     s3, t2, 5f
    li      t2, SY_OROR
    beq     s3, t2, 6f
    mv      a0, s4                      # its left, pushed; its right
    CALL    gen_expr
    lla     a1, tpl_push
    li      a2, 2
    CALL    emit_tpl
    lw      a0, 12(s4)
    CALL    gen_expr
    lla     a1, tpl_pop_a1              # a0 its left, a1 its right
    li      a2, 3
    CALL    emit_tpl
    lw      a0, 12(s4)                  # (a 64-bit right of << >>: its low
    mv      a1, s3                      #   word)
    CALL    fix_wide_rhs
    mv      a0, s4                      # of 64 bits: by rt_op64
    CALL    node_wide
    bnez    a0, gen_binary_wide
    mv      a0, s4                      # of a signed type?
    CALL    type_of
    lw      a0, 0(a0)
    CALL    final_type
    li      s5, 0
    addi    t2, a0, -TY_I8
    li      t3, TY_I64 - TY_I8 + 1
    bgeu    t2, t3, 1f
    mv      s5, a0
1:  mv      a0, s3
    mv      a1, s5
    CALL    gen_op
    mv      a0, s2
    CALL    gen_wrap
    j       gen_done
5:  mv      a0, s4                      # a && b: b only if a
    CALL    gen_expr
    lla     a1, tpl_bnez8
    j       7f
6:  mv      a0, s4                      # a || b: b only if not a
    CALL    gen_expr
    lla     a1, tpl_beqz8
7:  li      a2, 1
    CALL    emit_tpl
    li      t2, CTX
    lw      s5, OUT(t2)
    li      a0, 0x6F
    CALL    emit_word
    lw      a0, 12(s4)
    CALL    gen_expr
    mv      a0, s5
    li      t2, CTX
    lw      a1, OUT(t2)
    CALL    patch_j
    j       gen_done

# a op b, a of 64 bits (a0 its place, a1 b's): by rt_op64, into the
# node's place; or, == != < > <= >=, a bool (b < a for a > b; and not:
# !(b < a) for a <= b, !(a < b) for a >= b, !(a == b) for a != b).
gen_binary_wide:
    mv      a0, s4
    CALL    signed_of
    mv      s5, a0
    mv      a0, s3
    mv      a1, s5
    CALL    op64_of
    bltz    a0, 1f
    PUSH    a0
    mv      a0, s2
    CALL    emit_place_a2
    POP     a0
    CALL    emit_op64
    j       gen_done
1:  li      s4, OP64_EQ                 # s4: which; t: swapped, not
    li      t2, SY_EQEQ
    beq     s3, t2, 2f
    li      t2, SY_NE
    beq     s3, t2, 3f
    li      s4, OP64_LTU
    beqz    s5, 11f
    li      s4, OP64_LT
11: li      t2, SY_LT
    beq     s3, t2, 2f
    li      t2, SY_GE
    beq     s3, t2, 3f
    lla     a1, tpl_swap                # > <=: b, a
    li      a2, 3
    CALL    emit_tpl
    li      t2, SY_GT
    beq     s3, t2, 2f
3:  mv      a0, s4                      # != <= >=: not
    CALL    emit_op64
    lla     a1, tpl_xori1
    li      a2, 1
    CALL    emit_tpl
    j       gen_done
2:  mv      a0, s4
    CALL    emit_op64
    j       gen_done

# signed_of -- a0 = 1 if the node a0's type is a signed number.
signed_of:
    CALL    type_of
    lw      a0, 0(a0)
    CALL    final_type
    addi    t2, a0, -TY_I8
    li      t3, TY_I64 - TY_I8 + 1
    sltu    a0, t2, t3
    RET

# op_tpl -- a1, a2 = the template of the operator a0, of signed operands
# if a1 is 1: a0 = a0 op a1.  (+= and the like, as + and the like.)
op_tpl:
    CALL    plain_op
    lla     t2, op_table                # 8 bytes each: the template's
    slli    t3, a0, 3                   #   offset, and how many words,
    add     t2, t2, t3                  #   unsigned; and signed
    slli    t3, a1, 2
    add     t2, t2, t3
    lhu     t3, 0(t2)
    lhu     a2, 2(t2)
    lla     a1, tpl_base
    add     a1, a1, t3
    RET

# plain_op -- a0 = the operator of the assignment a0 (+= is +), or a0.
# It keeps a1.
plain_op:
    li      t2, SY_PLUSEQ               # x= as x
    bltu    a0, t2, 1f
    li      t2, SY_OREQ
    bgtu    a0, t2, 1f
    lla     t2, op_of_assign
    addi    t3, a0, -SY_PLUSEQ
    add     t2, t2, t3
    lbu     a0, 0(t2)
1:  li      t2, SY_SHLEQ
    bne     a0, t2, 11f
    li      a0, SY_SHL
11: li      t2, SY_SHREQ
    bne     a0, t2, 12f
    li      a0, SY_SHR
12: RET

# gen_op -- the code of the operator a0 (an assignment's, as its own), of
# operands of the signed type a1 (TY_I8 to TY_I32), or unsigned if a1 is
# 0: a0 = a0 op a1.  * / % are calls of the runtime's functions; a
# signed / or %, with t1 the least of its type, for the runtime to stop
# the program if that is divided by -1, as Rust's does.
gen_op:
    PUSH    s2
    PUSH    s3
    mv      s3, a1
    CALL    plain_op
    mv      s2, a0
    li      t2, SY_STAR
    li      a0, RT_MUL
    beq     s2, t2, 2f
    li      t2, SY_SLASH
    li      a0, RT_DIVU
    bne     s2, t2, 1f
    beqz    s3, 2f
    li      a0, RT_DIV
    j       4f
1:  li      t2, SY_PERCENT
    li      a0, RT_REMU
    bne     s2, t2, 3f
    beqz    s3, 2f
    li      a0, RT_REM
4:  PUSH    a0                          # t1 = -(1 << (8 << (a1 - TY_I8)) - 1)
    addi    t2, s3, -TY_I8
    li      t3, 8
    sll     t3, t3, t2
    addi    t3, t3, -1
    li      a0, -1
    sll     a0, a0, t3
    li      a1, 6                       # t1
    CALL    emit_li
    POP     a0
2:  CALL    gen_rt_call
    j       9f
3:  mv      a0, s2
    snez    a1, s3
    CALL    op_tpl
    CALL    emit_tpl
9:  POP     s3
    POP     s2
    RET

# gen_rt_call -- a call of the runtime's function at a0 in it: its id
# pushed, and a j to it.
gen_rt_call:
    PUSH    s2
    PUSH    s3
    mv      s3, a0
    li      t2, STATE
    lw      s2, S_CALLS(t2)
    addi    t3, s2, 1
    sw      t3, S_CALLS(t2)
    lla     a1, tpl_call_a
    li      a2, 1
    CALL    emit_tpl
    mv      a0, s2
    li      a1, 5                       # t0
    CALL    emit_li
    lla     a1, tpl_call_b
    li      a2, 1
    CALL    emit_tpl
    li      t2, CTX
    lw      a0, OUT(t2)
    li      t2, STATE
    lw      a1, S_RT(t2)
    add     a1, a1, s3
    CALL    add_fixup
    li      a0, 0x6F
    CALL    emit_word
    li      t2, CTX                     # where it comes back to
    lw      t3, OUT(t2)
    slli    t4, s2, 2
    li      t5, SITES
    add     t4, t4, t5
    li      t5, SITES_END
    bgeu    t4, t5, fixups_full
    sw      t3, 0(t4)
    POP     s3
    POP     s2
    RET

gen_assign:
    lbu     s3, 1(s2)
    lw      s4, 8(s2)                   # what is assigned to: a place
    lw      a0, 12(s4)                  # the value
    CALL    gen_expr
    lbu     t2, 0(s4)                   # a local, not a structure: by its
    li      t3, N_PATH                  #   slot
    bne     t2, t3, 5f
    mv      a0, s4
    CALL    node_struct
    bnez    a0, 5f
    mv      a0, s4
    CALL    info_of
    lw      a0, 0(a0)
    addi    a0, a0, -1
    CALL    local_off
    neg     s5, a0
    li      t2, SY_EQ
    beq     s3, t2, 2f
    lla     a1, tpl_mv_a1               # x op= v: a1 = v, a0 = x
    li      a2, 1
    CALL    emit_tpl
    lw      a0, 12(s4)
    mv      a1, s3
    CALL    fix_wide_rhs
    lla     t2, tpl_lw_s0
    lw      a0, 0(t2)
    mv      a1, s5
    CALL    emit_imm_i
    mv      a0, s3
    mv      a1, s4
    CALL    gen_op_of
    mv      a0, s4
    CALL    gen_wrap
2:  lla     t2, tpl_sw_s0               # to the local's slot
    lw      a0, 0(t2)
    mv      a1, s5
    CALL    emit_imm_s
    j       gen_done
5:  lla     a1, tpl_push                # else: the value pushed, the place
    li      a2, 2                       #   found; a0 the value, a1 the
    CALL    emit_tpl                    #   place
    mv      a0, s4
    CALL    gen_place
    lla     a1, tpl_pop_a1
    li      a2, 3
    CALL    emit_tpl
    mv      a0, s4
    CALL    node_struct
    beqz    a0, 6f
    li      t2, SY_EQ
    beq     s3, t2, 51f
    lla     a1, tpl_assign64            # x op= v, x of 64 bits: by rt_op64,
    li      a2, 3                       #   into x's place
    CALL    emit_tpl
    lw      a0, 12(s4)
    mv      a1, s3
    CALL    fix_wide_rhs
    mv      a0, s4
    CALL    signed_of
    mv      a1, a0
    mv      a0, s3
    CALL    op64_of
    CALL    emit_op64
    j       gen_done
51: mv      a0, s4
    CALL    node_struct
    CALL    emit_copy                   # a structure: copied; its value,
    lla     a1, tpl_mv_a0_a1            #   the place
    li      a2, 1
    CALL    emit_tpl
    j       gen_done
6:  li      t2, SY_EQ
    beq     s3, t2, 7f
    lla     a1, tpl_push_a1             # x op= v: the place kept, a1 = v,
    li      a2, 2                       #   a0 = x
    CALL    emit_tpl
    lla     a1, tpl_mv_a1
    li      a2, 1
    CALL    emit_tpl
    lw      a0, 12(s4)
    mv      a1, s3
    CALL    fix_wide_rhs
    lla     t2, tpl_lw_sp
    lw      a0, 0(t2)
    CALL    emit_word
    mv      a0, s4
    CALL    type_of
    lw      a0, 0(a0)
    li      a1, 0
    CALL    emit_load
    mv      a0, s3
    mv      a1, s4
    CALL    gen_op_of
    mv      a0, s4
    CALL    gen_wrap
    lla     a1, tpl_pop_a1x
    li      a2, 2
    CALL    emit_tpl
7:  mv      a0, s4
    CALL    type_of
    lw      a0, 0(a0)
    li      a1, 0
    CALL    emit_store_a1
    j       gen_done

# gen_op_of -- gen_op, of the operator a0, its operands of the type of the
# node a1 (signed or not).
gen_op_of:
    PUSH    s2
    mv      s2, a0
    mv      a0, a1
    CALL    type_of
    lw      a0, 0(a0)
    CALL    final_type
    li      a1, 0
    addi    t2, a0, -TY_I8
    li      t3, TY_I64 - TY_I8 + 1
    bgeu    t2, t3, 1f
    mv      a1, a0
1:  mv      a0, s2
    CALL    gen_op
    POP     s2
    RET

# gen_place -- a0 = the place of the node a0 (a local, or x.f).
gen_place:
    PUSH    s2
    mv      s2, a0
    lbu     t2, 0(s2)
    li      t3, N_DOT
    beq     t2, t3, 2f
    li      t3, N_INDEX                 # a[i]
    bne     t2, t3, 0f
    CALL    gen_index_addr
    j       9f
0:  lbu     t2, 0(s2)
    li      t3, N_UNARY                 # *p: p
    bne     t2, t3, 1f
    lw      a0, 8(s2)
    CALL    gen_expr
    j       9f
1:  mv      a0, s2
    CALL    info_of                     # a local
    lw      a0, 0(a0)
    addi    a0, a0, -1
    CALL    local_off
    neg     a1, a0
    lla     t2, tpl_addi_a0_s0
    lw      a0, 0(t2)
    CALL    emit_imm_i
    j       9f
2:  lw      a0, 8(s2)                   # x.f: x's place (or what x refers
    CALL    gen_place_or_value          #   to), and f's offset
    mv      a0, s2
    CALL    info_of
    lw      a1, 0(a0)
    beqz    a1, 9f
    lla     t2, tpl_addi_a0_a0
    lw      a0, 0(t2)
    CALL    emit_imm_i
9:  POP     s2
    RET

# has_place -- a0 = 1 if the node a0, its types found, has a place: a
# local (not a constant), x.f, *p.
has_place:
    lbu     t2, 0(a0)
    li      t3, N_DOT
    beq     t2, t3, 2f
    li      t3, N_INDEX
    beq     t2, t3, 2f
    li      t3, N_UNARY
    bne     t2, t3, 1f
    lbu     t2, 1(a0)
    li      t3, SY_STAR
    beq     t2, t3, 2f
    j       3f
1:  li      t3, N_PATH
    bne     t2, t3, 3f
    PUSH    s2
    CALL    info_of
    POP     s2
    lw      t2, 0(a0)
    beqz    t2, 3f
    li      t3, TREE
    bgeu    t2, t3, 3f
2:  li      a0, 1
    RET
3:  li      a0, 0
    RET

# gen_place_or_value -- a0 = the place of the node a0, if it has one (a
# local, x.f, *p) and is not a reference; else its value (a reference, or
# a structure's place).
gen_place_or_value:
    PUSH    s2
    mv      s2, a0
    CALL    type_of
    lw      a0, 0(a0)
    CALL    final_type
    CALL    is_ptr
    bnez    a0, 1f
    lbu     t2, 0(s2)
    li      t3, N_DOT
    beq     t2, t3, 2f
    li      t3, N_INDEX
    beq     t2, t3, 2f
    li      t3, N_UNARY
    bne     t2, t3, 3f
    lbu     t2, 1(s2)
    li      t3, SY_STAR
    beq     t2, t3, 2f
    j       1f
3:  li      t3, N_PATH                  # a local (and not a constant)
    bne     t2, t3, 1f
    mv      a0, s2
    CALL    info_of
    lw      t2, 0(a0)
    beqz    t2, 1f
    li      t3, TREE
    bgeu    t2, t3, 1f
2:  mv      a0, s2
    CALL    gen_place
    j       9f
1:  mv      a0, s2
    CALL    gen_expr
9:  POP     s2
    RET

# node_struct -- a0 = the size of the type of the node a0, if it is a
# structure; or 0.
node_struct:
    PUSH    s2
    CALL    type_of
    lw      a0, 0(a0)
    CALL    final_type
    mv      s2, a0
    CALL    is_agg
    beqz    a0, 1f
    mv      a0, s2
    CALL    size_of
1:  POP     s2
    RET

gen_ternary:
    lw      s3, 8(s2)                   # c ? a : b
    mv      a0, s3
    CALL    gen_expr
    lla     a1, tpl_bnez8
    li      a2, 1
    CALL    emit_tpl
    li      t2, CTX                     # j to b, if not c
    lw      s4, OUT(t2)
    li      a0, 0x6F
    CALL    emit_word
    lw      s3, 12(s3)
    mv      a0, s3
    CALL    gen_expr
    li      t2, CTX                     # j past b
    lw      s5, OUT(t2)
    li      a0, 0x6F
    CALL    emit_word
    mv      a0, s4
    li      t2, CTX
    lw      a1, OUT(t2)
    CALL    patch_j
    lw      a0, 12(s3)
    beqz    a0, 1f
    CALL    gen_expr
    j       2f
1:  li      a0, 0                       # no b: 0
    CALL    emit_li_a0
2:  mv      a0, s5
    li      t2, CTX
    lw      a1, OUT(t2)
    CALL    patch_j
    j       gen_done

gen_loop:
    li      t2, STATE                   # its breaks: a chain of `j`s
    lw      t3, S_LOOPS(t2)             #   through their own words, to
    addi    t4, t3, 8                   #   be made to go to its end
    li      t5, LOOPS_END
    bgtu    t4, t5, loops_full
    li      t5, CTX
    lw      s3, OUT(t5)                 # where it begins
    sw      zero, 0(t3)
    sw      t4, S_LOOPS(t2)
    mv      s4, t3
    lw      a0, 8(s2)
    CALL    gen_expr
    li      t2, CTX                     # and again
    lw      a0, OUT(t2)
    mv      a1, s3
    li      a0, 0x6F
    CALL    emit_word
    li      t2, CTX
    lw      a0, OUT(t2)
    addi    a0, a0, -4
    mv      a1, s3
    CALL    patch_j
    lw      s3, 0(s4)                   # each break, here
1:  beqz    s3, 2f
    lw      s5, 0(s3)
    mv      a0, s3
    li      t2, CTX
    lw      a1, OUT(t2)
    CALL    patch_j
    mv      s3, s5
    j       1b
2:  li      t2, STATE
    sw      s4, S_LOOPS(t2)
    j       gen_done

gen_break:
    lw      a0, 8(s2)
    beqz    a0, 1f
    CALL    gen_expr
    j       2f
1:  li      a0, 0
    CALL    emit_li_a0
2:  li      t2, STATE                   # the `j`: in its loop's chain
    lw      t3, S_LOOPS(t2)
    addi    s3, t3, -8
    li      t2, CTX
    lw      s4, OUT(t2)
    lw      a0, 0(s3)
    CALL    emit_word
    sw      s4, 0(s3)
    j       gen_done

gen_ret:
    lw      a0, 8(s2)
    beqz    a0, 1f
    CALL    gen_expr
    j       2f
1:  li      a0, 0
    CALL    emit_li_a0
2:  CALL    gen_return
    j       gen_done

gen_call:
    lw      s3, 8(s2)                   # the arguments: each pushed, a
    lw      s3, 12(s3)                  #   word each (a structure of two,
    li      s4, 0                       #   two); s4 how many words
gen_call_args:
1:  beqz    s3, 2f
    mv      a0, s3
    CALL    gen_expr
    mv      a0, s3
    CALL    node_struct
    beqz    a0, 13f
    mv      s5, a0
    li      t2, 8                       # (more than two words: its place)
    bgtu    s5, t2, 13f
    li      t2, 4
    bleu    s5, t2, 11f
    lla     t2, tpl_lw_a1_a0
    lw      a0, 0(t2)
    li      a1, 4
    CALL    emit_imm_i
11: lla     t2, tpl_lw
    lw      a0, 0(t2)
    li      a1, 0
    CALL    emit_imm_i
    lla     a1, tpl_push
    li      a2, 2
    CALL    emit_tpl
    addi    s4, s4, 1
    li      t2, 4
    bleu    s5, t2, 14f
    lla     a1, tpl_mv_a0_a1
    li      a2, 1
    CALL    emit_tpl
13: lla     a1, tpl_push
    li      a2, 2
    CALL    emit_tpl
    addi    s4, s4, 1
14: lw      s3, 12(s3)
    j       1b
2:  beqz    s4, 3f                      # and popped, the last first,
    addi    s4, s4, -1                  #   into a7 ... a0
    li      t2, 8
    bgeu    s4, t2, 9f
    lla     t2, tpl_lw_sp
    lw      a0, 0(t2)
    slli    t2, s4, 7
    add     a0, a0, t2
    CALL    emit_word
    lla     t2, tpl_pop_sp
    lw      a0, 0(t2)
    CALL    emit_word
    j       2b
3:  li      t2, STATE                   # its id, pushed
    lw      s5, S_CALLS(t2)
    addi    t3, s5, 1
    sw      t3, S_CALLS(t2)
    lla     a1, tpl_call_a
    li      a2, 1
    CALL    emit_tpl
    mv      a0, s5
    li      a1, 5                       # t0
    CALL    emit_li
    lla     a1, tpl_call_b
    li      a2, 1
    CALL    emit_tpl
    li      t2, CTX                     # and the j, to the fn (or the
    lw      a0, OUT(t2)                 #   instance of it, for its types)
    PUSH    a0
    mv      a0, s2
    CALL    info_of
    lw      a1, 0(a0)
    li      t2, GCALLS
    bltu    a1, t2, 17f
    li      t2, GCALLS_END
    bgeu    a1, t2, 17f
    mv      a0, a1
    mv      a1, s2                      # (its errors: at the method's name,
    lbu     t2, 0(s2)                   #   or the fn's)
    li      t3, N_METHOD
    beq     t2, t3, 19f
    lw      a1, 8(s2)
19: CALL    make_instance
    mv      a1, a0
17: POP     a0
    CALL    add_fixup
    li      a0, 0x6F
    CALL    emit_word
    li      t2, CTX                     # where it comes back to
    lw      t3, OUT(t2)
    slli    t4, s5, 2
    li      t5, SITES
    add     t4, t4, t5
    li      t5, SITES_END
    bgeu    t4, t5, fixups_full
    sw      t3, 0(t4)
    mv      a0, s2                      # (&x of a value: its room let go)
    CALL    recv_temp
    beqz    a0, 18f
    lla     t2, tpl_addi_sp
    lw      a0, 0(t2)
    li      a1, 4
    CALL    emit_imm_i
18: lhu     a0, 2(s2)                   # a structure given back: from a0
    lbu     t2, 0(s2)                   #   and a1, into its place; a0 it
    li      t3, N_METHOD                #   (of a method: in what more
    bne     t2, t3, 16f                 #   but its lowest 2 bits)
    srli    a0, a0, 2
16: beqz    a0, gen_done
    PUSH    a0                          # (a place, but not of a structure,
    mv      a0, s2                      #   when it was not yet known: none)
    CALL    node_struct
    POP     t2
    beqz    a0, gen_done
    addi    a0, t2, -1
    CALL    local_off
    neg     s3, a0
    mv      a0, s2                      # more than two words: copied from
    CALL    node_struct                 #   where a0 is, at once
    li      t2, 8
    bleu    a0, t2, 151f
    PUSH    a0
    lla     t2, tpl_addi_a1_s0
    lw      a0, 0(t2)
    mv      a1, s3
    CALL    emit_imm_i
    POP     a0
    CALL    emit_copy
    j       15f
151: lla    t2, tpl_sw_s0
    lw      a0, 0(t2)
    mv      a1, s3
    CALL    emit_imm_s
    mv      a0, s2
    CALL    node_struct
    li      t2, 4
    bleu    a0, t2, 15f
    lla     t2, tpl_sw_a1_s0
    lw      a0, 0(t2)
    addi    a1, s3, 4
    CALL    emit_imm_s
15: lla     t2, tpl_addi_a0_s0
    lw      a0, 0(t2)
    mv      a1, s3
    CALL    emit_imm_i
    j       gen_done
9:  mv      a0, s2
    j       not_yet

gen_cast:
    lw      a0, 8(s2)
    CALL    gen_expr
    mv      a0, s2                      # to 64 bits, from them?
    CALL    node_wide
    mv      s3, a0
    lw      a0, 8(s2)
    CALL    node_wide
    mv      s4, a0
    beqz    s3, 2f
    bnez    s4, gen_done                # 64 to 64: the same bits
    lw      a0, 8(s2)                   # to 64: its high word, of its sign
    CALL    signed_of                   #   (or 0), and both in its place
    lla     a1, tpl_zero_hi
    beqz    a0, 1f
    lla     a1, tpl_sext_hi
1:  li      a2, 1
    CALL    emit_tpl
    lhu     a0, 2(s2)
    addi    a0, a0, -1
    CALL    local_off
    neg     s5, a0
    lla     t2, tpl_sw_s0
    lw      a0, 0(t2)
    mv      a1, s5
    CALL    emit_imm_s
    lla     t2, tpl_sw_a1_s0
    lw      a0, 0(t2)
    addi    a1, s5, 4
    CALL    emit_imm_s
    lla     t2, tpl_addi_a0_s0
    lw      a0, 0(t2)
    mv      a1, s5
    CALL    emit_imm_i
    j       gen_done
2:  beqz    s4, 3f                      # from 64: its low word
    lla     t2, tpl_lw
    lw      a0, 0(t2)
    li      a1, 0
    CALL    emit_imm_i
3:  mv      a0, s2
    CALL    gen_wrap
    j       gen_done

gen_done:
    POP     s5
    POP     s4
    POP     s3
    POP     s2
    RET

# gen_wrap -- a0, as the type of the node a0 has it: what is more than
# its bits cut off, and its sign made as its top bit says.
gen_wrap:
    CALL    type_of
    lw      a0, 0(a0)
    CALL    final_type
    li      t2, TY_U8
    lla     a1, tpl_zext8
    li      a2, 1
    beq     a0, t2, 1f
    li      t2, TY_U16
    lla     a1, tpl_zext16
    li      a2, 2
    beq     a0, t2, 1f
    li      t2, TY_I8
    lla     a1, tpl_sext8
    beq     a0, t2, 1f
    li      t2, TY_I16
    lla     a1, tpl_sext16
    beq     a0, t2, 1f
    RET
1:  CALL    emit_tpl
    RET

# const_eval -- the value of the expression a0, of the type a2 (found),
# a constant's (or of one), its bytes written at a1, as it would be in
# memory: a number or a bool (const_num), a structure's or an array's of
# such, another constant.  Else: not yet.
#   s2 = the node   s3 = where   s4 = the type   s5, s6: as each says
const_eval:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    PUSH    s5
    PUSH    s6
    mv      s2, a0
    mv      s3, a1
    mv      s4, a2
    lbu     t2, 0(s2)
    li      t3, N_STRUCT_LIT
    beq     t2, t3, 40f
    li      t3, N_ARRAY
    beq     t2, t3, 50f
    li      t3, N_ARRAY_REP
    beq     t2, t3, 60f
    li      t3, N_PATH                  # another constant, a structure or
    bne     t2, t3, 10f                 #   an array
    mv      a0, s4
    CALL    is_struct
    bnez    a0, 70f
    mv      a0, s4
    CALL    is_array
    bnez    a0, 70f
10: mv      a0, s2                      # a number, or a bool
    CALL    const_num
11: PUSH    a0                          # its bytes, as many as its type is
    PUSH    a1
    mv      a0, s4
    CALL    size_of
    POP     a1
    POP     t3
    li      t2, 1
    bne     a0, t2, 12f
    sb      t3, 0(s3)
    j       9f
12: li      t2, 2
    bne     a0, t2, 13f
    sh      t3, 0(s3)
    j       9f
13: sw      t3, 0(s3)
    li      t2, 8
    bne     a0, t2, 9f
    sw      a1, 4(s3)
    j       9f
40: lw      s5, 8(s2)                   # Name { f: v }: each v, at f's
    lw      s5, 12(s5)                  #   offset
41: beqz    s5, 9f
    mv      a0, s4
    lw      a1, 4(s5)
    CALL    field_info
    add     s6, s3, a0
    mv      a0, a1
    CALL    final_type
    mv      a2, a0
    lw      a0, 8(s5)
    mv      a1, s6
    CALL    const_eval
    lw      s5, 12(s5)
    j       41b
50: mv      a0, s4                      # [a, b]: each, after the last
    CALL    arr_entry
    lw      a0, 0(a0)
    CALL    final_type
    mv      s6, a0
    lw      s5, 8(s2)
51: beqz    s5, 9f
    mv      a0, s5
    mv      a1, s3
    mv      a2, s6
    CALL    const_eval
    mv      a0, s6
    CALL    size_of
    add     s3, s3, a0
    lw      s5, 12(s5)
    j       51b
60: mv      a0, s4                      # [v; n]: n times
    CALL    arr_entry
    lw      s5, 4(a0)
    lw      a0, 0(a0)
    CALL    final_type
    mv      s6, a0
61: beqz    s5, 9f
    lw      a0, 8(s2)
    mv      a1, s3
    mv      a2, s6
    CALL    const_eval
    mv      a0, s6
    CALL    size_of
    add     s3, s3, a0
    addi    s5, s5, -1
    j       61b
70: mv      a0, s2                      # another constant: its value
    CALL    info_of
    lw      a0, 0(a0)
    li      t2, TREE
    bltu    a0, t2, 8f
    CALL    const_value
    mv      a1, s3
    mv      a2, s4
    CALL    const_eval
9:  POP     s6
    POP     s5
    POP     s4
    POP     s3
    POP     s2
    RET
8:  mv      a0, s2
    j       not_yet

# const_num -- a0, a1 = the value of the expression a0, its types found,
# worked out as it is compiled: its low word and its high, of its type,
# made 64 bits by its sign (or by 0s).  A number written, a byte, a bool,
# another constant; and - ~ !, the operators of two, `as`, and `? :`, of
# them, each as the program would work it out (what overflows wraps, a
# shift is of no more than the bits less 1).  Else not yet; and dividing
# by 0, or the least of a signed type by -1, rustc's error.
#   s2 = the node   s3 = its operator   s4 = its left, then its type
#   s5, s6 = x (low, high)   s7 = 1 if x is signed
const_num:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    PUSH    s5
    PUSH    s6
    PUSH    s7
    mv      s2, a0
    lbu     s3, 1(s2)
    lw      s4, 8(s2)
    lbu     t2, 0(s2)
    li      t3, N_NUMBER
    beq     t2, t3, 10f
    li      t3, N_BYTE
    beq     t2, t3, 11f
    li      t3, N_BOOL
    beq     t2, t3, 12f
    li      t3, N_PATH
    beq     t2, t3, 13f
    li      t3, N_UNARY
    beq     t2, t3, 20f
    li      t3, N_BINARY
    beq     t2, t3, 30f
    li      t3, N_CAST
    beq     t2, t3, 14f
    li      t3, N_TERNARY
    beq     t2, t3, 15f
8:  mv      a0, s2
    j       not_yet
10: mv      a0, s2                      # a number
    li      a1, 0
    CALL    number_value
    j       90f
11: lw      t2, 4(s2)                   # b'x'
    lw      a0, 4(t2)
    addi    a0, a0, 2
    CALL    escaped_byte
    li      a1, 0
    j       90f
12: mv      a0, s3                      # a bool
    li      a1, 0
    j       90f
13: mv      a0, s2                      # another constant: its value (a
    CALL    info_of                     #   local: rustc's error); or a
    lw      a0, 0(a0)                   #   constant generic's
    li      t2, TREE
    bgeu    a0, t2, 17f
    li      t2, CONSTGEN
    bltu    a0, t2, 18f
    sub     a0, a0, t2
    li      a1, 0
    j       90f
18:
    lla     a0, msg_const_local
    mv      a1, s2
    j       error_node_msg
17: CALL    const_value
    CALL    const_num
    j       90f
14: mv      a0, s4                      # v as T: v, made T
    CALL    const_num
    j       90f
15: mv      a0, s4                      # c ? a : b
    CALL    const_num
    lw      s4, 12(s4)
    bnez    a0, 16f
    lw      s4, 12(s4)
    beqz    s4, 8b
16: mv      a0, s4
    CALL    const_num
    j       90f
20: li      t2, SY_MINUS                # -v: -number, as number_value lets
    bne     s3, t2, 22f                 #   it be one past the most
    mv      a0, s4
    lbu     t2, 0(s4)
    li      t3, N_NUMBER
    bne     t2, t3, 21f
    li      a1, 1
    CALL    number_value
    j       23f
21: CALL    const_num
23: CALL    c64_neg
    j       90f
22: li      t2, SY_TILDE                # ~v
    bne     s3, t2, 24f
    mv      a0, s4
    CALL    const_num
    not     a0, a0
    not     a1, a1
    j       90f
24: li      t2, SY_BANG                 # !v, of a bool
    bne     s3, t2, 8b
    mv      a0, s4
    CALL    const_num
    xori    a0, a0, 1
    j       90f
30: mv      a0, s4                      # x op y: x, of the type of x
    CALL    const_num
    mv      s5, a0
    mv      s6, a1
    li      t2, SY_ANDAND               # && ||: y only if x does not
    bne     s3, t2, 31f                 #   settle it
    beqz    s5, 90f
    j       32f
31: li      t2, SY_OROR
    bne     s3, t2, 33f
    bnez    s5, 90f
32: lw      a0, 12(s4)
    CALL    const_num
    j       90f
33: mv      a0, s4
    CALL    type_of
    lw      a0, 0(a0)
    CALL    final_type
    mv      s4, a0
    addi    t2, a0, -TY_I8
    sltiu   s7, t2, TY_I64 - TY_I8 + 1
    lw      a0, 8(s2)                   # y
    lw      a0, 12(a0)
    CALL    const_num
    mv      a2, a0
    mv      a3, a1
    mv      a0, s5
    mv      a1, s6
    li      t2, SY_PLUS
    bne     s3, t2, 41f
    add     a0, s5, a2
    sltu    t3, a0, s5
    add     a1, s6, a3
    add     a1, a1, t3
    j       90f
41: li      t2, SY_MINUS
    bne     s3, t2, 42f
    sltu    t3, s5, a2
    sub     a0, s5, a2
    sub     a1, s6, a3
    sub     a1, a1, t3
    j       90f
42: li      t2, SY_STAR
    bne     s3, t2, 43f
    CALL    c64_mul
    j       90f
43: li      t2, SY_AMP
    bne     s3, t2, 44f
    and     a0, a0, a2
    and     a1, a1, a3
    j       90f
44: li      t2, SY_PIPE
    bne     s3, t2, 45f
    or      a0, a0, a2
    or      a1, a1, a3
    j       90f
45: li      t2, SY_CARET
    bne     s3, t2, 46f
    xor     a0, a0, a2
    xor     a1, a1, a3
    j       90f
46: li      t2, SY_SHL                  # << >>: by no more than the bits
    beq     s3, t2, 47f                 #   of x, less 1
    li      t2, SY_SHR
    bne     s3, t2, 50f
47: PUSH    a0
    PUSH    a2
    mv      a0, s4
    CALL    size_of
    slli    t2, a0, 3
    addi    t2, t2, -1
    POP     a2
    POP     a0
    and     a2, a2, t2
    mv      a1, s6
    li      t2, SY_SHL
    bne     s3, t2, 48f
    CALL    c64_shl
    j       90f
48: mv      a3, s7                      # (x is made 64 bits by its sign:
    CALL    c64_shr                     #   >> of them is of x)
    j       90f
50: li      t2, SY_EQEQ                 # == !=
    beq     s3, t2, 51f
    li      t2, SY_NE
    bne     s3, t2, 52f
51: xor     t2, a0, a2
    xor     t3, a1, a3
    or      t2, t2, t3
    seqz    a0, t2
    li      a1, 0
    li      t3, SY_NE
    bne     s3, t3, 90f
    xori    a0, a0, 1
    j       90f
52: li      t2, SY_GT                   # > <=: as y < x
    beq     s3, t2, 53f
    li      t2, SY_LE
    bne     s3, t2, 54f
53: mv      a0, a2
    mv      a1, a3
    mv      a2, s5
    mv      a3, s6
54: li      t2, SY_LT                   # < > <= >=: x < y, or y < x, or not
    beq     s3, t2, 55f
    li      t2, SY_GT
    beq     s3, t2, 55f
    li      t2, SY_LE
    beq     s3, t2, 55f
    li      t2, SY_GE
    bne     s3, t2, 60f
55: sltu    t2, a0, a2                  # of the low words; or the high
    beq     a1, a3, 56f
    sltu    t2, a1, a3
    beqz    s7, 56f
    slt     t2, a1, a3
56: mv      a0, t2
    li      a1, 0
    li      t2, SY_LE
    beq     s3, t2, 57f
    li      t2, SY_GE
    bne     s3, t2, 90f
57: xori    a0, a0, 1
    j       90f
60: li      t2, SY_SLASH                # / %: of their sizes (by 0: the
    beq     s3, t2, 61f                 #   error), and their signs
    li      t2, SY_PERCENT
    bne     s3, t2, 8b
61: or      t2, a2, a3
    beqz    t2, 69f
    beqz    s7, 66f
    and     t2, a2, a3                  # x / -1: -x, x % -1: 0; the least
    li      t3, -1                      #   (-x, wrapped, x, and not 0):
    bne     t2, t3, 62f                 #   the error
    CALL    c64_neg
    mv      a2, s4
    CALL    wrap64
    or      t2, s5, s6
    beqz    t2, 67f
    bne     a0, s5, 67f
    beq     a1, s6, 69f
67: li      t3, SY_PERCENT
    bne     s3, t3, 90f
    li      a0, 0
    li      a1, 0
    j       90f
62: PUSH    a3                          # (y's sign)
    bgez    a1, 63f                     # each of its size; the signs kept
    CALL    c64_neg
63: PUSH    a0
    PUSH    a1
    mv      a0, a2
    mv      a1, a3
    bgez    a1, 64f
    CALL    c64_neg
64: mv      a2, a0
    mv      a3, a1
    POP     a1
    POP     a0
    CALL    c64_divu
    POP     t2
    li      t3, SY_PERCENT
    bne     s3, t3, 65f
    mv      a0, a2                      # x % y: of x's sign
    mv      a1, a3
    bgez    s6, 90f
    CALL    c64_neg
    j       90f
65: xor     t2, t2, s6                  # x / y: less than 0 if one is
    bgez    t2, 90f
    CALL    c64_neg
    j       90f
66: CALL    c64_divu                    # unsigned
    li      t3, SY_PERCENT
    bne     s3, t3, 90f
    mv      a0, a2
    mv      a1, a3
    j       90f
69: lla     a0, msg_const_failed
    mv      a1, s2
    j       error_node_msg
90: PUSH    a0                          # made its type
    PUSH    a1
    mv      a0, s2
    CALL    type_of
    lw      a0, 0(a0)
    CALL    final_type
    mv      a2, a0
    POP     a1
    POP     a0
    CALL    wrap64
    POP     s7
    POP     s6
    POP     s5
    POP     s4
    POP     s3
    POP     s2
    RET

# wrap64 -- a0, a1 = the number a0, a1 (low word, high) made of the type
# a2: of its bits, and 64 by its sign, or by 0s.
wrap64:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    mv      s2, a0
    mv      s3, a1
    mv      s4, a2
    mv      a0, a2
    CALL    size_of
    li      t2, 8
    bgeu    a0, t2, 9f
    slli    t2, a0, 3                   # 32 less its bits
    li      t3, 32
    sub     t3, t3, t2
    sll     s2, s2, t3
    addi    t4, s4, -TY_I8
    li      t5, TY_I64 - TY_I8 + 1
    bgeu    t4, t5, 1f
    sra     s2, s2, t3
    srai    s3, s2, 31
    j       9f
1:  srl     s2, s2, t3
    li      s3, 0
9:  mv      a0, s2
    mv      a1, s3
    POP     s4
    POP     s3
    POP     s2
    RET

# c64_neg -- a0, a1 = -(a0, a1), of 64 bits (low word, high).
c64_neg:
    not     a0, a0
    not     a1, a1
    addi    a0, a0, 1
    seqz    t2, a0
    add     a1, a1, t2
    RET

# c64_mul -- a0, a1 = (a0, a1) * (a2, a3), of 64 bits: each bit of y that
# is 1, x shifted by it, added (t4, t5).
c64_mul:
    li      t4, 0
    li      t5, 0
1:  or      t2, a2, a3
    beqz    t2, 3f
    andi    t2, a2, 1
    beqz    t2, 2f
    add     t2, t4, a0
    sltu    t3, t2, t4
    add     t5, t5, a1
    add     t5, t5, t3
    mv      t4, t2
2:  srli    t2, a0, 31                  # x << 1, y >> 1
    slli    a1, a1, 1
    or      a1, a1, t2
    slli    a0, a0, 1
    slli    t2, a3, 31
    srli    a2, a2, 1
    or      a2, a2, t2
    srli    a3, a3, 1
    j       1b
3:  mv      a0, t4
    mv      a1, t5
    RET

# c64_divu -- a0, a1 = (a0, a1) / (a2, a3), and a2, a3 what is left, of
# 64 bits, unsigned, y not 0: by a bit at a time from the top, as
# rt64_div (x made x / y, t4 t5 what is left).
c64_divu:
    li      t4, 0
    li      t5, 0
    li      t6, 64
1:  srli    t2, a1, 31                  # what is left << 1, and x's top
    slli    t5, t5, 1
    srli    t3, t4, 31
    or      t5, t5, t3
    slli    t4, t4, 1
    or      t4, t4, t2
    srli    t3, a0, 31                  # x << 1
    slli    a1, a1, 1
    or      a1, a1, t3
    slli    a0, a0, 1
    bltu    t5, a3, 3f                  # y in what is left: taken out
    bne     t5, a3, 2f
    bltu    t4, a2, 3f
2:  sltu    t3, t4, a2
    sub     t4, t4, a2
    sub     t5, t5, a3
    sub     t5, t5, t3
    ori     a0, a0, 1
3:  addi    t6, t6, -1
    bnez    t6, 1b
    mv      a2, t4
    mv      a3, t5
    RET

# c64_shl -- a0, a1 = (a0, a1) << a2 (0 to 63), of 64 bits.
c64_shl:
    beqz    a2, 9f
    li      t2, 32
    bltu    a2, t2, 1f
    addi    t3, a2, -32
    sll     a1, a0, t3
    li      a0, 0
    RET
1:  sub     t3, t2, a2
    srl     t3, a0, t3
    sll     a1, a1, a2
    or      a1, a1, t3
    sll     a0, a0, a2
9:  RET

# c64_shr -- a0, a1 = (a0, a1) >> a2 (0 to 63), of 64 bits: by its sign
# if a3 is 1, or by 0s.
c64_shr:
    beqz    a2, 9f
    li      t2, 32
    bltu    a2, t2, 1f
    addi    t3, a2, -32
    srl     a0, a1, t3
    li      t4, 0
    beqz    a3, 2f
    sra     a0, a1, t3
    srai    t4, a1, 31
2:  mv      a1, t4
    RET
1:  sub     t3, t2, a2
    sll     t3, a1, t3
    srl     a0, a0, a2
    or      a0, a0, t3
    srl     t4, a1, a2
    beqz    a3, 2b
    sra     t4, a1, a2
    j       2b
9:  RET

# number_value -- a0 = the value of the number that is the node a0 (a1 its
# high word, of 64 bits), which its type is to hold; it may be as much as
# one past the most if a1 is 1 (it is made less: -128i8).  Or the error.
number_value:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    PUSH    s5
    mv      s2, a0
    mv      s4, a1
    lw      t2, 4(s2)                   # its digits
    lw      t3, 4(t2)                   # t3: where they are
    lw      t4, 8(t2)
    add     t4, t3, t4                  # t4: their end
    li      t5, 10                      # t5: the base
    lbu     t6, 0(t3)
    li      a0, '0'
    bne     t6, a0, 1f
    addi    a0, t3, 1
    bgeu    a0, t4, 1f
    lbu     t6, 1(t3)
    li      a0, 'x'
    li      t5, 16
    beq     t6, a0, 11f
    li      a0, 'b'
    li      t5, 2
    beq     t6, a0, 11f
    li      t5, 10
    j       1f
11: addi    t3, t3, 2
1:  li      s3, 0                       # the value: s3 low, s5 high
    li      s5, 0
2:  bgeu    t3, t4, 5f
    lbu     t6, 0(t3)
    li      a0, '_'
    beq     t6, a0, 4f
    addi    a1, t6, -'0'
    li      a0, 10
    bltu    a1, a0, 3f
    li      a0, 16
    bne     t5, a0, 5f                  # the suffix
    ori     a1, t6, 0x20
    addi    a1, a1, -'a'
    li      a0, 6
    bgeu    a1, a0, 5f
    addi    a1, a1, 10
3:  # the value = the value * base + a1, to 64 bits, or too large
    li      a0, 10
    bne     t5, a0, 31f
    srli    a0, s5, 29                  # * 10: * 8, which is not to be
    bnez    a0, too_large               #   more, and * 2, added
    slli    a3, s5, 1
    srli    a0, s3, 31
    or      a3, a3, a0
    slli    a2, s3, 1
    slli    s5, s5, 3
    srli    a0, s3, 29
    or      s5, s5, a0
    slli    s3, s3, 3
    add     s3, s3, a2
    sltu    a0, s3, a2
    add     a3, a3, a0
    add     s5, s5, a3
    bltu    s5, a3, too_large
    j       33f
31: li      a0, 16
    bne     t5, a0, 32f
    srli    a0, s5, 28
    bnez    a0, too_large
    slli    s5, s5, 4
    srli    a0, s3, 28
    or      s5, s5, a0
    slli    s3, s3, 4
    j       33f
32: srli    a0, s5, 31
    bnez    a0, too_large
    slli    s5, s5, 1
    srli    a0, s3, 31
    or      s5, s5, a0
    slli    s3, s3, 1
33: add     s3, s3, a1
    sltu    a0, s3, a1
    add     s5, s5, a0
    bltu    s5, a0, too_large
4:  addi    t3, t3, 1
    j       2b
5:  # the most its type holds
    mv      a0, s2
    CALL    type_of
    lw      a0, 0(a0)
    CALL    final_type
    li      t2, TY_U64                  # u64: whatever is of 64 bits
    beq     a0, t2, 8f
    li      t2, TY_I64                  # i64: less than 1 << 63 (or as
    bne     a0, t2, 6f                  #   much, for -)
    li      t2, 0x80000000
    bltu    s5, t2, 8f
    bne     s5, t2, out_of_range
    bnez    s3, out_of_range
    beqz    s4, out_of_range
    j       8f
6:  bnez    s5, out_of_range            # less: of 32 bits, and its most
    lla     t2, type_most
    slli    t3, a0, 2
    add     t2, t2, t3
    lw      t3, 0(t2)
    add     t3, t3, s4                  # (one more, for -)
    bgtu    s3, t3, out_of_range
8:  mv      a0, s3
    mv      a1, s5
    POP     s5
    POP     s4
    POP     s3
    POP     s2
    RET

too_large:
    li      a0, TY_U64
    mv      t2, a0
    j       1f
out_of_range:
    mv      t2, a0
1:  li      t3, STATE
    sw      zero, S_SINK(t3)
    PUSH    t2
    lla     a1, msg_error
    CALL    wz
    lla     a1, msg_out_of_range
    CALL    wz
    POP     a0
    CALL    wtype
    lla     a1, msg_backtick
    CALL    wz
    lla     a1, msg_nl
    CALL    wz
    mv      a0, s2
    j       error_node

# --- writing code ---

# emit_tpl -- the a2 words from a1, written to the output.
emit_tpl:
1:  beqz    a2, 2f
    lw      a0, 0(a1)
    CALL    emit_word
    addi    a1, a1, 4
    addi    a2, a2, -1
    j       1b
2:  RET

# emit_load -- lb/lbu/lh/lhu/lw a0, a1(a0): as the type a0 is held in a
# register (signed, or not).
emit_load:
    PUSH    s2
    mv      s2, a1
    CALL    final_type
    li      t2, TY_STRUCT0              # (a pointer: as a u32)
    bltu    a0, t2, 1f
    li      a0, TY_U32
1:  lla     t2, load_tpl
    slli    t3, a0, 2
    add     t2, t2, t3
    lw      a0, 0(t2)
    mv      a1, s2
    CALL    emit_imm_i
    POP     s2
    RET

# emit_store_a1, emit_store_s0 -- sb/sh/sw a0, a1(a1) (a1(s0)): as large as
# the type a0.
emit_store_a1:
    lla     t2, store_a1_tpl
    j       1f
emit_store_s0:
    lla     t2, store_s0_tpl
1:  PUSH    s2
    PUSH    s3
    mv      s2, a1
    mv      s3, t2
    CALL    final_type
    li      t2, TY_STRUCT0              # (a pointer: as a u32)
    bltu    a0, t2, 2f
    li      a0, TY_U32
2:  slli    t3, a0, 2
    add     t2, s3, t3
    lw      a0, 0(t2)
    mv      a1, s2
    CALL    emit_imm_s
    POP     s3
    POP     s2
    RET

# emit_copy -- the a0 bytes at a0 copied to a1: a word at a time, and the
# bytes left, a byte at a time.
emit_copy:
    PUSH    s2
    PUSH    s3
    mv      s2, a0
    li      s3, 0
1:  addi    t2, s3, 4
    bgtu    t2, s2, 2f
    lla     t2, tpl_cp_lw
    lw      a0, 0(t2)
    mv      a1, s3
    CALL    emit_imm_i
    lla     t2, tpl_cp_sw
    lw      a0, 0(t2)
    mv      a1, s3
    CALL    emit_imm_s
    addi    s3, s3, 4
    j       1b
2:  bgeu    s3, s2, 3f
    lla     t2, tpl_cp_lbu
    lw      a0, 0(t2)
    mv      a1, s3
    CALL    emit_imm_i
    lla     t2, tpl_cp_sb
    lw      a0, 0(t2)
    mv      a1, s3
    CALL    emit_imm_s
    addi    s3, s3, 1
    j       2b
3:  POP     s3
    POP     s2
    RET

# emit_imm_i -- the instruction a0, with a1 its 12 bits of I-type.
emit_imm_i:
    slli    t2, a1, 20
    or      a0, a0, t2
    j       emit_word

# emit_imm_s -- the instruction a0, with a1 its 12 bits of S-type.
emit_imm_s:
    srli    t2, a1, 5
    andi    t2, t2, 0x7F
    slli    t2, t2, 25
    or      a0, a0, t2
    andi    t2, a1, 0x1F
    slli    t2, t2, 7
    or      a0, a0, t2
    j       emit_word

# emit_li_a0 -- li a0, a0.
emit_li_a0:
    li      a1, 10
    j       emit_li

# emit_li -- li x<a1>, a0: by addi, or by lui and addi.
emit_li:
    PUSH    s2
    PUSH    s3
    mv      s2, a0
    mv      s3, a1
    addi    t2, s2, 2047                # in 12 bits?
    addi    t2, t2, 1
    li      t3, 4096
    bgeu    t2, t3, 1f
    slli    a0, s2, 20                  # addi rd, zero, v
    slli    t2, s3, 7
    or      a0, a0, t2
    ori     a0, a0, 0x13
    CALL    emit_word
    j       3f
1:  li      t2, 0x800                   # lui rd, (v + 0x800) >> 12
    add     t2, s2, t2
    srli    t2, t2, 12
    slli    a0, t2, 12
    slli    t3, s3, 7
    or      a0, a0, t3
    ori     a0, a0, 0x37
    slli    t2, t2, 12                  # and what is left: addi
    sub     s2, s2, t2
    CALL    emit_word
    beqz    s2, 3f
    slli    a0, s2, 20
    slli    t2, s3, 7
    or      a0, a0, t2
    slli    t2, s3, 15
    or      a0, a0, t2
    ori     a0, a0, 0x13
    CALL    emit_word
3:  POP     s3
    POP     s2
    RET

# patch_j -- the word at a0 made `j a1`.
patch_j:
    sub     t2, a1, a0
    srli    t3, t2, 20                  # imm[20]    -> bit 31
    andi    t3, t3, 1
    slli    t4, t3, 31
    srli    t3, t2, 1                   # imm[10:1]  -> bits 30:21
    andi    t3, t3, 0x3FF
    slli    t3, t3, 21
    or      t4, t4, t3
    srli    t3, t2, 11                  # imm[11]    -> bit 20
    andi    t3, t3, 1
    slli    t3, t3, 20
    or      t4, t4, t3
    srli    t3, t2, 12                  # imm[19:12] -> bits 19:12
    andi    t3, t3, 0xFF
    slli    t3, t3, 12
    or      t4, t4, t3
    ori     t4, t4, 0x6F
    sw      t4, 0(a0)
    RET

# add_fixup -- the `j` at a0 is to go to the fn (or the instance) a1, when
# its code is written; or, if a1 is 0, to the return entry.  A fn or an
# instance so first gone to is put on the list of what is compiled
# (WORK): so code is written only for what main comes to.
add_fixup:
    li      t2, STATE
    lw      t3, S_FIXUPS(t2)
    addi    t4, t3, 8
    li      t5, FIXUPS_END
    bgtu    t4, t5, fixups_full
    sw      a0, 0(t3)
    sw      a1, 4(t3)
    sw      t4, S_FIXUPS(t2)
    beqz    a1, 9f                      # a fn, or an instance, not yet to be
    lw      t3, S_CHECKING(t2)          #   compiled: it is now (WORK), and
    bnez    t3, 9f                      #   so marked (an instance's +56, a
    li      t3, INSTS                   #   fn's FAUX: 1); but not of a fn
    bltu    a1, t3, 1f                  #   not reached
    li      t3, INSTS_END
    bgeu    a1, t3, 1f
    addi    t3, a1, 56
    j       2f
1:  li      t3, TREE                    # (the runtime's: a place, as it is)
    bltu    a1, t3, 9f
    li      t3, TREE_END
    bgeu    a1, t3, 9f
    li      t3, TREE
    sub     t3, a1, t3
    srli    t3, t3, 2
    li      t4, FAUX
    add     t3, t3, t4
2:  lw      t4, 0(t3)
    bnez    t4, 9f
    li      t4, 1
    sw      t4, 0(t3)
    lw      t3, S_WORK_TAIL(t2)
    li      t4, WORK_END
    bgeu    t3, t4, fixups_full
    sw      a1, 0(t3)
    addi    t3, t3, 4
    sw      t3, S_WORK_TAIL(t2)
9:  RET

# gen_bst -- the search tree of the ids a0 to a1 (t0 the id): each to the
# place its call comes back to (SITES).
gen_bst:
    PUSH    s2
    PUSH    s3
    PUSH    s4
    mv      s2, a0
    mv      s3, a1
    blt     s3, s2, 9f                  # none: (it cannot be) a j to itself
    bne     s2, s3, 1f
    slli    t2, s2, 2                   # one: j there
    li      t3, SITES
    add     t2, t2, t3
    lw      s4, 0(t2)
    li      t2, CTX
    lw      a0, OUT(t2)
    PUSH    a0
    li      a0, 0x6F
    CALL    emit_word
    POP     a0
    mv      a1, s4
    CALL    patch_j
    j       8f
1:  add     s4, s2, s3                  # its middle
    srli    s4, s4, 1
    mv      a0, s4
    li      a1, 6                       # li t1, middle
    CALL    emit_li
    lla     a1, tpl_bne_t0t1_8          # bne t0, t1, +8; j its place
    li      a2, 1
    CALL    emit_tpl
    slli    t2, s4, 2
    li      t3, SITES
    add     t2, t2, t3
    lw      a1, 0(t2)
    li      t2, CTX
    lw      a0, OUT(t2)
    PUSH    a1
    PUSH    a0
    li      a0, 0x6F
    CALL    emit_word
    POP     a0
    POP     a1
    CALL    patch_j
    lla     a1, tpl_bge_t0t1_8          # bge t0, t1, +8; j the less
    li      a2, 1
    CALL    emit_tpl
    li      t2, CTX
    lw      a0, OUT(t2)
    PUSH    a0
    li      a0, 0x6F
    CALL    emit_word
    addi    a0, s4, 1                   # the more, here
    mv      a1, s3
    CALL    gen_bst
    POP     a0                          # the less, here
    li      t2, CTX
    lw      a1, OUT(t2)
    CALL    patch_j
    mv      a0, s2
    addi    a1, s4, -1
    CALL    gen_bst
    j       8f
9:  li      t2, CTX
    lw      a0, OUT(t2)
    PUSH    a0
    li      a0, 0x6F
    CALL    emit_word
    POP     a0
    mv      a1, a0
    CALL    patch_j
8:  POP     s4
    POP     s3
    POP     s2
    RET

# --- writing ----------------------------------------------------------------

# wz -- the bytes from a1, to a 0, written (WBYTE).
wz:
1:  lbu     a0, 0(a1)
    beqz    a0, 2f
    WBYTE   a0
    addi    a1, a1, 1
    j       1b
2:  RET

# wstr -- a2 bytes from a1, written.
wstr:
1:  beqz    a2, 2f
    lbu     a0, 0(a1)
    WBYTE   a0
    addi    a1, a1, 1
    addi    a2, a2, -1
    j       1b
2:  RET

# wspaces -- a2 spaces, written.
wspaces:
1:  beqz    a2, 2f
    li      a0, ' '
    WBYTE   a0
    addi    a2, a2, -1
    j       1b
2:  RET

# wdec -- the number a1, written in decimal.  The machine has no divide:
# each digit is how many times its power of ten is taken away.
wdec:
    lla     a3, powers
    li      a4, 0                       # a digit written yet?
1:  lw      a5, 0(a3)
    beqz    a5, 6f
    li      a0, '0'
2:  bltu    a1, a5, 3f
    sub     a1, a1, a5
    addi    a0, a0, 1
    j       2b
3:  bnez    a4, 4f                      # a 0 before any other digit is
    li      t5, '0'                     #   not written, unless it is the
    bne     a0, t5, 4f                  #   last
    li      t5, 1
    bne     a5, t5, 5f
4:  li      a4, 1
    WBYTE   a0
5:  addi    a3, a3, 4
    j       1b
6:  RET

# --- errors -----------------------------------------------------------------

# error_at -- the error, as rustc says one, and stop (docs/stdlib.md 4.4):
#   a0 = what it is: the start of its message, to a 0
#   a1 = where it is, in the input     a2 = how many bytes it is
#   a3, a4 = bytes to put after a0 (a4 = how many: 0 for none)
#   a5 = the end of the message, to a 0 (0 for none)
#
#   error: <a0><a3, a4><a5>
#    --> <file>:<line>:<column>
#     |
#   <line> | <the line>
#     |    ^^^
#
#   error: aborting due to previous error
#
# Its file is the last whose text begins at or before it; its line, one
# more than the newlines from there to it; its column, one more than the
# bytes from the line's start.  Under the bytes of the line before it, a
# tab where the line has one, so that the ^ are under it; and a ^ for each
# byte of it on its line, one at the least.  It never returns: so it
# keeps none of s0-s9.
#   s1 = where it is    s2 = how many bytes    s3 = how wide the line's
#   number is   s7 = its file   s8 = its line   s0 = the line's start
#   s9 = the line's end
error_at:
    mv      s6, a0
    mv      s1, a1
    mv      s2, a2
    mv      s3, a3
    mv      s4, a4
    mv      s5, a5
    li      t2, STATE
    sw      zero, S_SINK(t2)            # to the serial port
    lla     a1, msg_error
    CALL    wz
    mv      a1, s6
    CALL    wz
    mv      a1, s3
    mv      a2, s4
    CALL    wstr
    beqz    s5, 1f
    mv      a1, s5
    CALL    wz
1:  lla     a1, msg_nl
    CALL    wz
# error_location -- the rest of an error whose first line is written:
# where it is, s1, and how many bytes, s2; the serial port where it goes.
error_location:
    # its file
    li      t2, STATE
    lw      t3, S_FILES(t2)
    li      s7, FILES
    mv      t4, s7
2:  addi    t4, t4, 12
    bgeu    t4, t3, 3f
    lw      t5, 0(t4)
    bltu    s1, t5, 3f
    mv      s7, t4
    j       2b
3:  # its line, and the line's start
    lw      t4, 0(s7)
    li      s8, 1
    mv      s0, t4
4:  bgeu    t4, s1, 5f
    lbu     t5, 0(t4)
    addi    t4, t4, 1
    li      t6, '\n'
    bne     t5, t6, 4b
    addi    s8, s8, 1
    mv      s0, t4
    j       4b
5:  # the line's end: a newline, a marker, or the input's end
    li      t2, CTX
    lw      t3, END(t2)
    mv      s9, s0
6:  bgeu    s9, t3, 7f
    lbu     t5, 0(s9)
    li      t6, '\n'
    beq     t5, t6, 7f
    li      t6, 1
    beq     t5, t6, 7f
    addi    s9, s9, 1
    j       6b
7:  beq     s9, s0, 8f                  # (a carriage return at its end is
    lbu     t5, -1(s9)                  #   not shown)
    li      t6, '\r'
    bne     t5, t6, 8f
    addi    s9, s9, -1
8:  li      s3, 1                       # how wide the line's number is
    li      t4, 10
9:  bltu    s8, t4, 10f
    addi    s3, s3, 1
    slli    t5, t4, 3
    slli    t6, t4, 1
    add     t4, t5, t6
    j       9b
10: mv      a2, s3                      #  --> file:line:column
    CALL    wspaces
    lla     a1, msg_arrow
    CALL    wz
    lw      a1, 4(s7)
    lw      a2, 8(s7)
    CALL    wstr
    lla     a1, msg_colon
    CALL    wz
    mv      a1, s8
    CALL    wdec
    lla     a1, msg_colon
    CALL    wz
    sub     a1, s1, s0
    addi    a1, a1, 1
    CALL    wdec
    lla     a1, msg_nl
    CALL    wz
    addi    a2, s3, 1                   #   |
    CALL    wspaces
    lla     a1, msg_bar_nl
    CALL    wz
    mv      a1, s8                      # line | the line
    CALL    wdec
    lla     a1, msg_bar_line
    CALL    wz
    mv      a1, s0
    sub     a2, s9, s0
    CALL    wstr
    lla     a1, msg_nl
    CALL    wz
    addi    a2, s3, 1                   #   |    ^^^
    CALL    wspaces
    lla     a1, msg_bar_under
    CALL    wz
    mv      s4, s0
11: bgeu    s4, s1, 13f
    lbu     t5, 0(s4)
    lla     a1, msg_space
    li      t6, '\t'
    bne     t5, t6, 12f
    lla     a1, msg_tab
12: CALL    wz
    addi    s4, s4, 1
    j       11b
13: li      s5, 1                       # how many ^
    bgeu    s1, s9, 15f
    sub     s5, s9, s1
    bgeu    s2, s5, 14f
    mv      s5, s2
14: bnez    s5, 15f
    li      s5, 1
15: lla     a1, msg_caret
    CALL    wz
    addi    s5, s5, -1
    bnez    s5, 15b
    lla     a1, msg_aborting
    CALL    wz
    j       exit_1

# error_plain -- the error a0 (its message, to a 0), of no place, and
# stop: for a program too large for the compiler.
error_plain:
    mv      s6, a0
    li      t2, STATE
    sw      zero, S_SINK(t2)
    lla     a1, msg_error
    CALL    wz
    mv      a1, s6
    CALL    wz
    lla     a1, msg_aborting
    CALL    wz
    j       exit_1

tokens_full:
    lla     a0, msg_tokens_full
    j       error_plain
files_full:
    lla     a0, msg_files_full
    j       error_plain

# --- failing: what is wrong with the compiler, not the program --------------

calls_full:
    lla     a0, msg_calls_full
    j       fail
output_full:
    lla     a0, msg_output_full
    j       fail
dispatch_lost:
    lla     a0, msg_lost
    j       fail

# fail -- write the string at a0, which ends with a 0, to the serial port,
# and exit with 1.  (Straight to the port: it may be that writing is
# what failed.)
fail:
    li      t2, UART
1:  lbu     t3, 0(a0)
    beqz    t3, exit_1
2:  lbu     t4, 5(t2)                   # Line Status Register
    andi    t4, t4, 0x20                # room to write a byte?
    beqz    t4, 2b
    sb      t3, 0(t2)
    addi    a0, a0, 1
    j       1b
exit_1:
    li      t0, FINISHER
    li      t1, 0x00013333              # exit 1
    sw      t1, 0(t0)
1:  j       1b

# --- the dispatch: after every CALL, so that it knows them all ---------------

dispatch:
    lw      t0, 0(s11)                  # the id: popped
    addi    s11, s11, 4
    li      t1, N_CALLS
    bgeu    t0, t1, dispatch_lost       # none of ours
    BST     0, %(N_CALLS - 1)

# --- data -------------------------------------------------------------------

    .balign 4, 0                        # (with a fill: as data, and not as code)
powers:
    .word   1000000000, 100000000, 10000000, 1000000, 100000
    .word   10000, 1000, 100, 10, 1, 0

# The kinds of token, by T_*: 8 bytes each.
kind_names:
    .ascii  "end\0\0\0\0\0"
    .ascii  "name\0\0\0\0"
    .ascii  "keyword\0"
    .ascii  "number\0\0"
    .ascii  "string\0\0"
    .ascii  "byte\0\0\0\0"
    .ascii  "symbol\0\0"

# The symbols: 4 bytes each, how long it is and it, the longest first so
# that the first that is there is the longest.  Which one a token is, is
# its place here (T_SYMBOL).
symbols:
    .ascii  "\3<<="                     #  0
    .ascii  "\3>>="                     #  1
    .ascii  "\3..."                     #  2
    .ascii  "\2::\0"                    #  3
    .ascii  "\2->\0"                    #  4
    .ascii  "\2<=\0"                    #  5
    .ascii  "\2>=\0"                    #  6
    .ascii  "\2==\0"                    #  7
    .ascii  "\2!=\0"                    #  8
    .ascii  "\2&&\0"                    #  9
    .ascii  "\2||\0"                    # 10
    .ascii  "\2<<\0"                    # 11
    .ascii  "\2>>\0"                    # 12
    .ascii  "\2+=\0"                    # 13
    .ascii  "\2-=\0"                    # 14
    .ascii  "\2*=\0"                    # 15
    .ascii  "\2/=\0"                    # 16
    .ascii  "\2%=\0"                    # 17
    .ascii  "\2&=\0"                    # 18
    .ascii  "\2^=\0"                    # 19
    .ascii  "\2|=\0"                    # 20
    .ascii  "\1(\0\0"                   # 21
    .ascii  "\1)\0\0"                   # 22
    .ascii  "\1{\0\0"                   # 23
    .ascii  "\1}\0\0"                   # 24
    .ascii  "\1[\0\0"                   # 25
    .ascii  "\1]\0\0"                   # 26
    .ascii  "\1,\0\0"                   # 27
    .ascii  "\1;\0\0"                   # 28
    .ascii  "\1:\0\0"                   # 29
    .ascii  "\1.\0\0"                   # 30
    .ascii  "\1!\0\0"                   # 31
    .ascii  "\1?\0\0"                   # 32
    .ascii  "\1+\0\0"                   # 33
    .ascii  "\1-\0\0"                   # 34
    .ascii  "\1*\0\0"                   # 35
    .ascii  "\1/\0\0"                   # 36
    .ascii  "\1%\0\0"                   # 37
    .ascii  "\1<\0\0"                   # 38
    .ascii  "\1>\0\0"                   # 39
    .ascii  "\1=\0\0"                   # 40
    .ascii  "\1&\0\0"                   # 41
    .ascii  "\1^\0\0"                   # 42
    .ascii  "\1|\0\0"                   # 43
    .ascii  "\1~\0\0"                   # 44
    .ascii  "\0\0\0\0"

# The keywords: how long each is, and it.  Which one a token is, is its
# place here (T_KEYWORD).
keywords:
    .ascii  "\2fn"                      #  0
    .ascii  "\5macro"                   #  1
    .ascii  "\6struct"                  #  2
    .ascii  "\5trait"                   #  3
    .ascii  "\4impl"                    #  4
    .ascii  "\3let"                     #  5
    .ascii  "\3var"                     #  6
    .ascii  "\4loop"                    #  7
    .ascii  "\5break"                   #  8
    .ascii  "\6return"                  #  9
    .ascii  "\2as"                      # 10
    .ascii  "\4self"                    # 11
    .ascii  "\4Self"                    # 12
    .ascii  "\4true"                    # 13
    .ascii  "\5false"                   # 14
    .ascii  "\3mut"                     # 15
    .ascii  "\5const"                   # 16
    .ascii  "\3for"                     # 17
    .byte   0

# The suffixes of a number: how long each is, and it.  Which one a number
# has is its place here, from 1 (T_NUMBER).
suffixes:
    .ascii  "\2u8\3u16\3u32\3u64\2i8\3i16\3i32\3i64"
    .byte   0

# How much each symbol binds, as an operator between two (parse_expr): 0
# for one that is none.
binary_prec:
    .byte   1, 1, 0, 0, 0, 9, 9, 8      #  0 <<= >>= ... :: -> <= >= ==
    .byte   8, 4, 3, 10, 10, 1, 1, 1    #  8 != && || << >> += -= *=
    .byte   1, 1, 1, 1, 1, 0, 0, 0      # 16 /= %= &= ^= |= ( ) {
    .byte   0, 0, 0, 0, 0, 0, 0, 0      # 24 } [ ] , ; : . !
    .byte   2, 11, 11, 12, 12, 12, 9, 9 # 32 ? + - * / % < >
    .byte   1, 7, 6, 5, 0, 0, 0         # 40 = & ^ | ~ (&mut) ..

# The kinds of node, by N_*, as dump_tree writes them: 16 bytes each.
node_names:
    .ascii  "?\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"
    .ascii  "program\0\0\0\0\0\0\0\0\0"
    .ascii  "fn\0\0\0\0\0\0\0\0\0\0\0\0\0\0"
    .ascii  "struct\0\0\0\0\0\0\0\0\0\0"
    .ascii  "field\0\0\0\0\0\0\0\0\0\0\0"
    .ascii  "trait\0\0\0\0\0\0\0\0\0\0\0"
    .ascii  "impl\0\0\0\0\0\0\0\0\0\0\0\0"
    .ascii  "macro\0\0\0\0\0\0\0\0\0\0\0"
    .ascii  "mparam\0\0\0\0\0\0\0\0\0\0"
    .ascii  "body\0\0\0\0\0\0\0\0\0\0\0\0"
    .ascii  "generics\0\0\0\0\0\0\0\0"
    .ascii  "gparam\0\0\0\0\0\0\0\0\0\0"
    .ascii  "params\0\0\0\0\0\0\0\0\0\0"
    .ascii  "param\0\0\0\0\0\0\0\0\0\0\0"
    .ascii  "self\0\0\0\0\0\0\0\0\0\0\0\0"
    .ascii  "block\0\0\0\0\0\0\0\0\0\0\0"
    .ascii  "let\0\0\0\0\0\0\0\0\0\0\0\0\0"
    .ascii  "number\0\0\0\0\0\0\0\0\0\0"
    .ascii  "string\0\0\0\0\0\0\0\0\0\0"
    .ascii  "byte\0\0\0\0\0\0\0\0\0\0\0\0"
    .ascii  "bool\0\0\0\0\0\0\0\0\0\0\0\0"
    .ascii  "unit\0\0\0\0\0\0\0\0\0\0\0\0"
    .ascii  "path\0\0\0\0\0\0\0\0\0\0\0\0"
    .ascii  "seg\0\0\0\0\0\0\0\0\0\0\0\0\0"
    .ascii  "struct-lit\0\0\0\0\0\0"
    .ascii  "field-init\0\0\0\0\0\0"
    .ascii  "array\0\0\0\0\0\0\0\0\0\0\0"
    .ascii  "array-rep\0\0\0\0\0\0\0"
    .ascii  "unary\0\0\0\0\0\0\0\0\0\0\0"
    .ascii  "binary\0\0\0\0\0\0\0\0\0\0"
    .ascii  "assign\0\0\0\0\0\0\0\0\0\0"
    .ascii  "ternary\0\0\0\0\0\0\0\0\0"
    .ascii  "cast\0\0\0\0\0\0\0\0\0\0\0\0"
    .ascii  "call\0\0\0\0\0\0\0\0\0\0\0\0"
    .ascii  "method\0\0\0\0\0\0\0\0\0\0"
    .ascii  "dot\0\0\0\0\0\0\0\0\0\0\0\0\0"
    .ascii  "index\0\0\0\0\0\0\0\0\0\0\0"
    .ascii  "loop\0\0\0\0\0\0\0\0\0\0\0\0"
    .ascii  "break\0\0\0\0\0\0\0\0\0\0\0"
    .ascii  "return\0\0\0\0\0\0\0\0\0\0"
    .ascii  "macro-use\0\0\0\0\0\0\0"
    .ascii  "type\0\0\0\0\0\0\0\0\0\0\0\0"
    .ascii  "ref\0\0\0\0\0\0\0\0\0\0\0\0\0"
    .ascii  "ptr\0\0\0\0\0\0\0\0\0\0\0\0\0"
    .ascii  "slice\0\0\0\0\0\0\0\0\0\0\0"
    .ascii  "array-type\0\0\0\0\0\0"
    .ascii  "unit-type\0\0\0\0\0\0\0"
    .ascii  "reborrow\0\0\0\0\0\0\0\0"
    .ascii  "asm\0\0\0\0\0\0\0\0\0\0\0\0\0"
    .ascii  "asm-in\0\0\0\0\0\0\0\0\0\0"
    .ascii  "asm-reg\0\0\0\0\0\0\0\0\0"

# The program's runtime (docs/stdlib.md 5.8), as it is copied, before its
# functions: its start (the trap vector, the stacks, the call of main,
# whose j is made to go to it, and the exit, with what main gives back);
# and the functions that the machine has no instruction for, and what
# stops the program, a panic.  Its functions are called as the
# program's are, and end at rt_ret, a j that is made to go to the return
# entry.  Each is where RT_* says (.org holds it there).
rt_start:
    j       rt_init
    .org    rt_start + RT_CALL          # (an error, if it is not there)
rt_call:
    j       .                           # (to main)
    .org    rt_start + RT_BACK
rt_back:                                # main comes back here: a0 its value
    lui     t1, 0x5
    addi    t1, t1, 0x555               # 0x5555: exit 0
    beqz    a0, 1f
    slli    t1, a0, 16                  # or exit a0: a0 << 16 | 0x3333
    lui     t2, 0x3
    addi    t2, t2, 0x333
    or      t1, t1, t2
1:  lui     t0, 0x100                   # the test finisher
    sw      t1, 0(t0)
2:  j       2b
    .org    rt_start + RT_RET
rt_ret:
    j       .                           # (to the return entry)

# a0 / a1, a0 % a1, unsigned and signed: by rt_core, t6 1 for what is
# left over, a6 and a7 the signs of a0 and a1 (1 for less than 0).
    .org    rt_start + RT_DIVU
rt_divu:
    li      t6, 0
    li      a6, 0
    li      a7, 0
    j       rt_core
    .org    rt_start + RT_REMU
rt_remu:
    li      t6, 1
    li      a6, 0
    li      a7, 0
    j       rt_core
    .org    rt_start + RT_DIV
rt_div:
    li      t6, 0
    j       rt_signed
    .org    rt_start + RT_REM
rt_rem:
    li      t6, 1
    j       rt_signed

    .org    rt_start + RT_INDEX
    j       rt_index
    .org    rt_start + RT_OP64
    j       rt_op64
    .org    rt_start + RT_SLICE
    j       rt_slice

# a0 * a1: each bit of a1 that is 1, a0 shifted by it, added.
    .org    rt_start + RT_MUL
rt_mul:
    mv      t2, a0
    li      a0, 0
1:  beqz    a1, rt_ret
    andi    t3, a1, 1
    beqz    t3, 2f
    add     a0, a0, t2
2:  slli    t2, t2, 1
    srli    a1, a1, 1
    j       1b

rt_signed:
    li      t2, -1                      # the least of its type (t1) / -1
    bne     a1, t2, 1f
    beq     a0, t1, rt_overflow
1:  srli    a6, a0, 31
    srli    a7, a1, 31
    beqz    a6, 1f
    neg     a0, a0
1:  beqz    a7, rt_core
    neg     a1, a1
# By a bit at a time, from the top: t2 what a0 / a1 is, t3 what is left.
rt_core:
    beqz    a1, rt_div0
    li      t2, 0
    li      t3, 0
    li      t4, 32
1:  slli    t3, t3, 1
    srli    t5, a0, 31
    or      t3, t3, t5
    slli    a0, a0, 1
    slli    t2, t2, 1
    bltu    t3, a1, 2f
    sub     t3, t3, a1
    ori     t2, t2, 1
2:  addi    t4, t4, -1
    bnez    t4, 1b
    beqz    t6, 3f
    mv      a0, t3                      # what is left: of a0's sign
    beqz    a6, rt_ret
    neg     a0, a0
    j       rt_ret
3:  mv      a0, t2                      # a0 / a1: less than 0 if one is
    xor     a6, a6, a7
    beqz    a6, rt_ret
    neg     a0, a0
    j       rt_ret

# rt_index -- the panic of an index (a0) not less than the length (t3):
#   panicked: index out of bounds: the len is 3 but the index is 5
# Written by stages (a6 the index, a7 the length, t6 the stage), each a
# string or a number, as there are no calls to make in the runtime.
rt_index:
    lla     s2, rt_msg_index1
    mv      s3, t3
    lla     s4, rt_msg_index2
    mv      s5, a0
    j       rt_panic2
# rt_slice -- the panic of a range (a2 to a0) of what has t3: its end
# more than t3, or its start more than its end.
#   panicked: range end index 5 out of range for slice of length 3
#   panicked: slice index starts at 4 but ends at 2
rt_slice:
    bltu    t3, a0, 1f
    lla     s2, rt_msg_order1
    mv      s3, a2
    lla     s4, rt_msg_order2
    mv      s5, a0
    j       rt_panic2
1:  lla     s2, rt_msg_rend1
    mv      s3, a0
    lla     s4, rt_msg_rend2
    mv      s5, t3
# rt_panic2 -- the panic of a message of two numbers: s2, the number s3,
# s4, the number s5, a newline (the registers may all be changed now).
rt_panic2:
    li      t6, 0
1:  li      t2, 0                       # the next stage
    beq     t6, t2, 10f
    li      t2, 1
    beq     t6, t2, 11f
    li      t2, 2
    beq     t6, t2, 12f
    li      t2, 3
    beq     t6, t2, 13f
    lla     a0, rt_msg_nl
    j       rt_panic
10: mv      a0, s2
    j       20f
12: mv      a0, s4
    j       20f
11: mv      a1, s3
    j       30f
13: mv      a1, s5
    j       30f
20: lui     t2, 0x10000                 # the string at a0
21: lbu     t3, 0(a0)
    beqz    t3, 29f
22: lbu     t4, 5(t2)
    andi    t4, t4, 0x20
    beqz    t4, 22b
    sb      t3, 0(t2)
    addi    a0, a0, 1
    j       21b
29: addi    t6, t6, 1
    j       1b
30: lla     a3, rt_powers               # the number a1, in decimal
    li      a4, 0
    lui     t2, 0x10000
31: lw      a5, 0(a3)
    beqz    a5, 29b
    li      a0, '0'
32: bltu    a1, a5, 33f
    sub     a1, a1, a5
    addi    a0, a0, 1
    j       32b
33: bnez    a4, 34f
    li      t5, '0'
    bne     a0, t5, 34f
    li      t5, 1
    bne     a5, t5, 36f
34: li      a4, 1
35: lbu     t4, 5(t2)
    andi    t4, t4, 0x20
    beqz    t4, 35b
    sb      a0, 0(t2)
36: addi    a3, a3, 4
    j       31b

# rt_op64 -- an operation on 64-bit numbers, each held at an address, its
# low word first: a3 which (OP64_*), a0 x's address, a1 y's (or, for a
# shift, how far; for - and ~, a0's), a2 where the value goes: a0 = a2;
# or, for == and <, the bool.  x is in a4 a5, y in a6 a7 (low, high).
rt_op64:
    lw      a4, 0(a0)
    lw      a5, 4(a0)
    li      t2, OP64_SHL
    bgeu    a3, t2, rt64_shift
    lw      a6, 0(a1)
    lw      a7, 4(a1)
    li      t2, OP64_ADD
    beq     a3, t2, rt64_add
    li      t2, OP64_SUB
    beq     a3, t2, rt64_sub
    li      t2, OP64_AND
    beq     a3, t2, rt64_and
    li      t2, OP64_OR
    beq     a3, t2, rt64_or
    li      t2, OP64_XOR
    beq     a3, t2, rt64_xor
    li      t2, OP64_MUL
    beq     a3, t2, rt64_mul
    li      t2, OP64_EQ
    beq     a3, t2, rt64_eq
    li      t2, OP64_LTU
    beq     a3, t2, rt64_ltu
    li      t2, OP64_LT
    beq     a3, t2, rt64_lt
    li      t2, OP64_NEG
    beq     a3, t2, rt64_neg
    li      t2, OP64_NOT
    beq     a3, t2, rt64_not
    j       rt64_div                    # / and %
rt64_add:
    add     t2, a4, a6
    sltu    t3, t2, a4
    add     a5, a5, a7
    add     a5, a5, t3
    mv      a4, t2
    j       rt64_put
rt64_sub:
    sltu    t3, a4, a6
    sub     a4, a4, a6
    sub     a5, a5, a7
    sub     a5, a5, t3
    j       rt64_put
rt64_and:
    and     a4, a4, a6
    and     a5, a5, a7
    j       rt64_put
rt64_or:
    or      a4, a4, a6
    or      a5, a5, a7
    j       rt64_put
rt64_xor:
    xor     a4, a4, a6
    xor     a5, a5, a7
    j       rt64_put
rt64_not:
    not     a4, a4
    not     a5, a5
    j       rt64_put
rt64_neg:
    not     a4, a4
    not     a5, a5
    addi    a4, a4, 1
    seqz    t2, a4
    add     a5, a5, t2
    j       rt64_put
rt64_eq:
    xor     t2, a4, a6
    xor     t3, a5, a7
    or      t2, t2, t3
    seqz    a0, t2
    j       rt_ret
rt64_ltu:
    sltu    a0, a5, a7
    bne     a5, a7, rt_ret
    sltu    a0, a4, a6
    j       rt_ret
rt64_lt:
    slt     a0, a5, a7
    bne     a5, a7, rt_ret
    sltu    a0, a4, a6
    j       rt_ret
# x * y: each bit of y that is 1, x shifted by it, added (t4 t5).
rt64_mul:
    li      t4, 0
    li      t5, 0
1:  or      t2, a6, a7
    beqz    t2, 3f
    andi    t2, a6, 1
    beqz    t2, 2f
    add     t2, t4, a4
    sltu    t3, t2, t4
    add     t5, t5, a5
    add     t5, t5, t3
    mv      t4, t2
2:  srli    t2, a4, 31                  # x << 1, y >> 1
    slli    a5, a5, 1
    or      a5, a5, t2
    slli    a4, a4, 1
    slli    t2, a7, 31
    srli    a6, a6, 1
    or      a6, a6, t2
    srli    a7, a7, 1
    j       1b
3:  mv      a4, t4
    mv      a5, t5
    j       rt64_put
# x / y, x % y: of their sizes, by a bit at a time from the top (x made
# what x / y is, t4 t5 what is left), as rt_core; a0 the signs to give
# them (1: x / y's, 2: x % y's).  t6 is 1 for x % y (OP64_REMU and
# OP64_REM are odd), for what rt_div0 and rt_overflow say.
rt64_div:
    andi    t6, a3, 1
    li      a0, 0
    li      t2, OP64_DIV
    bltu    a3, t2, 2f
    and     t2, a6, a7                  # signed: the least / -1?
    not     t2, t2
    bnez    t2, 8f
    bnez    a4, 8f
    lui     t2, 0x80000
    beq     a5, t2, rt_overflow
8:  bgez    a5, 1f                      # each of its size
    not     a4, a4
    not     a5, a5
    addi    a4, a4, 1
    seqz    t2, a4
    add     a5, a5, t2
    li      a0, 3
1:  bgez    a7, 2f
    not     a6, a6
    not     a7, a7
    addi    a6, a6, 1
    seqz    t2, a6
    add     a7, a7, t2
    xori    a0, a0, 1
2:  or      t2, a6, a7
    beqz    t2, rt_div0
    li      t4, 0
    li      t5, 0
    li      t6, 64
3:  srli    t2, a5, 31                  # what is left << 1, and x's top
    slli    t5, t5, 1
    srli    t3, t4, 31
    or      t5, t5, t3
    slli    t4, t4, 1
    or      t4, t4, t2
    srli    t3, a4, 31                  # x << 1
    slli    a5, a5, 1
    or      a5, a5, t3
    slli    a4, a4, 1
    bltu    t5, a7, 5f                  # y in what is left: taken out
    bne     t5, a7, 4f
    bltu    t4, a6, 5f
4:  sltu    t3, t4, a6
    sub     t4, t4, a6
    sub     t5, t5, a7
    sub     t5, t5, t3
    ori     a4, a4, 1
5:  addi    t6, t6, -1
    bnez    t6, 3b
    li      t2, OP64_REMU               # x % y: what is left
    beq     a3, t2, 6f
    li      t2, OP64_REM
    bne     a3, t2, 7f
6:  mv      a4, t4
    mv      a5, t5
    srli    a0, a0, 1
7:  andi    a0, a0, 1
    beqz    a0, rt64_put
    not     a4, a4
    not     a5, a5
    addi    a4, a4, 1
    seqz    t2, a4
    add     a5, a5, t2
    j       rt64_put
# x << n, x >> n: n (a1) of 0 to 63.
rt64_shift:
    andi    a1, a1, 63
    beqz    a1, rt64_put
    li      t2, 32
    sub     t3, t2, a1                  # 32 - n (if n is less)
    addi    t4, a1, -32                 # n - 32 (if it is not)
    li      t5, OP64_SHL
    bne     a3, t5, 2f
    bltu    a1, t2, 1f
    sll     a5, a4, t4
    li      a4, 0
    j       rt64_put
1:  sll     a5, a5, a1
    srl     t3, a4, t3
    or      a5, a5, t3
    sll     a4, a4, a1
    j       rt64_put
2:  li      t5, OP64_SHR
    bne     a3, t5, 4f
    bltu    a1, t2, 3f
    srl     a4, a5, t4
    li      a5, 0
    j       rt64_put
3:  srl     a4, a4, a1
    sll     t3, a5, t3
    or      a4, a4, t3
    srl     a5, a5, a1
    j       rt64_put
4:  bltu    a1, t2, 5f                  # >> of a signed one
    sra     a4, a5, t4
    srai    a5, a5, 31
    j       rt64_put
5:  srl     a4, a4, a1
    sll     t3, a5, t3
    or      a4, a4, t3
    sra     a5, a5, a1
rt64_put:
    sw      a4, 0(a2)
    sw      a5, 4(a2)
    mv      a0, a2
    j       rt_ret

# rt_init -- the start: a trap a panic; the stacks, each with a page under
# it that cannot be written (a guard: locked, by the machine's physical
# memory protection, as a NAPOT region of 4 KiB with no permission), so
# that one that is full traps; then the call of main (its id, 0).
#   0x87F00000 to 0x88000000  the stack (sp), down from its top
#   0x87EFF000                its guard
#   0x87E00000 to 0x87EFF000  the stack of return ids (s11), down from
#                             its top (s10 its floor)
#   0x87DFF000                its guard
rt_init:
    lla     t0, rt_trap                 # a trap: a panic
    csrw    mtvec, t0
    li      t0, (RT_GUARD_SP >> 2) | 0x1FF
    csrw    pmpaddr0, t0
    li      t0, (RT_GUARD_IDS >> 2) | 0x1FF
    csrw    pmpaddr1, t0
    li      t0, 0x9898                  # each: locked, NAPOT, no access
    csrw    pmpcfg0, t0
    lui     sp, 0x88000                 # the stack: down from 0x88000000
    lui     s10, 0x87E00                # the stack of return ids: down
    li      s11, RT_GUARD_SP            #   from its guard
    addi    s11, s11, -4
    sw      zero, 0(s11)                # the call of main: its id, 0
    j       rt_call

# rt_div0, rt_overflow -- the panics of / and % (t6 1 for %): by 0, and
# of the least of a signed type by -1, which has no value of its type.
rt_div0:
    lla     a0, rt_msg_div0
    beqz    t6, rt_panic
    lla     a0, rt_msg_rem0
    j       rt_panic
rt_overflow:
    lla     a0, rt_msg_divo
    beqz    t6, rt_panic
    lla     a0, rt_msg_remo
    j       rt_panic
# rt_trap -- a trap: of a write to a guard, a stack that is full; else a
# fault of another kind.
rt_trap:
    csrr    t2, mtval
    li      t3, -4096
    and     t2, t2, t3
    lla     a0, rt_msg_overflow
    li      t3, RT_GUARD_SP
    beq     t2, t3, rt_panic
    li      t3, RT_GUARD_IDS
    beq     t2, t3, rt_panic
    lla     a0, rt_msg_trap
# rt_panic -- the message a0 (to a 0), written to the serial port; and
# exit with 101, as a Rust program that panics does.
rt_panic:
    lui     t2, 0x10000                 # the serial port
1:  lbu     t3, 0(a0)
    beqz    t3, 3f
2:  lbu     t4, 5(t2)
    andi    t4, t4, 0x20
    beqz    t4, 2b
    sb      t3, 0(t2)
    addi    a0, a0, 1
    j       1b
3:  li      a0, 101
    j       rt_back
rt_msg_div0:
    .asciz  "panicked: attempt to divide by zero\n"
rt_msg_rem0:
    .asciz  "panicked: attempt to calculate the remainder with a divisor of zero\n"
rt_msg_divo:
    .asciz  "panicked: attempt to divide with overflow\n"
rt_msg_remo:
    .asciz  "panicked: attempt to calculate the remainder with overflow\n"
rt_msg_trap:
    .asciz  "panicked: the machine trapped\n"
rt_msg_overflow:
    .asciz  "panicked: stack overflow\n"
rt_msg_index1:
    .asciz  "panicked: index out of bounds: the len is "
rt_msg_index2:
    .asciz  " but the index is "
rt_msg_nl:
    .asciz  "\n"
rt_msg_rend1:
    .asciz  "panicked: range end index "
rt_msg_rend2:
    .asciz  " out of range for slice of length "
rt_msg_order1:
    .asciz  "panicked: slice index starts at "
rt_msg_order2:
    .asciz  " but ends at "
    .balign 4, 0
rt_powers:
    .word   1000000000, 100000000, 10000000, 1000000, 100000
    .word   10000, 1000, 100, 10, 1, 0
    .org    rt_start + RT_WORDS * 4
rt_end:

# The instructions the code is made of, as they are copied: a0 is what
# is worked out, a1 the right of an operator, s0 the frame, sp the stack,
# t0 the id of a call.
tpl_base:
tpl_push:       addi    sp, sp, -4
                sw      a0, 0(sp)
tpl_pop_a1:     mv      a1, a0
                lw      a0, 0(sp)
                addi    sp, sp, 4
tpl_mv_a1:      mv      a1, a0
tpl_add:        add     a0, a0, a1
tpl_sub:        sub     a0, a0, a1
tpl_and:        and     a0, a0, a1
tpl_or:         or      a0, a0, a1
tpl_xor:        xor     a0, a0, a1
tpl_sll:        sll     a0, a0, a1
tpl_srl:        srl     a0, a0, a1
tpl_sra:        sra     a0, a0, a1
tpl_eq:         sub     a0, a0, a1
                seqz    a0, a0
tpl_ne:         sub     a0, a0, a1
                snez    a0, a0
tpl_lt:         slt     a0, a0, a1
tpl_ltu:        sltu    a0, a0, a1
tpl_gt:         slt     a0, a1, a0
tpl_gtu:        sltu    a0, a1, a0
tpl_le:         slt     a0, a1, a0
                xori    a0, a0, 1
tpl_leu:        sltu    a0, a1, a0
                xori    a0, a0, 1
tpl_ge:         slt     a0, a0, a1
                xori    a0, a0, 1
tpl_geu:        sltu    a0, a0, a1
                xori    a0, a0, 1
tpl_neg:        sub     a0, zero, a0
tpl_not:        xori    a0, a0, 1
tpl_bnot:       xori    a0, a0, -1
tpl_zext8:      andi    a0, a0, 255
tpl_zext16:     slli    a0, a0, 16
                srli    a0, a0, 16
tpl_sext8:      slli    a0, a0, 24
                srai    a0, a0, 24
tpl_sext16:     slli    a0, a0, 16
                srai    a0, a0, 16
tpl_bnez8:      bnez    a0, .+8
tpl_beqz8:      beqz    a0, .+8
tpl_prologue:   addi    sp, sp, -4
                sw      s0, 0(sp)
                mv      s0, sp
tpl_epilogue:   mv      sp, s0
                lw      s0, 0(sp)
                addi    sp, sp, 4
tpl_addi_sp:    addi    sp, sp, 0
tpl_lw_s0:      lw      a0, 0(s0)
tpl_sw_s0:      sw      a0, 0(s0)
tpl_lw_sp:      lw      a0, 0(sp)
tpl_pop_sp:     addi    sp, sp, 4
tpl_call_a:     addi    s11, s11, -4
tpl_call_b:     sw      t0, 0(s11)
tpl_ret_entry:  lw      t0, 0(s11)
                addi    s11, s11, 4
tpl_bne_t0t1_8: bne     t0, t1, .+8
tpl_bge_t0t1_8: bge     t0, t1, .+8
tpl_bge_t1t0_8: bge     t1, t0, .+8
tpl_addi_a0_s0: addi    a0, s0, 0
tpl_addi_a1_s0: addi    a1, s0, 0
tpl_addi_a0_a0: addi    a0, a0, 0
tpl_lb:         lb      a0, 0(a0)
tpl_lbu:        lbu     a0, 0(a0)
tpl_lh:         lh      a0, 0(a0)
tpl_lhu:        lhu     a0, 0(a0)
tpl_lw:         lw      a0, 0(a0)
tpl_lw_a1_a0:   lw      a1, 0(a0)
tpl_sb_a1:      sb      a0, 0(a1)
tpl_sh_a1:      sh      a0, 0(a1)
tpl_sw_a1:      sw      a0, 0(a1)
tpl_sb_s0:      sb      a0, 0(s0)
tpl_sh_s0:      sh      a0, 0(s0)
tpl_sw_a1_s0:   sw      a1, 0(s0)
tpl_cp_lw:      lw      t2, 0(a0)
tpl_cp_sw:      sw      t2, 0(a1)
tpl_cp_lbu:     lbu     t2, 0(a0)
tpl_cp_sb:      sb      t2, 0(a1)
tpl_push_a1:    addi    sp, sp, -4
                sw      a1, 0(sp)
tpl_pop_a1x:    lw      a1, 0(sp)
                addi    sp, sp, 4
tpl_mv_a0_a1:   mv      a0, a1
tpl_addi_a1_a1: addi    a1, a1, 0
tpl_bnez_t3_8:  bnez    t3, .+8
tpl_dec_t3:     addi    t3, t3, -1
tpl_bltu_a0t3_8: bltu   a0, t3, .+8
tpl_add_a1:     add     a0, a0, a1
tpl_slli_a0:    slli    a0, a0, 0
tpl_mul_begin:  mv      t4, a0
                li      a0, 0
tpl_slli_t2_t4: slli    t2, t4, 0
tpl_add_t2:     add     a0, a0, t2
tpl_auipc_a0:   auipc   a0, 0
tpl_mv_a0_sp:   mv      a0, sp
tpl_range_pop:  lw      a2, 0(sp)
                lw      a1, 4(sp)
                addi    sp, sp, 8
tpl_mv_a0_t3:   mv      a0, t3
tpl_range_end:  bgeu    t3, a0, .+8
tpl_range_order: bgeu   a0, a2, .+8
tpl_range_len:  sub     a3, a0, a2
                mv      a0, a2
tpl_add_a1_a0:  add     a1, a1, a0
tpl_sw_a3_s0:   sw      a3, 0(s0)
tpl_addi_a2_s0: addi    a2, s0, 0
tpl_lw_a1_a1:   lw      a1, 0(a1)
tpl_swap:       mv      t2, a0
                mv      a0, a1
                mv      a1, t2
tpl_xori1:      xori    a0, a0, 1
tpl_sext_hi:    srai    a1, a0, 31
tpl_zero_hi:    li      a1, 0
tpl_assign64:   mv      a2, a1
                mv      a1, a0
                mv      a0, a2
tpl_slice_parts: lw     t3, 4(a1)
                lw      a1, 0(a1)

    .balign 4, 0
# By TY_*: the load of each type (load_tpl), and its stores (to a1's
# place, and to s0's), as large as it is, and with its sign.
load_tpl:
    .word   0, 0
    lbu     a0, 0(a0)                   # bool
    lb      a0, 0(a0)                   # i8
    lh      a0, 0(a0)                   # i16
    lw      a0, 0(a0)                   # i32
    lw      a0, 0(a0)                   # i64: (not yet)
    lbu     a0, 0(a0)                   # u8
    lhu     a0, 0(a0)                   # u16
    lw      a0, 0(a0)                   # u32
    lw      a0, 0(a0)                   # u64: (not yet)
store_a1_tpl:
    .word   0, 0
    sb      a0, 0(a1)
    sb      a0, 0(a1)
    sh      a0, 0(a1)
    sw      a0, 0(a1)
    sw      a0, 0(a1)
    sb      a0, 0(a1)
    sh      a0, 0(a1)
    sw      a0, 0(a1)
    sw      a0, 0(a1)
store_s0_tpl:
    .word   0, 0
    sb      a0, 0(s0)
    sb      a0, 0(s0)
    sh      a0, 0(s0)
    sw      a0, 0(s0)
    sw      a0, 0(s0)
    sb      a0, 0(s0)
    sh      a0, 0(s0)
    sw      a0, 0(s0)
    sw      a0, 0(s0)

# The kinds of pointer, by PK_*, as wtype writes them: 8 bytes each.
ptr_names:
    .ascii  "&\0\0\0\0\0\0\0"
    .ascii  "&mut \0\0\0"
    .ascii  "*const \0"
    .ascii  "*mut \0\0\0"

# The size of each type, by TY_*.
type_size:
    .byte   0, 0, 1, 1, 2, 4, 8, 1, 2, 4, 8, 0

# Each operator's template, by its symbol: 8 bytes each, of unsigned
# operands (its offset from tpl_base, and how many words), and of signed.
.macro OP u, nu, s, ns
    .hword  \u - tpl_base, \nu, \s - tpl_base, \ns
.endm
.macro NOOP
    .hword  0, 0, 0, 0
.endm
op_table:
    .rept   5
    NOOP                                #  0-4
    .endr
    OP      tpl_leu, 2, tpl_le, 2       #  5 <=
    OP      tpl_geu, 2, tpl_ge, 2       #  6 >=
    OP      tpl_eq, 2, tpl_eq, 2        #  7 ==
    OP      tpl_ne, 2, tpl_ne, 2        #  8 !=
    NOOP                                #  9 &&
    NOOP                                # 10 ||
    OP      tpl_sll, 1, tpl_sll, 1      # 11 <<
    OP      tpl_srl, 1, tpl_sra, 1      # 12 >>
    .rept   20
    NOOP                                # 13-32
    .endr
    OP      tpl_add, 1, tpl_add, 1      # 33 +
    OP      tpl_sub, 1, tpl_sub, 1      # 34 -
    NOOP                                # 35 *
    NOOP                                # 36 /
    NOOP                                # 37 %
    OP      tpl_ltu, 1, tpl_lt, 1       # 38 <
    OP      tpl_gtu, 1, tpl_gt, 1       # 39 >
    NOOP                                # 40 =
    OP      tpl_and, 1, tpl_and, 1      # 41 &
    OP      tpl_xor, 1, tpl_xor, 1      # 42 ^
    OP      tpl_or, 1, tpl_or, 1        # 43 |
    NOOP                                # 44 ~

# The operators of 64-bit numbers, and their operations in rt_op64: 3
# bytes each (the symbol, of unsigned operands, of signed); 0 at the end.
op64_table:
    .byte   SY_PLUS, OP64_ADD, OP64_ADD
    .byte   SY_MINUS, OP64_SUB, OP64_SUB
    .byte   SY_AMP, OP64_AND, OP64_AND
    .byte   SY_PIPE, OP64_OR, OP64_OR
    .byte   SY_CARET, OP64_XOR, OP64_XOR
    .byte   SY_STAR, OP64_MUL, OP64_MUL
    .byte   SY_SLASH, OP64_DIVU, OP64_DIV
    .byte   SY_PERCENT, OP64_REMU, OP64_REM
    .byte   SY_SHL, OP64_SHL, OP64_SHL
    .byte   SY_SHR, OP64_SHR, OP64_SRA
    .byte   0
    .balign 4, 0

# The operator of each assignment with one (+= to |=), by its symbol.
op_of_assign:
    .byte   SY_PLUS, SY_MINUS, SY_STAR, SY_SLASH
    .byte   SY_PERCENT, SY_AMP, SY_CARET, SY_PIPE

# The type of each suffix of a number (T_NUMBER's which one).
suffix_types:
    .byte   0, TY_U8, TY_U16, TY_U32, TY_U64, TY_I8, TY_I16, TY_I32, TY_I64

# The types, by TY_*: their names, 8 bytes each, the 8th how long it is.
type_names:
    .ascii  "?\0\0\0\0\0\0\1"
    .ascii  "()\0\0\0\0\0\2"
    .ascii  "bool\0\0\0\4"
    .ascii  "i8\0\0\0\0\0\2"
    .ascii  "i16\0\0\0\0\3"
    .ascii  "i32\0\0\0\0\3"
    .ascii  "i64\0\0\0\0\3"
    .ascii  "u8\0\0\0\0\0\2"
    .ascii  "u16\0\0\0\0\3"
    .ascii  "u32\0\0\0\0\3"
    .ascii  "u64\0\0\0\0\3"
    .ascii  "!\0\0\0\0\0\0\1"

    .balign 4, 0
# The most a number of each type may be, by TY_*.
type_most:
    .word   0, 0, 0, 127, 32767, 0x7FFFFFFF, 0xFFFFFFFF
    .word   255, 65535, 0xFFFFFFFF, 0xFFFFFFFF, 0

name_input:
    .ascii  "<input>"
text_main:
    .ascii  "main"
text_integer:
    .asciz  "{integer}"
text_unknown:
    .asciz  "_"
text_eof:
    .ascii  "<eof>"
text_len:
    .ascii  "len"
text_as_bytes:                          # (and as_bytes_mut)
    .ascii  "as_bytes_mut"
text_write_str:
    .ascii  "write_str"
text_fmt:
    .ascii  "fmt"
# What a value of format_args! is written by, by its spec (lower_format),
# from 2 (its N_METHOD's +1): the trait, 16 bytes each, its length in its
# 16th byte.
fmt_traits:
    .ascii  "Display\0\0\0\0\0\0\0\0\7"   # 2: {}
    .ascii  "Debug\0\0\0\0\0\0\0\0\0\0\5" # 3: {:?}
    .ascii  "LowerHex\0\0\0\0\0\0\0\10"   # 4: {:x}
    .ascii  "UpperHex\0\0\0\0\0\0\0\10"   # 5: {:X}
    .ascii  "Octal\0\0\0\0\0\0\0\0\0\0\5" # 6: {:o}
    .ascii  "Binary\0\0\0\0\0\0\0\0\0\6"  # 7: {:b}
fmt_arg_names:                          # the locals of the values bound
    .ascii  "{00}{01}{02}{03}{04}{05}{06}{07}"   #   (fmt_bind)
    .ascii  "{08}{09}{10}{11}{12}{13}{14}{15}"
fmt_kinds:                              # the last byte of a spec, for each
    .asciz  "?xXob"                     #   from 3
# The names of what format_args! makes of a value with a spec ({:>8x}):
# the library's (fmt_count, fmt_pad, end), and its locals' (with braces,
# which no name of a program has).
text_zero:
    .ascii  "0"
text_fmt_count:
    .ascii  "fmt_count"
text_fmt_pad:
    .ascii  "fmt_pad"
text_end:
    .ascii  "end"
text_fmt_v:
    .ascii  "{v}"
text_fmt_c:
    .ascii  "{c}"
text_fmt_p:
    .ascii  "{p}"
text_str_type:
    .asciz  "&str"
text_asm:
    .ascii  "asm"
text_in:
    .ascii  "inout"                     # (in, and inout)
text_out:
    .ascii  "out"
# The registers, by number: each name in 4 bytes (fp, s0's other, after).
asm_regs:
    .ascii  "zerora\0\0sp\0\0gp\0\0tp\0\0t0\0\0t1\0\0t2\0\0"
    .ascii  "s0\0\0s1\0\0a0\0\0a1\0\0a2\0\0a3\0\0a4\0\0a5\0\0"
    .ascii  "a6\0\0a7\0\0s2\0\0s3\0\0s4\0\0s5\0\0s6\0\0s7\0\0"
    .ascii  "s8\0\0s9\0\0s10\0s11\0t3\0\0t4\0\0t5\0\0t6\0\0"
    .ascii  "fp\0\0"
    .balign 4, 0
# asm!'s instructions (asm_inst): each its name (12 bytes), its form
# (AF_*), and its word, of no operands; the last, of none.
asm_mnems:
    .ascii  "add\0\0\0\0\0\0\0\0\0"
    .byte   AF_R, 0, 0, 0
    .word   0x00000033
    .ascii  "sub\0\0\0\0\0\0\0\0\0"
    .byte   AF_R, 0, 0, 0
    .word   0x40000033
    .ascii  "sll\0\0\0\0\0\0\0\0\0"
    .byte   AF_R, 0, 0, 0
    .word   0x00001033
    .ascii  "slt\0\0\0\0\0\0\0\0\0"
    .byte   AF_R, 0, 0, 0
    .word   0x00002033
    .ascii  "sltu\0\0\0\0\0\0\0\0"
    .byte   AF_R, 0, 0, 0
    .word   0x00003033
    .ascii  "xor\0\0\0\0\0\0\0\0\0"
    .byte   AF_R, 0, 0, 0
    .word   0x00004033
    .ascii  "srl\0\0\0\0\0\0\0\0\0"
    .byte   AF_R, 0, 0, 0
    .word   0x00005033
    .ascii  "sra\0\0\0\0\0\0\0\0\0"
    .byte   AF_R, 0, 0, 0
    .word   0x40005033
    .ascii  "or\0\0\0\0\0\0\0\0\0\0"
    .byte   AF_R, 0, 0, 0
    .word   0x00006033
    .ascii  "and\0\0\0\0\0\0\0\0\0"
    .byte   AF_R, 0, 0, 0
    .word   0x00007033
    .ascii  "addi\0\0\0\0\0\0\0\0"
    .byte   AF_I, 0, 0, 0
    .word   0x00000013
    .ascii  "slti\0\0\0\0\0\0\0\0"
    .byte   AF_I, 0, 0, 0
    .word   0x00002013
    .ascii  "sltiu\0\0\0\0\0\0\0"
    .byte   AF_I, 0, 0, 0
    .word   0x00003013
    .ascii  "xori\0\0\0\0\0\0\0\0"
    .byte   AF_I, 0, 0, 0
    .word   0x00004013
    .ascii  "ori\0\0\0\0\0\0\0\0\0"
    .byte   AF_I, 0, 0, 0
    .word   0x00006013
    .ascii  "andi\0\0\0\0\0\0\0\0"
    .byte   AF_I, 0, 0, 0
    .word   0x00007013
    .ascii  "slli\0\0\0\0\0\0\0\0"
    .byte   AF_SH, 0, 0, 0
    .word   0x00001013
    .ascii  "srli\0\0\0\0\0\0\0\0"
    .byte   AF_SH, 0, 0, 0
    .word   0x00005013
    .ascii  "srai\0\0\0\0\0\0\0\0"
    .byte   AF_SH, 0, 0, 0
    .word   0x40005013
    .ascii  "lb\0\0\0\0\0\0\0\0\0\0"
    .byte   AF_LD, 0, 0, 0
    .word   0x00000003
    .ascii  "lh\0\0\0\0\0\0\0\0\0\0"
    .byte   AF_LD, 0, 0, 0
    .word   0x00001003
    .ascii  "lw\0\0\0\0\0\0\0\0\0\0"
    .byte   AF_LD, 0, 0, 0
    .word   0x00002003
    .ascii  "lbu\0\0\0\0\0\0\0\0\0"
    .byte   AF_LD, 0, 0, 0
    .word   0x00004003
    .ascii  "lhu\0\0\0\0\0\0\0\0\0"
    .byte   AF_LD, 0, 0, 0
    .word   0x00005003
    .ascii  "sb\0\0\0\0\0\0\0\0\0\0"
    .byte   AF_ST, 0, 0, 0
    .word   0x00000023
    .ascii  "sh\0\0\0\0\0\0\0\0\0\0"
    .byte   AF_ST, 0, 0, 0
    .word   0x00001023
    .ascii  "sw\0\0\0\0\0\0\0\0\0\0"
    .byte   AF_ST, 0, 0, 0
    .word   0x00002023
    .ascii  "beq\0\0\0\0\0\0\0\0\0"
    .byte   AF_BR, 0, 0, 0
    .word   0x00000063
    .ascii  "bne\0\0\0\0\0\0\0\0\0"
    .byte   AF_BR, 0, 0, 0
    .word   0x00001063
    .ascii  "blt\0\0\0\0\0\0\0\0\0"
    .byte   AF_BR, 0, 0, 0
    .word   0x00004063
    .ascii  "bge\0\0\0\0\0\0\0\0\0"
    .byte   AF_BR, 0, 0, 0
    .word   0x00005063
    .ascii  "bltu\0\0\0\0\0\0\0\0"
    .byte   AF_BR, 0, 0, 0
    .word   0x00006063
    .ascii  "bgeu\0\0\0\0\0\0\0\0"
    .byte   AF_BR, 0, 0, 0
    .word   0x00007063
    .ascii  "lui\0\0\0\0\0\0\0\0\0"
    .byte   AF_U, 0, 0, 0
    .word   0x00000037
    .ascii  "auipc\0\0\0\0\0\0\0"
    .byte   AF_U, 0, 0, 0
    .word   0x00000017
    .ascii  "jal\0\0\0\0\0\0\0\0\0"
    .byte   AF_JAL, 0, 0, 0
    .word   0x0000006F
    .ascii  "jalr\0\0\0\0\0\0\0\0"
    .byte   AF_JALR, 0, 0, 0
    .word   0x00000067
    .ascii  "csrrw\0\0\0\0\0\0\0"
    .byte   AF_CSR, 0, 0, 0
    .word   0x00001073
    .ascii  "csrrs\0\0\0\0\0\0\0"
    .byte   AF_CSR, 0, 0, 0
    .word   0x00002073
    .ascii  "csrrc\0\0\0\0\0\0\0"
    .byte   AF_CSR, 0, 0, 0
    .word   0x00003073
    .ascii  "csrrwi\0\0\0\0\0\0"
    .byte   AF_CSRI, 0, 0, 0
    .word   0x00005073
    .ascii  "csrrsi\0\0\0\0\0\0"
    .byte   AF_CSRI, 0, 0, 0
    .word   0x00006073
    .ascii  "csrrci\0\0\0\0\0\0"
    .byte   AF_CSRI, 0, 0, 0
    .word   0x00007073
    .ascii  "ecall\0\0\0\0\0\0\0"
    .byte   AF_NONE, 0, 0, 0
    .word   0x00000073
    .ascii  "ebreak\0\0\0\0\0\0"
    .byte   AF_NONE, 0, 0, 0
    .word   0x00100073
    .ascii  "mret\0\0\0\0\0\0\0\0"
    .byte   AF_NONE, 0, 0, 0
    .word   0x30200073
    .ascii  "wfi\0\0\0\0\0\0\0\0\0"
    .byte   AF_NONE, 0, 0, 0
    .word   0x10500073
    .ascii  "fence\0\0\0\0\0\0\0"
    .byte   AF_NONE, 0, 0, 0
    .word   0x0FF0000F
    .ascii  "nop\0\0\0\0\0\0\0\0\0"
    .byte   AF_NONE, 0, 0, 0
    .word   0x00000013
    .ascii  "ret\0\0\0\0\0\0\0\0\0"
    .byte   AF_NONE, 0, 0, 0
    .word   0x00008067
    .ascii  "li\0\0\0\0\0\0\0\0\0\0"
    .byte   AF_LI, 0, 0, 0
    .word   0x00000000
    .ascii  "mv\0\0\0\0\0\0\0\0\0\0"
    .byte   AF_RR1, 0, 0, 0
    .word   0x00000013
    .ascii  "not\0\0\0\0\0\0\0\0\0"
    .byte   AF_RR1, 0, 0, 0
    .word   0xFFF04013
    .ascii  "seqz\0\0\0\0\0\0\0\0"
    .byte   AF_RR1, 0, 0, 0
    .word   0x00103013
    .ascii  "sltz\0\0\0\0\0\0\0\0"
    .byte   AF_RR1, 0, 0, 0
    .word   0x00002033
    .ascii  "neg\0\0\0\0\0\0\0\0\0"
    .byte   AF_RR2, 0, 0, 0
    .word   0x40000033
    .ascii  "snez\0\0\0\0\0\0\0\0"
    .byte   AF_RR2, 0, 0, 0
    .word   0x00003033
    .ascii  "sgtz\0\0\0\0\0\0\0\0"
    .byte   AF_RR2, 0, 0, 0
    .word   0x00002033
    .ascii  "beqz\0\0\0\0\0\0\0\0"
    .byte   AF_BZ1, 0, 0, 0
    .word   0x00000063
    .ascii  "bnez\0\0\0\0\0\0\0\0"
    .byte   AF_BZ1, 0, 0, 0
    .word   0x00001063
    .ascii  "bgez\0\0\0\0\0\0\0\0"
    .byte   AF_BZ1, 0, 0, 0
    .word   0x00005063
    .ascii  "bltz\0\0\0\0\0\0\0\0"
    .byte   AF_BZ1, 0, 0, 0
    .word   0x00004063
    .ascii  "blez\0\0\0\0\0\0\0\0"
    .byte   AF_BZ2, 0, 0, 0
    .word   0x00005063
    .ascii  "bgtz\0\0\0\0\0\0\0\0"
    .byte   AF_BZ2, 0, 0, 0
    .word   0x00004063
    .ascii  "bgt\0\0\0\0\0\0\0\0\0"
    .byte   AF_BSW, 0, 0, 0
    .word   0x00004063
    .ascii  "ble\0\0\0\0\0\0\0\0\0"
    .byte   AF_BSW, 0, 0, 0
    .word   0x00005063
    .ascii  "bgtu\0\0\0\0\0\0\0\0"
    .byte   AF_BSW, 0, 0, 0
    .word   0x00006063
    .ascii  "bleu\0\0\0\0\0\0\0\0"
    .byte   AF_BSW, 0, 0, 0
    .word   0x00007063
    .ascii  "j\0\0\0\0\0\0\0\0\0\0\0"
    .byte   AF_J, 0, 0, 0
    .word   0x0000006F
    .ascii  "jr\0\0\0\0\0\0\0\0\0\0"
    .byte   AF_JR, 0, 0, 0
    .word   0x00000067
    .ascii  "csrr\0\0\0\0\0\0\0\0"
    .byte   AF_CSRR, 0, 0, 0
    .word   0x00002073
    .ascii  "csrw\0\0\0\0\0\0\0\0"
    .byte   AF_CSRW, 0, 0, 0
    .word   0x00001073
    .ascii  "csrs\0\0\0\0\0\0\0\0"
    .byte   AF_CSRW, 0, 0, 0
    .word   0x00002073
    .ascii  "csrc\0\0\0\0\0\0\0\0"
    .byte   AF_CSRW, 0, 0, 0
    .word   0x00003073
    .ascii  "csrwi\0\0\0\0\0\0\0"
    .byte   AF_CSRWI, 0, 0, 0
    .word   0x00005073
    .ascii  "csrsi\0\0\0\0\0\0\0"
    .byte   AF_CSRWI, 0, 0, 0
    .word   0x00006073
    .ascii  "csrci\0\0\0\0\0\0\0"
    .byte   AF_CSRWI, 0, 0, 0
    .word   0x00007073
    .ascii  "rdcycle\0\0\0\0\0"
    .byte   AF_RDCSR, 0, 0, 0
    .word   0xC0002073
    .ascii  "rdtime\0\0\0\0\0\0"
    .byte   AF_RDCSR, 0, 0, 0
    .word   0xC0102073
    .ascii  "rdinstret\0\0\0"
    .byte   AF_RDCSR, 0, 0, 0
    .word   0xC0202073
    .ascii  "rdcycleh\0\0\0\0"
    .byte   AF_RDCSR, 0, 0, 0
    .word   0xC8002073
    .ascii  "rdtimeh\0\0\0\0\0"
    .byte   AF_RDCSR, 0, 0, 0
    .word   0xC8102073
    .ascii  "rdinstreth\0\0"
    .byte   AF_RDCSR, 0, 0, 0
    .word   0xC8202073
    .byte   0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
# asm!'s CSRs by name (a_csr): each its name (12 bytes), its number; the
# last, of none.
asm_csrs:
    .ascii  "cycle\0\0\0\0\0\0\0"
    .half   0xC00, 0
    .ascii  "time\0\0\0\0\0\0\0\0"
    .half   0xC01, 0
    .ascii  "instret\0\0\0\0\0"
    .half   0xC02, 0
    .ascii  "cycleh\0\0\0\0\0\0"
    .half   0xC80, 0
    .ascii  "timeh\0\0\0\0\0\0\0"
    .half   0xC81, 0
    .ascii  "instreth\0\0\0\0"
    .half   0xC82, 0
    .ascii  "mvendorid\0\0\0"
    .half   0xF11, 0
    .ascii  "marchid\0\0\0\0\0"
    .half   0xF12, 0
    .ascii  "mimpid\0\0\0\0\0\0"
    .half   0xF13, 0
    .ascii  "mhartid\0\0\0\0\0"
    .half   0xF14, 0
    .ascii  "mstatus\0\0\0\0\0"
    .half   0x300, 0
    .ascii  "misa\0\0\0\0\0\0\0\0"
    .half   0x301, 0
    .ascii  "medeleg\0\0\0\0\0"
    .half   0x302, 0
    .ascii  "mideleg\0\0\0\0\0"
    .half   0x303, 0
    .ascii  "mie\0\0\0\0\0\0\0\0\0"
    .half   0x304, 0
    .ascii  "mtvec\0\0\0\0\0\0\0"
    .half   0x305, 0
    .ascii  "mcounteren\0\0"
    .half   0x306, 0
    .ascii  "mscratch\0\0\0\0"
    .half   0x340, 0
    .ascii  "mepc\0\0\0\0\0\0\0\0"
    .half   0x341, 0
    .ascii  "mcause\0\0\0\0\0\0"
    .half   0x342, 0
    .ascii  "mtval\0\0\0\0\0\0\0"
    .half   0x343, 0
    .ascii  "mip\0\0\0\0\0\0\0\0\0"
    .half   0x344, 0
    .ascii  "mcycle\0\0\0\0\0\0"
    .half   0xB00, 0
    .ascii  "minstret\0\0\0\0"
    .half   0xB02, 0
    .ascii  "mcycleh\0\0\0\0\0"
    .half   0xB80, 0
    .ascii  "minstreth\0\0\0"
    .half   0xB82, 0
    .ascii  "pmpcfg0\0\0\0\0\0"
    .half   0x3A0, 0
    .ascii  "pmpcfg1\0\0\0\0\0"
    .half   0x3A1, 0
    .ascii  "pmpcfg2\0\0\0\0\0"
    .half   0x3A2, 0
    .ascii  "pmpcfg3\0\0\0\0\0"
    .half   0x3A3, 0
    .ascii  "pmpaddr0\0\0\0\0"
    .half   0x3B0, 0
    .ascii  "pmpaddr1\0\0\0\0"
    .half   0x3B1, 0
    .ascii  "pmpaddr2\0\0\0\0"
    .half   0x3B2, 0
    .ascii  "pmpaddr3\0\0\0\0"
    .half   0x3B3, 0
    .ascii  "pmpaddr4\0\0\0\0"
    .half   0x3B4, 0
    .ascii  "pmpaddr5\0\0\0\0"
    .half   0x3B5, 0
    .ascii  "pmpaddr6\0\0\0\0"
    .half   0x3B6, 0
    .ascii  "pmpaddr7\0\0\0\0"
    .half   0x3B7, 0
    .ascii  "pmpaddr8\0\0\0\0"
    .half   0x3B8, 0
    .ascii  "pmpaddr9\0\0\0\0"
    .half   0x3B9, 0
    .ascii  "pmpaddr10\0\0\0"
    .half   0x3BA, 0
    .ascii  "pmpaddr11\0\0\0"
    .half   0x3BB, 0
    .ascii  "pmpaddr12\0\0\0"
    .half   0x3BC, 0
    .ascii  "pmpaddr13\0\0\0"
    .half   0x3BD, 0
    .ascii  "pmpaddr14\0\0\0"
    .half   0x3BE, 0
    .ascii  "pmpaddr15\0\0\0"
    .half   0x3BF, 0
    .byte   0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0
text_test:
    .ascii  "test"
text_main_old:
    .ascii  "{main}"
text_i32:
    .ascii  "i32"
text_run_tests_start:
    .ascii  "run_tests_start"
text_run_test_begin:
    .ascii  "run_test_begin"
text_run_test_end:
    .ascii  "run_test_end"
text_run_tests_end:
    .ascii  "run_tests_end"
text_format_args:
    .ascii  "format_args"

msg_error:          .asciz "error: "
msg_aborting:       .asciz "\n\nerror: aborting due to previous error\n"
msg_arrow:          .asciz "--> "
msg_colon:          .asciz ":"
msg_nl:             .asciz "\n"
msg_space:          .asciz " "
msg_tab:            .asciz "\t"
msg_caret:          .asciz "^"
msg_bar_nl:         .asciz "|\n"
msg_bar_line:       .asciz " | "
msg_bar_under:      .asciz "| "
msg_backtick:       .asciz "`"
msg_lparen:         .asciz "("
msg_rparen:         .asciz ")"
msg_slash:          .asciz " /"
msg_bang:           .asciz " !"

msg_unknown_start:  .asciz "unknown start of token: `"
msg_unended_comment: .asciz "unterminated block comment"
msg_unended_string: .asciz "unterminated double quote string"
msg_unended_byte:   .asciz "unterminated byte constant"
msg_empty_byte:     .asciz "empty character literal"
msg_unknown_escape: .asciz "unknown character escape: `"
msg_short_escape:   .asciz "numeric character escape is too short"
msg_no_digits:      .asciz "no valid digits found for number"
msg_bad_digit_2:    .asciz "invalid digit for a base 2 literal"
msg_bad_suffix:     .asciz "invalid suffix `"
msg_bad_suffix_end: .asciz "` for number literal"

msg_exp_item:       .asciz "expected item, found `"
msg_exp_item_rbrace: .asciz "expected item or `}`, found `"
msg_test_params:    .asciz "a test takes no arguments"
msg_exp_ident:      .asciz "expected identifier, found `"
msg_exp_expr:       .asciz "expected expression, found `"
msg_exp_type:       .asciz "expected type, found `"
msg_exp_self:       .asciz "expected `self`, found `"
msg_exp_lparen:     .asciz "expected `(`, found `"
msg_exp_rparen:     .asciz "expected `)`, found `"
msg_exp_lbrace:     .asciz "expected `{`, found `"
msg_exp_colon:      .asciz "expected `:`, found `"
msg_exp_gt:         .asciz "expected `>`, found `"
msg_exp_comma_rparen: .asciz "expected one of `,` or `)`, found `"
msg_exp_comma_rbrace: .asciz "expected one of `,` or `}`, found `"
msg_exp_semi_rbrack: .asciz "expected one of `;` or `]`, found `"
msg_exp_fn_body:    .asciz "expected one of `->`, `;`, or `{`, found `"
msg_exp_fn_rbrace:  .asciz "expected one of `fn` or `}`, found `"
msg_exp_ptr:        .asciz "expected `mut` or `const` keyword in raw pointer type, found `"
msg_exp_let_name:   .asciz "expected one of `:`, `;`, or `=`, found `"
msg_exp_let_typed:  .asciz "expected one of `;` or `=`, found `"
# fail_after's message: its start, between each symbol, its end; and
# the symbols, by FB_*, each its length and it, in 4 bytes.
msg_exp_one_of:     .asciz "expected one of "
msg_tok_sep:        .asciz "`, "
msg_exp_or_op:      .asciz "or an operator, found `"
follow_toks:
    .ascii  "\1!\0\0\1(\0\0\1)\0\0\1,\0\0"     # ! ( ) ,
    .ascii  "\1.\0\0\2..\0\1:\0\0\2::\0"     # . .. : ::
    .ascii  "\1;\0\0\1?\0\0\1[\0\0\1]\0\0"     # ; ? [ ]
    .ascii  "\1{\0\0\1}\0\0\2as\0"             # { } as
msg_unclosed:       .asciz "this file contains an unclosed delimiter"
msg_macro_long:     .asciz "the body of a macro is more than 65535 tokens"
msg_macro_unknown:  .asciz "cannot find macro `"
msg_macro_scope:    .asciz "` in this scope"
msg_macro_deep:     .asciz "recursion limit reached while expanding `"
msg_macro_deep_end: .asciz "!`"
msg_macro_bad:      .asciz "this macro has no body"
msg_macro_args_full: .asciz "a macro is used with more than 2048 arguments"
msg_macros_full:    .asciz "the program has more than 4096 macros"
msg_takes:          .asciz "this macro takes "
msg_at_least:       .asciz "at least "
msg_argument:       .asciz " argument"
msg_s:              .asciz "s"
msg_but:            .asciz " but "
msg_arg_was:        .asciz " argument was supplied"
msg_args_were:      .asciz " arguments were supplied"
msg_no_main:        .asciz "`main` function not found"
msg_mismatch:       .asciz "mismatched types: expected `"
msg_found:          .asciz "`, found `"
msg_no_type:        .asciz "cannot find type `"
msg_in_scope:       .asciz "` in this scope"
msg_no_value:       .asciz "cannot find value `"
msg_fn_value:       .asciz "expected value, found function `"
msg_no_fn:          .asciz "cannot find function `"
msg_assign_twice:   .asciz "cannot assign twice to immutable variable `"
msg_break_outside:  .asciz "`break` outside of a loop"
msg_not_int:        .asciz "expected a number, found `"
msg_args_count:     .asciz "this function is given a different number of arguments than it takes"
msg_not_yet:        .asciz "not yet compiled: `"
msg_not_yet_end:    .asciz "`"
msg_out_of_range:   .asciz "literal out of range for `"
msg_fn_large:       .asciz "a function is too large for the compiler: too many locals, loops within loops, or types to find"
msg_fixups_full:    .asciz "the program is too large: too many calls"
msg_const_value:    .asciz "a constant is to have a value"
msg_const_cycle:    .asciz "cycle detected when evaluating `"
msg_const_failed:   .asciz "evaluation of constant value failed"
msg_const_local:    .asciz "attempt to use a non-constant value in a constant"
msg_no_struct:      .asciz "cannot find struct `"
msg_no_field_named: .asciz "this structure has no field named `"
msg_field_twice:    .asciz "field `"
msg_field_twice_end: .asciz "` specified more than once"
msg_missing_field:  .asciz "missing field `"
msg_missing_field_of: .asciz "` in initializer of `"
msg_no_field:       .asciz "no field `"
msg_on_type:        .asciz "` on type `"
msg_assign_field:   .asciz "cannot assign to a field of `"
msg_assign_field_end: .asciz "`, which is not declared as mutable"
msg_binop:          .asciz "binary operation `"
msg_binop_type:     .asciz "` cannot be applied to type `"
msg_recursive:      .asciz "recursive type `"
msg_recursive_end:  .asciz "` has infinite size"
msg_type_q:         .asciz "type `"
msg_no_deref:       .asciz "` cannot be dereferenced"
msg_assign_ref:     .asciz "cannot assign to data behind a `&` reference"
msg_borrow_ref:     .asciz "cannot borrow data behind a `&` reference as mutable"
msg_borrow_mut:     .asciz "cannot borrow `"
msg_borrow_mut_end: .asciz "` as mutable, as it is not declared as mutable"
msg_cast:           .asciz "non-primitive cast: `"
msg_cast_as:        .asciz "` as `"
msg_no_self:        .asciz "`Self` is only available in impls"
msg_no_method:      .asciz "no method named `"
msg_found_for:      .asciz "` found for `"
msg_no_assoc:       .asciz "no function or associated item named `"
msg_not_method:     .asciz "`"
msg_not_method_end: .asciz "` is an associated function, not a method"
msg_assign_elem:    .asciz "cannot assign to an element of `"
msg_fn_takes:       .asciz "function takes "
msg_generic_arg:    .asciz " generic argument"
msg_generic_args_given: .asciz " generic arguments were supplied"
msg_cannot_write:   .asciz "cannot write into `"
msg_backtick_only:  .asciz "`"
msg_not_impl:       .asciz " doesn't implement `"
msg_named_unused:   .asciz "named argument never used"
msg_fmt_after_named: .asciz "positional arguments cannot follow named arguments"
msg_bad_ref:        .asciz "invalid reference to positional argument "
msg_ref_none:       .asciz " (no arguments were given)"
msg_ref_one:        .asciz " (there is 1 argument)"
msg_ref_are:        .asciz " (there are "
msg_ref_args:       .asciz " arguments)"
msg_trait_bound:    .asciz "the trait bound `"
msg_not_satisfied:  .asciz "` is not satisfied"
msg_arg_unused:     .asciz "argument never used"
msg_fmt_needs:      .asciz "requires at least a format string argument"
msg_fmt_literal:    .asciz "format argument must be a string literal"
msg_fmt_unmatched:  .asciz "invalid format string: unmatched `}` found"
msg_positional:     .asciz " positional argument"
msg_in_fmt:         .asciz " in format string, but "
msg_no_args:        .asciz "no arguments were given"
msg_is_one_arg:     .asciz "there is 1 argument"
msg_there_are:      .asciz "there are "
msg_args:           .asciz " arguments"
msg_too_far:        .asciz "the program is too large: a jump of more than 1 MiB that no relay is in reach of"
msg_used_binding:   .asciz "used binding `"
msg_uninit_end:     .asciz "` isn't initialized"
msg_maybe_uninit_end: .asciz "` is possibly-uninitialized"
msg_unsized:        .asciz "the size for values of type `"
msg_unsized_end:    .asciz "` cannot be known at compilation time"
msg_annot:          .asciz "type annotations needed"
msg_bound:          .asciz "the trait bound `"
msg_bound_end:      .asciz "` is not satisfied"
msg_colon_sp:       .asciz ": "
msg_no_index:       .asciz "cannot index into a value of type `"
msg_lbrack:         .asciz "["
msg_langle:         .asciz "<"
msg_rangle:         .asciz ">"
msg_sep:            .asciz ", "
msg_missing_generics: .asciz "missing generics for struct `"
msg_struct_takes:   .asciz "struct takes "
msg_method_takes:   .asciz "method takes "
msg_exp_reg:        .asciz "expected a register, as a string (\"a0\"), found `"
msg_exp_asm:        .asciz "expected a string, or in, out, inout, found `"
msg_a_inst:         .asciz "expected an instruction, found `"
msg_a_unknown:      .asciz "unknown instruction `"
msg_a_end:          .asciz "expected `;` or the end of the line, found `"
msg_a_escape:       .asciz "expected an instruction, or \\n, found `"
msg_a_reg:          .asciz "expected a register, found `"
msg_a_comma:        .asciz "expected `,`, found `"
msg_a_lparen:       .asciz "expected `(`, found `"
msg_a_rparen:       .asciz "expected `)`, found `"
msg_a_num:          .asciz "expected a number, found `"
msg_a_badnum:       .asciz "invalid number `"
msg_a_bignum:       .asciz "number of more than 32 bits `"
msg_a_range:        .asciz "immediate out of range for this instruction: `"
msg_a_csr:          .asciz "unknown CSR `"
msg_a_csr_exp:      .asciz "expected a CSR, found `"
msg_a_label:        .asciz "expected a label, found `"
msg_a_label_twice:  .asciz "label `"
msg_a_label_twice_end: .asciz "` is defined twice"
msg_a_no_label:     .asciz "label `"
msg_a_no_label_end: .asciz "` is not defined"
msg_a_far_end:      .asciz "` is too far for this instruction"
msg_a_labels:       .asciz "more than 64 labels in one asm!"
msg_reg_invalid:    .asciz "invalid register `"
msg_reg_unknown:    .asciz "`: unknown register"
msg_reg_own:        .asciz "`: the compiler's own (zero, sp, s0, s10, s11), which an operand cannot be"
msg_asm_type:       .asciz "cannot use value of type `"
msg_asm_type_end:   .asciz "` for inline assembly"
msg_targs_self:     .asciz "type arguments are not allowed on self type"
msg_targs_param:    .asciz "type arguments are not allowed on type parameter `"
msg_assoc_takes:    .asciz "associated function takes "
msg_exp_lt:         .asciz "expected `<`, found `"
msg_was_supplied:   .asciz " was supplied"
msg_were_supplied:  .asciz " were supplied"
msg_slice_ref:      .asciz "&["
msg_slice_mut:      .asciz "&mut ["
msg_mut_str:        .asciz "&mut str"
msg_rbrack:         .asciz "]"
msg_semi_sp:        .asciz "; "
msg_tree_full:      .asciz "the program is too large: more than 786432 nodes"

msg_tokens_full:    .asciz "the program is too large: more than 1048576 tokens"
msg_files_full:     .asciz "the program is too large: more than 5460 files"

msg_calls_full:     .asciz "error: the compiler's stack of calls is full\n"
msg_output_full:    .asciz "error: the program is too large: its binary is more than 16 MiB\n"
msg_lost:           .asciz "error: the compiler returned to where it was not called from\n"

    .balign 4, 0                        # (with a fill: as data, and not as code)
stdlib_done:                            # the end: fam's `j main_loop` is here
