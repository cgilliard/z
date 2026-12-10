# The standard library: design

Status: draft for review, 2026-12-10. Nothing of it is built yet.

This is the design of `bootstrap/lib/stdlib.fam`: the language that
programs for fam are written in. fam's core knows only `:I`, `,` and
hex numbers (`bootstrap/src/fam.S`). Everything else is defined by a
stdlib that is compiled ahead of the program, in the same run:

```sh
famc bin/prog lib/stdlib.fam src/prog.fam    # in scripts/build.sh
```

The two stdlibs there now are samples: `lib/stdlibf.fam`, a small
Forth, and `lib/stdlibc.fam`, a small C compiler. This one is the
language that is kept.

Each statement of substance carries one of these marks.

| mark | means |
|---|---|
| **[decided]** | agreed, and to be built as said |
| **[proposed]** | put forward here; not yet agreed in detail |
| **[open]** | a question to answer before the part it concerns is built |

## 1. Decisions in brief

| | | |
|---|---|---|
| Where it is | `bootstrap/lib/stdlib.fam`, and this document | **[decided]** |
| Functions | `fn` | **[decided]** |
| Macros | `macro` | **[decided]** |
| Structures | `struct` | **[decided]** |
| Traits | `trait` | **[decided]** |
| Implementations | `impl` | **[decided]** |
| Constants and names | `let`, at the top and in functions; `var`, mutable, in functions only (3.1) | **[decided]** |
| Calls | no `jalr`: returns found by a search tree of call sites, with islands (3.2) | **[decided]** |
| Traits | static dispatch: a generic function compiled once for each type (3.5) | **[decided]** |
| How it reads source | its own reader, as `stdlibc.fam` does; `//` and `/* */` comments, which nest (section 2) | **[decided]** |
| A function's value | its last expression, or `return` (3.2) | **[decided]** |
| Macros | tokens put in place of a use, the arguments for the parameters (3.3) | **[decided]** |
| Strings | `&str`, a slice of bytes (4.6) | **[decided]** |
| Formatting | `format_args!` made by the compiler; `print!`, `println!`, `format!` of the library, made of it (4.6) | **[decided]** |
| Operators | C's, in C's order; no `++` or `--` (4.7) | **[decided]** |
| Arithmetic | one type on each side, `as` to change it; overflow wraps; dividing by 0 stops the program (4.7) | **[decided]** |
| Indexes | checked against the length; out of it stops the program (4.2) | **[decided]** |
| Raw pointers | `*const T`, `*mut T`, read and written by `*p`, with no `unsafe` (4.2) | **[decided]** |
| Generics | `<T: Trait>`; a trait may give a function a body (3.5) | **[decided]** |
| Constants at the top | any expression worked out while compiling (3.1) | **[decided]** |
| Structures by value | in registers while they fit, else copied on the stack (3.4) | **[decided]** |
| Input | the serial port, a byte at a time, for now (4.8) | **[decided]** |
| How the stdlib is written | RISC-V assembly, made into `lib/stdlib.fam` by a script (section 5) | **[decided]** |
| Function values, closures | none (3.2) | **[decided]** |
| Types | `u8` to `u64`, `i8` to `i64`, `bool`; a number of no other type is `i32`; types found as Rust finds them (4.1) | **[decided]** |
| Order of items | any: an item may use one written after it (section 3) | **[decided]** |
| `main` | `fn main()`, or `fn main() -> i32` for the exit status (3.2) | **[decided]** |
| Addresses | references `&T`, `&mut T`; raw pointers; arrays `[T; N]`; slices `&[T]` (4.2) | **[decided]** |
| Memory | the stack, and a heap the runtime gives out by bumping (4.3) | **[decided]** |
| Errors | the first, as Rust says one, and stop; files named by marker lines (4.4) | **[decided]** |
| Statements | a declaration (`let`, `var`) or an expression (4.5) | **[decided]** |
| Control | `loop` and `break`, `return`, and `? :` with an optional second branch; no `if`, `else`, `while` or `for` (4.5) | **[decided]** |
| Structures in memory | each field at a multiple of its size, in order (3.4) | **[decided]** |
| `self` | `self`, `&self`, `&mut self`, as in Rust (3.6) | **[decided]** |

## 2. How the stdlib reads a program

fam splits its input into tokens at bytes of 0x20 and below, and runs
the immediate that a token names. There are two ways to build a
language on that.

1. **fam's tokens.** Each keyword is an immediate of its own (`fn`,
   `struct`, ...), as each word of `stdlibf.fam` is. It is the
   smaller stdlib. But a token is whatever lies between spaces, so
   `add(a:` is one token: every piece of punctuation would need
   spaces around it (`fn add ( a : u32 ) {`).
2. **Its own reader.** The stdlib's last token runs one immediate that
   reads the rest of the input itself, byte by byte, as `C` in
   `stdlibc.fam` does. Source is written as it is in most languages
   (`fn add(a: u32) {`), and comments are the language's own (`//`).

The second is decided: the syntax below is written so. **[decided]**
Comments are `//`, to the end of the line, and `/* */`, which nest: a
`/*` within one is ended by its own `*/`, so that code with comments in
it may be put inside one. **[decided]**

## 3. The items

A program is a list of items, in any order: an item may use one that
is written after it, as in Rust. The compiler reads the program twice,
first for the names of its items and then to compile them; it may, for
the whole of it is in memory. **[decided]** The items
are only there, outside functions: a `fn`, `struct`, `macro`, `trait`,
`impl`, or a `let` at the top. In a function there are only
declarations and expressions (4.5). **[decided]** Each of the six below
is proposed in its syntax, and what is open about it listed.

### 3.1 Constants and variables: `let` and `var`

```
let WORD = 4;
let PAGE: u32 = 4096;
let MASK = PAGE - 1;

fn sum(n: u32) -> u32 {
    let start: u32 = 1;
    var total = 0;
    var i = start;
    loop {
        i > n ? break total;
        total += i;
        i += 1;
    }
}
```

`let` names a value that does not change, as in Rust: at the top of a
program, where it is a constant, and in a function, where it is a
local that is given its value once. `var` names a local that may be
changed, and is only in functions: nothing outside a function may be
changed. **[decided]**

A `let` at the top is a value known while the program is compiled. It
is put in place wherever its name is used, as Rust's `const` is, and
takes no room in the binary unless it is; one that is a structure or an
array is copied where it is used, as a number is. **[decided]**

A constant at the top may be any expression that the compiler can work
out: numbers, other constants, operators, and uses of macros (`MASK`
above). **[decided]**

### 3.2 Functions: `fn`

```
fn add(a: u32, b: u32) -> u32 {
    a + b
}

fn main() -> i32 {
    add(2, 3) as i32
}
```

A function takes arguments and gives back at most one value. **[decided]**

`main` is where the program begins. It is `fn main()`, and the program
exits with 0 when it ends; or `fn main() -> i32`, and the program exits
with what it gives back. The library has an `exit(code)`, to stop the
program anywhere. **[decided]**

No `jalr` is written, in the stdlib or in what it compiles, as in fam
and the stdlibs before it: every jump is to a place known when it is
written. **[decided]** So a call and a return are made as the reference
does them (`tmp/fam.S`, kept outside the build): **[decided]**

- **A call** gives each place it is written its own number, a call
  site's id: it pushes the id on a stack of return ids and jumps to the
  function (`j`).
- **A return** pops the id and finds the place to go back to by a
  binary search tree of the call sites' ids, written into the output:
  `beq` to the site where the id is the one compared with, `blt` to the
  half below, and on to the half above. A return costs some log2 of
  the number of call sites in comparisons, not one for each site.
- **Islands.** A `j` reaches 1 MiB either way, and a binary may be
  larger. So the output is in segments, some 256 KiB long, each ended
  between two functions by an island: a jump over it, then the return
  entry for the functions of its segment, which pops the id and, if it
  is of a call site of an earlier segment, goes on to the island before
  (each island's range check jumps to the previous one's); and the
  search tree of its segment's call sites. A call of a function that
  is out of reach jumps to a relay in an island that is in reach, which
  jumps on. **[decided]** (The 256 KiB is the reference's. **[proposed]**)

A block's last expression, with no `;` after it, is its value, and so a
function's (as `add` above); and `return` gives a value back from
anywhere in a function, as in Rust. **[decided]**

There are no functions as values, and no closures: calling either
would be an indirect jump. **[decided]** (One could be done later as a
return is: an id, and a search tree of the functions it may be.)

### 3.3 Macros: `macro`

```
macro square(x) {
    x * x
}

let AREA = square!(7);
```

A macro is expanded where it is used, while the program is compiled:
its body's tokens are put in place of the use, each argument's tokens
in place of its parameter. It is not code that runs while the program
is compiled. **[decided]**

A use is written with `!`, as in Rust, so that it is never taken for a
call; and each argument is put in place as one expression, as if in
brackets: `square!(1 + 2)` is `(1 + 2) * (1 + 2)`. **[decided]**

A macro may take any number of arguments after its own: its last
parameter, written `args...`, stands for the rest of them, put in
place with commas between, as `println!` does (4.6). **[decided]**

```
macro println(fmt, args...) {
    format_args!(Serial, fmt, args...);
    Serial.write_str("\n")
}
```

`format_args!` is the one macro that the compiler makes; every other is
written as above. **[decided]**

### 3.4 Structures: `struct`

```
struct Point {
    x: u32,
    y: u32,
}

let ORIGIN = Point { x: 0, y: 0 };
```

A structure is named fields, laid out in memory in the order written,
each at a multiple of its own size (a `u8` anywhere, a `u16` at a
multiple of 2, a `u32` of 4, a `u64` of 8), with what padding that
takes, as Rust's `repr(C)` and C lay them out. **[decided]**

A structure passed or given back by value is in registers while it is
no more than two words (as RISC-V's own calling convention has it), and
copied on the stack if it is more. **[decided]**

### 3.5 Traits: `trait`

```
trait Shape {
    fn area(self) -> u32;
}
```

A trait names functions that a type is to have. **[decided]**

A function that takes anything that is a `Shape` is compiled once for
each type it is used with, as Rust's generics are, and each call is to
the copy for its type: dispatch is static. **[decided]** There is no
table of functions that comes with a value (Rust's `dyn`): calling
through one would be an indirect jump.

```
fn total<T: Shape>(a: T, b: T) -> u32 {
    a.area() + b.area()
}
```

A generic function names its types and their traits as above,
`<T: Shape>`, and only so: there is no `where`. **[decided]** A type of
more than one trait is `<T: Shape + Display>`. **[decided]**

A trait may give a function a body, which a type takes unless its
`impl` gives its own; each type still has its own copy of it.
**[decided]**

### 3.6 Implementations: `impl`

```
impl Point {
    fn new(x: u32, y: u32) -> Point {
        Point { x: x, y: y }
    }
}

impl Shape for Point {
    fn area(self) -> u32 {
        self.x * self.y
    }
}
```

`impl Type` gives a type its own functions; `impl Trait for Type`
gives it a trait's. They are called as `Point::new(1, 2)` and
`p.area()`. **[decided]**

A function takes `self`, `&self` or `&mut self`, as in Rust: the value,
an address of it that it does not change, or one that it may.
**[decided]**

## 4. The rest of the language

### 4.1 Types

`u8`, `u16`, `u32`, `u64`, `i8`, `i16`, `i32`, `i64`, and `bool`, as in
Rust. **[decided]** A number is `i32` where nothing says it is of another
type, as in C and Rust; and what says so is found as Rust finds it,
from how a name is used after it is declared as well as from what is
next to it. So `var total = 0;` in `sum` (3.1) is a `u32`, for `sum`
gives it back as one. **[decided]** (It takes the compiler a pass over
each function for its types, before it writes the function's code.)

A name may be declared again in a function, as in Rust: `let x = 1; let
x = x + 1;` makes a new `x`, which hides the first from there on, and
may be of another type. **[decided]**

A number is written in decimal, in hex (`0x1F`) or in binary
(`0b1010`), with `_` between digits where it reads better
(`1_000_000`), and with its type after it where it is wanted (`10u8`,
`5i64`). **[decided]**

A register is 32 bits: a `u64` or `i64` is two, and
what the machine has no instruction for (its multiply and divide, and
any of a 64-bit value's that is more than one instruction) is a call of
a function in the output's runtime. **[decided]**

### 4.2 Addresses and sequences

References `&T` and `&mut T`, as in Rust but with no lifetimes, and
nothing that checks borrowing: each is an address, and of what type.
Raw pointers, for memory and devices as they are. Arrays `[T; N]`, of a
length known when the program is compiled, indexed `a[i]`; and slices
`&[T]`, an address and a length, so that a function takes an array of
any length. **[decided]**

A raw pointer is `*const T` or `*mut T`, as in Rust: `*p` reads through
one, and `*p = v` writes; one is made by `as`, of a reference
(`&x as *const u32`) or of a number (`0x10000000 as *mut u8`). There is
no `unsafe`: anything may be done with one, anywhere. **[decided]**

An index is checked against the length of what it is into: `a[i]`,
where `i` is not less than the length, stops the program with an
error, as in Rust. **[decided]**

### 4.3 Memory

Locals are on the stack. Memory that outlives a call comes from a heap
that the runtime gives out by bumping a pointer, and never takes back.
**[decided]** An allocator that takes memory back (`malloc` and `free`)
is written later in the language itself, on top of that one, as a part
of the stdlib's library and not of its compiler. **[decided]**

### 4.4 Errors

The compiler stops at the first error, and says it as Rust says one:
**[decided]**

```
error: expected one of `.`, `;`, `?`, or an operator, found `_x`
 --> src/test.fam:5:20
  |
5 |     var _x = 0 _x = ok(_x);
  |                    ^^ expected one of `.`, `;`, `?`, or an operator

error: aborting due to previous error
```

It is written to the serial port, and the exit status is 1, as fam's
`?` is. **[decided]** (With the input loaded, what is written to the
serial port is shown by `scripts/build.sh` when a step fails.)

`famc` puts a line before each file after the stdlib: a 0x01 byte, the
file's name, and a newline. The stdlib's reader takes it as the start
of that file, and counts lines and columns from it; nothing else ever
sees it. **[decided]** (fam's own tokens end with the stdlib, whose last
token runs the reader: so the lines are never fam's to read.)

### 4.5 Statements and control

Everything in a block is a declaration or an expression: **[decided]**

```
let x: u32 = 1;      // a declaration
var y = 2;           // a declaration: its type is its value's
y += x;              // an expression
```

A declaration may leave out its type, where its value says it.
**[decided]**

What a program decides, and repeats, is done with `loop`, `break`,
`return` and the operator `? :` only: there is no `if`, `else`,
`while` or `for`: whatever they would do is done with these. **[decided]**

```
var x = 0;
var y = 0;
x = loop {
    y > 100 ? break x : x += y;
    y += 1;
};
println!("x={}", x);
```

- **`loop`** repeats its block until a `break` leaves it, or a `return`
  leaves the function. It is an expression: its value is what `break`
  gives, and `break` with no value gives 0. **[decided]**
- **`? :`** is C's operator: `c ? a : b` is `a` if `c`, and `b` if not.
  **[decided]** Its second branch may be left out: `c ? a` does `a` if
  `c`, and nothing if not, and its value is then 0. **[decided]**

```
x = y > x ? 1;       // x is 1 where y > x, and 0 where not
y > 100 ? break;     // leaves the loop it is in, if y > 100
```

A branch may be any expression, `break` and `return` among them, and an
assignment (`x += y` above), as C++ allows and C does not. **[decided]**

There is no `?` that passes an error on, as Rust's does: `?` is the
first half of `? :`. **[decided]**

An assignment's value is what was assigned: `x += y` is the new value
of `x`, as in C (in Rust it is nothing). **[decided]**

The value that `break` with none gives, and that `c ? a` gives where
not `c`, is 0: of any type, the value whose bytes are all 0 (`false`
for a `bool`, and a structure each of whose fields is 0). **[decided]**

### 4.6 Strings and formatting

**`&str`** is the string: a slice of bytes, an address and a length,
two words, as `&[u8]` is. **[decided]** A string written in a program
(`"x={}"`) is put in the binary, and reached by `auipc`, as
`stdlibc.fam` reaches its own. There is no 0 at its end, as there is in
C, and no counting for its length: a part of one is another slice.
Escapes are `\n`, `\t`, `\\`, `\"`, `\0` and `\x41`. **[decided]**

- **`String`**, one that is owned and grows (an address, a length and
  what room it has), is written in the language itself, when there is
  a `malloc` and a `free` (4.3): growing it gives back the room it had.
  The compiler needs nothing more for it. **[decided]**
- **Bytes, not characters.** Source is UTF-8, taken as bytes and not
  checked. There is no `char` of 4 bytes, as Rust has: a character is
  written `b'a'`, a `u8`. **[decided]**

**`format_args!`** is the one macro that the compiler makes, for it
reads its string for `{}`, which a macro of tokens cannot. Everything
else that formats (`print!`, `println!`, `format!`, `write!`) is a
macro of the stdlib's library, made of it. **[decided]** As Rust's, it
writes each part of its string, and each value, to what it is given to
write to, there and then: it makes nothing, and takes no memory.

```
format_args!(out, "x={}, y={}", x, y);
// as:
out.write_str("x="); x.fmt(out); out.write_str(", y="); y.fmt(out);
```

What it writes to, and what it writes, are by traits of the library;
so which function writes what is known when the program is compiled.
**[decided]**

```
trait Write {
    fn write_str(&mut self, s: &str);
}

trait Display {
    fn fmt<W: Write>(&self, out: &mut W);
}
```

And the library's macros, made of it: **[decided]**

```
macro print(fmt, args...) {
    format_args!(Serial, fmt, args...)
}

macro println(fmt, args...) {
    format_args!(Serial, fmt, args...);
    Serial.write_str("\n")
}

// When there is a String:
macro format(fmt, args...) {
    {
        var s = String::new();
        format_args!(s, fmt, args...);
        s
    }
}
```

`Serial` is a type of the library whose `write_str` writes to the
serial port. The library gives `Display` for the numbers, `bool` and
`&str`; and a program gives it for its own types (`impl Display for
Point`), and prints them so. **[decided]** (`format!` is not made by
the compiler because it would take memory for each string it makes:
with a heap that is never given back (4.3), each `println!` made of it
would take more.)

`format_args!` knows only `{}` for now: `{:x}` and the like, and how
they reach `fmt`, are for later. There is no `eprint!` for now: what a
program writes goes to the serial port. **[decided]**

### 4.7 Operators

C's operators, in C's order, from what binds most to least:
**[decided]**

| | |
|---|---|
| unary | `-x`, `!b`, `~x`, `*p`, `&x`, `&mut x` |
| | `x as T` |
| multiplying | `*`, `/`, `%` |
| adding | `+`, `-` |
| shifting | `<<`, `>>` |
| comparing | `<`, `>`, `<=`, `>=` |
| | `==`, `!=` |
| bits | `&`, then `^`, then `\|` |
| logic | `&&`, then `\|\|` |
| choosing | `c ? a : b`, `c ? a` (from the right) |
| assigning | `=`, `+=`, `-=`, `*=`, `/=`, `%=`, `<<=`, `>>=`, `&=`, `^=`, `\|=` (from the right) |

`!` is for a `bool`, and `~` turns over each bit of a number, as in C.
**[decided]** `&&` and `||` look at their right side only where the
left does not settle it, as in C and Rust. **[decided]** There is no
`++` or `--`: `x += 1` is written, and is the new value of `x`.
**[decided]** (Where `as` is, among the others, is as Rust has it:
C has no `as`. **[decided]**)

Both sides of an operator are of one type: `a + b`, where `a` is a `u8`
and `b` a `u32`, is an error, and `a as u32 + b` is written, as in
Rust. A number written in a program takes the type of the other side
(4.1). **[decided]**

What overflows wraps around, as the machine's own arithmetic does: no
check is made. **[decided]** Dividing by 0 (`/` or `%`) stops the program
with an error, as in Rust: they are calls of functions of the runtime
already (the machine has no divide), and the check is one more
instruction there. **[decided]**

### 4.8 Input

A program reads the serial port, a byte at a time, by a type of the
library, as `Serial` writes it. **[decided]** It is slow under QEMU
(some 18 microseconds a byte, as fam found): a program that reads much
may want its input loaded, as fam's is, and given to it as a `&[u8]`.
That is to be looked at again. **[open]**

## 5. Building the stdlib

The compiler in `lib/stdlib.fam` is machine code in hex, as the other
two stdlibs are. It is written as RISC-V assembly, `src/stdlib.S`, and
made into `lib/stdlib.fam` by a script in `tools/`, as `src/fam.S` is
made into `src/fam.fam0` by `tools/s2fam0.py`. **[decided]**

The assembly, the `.fam` made of it, and the script that makes it
(Python, in `tools/`) are all kept in the repository, as `src/fam.S`,
`src/fam.fam0` and `tools/s2fam0.py` are: the assembly and the script
say how the `.fam` was made. The build reads only the `.fam`: building
needs neither the script nor an assembler, only what `scripts/build.sh`
already needs. The script is for whoever changes the assembly, and can
say whether the `.fam` is what the assembly gives, as `s2fam0.py
--check` does. **[decided]**

### 5.1 What fam gives the stdlib, and asks of it

fam (`bootstrap/src/fam.S`, whose header says this at length) runs the
stdlib's compiler as an immediate, and leaves it the machine:
**[decided]**

| | where | how much | what of it |
|---|---|---|---|
| the stdlib's code | the code area, from 0x80010000 | 960 KiB | the compiler, and what it runs while compiling |
| the input | 0x80100000 | 31 MiB | the stdlib and the program, read from `pos` to `end` as often as the compiler wants |
| the output | 0x82000000 | 16 MiB | the binary: so no program may be larger |
| the stdlib's own | 0x85000000, up to the stack | some 48 MiB | the compiler's names, types, and all else it keeps |

- **Its code runs where it lands.** The stdlib's code is put wherever
  fam's code area has got to when it is compiled: so it reaches its
  own code and data by `auipc` and `lla` only, and is written so.
- **Its own calls** are made as the programs it compiles make theirs:
  no `jalr`, so a call pushes an id and a return finds its site by a
  search tree (3.2), as the reference's assembly does with its macros.
- **It keeps to fam's rules:** `sp` as it found it when it ends; the
  input never written over (the dictionary's names are in it); and its
  memory the region above, which fam never uses.
- **A fault** in it (an instruction or an address the machine has not)
  is fam's `?` and exit 1, not a machine that hangs.
- **An error** in the program it compiles it says itself (4.4), on the
  serial port, and exits through the test finisher with 1.

### 5.2 What the output must be

- **Position-independent.** It reaches its own code and data by
  `auipc`, never by an address written into it: a binary packed by
  `pack` (`scripts/build.sh`) runs at 0x80001000, not at 0x80000000,
  where it would otherwise. **[decided]**
- **No larger than 16 MiB**, the room fam has for its output.
  **[decided]**
- **Not counting on zeroed memory** past its own end, where it is
  packed: the unpacker leaves 0 where it put its copy, but not always
  everywhere after the binary. **[proposed]**

## 6. Still open

Gathered from above: to be settled once the compiler works, which can
be tested without them. **[open]**

- `String`, and the allocator under it (4.3, 4.6): later, in the
  language itself.
- Loaded input (4.8).
- The 256 KiB between islands (3.2): the reference's, to be measured.
