# The standard library: design

Status: draft for review, 2026-12-10. The scaffolding (5.4), the reader
(5.5) and the parser (5.6), macros and all, are built: the stdlib reads
a program into its tokens, and them into a tree, putting each use of a
macro in its place, and says the first error it finds.
The types (5.7) and the code (5.8) are being built together, a part of
the language at a time, so that each part is compiled, and run, as soon
as it is read: what is built of them so far is at the end of 5.8.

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

The language is its own. It looks much like Rust, and shares much with
it (`fn`, `struct`, `trait`, `impl`, generics, references, `{:x}`);
where it does, this document may say so, as an example of what is
meant. But what it does is decided here, not by Rust, and it is unlike
Rust in many places: `var`, `? :` and no `if`, no `while`, no `unsafe`,
no `usize`, no borrow checker, among them. Its errors are laid out as
rustc lays them out, a form a reader may know (4.4); what each says is
this compiler's.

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
| Sizes | an index, a length and an address are `u32`: there is no `usize` (4.2) | **[decided]** |
| Raw pointers | `*const T`, `*mut T`, read and written by `*p`, with no `unsafe` (4.2) | **[decided]** |
| Generics | `<T: Trait>`; a trait may give a function a body; structures, implementations and methods may be generic, as in Rust (3.5) | **[decided]** |
| Declarations | may be without their value, given later; none used before it has one (4.5) | **[decided]** |
| Constants at the top | any expression worked out while compiling (3.1) | **[decided]** |
| Structures by value | in registers while they fit, else copied on the stack (3.4) | **[decided]** |
| Input | the serial port, a byte at a time, for now (4.8) | **[decided]** |
| How the stdlib is written | RISC-V assembly, made into `lib/stdlib.fam` by a script (section 5) | **[decided]** |
| Function values, closures | none (3.2) | **[decided]** |
| Types | `u8` to `u64`, `i8` to `i64`, `bool`; a number of no other type is `i32`; types found from how values are used (4.1) | **[decided]** |
| Order of items | any: an item may use one written after it (section 3) | **[decided]** |
| `main` | `fn main()`, or `fn main() -> i32` for the exit status (3.2) | **[decided]** |
| Addresses | references `&T`, `&mut T`; raw pointers; arrays `[T; N]`; slices `&[T]` (4.2) | **[decided]** |
| Memory | the stack, and a heap the runtime gives out by bumping (4.3) | **[decided]** |
| Errors | the first, and stop; files named by marker lines (4.4) | **[decided]** |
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
no more than two words (as RISC-V's own calling convention has it).
**[decided]** One that is more is given by its place, and copied by the
function into its own frame; and given back by its place in the
function's frame, which the caller copies into its own at once, before
anything is stored or pushed that could change it. **[decided]**, and
built: as RISC-V's convention gives a large structure by a reference
to a copy, with the copy made on the other side.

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

Structures, implementations and methods may be generic too, as in Rust:
**[decided]**

```
struct Pair<T> {
    a: T,
    b: T,
}

impl<T> Pair<T> {
    fn new(a: T, b: T) -> Pair<T> {
        Pair { a: a, b: b }
    }
}

impl<T: Display> Display for Pair<T> {
    fn fmt<W: Write>(&self, out: &mut W) {
        self.a.fmt(out);
        out.write_str(", ");
        self.b.fmt(out);
    }
}
```

Each is compiled once for each type it is used with, as a generic
function is: `Pair<u32>` and `Pair<u8>` are two types, each with its own
layout and its own code. **[decided]** The types of a use are found
from how it is used (4.1); where they cannot be, they are written after
`::`: `Pair::<u32>::new(1, 2)`. **[decided]**, and built.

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
type, as in C and Rust; and what says so is found from how a name is
used after it is declared as well as from what is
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

An index, a length, and an address as a number are a `u32`: the
machine is rv32, and its addresses are 32 bits. There is no `usize` or
`isize`. **[decided]** So `a[i]` takes a `u32`, a slice's
length is one, and a raw pointer is made of one, and into one, by `as`.

### 4.3 Memory

Locals are on the stack. Memory that outlives a call comes from a heap
that the runtime gives out by bumping a pointer, and never takes back.
**[decided]** An allocator that takes memory back (`malloc` and `free`)
is written later in the language itself, on top of that one, as a part
of the stdlib's library and not of its compiler. **[decided]**

### 4.4 Errors

The compiler stops at the first error, and says it in this form (which
is rustc's, and so may be known to a reader): what it is, where it is,
and its line, marked. **[decided]**

```
error: expected one of `(`, `.`, `;`, `?`, `[`, `as`, or an operator, found `_x`
 --> tests/err_semi.fam:2:16
  |
2 |     var _x = 0 _x = ok(_x);
  |                ^^

error: aborting due to previous error
```

What each error says is this compiler's: it says what this compiler
found, of this language. Where an error is one Rust has too, it may be
worded alike, as a reader may know it (``mismatched types``); but an
error says what is so here, and one that lists what was expected lists
what this parser takes there (5.6), not what rustc's would. **[decided]**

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

A declaration may be without its value, which is given it later, as in
Rust: **[decided]**

```
let x: u32;
var y;
x = 5;
y = x + 1;
```

A `let` is given its value once, and a `var` any number of times; and
neither may be used before it has one, on every way that comes to the
use: **[decided]**

```
let x: u32;
c ? x = 1 : x = 2;   // x has its value either way
x + 1                // so it may be used
```

Where it may not have one, it is an error: ``used binding
`x` isn't initialized`` (or ``is possibly-uninitialized``, where it has
one on some ways and not others); and a `let` given its value twice, on
any way (as a loop's second time round), ``cannot assign twice to
immutable variable `x` ``. Its type, if it is not written, is found from
what it is given (4.1). **[decided]**, and built: once a function's types
are found, its tree is gone through with two sets of its locals that
were declared with no value, those that have their value on every way
to a point and those that may have it; `? :` and `&&` `||` merge their
two ways, `break` its own into its loop's way out, and `break` and
`return` leave no way after them; a loop's body is gone through twice,
the first time for what it gives values to, so that the second time
round sees them.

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

`?` is the first half of `? :`, and nothing else. **[decided]**

An assignment's value is what was assigned: `x += y` is the new value
of `x`, as in C. **[decided]**

The value that `break` with none gives, and that `c ? a` gives where
not `c`, is 0: of any type, the value whose bytes are all 0 (`false`
for a `bool`, and a structure each of whose fields is 0). **[decided]**

### 4.6 Strings and formatting

**`&str`** is the string: a slice of bytes, an address and a length,
two words, as `&[u8]` is. **[decided]** A string written in a program
(`"x={}"`) is put in the binary, and reached by `auipc`, as
`stdlibc.fam` reaches its own. There is no 0 at its end, as there is in
C, and no counting for its length: a part of one is another slice.
Escapes are `\n`, `\t`, `\\`, `\"`, `\'`, `\0` and `\x41`. **[decided]**

- **`String`**, one that is owned and grows (an address, a length and
  what room it has), is written in the language itself, when there is
  a `malloc` and a `free` (4.3): growing it gives back the room it had.
  The compiler needs nothing more for it. **[decided]**
- **Bytes, not characters.** Source is UTF-8, taken as bytes and not
  checked. There is no `char` of 4 bytes: a character is
  written `b'a'`, a `u8`. **[decided]**

**`format_args!`** is the one macro that the compiler makes, for it
reads its string for `{}`, which a macro of tokens cannot. Everything
else that formats (`print!`, `println!`, `format!`, `write!`) is a
macro of the stdlib's library, made of it. **[decided]** It writes each
part of its string, and each value, to what it is given to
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
    fn write_num(&mut self, s: &str) { self.write_str(s); }
}

trait Display {
    fn fmt<W: Write>(&self, out: &mut W);
}
```

(`write_num` is how a number writes its text, and its sign: as any
text, unless the writer is to know it is a number, as the padding of
`{:5}` is, below. And `hex` is whether a number's `Debug` is to be in
hex, of `{:x?}` and `{:X?}`: the writer says so, so that a value's `Debug` that writes its parts by format_args!
to the same `out` has them in hex too: `[ff, 10]`, `P { a: ff }`.)

```
trait Write {
    fn write_str(&mut self, s: &str);
    fn write_num(&mut self, s: &str) { self.write_str(s); }
    fn hex(&self) -> u8 { 0 }       // 1 of {:x?}, 2 of {:X?}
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

A value is the next, `{}`; or by its place, `{0}`; or by its name,
`{x}`, of a value named (`x = 5`), or else of the local `x`. A string
that names any so has each of its values worked out first, once, in
order, and bound
(`let {00} = &value;`): each `{}` of it is of `*{00}`. **[decided]**,
and built. A value's spec is after a `:`: `{:?}` `{:x}` `{:X}` `{:o}`
`{:b}` are each by a trait of the library (`Debug`, `LowerHex`, `UpperHex`, `Octal`, `Binary`), whose `fmt` is
as `Display`'s; the call format_args! makes is of that trait's `fmt`,
whatever other traits the type has. **[decided]**, and built.

Fill, alignment, `+`, `#`, `0`, width and precision
(`[[fill]align][+]['#']['0'][width]['.' precision]`, a width or
precision a value's, `1$`, `name$`, `.*`) take no more
of `fmt` either: the value is written twice, by the library, as `fmt`
writes it, first to a writer that counts it, then to one that writes it
to `out`, padded. **[decided]**, and built:

```
format_args!(out, "{:>8x}", v);
// as:
{
    let {v} = &v;                       // (names no program can have)
    var {c} = fmt_count(">8x", 0, 0);   // the spec, read (and the
                                        //   values of 1$, .*, if any)
    {v}.fmt(&mut {c});                  // LowerHex's fmt: counted
    var {p} = fmt_pad(out', &{c});
    {v}.fmt(&mut {p});                  // written, padded
    {p}.end();                          // the fill after it
}
```

A number is padded to the right, unless the spec says
otherwise, and its 0s (`{:05}`) after its sign and `0x`; a value that
is not, to the left, and cut to its precision (`{:.3}`). A number is
known by its first text being written by `write_num`. (A value of a
type of the program's own is padded as its text is. The fill is a byte,
not any character.) The locals of such a
block are let go at its end, for those after it to have their room, so
that a fn of many such values is not too large for its frame (5.8).
There is no `eprint!` for now: what a program writes goes to the serial
port. **[decided]**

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
**[decided]** (`as` binds more than each operator of two, and less
than those of one. **[decided]**)

Both sides of an operator are of one type: `a + b`, where `a` is a `u8`
and `b` a `u32`, is an error, and `a as u32 + b` is written, as in
Rust. A number written in a program takes the type of the other side
(4.1). **[decided]**

What overflows wraps around, as the machine's own arithmetic does: no
check is made. **[decided]** Dividing by 0 (`/` or `%`) stops the program
with an error, as in Rust: they are calls of functions of the runtime
already (the machine has no divide), and the check is one more
instruction there. **[decided]** So does dividing the least of a signed
type by -1 (`i32::MIN / -1`, or `%`), whose value has no place in the
type, as in Rust: a signed division is given that least, for the
runtime to look for it (one instruction more where it is called).
**[decided]**, and built.

### 4.8 Input

A program reads the serial port, a byte at a time, by a type of the
library, as `Serial` writes it. **[decided]**, and built: `Serial`'s
`read_byte()`, the next byte, or -1 at the end; and `read_line(&mut
buf)`, a line into `buf` (its newline not kept), how many bytes, or -1
at the end. The end is a 0x04: the build ends a program's input with
four, as it does fam's, and a terminal's Ctrl-D is one; so the serial
port is for text. It is slow under QEMU
(some 18 microseconds a byte, as fam found): a program that reads much
may want its input loaded, as fam's is, and given to it as a `&[u8]`.
That is to be looked at again. **[open]**

### 4.9 Tests

A program's tests are in `test { }` blocks, among its items: each holds
items (fns, structures, traits, `impl`s, `let`s; a macro is at the
top). Each fn of one whose name begins with `test` is a test, of no
arguments; the others are its helpers, and may be named anything else.
**[decided]**, and built.

```
fn add(a: u32, b: u32) -> u32 { a + b }

test {
    fn double(x: u32) -> u32 { x * 2 }

    fn test_add() {
        assert_eq!(add(2, 2), 4);
        assert!(add(0, 0) == 0);
    }

    fn test_double() {
        assert_ne!(double(1), 3);
    }
}
```

`test` is no keyword: it is a test block only where an item may begin,
and `{` is after it; a name `test` elsewhere is as any other. A program
compiled as it is (`tools/famc`) has its test blocks gone
past, to their `}`, unread: what is in them is not compiled.
**[decided]**

Its tests are run by `tools/famc --test FILE...`, which compiles it with the tests' library, `lib/testlib.fam`,
after `lib/core.fam`, into a file of its own, runs it, and lets it go:
nothing is left of it but what the tests wrote, and the exit status.
That the library is there
(its `run_tests_end`) is what has the compiler keep the test blocks, and
make a `main` of its own, in place of the program's (which is not run):
**[decided]**

```
fn main() -> i32 {
    run_tests_start();
    run_test_begin("test_add"); test_add(); run_test_end();
    run_test_begin("test_double"); test_double(); run_test_end();
    run_tests_end()
}
```

`assert!(c)`, `assert_eq!(a, b)` and `assert_ne!(a, b)` are the
library's macros. One that fails says what failed, and returns from its
test (so they are for a test's own body); the run goes on with the next
test. **[decided]** At the end, how many passed and how many failed; the
exit status is 0 if each passed, else 1:

```
test test_add ... ok
test test_fails ... FAILED
    assertion `left == right` failed
      left: 4
     right: 5

test result: FAILED. 1 passed; 1 failed
```

What a run keeps (how many passed and failed, and whether the test now
has failed) is in memory at 0x87D00000, under the stacks' guard (5.8),
which no program's code or stack is: nothing outside a fn may be
changed, so it has no place of the program's own. **[decided]**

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

### 5.3 How the compiler is made

**[proposed]** In stages, each one a pass over what the last made, all in
the stdlib's own memory (5.1):

1. **The reader** reads the input, from the token that runs it to the
   end: the marker lines that name the files (4.4), the comments, and
   the rest, into an array of tokens. Each token has its kind, where
   its text is in the input, and its file, line and column, for the
   errors.
2. **The parser** reads the tokens into a tree: the items, and for each
   function its declarations and expressions. The names of the items
   are gathered first, so that an item may use one written after it.
3. **The types** of each function are found, from its tree (4.1); and each generic function is given the types it is
   called with, once for each.
4. **The code** of each function is written from its tree, its types
   known: to the output, with the runtime before it, the islands among
   it (3.2), and the strings after.

A generic function is kept as its tree, and compiled once for each type
it is called with (3.5). The input is kept as it came (fam's rule,
5.1): the tokens and the tree point into it, and copy nothing of it.

### 5.4 The scaffolding

**[decided]**, and built. Before the reader, what it is built and tested
in (all of it in `bootstrap/`):

- **`src/stdlib.S`**, the compiler, as immediates: the comment word `\`
  first, then the compiler, `stdlib`. Each begins at a line `#:I
  name`. The compiler is one immediate, run by the last token of
  `lib/stdlib.fam`, `stdlib`, and it reads the rest of the input
  itself (section 2).
- **`tools/s2fam.py`**, which makes `lib/stdlib.fam` of it: each
  immediate as `:I name`, its words in hex each with its instruction
  after it as a comment, and `:I`; and the token `stdlib` last. With
  `--check`, it says whether `lib/stdlib.fam` is what `src/stdlib.S`
  gives, as `s2fam0.py --check` does.
- **Its own calls** by macros of the assembly, as the reference's:
  `CALL` pushes the call site's id on the compiler's stack of return ids
  and jumps; `RET` jumps to the dispatch, which pops the id and finds the
  site by a search tree, made by the assembler of every `CALL` there is.
- **Its memory**: from 0x85000000, the stack of return ids (64 KiB),
  then the tokens, the tree, the names, and the types, each a region
  with its limit, checked as it grows; an error if it is full. (Only
  the stack of return ids is there yet.)
- **`famc`** (`scripts/build.sh`) puts the marker line before each file
  after the stdlib (4.4).
- **Tests**: `tests/NAME.fam`, each a program, with what it is to write
  (`NAME.out`) and its exit status (`NAME.status`), what it is given to
  read (`NAME.in`), or the error it is to be refused with (`NAME.err`).
  `scripts/test.sh` builds, then compiles each with the stdlib, runs it,
  and says which do not do as they are to; its exit status is 1 if any
  do not. The functions it and `scripts/build.sh` build and run with are
  in `scripts/steps.sh`, which each reads.
- **The first stdlib** compiles every program to one that exits with
  0: a program the tests run end to end, before there is a reader.

### 5.5 The reader

**[decided]**, and built (`read`, in `src/stdlib.S`). The first stage
(5.3): the input, from just after the token `stdlib` to its end, made
into an array of tokens.

**What it reads.** The bytes after `stdlib`, as they are:

- **A marker line** (4.4) is a 0x01 byte at the start of a line, the
  file's name, and a newline: what comes after it, to the next one, is
  that file. Its place, and its name's, are kept in a table of files.
  What comes before the first is of a file named `<input>`: all of the
  input, where there is no marker at all, as from `tools/q32` with the
  files given straight. (`famc` puts the first marker just after
  `stdlib`, so that there is nothing of `<input>` but a newline.)
- **Spaces** are a space, a tab, a newline, and a carriage return, so
  that a file with Windows' line ends is read as one with Unix's.
- **Comments** are passed over: `//` to the end of the line, and `/*`
  to its own `*/`, counting each `/*` within it, which ends at its own
  (2). One not ended by the end of its file is an error, at its `/*`.
- **Everything else** is tokens.

**The tokens:**

| kind | what | as |
|---|---|---|
| name | a letter or `_`, then letters, digits and `_` | `main`, `_x`, `u32`, `Point` |
| keyword | a name that is one of the language's | `fn`, `macro`, `struct`, `trait`, `impl`, `let`, `var`, `loop`, `break`, `return`, `as`, `self`, `Self`, `true`, `false`, `mut`, `const`, `for` |
| number | a digit, then digits, letters and `_` | `42`, `0x1F`, `0b1010`, `1_000`, `10u8` |
| string | `"`, to its own `"`, with escapes | `"x={}\n"` |
| byte | `b'`, one byte or escape, `'` | `b'a'`, `b'\n'` |
| punctuation | the longest that the language has, of what follows | `(` `)` `{` `}` `[` `]` `,` `;` `:` `::` `.` `...` `->` `!` |
| operator | the same | the operators of 4.7 |

`u8` and the other types are names, not keywords: what each name is,
is the parser's to say. `mut` is for `&mut T`, `&mut self` and `*mut T`;
`const` for `*const T` (4.2). `&mut` is two tokens. A `<` or `>` is the
operator; the parser says whether it is the start or the end of a
generic's types (3.5).

**What a token is**: 12 bytes, in an array, one after another, in the
order they are read:

| bytes | |
|---|---|
| 0 | its kind (above) |
| 1 | which one: of the keywords, the punctuation and the operators, which; of the numbers, the type of its suffix, if it has one |
| 2-3 | (nothing yet) |
| 4-7 | where its text begins, in the input |
| 8-11 | how long its text is |

A token says nothing of its file, its line or its column: they are
found only for an error, from where its text is (below). Nor does it
hold the value of a number, or the bytes of a string: they are read
from its text where they are wanted, and the text stays in the input,
which is never written over (5.1). The array is ended by a token of the
kind "end", at the end of the input, so that the parser never looks
past it. **[proposed]**

**A number** is read for its digits and its suffix here, and is an
error if it is not one: `0x` with no digit, a digit that its base has
not (`0b12`), or a suffix that is not a type of 4.1 (`10u7`). Whether its
value fits its type is the types' stage to say, when the type is known.

**A string** is read to its own `"`: an error if the line ends first,
or if a `\` is followed by other than one of the escapes of 4.6, or by
`x` and fewer than two hex digits. **A byte** is `b'`, one byte or one
escape, and `'`.

**Errors.** The reader stops at the first error, as all the stages do
(4.4). To say where a token is, its file is the last marker before its
text, its line one more than the newlines between that marker and the
text, and its column one more than the bytes between the line's start
and the text: bytes, and not characters. The line is shown as it is in
the input, and under it a `^` for each byte of the token on that line
(one, for an error that is not of a token, as a byte that begins none):

```
error: unknown start of token: `@`
 --> src/main.fam:3:9
  |
3 |     x = @y;
  |         ^

error: aborting due to previous error
```

The messages:

| error | message |
|---|---|
| a byte that begins no token | ``unknown start of token: `@` `` |
| a `/*` not ended | `unterminated block comment` |
| a `"` not ended | `unterminated double quote string` |
| a `b'` not ended, or of more than one byte | `unterminated byte constant` |
| a `b''` | `empty character literal` |
| an escape that is none of 4.6's | ``unknown character escape: `q` `` |
| `\x` with fewer than two hex digits | `numeric character escape is too short` |
| a number of no digits after `0x` or `0b` | `no valid digits found for number` |
| a digit that its base has not | `invalid digit for a base 2 literal` (or 16) |
| a suffix that is no type | ``invalid suffix `u7` for number literal`` |

**Room.** The tokens have a region of their own in the compiler's memory
(5.9), of 12 MiB: 1,048,576 tokens. A program of more is an error
(`the program is too large: more than 1048576 tokens`), as one whose
binary is more than 16 MiB is. The table of files has a region of its
own of 64 KiB, some 5,000 files. **[proposed]**

**Tests** (5.4) for the reader, before there is a parser: each of the
errors above, by a `NAME.err` (`tests/err_*`); and a program of every
kind of token, by a `NAME.tokens` (`tests/tokens`): the tokens it is to
be read into, as the compiler writes them as text when the test harness
asks it to. It asks by a word loaded into memory with the input, as the
mark of loaded input is (`FAM_DUMP`, in `scripts/steps.sh`): `0x534E4B54`
at `0x800FFFF0`, which the compiler clears once it has read it. A line
for each token: its kind, which one (a number), and its text.

### 5.6 The parser, and the tree

**[decided]**, and built (`parse`, in `src/stdlib.S`). The second stage (5.3): the tokens made into a tree of
the program's items, and, of each function, its declarations and
expressions. It finds no types, and knows of no name what it names:
those are the third stage's.

**One pass.** The parser reads the tokens once, into the tree: it needs
to know of no name what it is, for a name and `{` is always a structure
(below), and a use of a macro is told by its `!`. The table of items,
by which an item may use one written after it (section 3), is made of
the tree, by the third stage (5.7). **[decided]**

**A node** of the tree is 16 bytes, in an array, as a token is:

| bytes | |
|---|---|
| 0 | its kind: an item, a statement, an expression, a type, a pattern |
| 1 | which one: which operator, which keyword |
| 2-3 | what more it says, as its kind has it |
| 4-7 | its token, by its address: where it is, for an error |
| 8-11 | its first child, by its address (0 for none) |
| 12-15 | the next child of its parent, by its address (0 for none) |

Each node has its children in a list (its first child, and each the
next), so that one node is any number of children: a call is its
function and its arguments, a block its statements. The nodes of a
function are one after another in the array, from its first to its
last, so that what the third stage keeps of each (its type) is an array
beside them, and a generic function, compiled once for each type it is
called with (3.5), has one such array for each. The tree is never
changed after it is made.

**Expressions** are read by C's order (4.7), each operator to the left
of what binds less taking what binds more first; `? :` and the
assignments from the right. After a name or an expression in brackets,
what is after it binds most: a call `f(a)`, a method `x.f(a)`, a field
`x.f`, an index `a[i]`, and `as T`. What an expression
begins with:

| | |
|---|---|
| a number, a string, a byte, `true`, `false` | itself |
| a name, or a path `Point::new` | itself, and what is after it |
| a name and `{` | a structure: `Point { x: 1, y: 2 }` |
| `(` | an expression, in brackets |
| `[` | an array: `[1, 2, 3]`, or `[0; 16]` |
| `{` | a block, whose last expression with no `;` after it is its value |
| `loop` | a loop, and its block |
| `break`, `return` | themselves, and an expression after them, if one is |
| `-`, `!`, `~`, `*`, `&`, `&mut` | the operator, and what it is of |
| a name and `!` | a use of a macro (below) |

There is no `if` and no `while` (4.5): so a name and `{` is always a
structure.

**Declarations** are `let` or `var`, a name, `:` and a type if one is
written, `=` and an expression if one is, and `;` (4.5). **Types** are a name (`u32`,
`Point`, `T`, `Self`), a generic one with its types (`Pair<u32>`), `&T`,
`&mut T`, `&[T]`, `*const T`, `*mut T`, and `[T; N]`, `N` an expression
the compiler can work out. In an expression, a generic's types are
after `::` (`Pair::<u32>::new`): so that a `<` there is
never taken for the operator.

**Macros** are not in the tree: a use of one is put in its place, as it
is read (3.3). Before the tree is begun, the items are looked through
for each `macro`, at no depth of braces, so that a macro may be used
before it is written. At a use, `name!(args)`, the macro's body is
copied after the last token, as `{ body }`: each parameter in it as `(`
its argument `)`, so that each argument is read as though it were in
brackets; and a last parameter that takes the rest (`args...`) as the
rest of the arguments, with their commas. The copy, which ends with a
token of the kind "end", is read as a block, in the use's place: so a
use is a block, whose value is its body's. A use in the body is put in
place as the copy is read. The copies keep where their tokens are in
the input, so that an error in one is said where it is in the macro. `format_args!` is not a macro of tokens: the parser
makes its calls of `write_str` and `fmt` itself, from its string
(4.6). A use with fewer or more arguments than its macro takes is an
error (`this macro takes 1 argument but 2 arguments were supplied`; `at
least`, for one that takes the rest), and so is a use of a macro that
there is none of (``cannot find macro `x` in this scope``). A macro that
is used within itself, over and over, is stopped at a depth of 64: an
error (``recursion limit reached while
expanding `square!` ``).

**The tree, as text.** As the tokens may be (5.5), the tree is written
as text when the test harness asks for it (`NAME.tree`, by the word
`0x45455254` at `0x800FFFF0`): each node as `(kind text /which !more`,
its children each on a line of their own, two spaces further in, and
`)`. So the tests say, of each expression, what it is read as.

**Errors** say what was expected, and what was found: each place in the
parser that may fail has the list of what this parser takes there, and
the message is made of it (4.4). After an expression, it is what the
place takes (`,` and `)` among a call's arguments, `;` and `}` after a
statement, `..` and `]` in an index), and what the expression may go on
with, by how it ends (`fail_after`): `?`, `as` and an operator after
any; `(`, `.` and `[` after what a postfix may follow (not a cast); and
`!`, `::` and `{` after a path (a macro's use, more of the path, a
structure). So, after `0`, in a `let`:

```
error: expected one of `(`, `.`, `;`, `?`, `[`, `as`, or an operator, found `_x`
```

An error in what a macro put in place says where it is in the macro's
body.

**Room.** The tree has a region of 12 MiB, 786,432 nodes; the table of
items one of 2 MiB (5.9). More is an error, as more tokens are (5.5).

**Tests:** for each kind of expression, a program that the parser takes
(still compiled, as yet, to one that exits with 0), and for each error,
a `NAME.err`.

### 5.7 The types

**[proposed]** The third stage (5.3): for each function that is to be
compiled, the type of each of its expressions, and what each name in
it names. What is wrong with a program, that is not of its spelling or
its order, is found here.

**A type** is a number, of a table that holds each type once, so that
two types are the same if their numbers are: **[proposed]**

| type | size, in bytes | as |
|---|---|---|
| `u8`, `i8`, `bool` | 1 | |
| `u16`, `i16` | 2 | |
| `u32`, `i32` | 4 | |
| `u64`, `i64` | 8 | at its place, as a structure is; two registers, given or given back (4.1) |
| `&T`, `&mut T`, `*const T`, `*mut T` | 4 | an address |
| `&[T]`, `&str` | 8 | an address, and a length |
| `[T; N]` | N times T's | |
| a structure | its fields', laid out as 3.4 has it | a generic one is a type for each type it is used with (3.5) |
| nothing | 0 | what a function that gives nothing back gives; a statement's |
| never | 0 | what `break`, `return`, and a `loop` that no `break` leaves, are: it may be taken for any type |

A type is aligned at a multiple of its size, up to 8; an array as what
it is of; a structure as the most aligned of its fields (3.4). `&str` is
of its own type, and not `&[u8]`, though the two are laid out alike: so
that `Display` may be given for one and not the other.

**Which functions.** Each function that is not generic is gone through,
whether it is called or not, so that each error is found. A generic function is gone through once for each type it is
called with (3.5), when a call of it is found with those types: its
body is gone through with them in place of its type parameters, as a
function that is not generic is. Code is written only for what `main`
calls, and what that calls, and so on: a function never called makes
the binary no larger. **[decided]**, and built: what is compiled is a
list, `main` first, to which each call in what is compiled adds what it
is to (a fn, or a generic one's instance), once; then each fn not on it
is gone through all the same, and what is written of it let go, so that
its errors are found.

**Finding a type** is done by unknowns that are
unified (4.1): each declaration with no type, and each number, is of a
type not yet known; each use says what it must be the same as; and at
the end of the function, a number whose type nothing has said is an
`i32`. A function's parameters and what it gives back are always
written: so each function is gone through on its own. A method of a
generic `impl` (3.5) is gone through as a generic function is: once for
each type its `impl` is used with. What is found is
kept beside the function's nodes (5.6), while its code is written; then
it is let go, and the room used again for the next function, so that
the stage needs room for one function at a time, and not the program.

**Names** are found from the innermost block out, each declaration
from where it is to its block's end, a later one of the same name
hiding an earlier (shadowing, 4.1); then the program's items; then the
stdlib's. `Self` is the type of the `impl` it is in.

**Methods.** `x.f(a)` is found in the `impl` of `x`'s type, and then in
an `impl` of a trait for it; and, in a generic function, in the traits
that the type parameter's bound names. If the method takes `&self` or
`&mut self`, and `x` is a value, its address is taken;
if `x` is a reference and the method takes `self`, what it refers to
is taken. Once, and no more. A method of the same name in two traits
that the type has is an error.

**Rules** that this stage holds the program to: **[proposed]**

- Both sides of an operator are of one type, as decided (4.7); a
  comparison is a `bool`; `&&`, `||` and `!` take `bool`s, and `~` a
  number. A shift takes a number of any integer type on its right: by
  how much is not of the type of what is shifted.
- The condition of `? :` is a `bool`; its branches are of one type, or
  one is never; with no second branch, the first's type, and its 0 if
  not (4.5).
- What `break` gives is of one type in each `loop`; a `loop` is of that
  type, or never if nothing breaks it.
- Only a `var`, or a field or an element of one, or what a `&mut T` or a
  `*mut T` points to, may be assigned to.
- `as` changes a number to any number type (cutting it short, or making
  it longer by 0s or by its sign), a `bool` to a number,
  a reference to a raw pointer, and a raw pointer to a `u32` and back
  (4.2).

**Errors**:

| error | message |
|---|---|
| two types that are to be one | ``mismatched types: expected `u32`, found `i64` `` |
| a name that names nothing | ``cannot find value `x` in this scope`` |
| a type that is not | ``cannot find type `Pointe` in this scope`` |
| a method the type has not | ``no method named `aera` found for struct `Point` `` |
| a type that has not a bound's trait | ``the trait bound `Point: Display` is not satisfied`` |
| an assignment to a `let` | ``cannot assign twice to immutable variable `x` `` |
| a call with too many, or too few | `this function takes 2 arguments but 1 argument was supplied` |

**Room.** The table of types has a region of 2 MiB; what is found of
one function, of 8 MiB (5.9). **[proposed]**

### 5.8 The code

**[proposed]** The fourth stage (5.3): the code of each function that
`main` comes to (5.7), written to the output from its tree and its
types. First as simply as it can be written right; made faster later,
with tests (5.4) to hold it to what it did.

**A program's memory** (at least 128 MiB, as fam's: 5.1):

| | |
|---|---|
| 0x80000000 | the binary: the runtime, the functions, the islands among them, and the strings and other constants after them (at 0x80001000, if packed: 5.2) |
| after it | the heap, given out by bumping (4.3), up to the stacks |
| 0x87DFF000 | a guard: 4 KiB that cannot be written |
| 0x87E00000 | the stack of return ids: 1 MiB less 4 KiB, down from 0x87EFF000 |
| 0x87EFF000 | a guard |
| 0x87F00000 | the stack: 1 MiB, down from 0x88000000 |

A stack that is full stops the program with an error, as any other
fault of it does (below). **[decided]**, and built: under each stack is
a guard, a page that the machine's physical memory protection keeps
from being written (two regions, locked, so that they hold for the
machine mode the program runs in); the first write past a stack traps,
and the runtime, seeing where (`mtval`), writes `panicked: stack
overflow` and exits with 101. A frame is no more than 2 KiB, so none
steps over a guard. Nothing is checked at a call.

**Registers**, in what the compiler writes:

| | |
|---|---|
| `sp` | the stack: each function's frame is on it |
| `s0` | the frame of the function that is running: its locals are at offsets from it |
| `s10`, `s11` | the stack of return ids: its floor, and its top |
| `gp` | the heap: the next byte it gives |
| `a0`-`a7` | what a call is given, and `a0` (and `a1`) what it gives back |
| `t0`-`t6` | for the moment: never kept across anything |

A value is worked out into `a0`; one of more than a word (a `u64`, a
slice, a structure, an array) is worked out to its place, and `a0` is
its address: it is in `a0` and `a1` only where it is given to a call or
given back, if it is no more than two words. A value of an operator's
left side is pushed on the stack while its right side is worked out,
and popped. Nothing is kept in a register across a call: every
register but `sp`, `s0`, `s10`, `s11` and `gp` may be changed by one.

**A call** is as 3.2 decided: its arguments are worked out, each pushed;
then popped into `a0`-`a7`, in order (what does not fit there stays on
the stack, for the function to find above its frame; a structure of no
more than two words in registers, and a larger one by its place, as
3.4 decided); then the id of the call's place pushed on the stack of
return ids, and a `j` to the function. A function begins by pushing
`s0`, setting `s0` to `sp`, making room for its locals, and putting its
arguments there. It ends by putting what it gives back in `a0` (and
`a1`), `sp` back to `s0`, `s0` popped, and a `j` to the return entry of
its island (3.2). There is no `ra`, and no `jalr`: the id is what says
where to go back to. **[proposed]**

**Ids and islands.** Each place a call is made from is given the next
id, in the order it is written: so the ids of the calls in a segment
of the output (3.2) are all the ids from its first to its last, and its
island's search tree is of those. A return comes to the return entry of
the island of the function it returns from: which, if the id is below
its segment's first, goes on to the island before, and if above its
last, to the island after (as the reference's islands do: 3.2). A `j`
that is out of reach (more than 1 MiB) goes by a relay, a `j` in an
island in reach of it, and of the next relay or the function.

A relay for each target is in each island, as it is not known, when an
island is written, which `j`s will need one: a word for each fn and
instance, in each 256 KiB. **[decided]**, and built.

**What is not known yet** when it is written, a `j` to a function that
is later in the output, or a relay, is written as a `j` to nowhere, and
noted; and each is made to go where it is to when the output is all
written, and the places of all are known.

**The runtime**, written by the compiler before the functions, and not
in the language: **[proposed]**

- the start: the trap vector, `sp`, `s10` and `s11`, `gp` at the first
  byte after the binary; a call of `main`; and an exit, with 0, or with
  what `main` gives back (3.2);
- multiplying, dividing, and what is left over (`*`, `/`, `%`), of 32
  and 64 bits, signed and not: the machine has none of them (4.7);
- stopping the program: for a division by 0, or of the least of a
  signed type by -1 (4.7), an index out of its
  length (4.2), a stack that is full, and a trap. Each writes what it
  was to the serial port, and exits with 101:

  ```
  panicked: index out of bounds: the len is 3 but the index is 5
  ```

**Built so far** (in `compile`, `ty_*` and `gen_*` of `src/stdlib.S`),
each with its tests (`tests/run_*`, which are compiled and run, and
`tests/err_ty_*`):

- the numbers `u8` to `u32` and `i8` to `i32`, `bool` and `()`, their
  types found by unknowns unified (a number of no other type an
  `i32`), and a value cut to its type after each
  operator, as wrapping (4.7) has it;
- fns that are not generic, their parameters (up to 8) and what they
  give back; `main`, and the exit with what it gives back;
- `let` and `var`, with a type or without, and shadowing; constants at
  the top (3.1), in any order, each of its own type, its value put in
  place where it is used, and each checked whether used or not (a cycle
  of them is an error: ``cycle detected when evaluating `A` ``);
- the operators, `*`, `/` and `%` by the runtime's own functions
  (`rt_mul`, `rt_div`, `rt_rem`, and the unsigned ones), which are
  called as the program's are; division by 0, a panic (`panicked:
  attempt to divide by zero`, exit 101; ``panicked: attempt to
  calculate the remainder with a divisor of zero`` for `%`), as a trap
  is (`panicked: the machine trapped`), and of the least of a signed type
  by -1 (`panicked: attempt to divide with overflow`, `panicked: attempt
  to calculate the remainder with overflow`), of 8 to 64 bits; `&&` and `||`, which look at their right only if
  they must; the assignments, whose value is what is assigned; `? :`, and
  with no second branch; `loop`, `break` with a value or none, `return`;
  blocks, and their values; calls; `as`, between numbers, and of a
  `bool`;
- structures (3.4), not generic: laid out as 3.4 has it, each field at
  a multiple of its alignment; their values, `Name { f: v }`, each
  field once; `x.f`, and assigning to it, of a `var` (and of fields of
  fields); copied when given to a `let`, assigned, or passed; passed and
  given back in registers while no more than two words (3.4). A value of
  a structure is worked out to its place: a local's, or one of its own
  that the compiler gives it (a value written, a structure given back);
  and what keeps it copies it. Their errors: ``missing field `y` in
  initializer of `P` ``, ``field `x` specified more than once``, ``no
  field `w` on type `P` ``, ``recursive type `A` has infinite size``,
  `==` of them, and assigning to a field of a `let`;
- references and raw pointers (4.2): `&x`, `&mut x` (of a `var`), of a
  place (a local, `x.f`, `*p`) or of a value, which is given a place of
  its own; `*p`, and assigning to it through a `&mut` or a `*mut`; `x.f`
  through a reference to a structure; a `&mut T` taken
  where a `&T` is to be; `as`, of a reference to a raw pointer, of a raw
  pointer to a number and back; `==` of raw pointers. A structure of
  any size is passed so (`&Big`). Their errors: ``type `T` cannot be
  dereferenced``, `cannot assign to data behind a `&` reference`,
  ``cannot borrow `x` as mutable``, `non-primitive cast`;
- `impl` (3.6), not generic, of a structure: `impl T` and `impl Trait
  for T`, their fns compiled as fns are, `Self` the type; `self`,
  `&self`, `&mut self`; `T::f(..)` and `Self::f(..)` (a method so too,
  its self given as it is); `x.f(..)`, x given as its self is: as it
  is, by `&x` (`&mut x`, of what may be changed), or by `*x`; a method of a trait's `impl` called of its type as one of the
  type's own. Their errors: ``no method named `f` found for `T` ``, ``no
  function or associated item named `f` ``, `` `f` is an associated
  function, not a method``, `` `Self` is only available in impls``;
- arrays (4.2), `[T; N]`: `[a, b, c]`, `[v; n]` (n a number written;
  filled by a loop at run time), worked out to their place and copied
  where they are kept, as structures are; `a[i]`, of an array or of a
  reference to one, `i` a `u32`, checked against the length (a panic,
  `panicked: index out of bounds: the len is 3 but the index is
  5`, exit 101), and assigned to, and `&a[i]`; `a.len()`; arrays of
  arrays and of structures. A statement that begins with a block or a
  `loop` ends with it, as in Rust;
- slices (4.2), `&[T]` and `&mut [T]`: two words, the address and the
  length, kept as a structure of two words is (so in registers, as an
  argument or what is returned); `&[T; N]` (or `&mut`) made one where a
  slice is to be (an argument, a `let` with its type, what is returned,
  a field); `s[i]` checked against the length it holds, `s.len()`;
- strings (4.6): `"..."` a `&str`, its escapes (`\n \t \0 \\ \" \'
  \xHH`) made what they are, its bytes put in the code where it is, and
  gone around; `s.len()`, `s.as_bytes()` (a `&[u8]`); a `&str` is not
  indexed, as in Rust;
- generics (3.5): a generic fn, or a generic method of an `impl` that is
  not, is compiled once for each set of types it is called with (an
  instance), its types found from the call, or given
  after `::<`; each instance is gone through, its types in place, when
  a call of it is first compiled, and may find more. Its bounds
  (`<T: A + B>`) are held to each instance's types (the error: ``the
  trait bound `Sq: Area` is not satisfied``); a call whose types are not
  found is ``type annotations needed``. A generic fn's body is checked
  for each instance, and not on its own: an error in it is said for the
  first instance it is in, and one in a generic fn no call makes an
  instance of is not said at all. (To check a generic body on its own,
  once, by the bounds of its generics, whether it is used or not, is
  not yet.) `T::f()`, T a generic;
- traits' bodies (3.5): a fn of a trait with a body is taken by each
  type whose `impl` of the trait does not give its own, and compiled
  once for each type that takes it;
- methods of any type (`impl Trait for u32`, `for bool`, `for &str`): a
  method that takes `&self`, of a value with no place (`5.f()`), is given
  its address on the stack; a number not yet known that a method is
  called on is taken for an `i32`, as it would be at the end;
- `format_args!` (4.6): the parser makes of it a block of calls, as 4.6
  has it: each part of its string given to `out.write_str`, each `{}`'s
  value to its `fmt`, with `out` if it is a `&mut`, and `&mut out` if
  not; `{{` and `}}`; and the errors (`2 positional arguments in
  format string, but there is 1 argument`, `argument never used`,
  ``invalid format string: unmatched `}` found``, `format argument must
  be a string literal`, ``cannot write into `u32` ``, `` `Foo` doesn't
  implement `Display` ``); a value's spec (4.6): `{:?}`, `{:x}`, `{:X}`,
  `{:o}`, `{:b}`, by the library's traits of those names, which each
  number has (a signed one as its bits: `{:x}` of `-1i8` is `ff`), and
  `Debug` a `bool`, a `&str` (in quotes, with escapes: `\"`, `\\`,
  `\n`, `\r`, `\t`, `\0`, and `\u{1b}` of another control byte), and a
  slice (`[1, 2, 3]`, each by its own `Debug`); fill,
  alignment, `+`, `#`, `0`, width and precision, by the library, in two
  passes; a value by its place or name (`{0}`, `{x}`, `{x:>5}`, `x =
  5`, and a local taken by its name); a width or precision of a value
  (`{:1$}`, `{:>w$}`, `{:.*}`, `{:^w$.p$}`); `{:x?}`, `{:X?}`, by
  `Debug`, its numbers in hex (`Write`'s `hex`, which the writers of a
  spec, `FmtCount` and `FmtPad`, say), each number's `Debug` asking it,
  and so a slice's, an array's, and a program's `Debug` that writes its
  parts by format_args! (`[ff, 10]`, `P { a: ff, b: [10, 1] }`);
  the errors, `` `P` doesn't
  implement `Debug` ``, ``the trait bound `bool: LowerHex` is not
  satisfied``, `invalid reference to positional argument 1 (there is 1
  argument)`, `named argument never used`, `positional arguments cannot
  follow named arguments`;
- byte literals, `b'a'`, with the escapes that strings have (and `\r`);
- tests (4.9): `test { }` blocks, gone past unread but in test mode;
  `lib/testlib.fam` (its `run_tests_end` the switch), its `assert!`,
  `assert_eq!` and `assert_ne!`; the `main` of test mode, of each fn
  `test*` of them, in order; `tools/famc --test`, and `NAME.test` in
  `tests/` (scripts/test.sh); the errors, `a test takes no arguments`,
  and of a block not ended;
- inline assembly (the paragraphs after this list): `asm!` of assembly
  in strings (RV32I, Zicsr, and the GNU assembler's pseudo-instructions,
  labels of its own), assembled by the compiler; and `in`, `out` and
  `inout` operands of the registers they name;
  the errors, ``invalid register `q7`: unknown register``, ``cannot
  use value of type `u64` for inline assembly``, and the compiler's own
  registers (zero, sp, s0, s10, s11) refused;
- `&mut str`: a type, given where a `&str` is wanted (as a `&mut [T]`
  is where a `&[T]` is); `len()`, `as_bytes()`, and `as_bytes_mut()`, a
  `&mut [u8]`; `&s[i..j]` of it a `&str`, `&mut s[i..j]` a `&mut str`
  (of a `&str`, the error, `cannot borrow data behind a `&` reference as
  mutable`); `Display` and `Debug` for it in the library;
- the library, `lib/core.fam`, compiled before each program's files
  (`famc`, and `scripts/test.sh`, put it there): `Serial`, `Write`,
  `Display` and `Debug` for `&str`, `bool`, and each number, `LowerHex`,
  `UpperHex`, `Octal`, `Binary` for each number, and what pads a value
  (`fmt_count`, `fmt_pad`); `print!`, `println!`; `exit`; reading the
  serial port (4.8), `Serial`'s `read_byte()` and `read_line(..)`. What a program
  does not use of it is not in its binary (5.7). A program prints `Hello, world!` in
  2.7 KiB, of which the runtime is 2.0;
- 64-bit numbers (4.1): held at their place, as a structure of two words
  is, and so given and given back in two registers, copied, fields and
  elements and all; each operator on them (`+ - * / % & | ^ << >> ==
  != < > <= >=`, `-` and `~`, `op=`) a call of one function of the
  runtime, `rt_op64`, given the operation and the places, into a place
  of the operator's own (each that a fn has, given it once its types
  are found); `as` to and from them; numbers written up to 64 bits, held
  to their type (``literal out of range for `i64` ``); `Display` for
  `u64` and `i64` in the library;
- structures of no fields, `struct Serial;`, a value by their name;
- code only for what `main` comes to (5.7), each fn checked all the same;
- each local given its value before it is used, and a `let` once (4.5);
- ranges (4.2): `&a[i..j]`, `&a[i..]`, `&a[..j]`, `&a[..]` (and `&mut`),
  of an array, a slice or a `&str`: a slice (a `&str`), checked
  (`panicked: range end index 5 out of range for slice of
  length 3`, `panicked: slice index starts at 3 but ends at 2`); a range
  not under `&` is an error, ``the size for values of type `[i32]`
  cannot be known at compilation time``;
- constants worked out as they are compiled (`const_num`): numbers,
  bytes, bools, other constants, and `- ~ !`, each operator of two,
  `as` and `? :` of them, each as the program would work it out (what
  overflows wraps; a shift is of no more than the bits less 1); dividing
  by 0, or the least of a signed type by -1, an error, `evaluation
  of constant value failed`. A constant that is a number or a bool is
  put in the code where it is used as its value (one `li`); one that is
  a structure, an array or of 64 bits, as its bytes (structures and
  arrays of such), as a string's are. `[v; n]` and `[T; n]` of any such
  `n`, a `u32` (`[0; N * 2]`); of a local, an error, `attempt to use a
  non-constant value in a constant`. (A call of a fn in a constant is
  not yet.);
- the stacks' guards (5.8): `panicked: stack overflow`; a number of no
  other type made a pointer by `as` is a `u32` (an address);
- structures and arrays of more than two words given to a fn, and given
  back, by value: by their place, and copied (3.4);
- generic structures and `impl`s (3.5): `Pair<u32>` is a type of its
  own, laid out for its types; `Pair { a: 1, b: 2 }` and `Pair::new(..)`
  of types not yet known, found from how they are used (and a field's offset
  found once they are), or of those given, `Pair::<u8> { .. }`,
  `Pair::<u8>::new(..)`; a fn's own, or a method's, given after its
  name (`id::<u8>(x)`, `Pair::<u8>::make::<u16>(x)`, `p.conv::<u8>(x)`),
  as many as it has (the errors: `method takes 0 generic arguments
  but 1 generic argument was supplied`, and of a `function`, an
  `associated function`; `type arguments are not allowed on self type`,
  ``type arguments are not allowed on type parameter `T` ``). An
  `impl<T> Pair<T>`, or `impl<T: Display> Display for Pair<T>`, is taken
  for each type it matches (`T` what it is there; `Name<..>`, `&T`,
  `*const T`, `[T; 3]`, `&[T]`, `&mut [T]` matched by their parts), its
  bounds held to it; and its fns compiled once for each, as a generic fn
  is. The errors: ``missing generics for struct `Pair` ``, `struct takes
  1 generic argument but 2 generic arguments were supplied`;
- constant generics, `const N: u32`, of a fn, a structure or an `impl`: `N` a value of its
  type, and a length (`[T; N]`, `[v; N]`). Its value is carried as a type
  is, as the type `[(); N]`, so that it is found as the types are: given
  (`f::<4>()`, `Buf::<3> { .. }`); or taken from an array, where `[T;
  N]` is matched (an `impl<T, const N: u32> Trait for [T; N]` of `[u8;
  3]`; an argument, or a field, of `[T; N]`). The library's `Debug` of
  an array, so (`{:?}` of `[1, 2, 3]`);
- calls, and returns by an id and a search tree, as 3.2 says; and
  islands (3.2): after a fn, once its segment is 256 KiB, an island
  (its return entry, its range of ids held to the islands before and
  after, its search tree, and a relay to each fn, instance and function
  of the runtime known so far, if there is more than one island); each
  `j` that is out of reach goes to the relay of what it is to that is
  in reach, and nearest to it, and each relay likewise. A test may have
  them made of 64-byte segments, with relays for each `j` of more than
  4 KiB (`NAME.islands`, scripts/test.sh), to try them on small
  programs;
- the errors: `mismatched types`, ``cannot find value``, ``cannot
  find type``, ``cannot find function``, ``expected value, found
  function``, ``cannot assign twice to immutable variable``, ``break
  outside of a loop``, `literal out of range`, and the number of
  arguments; and `not yet compiled`, for all that is not built yet.

Not yet: `{:#?}`, a `Debug` of many lines (`#` is taken as `0x`
before a number of `{:#x?}`, and else let be).

**Inline assembly**: a program reaches the machine now only by raw
pointers (`0x10000000 as *mut u8`, as `Serial` does): nothing reaches a
CSR (`csrr`, `csrw`), `fence`, `wfi` or `ecall`. **[decided]**, and
built: `asm!`, of assembly, in strings, assembled by the compiler; then
its operands, each of a register it names (the compiler picks none):

```
var hi: u32;
var lo: u32;
asm!("rdtimeh a0", "rdtime a1", out("a0") hi, out("a1") lo);

asm!("csrw mtvec, a0", in("a0") handler);

var x: u32 = 5;
asm!("slli a0, a0, 1", inout("a0") x);
```

**The assembly.** Each string holds instructions, each ended by a `;`,
a `\n`, or the string's end; the strings are one text, in order. `#` is
a comment, to the end of its line. **[decided]**, and built:

- the instructions of RV32I and Zicsr, and `ecall`, `ebreak`, `mret`,
  `wfi`, `fence` (of all: `iorw, iorw`); and the pseudo-instructions
  `nop`, `li` (one word, or two: `lui` and `addi`, as the number needs),
  `mv`, `not`, `neg`, `seqz`, `snez`, `sltz`, `sgtz`, `beqz`, `bnez`,
  `blez`, `bgez`, `bltz`, `bgtz`, `bgt`, `ble`, `bgtu`, `bleu`, `j`,
  `jr`, `ret`, `csrr`, `csrw`, `csrs`, `csrc`, `csrwi`, `csrsi`,
  `csrci`, `rdcycle`, `rdtime`, `rdinstret` (and each with `h`); `jal`
  and `jalr` of one operand (`ra` the other), as the GNU assembler has
  them;
- registers by name (`zero`, `ra`, `sp`, ..., `a0` to `a7`, `t0` to `t6`,
  `s0` to `s11`, `fp`) or by number (`x0` to `x31`); numbers in
  decimal, `0x` or `0b` (`_` among the digits), `-` before them, each
  held to what its instruction takes; `off(reg)` (off may be left out);
  CSRs by name (`mstatus`, `misa`, `mie`, `mtvec`, `mscratch`, `mepc`,
  `mcause`, `mtval`, `mip`, `mhartid`, `pmpcfg0` to `pmpcfg3`,
  `pmpaddr0` to `pmpaddr15`, `cycle`, `time`, `instret`, and others) or
  by number;
- labels, of that `asm!` only: `name:`, used by its name, and `1:` (as
  many times as wanted), used as `1f` (the next) or `1b` (the last).

Each instruction's word is the GNU assembler's (for rv32i with zicsr):
`tests/run_asm_all.fam` is each, held to it so when it was made. The
text is assembled in two passes, as each `asm!` is checked (where each
label is, then each word), and so each error is found and said at its
place in the string: ``unknown instruction `addd` ``, ``expected a
register, found `q1` ``, ``immediate out of range for this
instruction: `5000` ``, ``label `3f` is not defined``, ``unknown CSR
`mfoo` ``; and again, as its code is written, for the words.

**The operands**:

- `in("reg") v`: v, worked out (each before the words), in the
  register;
- `out("reg") p`: the register, after the words, stored to the place p
  (a local, a field, an element, `*q`); `out("reg") _`, nowhere;
- `inout("reg") p`: both, of one place.

Each is of a word: a number, a `bool`, a pointer; not 64 bits, nor a
structure, for now. Their registers are any but zero, sp, s0, s10 and
s11, the compiler's own. `asm!` is an expression of the type `()`, and
may be wherever one is. It takes no more of the compiler than that:
what the code the compiler makes keeps between its steps is on the
stack (5.8), so each register but sp, s0, s10 and s11 is the
assembly's to change. Each `in` value is worked out and pushed, in
order, then popped into its register; the words are put in the code;
each `out` register is stored to its place. The assembly keeps sp, s0,
s10 and s11 (the stack, the frame, and the stack of return ids), and
branches only within itself (to its labels).

An `asm!` of assembly alone, of no operands, where a word is to be (as a
fn's body, or `let x: u32 = asm!(..)`), is of that type: its value is
what a0 has after it. A fn so has its arguments in a0 to a7 as it
begins (each fn is given them so, and its frame is made by storing
them, which leaves them there), and gives back what it leaves in a0.
So an instruction of the machine is a call away:

```
// the new value in, the old out
fn swap_scratch(new: u32) -> u32 {
    asm!("csrrw a0, mscratch, a0")
}
```

**The library**, written in the language, is compiled with each
program, as its files are: `Serial`, `Write`, `Display` and its `impl`s
for the numbers, `bool` and `&str`, and the other traits of a value's
spec (`Debug`, `LowerHex`, ...) and what pads it, the macros `print!`
and `println!`, and `exit` (4.6). It is kept in its own file, `lib/core.fam`, which
`famc` puts between the stdlib and the program's files (4.4), with its
marker line, as it does the program's: so that an error in it says
where it is. **[decided]**, and built.

### 5.9 The compiler's memory

**[proposed]** Each stage's regions (5.4 to 5.8), in the memory that fam
leaves the stdlib (5.1): from 0x85000000 up to fam's stack, which comes
down from 0x88000000. fam does not bound its stack, but the compiler
keeps to 1 MiB of it: its calls are made on its own stack of return
ids, and not on fam's, so it uses little.

| from | to | size | what | holds |
|---|---|---|---|---|
| 0x85000000 | 0x85010000 | 64 KiB | the stack of return ids (5.4) | 16,384 calls deep |
| 0x85010000 | 0x85020000 | 64 KiB | the table of files (5.5) | 5,461 files, of 12 bytes |
| 0x85020000 | 0x85030000 | 64 KiB | the uses of macros being read (5.6) | 64 deep, and their arguments |
| 0x85030000 | 0x85031000 | 4 KiB | the compiler's own words: where each region has got to, and the like | |
| 0x85031000 | 0x85100000 | 828 KiB | the names in scope, in a function (5.7) | |
| 0x85100000 | 0x85D00000 | 12 MiB | the tokens (5.5) | 1,048,576 |
| 0x85D00000 | 0x85F00000 | 2 MiB | the items (5.6) | |
| 0x85F00000 | 0x86B00000 | 12 MiB | the tree (5.6) | 786,432 nodes |
| 0x86B00000 | 0x86D00000 | 2 MiB | the types (5.7) | |
| 0x86D00000 | 0x87500000 | 8 MiB | what is found of one function (5.7) | |
| 0x87500000 | 0x87600000 | 1 MiB | the functions, and generic ones with their types, to be compiled (5.7) | |
| 0x87600000 | 0x87800000 | 2 MiB | the places calls are made from, by id, for the islands (5.8) | |
| 0x87800000 | 0x87A00000 | 2 MiB | what is not known yet: `j`s to be made to go where they are to (5.8) | |
| 0x87A00000 | 0x87B00000 | 1 MiB | the strings, to be written after the functions (5.8) | |
| 0x87B00000 | 0x87F00000 | 4 MiB | (none yet: for what a stage finds it wants) | |
| 0x87F00000 | 0x88000000 | 1 MiB | fam's stack, which the compiler keeps to (5.1) | |

Each region is used from its start up, and has a limit that is checked
as it grows: more is an error that says which is full, as the tokens'
does (5.5), so that a program too large for one is told so, and never
writes over another. The sizes are a first guess: the tests (5.4), and
programs larger than they, will say which are too large and which too
small, and they are moved then. The input (31 MiB) is the largest a
program may be; a program of so many tokens, or nodes, is larger than
any yet, and wants a larger machine. **[open]** fam's map (5.1) is of 128
MiB; with more, the compiler could have more, if it were told how much
there is.

## 6. Still open

Gathered from above: to be settled once the compiler works, which can
be tested without them. **[open]**

- `String`, and the allocator under it (4.3, 4.6): later, in the
  language itself.
- Loaded input (4.8).
- The 256 KiB between islands (3.2): the reference's, to be measured.
- The sizes of the compiler's regions (5.9): a first guess, to be moved
  as programs show; and whether the compiler is to have more memory than
  fam's 128 MiB map, where the machine has more.
