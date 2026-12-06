# The proof: design

Status: draft for review, 2026-12-04. Steps 1 to 11 of section 13
are built; the rest is not.

This is the design of the chain's proof: what it proves, the proof
system it is made with, how a block's proof is put together from
smaller proofs, and the order to build it in. It is written after a
review of the prototype (kept outside this repository; "the prototype"
below), which has a working version of most of it. The prototype is a
guide to what is being built and a source of measurements. It is not
copied, and nothing here has to stay compatible with it.

Each statement of substance carries one of these marks.

| mark | means |
|---|---|
| **[decided]** | agreed, and to be built as said |
| **[proposed]** | the design this document puts forward; not yet agreed in detail |
| **[open]** | a question to answer before the part it concerns is built |
| **[measure]** | rests on an estimate, to be replaced by a measurement |
| **[prototype]** | a fact about the prototype, from reading it or from its own records |

Facts about the prototype were gathered by reading, not by running it.
Where a review inferred something it could not confirm, that is said.

## 1. Decisions in brief

| | | |
|---|---|---|
| What is proven | The whole chain, by one proof a block: state transitions, signatures and proof of work | **[decided]** |
| Scope | Payments, names, policies (covenants and channels), memory-hard work, XMSS keys: all from the start | **[decided]** |
| Work | Ethash's, with items made from a cache of 16 MiB and the text read at every step: no header is checked without the text | **[decided]** |
| Zero knowledge | None, anywhere | **[decided]** |
| Field | One field, GF(2^128); witnesses are bits. No tower of subfields | **[decided]** |
| Hash | BLAKE3 everywhere: Merkle trees, transcript, state, signatures | **[decided]** |
| Signatures | XMSS over BLAKE3, height 4, leaves used as the prototype uses them | **[decided]** |
| Security | Proven, not conjectured; level 124 at the least and 127 at the most, as section 4 defines it | **[decided]** in kind, **[measure]** which |
| A block's limit | Its size in bytes. No limit on what its proof covers | **[decided]** |
| A block's proof | Typed leaves in any number, joined by one join | **[decided]** |
| The reference prover | Proves a simple block in under a minute on an ordinary processor, as the prototype does | **[decided]** |
| `unsafe` | Only where the prover's speed needs it, each use marked. None on the verifier's path | **[decided]** |
| Setup | Programs are compiled from shapes. Nothing is proven to make a setup | **[proposed]** |

## 2. What is proven

A node that has the last block's header and its proof, and checks
that proof, knows that every block back to the first was valid: no
block has to be replayed. The proof a block carries says:

- the chain's proof as it was before this block verifies;
- this block's transactions take the state from the root the block
  before left to the root this block's header names;
- every input was signed by the key it spends from, or meets the
  policy its output is under;
- what the block's inputs and its subsidy come to is what its outputs
  come to, and the subsidy is what the emission pays at this height;
- the header before this one meets its target, by the memory-hard
  work of section 9.

Amounts, keys and the links between transactions are not hidden.
Transactions are in the clear in the pool before they are in a block,
so a proof that hid them would hide nothing from anyone who watched
the pool. **[decided]**

What a block lists beside its proof is what a node needs to keep the
state: each output whole (60 bytes in the prototype) and each position
spent (6 bytes). Signatures are not in a block; the proof stands for
them.

### What the protocol must not limit

The reference prover in this repository is for one machine. A pool's
prover will be another program on more hardware, proving much larger
blocks, and this node must check what it makes. So the rules of the
chain put no bound on how many transactions, signatures or rows a
block's proof covers: only on the block's bytes. **[decided]**

Checking a block's proof costs the same whatever it covers, so a
block that took a thousand machines to prove costs a node no more than
an empty one. A miner includes what it is able to prove in time; an
input costs far more proving than its 6 bytes suggest (section 8), and
it is for miners to price that. A limit by weight that counted inputs
was considered and is not proposed. **[decided]**

## 3. The proof system

One argument, used for everything: a proof that committed bits satisfy
a circuit, with a commitment that is opened by folding. The prototype
has it working, and its plan is kept. **[decided]**

### 3.1 The field

GF(2^128) as `GF(2)[x] / (x^128 + x^7 + x^2 + x + 1)`, an element the
128 coefficients in a `u128`. Addition is XOR; a product is a
carry-less product and a reduction. Every challenge, every committed
value and every codeword entry is one element. A witness is bits, 128
to an element.

This is the plan of the later Binius64 design and not that of the
tower fields of the first Binius papers. A tower's advantage is
arithmetic in small subfields, which hashes built on such arithmetic
use. Everything proven here is BLAKE3 (XOR, rotation and 32-bit
addition) and the field arithmetic of a verifier, so nothing is lost,
and one field with a multiplication that processors have an
instruction for is simpler and faster. **[decided]**

### 3.2 The code and the commitment

- **The code**: Reed-Solomon in the additive basis of Lin, Chung and
  Han, on the domain spanned by `1, x, .., x^(k-1)`, at rate 1/4.
- **The commitment** of a multilinear polynomial, given by its values
  on the cube: the Merkle root of the codeword of those values.
- **The opening** proves a sum `sum_b f(b) w(b)` for weights the
  verifier can work out: a sumcheck whose challenges also fold the
  codeword (BaseFold, with the fold of Diamond and Posen's
  FRI-Binius), a codeword committed every four rounds, then queries.
- **Merkle trees**: a leaf is a run of consecutive entries, a node the
  hash of two digests, each in a domain of its own.

**[decided]**, as the prototype has them.

Two parts of the prototype's opening were marked as its own and not
from a paper. Each was read again, with its argument, and this is
what is put forward for them. **[proposed]**; what is left to have
checked by someone other than its author is said under each.

#### Sums of several polynomials

What has to be opened is one sum of two polynomials, each under
weights of its own: the witness's, which a proof commits to, and the
programs', which is committed to once, when a circuit is made, and is
smaller. The prototype first proved that sum by one sumcheck that
folded the witness's codeword as it went, and let the programs'
codeword join when the first was folded to its size. That was
unsound: one codeword folds to one value, the sum of the two
polynomials at the challenges, and a claim that weighs the two
differently needs each of them. The prototype's fix, an opening in
two parts, is not a construction of its own. It is the order that
the papers have, which the first version had run together:

1. **A sumcheck that folds nothing** brings the sum to one point `r`.
   The prover then sends each polynomial's value there, and the
   verifier, which can work the weights out at `r`, finds the
   sumcheck's last claim to be those values under them. This is the
   sumcheck that ring switching ends in, in the FRI-Binius paper.
2. **The polynomials are opened at that point, together.** One
   polynomial at a point is a sum under `eq` of the point, and is
   what the folding opening proves. Several at one point are opened
   as one, each added under a challenge that is drawn after its value
   was sent: the usual way of opening many polynomials in proofs made
   with FRI, where one of fewer coefficients is added when the word
   has been folded to its length. The gap for a line of two words is
   a published theorem (Ben-Sasson, Carmon, Ishai, Kopparty and
   Saraf), and here the word that joins is the programs' own, known
   to be a codeword.

What is particular to this code, and is to be written out in full and
checked, is small:

- **The claim where the programs' polynomial joins.** With the
  weights of the rounds gone by left out of the claim, as
  [`sumcheck`](../src/sumcheck.rs) leaves them out, the claim after
  `k` rounds is the sum of the folded witness under `eq` of the rest
  of the point; the programs' value, times the challenge it joins by,
  is added to it, and from there the sum is of one polynomial under
  one weight. A false value for either passes for one challenge of
  all there are.
- **The programs are encoded for where they join.** A word folded `k`
  times is a codeword of the code that begins at layer `k`
  ([`code`](../src/code.rs)), so the programs' polynomial is encoded
  in that code, and its commitment is for joining at `k` and nowhere
  else. `k` follows from a proof's shape.
- **Where it joins, no word is committed to**, unless one would be
  there anyway. A query's leaf, of the word last committed to, is
  folded as far as round `k`, to some entries that lie side by side;
  the programs' word is opened at those entries, which are a leaf of
  its own tree; they are added under the challenge; and the folding
  goes on to the next word that is committed to. So what a query
  checks is the same chain of folds, through a word that is the sum:
  which no tree holds, as no tree holds the words between two
  commitments now. As first built a word was committed to at round
  `k` as well: for a node, whose programs join two rounds in, that
  was a fifth tree, 58 KB of an opening and a gigabyte and more of a
  prover's memory. **[proposed]**, and one more thing for the second
  reader.

The cost over the unsound version is the first sumcheck: as many
rounds again, and nothing more in queries or codewords.

#### Ring switching

The claim to be reduced is about bits: the witness's bits at a point,
`V = sum over p and b of y_p e_b W[p, b]`, where element `p` of the
committed polynomial holds the bits `W[p, b]`, bit `b` at `x^b`, and
`y_p`, `e_b` are the point's weights. The prover sends 128 elements
`s_b`, said to be `sum over p of y_p W[p, b]`. The verifier checks
`sum over b of e_b s_b = V`, draws `omega`, and is left with a claim
about the committed elements `f_p`:

```text
sum over p of phi(y_p) f_p  =  sum over b of x^b phi(s_b)       phi(y) = sum over t < 128 of omega^t y^(2^t)
```

The prototype's own document proves this, and the proof was gone
through again here and found to hold:

- **True sums pass.** Squaring is additive in this field, so `phi`
  is: `phi` of a sum is the sum of `phi`. A bit is zero or one, so
  `phi(s_b)` is the sum of `phi(y_p)` over the elements that have bit
  `b`; summed over `b` under `x^b`, each element's bits make the
  element.
- **False sums do not.** If the sums are off by `d_b`, not all zero,
  the two sides differ by a polynomial in `omega` of degree 127 at
  most, whose coefficient of `omega^t` is `sum over b of x^b
  d_b^(2^t)`. Were all 128 coefficients zero, then taking roots,
  `sum over b of (x^b)^(2^j) d_b = 0` for every `j`: and the matrix
  of the powers `(x^b)^(2^j)` cannot be undone only if the `x^b` are
  dependent over the bits (Moore's matrix), which they are not. So
  the polynomial is not nothing, and `omega` is one of its 127 roots
  at most.

The weights that it leaves, `phi(y_p)`, are ones a verifier can work
out at a point: `y_p` is `eq` of a point at `p`, and a power `2^t` of
that is `eq` of the point's coordinates each raised to it, since `p`
is bits. So the weights are 128 `eq`s under the powers of `omega`.

Why this and not the papers' form: there the verifier works in a
tensor algebra and has to take elements apart into their bits, which
a circuit made of sums and products of elements does badly. Here it
needs sums, products and squares alone, so the same verifier is a
circuit's (section 5). No paper is known to me that has it in this
form; the proof above is short, rests on one classical fact, and is
what a second reader is asked to check.

For several tables the prototype's way is kept, with one change. Each
table's 128 sums are sent; then a challenge for each table after the
first; the sums are added under them, and the map is applied once to
what they come to, each table's challenge going inside the map with
its weights. One application and not one a table, because the map is
the costly part for a verifier: some 250 products for each of 128
sums. The change is that the challenges are independent, where the
prototype has the powers of one: a table whose sums are false then
leaves the sums that are added false but for one chance in `2^128`,
whatever the number of tables.

### 3.3 The transcript

Fiat-Shamir as a chain of hashes: a 32-byte state, each step the hash
of the state and the step's data in the domain of the kind of step.
A challenge is the state a step leaves. A verifier in a circuit
replays it as rows that each take the last row's output.

Changes from the prototype: **[decided]**

- **What is absorbed is framed.** The prototype's absorb takes bytes
  with no length, which is safe only while every length is fixed by
  the parameters. Here a step's kind and length are part of what is
  hashed, or are fixed by a committed program, and which of the two is
  said for every step.
- **Every domain tag is in one list**, and a test finds a tag that is
  not. The prototype's list, which its compile-time check goes by,
  left three tags out.
- **A nonce rides in the step it is for.** Where a round is ground
  (section 4), the nonce is data of the step that gives the challenge,
  so a ground round costs a verifier no more hashing than one that is
  not. **[measure]**: that this holds for every kind of ground round.

### 3.4 Circuits

A circuit is a row, copied. A row is a power of two of 32-bit words,
and a circuit says three kinds of thing of them:

- **Constraints** `A & B = C` bit by bit, each operand an XOR of
  words, rotated or shifted, and a constant. XOR and rotation cost
  nothing; a 32-bit addition costs one constraint and one word.
- **Multiplications** `x y = z` in the field, on elements made of
  words side by side.
- **A bus**: tuples a row sends and tuples it receives. Over all the
  rows of all the tables of a proof, what is sent is what is received.
  A memory, a lookup and a value passed from one table to another are
  all made of this. A table may also send tuples of its public values,
  once and by no row: whoever checks has those values and puts them on
  the bus. It is how what a table states reaches its rows.

A word comes from the row, the row before, the table's program (words
fixed with the circuit and committed once), or the public values. A
proof may be of several tables, each with a circuit and a number of
rows of its own, committed together and sharing the bus.

**[decided]**, as the prototype has it. The steps of the argument are
the prototype's: a zerocheck for the constraints, one for the
multiplications, grand products for the bus, sumchecks that bring
every claim to one point, ring switching, one opening.

## 4. Security

### What a level means

The definition is the prototype's, kept so that its numbers and this
document's can be compared.

> Every round of the interactive protocol is round-by-round sound with
> error at most `2^-(s+1)`, after the grinding counted for that round.

In the random oracle model, with BLAKE3 for the oracle, a prover that
makes `2^t` hash calls then convinces a verifier of a false statement
with probability at most about

```text
2^(t - s - 1)  +  2^(2t - 256)
```

the second term for a collision of 256-bit digests. "`s` bits" is the
`t` at which the first term is one half.

| level | each round at most | the hash's term at `t = s` | |
|---|---|---|---|
| 124 | `2^-125` | `2^-8` | the prototype |
| 126 | `2^-127` | `2^-4` | the most its code allows |
| 127 | `2^-129` | `2^-2` | every round ground; the two terms just come to one half |
| 128 | | 1 | not to be had with digests of 256 bits, in any field |

So it is the hash that rules 128 out, and not the field. Challenges
from a larger field would not change that, and BLAKE3 gives no more
than 128 bits against collisions however long its output. More would
mean another hash and more than one compression for every node of
every tree, in every circuit. 127 is the ceiling of this design.
**[decided]**

### What the level rests on

- **The random oracle model**, as every proof of this kind does.
- **Published bounds**, counted without conjecture: queries in the
  unique-decoding regime, each worth `1 - log2(1 + rate)` bits (0.678
  at rate 1/4); proximity gaps for folding; Schwartz-Zippel for
  sumchecks.
- **Grinding counts as security.** A round whose error is too large
  is ground: the prover must find a nonce whose hash ends in `b` zero
  bits before the challenge is drawn, and the round is counted
  `2^-b` better. This is an assumption about work and not a theorem.
  At 124 the prototype leans on it for the rounds whose error grows
  with the table. At 127 every round leans on it, by a bit or two.
- **Classical attackers.** No figure is claimed against a quantum
  one. A search of a 128-bit challenge space is some `2^62` steps for
  Grover's algorithm, which is the class the rest of the design is in.

### Above 124

The level is 124 unless more is measured to be cheap. When the
prototype was tried at 126 it cost too much in a prover's memory and
time for simple blocks and in the size of proofs, and 124 was kept.
The review, reading the code, did not find where that cost would come
from: by its count 126 is three queries more and four times the
grinding, with no more memory. So either something else changed in
that trial, or the count is wrong, and only a measurement here will
say. What the count rests on, none of it measured: **[measure]**

- **Folding is charged too much.** The prototype charges a step's
  four challenges 16, 8, 4 and 2 times what the bound it cites asks.
  Charging them exactly makes the folding's grinding about 7.5 times
  less, and two bits more of level make it 4 times more: so 126 costs
  less grinding than 124 does now.
- **Batching by powers of one challenge** (up to nine claims: error
  `8 / 2^128`) has no margin at 124 and is not ground. It is to use
  independent challenges, or be ground like the rest. Asked for 126,
  the prototype's code would have left this round where it was.
- **The points of the zerochecks** are challenges drawn one at a time
  and need not be ground at all.
- **Queries**: three more for 126, about six more for 127.
- **At 127** every sumcheck round is ground by two bits and every
  lone challenge by one. That costs a prover four hashes or two a
  round, a proof eight bytes a round, and a verifier nothing if the
  nonce rides in the step (3.3).

**It is built at 124, and so that it can be raised.** **[decided]**
The level is one value among a network's parameters. What follows
from it is numbers (how many queries, how many bits each kind of
round is ground by), and every place where a round may come to be
ground has that in its form from the start, at no bits. So to raise
the level before a network begins is to change the value and compile
the programs again. After it begins, the programs are what its nodes
agree on, and to change them is to change the network's rules.

The level is fixed when these are measured, on a simple block and on
a full one: the highest of 124 to 127 whose cost in a prover's memory
and time, in a proof's size and in a verifier's rows in a circuit is
small beside 124's. If none is, it stays 124.

## 5. Recursion

A verifier is written once, over an arithmetic that is either the
field's or a circuit's. Run on field elements it verifies. Run on the
circuit's values it writes the rows that verify: the rows of a
**machine**, each one operation on field elements,
`out = (a + d + k) (b + one) + c`, its operands found by address on
the bus; and
the rows of a **hash table**, each one BLAKE3 compression, for the
transcript and the Merkle paths. A proof of those rows is a proof
that a proof verifies. **[decided]**, as the prototype has it.

### Programs from shapes, and no proving for a setup

In the prototype a verifier's program is found by running the
verifier on a real proof. So the program that verifies a proof of
some kind is not known until a proof of that kind exists, and its
setup proves a block of every shape: about 194 proofs, 42 minutes and
8.2 GB by its own records, again whenever any circuit changes.
**[prototype]**

The review found no word of a program, no address, no constant and no
number of rows that depends on what a proof holds: only on its shape,
which is the parameters, the tables and their sizes. What stands in
the way is that the code that compiles also checks: it wants nonces
that grind, paths that reach their root, lengths that agree.
**[prototype]**, inferred from reading and from a test of the
prototype's that makes the same program from two proofs.

So here: **[proposed]**

- **A shape is a value**: the parameters, and for each table its
  circuit and its number of rows. The sizes of every part of a proof
  follow from it, which with no hiding they do exactly.
- **Compiling takes a shape and no proof.** The verifier is run over
  the circuit's arithmetic on a proof that has the shape and nothing
  else; nothing is checked while compiling.
- **A program's name is the hash of what it was compiled from.** What
  is compiled is kept under that name, so a change to one circuit
  recompiles that circuit's program and those that verify it, and
  nothing else.
- **A test compiles from a shape and from a real proof of that shape
  and finds one program.** This is the test that the first two points
  are true, and it runs at small sizes.

A setup is then compiling and committing a handful of programs
(section 6). **[measure]**: how long; the aim is under a minute.

### The verifier as tables: the design of step 10

Built as said here, and measured (below). It follows the prototype's
plan, and says where it departs.

#### What a verifier is written over

The checking code of sections 3 and 4 is written once, over three
things that it does not name, each of which there are two of:

| | to check a proof | to make tables that check it |
|---|---|---|
| the arithmetic | elements of the field | values of the machine: each sum and product a row |
| the transcript | BLAKE3 | rows of the hash table |
| the openings | a tree's leaves shown together | each query's leaf and its way up, as rows of the hash table |

Run the second way on a proof, the code leaves two tables, proven
together as any two are (section 3.4): and a proof of them is a proof
that the first proof was checked and found good.

#### The two tables

- **The machine.** A row is one operation on elements,
  `out = (a + d + k) (b + one) + c`: the prototype's, with a constant
  `k` and a bit `one` from the row's program, so that a sum of three,
  a product by a constant and a product with a sum in it are each one
  row. A row does not find its operands by where they lie but by
  address, on the bus. Each of a row's five elements is received at
  one address and sent on, as it is, to another: so a value goes
  round all the rows that read it and back to the row that made it,
  each address used once, and **no row is spent on copying** however
  many read a value. What an operation does not use, and a result
  that nothing reads, are on one such chain that begins where the
  table itself sends nothing: so they are nothing, which is how two
  values are found to be the same. A sixth element, received and not
  sent, ends the chains that do not come back: that one, and what
  comes from the hash table. The table's two public elements are on
  the bus, sent by the table itself (section 3.4), and a row reads
  one as it reads anything. One multiplication a row, where the
  prototype's way of sending a result to several has one for each.
- **The hash table.** A row is one compression of BLAKE3 (section
  3.4's circuit, with some words more). Its program says what the row
  is for: the next block of a hash, a step of the transcript, which
  begins with the state the last row left, or a step up a tree. It
  puts on the bus, under addresses its program names, what the
  machine computes with: the elements that the transcript took in,
  the challenges that it gave, the entries of the leaves that were
  opened, and each query's place.

Nothing in the machine reads a bit of an element. What needs bits
(which half of a block a hash is, how far up a tree, a place among
the leaves) is done in the hash table, whose words are bits already.

#### A query's place, without its bits

Folding a leaf wants, for each pair, the element that
[`code`](../src/code.rs) calls its twiddle, which goes by where the
pair lies in the word. In the prototype the hash table sends shifted
copies of a query's place for that. Here it sends one element for
each leaf, the place of the leaf's first entry as an element, `y`,
and the machine has the twiddles from it by products alone:

- the polynomial `W_i` of the code is had from the one before it,
  `W_(i+1)(y) = W_i(y) (W_i(y) + W_i(x^i))`, the second a constant:
  so all the layers' are a product each;
- a pair further along the leaf has the first pair's twiddle and a
  constant.

That is a product a layer for each query, and two for each pair that
is folded. **[measure]**

#### The values that are sent last

When 256 values are left of a polynomial they are sent, and each
query's last leaf must fold to their codeword at its place. A
verifier that is a program makes the codeword once and looks the
places up. One that is tables cannot look up by a place it does not
know beforehand, without a memory: so it works the 256 values out at
each query's place, 255 products a query, some 40,000 for a proof.

So the gain of section 8, in sending 512 values, is not free and is
**not taken**: it would be 40,000 products more for ten kilobytes.
Whether a memory on the bus, of the codeword's entries, would bring
the 40,000 down is left for when the rest is measured.

#### Programs from shapes

The shape of a proof is what [`argument`](../src/argument.rs) works
out before it reads one: the tables' sizes, the layout, the
parameters. The code that makes the tables is run on a shape alone
to make the two programs, with no values; and on a proof to make the
rows, which must come to the same programs. A test holds the two
together. What stands in a proof's place for the first is nothing
but lengths.

A proof as it is sent shows a tree's leaves together, with what the
ways up share left out: how long it is goes by where the queries
fell. That is not part of its shape. In the tables every query has
its own whole way up, which whoever makes the rows works out from
the proof.

#### What a proof of a check states

The public values of the machine: a hash, in a domain of its own, of
what the check was of: the root of the programs it was checked
against, and what the proof that was checked stated. So it says "a
proof of that, for those programs, verifies", and whoever takes it
has the programs' root to hold it to.

The hash table makes the hash, in one step, of the values as the
check itself took them in; the machine finds its two halves to be
its public elements. One step holds 62 elements: a statement of more
than that is to be hashed in more steps, which is not built.

#### What it costs

Counted from shapes, with no proof made, at the main network's
parameters (124 bits, rate 1/4, 155 queries). The proof that is
checked is itself of a machine and a hash table:

| the proof checked is of | rows of the machine | rows of hashing |
|---|---|---|
| 2^18 rows of the machine, 2^15 of hashing | 184,600 | 16,800 |
| 2^19 and 2^16 | 191,526 | 17,835 |
| **[prototype]** one proof | 213,053 (169,474 operations) | 19,233 |

Every row of the machine is an operation. The first count here was
382,975 rows. What brought it down: a row that does the whole of
`(a + d + k) (b + one) + c`, where it did a sum or a product; the 128
sums of ring switching read by squaring what is had so far, 128
times, where the map was applied to each; the words that a constraint
names added two to a row before any product; and values that go round
their readers, where a row in three did nothing but copy. And of
hashing, a sixth less when the programs came to join inside a leaf
(section 3.2), for two in a hundred more of the machine.

- **One proof of either size is checked in 2^18 and 2^15 rows**, with
  a quarter of the one and nearly half of the other to spare.
- **Two proofs of 2^19 and 2^16 rows are checked in 2^19 and 2^16**,
  which is the size that a join of two keeps, and that step 11 is
  built on.
- What is left to look at: reading the circuits' weights once for
  all the proofs that a join checks. Which part of a check costs what
  has not been counted apart.

#### The order within step 10

1. **The verifier over any arithmetic**: the three things above as
   traits, with the field's side of each; every check of sections 3
   and 4 written over them. Nothing new is proven: every test there
   is still passes, by the same code.
2. **The machine**: its circuit, and the making of its rows and
   program from a list of operations.
3. **The hash table**: its circuit, and the making of its rows and
   program from a transcript's steps and the openings of trees.
4. **The values of the machine as an arithmetic**: the verifier run
   on them leaves the two tables. A proof is checked by tables, and
   the tables proven; a proof that is not good leaves tables that do
   not hold. The rows are counted.
5. **From a shape**: the programs made with no proof, and found to be
   those that a proof makes. The statement, and the count at full
   size.

All five are built.

### A proof of a proof: the design of step 11

**[decided]**, and built: leaves are wrapped, wraps joined, joins
joined, and each proof checked.

#### A node, and its one shape

A **node** is a proof of a machine and a hash table that checks other
proofs. Every node has one shape: **2^19 rows of the machine and 2^16
of hashing**, at the network's parameters. By the counts above a node
of that shape checks two nodes of that shape, with a quarter to
spare for what else it does: so a join's children are nodes, a join
is a node, and there is one join.

A node that checks one proof (a wrap) would go in half that. It is
not made smaller: two shapes of node are four joins, one for each
pair that its children may be, and a tree of any form no longer has
one program at every level. **[measure]**, when the prover is timed:
what a wrap of half the size would save a block of one transaction,
against that.

#### What a node states

Three hashes, hashed to the machine's two public elements:

| | |
|---|---|
| the set | the root of the tree of programs that this node, and all under it, were held to |
| where it begins | of the run of leaves under it |
| where it ends | |

What a leaf's beginning and end are is the leaf's circuit's to say
(step 12): each is one hash, which commits to whatever fields the
leaf carries across, in a domain of the leaf's type, so that an end
of one type is never the beginning of another. A join compares the
hashes and does not look inside; the root (step 13) is given the
fields and hashes them again.

#### The set of programs

A program's name is the root of its commitment: for a node, of the
machine's and the hash table's programs together. The set is a Merkle
tree of the names, of one fixed height. A node holds the set's root
as a value, not in its program: so the join's own name is in the set
that the join checks against, and nothing goes round in a circle.

That a name is in the set is a way up the tree, in the hash table,
from a place that the prover chooses and nothing else says: what is
shown is that some leaf of the tree is the name. The places of the
tree that no program is at hold a name of nothing, which is no
program's.

#### The wrap

A wrap checks one proof, of a leaf: of any tables, of any sizes, with
any parameters. The leaf's shape and the root of its programs are in
the wrap's own program: so there is a wrap for each leaf program, and
a wrap's name says which leaf it took. It reads the leaf's beginning
and end from the leaf's public values, takes a set from the prover
that it does nothing with, and states the three.

A leaf that is to be wrapped has its public values on the bus
([`public_sends`](../src/circuit.rs)) and in no constraint: the
machine has no bits to read them by.

#### The join

A join checks two nodes. Of each it is given, by the prover, the name
and the three hashes that the node states. It finds:

- each node's proof to verify against its name, and to state the hash
  of its three;
- each name to be in the set;
- each node's set to be the one set;
- the first's end to be the second's beginning.

It states the set, the first's beginning and the second's end.

Whoever takes the proof at the top holds the set to be the network's,
as the step will (step 13).

#### What a compile needs that it has not

- **More than one check in a compile**: each with a transcript of its
  own, which the hash table begins from a state that the machine
  finds to be the program's.
- **Values from the prover**: they come to the machine as what the
  hash table hashes, as a leaf's entries do.
- **A way up from a place that nothing chose**, for the set.

#### What the join takes

Counted from shapes at the main network's parameters:

| a join of | rows of the machine | rows of hashing |
|---|---|---|
| two nodes of its own size, 2^19 and 2^16 | 383,062 of 524,288 | 35,682 of 65,536 |
| two nodes of half that | 369,210 | 33,612 |

All but ten rows of the machine and twelve of hashing are the two
checks. Two nodes of half the size do not go in half the size: so if
wraps are ever made smaller, the join over them is still of the full
size, and is another program
([`join_of`](../src/node.rs)).

A check costs much that does not go by the queries. With three
queries in place of 155, one check of a node is still some 93,000
rows of the machine and 1,650 of hashing: the circuits' weights, the
128 sums of ring switching (16,384 rows, whatever is proven), and a
transcript whose steps for the grand products go by the square of
their depth.

#### Joins, proven

At small sizes (three queries, a node of 2^18 and 2^12 rows), with
leaves that say nothing but where they begin and end: four leaves are
proven, each is wrapped and the wrap proven, two wraps are joined and
the join proven, and then a join and a wrap are joined, and two
joins. Every proof is checked against its name and what it states,
and is refused for any other. The programs are made from shapes,
before any proof, and are the set.

What is refused, by a join's tables not holding or not being made:
two nodes that do not follow one another; a node said to state what
it does not; a node under another's name; a name outside the set; a
set that the nodes were not held to; two sets.

#### The prover's memory, and the first times

As first built the prover laid out each side of every constraint, at
every bit, as an element of the field: about 800 KB for each row of
hashing, so that a join could not be proven at any size. Now the
three sides are kept as the words that they are, and the first seven
rounds of that sumcheck are worked out from the bits
([`prove_bits`](../src/sumcheck.rs)): what is sent is the same, round
for round, and a test holds the two ways together. The weights of
the point are kept as two tables of the root of their number.

One node at the main network's level (2^19 rows of the machine, 2^16
of hashing, 124 bits, a rate of a quarter, 155 queries), on a
processor of six cores and twelve threads:

| | on one thread, as first proven | now |
|---|---|---|
| to prove | 72 s | 12.4 s |
| the most memory | 5.5 GB | 3.8 GB |
| to check | 9 ms | 9 ms |
| the opening | 445 KB | 387 KB |

It is a wrap of a small leaf, so most of its rows do nothing: rows
that are all in use will take somewhat longer. The time does not
count the commitment to the node's programs (0.9 s), which is made
once for a program and kept. Where it goes: 3.1 s to commit, 4.1 s
for the constraints, 1.0 s for the bus, 1.1 s to bring the claims to
the elements, 1.4 s for the sum that brings them to a point, 1.5 s to
open.

What made the difference, in the order of what each gave:

- **Threads** ([`par`](../src/par.rs)): every long loop of the prover
  is divided among them. They are scoped, and nothing is unsafe. What
  is proven does not go by how the work is divided: adding in the
  field is the same in any order, and the numbers that are worked for
  are still the least that do the work.
- **The first rounds over bits.** Where a value is the weights of two
  bits, or four, or eight, there are few values and few products of
  two of them: they are made once and looked up, or the weights of
  the corners are gathered by which pair is found there and each pair
  multiplied once at the end.
- **Hashing.** All that a proof hashes is less than a chunk of
  BLAKE3, and is hashed as one, with no tree kept for longer input.
- **The encoding** does three layers each time it goes over a word
  that is too long to be kept near, and the rest on runs that are
  short enough. Memory, and not arithmetic, is what bounds it.
- **The programs join inside a leaf** (section 3.2): a tree fewer to
  make, and the two trees of small leaves that took a gigabyte each
  are of leaves four times the size.

What this says of what is to come: **[measure]**

- **A simple block in under a minute** is two or three proofs of this
  size in a row: some forty seconds as it stands, with leaves that
  are small. It is to be measured with a block's own leaf when there
  is one.
- **The memory** is the commitment's: the codeword at four times the
  polynomial and its tree. It is under the prototype's 4.4 GB.
- **The opening is 387 KB**, where section 8 reckoned 378 KB with
  programs of a sixteenth the size of the rows: a node's are a
  quarter. With 24 bits worked for before the queries it would be
  some 372 KB.

What is not done, and what each would give by a measurement or a
reckoning:

- **The multiply instruction built in.** The product is chosen when
  the program runs, so it is called and never laid into the loop
  that uses it. Built with the instruction required (x86-64:
  `-C target-feature=+pclmulqdq`; Apple's arm64 has it so already),
  the encoding is twice as fast on one thread and the whole proof a
  ninth faster, measured. It is a choice about which processors run
  a node at all, and is not made here. The other way is to keep the
  choice and move each long loop into the field's own module, to be
  entered once by the choice: more code, and the same gain.
- **BLAKE3 several at a time.** Between one and two seconds of a
  proof are hashing, one compression at a time: the trees, and the
  work for challenges. Four or eight at a time would take most of
  that.
- **Zeroed memory for the long vectors** is had for nothing already;
  but a word is still gone over by one thread where it is first
  copied or packed.

#### The order within step 11

1. **The machine without copying, and the size that a join keeps.**
   Built.
2. **The compile's three new things.** Built: more than one check in
   a compile; a hash of what the prover gives; a way up from a place
   that nothing chose.
3. **The set, the wrap and the join.** Built.
4. **From shapes, and at full size.** Built: a wrap's programs and
   the join's from shapes; the join counted. A wrap of a leaf of a
   block is not counted, as there is no such leaf yet.
5. **The prover's memory; a join proven, and a join of joins.**
   Built.
6. **The prover's speed**: threads, the early rounds, hashing, the
   encoding, and the opening's fifth tree. Built, and measured above.

## 6. A block's proof

### Leaves of several types, in any number

The prototype proves a block's transactions in *runs*: one wide
table whose every row can be any of 74 kinds, and does everything a
transaction needs. A block's proof joins 1, 2, 4, up to 64 runs with
1, 2, 4, up to 512 proofs of signatures, and each combination is a
shape with a root program of its own: 81 shapes. A block that is not
a power of two of runs is filled with idle ones. **[prototype]**

Here a block's proof is made of leaves of a few types. Each type
does one kind of work, and a block has as many of each as it needs.
**[decided]**

| type | proves | made |
|---|---|---|
| signatures | so many signatures check, and what their entries are | as transactions arrive: it says nothing of any block |
| logic | a run of transactions is well formed: ids, lookups of signatures, policies, sums; and lists what it spends and what it makes | with the block |
| state | a list of spends and a list of outputs take the outputs' tree from one root to another | with the block |
| names | a list of operations takes the names' tree from one root to another | with the block |
| block | what there is one of: the reward, the work of the header before, the caps of what a block may have one of | with the block |

A leaf of the logic type says what is spent and made by two running
hashes, of the spends and of the outputs in order; a leaf of the
state type takes the same two running hashes over what it applies.
The prover knows every value between leaves before it proves any, so
leaves are proven side by side on as many machines as there are.

A block of large consolidations has more state leaves for each logic
leaf than a block of payments has. Nothing runs out: an unusual mix
costs proving time (the last leaf of each type is part empty), and
never room in the block. Section 8 has the numbers.

### One join

A proof of several leaves is made by joining two proofs into one,
again and again. **[decided]**

- **A chain of one type.** Each leaf of the logic, state and names
  types says where it begins and where it ends (roots, running
  hashes, sums, the transaction in hand). A join of two takes the
  first's end to be the second's beginning and states the first's
  beginning and the second's end.
- **Any tree.** A join's children are leaves or joins. There is no
  count a block must come to and no shape a tree must have.
- **The programs a proof may be of are a set.** A join finds each
  child's program to be in the set, by a path to a root the join
  holds as a value and states, as the prototype's chain step does for
  its own program. The prototype instead names each tree by a hash
  chain over everything below it, which is what makes every layout a
  shape of its own. Its own setup file shows the saving to be had:
  behind 81 shapes there are 2 different join programs.
  **[prototype]**
- **Signatures join otherwise.** Their entries are a set that a
  logic leaf looks keys up in, and a proof of signatures must be made
  before any block is known, so the set is a Merkle tree and not a
  chain: a join of two proofs of signatures is a node over their two
  roots. **[proposed]**: the tree has one fixed height, and a join may
  lift a root past empty siblings, so that any number of proofs come
  to that height. The details are **[open]**.

### Leaf sizes

A circuit that verifies a proof depends on the proof's shape, so one
join cannot take children of any size. Yet sizes matter: by the
prototype's timings a proof of 64 signatures takes 6 s and the join
that takes it in takes 10 s, so with small leaves most of a block's
proving is joins (section 8). A pool wants large leaves and a lone
machine small ones.

**[proposed]**: each type has a short list of sizes. A leaf of any
listed size is first *wrapped*: verified by a proof of one fixed
shape, which is the shape a join's children have. The wrap of a large
leaf is small beside the leaf. **[measure]**: a wrap against a join
with a variant for each pair of sizes; and which sizes.

### Simple blocks: one proof

When the network begins there are no pools. Blocks are made by the
reference node, prover and miner on one ordinary machine, and they
are simple: a reward, and a few transactions. That has to work well,
and no worse than in the prototype, which proves a block of a reward
alone in 19 to 31 s and one with four signatures in about 25 s on
twelve threads. The requirement: **the reference prover proves a
simple block in under a minute on such a machine.** **[decided]**

Leaves of five types, each wrapped and then joined, would not meet
it: a block of one transaction would be some ten proofs one after
another, where the prototype's is five. So there is a second way to
prove a block, for blocks that are small. **[proposed]**

- **One proof holds the whole block.** The argument proves several
  tables together, and they share the bus (3.4). A small block's
  tables (the control table, the walks, the names', the signatures'
  chains, the work) are proven as one proof, and what the leaves of a
  large block pass to one another by running hashes and joins, these
  pass on the bus. A table a block has no use for is of the smallest
  size.
- **It states what a root states**, and is wrapped to the root's
  shape, so the step takes it as it takes a root. A simple block is
  then three proofs in a row: the block, its wrap, the step. That is
  fewer than the prototype's.
- **The circuits are the same ones.** The tables of a small block
  and the tables inside the typed leaves are one set of circuits: a
  rule is written once and checked once. What differs is which tables
  are proven together.
- **It is one program more, or one for each of a few sizes**, with a
  wrap each.

**[measure]**: a block of a reward alone, and of one, four and
sixteen transactions, on the reference machine, against the
prototype's times. This is measured as soon as there is a step, and
kept measured.

### The block's root and the chain's step

- **The root** takes one chain of each type and the signatures' set,
  and finds them to be of one block: the logic's chain begins from
  nothing and ends with every transaction whole; its running hashes
  are the state's and the names'; its lookups were in this set; the
  sums and the subsidy agree.
- **The step** verifies the root's proof and the chain's proof as it
  was before the block, and states where the chain now is. It names
  its own program as a value and requires the step before to have
  stated the same; the proof before the first block is made to the
  step's shape, so one program verifies either. Whoever takes a
  chain's proof checks that the program it verified the proof against
  is the one the proof states.

**[decided]**, as the prototype has the step.

### Proving beside mining

Nothing of a block's proof has to wait for the block's nonce, and
nothing has to be done before the search for it begins.
**[decided]**; the prototype's headers already allow it.

- **A header is not over the proof.** It names what the block does
  (the running hashes of what is spent and made), the state's root
  after it, and the digest of what the chain's proof will state with
  the block in. All of that follows from the block's body and the
  state before, in milliseconds and with no proving. So a miner has
  its header, and hashes for a nonce, from the moment it has chosen
  its transactions, while the proof is being made.
- **The two are of one choice of transactions.** Beside does not mean
  apart: the node chooses a block's transactions and their order
  first, and gives the header that follows from them to its miners
  and the same block to its prover. Neither can change the choice
  alone. A block with other transactions is another header and
  another proof: a search loses nothing by the change, and a prover
  keeps what the table below says it keeps.
- **A block's proof shows the work of the header before it**, not its
  own. The step therefore needs no nonce either: it is made beside
  the search, like every proof under it. A block whose nonce is found
  after its proof is whole goes out at once. The work of the newest
  header is checked by a node directly, from the seed text, and is
  under the next block's proof.
- **So a larger block does not cost a miner hashing.** What it can
  cost is this: a nonce found before the proof is whole has to wait
  for it. A miner avoids that by hashing first for a small block,
  whose proof is soon made, and moving to a fuller one when that
  block's proof is whole; a search loses nothing by changing what it
  is for. The reference node is to do this. **[proposed]**

**How long after a new last block a miner has a proof** is then what
decides how full blocks are, and it is a thing to design for. With a
block every ten minutes on average, the share of blocks found within
`t` seconds of the one before is `1 - e^(-t/600)`: 4 in a hundred
within 25 s, 15 within 100 s. Those blocks can hold only what was
proven by then. By the prototype's timings: **[measure]**

- **The smallest block** (a reward alone) is a block leaf, a root and
  a step, one after another: 19 to 31 s on twelve threads. More
  machines do not shorten a chain of proofs each of which waits for
  the last; only a faster proof does, or a shorter chain.
- **A full block** on any number of machines is its slowest leaf,
  then one join for each level of the tree (six levels for 35 runs,
  at 10 s each), then the root and the step: about 100 s.

These are the reference prover's times, on a processor's twelve
threads. A pool proves on clusters of graphics processors, and what
it hashes for first after a new last block is a block of a reward
alone: at a tenth of the times above that is two or three seconds,
and a full block's floor some ten. No such prover exists yet and the
factor is not measured, but the work is of the kind such hardware
does well (the transform, the trees, the sumchecks). So for a pool
the loss is small, and what follows is worth doing where it is
cheap, and for the reference prover, not at any price.

So the aims are: few proofs in a row on the way from a new last block
to a proof (a root that is part of the step, say; joins of more than
two children, for a lower tree); as much as can be made before the
last block is known (signatures, and logic leaves, per the table
below); and a step that is as small as it can be. **[proposed]**

The alternative, a step that showed the block's own work, would have
to be made after the nonce: some ten seconds in which a found block
cannot be sent, for every block of every size. It gains nothing a
node needs and is not proposed.

What a miner loses when the chain gets a new last block is the
proving in hand for the old one. How much of it can be kept is a
thing to design for: **[open]**

| type | when another block comes first |
|---|---|
| signatures | kept: they say nothing of any block |
| logic | kept where a leaf's transactions, in their order, are still to go in, if a leaf does not name the height or the block before; lost otherwise |
| state, names | lost: they begin from the roots the block before left |
| block, root, step | lost |

### Taking the chain from its last block

A node that joins late does not replay the chain. That is not
changed by any of the above, and this is why. **[decided]**

The proof in block `N` is made by a step that verified the proof in
block `N - 1`, which verified the one before, back to the beginning.
So the one proof says, of every block up to `N`, that its
transactions were valid and took the state where its header says;
and of every header up to `N - 1`, that it names the header before
it, states what the chain's proof stated with its block in, and that
its work was done as it claims. Each step shows the work of the
header *before* its own block, so what a step needs is always known
before its own block's nonce is: the recursion never waits for the
search.

What that leaves out is header `N` alone. A node that takes the chain
at block `N` therefore:

1. verifies the proof block `N` carries (milliseconds), against the
   step's program that its network's setup names, and finds the proof
   to state that program;
2. finds header `N` to name the digest of what that proof states;
3. checks header `N`'s own work, from the seed text (tens of
   milliseconds);
4. takes the state from its peers and finds it to have the root the
   proof states.

**What the prototype's proof does not say**, and a node checks
another way: that each header's work meets the *target* its parent
gives it, that its time is one the rules allow, and how much work a
branch has in all. The prototype's proof binds a header's time in a
digest and does not read it, and a target is in no header: it follows
from the times of the headers before. A node there takes every
header, 236 bytes each, checks those rules itself, and leaves to the
proof only the costly part of the work and everything about the
blocks. **[prototype]**

**Every node keeps every header**, and the proof is not asked to
stand in for them. **[decided]** A proof that a payment was made is
an output with its path to the root that a header names: it is
checked against that header, by whoever has it. So the headers are
wanted for themselves, about 12 MB a year at ten minutes a block, and
with them a node checks the targets, the times and the sum of work as
the prototype does. To put those rules under the proof as well would
cost work in every block and spare a node nothing it keeps.

### The programs of a network

A program is the committed words that say what each row of a table is
for; a proof is *of* its program, and a proof of another program
proves nothing of the chain. Every circuit that can appear in a
block's proof has one, and a network's nodes must agree on them all.
**[proposed]**:

| program | how many | what fixes the number |
|---|---|---|
| a leaf: signatures, logic, state, names, block | one for each type and size: 5 with one size a type, 8 with two sizes for the three types that are many | the list of sizes |
| a wrap | one for each leaf program, since a circuit that verifies a leaf depends on the leaf's shape; every wrap's own proof has the one shape | as above |
| the join of a chain | 1 | |
| the join of signatures | 1 | |
| the root | 1 | |
| the step | 1 | |
| the beginning | 1 | |

So 15 with one size a type and 21 with two for three types. The
prototype has 113 in name and about 44 that differ, for its 81
shapes. What matters more than the number:

- **It grows by adding, not by multiplying.** A new size or a new type
  is two programs more (a leaf and its wrap). No program is for a
  layout of a block, so how many leaves a block has, and in what
  tree, adds none.
- **None is proven to be made** (section 5): each is compiled from its
  shape.
- **The join, the root and the step see only wraps and joins**, which
  have one shape. So a change to a leaf's circuit changes that leaf's
  program and its wrap's, and the set's root, and no other program.

The set of programs a join accepts is itself a value: the root of a
small Merkle tree over their names. A join states that root and
requires its children to have stated the same; the step finds it to
be the network's. **[proposed]**

## 7. The circuits of a block

The prototype's run is what its author likes least, and the review
agrees. It is one table whose rows are 1,024 words and 2,048
constraints, twice and four times a plain hash row's; 74 kinds, of
which 183 pairs out of 5,476 may follow one another; every kind's
constraints in every row, switched by flags; and a witness written by
hand to mirror it. Every pair that may not follow is a rule the
chain's safety rests on, and no test tries them all. **[prototype]**

### The design of step 12

**[decided]**, as far as the points below say so. It keeps what the
first draft of this section wanted (no wide row of many kinds, the
long walks driven by programs, every rule of order tested) and goes
further than it did: there is no table of kinds at all.

The prototype's rules were surveyed for this (its signatures, its
transactions and state, its work), and are kept as rules unless said
otherwise below. Its layouts of what is hashed are not kept: ours are
written with each table, in the domains of [`hash`](../src/hash.rs).

#### One table hashes

A row of the **compression table** is one use of BLAKE3's
compression, and says so on the bus: the chaining value, the block,
its length and flags, and what it gives. Any other table that wants
a hash has those words in a row of its own and sends the same list.
So the compression's 448 constraints are in one table, and every
other table of a block is narrow: a quarter of its words or less,
and few constraints. (A table that says a thing at some rows and not
at others has each word of it twice, as it is and as it is said, the
second made nothing where it is not said: which is most of what a
narrow row holds.) A proof that a node checks has one long circuit in it
and some short ones.

#### Work is asked for by what it is

A list on the bus is matched by being the same list, and by nothing
else. A table that does a kind of work (a compression; a way up a
tree; a signature) receives a list that names the work and holds
what goes in and what comes out; whoever wants it done sends that
list. There are no addresses, and nothing is counted: so the order of
a block's items, which is the block's and can be in no program, is
no difficulty. A row with no work is a list of nothing, which the bus
does not count. This answers question 7 of section 12.

#### The order of a block, with no table of kinds

Each kind of item (the head of a transaction, an input, an output,
an operation on a name, a condition of a policy) is a table of its
own, with a fixed program: some rows an item. What the items share
(the transaction's hash so far and how many inputs and outputs are
still to come, the running hashes, the sums, the next position) is a
list of **registers**. An item receives the registers as the item
before left them and sends them as it leaves them, with a number
that goes up by one: so the items are a thread, in the order that
the block chose, through tables that know nothing of one another.

What may follow what is then no list of pairs. It is what each item
asks of the registers: an output, that no input is still to come and
an output is; a head, that nothing of the transaction before is.
Each table has its own rule and no other, and a test tries each item
on every state of the counts and finds it refused where it should
be. Counts that go down are held not to be nothing first, as the
first draft asked.

It is more tables, each small. **[decided]**, to be looked at again
when what that costs a node that checks them can be measured.

#### Types meet through running hashes, and no other way

**[decided]**: one way, for a block proven in leaves and for one
proven whole. In leaves there is no other way, as two proofs share
no bus. A block proven whole could pass the same things on its bus
and save the hashes: but then there are two logics and two states,
and two programs for one rule.

The five types of section 6 stand: signatures, logic, state, names,
block. The tables of one type talk to one another on the bus.
Between types nothing passes there, whichever way a block is proven:

- **Logic to state.** Each thing that the logic asks of the outputs'
  tree is a position and a leaf: to be taken out, or to be put in.
  The logic adds each to a running hash; the state type adds each
  thing that it does to a running hash of its own; and the root finds
  the two to be one.
- **Logic to names**, the same.
- **Logic to signatures.** Signatures are a set, proven before any
  block is known: a tree of what was signed by which key. The logic
  finds each that it needs by a way up that tree.

Two compressions more for each thing done to a tree, and some twenty
for each signature looked up: two or three in a hundred of what an
input costs. What it buys is one set of circuits for both ways of
proving a block. Proven leaf by leaf, each type's tables are a
proof, and proofs of a type are joined (section 5). Proven whole, a
simple block is all the types' tables in one proof, which states
each type's beginning and end; and the root's rules are written
once, over the fields behind those, for a node that checks five
proofs or one (step 13).

Every position is said outright: an output's, by the logic, which
counts them, and a spend's. And an output's leaf has the height of
the block that made it, which an input must find to be less than the
block's own: so the rule that an output made in a block is not spent
in it is a comparison of two heights, in the logic, and no matter of
the order that the tree's work is done in.

#### The tables

| table | rows | what it does |
|---|---|---|
| compression | one a hash block | BLAKE3's compression, for every table below |
| climb | one a level, and a compression | from a leaf to a root by a place's bits: a lookup in the signed set (21 levels), a policy's tree (4), a key's tree (its height) |
| change | one a level, and two compressions | a leaf of a tree replaced: the root before and the root after, by the same hashes beside the way. Outputs (41 levels), names (128) |
| chains | 1,072 a signature, and some 570 compressions | the 67 chains of a one-time signature, to their ends, and the ends taken in to the one-time key: sixteen rows a chain, of which only those with a step to do ask for a hash |
| signature | one a signature, and five compressions | what was signed, its chains, the way up the key's tree, the key's hash, the entry, and the entry put into the set: each asked for |
| work: text | 32,768 | the text, a window a row, as the table's program; read as a memory |
| work: cache | 262,144 | the cache that items are made from, an entry a row, as the table's program; read as the text is |
| work: items | 128, and three compressions each | the items that the work of a header reads: where each begins, from a window, and where it ends |
| work: steps | 65,536 | the 512 steps of each item: a read of the cache and of the text, mixed in |
| work: mix | 64 | the items and the windows mixed in, a read a row |
| items of the logic | a few each | head, input, output; commit, reveal, update, sweep; an input under a policy, and each kind of condition |
| items of the state, of the names | a few each | a thing done to the tree, added to the running hash |
| ends | two a type | the registers at the thread's beginning and end, hashed to what the proof states |

A block of a reward alone is then 389 compressions of work and a
few hundred more: under 2^10 rows of the compression table. (As
first built, an item was 254 hashes, and the work was 32,512
compressions: section 9 has what changed, and why.) An input is some 700 more, of which 570 are its
signature's chains, and an output some 100. **[measure]**

#### Policies

The conditions (a threshold of keys, a hash lock, a height, an age,
a state number, a covenant on the first outputs, a rebinding
signature) are items in the logic's thread, each a small table that
asks for compressions and looks signatures up as an input does. They
have no long table of their own. This answers question 5 of section
12; the rules are the prototype's, as surveyed.

#### The trees of the state

The outputs' tree and the names' tree are binary trees of a fixed
height with nothing where no leaf is, as the prototype has them:
that is what a change of one leaf walks. The trie of this
repository's store ([`trie`](../src/trie.rs)) is another thing, of
seventeen ways and of no fixed depth, and is not the tree that a
proof speaks of. Step 12 has the trees in memory, for the tests and
the prover. How a node keeps them (in the store's cells, with the
hashes beside each way to hand) is the node's, and is after. This is
question 6 of section 12, half answered.

An output is put in by a change of its leaf from nothing, 82
compressions, where the prototype joins it to the edge of the tree
for some ten. **[decided]**: the change first. The edge is a
prover's saving and no rule of the chain, as the tree and its root
are the same either way: it is taken up when the counts are in.

#### The rules as code, first

This repository has nothing of the chain's objects yet: no output,
no transaction, no tree, no signature. Each is written first as it
is outside any proof, with the rule that it obeys, and each table is
tested against that.

#### What the survey found that is to be settled

- **A header is 236 bytes**, not 204: the prototype's own note was
  out of date.
- **Nothing in the rules stops a leaf of a key from signing twice.**
  It is the wallet's to see to, in the prototype, and is kept so
  here unless said otherwise. Only a channel's rebinding names the
  leaf: it is the state's number.
- **A name's update must change its owner.** Each key of a name
  signs one update, and hands the name to the next key. The
  prototype's registry and its pool hold to that, and its node does
  not where it applies a block (`node/src/chain/apply.rs`), nor its
  proof: so there it is no rule of the chain. **[decided]**: here it
  is one, in the circuit.
- **The prototype's proof climbs twenty levels for every key**, of
  which a payment key has four. Here a climb is as long as the key's
  tree.
- **The proof does not say that the work meets its target.** A node
  does, from the header. Kept so (section 6).

#### The order within step 12

1. **Asking; the compression table.** Built
   ([`ask`](../src/ask.rs), [`compression`](../src/compression.rs)):
   a row is 485 constraints and within 512 words, a table that asks
   is proven with it, and what is asked falsely is refused. The
   thread is built with the first items that are on one, in part 4.
2. **The trees.** Built: in memory ([`tree`](../src/tree.rs)), and
   the climb and the change ([`climb`](../src/climb.rs)). A way has
   no program: the prover says where each begins and ends, and what a
   way's last row says is true of the rows that led to it, however
   long. So one table does ways of any height, in any tree's domain.
   A row is within 128 words: 103 constraints for a climb, 175 for a
   change, beside a compression's 485.
3. **Signatures.** Built so far: keys, signing and checking outside
   a proof ([`signature`](../src/signature.rs)), and the chains
   ([`chains`](../src/chains.rs)). The layouts are ours: a tweak that
   is the hash's key, a step that is said as one bit, and a one-time
   key that is its chains' ends taken in one after another, so that
   the table that does the chains also makes the key. A row is within
   128 words and 192 constraints, with no program. And a signature
   to its entry, and the entry into the set
   ([`signed`](../src/signed.rs)): one row a signature, which does
   none of the work and asks for all of it, eight things one after
   another, the same words in each. What a signature costs, for a key
   of sixteen leaves and a set of 64 places: some 590 compressions
   (570 for the chains, 5 for what is signed, the key's hash and the
   entry, 4 for the way up the key, 12 to put the entry in the set),
   and of narrow rows, 1,072 for the chains and eleven more.
4. **Payments.** Built so far, outside a proof: outputs and
   transactions ([`payment`](../src/payment.rs)); the logic's
   registers and its three steps, the head, the input and the output
   ([`logic`](../src/logic.rs)); the outputs' tree and the steps on
   it ([`outputs`](../src/outputs.rs)), and a block of payments
   applied by both together. And each step as a table on a thread
   ([`items`](../src/items.rs)): the head (within 128 words, 28
   constraints, one hash), the input (256 words, 63 constraints,
   seven hashes and a way up the signed set), the output (256 words,
   72 constraints, six hashes), and the thing done to the tree (128
   words, 33 constraints, one hash and a change). A row is written
   once with its words asked for by name, so whoever fills a row says
   what each thing is and not where it lies. Each rule of the logic
   is tried on a row by a prover who gives it whatever might get by,
   and the row does not hold.

   The ends of a thread are a table of one row: it sends the
   registers that the first item receives, receives those that the
   last sends, hashes each (five compressions for the logic's, two
   for the tree's), and the table states the two hashes as its public
   values. The signatures' table states its set in the same way: the
   table asks its own last row for the root that is its public
   values.

   And a block of payments, gathered and proven both ways
   ([`payments`](../src/payments.rs)): as three proofs, of the
   signatures, the logic and the state, each with tables of its own
   for its work; and as one, with the types' tables side by side and
   one table for each kind of work. The circuits are the same, and so
   is what is stated. What holds the three together is written once,
   outside a proof, over the registers behind the hashes (`held`):
   the logic began as a block does, from the set that the signatures'
   proof states; it ended with no transaction in hand; **it made what
   it spent and was given, no more and no less** (the prototype's
   rule, which is now also a rule of a block applied outside a
   proof); and what it asked of the tree is what was done. Step 13
   has that as the root's circuit. A block of two inputs and three
   outputs is 1,652 compressions: 1,147 for its two signatures (of
   which 84 put the entries into a set of 21 levels), 86 for the
   logic and 419 for the tree.

   A block that spends nothing has no signature, and the signatures'
   table cannot state a set with no row to say it. Such a block has
   no proof of that type, and no such tables when proven whole, and
   its logic is held to begin from the empty set. So a block proven
   whole has one of two sets of tables: which is question 11 of
   section 12.
5. **Work.** Built: outside a proof ([`work`](../src/work.rs)), with
   the text in `resources/`; and its three tables
   ([`worked`](../src/worked.rs)). The rules are the prototype's.
   Ours: an item's first key is its number under the domain's, a
   window is picked by the key's second word, and an item's number is
   one word (the table is `2^29` items at the most).

   The **text** is a table of a row for each window, with the window
   as its program. It is read as a memory: a reader receives a window
   with a count and sends it back with the count one more, and the
   text's row sends each with nothing and receives it with what it
   came to. The counts are words, and one more is an addition, where
   the prototype multiplies by a fixed element: a false window would
   have to be read round every count that a word can be.

   A **step** is a row within 128 words, 53 constraints, with no
   program: the rows of an item are held one to the next as the
   levels of a way are, counted, and the last says the item. A
   **read** is a row within 512 words, 408 constraints: 34 words are
   multiplied by FNV's prime, each as three additions and three parts
   moved up (`3 + 16 + 3 * 128 + 2^24`), seven words and seven
   constraints a product. Its last row says what was mixed, from what
   seed, among which pairs: what the seed is the hash of and what the
   mix is hashed to is the block type's, which is next.

   A header's work as the chain has it was, as this was first built,
   32,512 rows of steps and as many compressions, each in a table of
   32,768. It is now 65,536 rows of steps, each a read of the cache
   and of the text and no hash, with a row for each of the 128 items
   that begins and ends it, and 389 compressions (section 9). A
   step's row is within 256 words, 201 constraints: sixteen words
   multiplied by the prime. Outside a proof a header's work is
   3.5 ms.

   The text's program is committed to with the rows and can be no
   greater than they are: true of any proof with a header's work in
   it, and the reason that only the whole of it is proven in a test.

   **The header** ([`header`](../src/header.rs)) is the prototype's,
   236 bytes, hashed in three in our domains: the rest (height, time,
   what the block spends and makes, the state after, the miner's
   bytes); what the work is done on (the id of the header before,
   what the chain's proof states, the rest); and the id (that, the
   nonce and the mix).

   **The block type** ([`block`](../src/block.rs)) is the work's
   tables and one row that holds them to a header: from what the
   work was done on and the nonce, the seed; what was mixed from it;
   the hash of that, which is the header's mix; and so the header's
   id. Five compressions. The proof states the id and which pairs
   the work picked among, and is of a header if that is its id and
   those are the pairs of its height (`held`). A header with a false
   mix has another id than the one stated. Proven and checked at the
   chain's size, at the tests' parameters, in 8 s. What a block is
   given and how many of some things it may have are rules over the
   logic's ends, and are the root's (step 13).
6. **Names**: outside a proof; their items; the names' type.
7. **Policies**: outside a proof; their items.
8. **The counts**: rows for each kind of thing, and the sizes of
   simple blocks.

### Rules to carry into the circuits with care

- **An output made in a block is not spent in it.** The prototype's
  ledger refuses such a spend. The review could not find the
  constraint that makes its circuit refuse one: a later run of the
  same block appears able to spend an earlier run's output. This is
  unconfirmed. A node that replays the block refuses it either way;
  one that trusts the proof alone would not. Here an output's leaf
  has the height that it was made at, and the item that spends it
  holds that height to be less than the block's: so the rule is one
  comparison, written once.
- **Counts do not go below nothing.** The prototype's counts of what
  is left of a transaction are decremented with no check; the argument
  that this is safe was found to hold, and no test covers it. Here a
  count that is decremented is checked not to be zero.
- **The first and last row.** The row before the first is the last.
  Each table says what its first and last rows must be, by its
  program, and a test moves a row across that edge.

### Signatures and work

The prototype's check of an XMSS signature (67 WOTS chains of 15 rows,
the hashes of the leaf and the path) and its check of work (254 steps
an item, the text as a memory) are each driven by a program, with no
kinds, and are kept as designs: here each asks the compression table
for its hashes. **[decided]** (How an item of the work is made was
changed after: section 9.)

## 8. Capacity

A model, not a measurement: a block of 2 MB filled with transactions
of one profile, counted with the prototype's sizes (60 bytes an
output, 6 a spend, 450 KB kept for the proof; 110 rows an input, about
10 an output) and its recorded timings on twelve threads (90 ms a
signature, 10 s a join). The time of a run of 65,536 rows, 12 s, is an
estimate. **[measure]**

| profile | transactions | inputs | outputs | the prototype's shapes hold |
|---|---|---|---|---|
| 1 in, 2 out | 12,299 | 12,299 | 24,598 | all of it |
| the prototype's measured pool: 1.54 in, 2 out | 11,991 | 18,466 | 23,982 | all of it |
| 2 in, 2 out | 11,740 | 23,480 | 23,480 | all of it |
| 10 in, 1 out | 12,914 | 129,140 | 12,914 | a quarter |
| 200 in, 1 out | 1,229 | 245,800 | 1,229 | an eighth |
| 1 in, 200 out | 129 | 129 | 25,800 | all of it |

Blocks of ordinary payments are full by their bytes. Blocks heavy in
inputs meet the prototype's bound of 32,768 signatures long before
they are full; with leaves in any number, every profile is full by
its bytes.

What a full block takes to prove, with the prototype's leaf sizes:

| profile | signatures, made as transactions arrive | at the block | machines for 5 minutes at the block |
|---|---|---|---|
| 1 in, 2 out | 50 min | 10 min | 2 |
| measured pool | 1.3 h | 13 min | 3 |
| 2 in, 2 out | 1.6 h | 16 min | 4 |
| 10 in, 1 out | 8.8 h | 1.4 h | 17 |
| 200 in, 1 out | 16.8 h | 2.5 h | 31 |
| 1 in, 200 out | under a minute | 2 min | 1 |

- A full block of ordinary payments is more than one machine proves
  in a block's ten minutes. That is what a pool's prover is for; the
  reference prover makes smaller blocks.
- A full block of consolidations costs some thirteen times the
  proving of a full block of payments, in the same bytes.
- With 64 signatures a proof, joins are 36 of the 60 minutes of the
  first row. With 512 a proof, and rows half as wide (section 7), the
  same block comes to about 30 minutes. Hence the list of leaf sizes.

**The size of a block's proof** is 426 to 460 KB in the prototype, of
the 2 MB a block may be. The aim is less. Taking hiding out takes
some of it: three elements of each leaf opened in nineteen, and the
values that hid the rest. More than that is a trade to be measured
when the commitment is built: a lower rate asks fewer queries and
costs a prover a longer codeword; more grinding before the queries
asks fewer and costs it hashing; and the programs' own tree is some
75 KB of the prototype's proof. **[measure]**

Measured here (2026-12-04, `src/commit.rs`, at 124 bits, a polynomial
of `2^24` values, the prototype's main size; one thread, and nothing
yet made fast):

| | queries | the opening | of which leaves | paths | the polynomial that joins |
|---|---|---|---|---|---|
| rate 1/4, alone | 155 | 315 KB | 155 KB | 156 KB | |
| rate 1/4, with one a sixteenth its size joining | 155 | 385 KB | 156 KB | 154 KB | 71 KB |
| rate 1/8, with the same | 127 | 347 KB | 129 KB | 150 KB | 64 KB |

The opening is nearly all of a proof, and nearly all of the opening
is what the queries open: 155 of them, in four trees. Hiding was a
small part of it, so its going saves little: the leaves are sixteen
elements where they were nineteen. What would make it much smaller
is fewer queries, and at a level that is proven and not conjectured
a query is worth 0.68 of a bit at this rate. Halving the rate is a
tenth off the size for twice the prover's largest cost. Checking an
opening took 1.4 to 2 ms.

**Other ways of opening were looked at** (2026-12-04, from the
papers' summaries and not from a reading of each in full), and none
is put forward. The protocols that are known for fewer queries (STIR,
WHIR; Ligerito is of the same turn) commit, after each fold, to a
word at a lower rate than the last, and so ask fewer queries of the
later words. What that is worth goes by what is counted:

- With soundness counted as it is here, by what is proven as far as
  half the code's distance, a query is worth `1 - log2(1 + rate)`
  bits and so never a whole one, at any rate, in any protocol. No
  word is asked fewer than some 105 queries. The later words of
  those protocols are asked a third fewer than here, and are each
  half as long as the last where here each is a sixteenth: so the
  paths up their trees are longer. Reckoned for this size, the two
  come to about the same, and the prover has more to encode.
- Their large savings are from counting further out: to the Johnson
  bound, where a query is worth more the lower the rate, or beyond
  it by conjecture. Beyond it is now known to be false for fields
  like this one (Dao, Kominers, Thaler and Zheng, 2026). As far as
  it, what is proven lets a false proof by too often for a field of
  128 bits and words this long: it would want challenges from a
  field of 256, and a rate of a sixteenth or less before it halved
  a proof.

Other systems that count as this one does, over fields like this
one, publish proofs of the same order: hundreds of kilobytes. So the
size is to be had down by a tenth or two with parameters (the rate,
the work before the queries, leaving out of a leaf the entry that
was folded to), and not by another protocol. If a block's proof at
this size is a cost, the place to meet it is in what a node keeps: a
block's proof is wanted to check the block when it comes, and after
the next block the chain's proof is that block's.

**What is taken, and what a block's proof is reckoned at.**
**[decided]** A smaller proof is wanted only where it is free, or
nearly: so the rate stays a quarter, since a lower one doubles a
prover's memory and its largest cost for every proof of a small
block.

| | the opening above | |
|---|---|---|
| as first built | 385 KB | |
| an entry that a leaf was folded to is not sent in the next leaf | 378 KB | built; costs nothing |
| 24 bits worked for before the queries, where 20 | 367 KB | for the proof a block carries and no other, as the prototype has it; some seconds of hashing |
| what is left is sent at 512 values, where 256 | about 357 KB | not taken yet: see below |

Which rounds each tree covers was gone through for every way of
cutting them (a reckoning of the bytes, which gives the measured
sizes to within a hundredth). Four rounds a tree is as good as any;
the one gain is in sending what is left a round sooner. That is free
to whoever proves and whoever checks, but a verifier in a circuit
has the values that are sent to work out at every query, and twice
as many values may be twice that work: so it waits for step 10,
where that can be counted.

A block's proof is reckoned at **360 KB**, and that is accepted.

**As built, it is more.** A node's opening is 387 KB with 20 bits
worked for (section 5, step 11), and would be some 372 KB with 24:
the reckoning above is of programs a sixteenth the size of the rows,
and a node's are a quarter, so its programs' tree is two levels
higher and its leaves four entries where they were one. Whether
twelve kilobytes over is accepted too, or the programs are to be made
smaller, is **[open]**.

Not in the model: operations on names, which a block may have only so
many of, and inputs under policies, whose rows are not yet counted.

## 9. Proof of work

Memory-hard in the style of Ethash, from a seed text that every
validating node keeps, the hashes BLAKE3. The work's reads and its
mixing are the prototype's. How an item of the table is made is not:
the prototype hashed, a window of the text a step, and here an item
is made as Ethash makes one, from a cache of 16 MiB, with a window
of the text read at every step besides ("How an item is made, and
why", below). **[decided]**

A block's proof shows the work of the header before it: it makes the
128 items that the work reads, each of 512 steps, in tables whose
reads of the cache and of the text are checked as a memory is, on
the bus.

**No node checks a header without the text.** An item begins from a
window of it and reads one at every step, each picked by what the
item has come to: 65,664 reads of the text for one header's items,
and 64 more that the work makes itself. The cache does not stand in
for it, nor does the miner's table.

### The miner's table

Whoever checks a header makes the 128 items that its work reads, and
no others: 3.5 ms. A miner tries nonce after nonce and cannot, so it
makes every item once and keeps them: `2^24` items of 64 bytes, a
gigabyte, and twice as many each epoch. A try is then a few
compressions and 128 reads of the table.

| | measured |
|---|---|
| making the cache, once as a node starts | 0.25 s |
| making the table, 12 threads | 407,000 items a second: 41 s for `2^24` |
| a try with the table | 11 µs |
| a try with none, each item made | 3.5 ms |

The node's miner **makes the table before it mines**, and does not
mine without it meanwhile: the rest of the node runs as it does. It
tells of how far it has come every ten seconds.

The table is **kept in a file**, `pow.table` in the directory of
the data, or the file that `--pow-table` names. The file is a mark,
the number of steps, and the items in order: how many there are is
how long it is. So it is written at its end as the items are made,
and a table that was being made when the node stopped is gone on
with from the items that the file has, as is one of an epoch
before. Read back, a gigabyte takes half a second.

Nothing in the file says that its items are right, and none of the
chain's rules rest on it. When it is read, some items are made again
and held against it (64 anywhere, 64 among the last written, and the
last); a file that fails that is made again from the first item.
And a nonce that the table finds is checked as any header's work is,
with no table, before the block is given out: if it is not what the
table said, the table is told of as wrong and used no more, and the
miner goes on with each item made.

Not done: more than one thread searching (the prover has the others
while a proof is made); and a table that grows in the background
before its epoch comes, so that the miner does not stop for it at
the epoch's first block.

### How an item is made, and why

**What an item is.** From its number: the hash, under the number's
key, of the window of the text that the number picks, twice over,
which is sixteen words. Then 512 steps. Each reads an entry of the
cache, picked by the first word, and a window of the text, picked
by the tenth; and each word becomes the word after it, mixed with a
word of the entry as Ethash mixes (FNV), and with a word of the
window. The item is those sixteen words at the last, hashed under
two keys of the number. The cache is `2^18` entries of sixteen
words, 16 MiB, made once from the text's hash as Ethash makes its
own: each entry from the one before, and then three times over each
from the one before it and one that it picks.

**Why not as the prototype made it.** The prototype made an item by
254 hashes, a window each. Its sources give no reason of hardware
for that number: an item was 256 steps, as Ethash's is of 256
parents, and was made 254 so that 128 items fit a table of `2^15`
rows. And what they argue for the table is that a hash is three
compressions with it and some 32,500 without, "a gap no cheaper
arithmetic closes". The numbers are right, and a compression that
costs less costs less on both sides. But a hash with the table is
not three compressions: it is those and 64 reads of memory, and the
reads are what it costs. So the table is worth keeping only where
one read of a pair of items costs less than making the pair, which
was 508 compressions.

On a processor it does, by hundreds (measured then: 12 µs a try
with the table, 3.2 ms with none). On a chip made for hashing it is
about even. A compression costs such a chip some 7 to 75 pJ
(Bitcoin's best machines are at 13.5 J/TH, some 7 pJ for a
compression of SHA-256; a machine that is sold for BLAKE3 is at
225 pJ a hash, reckoned here at 30 to 75 pJ a compression). A read
of 128 bytes from DRAM costs some 3 nJ at the memory, at 3 pJ a
bit, and 12.5 nJ for the whole machine in the best that was sold
for Ethash (2.4 GH/s at 1,920 W, each hash 64 reads). So making a
pair was 3 to 38 nJ against 3 to 12.5 nJ for reading it. And it
would not have stayed even: in eight years the machines that hash
came from some 94 J/TH to 13.5, and what memory costs to read has
come down far less. A chip that made each item and kept no table
was the kind that gains, and chips that hash BLAKE3 are sold
already.

**What the cache does.** Making an item is now memory's work too:
512 reads of the cache, at places not known until the item is
being made. A chip does not read memory much better than another
does. Making a pair is 1,024 reads of 64 bytes, against one read of
128 from the table; and memory on a chip, where a cache of this
size would be, is reckoned at a tenth of DRAM's cost for a bit
(0.3 pJ against 3). So making a pair costs some fifty times the
energy of reading it, and perhaps as little as sixteen times, by a
rougher reckoning of what so small a memory costs to read.

These are rough figures from what is published, and no better is
claimed for them. Those who looked at Ethash's own cache in 2019
(16 MB at first, 256 reads an item) found it enough for then and
not for good, and would have had an item made of 512 reads: which
is what an item is here. What is not guarded against by this: the
cost of the hardware, as against its energy. Memory on a chip is
cheap for what it carries, and a chip that keeps no table may cost
no more for a hash a second than one that keeps it in DRAM. And the
cache is of one size for good, where Ethash's grew: memory on chips
gets cheaper, and the margin with it.

**Why 512 steps and 16 MiB.** They are what the proof has room for
at what the work cost to prove before. A program of a proof is to
be smaller than the rows that it joins (section 3.2): the cache's
program is `2^21` elements, and the steps of 128 items at 512 steps
are `2^22`. With 256 steps the steps are no larger than the cache,
and the cache would have to be 8 MiB.

| | as the prototype | 256 steps, 8 MiB | **512 steps, 16 MiB** |
|---|---|---|---|
| a header's work checked | 3.2 ms | 1.9 ms | 3.5 ms |
| the miner's table made | 90 s | 16 s | 41 s |
| a block of a reward proven | 6.4 s | 3.9 s | 6.4 s |
| a block and its node, the chain's proof | 22 to 23 s | not run | 22 to 25 s |
| the node's rows, of `2^19` | 246,741 | 264,279 | 268,405 |
| what a node keeps to check a header | the text | the text, 8 MiB | the text, 16 MiB |

A step's row is 256 words and 201 rules, where a compression's is
512 and 485: so 65,536 steps are proven for what 32,512
compressions were. An item's own three hashes are a table of 512
compressions. Measured on one machine, with nothing else running.

**The table in memory on a chip.** There is a third way to mine:
the whole table in memory on the chip that reads it. A gigabyte is
some hundreds of square millimetres as chips are made now, one
large chip; thirty-two are thirty times that, a wafer. The table
doubles each year to that size so that it is "more than a chip can
hold beside its logic", as the prototype's sources say. A wafer
made whole, with tens of gigabytes of memory on it, is made now for
other uses.

It was reckoned here at a tenth of the energy of the others, and
that is too little: a bit read across so much silicon is carried
tens of millimetres, which alone costs some picojoules by a first
reckoning, as much as a bit of DRAM. So at 32 GiB the three ways come to much the same
energy, within what these figures are good for, and a wafer costs
the most. It may be the hardware that this work comes to if what a
wafer costs comes down far: it is not counted on. At a gigabyte, in
the first year, one chip could hold the table, and would read it
for less than DRAM is read.

**Open: how large the table is at first.** For that reason a table
of 4 or 8 GiB from the first block is worth weighing. It costs a
miner memory, and minutes more to make the table: nothing of a
header's check or a proof changes, since an item is the same
whatever the table's size. **[open]**

Not done: the commitment to the cache's program and the text's is
made again with every block's proof, 0.7 s of it. Kept in memory it
would be made once, for some hundreds of megabytes.

Sources for the figures: Bitmain's specifications of the E9 (Ethash),
the AL1 (BLAKE3) and the S21 XP (SHA-256); Least Authority's audit
of ProgPoW (2019), for the 3 pJ and 0.3 pJ a bit, the design note of
Ethash on its cache, and the 512 reads; Cerebras's of its WSE-3.

## 10. Speed, memory and `unsafe`

The rule: `unsafe` is used only where a measurement shows the prover
needs it, each use is in one module with the reason beside it, and
nothing a node runs to check a proof needs any. The crate keeps
`#![deny(unsafe_code)]`, and each such module allows it by name.
**[decided]**

| use in the prototype | here | |
|---|---|---|
| Carry-less multiply for the field (x86-64 only, chosen when built) | Kept, for x86-64 and for arm64, chosen when the program runs. The portable product is what a product means, what the others are tested against, and what a verifier may use | **[decided]** |
| BLAKE3 eight at a time (AVX2), for building Merkle trees | Written safely first, on arrays the compiler can vectorise; `unsafe` only if that is measured to be much slower | **[measure]** |
| Elements read as bytes for hashing | Safe: hashed from the `u128` | **[decided]** |
| A lifetime cast for threads that stand | Not carried over: scoped threads were measured at a second a block slower, within noise | **[decided]** |
| A counting allocator with a pool | Not carried over. It makes up for 27 to 34 GB asked of the allocator to prove one block, most of it a new vector for each round of folding. Here folding is in place and buffers are kept | **[decided]** |

Accessible does not mean slow. The reference prover is what the
network runs on until there are pools, and it is held to the
requirement of section 6: a simple block in under a minute on an
ordinary processor. Where a plainer construction would break that,
the faster one is used and is explained.

A verifier that uses the portable product is slower than one that
does not by a large factor in its multiplications, but a verifier's
multiplications are few: checking a proof took the prototype 3 to 4
ms. **[measure]**: that this stays far below a second.

Where a prover's time goes, by the review's count of the prototype
(it records only totals): encoding, about `8 * 10^8` products a
commitment; the opening's sumchecks, about a third of that; and about
`2 * 10^7` compressions for the first tree. Its grand products and
two of its sumchecks run on one thread. **[measure]**: the phases are
timed from the first version here, so that each choice above has a
number.

Memory: one node at the main network's level takes 3.8 GB as it
stands, nearly all of it the commitment's (section 5, step 11). The
prototype's peak is 4.4 GB for a block of a reward alone and 8.2 GB
with signatures. The aims here are that a codeword is
allocated once and folded where it lies, that the operands of
constraints are worked out as they are needed and not kept, and that
the reference prover's peak is known and bounded for each leaf size.
**[measure]**

The prototype records a crash it never explained, an illegal
instruction when built with link-time optimisation. With as much
`unsafe` as it has, that may be undefined behaviour. It is one more
reason for the rule above.

## 11. What changes from the prototype

| | prototype | here |
|---|---|---|
| Hiding | pads, blinding polynomials, a masked verifier: some 1,300 lines and three more soundness rounds | none |
| Level | 124 | 124 to 127, on measurement |
| Setup | proves about 194 proofs; 42 minutes | compiles; nothing proven |
| Shapes | 81, a block padded to powers of two | none: any number of leaves |
| A block's bound | 64 runs, 32,768 signatures | bytes only |
| Transactions | one wide table of 74 kinds | fixed tables and a small control table |
| Leaf sizes | fixed by the network | a short list |
| `unsafe` | field, hashing, bytes, threads, allocator | field; hashing if measured |
| arm64 | portable product only | carry-less multiply |
| Transcript | lengths not framed; three tags unlisted | framed; every tag listed |
| Own constructions | the two-part opening, ring switching by powers | published, or independently checked |

## 12. Open questions

Settled since the first draft: what a late node needs (every header,
section 6), and where the level begins (124, section 4).

1. **The opening of several polynomials, and ring switching** (3.2):
   a way is put forward for each. To be agreed, and the short
   arguments named there checked by a second reader: among them that
   a polynomial may join where no word is committed to.
2. **The level** (4): built at 124; whether more is cheap is to be
   measured.
3. **The signed set** (6): its height, how a join lifts, what a
   lookup costs.
4. **Leaf sizes and the wrap** (6): which sizes, and wrap against
   join variants.
5. **Policies** (7): proposed, as items of the logic's thread.
6. **The state's trees and this repository's store**: the outputs'
   tree (41 levels) and the names' tree (128) are the prototype's.
   Whether `trie.rs` here is to hold them, and what a proof needs of
   it (paths for every spend of a block), is not yet looked at.
7. **How work is addressed on the bus** (7): proposed, by what the
   work is and not by where.
8. **What proving is kept when the chain has a new last block** (6).
9. **Bytes of a block's proof** (8): reckoned at 360 KB; a node's
   opening as built is 387 KB, or some 372 KB with 24 bits worked
   for. Whether that is accepted.
10. **Whether the multiply instruction is required of a processor**
    (5, step 11): a ninth of a prover's time, against a node that
    runs on any x86-64.
11. **A block that spends nothing, proven whole** (7, part 4):
    settled in the leaf of section 12a. The root holds the logic to
    the empty set by a mark, and the signatures' tables are there
    with no row in use: one shape.
12. **How large the miner's table is at first** (9): a gigabyte, as
    the prototype has it, goes on one chip; 4 or 8 GiB would not.
    How an item is made is settled there: from a cache, as Ethash
    makes one, with the text read at every step.

## 12a. A node before the proofs are whole

**[decided]**: a node that can be run is built beside the proof
system, and grows into it, in three stages. The first holds every
block to the rules as they are outside a proof, and asks no proof of
it. The second has each block carry its proof, proven whole, which a
node checks. The third is the design of this document: the last
header and one proof. Payments only, until the names and the policies
are built.

Built for the first stage, each a module with no clock, socket or
file in it:

- [`target`](../src/target.rs): targets of 256 bits, the result read
  as a number whose first byte is the least (all of it: the prototype
  left out the last byte, for its field's sake); the rule
  `aserti3-2d`, held in a test to values reckoned apart from it; and
  the work that a target stands for, `2^256 / (target + 1)`.
- [`body`](../src/body.rs): a block's transactions as bytes, read
  strictly, two million at the most. An input of a key of four
  levels is 2,373 bytes, and an output 60.
- [`chain`](../src/chain.rs): the headers that are taken, the blocks
  that are applied, the outputs after the last. A header is held to
  its height, its time (after the middle one of eleven, no more than
  two hours ahead), its target by the mix that it claims, and then
  its work. A body is its header's by being applied and coming to
  what the header says it spends and makes, and to the state after:
  no header is over the signatures, so one that does not is
  forgotten and the header is none the worse. The chain of the most
  work whose blocks all hold is kept to, and a branch that fails
  part of the way is put back. What a block is given by its height
  is the prototype's: 1,500 coins, then 500, then 7, 735,840,000 in
  all. A block can be built and its nonce searched for with no
  table, each try a header's work from the text.

The chain is kept in the store's tables, a header under its height
and id and a block's transactions under the id, and read from them
when a node starts: the headers with no work done again, each block
applied again. What the store has and is no header, or is another
network's, is passed over, and transactions that do not hold are
told of, to be taken out.

The chain's messages ([`message`](../src/message.rs)) are five, over
the one socket, each heard only from a peer that echoes a cookie:
TIP, the last header of a node's chain; GET_HEADERS and HEADERS, the
headers of that chain from a height, sixty-four to a request and
four to a datagram; GET_PARTS and PART, a block's transactions in
parts of 1,024 bytes, sixteen to a request, each part saying the
hash and the length of the whole.

What a node does about them ([`sync`](../src/sync.rs)) reads no
clock and no socket, as the peers do not. A node that is told of a
header that goes on from none it knows asks for the headers of that
chain from its own height, and from further back (by 4, 16, 64) if
the first does not go on from one of its own. What it wants of
blocks follows from the headers that it knows: those on the way to
the header of the most work. A few are asked for at once, each of
one peer; what does not come is asked for again; and a block that
fails some times, or that nobody sends, is spurned, with what is
after it. In a test, nodes joined by a wire that loses one message
in three still come to one chain.

The node's threads have all of this ([`server`](../src/server.rs)).
A thread that listens hands a message of the chain to the sync, if
it is from a peer that echoes a cookie, and does what comes of it.
What is to be kept goes to the thread that writes, in order and
without fail, and is written at once, beside the peers' queue, which
may lose what it holds. The tick asks again for what has not come.
One thread mines, unless the node is told not to: it makes a block
that pays what a block is given, searches for a nonce without
holding the chain, and takes what it finds as any other block is
taken. A node starts with the chain that its store has.

A network is told by three options, as there is none yet but those
made to try the node out: when it began (`--began`), how many zero
bits its first target has (`--work-zeros`), and what mined blocks
pay (`--mine-to`).

Run as two processes on one machine, one mining and one not: 139
blocks in half a minute at six zero bits, each taken by the other
node within some milliseconds of being found; both stopped, each
started again at that height from its store, and they went on
together.

A block is spurned for ten minutes and no longer: what is sent may
be lost, and the peers that were asked may be the ones at fault. One
that is sent and does not hold three times is spurned, as is one
that eight peers in turn do not send.

Still to come for the first stage: a pool, transactions between
nodes, and a way to make and sign one.

### The second stage: a block with its proof

Built, outside the node ([`proven`](../src/proven.rs)): a block's
proof whole, and what holds it to the block. The tables of the
payments and of the work of the header before are in one proof, with
one table that hashes for all. Whoever checks it has the block and
the outputs before it: it applies the block as it is outside a
proof, and so has the registers that the logic is to begin from and
end with, what is kept of the tree before and after, and the id of
the header before; the proof is to state the hashes of those. The
proof is of nothing of the block's own header but its height, and is
made beside the search for a nonce.

The first header of a network now holds the mix that its work comes
to, with the nonce that is nothing, so that the block after it shows
its work as any other's.

Measured at the level of the chain (124 bits, codewords four times
their messages), on the twelve threads that the other times here are
of, with the work as the chain has it:

| block | proven in | the opening | checked in |
|---|---|---|---|
| a reward alone | 6.6 s | 342 KB | 54 ms |
| two inputs, two outputs | 12.5 s | 364 KB | 59 ms |

and 3.1 GB at the most. The second is twice the first because the
table that hashes is twice the size: a header's work leaves 251 of
its 32,768 rows, which a reward with one output fits within, and
little else does. So the size of a block's proof goes by steps: the
next is at some forty-five inputs.

A proof with other work than the chain's cannot be made: the text is
then more than the tables.

In the node: a block is sent and kept as its body with its proof
after it, and a proof is bytes to the chain, which asks whoever
makes and checks them (`chain::Proofs`) and takes no block whose
proof that does not find to be one. A proof is checked once: not
again when a branch is put back, nor when the chain is read from the
store, where it is only seen that each block has one. The miner's
thread has the proof made by a thread of its own beside the search
for a nonce, and a nonce that is found first waits for it; one proof
is made at a time, and one that the chain has moved on from is
waited for and thrown away, as there is no stopping it yet. A node
can be told that blocks have no proofs (`--no-proofs`), for trying
it out.

Run as two processes, one mining and one not, with the work as the
chain has it and six zero bits: a block every 6.8 s, which is the
time to prove one; each proof 394 KiB as it is sent, of which the
opening is 342; and each block taken by the other node, its proof
checked, some 75 ms after it was found. Both stopped at twelve
blocks, started again from their stores, and went on.

Payments: a node has a pool ([`pool`](../src/pool.rs)) of the
transactions that are in no block yet. One is taken if it would hold
in the next block, spends something, and spends nothing that another
of the pool spends; when the chain has another last block the pool
is gone through again. A transaction is given to a node by being put
in a directory of the node's, which a thread of its own looks in
every second. The miner fills its blocks from the pool, thirty-two
inputs at the most by its own choice, and pays out with what a block
is given what the transactions leave. A tool (`tabpay`, with the
other tools) makes the hash of a key from a seed, for a node to mine
to, and makes and signs a transaction from what it is told: it
keeps nothing and knows no chain.

Run as before, with the miner paying a key of the tool's: the first
block's reward spent to two outputs, mined in the fourth block,
whose proof took 12.7 s and is 430 KiB; then its change and another
reward spent together, two inputs, 13.8 s and 435 KiB; a third
transaction, which spent the first reward again, refused. Each block
taken by the other node with its proof checked.

Transactions go between nodes. A sixth message of the chain, HAVE,
tells of transactions by their ids, thirty-two to a datagram; one
that a node has not is asked for as a block is, in parts, as the
body of a block that has it alone. A node tells its peers of each
transaction that it takes into its pool, but the peer that it had it
from, and tells each peer of the first of its pool now and then with
its last header, so that a peer that came late has them. What was
asked for once is not asked for again, whatever came of it. Run as
before, with the transaction given to the node that does not mine:
it was told of to the miner, asked for, taken, and mined in the next
block but one, whose proof the first node then checked.

The first two stages are then whole, for payments: a node that mines
blocks of real payments, each with a proof at the level of the
chain, which other nodes check before they take it. What they are
not yet is the third: a node still applies every block itself.

### The third stage: one proof of the chain

**[decided]**, as it is being built. It is step 13, made of what
there is.

**How far a chain has come** ([`reach`](../src/reach.rs)) is its
height, the root of its outputs and the next position, and the id of
the header before its last block's. A header states the hash of it
with its block in, which a node holds every header to.

**The root** is one row in a block's proof
([`items`](../src/items.rs)), and all that the proof states is its:
the hashes of how far the chain had come before the block, and after.
It does in the circuit what `held` did outside it, and more. It sends
the logic's first registers, as a block of the next height begins,
with what such a block is given, and receives the last, with nothing
in hand and as much made as was spent and given; it sends what is
kept of the tree at first and receives it at last, with the same
things done as the logic asked; it asks the signatures' table for
its set, or holds the logic to the set with nothing in it, by a mark
that the prover gives, so that a block with no signature has the
same tables as one with some (question 11 of section 12, answered);
and it opens the header before the block's, to find that it goes on
from the header that the chain held, states the hash that this proof
begins from, and was worked among the pairs of its height. What a
block is given and which pairs a height has are each a choice among
ranges of heights, with how far the height is from each end of its
range. A row within 512 words, 157 constraints, eleven hashes.

**A leaf** ([`leaf`](../src/leaf.rs)) is a block's proof with that
root: thirteen tables, of one of a few sizes, each size a program of
its own. As built there are two: for a block that spends nothing,
and for one of up to fifteen inputs.

**The step is to be a node that checks a leaf and a node**: the
block's proof, and the chain's proof as it was. A block's proof
begins from what the proof before it ends with, which is what a join
finds of two nodes; and a wrap of a leaf, measured, takes less than
half of a node, so a node has room to check the chain's proof beside
it. The first block's is a wrap alone, and every node is of the one
shape, so what a step checks may be either.

Measured at the level of the chain, while another prover had half of
the machine (so the times are perhaps twice what they will be):

| | the leaf | its wrap, of a node's 524,288 and 65,536 rows | the wrap |
|---|---|---|---|
| a reward alone | 11.4 s, 344 KB | 246,741 and 17,826 | 24.2 s, 392 KB, checked in 10 ms |
| two inputs | 21.3 s, 369 KB | 266,601 and 19,565 | 25.5 s, 390 KB, checked in 20 ms |

and 4.4 GB at the most.

**The step** is built ([`node`](../src/node.rs)): a node that is
given a node, by its name and the three hashes that it states, and a
leaf's proof. It finds the node's name to be in the set, its proof
to verify against that name and to state the three, the leaf's proof
to verify against the program that is the step's own to know, and
the node to end where the leaf begins: and states the set, the
node's beginning and the leaf's end. A step goes by the size of its
leaf, as a wrap does, so there are two programs for each size.

**A chain's proof** ([`chained`](../src/chained.rs)) is then the
first block's leaf, wrapped, and a step for each block after: made
from the outputs before the block, the header before, the block's
transactions and the proof as it was, and of nothing that waits for
the block's own nonce. Whoever has a header and the proof with its
block in finds the proof to be of a program of the set, and to state
the set, where every chain begins, and what the header states.

A chain of three blocks, the third with two inputs, at the level of
the chain, again with half of the machine taken:

| block | its proof | the node that takes it in | in all | checked in |
|---|---|---|---|---|
| 1, a reward: wrapped | 10.3 s | 25.6 s | 36.3 s | 10 ms |
| 2, a reward: a step | 10.7 s | 26.3 s | 38.0 s | 10 ms |
| 3, two inputs: a step | 20.8 s | 23.8 s | 46.0 s | 19 ms |

The proof is some 390 KB whatever the height, and 4.9 GB is the most
that making one took. The names of the four programs are made from
their shapes when a prover is made: ten seconds, which the setup
saves a node after its first start (below).

**In the node**, a block's proof is now the chain's, with the block
in. Whoever makes and checks proofs for a chain is given the proof
that the block before has, to make the next from, and the block's
own header, to check a proof against what it states. The miner's
thread makes it beside its search, as before. A node still applies
each block as well, and holds its header to state how far the chain
has come with it: so what the proof says and what the node finds are
held to one hash. The names of the programs are made when a proof is
first made or checked, and not when the node starts.

Run as two processes, again with another prover on the machine: a
block every 37 to 40 s, each with a proof of the whole chain to it,
406 to 416 KiB as it is sent whatever the height; each taken by the
other node, the proof checked, 20 to 100 ms after it was found (the
first after 14 s, which is the names being made); a payment given to
the node that does not mine, told of, and mined two blocks on; and
the store read again at the sixth block.

**Beginning from the proof.** A node that is far behind the chain
does not apply every block. It takes every header, as every node
does, and checks each one's work and target and time. Then it takes
one block, some way under the best header, whose proof is the
chain's with that block in, and the outputs as they were after it.
The proof is checked against what the header states, and the
outputs are held to the same statement: their root, the next
position, the height, the header before. From there it asks for the
blocks after, and applies them as any node does.

Three numbers set this, as the prototype has them:

| setting | default | what it is |
|---|---|---|
| `--sync-point` | 144 | how many blocks under the best header the block is that a node begins from; 0: it never does |
| `--sync-behind` | 1,008 | how many blocks behind a node is to be, to begin so though it could apply the blocks; 0: only when it is cut off (below) |
| `--max-undo-blocks` | 1,008 | how many blocks can be taken back: what each did is kept for so many, and the outputs after each of those are given |

The sync point is to be under the blocks that can be undone, and
the blocks behind twice the sync point or more, so that a node that
has just begun is not at once so far behind as to begin again.

**Why under the best header, and not at it.** A node cannot take
back the block that it began from, nor any before. A day under the
best header, that is a block that is not taken back; at the best
header it would be one that an ordinary change of branch takes
back. The node applies the last day's blocks itself, and so has
them, and what undoes them. And the outputs after a block that is a
day old do not change while a node is taking them: any peer that
has that block in its chain, and can still go back to it, gives the
same.

**What a node gives.** The outputs after any block of its chain
from the lowest that it can go back to: they are the outputs as
they are, with each block after that one taken back. They are
written each after another in the order of their positions (72
bytes each, after the next position and their count), and are asked
for and sent in parts as a block is, by the hash of the block's id
in a domain of its own. Those that were asked for of late are kept
as they were (of four blocks), so that one who is part way through
has all of them though the chain goes on.

**The peer is not trusted.** Outputs that are not that chain's are
not begun from, and the node asks another peer. After eight times
that came to nothing it leaves it for ten minutes, and applies
blocks meanwhile, as it would have.

**The base, and being cut off.** The lowest block that a node can
go back to is its base: the block that it began from, or the last
that it still keeps the undoing of. A chain of more work that
parted from its own before the base cannot be gone over to by
taking blocks back. The node is cut off from it, and goes over by
beginning again: from a block of that chain, the sync point under
its best header or just above where they parted, whichever is
higher. This is the one case in which it begins from a proof with
`--sync-behind 0`.

**When the headers are still coming.** A node asks for the block to
begin from when it has the headers, and not before: while headers
that it did not know have just come, it waits. A peer that only
says that it has more, and sends none or sends what is known, keeps
nothing waiting. A node with a chain that finds itself far behind
has by then asked for the first few blocks after its own, and
applies those before it begins further on.

The block that a node began from, and the outputs after it, are
kept in the store; a node that starts again reads them, and applies
the blocks that it has after.

Run as two processes, with a sync point of 2, 4 blocks behind and 3
blocks to undo, so that it is seen in minutes. A node started with
nothing when the chain was at its seventh block began from the
fifth, applied the sixth and seventh, and was at the best header
0.3 s after it started (it was given the setup). Stopped for ten
blocks and started again, at the nineteenth block with the chain at
the twenty-ninth, it applied the four blocks that it had asked for
first, began again from the twenty-seventh, and applied the two
after. Started once more, it read that from its store: 29 headers
and 22 blocks kept, begun from the proof of block 27. A payment
given to it between was passed on and mined.

What this leaves open:

- The outputs come in at most 65,536 parts of 1,024 bytes: so
  about 930,000 outputs, as they are written now. More than that
  wants them sent another way (by parts of the tree, each held to
  the root).
- A node does not say how far back it can go: one that is asked for
  outputs that it has not answers nothing, and the node that asked
  finds that out by waiting, and asks another.
- The prototype also begins this way when the blocks cannot be had
  from anyone. Here a node whose peers have none of the blocks that
  it wants, and which is not far behind, asks in vain.
- What undoes a block is kept in memory, and made again from the
  store when a node starts: which applies every block that the
  store has after the one that the node began from.
- Every header is still taken and checked, from the first.

### The setup

A setup is the names of the chain's programs and nothing more: for
each size of leaf, the root of its programs and the names of its
wrap and its step. That is three hashes a size, 260 bytes in all
with two sizes. Nothing is proven to make it (section 5); what takes
the ten seconds is compiling the four programs of the nodes and
committing to them, about four parts in ten the first and six the
second.

A node makes the names once and keeps them in a file beside its
store, `setup`. They are right only for the circuits and the code
that they were made from, so they are **kept under the hash of the
program itself, as it is run**, with what the work goes by. Names
that another build kept are not used by this one, whatever it was
that changed, and are made again and written over. This is coarser
than keeping each program by its own shape, as section 5 has it:
any new build makes all four again. But that is ten seconds once,
and it cannot be wrong, where a hash of the shapes alone says
nothing of the code that compiles them.

A file that is not whole (it ends with the hash of what it holds),
or cannot be read, is passed over, and one that cannot be written
is no error: the names are then made each time. The file is written
beside itself and put in its place. And a prover checks its names
whenever it proves: the name of the program is made with each
proof, from the program, and a prover whose name for it is another
makes no proof.

The names are made, or read, beside the node as it starts, and not
when the first proof is wanted: so a node without the file waits
only if a block comes in its first ten seconds.

Run as three processes. A node with no file told of the setup made
11 to 16 s after it started (with another prover on the machine),
and kept it. Started again, it read the file 80 ms after it was
ready, and took the next block 60 ms after it was mined. A node
with nothing but the file, started when the chain was at its fifth
block, had begun from the proof 0.2 s after it started: against
15.6 s before.

Still as it was: the commitment to a node's program is made again
with every proof, a second or two of the twenty-five or so that a
node takes. To keep the committed programs would save that, at some
hundreds of megabytes each.

## 13. The order to build in

Each step is a module with tests of its own, and nothing depends on a
step after it. Tests run at small sizes and with few queries so that
the whole suite, and the checks made of every change, stay quick. A
test that is slow (anything at a network's real parameters, for one)
is marked `#[ignore]`, and each such test has a task of its own among
the checks, apart from the quick ones: as the prototype does.

1. **The field**: the portable product, the inverse, and the
   carry-less products for x86-64 and arm64, each tested against the
   portable one.
2. **Multilinear polynomials**: values on the cube, `eq`, folding a
   variable, the value at a point.
3. **The transcript**: domains, framing, challenges, grinding.
4. **The code**: the additive transform, encoding, folding a
   codeword; that a fold of a codeword is the codeword of the
   polynomial with a variable set.
5. **Merkle trees**: building, paths, batched openings.
6. **Sumcheck**, and the grand product on it.
7. **The commitment**: commit, open, verify; then sums of several
   polynomials, once question 1 is answered.
8. **Circuits**: words, constraints, multiplications, the bus; the
   BLAKE3 compression as a row.
9. **The argument**: one table, then several; ring switching, once
   question 1 is answered.
10. **The verifier over any arithmetic; the machine and the hash
    table; shapes; compiling from a shape.** The test that a shape
    and a proof give one program.
11. **A proof of a proof**: the wrap, the join, the set of programs;
    and the prover's memory (bits kept as bits through the first
    rounds), without which no node is proven.
12. **The circuits of a block**: signatures; work; the walks of the
    state and the names; the control table; policies.
13. **The root, the step and the beginning.**
14. **The setup**, kept by the hash of what it is made from (done:
    section 12a, "The setup").
15. **The reference prover**: a block's proof from a job, in parts
    that are timed.

Steps 1 to 6 depend on none of the open questions and can begin now.
