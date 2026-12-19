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
| Policies and channels | Supported in consensus, and taken, relayed and mined by the node as any transaction. The wallet has no commands to make or spend them: that is for another wallet | **[decided]**: no wallet commands will be built |
| Work | Ethash's, with items made from a cache of 16 MiB and the text read at every step: no header is checked without the text | **[decided]** |
| Zero knowledge | None, anywhere | **[decided]** |
| Field | One field, GF(2^128); witnesses are bits. No tower of subfields | **[decided]** |
| Hash | BLAKE3 everywhere: Merkle trees, transcript, state, signatures | **[decided]** |
| Signatures | XMSS over BLAKE3, height 4, leaves used as the prototype uses them | **[decided]** |
| Security | Proven, not conjectured; level 124 at the least and 127 at the most, as section 4 defines it | **[decided]** in kind, **[measure]** which |
| A block's limit | Its size in bytes. No limit on what its proof covers | **[decided]** |
| A block's proof | Typed leaves in any number, joined by one join. As built: leaves of every type together, each a run of the block's items, taken in by the chain's step one after another (12a) | **[decided]**, and **[built]** otherwise |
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

**As built**, a large block is not yet proven so. It is cut into
runs of its items, and each run is a leaf with the tables of every
type in it, as a simple block's one proof has them ("A block in
parts", section 12a). That gives a block of any size, and a
transaction of any size, with two rows and no new program of the
recursion. What it does not give is what the types are for: a
signature's proof that is made before its block is known and kept
when the chain has a new last block, and leaves that fit an unusual
mix. Nothing built rules the types out: a part already finds each
signature by a way up a set, to a root that it is given.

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
   join variants. Five sizes are built, three of them parts (12a);
   none is measured against another.
5. **Policies** (7): the rules are built, outside a proof (12a,
   "Policies"); their rows are proposed there.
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
  strictly, each count of a transaction's inputs, outputs and so on in
  four bytes (it was two, which said too few of a transaction of more
  than 65,535); how many bytes they may be is for whoever has them to
  say (below, "What bounds a block"). An input of a key of four
  levels is 2,373 bytes, and an output 60. (A block's body is other
  now, as section 2 has it: "A block is what it spends, makes and
  names", below. Transactions are still sent whole so, from pool to
  pool.)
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
hash and the length of the whole. (How parts are asked for is other
now: "How a block is fetched", below.)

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
pay (`--mine-to`). (None of them is an option now: a network is built
into the node, "The network is built in", below, and a node mines to
its wallet, "The wallet".)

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

Built, outside the node (and since taken out of it: the third stage's
proofs took its place, and [`proven`](../src/proven.rs) now has only
how a proof is written as bytes): a block's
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
keeps nothing and knows no chain. (That was the way before the node
had a wallet. The directory and the tool are both gone since: a
transaction is the wallet's to make, at the node's prompt, as below
under "The prompt" and "The wallet".)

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
height, the root of its outputs and the next position, the root of
its names (since "Names", below), and the id of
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
range. A row of 520 words, 218 constraints, nineteen hashes
(sixty-one of the constraints and eight of the hashes are for a
block in parts and for the names, below; eight of the words are the
hash of the covered outputs, which the registers have for the
policies).

**A leaf** ([`leaf`](../src/leaf.rs)) is a block's proof with that
root: fifteen tables, of one of a few sizes, each size a program of
its own. As built there are two: for a block that spends nothing,
and for one of up to fifteen inputs. A block that is more than those
hold is several leaves ("A block in parts", below).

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
that making one took. The names of the programs (four then, seven
with the parts' steps) are made from their shapes when a prover is
made: ten seconds then and thirteen now, which the setup saves a
node after its first start (below).

**A block in parts.** A block that no leaf holds is cut into
**runs** of its items, in their order, and each run is a leaf. The
chain's proof takes the leaves in one after another, a step for
each, as it takes blocks in.

- **How far a block has come** ([`reach`](../src/reach.rs)) is what
  one run leaves for the next: the logic's registers, what is kept
  of the tree of outputs, and the id of the header before the
  block's. Its hash is in a domain of its own, so it is the hash of
  no reach.
- **The first run's leaf is rooted**, as a whole block's is: the
  same tables, the same program. By a mark that the prover gives,
  the root does not end the block. The rules of a block's end are
  then not held (no transaction in hand, as much made as spent and
  given, the tree done to as the logic asked), and the leaf states
  how far the block has come, in the stead of how far the chain
  has.
- **Each run after is a part**: eighteen tables, with no root and
  none of the work's, the tables of the operations on names
  ("Names", below) and of the inputs under policies ("Policies"),
  and one row of its own
  ([`items`](../src/items.rs), 143 constraints, eighteen hashes).
  The row is given how far the block had come, states the hash of
  that, and sends the registers and what is kept as the first of the
  two threads. It receives the last of each. By the same mark it
  ends the block, under the rules that the root would have held it
  to, and states how far the chain has come with it; or does not,
  and states how far the block has come.
- **So the kinds of hash are what holds a block together.** A leaf
  begins from one kind and ends with one: a reach or a block part
  way. A chain's proof that begins where every chain begins and
  ends with what a header states is then, between any two reaches,
  one rooted leaf that ends the block, or a rooted leaf, parts, and
  a part that ends it: each beginning where the one before ended.
  Part way through a block it states what no header does, and is
  no block's proof.
- **A run ends anywhere**: between two transactions or within one.
  What is in hand of a transaction (its id, what its parts have come
  to, how many inputs and outputs are still to come) is in the
  registers, which go from part to part. So a transaction has any
  number of inputs and outputs, as a block has any number of
  transactions: the limit of either is the block's bytes.
- **Each leaf has its own set of what is signed**, of the inputs of
  its own run. The set is no part of how far a block has come: a
  part's row gives the logic the root of its own set, as the root
  does.

Where the runs end is told before any is proven: each item is
gathered by itself and what it takes of each table counted (a
signature is 1,072 rows of chains and some 570 compressions, an
output 41 rows of changes and some 90), and each leaf takes as many
items as it has room for. A block that a rooted size holds is one
leaf, as before. Otherwise the first leaf is of the rooted size that
takes the most, and each after is of the size of part that takes
the most of what is left.

| size | rooted | inputs | outputs | compressions |
|---|---|---|---|---|
| 0 | yes | none | 4 | 1,024 |
| 1 | yes | 15 | 32 | 65,536 |
| 2 | a part | none | 8 | 8,192 |
| 3 | a part | none | 512 | 65,536 |
| 4 | a part | 15 | 32 | 65,536 |

A rooted size has a wrap and a step, and a size of part a step
alone, since no chain begins with a part: seven programs in the
set, which has room for thirty-two. (The small part came with the
names: it is what a few items more than a leaf holds are proven in,
in two seconds where the larger takes twelve.)

Measured at the level of the chain, on the twelve threads, with
nothing else on the machine. A fourth block after the three above,
of one transaction with forty outputs: the first leaf has its head
and thirty-two of them, and a part the other eight.

| | its proof | the step that takes it in |
|---|---|---|
| the first leaf, of size 1 | 16.1 s | 15.4 s |
| the part, of the size for 512 outputs | 12.1 s | 14.8 s |

59.6 s in all, against 22.8 to 32.0 s for the three blocks before
it, which are one leaf each; the proof 419 KB as it is sent, as
theirs are, and checked in 9 ms. A part costs what its size costs,
whatever is in it: some 27 s for each fifteen inputs more, or each
512 outputs. (With the small part, which those eight outputs fit,
the same block is 49.2 s: the part's proof 1.8 s.)

Run as two processes, one mining. A payment of one input and forty
outputs, given to the node that does not mine, was mined in the
fourth block: proven in 65.6 s, where the blocks about it took 24
to 25 s, 409 KiB as it is sent, and taken by the other node with its
proof checked. And a payment that spent sixteen rewards at once, in
the twentieth: fifteen of its inputs in the first leaf and the
sixteenth in a part, with its output and the transaction that takes
what the block is given; 68.3 s, 406 KiB. The node that mined held
5.7 GB at the most, with its table of the work.

**How much a miner puts in a block.** What a block may be is its
bytes, and a block that is full would be of very many leaves: at
half a minute each, an hour of proving and more. So a miner limits
what it takes of its pool, by its own choice and by no rule of what
a block may be: to as many transactions as leave the block's proof
of no more leaves than the node is told (`--max-block-leaves`, 4
unless told otherwise). It asks whoever proves, who counts what
each transaction of the pool takes of each table and tells where
the runs would end, with the transaction that pays the miner after
them: the same reckoning that the proof is then made by, so that
what is counted is what is proven. Four leaves are some two
minutes on this machine, and sixty inputs, or fifteen and some
1,500 outputs; one is a block as it was before there were parts.
A transaction that is more than that by itself is taken all the
same, as the first of a block and with nothing after it but the
miner's own, and is not left for ever.

This is the limit of this miner, and of no other. The pool is for
every block that the chain takes: a body of 2,000,000 bytes at the
most, one commit of a name and five reveals, and no limit on inputs.
A miner that proves on other hardware makes far larger blocks, of many
more inputs, so a transaction of 61 inputs, or 500, is had in a block
by what it pays for its weight as any other is, and a full pool counts
it so. Only what no block that the chain takes has beside others counts
as paying nothing unless it is the first: one of more than half of a
body's bytes (no transaction that a node passes on is so) or of more
than two reveals. Of the transactions that commit to a name, a block
has one: so of those that a block has beside others, the first by
what they pay counts for that, and after it the next five (an hour of
blocks) that are small, of no more bytes in a body than the reserve's
share of the largest; the rest count as nothing. (Only small ones, so
that a little commit that pays more, sent each block, keeps out no
more than a few small ones.) The prototype has the same
setting by another count (`--max-block-signatures`, 256): here it
is leaves, since a leaf is what the time goes by, whatever is in
it.

Run with one leaf to a block, and sixteen payments of one input
given to the miner at once: the next block had fifteen of them,
which with the miner's own is what one leaf holds (sixteen heads),
proven in 31.3 s; and the block after had the sixteenth.

What this leaves open:

- **The leaves are proven one after another**, and each waits for
  the step before it. On more machines the leaves could be proven
  side by side, since every value between them is known first, and
  wrapped and joined as a tree: the parts state where they begin
  and end as a join wants. The set has no wrap of a part and no
  join in it yet.
- **Nothing is kept when the chain has a new last block**: every
  leaf of a block is of that block. The typed leaves of section 6
  are what would keep the signatures.
- **A nonce that is found waits for all of it.** That a miner is to
  hash for a small block first, and go over to a fuller one when
  its proof is whole (section 6), is not built: until it is, a
  miner that takes many transactions is late with its block, by as
  much as `--max-block-leaves` allows.
- **Which sizes** is not measured. A part of few outputs costs as
  much as one of 512.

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
| `--sync-behind` | 288 | how many blocks behind a node is to be, to begin so though it could apply the blocks; 0: only when it is cut off (below) |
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

**The outputs come in pieces.** They are not sent whole, and are
never whole in the memory of the node that gives them or of the one
that takes them. The outputs' tree is cut where it is ten levels
high: a *piece* is the outputs of 1,024 positions that lie
together, and has a root, the hash of its part of the tree.

1. The node asks for the **roots**: the next position, and the root
   of each piece up to it (32 bytes a piece). From those alone it
   makes the root of the whole tree, and holds that and the next
   position to what the block's header states. So the roots are
   known to be that chain's before a single output has come.
2. It asks for the **pieces**, eight at a time. A piece is its
   outputs, each with where it is in the piece (66 bytes an output,
   67 KiB at the most). The node hashes the piece's part of the tree
   from them and holds it to the piece's root. A piece whose
   outputs are all spent has the root of an empty part, and is not
   asked for.
3. Each piece that holds is put in the store as it comes, with the
   hashes that were made from it, beside the state that the node
   has; the hashes above the pieces go there with the roots. None of
   it is kept in mind.
4. When every piece is in the store and the block has come, the
   chain begins from that block **over** what was kept: the block's
   proof is checked, and the store is told only that those are the
   state from now.

Roots and pieces are asked for by a seventh message of the chain,
GET_STATE (the block, which piece, and which parts of it), and come
in parts as a block does, each under an id of its own.

**The names come with them**, in pieces of their own: "Names, in
the node", below. The roots have what gives the root of the names'
tree too, and the header states the two roots together, so neither
is taken for the chain's without the other.

**What a node gives.** The roots and the pieces of the outputs
after any block of its chain from the lowest that it can go back
to. It makes each as it is asked for, from the outputs as they are
with each block after that one taken back: a view that costs what
those blocks did, and no more. A piece is read from the store as
one run of positions. The last pieces that were made are kept as
they were made (32 of them), for the parts that are asked for
after, apart from the blocks that are kept so: so pieces, which are
many and small, do not push out blocks, which are long to read
again. The view is let go when the chain goes on, and made again if
it is wanted, being the same whenever it is made. Four views are
made in eight seconds at the most, one for a host, and none for a
network (the first 16 bits of an address) that one is in use for
already; a view that was read in the last sixteen seconds, or is
being made, is not put out to keep another, and one made when all
are in use is given once and not kept. But a view of one of the four
blocks about the sync point under the last (a day of blocks under it,
one above and two below), which nodes that begin from a proof ask of,
is made for any host that asks, of whatever network, though four were
made already, and is not counted among those four; it is one for all
that ask. Those four views have room of their own, apart from the
views of networks: neither is put out for the other, and one that is
made is kept. (Where four such are kept, the chain having gone on, one
of another block is made only in the place of one that is not in use.)
So a host that keeps a view of its own in use keeps no other node of
its network from beginning, and hosts that ask for the four keep no
network from having a view of its own. A piece that is not kept is
read for a host as the parts of a block are, within the same bytes
a second, and only where its line has room: and it is counted as a
whole piece, however few outputs it has.

**The peer is not trusted, and one bad piece costs one piece.**
Roots that are not what the header states are not that chain's:
the node leaves that peer's and looks again for a block to begin
from. A piece that is not what its root says, or does not come, is
asked for again, of another peer in turn, and nothing else that
came is lost by it. After sixteen such, or eight times that the
whole came to nothing, it leaves it for ten minutes, and applies
blocks meanwhile, as it would have. What the store had of outputs
that come no more is let go.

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

The block that a node began from, and the outputs after it, are in
the store; a node that starts again reads them, and applies the
blocks that it has after. One that is stopped while the outputs
are still coming has none of them when it starts, and asks again.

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

Run again with the outputs in pieces, the same way. A node started
with nothing at the seventh block began from the fifth as soon as
its setup was made, by two askings (the roots, and the one piece
that so few outputs are), and applied the two blocks after. Killed
outright and started, it was at the eighth block with the state as
it was kept. Stopped for eleven blocks, it applied one, began again
from the twenty-fifth, and so went from one set of tables to the
next; killed and started once more, it read the state as it was
kept at the twenty-seventh block, begun from the proof of block
25. In the tests, outputs of two pieces, one of them 67 parts, are
taken the same way, and a piece that is not its root's is taken
from another peer.

What this leaves open:

- The roots are one thing, of 32 bytes for each 1,024 positions
  that there have ever been, and no more than 64 MiB: two thousand
  million positions. Past that the roots want roots of their own.
- A node that is stopped part way through the outputs begins them
  again. To go on from what it had, it would keep the roots and
  which pieces had come.
- The pieces are asked of the peer that told of the chain, and of
  others only when one fails. They could be asked of several from
  the first.
- A node does not say how far back it can go: one that is asked for
  outputs that it has not answers nothing, and the node that asked
  finds that out by waiting, and asks another.
- The prototype also begins this way when the blocks cannot be had
  from anyone. Here a node whose peers have none of the blocks that
  it wants, and which is not far behind, asks in vain.
- What undoes a block was kept in memory alone, and made again
  when a node started by applying every block that the store had:
  it is kept in the store now ("The state, kept", below).
- Every header is still taken and checked, from the first.

### The setup

A setup is the names of the chain's programs and nothing more: for
each size of leaf, the root of its programs and the names of its
wrap and its step. That is three hashes a size, 548 bytes in all
with five sizes (a size of part has a step alone, and nothing for
the other two). Nothing is proven to make it (section 5); what takes
the thirteen seconds is compiling the seven programs of the nodes and
committing to them, about four parts in ten the first and six the
second.

A node makes the names once and keeps them in a file beside its
store, `setup`. They are right only for the circuits and the code
that they were made from, so they are **kept under the hash of the
program itself, as it is run**, with what the work goes by. Names
that another build kept are not used by this one, whatever it was
that changed, and are made again and written over. This is coarser
than keeping each program by its own shape, as section 5 has it:
any new build makes all seven again. But that is thirteen seconds once,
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
only if a block comes in its first thirteen seconds.

Run as three processes. A node with no file told of the setup made
11 to 16 s after it started (with another prover on the machine),
and kept it. Started again, it read the file 80 ms after it was
ready, and took the next block 60 ms after it was mined. A node
with nothing but the file, started when the chain was at its fifth
block, had begun from the proof 0.2 s after it started: against
15.6 s before.

### The setup is built in

That was the way until the names were seen to be the same for every
node, and what making them costs a node that never proves: twenty
seconds and a gigabyte of memory at its first start, of which some
eighty megabytes stayed with it after, where it rests at sixty-five.
And the key that they were kept under, the hash of the program, had
every new build make the same names again, whatever had changed.

So the names are **built into the node**. They are in a file of
text, [`resources/setup.txt`](../resources/setup.txt): the work that
they are of, a line of three names for each size of leaf, and the
hash of all of it. The node is built with that file in it
([`Setup::built_in`](../src/chained.rs)), and a node of the chain's
work makes its prover from those names at once. Nothing is made as
it starts, and nothing is kept beside the store: the file `setup` of
a data directory is of no use any more. A chain of other work than
the names are of (a test's) has them made as before, which at such
sizes is quick.

**The file is made, and not written: and making it is no part of
building the node.** A tool makes the names from the circuits
(`tabsetup`, with the other tools), and a script runs it:

```
scripts/setup.sh              makes the names, and writes resources/setup.txt
cargo build --release         the node is built with that file in it
git add resources/setup.txt   it is committed with the change that it is of
```

That is to be done **whenever a circuit is other than it was**, or
the code that compiles one, or the sizes of leaf, or the chain's
work. `scripts/setup.sh --check` makes the names and says whether
those that are built in are the same; the test `chained_built_in`
is that too, with the slow tests, and so is run for every change.

**What a node does whose names are not its programs'**, as one that
was built after a circuit changed and before the file was made
again. It does not go another way than the others: it does not go,
and says why.

- It proves nothing. The name of a program is made with each proof,
  from the program, and a prover whose name for it is another gives
  no proof ([`Unproven::Named`](../src/chained.rs)): "The names of
  the chain's programs that are built in are not this build's: no
  block can be proven."
- It takes no block. A proof states the set of the names, and is of
  one of them: a node of other names has neither. "A block's proof
  is of a program that this node has no name for: the block is not
  taken." Each is told of once.

Both were run, with nodes built to have wrong names: one that mined
found a block, proved it, and gave it up, with the first line, again
and again; one that followed a node of the right names took none of
its blocks, with the second.

Run as two processes, with the names built in: a node that does not
mine had its prover 54 ms after it was ready, at 64 MB, and
was at 69 MB with two blocks taken; the node that mined proved them
as before. Neither data directory has a `setup`.

**What a node that only follows has in mind.** With the names built
in, a node that did not mine rested at some 78 MB once each of its
threads had checked a block. Where that was, by the regions of the
process and by what allocated them:

| | |
|---|---|
| 32 MB | the work's cache, as a table to prove from |
| 16 MB | the work's cache itself: every header's work is checked by it |
| 13 MB | what the allocator keeps for each thread that has checked a block's proof, some 2 MB a thread: it is used again for the next, and does not grow past that |
| 7 MB | the text as a table to prove from, and the circuits of a block |
| 8 MB | the program itself, and the rest |

The first and the fourth are a prover's, and to check a proof wants
neither: the names, and the nodes that check a step, are all. So a
prover that is made from names has **no circuits of a block until
it first proves**, or is first asked how much a block's proof holds,
which a miner does and nothing else
([`Prover::circuits`](../src/chained.rs)). A node that only follows
never makes them.

Run as two processes: a node that did not mine was at 25 MB when it
started (37 MB at the most, while the cache was made) and at 36 MB
with nine blocks taken, five of its threads having checked one. The
node that mined proved its blocks as before.

Still as it was: the commitment to a node's program is made again
with every proof, a second or two of the twenty-five or so that a
node takes. To keep the committed programs would save that, at some
hundreds of megabytes each.

### The state, kept

A node keeps its state in its store, and reads it when it starts:
no block is applied again to come to where the chain was.

**What is kept.** Each output that is not spent, by its position;
each hash of the outputs' tree that is not of an empty part, by its
level and place; what takes back each of the last blocks, by its
height, for as many blocks as can be taken back; and which block
all of that is the state after, with the next position. (And the
names with the hashes of their tree, the same way: "Names", below.)

**How.** Each time the chain goes from one block to another (a
block applied, a block taken back, the chain begun from a block by
its proof) it notes what became of the state: the outputs that are
others than they were, the parts of the tree on the way up from
them, and what takes the block back. The thread that writes puts
each of these in the store in the order that the chain came to
them, each in a transaction with whatever else waited, after the
block itself. So the store has the state after some block, whole,
whenever the node stops, however it stops. A change says which
block the state was after before it, and one that is not the next
after what the store has is not written: the node stops there, and
does not keep a state that is no block's.

What is to be kept is asked for by whoever has the chain, while it
has it: two threads that each move the chain do not ask out of
turn.

**Starting.** The headers are read, as before. The state is read
as it is, with nothing hashed again, and is held to the header of
the block that it is said to be after: the root of its tree and the
next position are what that header states. The chain is then at
that block, able to go back as far as what takes blocks back was
kept. The blocks that the store has after it, if the node stopped
between a block and its state, are applied as any are. A store with
blocks and no state, as an earlier build left it, has every block
applied once, and the state kept from then on.

Run as two processes: a miner and a node that follows it, each
killed outright at the fifth block, with a payment in that block,
and started again. Each was at the fifth block as it started, read
its setup and (the miner) its table, and went on to the sixth.

**What is in mind, and what is not.** A node does not hold its
state in memory, nor its blocks. The outputs and the hashes of
their tree are *over* the store: one that is wanted is read from
the store as its last commit left it, and only what a block has
done since, which the store has not yet, is in mind. An output that
was spent is kept there as spent, and a part of the tree that
became empty as empty, since the store may still have them
otherwise. When the thread that writes has put a change in the
store, it says so, with the number of that change: and whoever has
the chain sets it over the store as it then is, and lets go of
whatever was put up to that change. A copy of the outputs, as one
is taken to prove a block from, is a copy of that little and no
more.

Blocks are the same. A block that comes is in mind until the store
has it, and is read from the store after: to be given to a peer, to
make the next block's proof from its proof, or to be applied again
where the chain goes back to it. What a node has of every block, as
long as it runs, is its header.

**A state that comes in pieces** is not in mind either. It is kept
in tables of its own as it comes, beside those of the state that
the node has (the names too, and which outputs are commitments
to names): the tables are numbered, and the store says which
number is the state's and which is what is coming. When the chain
begins from what came, the one change that is written says that the
tables it came to are the state's from now, in one transaction with
the block that the state is after. Nothing is copied. The tables
that were the state's are then of no state, as are those of
outputs that were coming and come no more: the thread that writes
takes what is in them out of the store a few thousand keys at a
time, while it has nothing else to write, and goes on with that
when the node starts again if it was stopped before the end.

So what a node holds grows with the headers (236 bytes each, and
what finds them: every node keeps every header), with what takes
back the last blocks, for as many as it can take back, and with
nothing else of the chain.

Run as three processes over fourteen blocks, with a payment, one of
them begun from a proof at the seventh block. All three killed
outright and started again: each was at the thirteenth block as it
started, with the state as it was kept at that height, and took the
fourteenth. In the tests a node that has mined, and one that has
followed it, are each seen to have no output, no hash of the tree
and no block in mind once the store has them.

What it costs, and is not yet seen to: an output or a hash that is
read is read through the store's own tree each time, with nothing
kept of what was read before, and by whoever has the chain while it
has it. A block of many outputs is that many times some forty
reads.

**A block that does not hold, and the blocks before it.** Going
over to a chain was all or nothing: if a block on the way did not
hold, those before it were taken back with it, though they held,
and were left unapplied. Now that block is forgotten and the way is
tried again without it, so the chain comes as far as the blocks
that hold.

### Names

Built in three parts: the rules as they are outside a proof; the
operations' items in the proof, with the tree of names as a thread
of its own ("Names, in the proof", below); and names in the node
("Names, in the node", after that).

**A name** ([`name`](../src/name.rs)) is one to thirty-two
characters, each a small letter, a digit or `_`. The chain knows it
by its hash, of its thirty-two bytes with nothing after the last
character. **What it is registered as** is a record: the hash of the
key that may change it (its owner), a value, and thirty-two bytes
that are the owner's to fill.

**The names that are registered** ([`names`](../src/names.rs)) are a
tree of 128 levels, with the hash of a name's record at the place
that the first 128 bits of the name's hash say. Its root, with the
root of the outputs', is the state that a header names.

**The operations** are the prototype's four, and its rules:

| | what it has | what it does | held to |
|---|---|---|---|
| commit | the hash of a salt and of the record to be, which is of the name, the owner and what the name stands for; twenty bytes | makes an output of no amount, at the next position | one a block |
| reveal | the record, the salt, where the commitment's output lies | takes that output out, and puts the record where the name's place has none | the output is of that salt and that record, whole; made 6 to 288 blocks before; five a block |
| update | the record to be, the hash of the record that the name has, the owner's key, its signature of the two | puts the record in the other's place | the name is registered; the key is its owner's; the record names another owner |
| sweep | where a commitment's output lies | takes it out | made more than 288 blocks before |

A transaction has its operations after its outputs
([`payment`](../src/payment.rs)), and its id takes each in: so the
keys of its inputs sign them, and what the inputs leave pays for
them. Each is a step of the logic ([`logic`](../src/logic.rs)), from
registers to registers, as an input and an output are. The registers
have three things more for them: the hash of all that is asked of
the tree of names, which whoever keeps that tree makes too; and how
many commits and reveals the block has had. A block is applied to
the outputs and the names together
([`Outputs::apply_with`](../src/outputs.rs)), all of it or none.

What differs from the prototype, and why. **[proposed]**: each is
one place in the code, and is cheap to have otherwise now.

- **An operation is done where it lies in the block**, in its own
  transaction, after that transaction's outputs. The prototype does
  them all after every transaction of the block, because its block
  lists what is spent, made and done, and not transactions: here a
  body is its transactions, and the logic is one thread through all
  their items.
- **A sweep is an operation that a transaction has**, anyone's: the
  miner's own, in practice. The prototype's block has a list of
  sweeps beside its transactions.
- **A block has one commit and five reveals at the most, as the
  prototype has, and updates and sweeps as many as its bytes hold.**
  The first two are how fast names are given out, a block at a time,
  and are rules of the chain. The prototype's eight updates and
  sixteen sweeps are how many its proof of the names has rows for:
  there is no such count here, and a block is limited by its bytes
  alone (section 2).
- **A name's leaf is the hash of its record**, which is of the
  name's hash: the prototype hashes the name's hash and the record's
  again, for the leaf.
- **A name's update must change its owner**: decided in section 7,
  and so here.
- **Where a reveal's commitment lies is not signed**, nor its salt:
  as the prototype has it. The commitment is of the salt and of the
  whole record, and any output of that commitment does. (The
  prototype's is of the name, the salt and the owner: and a reveal
  being signed by nobody, whoever saw one waiting could make another
  of the same name, salt and owner, with the name standing for what
  they liked. So what a name stands for is committed to with it.)
- **A name is revealed six blocks after its commitment at the
  soonest**, and not in the next block, as in the prototype. Whoever
  makes blocks sees a reveal that waits, and could commit to its name
  in one block and reveal it in the next, leaving the reveal that it
  saw out of both: with six blocks between, it is to make all of them
  for that, or the reveal that it saw is in a block first. The wallet
  waits so long before it reveals (`name-reveal` says how many blocks
  more).
- **An update's signature is of the record that the name has, too**,
  and not only of the one that it is to have: so it is nothing to the
  name once its record is another, and a key that a name comes back
  to has not signed for it to go again where it went before. The
  update says the hash of the record that it takes the place of.

What a name under a name is (`alice@mailhub`, in the prototype) is
nothing of the chain's, and is not here.

**Names, in the proof.** Each operation is a table of its own, an
item of the logic's thread, as a head, an input and an output are
([`items`](../src/items.rs)):

| | constraints | hashes | besides |
|---|---|---|---|
| commit | 62 | 5 | a thing done to the outputs' tree |
| reveal | 337 | 12 | a thing done to each tree |
| update | 108 | 11 | a way up the set of what is signed; a thing done to the names' tree; a signature |
| sweep | 43 | 4 | a thing done to the outputs' tree |
| a thing done to the names' tree | 15 | 2 | a change of 128 levels: 256 compressions |

- **A commit** is an output's row with no amount, and the count of
  the block's commits one more, which is no more than a block may
  have.
- **A reveal** is where a name is seen to be one: of its thirty-two
  bytes, each is a small letter, a digit, `_` or nothing, with
  nothing after what is nothing, and the first not nothing. The
  prover says which each byte is, by four masks to a word, and the
  row holds each kind to its bytes, four at once: which is most of
  the row's constraints. The name's hash, the record's, and the commitment
  from the salt and the record's hash are made in the row; the
  commitment's output is taken out as an input's is, with the height
  that it was made at held to the window.
- **An update** hashes the record that was and the record to be,
  from one name's hash, and finds the two owners not to be one: the
  prover says a word that they differ in, and gives what the
  difference there is short of a whole word, so that the two are
  carried out of the top, as nothing and anything are not. The
  owner's signature is looked up as an input's is: the entry of the
  owner's key and of what the record is to become, by a way up the
  set. So an update is a signature in its leaf, and costs what one
  does.
- **What is done to the tree of names is a thread of its own**, as
  what is done to the outputs' is: a row takes what is kept of the
  tree (how many things done, the root, the hash of them), asks the
  changes' table for the change of a leaf at a place of 128 bits,
  and leaves the root after. The logic takes the same place and
  leaves into a hash of its own as it asks, and where a block ends
  the two hashes are held to be one. This is the way of section 7
  ("Types meet through running hashes"), kept for the names, so that
  the logic's rows say nothing of the tree's root.

**How far a chain has come** has the root of the names now, and
**how far a block has come** what is kept of their tree: so the
root's row and a part's row each begin that thread and end it, as
they do the outputs'. In a leaf with no table that does anything to
the names, what such a row sends it receives itself, and the tree is
as it was.

**Which leaf has the tables.** A part has them, the five, beside
every table of a payment's: so any run of a block's items is a
part's. A leaf that is rooted has not: its step has 484,000 of a
node's 524,288 rows of the machine in use, and five tables more are
some 35,000. So a block with an operation is two leaves at the
least, its items up to the first operation and the rest; and since
an operation is seldom more than a few hashes, there is a small part
for it (size 2 of the table above). The steps of the three sizes of
part use 431,000, 449,000 and 456,000 rows.

Measured at the level of the chain, on the twelve threads: a chain
of three blocks, each of one transaction that takes what the block
is given and has one operation.

| block | the first leaf, and its node | the part, and its step | in all |
|---|---|---|---|
| 1, a commit | 7.3 s, 14.5 s | 1.9 s, 15.1 s | 39.6 s |
| 2, the reveal | 7.2 s, 15.7 s | 1.9 s, 15.0 s | 40.8 s |
| 3, an update | 7.3 s, 15.7 s | 11.5 s, 15.5 s | 51.3 s |

Each proof some 390 KB, as any block's. The update's part is the
one with room for signatures, which is as large as a leaf of
fifteen inputs: a smaller size with room for one or two would be
the small part's cost again. **[measure]**, with the other sizes.

What this leaves open:

- **A block with an operation costs a step more**, sixteen seconds
  on this machine, whatever else is in it. With the names' tables in
  a rooted leaf it would not: there are some 5,000 rows of a node to
  spare for that, which is too few to build on. A node of twice the
  rows would have them, at twice the time of every step.
- **Where a transaction with an operation lies in a block** is the
  miner's to choose: it puts them last ("Names, in the node",
  below).
- **Policies will want tables too**, and the same room.

Every program's name is other than it was, and a network of an
earlier build is void.

**Names, in the node.** A block's transactions have their
operations, and a node applies them, keeps the names, proves them
and tells of them.

- **A body's bytes** ([`body`](../src/body.rs)) have a transaction's
  operations after its outputs, each by its kind: a commit is 53
  bytes, a reveal 169, a sweep 9, and an update a record and a
  signature, some 2,500. (In a block now, a commit is an output of
  no amount, 60 bytes; a reveal and an update are the record that
  they put, 132; a reveal and a sweep spend a position, 6: "A block
  is what it spends, makes and names", below.)
- **The chain keeps the names** ([`chain`](../src/chain.rs)) as it
  keeps the outputs: over its store, with only what a block has done
  since in mind ([`names`](../src/names.rs)). A block is applied to
  both together; what takes it back has what the names had at each
  place that it put a record at, with the outputs that it spent,
  among which a reveal's commitment and a sweep's are. So a name
  that a block registered is none again when the chain goes over to
  a branch without that block, and its commitment is there to be
  revealed on that branch.
- **In the store**, the names and the hashes of their tree are two
  tables more beside the outputs' two, written with them a change at
  a time and numbered with them. A name is 128 bytes, and its way up
  the tree some 5 KiB: at a name a block, a quarter of a gigabyte a
  year at the most. (A tree of 128 levels with few leaves is mostly
  ways that have one leaf under them, which could be made when they
  are wanted and not kept: not done.) A fifth table has which
  outputs are commitments to names, each by its position with the
  height that it was made at: nothing that the outputs have not,
  kept so that those past their time are found without every output
  being read.
- **The prover is given the names** with the outputs, and so is
  whoever asks how many leaves a block would be.
- **The pool** ([`pool`](../src/pool.rs)) takes a transaction with
  operations if it would hold in the next block, with the names as
  they are: and not one that reveals or updates a name that a
  transaction of the pool does, nor one that takes out an output
  that one does. For a block it passes over what would be a second
  commit or a sixth reveal, and takes what comes after: those wait
  for a later block, and keep nothing else waiting.
- **The tool** makes them (`tabpay pay --commit`, `--reveal`,
  `--update`, `--sweep`): the salt of a commitment is made from the
  seed and the name, so that the tool keeps nothing between a commit
  and its reveal. **The node tells** of each operation of a block
  that its chain comes to, a commit with where its output lies,
  which whoever reveals the name is to say. (The tool is gone since:
  the wallet takes names, and finds where its commitment lies by
  itself.)

Run as three processes, with the prover. A commit, given to the node
that does not mine: mined in a block of 52.6 s (a leaf with an input,
and the small part), and told of by both with its position. The
reveal of it, two blocks on: 53.8 s, and the name registered. The
name handed to another key: 66.4 s. The node that does not mine
killed outright and started: at the tip, with the state as it was
kept.

**The names come in pieces**, to a node that begins from a proof, as
the outputs do: but their tree is cut otherwise. The outputs fill
their tree from one end, so a piece is a run of positions. A name
lies where its hash says, anywhere among 2^128 places, and whoever
registers names can choose where, by trying names. So the names'
tree is not cut at one level: it is cut where the names are.

1. With the roots of the outputs come the **parts** of the names'
   tree: each the highest part of the tree that has no more than
   256 names under it, and at least one, by its level and its place,
   with its hash (49 bytes a part). They are in the order of their
   places, none under another. From those alone the node makes the
   root of the names' tree, and holds it, with the outputs' root and
   the next position, to what the block's header states.
2. A **piece** is the names under one part, in the order of their
   places (128 bytes a name, 32 KiB at the most). The node hashes
   that part of the tree from them, holds it to the part's hash, and
   puts the names and the hashes in the store, beside the outputs
   that are coming.
3. The chain begins over what was kept of both.

Where many names are made to lie together, the parts there are
lower, and there are more of them: a piece is never more than its
256 names, whatever anyone registers. A node that gives the names
finds the parts by going through the places of all the names once,
and keeps them for the blocks that it was last asked about (two):
the pieces it reads from the store, each as one run of places. A
piece is fewer names than a piece of the outputs is outputs, since
each name has some hundred and twenty hashes of its own, which are
written with it.

Parts that are not parts of the tree, in order, each wholly after
the one before and none empty, are no roots; a piece with a name
that is not under its part, or out of order, or with none, is no
piece. Either is the peer's failure, as with the outputs.

Run as three processes, with the prover: a name committed to and
revealed (46.6 s and 45.5 s), and four blocks on a third node
started, to begin from a proof two blocks back. It asked for the
roots, the one piece of the outputs and the one piece of the names,
began from the proof of the eighth block, and applied the two after.
The name was then handed to another key by a transaction given to
that node, which took it, having the name and its owner: and told of
it when it was mined. Killed outright and started, it was at the tip
with the state as it was kept.

**What a miner does about names**, by its own choice and no rule:

- **Transactions with operations last.** The first leaf of a
  block's proof has no room for an operation, so what comes after
  the first operation is in parts. Of what it takes from the pool
  for a block, the miner puts those with operations after those
  without, if the proof is of no more leaves for it: so the first
  leaf has what it can hold.
- **Commitments past their time are swept**, in the miner's own
  transaction, up to sixteen in a block: where that costs the proof
  nothing. It asks whoever proves which leaves the block would be
  of, with the sweeps and without, and sweeps as many as leave them
  the same. A block that has an operation on names has a part with
  room for sixteen sweeps; a block that is one leaf would be two,
  twice the time, and sweeps nothing. So sweeps go with the blocks
  that have names in them, which are the ones that commitments come
  from. Anyone else may sweep too, in a transaction of their own.

The sweeps are not seen in a run with the prover: a commitment is
past its time after 288 blocks, two hours of proving here. They are
in the tests: a chain of 290 blocks whose proofs are stamps, and the
chain's own sizes asked which leaves a block with a commit is of,
with sixteen sweeps and without (the same two).

What is not built:

- **Nothing looks a name up** for whoever wants to pay it: there is
  no wallet yet.
- **A miner that would sweep at a cost** (a setting, or when very
  many are waiting) is not there: with no names being taken, old
  commitments stay until someone sweeps them.
- **The parts are made from every name's place**, each time a node
  is first asked about a block: 16 bytes a name held meanwhile. A
  count kept at each part of the tree would give them without that.

### Policies

To be built in three parts, as the names were: the rules as they are
outside a proof (built); the items in the proof (built: "Policies,
in the proof", below); and policies in the node, of which the pool
and the miner are built ("Policies, in the node"): so the node takes,
relays and mines such transactions. The wallet has no commands to make
one, a policy or a channel, and **none will be built**: that is for
another wallet ("Policies" under "The wallet").

**A policy** ([`policy`](../src/policy.rs)) is a tree of sixteen
leaves at the most, each a list of one to four conditions that are
all to hold. Its root stands where the hash of a key does in an
output's commitment, so an output under a policy is on the chain as
any other. Whoever spends it shows one leaf, where it lies, and the
four hashes beside its way up: the other leaves, which are the other
ways that it could have been spent, are not seen.

| condition | holds when |
|---|---|
| keys sign | so many of its keys (thirty-two at the most) signed the transaction's id: that many, and no more |
| a lock | what is shown hashes to it |
| a height | the block's height is at least that |
| an age | the output was made at least so many blocks before |
| a state | the state that the spend says is above that |
| outputs | the transaction's covered outputs have that hash |
| a channel's keys | so many of its keys signed the channel, the covered outputs and the state: each with the one-time key of the state's number |

They are the prototype's seven. A threshold of keys is one
condition; a payment that is claimed with a secret or taken back
after a time is two leaves. **No more than twelve keys sign for a
leaf**, over all its conditions: an input is proven in one part of a
block's proof, with every signature that it shows, and twelve
signatures of keys of the most levels are what a part has room for
(each takes a row of the climbs table for each level of its key, and
21 for the way up the set of what is signed: 12 × 41 + 4 = 496 of
512). A condition may still have
thirty-two keys, of which few sign.

**A transaction** has its inputs under policies after its other
inputs, and its id takes each in as it does any input, by the
commitment of what it spends and its position. What is shown (the
leaf, the signatures, what opens a lock, the state) is not of the
id, as a signature is not: the leaf is held to the id by the
policy's root, which the commitment is of. The id's head says how
many inputs are under policies, and how many of the outputs, from
the first, are **covered**: the outputs that a covenant names and a
channel's keys sign.

**A channel's keys sign no transaction.** They sign the channel, a
state's number, and the outputs that the state pays out to. So the
signature holds for any output of that channel that it is used on,
and a later state takes the place of an earlier one wherever that
lies on the chain: the output says, by a condition beside, that only
a state above its own may spend it. That each signature is by the
one-time key of the state's own number is a rule, as it is in the
prototype: a key then signs no two states with one of its keys, and
either party can see that the other's did not.

**The rules, as the logic has them** ([`logic`](../src/logic.rs)):

- A head counts the inputs under policies among the inputs, and they
  come after the others. Each is a step of its own: the output that
  it spends was made in an earlier block, is paid to the root that
  the leaf comes to, and the leaf's conditions hold. That the keys
  signed is not looked at there, as with an input: a proof looks
  each signature up among what is known to be signed.
- **The covered outputs are held to one hash, which the head says.**
  A condition is met before the outputs that it is of have come, as
  inputs come first: so the head says the hash, the conditions go by
  what it said, and each covered output is held to it as it comes.
  The hash takes the outputs in from the last to the first: of an
  output, and of the hash of those after it, which is nothing after
  the last. So whoever goes through them holds one hash, of those
  still to come, where a hash that takes them in from the first
  would want two: what was said, and what they have come to. That
  one hash is eight words more in the registers (85 where they were
  77), and in every row that has them.
- An output that is not covered comes only when every covered one
  has.

**Each hash is of one block**: a condition is its kind and its two
numbers, in the key that it is hashed under, and one hash (of its
keys taken in one after another, or a lock, or the covered outputs);
a leaf is its conditions taken in one after another; a channel's
keys are taken in after the channel, so that one hash is of both.

**A body's bytes** have them ([`body`](../src/body.rs)): a
transaction says how many of its inputs are under policies and how
many of its outputs are covered, and each such input has its leaf's
conditions and what is shown for each. A chain that is held to no
proofs, as the tests' are, takes a block with such an input by these
rules, keeps it, and has the output again when the block is taken
back: what a transaction takes out of the tree is said in one place
now, for the chain and the pool alike.

**Policies, in the proof.** Three tables more in a part
([`items`](../src/items.rs)), and three rows that are other than
they were.

- **The head** says the hash of the covered outputs, which is
  nothing if none is covered; no more inputs under policies than
  inputs. **An input** by a key comes while more inputs are to come
  than those under policies. **An output** is covered if any covered
  one is to come, which is not the prover's to choose: the hash in
  the registers is then the hash of its item and of the hash of
  those after it, which the prover gives, and which is what the
  registers have next. After the last, that is nothing. Every output
  asks for that hash, covered or not, so that the row asks for the
  same things always: one compression more an output.
- **An input under a policy** is a row of the logic's thread, as an
  input is, without the signature: its commitment is of the policy's
  root, which is where the way up from the leaf comes to (four
  levels, asked of the table of ways). The leaf is what its
  conditions come to, and that is a thread of its own.
- **The conditions' thread.** The input's row sends what the
  conditions are held to: the transaction's id, the hash of its
  covered outputs and how many there are, the set of what is signed,
  the block's height, the height that the output was made at, and
  the state that the spend says. With that, nothing: no condition
  yet, no leaf, no key signing. Each **condition** is a row that
  receives it, takes its own hash into the leaf, counts itself and
  the keys that sign for it, and sends it on. The input's row
  receives the last: the leaf, one condition to four, and no more
  than twelve keys. So the conditions that are held are those of
  the leaf, each once, and nothing else is.
- **A condition is one row, of any kind.** The prover marks which of
  the seven it is, and the row hashes it as that kind, with its two
  numbers and its hash: so the mark is what the policy's maker
  hashed. Each kind's rule is held where its mark is set, against
  what the thread says: a height, an age and a state by a gap that
  the prover gives; a lock by the hash of what he shows; the outputs
  by the hash of the covered ones, of which there are some. What a
  kind has no use for is nothing, so that a leaf that this accepts
  is one that the rules outside a proof accept, and no other.
- **Keys are a row each**, of a third thread, which a condition that
  keys sign begins and ends: from nothing (or from the channel) to
  the condition's hash, with so many keys to come and so many to
  sign, and none of either at the end. A key's row takes its hash
  into what the keys before it came to. If it signs, by a mark of
  the prover's, the entry that says so is looked up in the set of
  what is signed, as an input's is: what was signed is the
  transaction's id, or for a channel, the hash that the condition's
  row makes of the channel, the covered outputs and the state, with
  the one-time key of the state's number. **The thread says what
  hash it is to come to**, all the way: without that, two conditions
  of as many keys could have each other's count of signers.
- **A condition that no key signs** begins that thread and ends it
  with the same words, which is as if it said nothing: so a row asks
  for the same things whatever its kind.

**An input under a policy is one item** of a block, with its
conditions and their keys: a run of a block does not end inside it,
so each of the two threads begins and ends in one part, and how far
a block has come has nothing of them. That is why the keys that sign
for a leaf are no more than a part has signatures for.

A leaf that is rooted has none of the three tables, as it has none
of the names': its step has no room for them (below). So a block
with an input under a policy is two leaves at the least. The parts
have them: the two small ones for two such inputs, with eight
conditions that no key signs for, and the part with room for
signatures for eight, with thirty-two conditions and 128 keys.

| row | words | constraints | asks for |
|---|---|---|---|
| an input under a policy | 216 of 256 | 70 | five hashes, the way up its policy |
| a condition | 168 of 256 | 148 | four hashes |
| a key | 109 of 128 | 44 | three hashes, and the way up from its entry if it signs |
| a head | 132 of 256 (was 120 of 128) | 45 | one hash |
| an output | 245 of 256 | 110 | seven hashes (was six) |

A step for a leaf that is rooted is 463,458 and 485,134 rows of a
node's 524,288, and for a part 449,777, 466,936 and 477,137: some
18,000 to 21,000 more for the three tables. Every program's name is
other than it was.

Measured at the level of the chain, on the twelve threads: a block
that makes three outputs under policies, 22.0 s, as any block of one
leaf; a block with two inputs under policies (two keys of three, and
a lock with a covenant) and the miner's own transaction, 48.9 s, two
leaves; and a channel's output spent by its next state, 51.3 s.

**What changed in the proof with the rules alone** was the
registers' width: the root's row is 520 words where it was 504,
which is a table of twice the width, of one row.

Where this departs from the prototype **[proposed]**:

- the covered outputs are hashed from the last, for the one hash in
  the registers;
- a covenant names their hash and not how many there are, which the
  hash says;
- a number of a condition is less than 2^31, as a height is here
  (2^30 there);
- what is shown for keys that sign is said for each key in the
  condition's order, signing or not: so there is no order of signers
  to hold anyone to.

- twelve keys sign for a leaf at the most, where the prototype has
  thirty-two for each condition: so that an input is in one part.
  Keys that sign could lie across two parts, if how far a block has
  come had their thread: sixteen words more to hash at every part's
  end, and a run that may end inside an input. Not done.

**Policies, in the node.** A pool takes a transaction with inputs
under policies ([`pool`](../src/pool.rs)) as it takes any: if it
would hold in the next block. So one whose time has not come (a
height, an age) is not taken, and is to be given again when it has;
and not two that spend one output. What an input under a policy
shows is not of the id, so two sayings of one transaction have one
id, and the pool has the first: and where there is one way to say a
thing it takes that way only, which is a state of nothing where no
condition reads the state. For a block, such an input counts for as
many as the keys that sign for it. The miner puts transactions with
such inputs after those without, with those that have operations on
names: the first leaf of a proof has no room for either. The node
tells of each such input of a block that its chain comes to.

Run as two processes, with the prover. An output paid to a policy's
root, as to any key: a block of one leaf, 30.5 s. A transaction that
spends it by the leaf whose height has not come, given to the node
that does not mine: not taken. The same output spent by the leaf of
its two keys: taken, sent to the miner, mined in a block of 49.9 s,
and told of by both. (The transactions were made by a program
written for the run: nothing in the node makes one yet.)

What is open:

- **The wallet makes no such transaction**, nor a policy, and will
  have no commands to: another wallet makes them, and the node takes,
  relays and mines them as it does any ("Policies" under "The
  wallet").
- **A transaction that is not taken for its time** is not kept for
  when its time comes: whoever made it gives it again.
- **A condition's row asks for four hashes whatever its kind**, of
  which most kinds have a use for two.
- **A state's number is not signed** unless a channel's keys sign
  it: with a state condition and no channel's keys beside it, the
  spender says what he likes. The prototype has it so, and a leaf
  that means anything by a state has the keys.
- **What is shown can be said in more than one way** with one id
  (a state where no condition reads it): a pool is to take the one.

### The prompt

A node that is started at a terminal has a prompt
([`console`](../src/console.rs)): a line is a command, and the node
says what it has of it. It is for whoever runs a node to see what
the node has done, and it is where the wallet's commands are to be.
A node that is not at a terminal (its input or its output is a file,
or nothing) has none, and neither has one that is told not to
(`--no-prompt`): which a node that is put in the background from a
terminal is to be told, since a program that reads from a terminal
that it does not have is stopped by the system.

| command | says |
|---|---|
| `status` | the chain's height and last block, and how long ago it was made; whether the chain was begun from a proof; the next position; how many peers are known and heard from; how many transactions wait; whether the node mines, and to which key |
| `peers` | each peer that the node hears from, with its node's id and when it was last heard; and how many more are known of |
| `pool` | each transaction that is in no block yet: what it spends and makes, how many of its inputs are under policies, its operations on names, and what it leaves |
| `block [HEIGHT]` | a block of the chain, the last unless a height is said: its id, when it was made, the block before it, how large its proof is, and each transaction as the pool tells of one |
| `output POSITION` | the output there, if it is unspent: its amount, the block that made it, its commitment, its bytes |
| `name NAME` | what a name is registered as: its owner and its value |
| `mine [on\|off]` | whether the node mines: or has it mine, or stop (a block found once it is to stop is let go) |
| `address` | the wallet's address, `tab1…`: what a wallet that pays it online is given (its id, of its seed) |
| `key` | a key of the wallet's for a name to be given to: its hash and its memo, as 104 digits, for `name-give` at the wallet that has the name. Another each time |
| `balance` | what the wallet has to spend, in how many outputs; and, of what is in no block yet, what its own payments pay back to it (pending), what the slates it answered are to pay it (unverified), and what its payments spend (locked); and, of what it has, what a wallet made again from its seed would not find (unrecoverable) |
| `outputs` | each output of the wallet's: its position, its amount, the block that made it, which key it is paid to, and whether it is unspent, sent, or spent and in which block; and, of one that a wallet made again from its seed would not find, the `sweep` that pays it back |
| `txs [ROW\|pending\|all]` | what the wallet did and was paid, a row each with a number that stays: payments sent and received, operations on names, and what took another's place; the last thirty, those in no block yet, all, or one with its ids. `ROW`, wherever a command takes one, is that number or the first digits of an id |
| `fees` | what a payment is to pay a unit of its weight: the least the pool takes, and what is said for a block or so, the hour, and the day; and how long the reserve is waited for at the most |
| `cancel ROW [FEE]` | takes back a row, if it can be: a payment begun is given up, one to come is waited for no longer, and one sent and in no block yet has another take its place that pays it all back to the wallet |
| `bump ROW [FEE]` | has a payment sent and in no block yet pay a higher fee, from its change: the least that replaces it, if no fee is said |
| `resend ROW` | gives the pool a payment sent and in no block yet again, as it was signed |
| `send AMOUNT [FEE] FILE ["NOTE"]` | begins a payment by file: writes a slate, for the wallet that is to be paid. NOTE, between quotes, is what it is for, which the receipt signs ("Proofs of payment") |
| `receive FILE [OUT]` | answers a slate, with a key of this wallet's to be paid: written to `OUT`, or to the file's name with `.answer` before its `.slate` |
| `finalize FILE` | makes the payment that an answered slate is of, and gives it to the node |
| `seed` | the wallet's phrase, its 12 words: asked for with its password, if it has one |
| `password` | gives the wallet a password, changes it, or takes it away: the one it has asked for first |
| `relays` | where the wallet is reached, for its address and for each name under a name it holds: each node, by its relay's id in onion mode and whether the way to it is open, and whether it has the wallet's announcement (`status` says how many, in all) |
| `supply` | what the blocks so far were given, by the schedule, and what the unspent outputs come to, which are to be the same; and how much of it is burned. It reads every output |
| `pay AMOUNT TO [FEE] ["NOTE"]` | pays a wallet online: TO is its address (`tab1…`), `@name`, or `label@name`. A slate goes to it through the nodes it is reached at, and its answer back (section 12b, "Paying online"). NOTE as for `send` |
| `payments` | the payments made by slate and the coins burned: the block that has each, and whether its proof is ready |
| `payment-proof ROW [FILE]`, `burn-proof ROW [FILE]` | the proof of a payment, or of a burn, as text: said, or written to FILE (which is not written over) |
| `burn AMOUNT "PURPOSE" [FOR [FEE]]` | burns AMOUNT for PURPOSE, to the credit of FOR: an address, `@name` or `label@name` (the wallet's own address, if not said) |
| `verify-proof FILE` | checks a proof against the node's chain, and says what it shows |
| `subnames` | the names under names that the wallet gave, and those that it is reached by |
| `subname set LABEL@NAME ADDRESS`, `subname drop LABEL@NAME` | gives a name under a name of the wallet's to the wallet of ADDRESS, or stops giving it, or being reached by it |
| `names` | each name that the wallet has to do with: its own, with what it stands for; one that it has committed to, with where the commitment lies and until which block it may be revealed; one that is another's now |
| `name-commit NAME [VALUE [FEE]]` | begins to take a name: a transaction that commits to it. `VALUE` is what the name is to stand for: an address (`tab1…`), sixty-four digits, or `-` (or nothing) for the wallet's address |
| `name-reveal NAME [VALUE] [FEE]` | takes a name that the wallet committed to, once a block has the commitment. `VALUE` is what the name was committed to as standing for, where that is not the wallet's address: a wallet made again from its phrase is to be told it, to find the commitment again |
| `name-update NAME [VALUE [FEE]]` | has a name of the wallet's stand for `VALUE` (the wallet's address, if nothing is said), under another key of the wallet's |
| `name-give NAME TO [FEE]` | gives a name of the wallet's to `TO`, a key and its memo: what another wallet's `key` gives. The name stands for what it stood for, till its new owner says otherwise |
| `sweep POSITION [FEE]` | takes out a commitment to a name that was not revealed in its time; or pays an output of the wallet's that it would not find again from its seed back to itself, under its own memo ("Proofs of payment") |
| `scan` | reads every output and every name of the chain, and finds the wallet's again |
| `help`, `quit` | the commands; and stops the node |

`FEE`, wherever a command takes one, is coins in all, or `N/unit`:
base units a unit of the transaction's weight. With none said, it is
what the pool says for a block or so (`fees`).

The commands are one function, from a line to what is said
(`Console::run`), which reads the node as it is and prints nothing:
the loop about it reads lines and writes answers, to whatever it is
given. So the tests try each command on a chain of their own, and
the loop on what they type for it.

**`quit` stops the node, and nothing is lost by it.** The miner is
told to stop; the thread that writes to the store writes what waits
and then ends, as it does when nothing sends to it any more; and the
node ends with no error. A node that starts from that store has the
state as it was kept at the last block. (A node that is killed
loses nothing either, as before: it applies again what was not yet
written.)

Run at a terminal, with the prover: each command asked of a node
that had mined two blocks, and `quit`, after which the process had
ended with no error.

**The line is edited at the prompt** ([`terminal`](../src/terminal.rs)),
on Linux and macOS: the terminal gives the keys as they are struck,
by the system's own calls (the one unsafe code of the node, in
[`platform`](../src/platform.rs), with the seed of Windows), and the
prompt draws the line itself. The arrows move in it and bring back
what was typed before; the keys of a shell kill a word, or the line,
or to its end; tab finishes a command, or the name of a file for a
command that takes one, and lists what could be meant at a second
tab. Where the terminal cannot be edited so (on Windows, whose
console edits lines itself), the line is read whole.

**What comes of the wallet is told as it comes**: a payment that
came and was answered, one that was answered and sent, one passed
on or given up, and one that a block has. Each is written above the
line being typed, which is drawn again under it, so that what is
typed is not lost; and to the main log. While a command runs it is
written between what the command says and the next prompt.

What is not there:

- **A transaction comes to a node by its own prompt**, and by its
  peers: by nothing else. The directory that a node took
  transactions from, and the tool that made them by hand, are gone:
  what they were for, the wallet does.

### The wallet

A node has a wallet ([`wallet`](../src/wallet.rs)), unless it is
told to have none (`--no-wallet`): a file beside its store, made
when the node first starts. What the node mines pays the wallet; a
node with no wallet mines to what nobody has the key of.

**One seed, and every key from it.** Every key is made from the seed,
and has sixteen one-time keys, as every key here has. Nothing else of
the wallet is secret, and nothing else is needed to find what it has.

**The phrase** ([`phrase`](../src/phrase.rs)). The seed is of 16 bytes
of entropy from the system, written as 12 words: the words of BIP39's
English list, eleven bits each, but with BLAKE3 where BIP39 has
SHA-256 and SHA-512. The words are the entropy and a check of four
bits, the first of its hash; the seed is the hash of the entropy, in
a domain of its own, with no stretching and no passphrase, as the
entropy is as random as a seed. 128 bits: whoever searches for a
phrase with a quantum computer has 64 bits of work for each wallet,
each a hash and the making of a key, one after another; less than for
the rest of what keeps the chain, for words few enough to be written
down. Another wallet's BIP39 takes most of these phrases for none,
which is as well: it would make other keys of them.

A wallet that is made shows its phrase once, on the standard output,
on one line (`Recovery phrase: ` and the words, to be copied whole),
where the node is started at a terminal, and nowhere else: not in the
main log, and not where the standard output is a file (the log then
says that `seed` shows it). `seed` at the prompt shows it again.

**The password.** The wallet's secret, the entropy of its phrase, is
kept in its store plain, or
locked under a password: with ChaCha20-Poly1305 ([`aead`](../src/aead.rs)),
under a key that scrypt ([`scrypt`](../src/scrypt.rs), RFC 7914) makes
of the password and a salt, with 2^17 blocks of eight held: 128 MiB
for the better part of a second, so that a guess at the password
costs whoever guesses memory as well as time (the numbers are kept
with it, and none is taken that says more than a gibibyte). A wallet
that was locked before, under the password and the salt hashed a
million times with BLAKE3, is opened still, and is locked so when its
password is next set. When the password is set, the whole wallet is
written into a new file beside its own (beside the file that a link is
to, where the wallet is reached by one, and the link stays), which then
takes its place: the old file's cells, and its meta to fall back to,
held the secret as it was. If that cannot be done, the wallet is kept
where it was, as it was; and if that file cannot be opened again, each
time the wallet is next to be kept it says that it is not, until it
can be. The
rest of the store is as it was: what all may know of the keys, the
outputs, and so on. A node asks for a new wallet's password as it
starts, twice and not seen as it is typed, nothing being none; and for
the password of a wallet that has one, three times at the most.
`--password-file` gives it instead, the first line of a file, for a
node that is not at a terminal; a node with neither opens no wallet
that has one. `seed` asks for it, where there is one; `password` gives
the wallet one, or another, or none. What is typed for a password is
read as no line of the prompt is: it is not shown, not remembered, and
kept by nothing.

**A key to each thing paid** ([`wallet`](../src/wallet.rs), `Key`).
Every key is made from the seed and a nonce of 16 bytes that the
wallet draws for it: one to each answer to a slate, to what each
payment pays back, to each block that the miner makes, and to each
owner of a name, so that nothing is paid to, or owns, what anything
else does. What is paid to
it has the key's hash and a memo, of 20 bytes: the nonce, and a tag of
4 bytes that only the seed makes (the hash of the seed and the nonce,
in a domain of its own). To all but the wallet, a memo is as random as
any other, and two say nothing of each other. A slate's answer says
the memo, which the payer writes; the wallet writes its own on what
it pays back, and the miner on what a block pays. The miner's keys are
not kept until a block pays one: a block that is not found costs
nothing, and the wallet knows the block that is found by its memo.

A name's record has 32 bytes that are its owner's to fill: the wallet
writes the owner key's memo in the first 20 of them, and keeps the
rest as they were. A commitment to a name is an output of no amount,
with a memo as any output has: the wallet writes the same memo there.
`key` gives a key out for a name to be given to, its hash and its memo
as 104 digits, another each time; `name-give` takes both, and writes
the memo into the record that it gives.

**Made again** (`--restore`). A node started with `--restore`, where
there is no wallet, asks at the terminal for the 12 words (again, if
they are no phrase) and a password, and makes the wallet again: its
id online, which is of its seed. It then reads every output that the
chain has: one with a memo whose tag is the seed's has the key of its
nonce made, and is the wallet's if that key's commitment is the
output's. However many keys went unpaid between them, it finds them
all. It reads every name too: one whose record's memo is the seed's,
and whose owner is the key of its nonce, is the wallet's. And a
commitment to a name whose memo is the seed's is the wallet's: it
says nothing of the name, so the wallet keeps it, and reveals it when
it is told the name (`name-reveal NAME`), if the commitment is of that
name, the key and the salt that the seed makes of them, with the name
standing for the wallet's address: or for what the wallet is told with
the name (`name-reveal NAME VALUE`), as what a name is to stand for is
committed to with it.

**Its one-time keys, by halves.** What a key has signed is in the
wallet's store, and in no block: a block has no signatures. So a key
signs from the first half of its one-time keys (0 to 7) if the
wallet made it, the lowest first: the first spends what was paid to
it, and each that takes the place of what that signed takes the next,
seven at the most, the last told of as the last (`bump`, `cancel`).
A key that a wallet made again finds signs from the second half (8 to
15), from one that it draws for the key, and on, round: the wallet
that made it signed from the first half, so the two never meet, and
two wallets made again from one phrase meet only if they drew the same
one-time key of a key that both spend. A wallet made again also finds
what another wallet of the phrase is paid while it runs, by the
memos, as found again; and the keys that it makes are of nonces of
its own, which no other wallet of the phrase makes.

**A wallet's keys are of its network.** The seed that every key and
every memo's tag is made from is of the phrase and of what the network
is known by (a hash of what the work of its first header is done on):
so the wallets of one phrase in two networks have no key in common,
and neither takes what is paid to a key of the other's for its own.
Nothing in a transaction says which network it is of, and one signed
in one network would hold in another where the same key had the same
amount at the same position, which whoever runs a network of their
own can bring about of a key that they have seen. With keys of its
own in each, the wallet never signs in one network for a key that it
has in the other. A wallet's file says which network it is of, and a
node of another does not open it.

**A wallet's file is not put back from a copy.** Which one-time keys
have signed is in the file alone, and a copy of it from before knows
of none that signed after: put back, and run, it would sign another
transaction with a one-time key that has signed one, and two
signatures by one are enough for whoever has both to make a third.
Nothing that the node can read says which have signed, a block having
no signatures. So a wallet whose file is lost, or is older than what
it has done, is made again from its phrase (`--restore`), which signs
from the other half of each key's: and a copy of the file is kept
only for the phrase's sake, or not at all. (Where the wallet can tell,
it does: when a block spends an output of its own that it was not
sending, another wallet of the phrase signed for that key, or this one
did and its file is an older copy. The key then signs with none of its
first half again, but from the other half, as a key that was found
again does. That is of what a block already has: what an older copy
cannot know is what was signed and is in no block yet.)

**Nothing is paid to a key twice**, where the wallet has the choosing.
A key signs eight times of its own and no more, and two things paid
to one would be told apart by their key alone: a block takes a while
to make, and a slate answered while it was made was once answered
with the key that it paid, and what the block paid taken for the
slate's. So each key that is paid to is given out once, and held as
given; and a slate answered is held to be paid by an output of its
amount, to its key, and by no other. A key that is paid more than once
all the same (by a payer that pays an answer twice) has all that it
holds spent together, by one signature.

**A one-time key is kept as used before it signs.** The wallet's
file has it as used, and what it spends as sent, before the
signature is made: a node that is stopped just then has wasted a
one-time key, and has not used one twice.

**The wallet follows the chain.** When the chain has another last
block, the wallet goes through each block since the one that it had
come to: an output paid to the hash of one of its keys is its own,
at the position that the block gave it (the chain keeps where each
block's outputs began, for as far back as it can go); and what a
block takes out of the tree, at a position that the wallet has, is
spent. It remembers the last 1,024 blocks that it went through: so
when the chain goes over to another branch, the blocks that are no
longer of the chain are taken back, with what they paid the wallet
and what they spent of it. Where the blocks are not had (the chain
began again from a proof, past where the wallet had come to), it
reads every output of the chain, and takes each that is paid to one
of its keys: an output says what it is paid to only by its
commitment, so each output is tried against each key.

What it says of itself follows, of itself, with nothing asked of the
user:

- **A block taken back that had a payment of the wallet's** has the
  payment be sent again (as the node pools it again from its shelf,
  if it still holds): its row says "sent", and what it spends is held
  by it, not the wallet's to spend twice. When a block of the chain
  that is kept has it, its row says that block. One whose inputs went
  with the blocks taken back can never be on this branch: its row says
  "given up". But the chain may come back to a branch that has it, as
  a miner may have one that the node did not take: so the wallet keeps
  what it gave up (64 at the most) for as many blocks as it can take
  back, in its file, and a block that has one all the same has its row
  say that block, its payment proven, and what was signed in its place
  of the same coins given up in its turn. (The wallet remembers what
  landed for as many blocks as it can take back, in its file.)
- **A block taken back that paid a slate the wallet answered** has the
  slate be waited for again: its row says "in a block that was taken
  back", and then the block that has it again.
- **What the blocks taken back paid it**, as a miner's blocks do, is
  gone from `balance` and `outputs`.
- **Read from every output** (a node that began from the chain's
  proof, or `scan`): each payment that it sent and each slate it
  answered is found in the block that made what it made, as following
  the blocks would have found it; what it sends that no block has is
  still sent. One all that it made of which was spent since, it finds
  in no block: which block had it is not known, the blocks not being
  had, and its row says "in a block, no later than block N". So too
  with one that it gave up, that a block has all the same: found by
  what it alone made, or, where what it made is spent since, by what
  it spent, which was the wallet's and is spent now; never by an output
  alone, which another may make the same. Where nothing that it made is
  found, its row says "in a block, no later than block N".

A block has no transaction whole, its signatures being in its proof:
so a payment of a block taken back is had whole by the wallet that made
it, and nobody else. The node gives it to its pool again as soon as its
wallet comes to the chain that is kept ("Transaction …, of a block taken
back, is given again"), and tells of it as of any.

This is held to in scenarios that run as a node is run: a node away
for fewer blocks than the proof is taken for, and for more, stopped as
it comes back and started again; and two that part, each mining, and
come together. Each is slow, and runs apart from the quick tests
(`server::scenarios`, in [`scenarios.rs`](../src/scenarios.rs)); each says how long its node took to come
back, and the longest that its chain stood still meanwhile, which is to
be under two seconds. As run here: 200 blocks in 1.2 s; 400 blocks, by
the proof, in 1.4 s, standing still 0.6 s at the most.

What they found, besides what is above, is fixed:

- **Headers that one answer of many did not bring** were asked for
  again a second at a time, after two seconds. They are asked for again
  as parts are, once the peer has taken as long as it takes to answer
  (twice the time, half a second at the least), looked at every
  hundredth of a second. A node that was to begin from the proof waited
  on that.
- **The blocks after the one begun from** were asked for at the next
  second. They are asked for as soon as it is begun.
- **A node told to stop** at its prompt stops all its threads, which let
  go of its store and its wallet: what it is to keep is kept first, and
  that it has stopped is told once it is.

**Paying.** The wallet spends all that is unspent of as many of its
keys as it must, those that hold the most first, each by one
signature; pays what is asked; and pays the rest to its current
key. The transaction is given to the node as one that is put in its
directory is: taken into the pool if it would hold, and told of to
the peers. What it spends is kept as sent, and is not spent again
while the transaction waits: it stays sent until a block has it or it
is taken back (`cancel`), whether a pool holds it or not. The wallet
keeps the transaction as it was signed, and gives it to the pool
again when the node starts, since a pool is not kept from one run to
the next (and `resend` gives it again at any time). A payment is made
only by a slate, by file (`send`) or online (`pay`): the prompt has
no command that pays the hash of a key given to it.

**Fees** ([`pool`](../src/pool.rs)). None of this is a rule of the
chain: it is what a node asks before it holds a transaction and
passes it on, and what its miner puts in a block first.

- A fee is so much a unit of a transaction's weight: an input weighs
  one (an input under a policy, one for each key that signs for it),
  an output three, a commitment to a name three, a reveal four, an
  update one, a sweep one. An output weighs more because every node
  keeps it for as long as it is unspent, where a signature is proven
  once. A transaction pays at least 25,000 base units a unit (a
  payment of one input, an output paid and one of change, weighs
  seven: 0.0000175 coins), and makes no output of less than 25,000.
- A transaction that spends what one of the pool spends takes its
  place, and that of any other it is at odds with, if it pays at
  least what they pay together and 25,000 a unit of its own weight
  besides. This is how a payment is sped up (`bump`: the same, with
  the fee taken from its change) or taken back (`cancel`: what it
  spent, all back to the wallet). What it adds keeps anyone from
  having the network pass on replacements for nothing. A reveal is
  signed by nobody, and an update not with its transaction, so anyone
  may copy one into a transaction of their own. Of two that have the
  same reveal or update, the pool holds the one that pays more for
  its weight, by 25,000 a unit, counting as nothing one that no block
  has beside others (of more than two reveals, with a commit, or with
  another name; not one of many inputs, which a large block has):
  not the one that came first. The one put out is kept aside (the
  first four of a name to come, so that later copies do not put out
  the maker's; 256 in all, the names that have the most kept giving
  way first) and had again, the best for the name first, if the other
  is let go and it still holds. Two that have to do with one name otherwise, as another's
  reveal of it, are not held together, and the first holds. One that
  takes the place of a reveal or update by spending what it spends
  keeps it, and counts for no less for that name.
- The pool holds 64 MiB. A full pool puts out what pays least for its
  weight, for what pays more; the least it takes then rises to what it
  put out paid and the increment, and falls by halves back to the
  floor, a half every twelve hours (sooner, while the pool is less
  than half full). The oldest 4 MiB of transactions that the reserve
  has room for (of its share of the largest body, by bytes, and not of
  this node's miner's inputs) are not put out, and are taken whatever
  is asked; one of more, or one that commits to a name, is never kept
  so, as the reserve never has it.
- A miner puts first in each block what pays most for its weight,
  however large; then gives a tenth of the block besides (of its
  inputs, and of its bytes) to the transactions that have waited
  longest, oldest first, whatever they pay, but for those that commit
  to a name: a block has one commit, which goes to the one that pays
  most, so that commits at the floor do not have every block's one
  after another. The rest goes to what pays most for its weight. So what pays only the floor is in a block in
  time, however full the pool; and one that is more than this miner's
  block has room for beside others is in one alone once nothing pays
  more, and pays for that. A transaction that has no room, of inputs,
  bytes or the leaves of the proof, is passed over for one that has,
  however many are: that is this miner's own limit, and a miner that
  proves more has it.
- A transaction that has waited fourteen days is let go, and its id
  refused for as long again.
- The pool remembers, of the transactions that went into blocks,
  what each paid and how long it waited, and says from that what a
  payment is to pay to be in a block within a block or so, an hour,
  or a day: the least rate at which, of twenty or more that it saw
  at or above it, 85 of a hundred went in in time. While what the pool
  holds would fit a block, it says the floor. A payment with no fee
  said pays what is said for a block or so.

**Taken back, and sped up.** What takes another's place spends the
same outputs, and so signs again, with a one-time key of each key
that it spends that has not signed: a payment may be taken back or
sped up seven times, the last told of as the last. A replacement
that the node does not take is given up, and the payment is as it
was. What a block has is not taken back; a payment begun and not
signed is given up, and one that was to come is waited for no
longer.

**The list** (`txs`). The wallet keeps a row for each thing it did or
was paid by a slate it answered: a payment sent, begun or signed; a
payment to come; an operation on a name; and a cancellation or a
bump, with the row it took the place of. A row's number never
changes, and its state follows what becomes of it: begun, sent (in
the pool or not), in a block, given up, replaced by another, or in a
block that was taken back. What a block pays the miner is not a row
(`outputs` has it).

**What is coming, and what is leaving.** The wallet keeps, besides
what it has, what is in no block yet: its own transactions, each
with what it pays others and what it pays back to the wallet; and
the slates that it answered, each with the key that is to be paid and
the amount. `balance` says what can be spent, and then, where there
is any: **pending**, what its transactions pay back to it;
**unverified**, what the slates that it answered are to pay it, which
whoever began a slate may never pay, so that it is told of and not
counted on; and **locked**, what its transactions spend. When a block
has a transaction of the wallet's, or pays a key that it answered
with, that is told (`Sent 3: transaction … is in block 12`, in the
main log alone; `Received 3 to this wallet: in block 12`, at the
prompt too). A slate answered and not paid in
1,008 blocks is no longer told of as coming. All of it is in the
wallet's store, with each transaction as it was signed and the list.

**Paying by a slate.** Two wallets may agree a payment by passing a
file between them ([`slate`](../src/slate.rs)), with no address
given beforehand. Whoever pays begins it (`send`): the slate
says the amount and what is to be left, and the wallet remembers
that it began it. Whoever is paid answers (`receive`): the slate
then has the hash of a key that the wallet makes for it, and the
memo to pay it with, and the wallet holds the key from then on as
given, so that each payment is to a key of its own. Whoever pays finishes it (`finalize`): the wallet pays that
key, if the slate is one that it began and has not finished, of the
amount and the fee that it began it with. So an answer pays once,
and cannot be made to pay more than was meant. A slate's file is
named so: `send`, `receive` and `finalize` take no file whose name
does not end in `.slate` (`pay.slate`, answered as `pay.answer.slate`),
so that one that is given what is meant for another command, as an
address to `send`, writes nothing.

Nothing is set aside between the first step and the last: what is
spent is chosen when the payment is finished, so a slate that is
never answered holds nothing. A slate is text, to be kept in a file
or copied (a line that begins it, its bytes as digits, a line that
ends it, with four bytes of their hash at the end): it says nothing
of what the paying wallet has, and holds nothing secret, but whoever
can change an answer on its way can have another key paid. How it is
carried is for the two who agree it.

This is the prototype's three commands, and not its slate: there the
slate has the whole of the transaction, with what it spends set
aside from the first step, and the two wallets may reach each other
through the network. Here it is a file, and what it says is the
least that the two need of each other.

Run as two processes at terminals, with the prover: `send-file
250.5 0.5` at the node that mines, `receive` at the other, and
`finalize` at the first: in both pools, and in the next block, after
which the other wallet had 250.5. `finalize` of the same answer
again: refused.

**Names.** The wallet takes a name by the two transactions that a
name is taken by, each of which spends something of the wallet's and
pays it back but for what it leaves, since an operation is paid for
by the transaction that has it. `name-commit` holds a key of the
wallet's to own the name, which is never what the wallet is paid to,
and commits: the salt is of the seed, the name and that key's
number, so that the file has all that the reveal wants. When a block
has the commitment the wallet knows where it lies (it is an output,
of no amount), and `name-reveal` registers the name. `name-update`
puts the name under another key of the wallet's, and `name-give`
under a key that another wallet gave out for it (`key`), which is how a
name passes from one wallet to another: the key that owned the name
signs, with a one-time key that is kept as used first, as for any
signature. The wallet that is given a name sees the block put it
under a key of its own, has to do with the name from then on, and is
given that key out again.

Unless another is said, a name stands for the wallet's address online
(`address`), and is paid as the address is: by a slate that passes
through the relays, answered with a key made for it. A name is no key
to be paid. One that is given stands for what it stood for until the
wallet that it is given to says otherwise. (The prompt does not pay a
name yet.)

Whose a name is, the wallet does not keep: it keeps the names that it
has to do with, and asks the chain. So a block that is taken back
takes nothing of that with it, but where a commitment lies.

Run as two processes at terminals, with the prover. At the node that
mines: `name-commit alice`, in the pool beside a payment and in one
block with it, the commitment at position 6; `name-reveal alice 0.5`
in a block two on, and `names` said that the name was the wallet's,
under its key 2, and stood for its key 3. At the other node:
`name alice`, and `send 5 @alice`, which the first wallet had in an
output of that key a block later. `name-update alice` at the first
(under its key 9, standing for its key 10), then `name-give alice`
to an address of the other node's: whose `names` then had it, whose
`address` was another, and whose own `name-update alice` the pool
took. Stopped and started again, the other node's wallet had the
name still.

**Policies.** A policy is shared by those who may spend under it,
and the chain has its root alone: so it is written down, in a file
that each of them keeps ([`terms`](../src/terms.rs)). A line is a
leaf, and a leaf is its conditions, each a word and what it is of:

| written | condition |
|---|---|
| `signed N KEY...` | `N` of these keys sign the transaction |
| `lock HASH` | the secret is shown that this is the lock of |
| `after HEIGHT` | the block's height is at least this |
| `older BLOCKS` | the output was made so many blocks before |
| `state NUMBER` | the state that the spend says is above this |
| `outputs KEY:AMOUNT...` | the transaction's first outputs are these |
| `rebind N CHANNEL KEY...` | `N` of these keys sign the channel, the outputs and the state |

**Policies and channels are supported, but the wallet has no commands
for them, and none will be built.** They are in the chain's rules, and
the node takes, relays and mines what spends under them as it does any
transaction, if it would hold in the next block. Making a policy,
paying to one, spending under one, and keeping a channel (opening it,
signing its states, watching the chain for an old one, closing it) are
for another wallet, which gives what it makes to the network as any
peer does. Such a wallet
is to know two things of this node:

- **What cannot hold yet is not kept.** A spend whose height or age
  has not come is refused, not held until it has: it is given again
  when its time comes.
- **A later state replaces an earlier one in the pool as any
  replacement does**: by paying what the earlier one pays and more
  ([`Unwanted::Replacement`](../src/pool.rs)), whatever its state's
  number. Once the earlier state is in a block, the later one is
  rebound to its output and spends it before the earlier one's wait
  is over.

What is left of the wallet's part (`Wallet::hold`, `Wallet::sign`,
[`terms`](../src/terms.rs)) is used by tests alone. What follows is
how the commands that were here worked, and were run.

The wallet keeps no policy and no output under one. Its part is its
keys: `policy-key` gave the hash of one that is held for a policy,
as a name's is, and `policy-lock` a lock with its secret. An output
is put under a policy by paying its root, which `policy FILE` says:
`send AMOUNT ROOT`, as any payment. The same command finds the
outputs under it, by trying each output of the chain against the
root, since an output says what it is paid to by its commitment
alone.

`policy-spend` makes the transaction: the input, with the leaf that
is shown and the hashes beside it; the outputs that the leaf's
covenant names, if it has one, which the policy is then held to;
the outputs that are said (`to`), which a channel's keys sign; and
what is over, to the wallet. It says first if the leaf cannot hold
yet whoever signs (a height not come to, a secret that does not
open the lock, a state not above the leaf's), before a one-time key
is used on it. Then the wallet signs with each key of its own that
the leaf lists, while more signers are wanted. If none are wanted
after that, the node has the transaction. If some are, it is written
to a file as text, as it is in a block with the signatures that it
has: and `policy-sign` at another wallet signs with that wallet's
keys, and gives it to its node or writes it back for the next.

A key that signs a transaction uses a one-time key that has not
signed. One that signs a channel's state uses the one-time key of
that state's number, which is the rule: so a key of the wallet's, of
sixteen one-time keys, signs the states below sixteen and each once.
A channel of more states wants keys of more, which the wallet does
not make.

Run as two processes at terminals, with the prover. A policy of two
leaves, written with a key of each wallet's (`policy-key`) and a
lock (`policy-lock`): both keys, or the second with the secret. Its
root paid twice from the node that mines, 300 and 200, both in one
block: `policy` at the other node listed them, at positions 3 and 5.
There, `policy-spend` of the first by the secret, leaving a coin:
taken by both pools, mined in a block of 85.4 s (beside another
prover on the machine), and that wallet had 299. At the first node,
`policy-spend` of the second by both keys, paying 50 to an address
of the other's: signed with one key and written to a file;
`policy-sign` at the other node said what it paid, signed, and gave
it to its node, and a block later that wallet had 349 and the first
had the 149.5 that was over. Neither data directory has a directory
for transactions any more.

**The store.** The wallet is kept in a store of its own
(`<data-path>/wallet`), of the kind that the chain is kept in
([`store`](../src/store.rs)), and not in the chain's: so that a store
of the chain that is taken away, to sync again, takes nothing of the
wallet with it. Each thing of the wallet is a key of a table of it:
its secret, the height it has come to and whether it was made again;
each key, by its number, with its nonce and, if it was found again,
the one-time key it began with; the blocks it went through, by
height; each output, by position; each payment begun, each name,
each slate answered, each transaction being sent, each row of the
list, and each commitment to a name that it found and knows no name
of. When the wallet changes, what is other than it was is written,
in one transaction that is on the disk before the change is gone on
with (before a signature of a one-time key that it keeps as used is
made known): so what is written for a block a miner's wallet is paid
by is that output, and not all the wallet. A store is one node's
while it runs: the file is locked, and a second node that would open
it is refused. It is made for its owner alone to read (0600), under
another name, and given its own once all of the wallet is in it. The
logs are made so too, as the main log tells of the wallet's payments,
and one that is there already is made so when it is opened; one that
the node cannot make so, being another's, is not written to.

**Every form is the first.** What the node keeps and sends is of one
form, numbered 1 where it has a number (a store's layout, the table of
the work, the protocol): until the network begins, a change of one is
made by making the network again, with its stores, tables and wallets
made anew, and nothing is read of a form that was before. The
wallet and the chain are two things that threads share: a thread
that has both takes the wallet first.

Run as two processes at terminals, with the prover. A node that
mines, started with no key to mine to: after two blocks its wallet
had 3,000 coins in two outputs, each paid to another key. `address`
at the other node, and `send 250.5` to that address with half a coin
left: taken by both pools, mined in a block of 32.1 s, and the other
node's wallet had 250.5 in one output, as the first had what was
over in another. A hundred sent back from that node, which does not
mine, to an address of the first: mined two blocks on, and both
wallets had it. Both stopped at their prompts; the first started
again, and its wallet had what it had.

What is not there:

- **The seed is in the file as it is**: no words to write it down
  as, and no password over it. Whoever has the file can spend.
- **A wallet made again from its seed alone** would not know which
  one-time keys had signed, nor which keys were paid to and spent:
  it is not offered. (The prototype's answer is to sign, for what
  is found by reading the chain, with the half of a key's one-time
  keys that a wallet never uses otherwise.)
- **The pool is not kept** from one run of a node to the next: the
  wallet gives its own transactions to it again as the node starts,
  but what the pool saw go into blocks, which it says fees by, is
  gone, and it says the floor until it has seen enough again.
- **Reading every output** tries each one's memo, and each against
  every key that the wallet has: a wallet of many keys is long about
  it on a long chain.
- **A commitment that the wallet lets go** (it commits again to a
  name whose commitment is in no block yet) may be mined all the
  same: it is then nothing of the wallet's, and is swept in its
  time.
- **The record of a name has 12 bytes for its owner**, of 32: the
  first 20 are the wallet's memo, by which it finds the name again.
- **Whoever signs a transaction from a file** is told what it
  spends and pays, and signs: there is no asking first.
- **A policy's outputs are found by reading every output**, each
  time: the wallet does not follow them, and they are not in what
  it says it has.
- **A channel's keys are the wallet's own**, of sixteen one-time
  keys: fifteen states. And a key that signs transactions and
  states both may use for the one a one-time key that the other
  wants later.

### How a block is fetched

A block is its transactions and the chain's proof: some 410 KiB
where the transactions are few, since the proof is nearly all of it,
and up to some 3 MB where they are as many as may be. It comes in
parts, each a datagram, asked for of one peer. The peer keeps
nothing of who asks: it sends what it is asked for, at once.

As it was first built, a part was 1,024 bytes under 92 of heading,
sixteen were asked for at a time, and the next sixteen when those
had all come. Two nodes on one machine showed nothing wrong with
that: a block was taken 22 ms after it was mined, in twenty-six
askings. But each asking is a journey there and back, so a block
that is full is some 180 of them: a minute and a half by a
satellite, whatever the link carries. And a part that was lost held
the block for two seconds, after which the sixteen were sent again.

**How much is asked for at once is set by what comes**, and is kept
for each peer ([`sync`](../src/sync.rs)):

- It begins at 64 parts, and is twice as much after each asking
  that came whole, up to 512.
- After an asking that lost more than one part in thirty-two, it is
  what came of that asking: and from then on it is raised by a
  sixteenth each time, above what the way was seen to bear, and not
  doubled.
- An asking that lost less is held to have come whole. A way that
  loses a part now and then whatever is sent, as one by a satellite
  does, is not one that bears less: to halve for every loss, as a
  connection does that takes each for a sign of crowding, would
  leave such a way asked for little, for ever.
- What is known of a peer is kept from block to block. Blocks and
  pieces of the outputs that are asked of one peer together share
  what is asked of it at once.

**What did not come is asked for again alone**, as runs of parts in
the next asking, with what has not been asked for after it. A peer
sends the parts in their order: so when the last of an asking has
come, the others are lost or a moment behind, and are waited for 20
ms. Where the last has not come, the asking is over when nothing
has come for twice the time that the peer takes to answer (between a
tenth of a second and four seconds), which is measured for each
peer, from an asking to its first part. An asking that nothing at
all comes of is waited on for two seconds, as before, and says
nothing of the way. A node looks at what it is asking for a hundred
times a second.

**The messages** ([`message`](../src/message.rs)). GET_PARTS and
GET_STATE ask for up to sixteen runs of parts, 512 parts in all,
and give what they ask for a tag, a number of the asker's own. A
PART has that tag in the stead of the thirty-two bytes of what it
is a part of, and the first eight bytes of the whole's hash in the
stead of all of it: 44 bytes of heading where there were 92, so a
part is 1,152 bytes in a datagram of 1,196.

Tried over ways that are made up, a full block of 2,400 parts:

| the way | askings | how long |
|---|---|---|
| nothing lost, a tenth of a second there and back | 7 from a peer's first block, 5 after | 0.7 s, 0.5 s |
| by a satellite: 0.6 s there and back, one part in a hundred lost | 8 | 4.9 s (as it was: more than 100 s) |
| lets a hundred parts through of each asking | 25 | what is asked for comes to 100 and stays within 6 of it; 94 parts sent for nothing, one in twenty-five |
| one part in ten lost (300 parts) | 8 | all of it comes, 33 parts sent again, asked for by 26 at a time at the end |

Run as two processes on one machine, ten blocks of some 364 parts:
the first in three askings (64, 128, 171), the second in two, and
each after it in one, taken 23 to 43 ms after it was mined, as
before. What is sent is 3.8% more than the block, where it was 9%.
(In another run, with other provers busy on the machine, an asking
for 365 parts at once lost 162 of them, the datagrams coming faster
than they were read: what was asked for at once came down to what
had come, and the block was taken a third of a second after it was
mined. That is what the setting by what comes is for: a machine's
own buffers are a way that bears only so much, too.)

**Over a way that is slow**, the same was tried with the way's rate
in it: each datagram taking as long as its bits take, one behind
another, and those that find too many waiting let fall. One block at
a time went well from the first. Four at once, as a node asks that
is behind, did not, below a megabit or so: at 200 kbit/s eight
blocks took nine times what their bytes take, with nine times the
parts sent, and at 64 kbit/s they never came. A block's parts wait
behind the other three blocks' on such a way, for longer than
anything was waited for: so they were asked for again, which put
more behind them, and after three such askings the block was let go
with all that had come of it. Three things were wrong, and are other
now:

- **While anything comes of a peer, nothing of that peer is
  overdue.** What an asking waits for, before any of it has come, is
  counted from the last thing that came of the peer, whatever it was
  a part of.
- **An asking is known for answered when a later one is.** A peer
  answers in the order that it is asked. Each asking has a number,
  which is in the tag that its parts carry: so when a part comes of
  an asking that was made after this one, this one has had all that
  it is to have, and what has not come of it is asked for again at
  once, with no clock in it. The number also keeps a part that
  answers an earlier asking from being taken for the first of a
  later one, when the peer's time to answer is measured.
- **No more is asked for at once than comes in four seconds**, at
  the rate that parts are seen to come at. On a way of 64 kbit/s
  that is 24 parts and not 512: what the peer sends at once does not
  hold up, for a minute, whatever else it has to say, among which is
  that it is still there.

With those, over ways that are made up:

| the way | a block of 410 KiB | a full block | 8 blocks of 410 KiB, 4 at once |
|---|---|---|---|
| at best, by the rate alone: 2 Mbit/s | 1.7 s | 10 s | 14 s |
| satellite: 2 Mbit/s, 0.6 s there and back, 1% lost | 4.2 s | 15 s | 16 s |
| 3G: 1 Mbit/s, 0.2 s | 4.1 s (3.5 at best) | 23 s (20) | 28 s (28) |
| EDGE: 200 kbit/s, 0.5 s, 1% lost | 20 s (17.5) | 115 s (100) | 140 s (140) |
| the same, with no more than 30 datagrams waiting | 33 s | 186 s | 140 s |
| 64 kbit/s, 0.1 s | 56 s (55) | 323 s (314) | 437 s (437) |
| GPRS: 40 kbit/s, 0.8 s, 1% lost | 103 s (87) | 617 s (502) | |
| 9.6 kbit/s, 1 s | 404 s (364) | | |

So whether a node on a slow way keeps up is a matter of the way's
rate against the chain's, and no longer of how blocks are asked for.
A block comes every 600 s. One of 410 KiB takes 404 s of them at
9.6 kbit/s: such a node keeps up with blocks that are nearly empty,
with two thirds of its way taken. A full block, some 2.5
MB as it is sent, wants 34 kbit/s the whole time: a way of 40 kbit/s
falls behind (617 s to a block), and one of 64 kbit/s keeps up with
half its time to spare. A node that begins from the chain's proof
has the 144 blocks after it to fetch besides, 59 MB where they are
nearly empty: four minutes by the satellite, three quarters of an
hour at 200 kbit/s, two hours and more at 64 kbit/s.

What is not there:

- **Headers are asked for sixty-four at a time**, and the next
  sixty-four when those have come: a hundred a second by a
  satellite, so eight minutes for a year of them. They are 12 MB a
  year, and checking each one's work is as long again.
- **A peer does not space what it sends.** An asking for 512 parts
  is 512 datagrams one behind another, and what holds them on the
  way is found by losing some.
- **The buffer that datagrams wait in to be read** is the system's,
  as it gives it: some 200 KB. It is not asked to be more, which is
  the system's own call.
- **One peer for a block.** A block is not fetched from several at
  once.
- **Nothing of this was tried over a real way that loses**, which
  wants the system's leave to make one: only over ways made up in
  the tests, and between processes of one machine.

### Nothing long with the chain held

The chain, what is being asked of the peers, and the pool are one
thing that the node's threads share, one at a time. The store is not
like that: it is written by one thread and read by any number, each
from the store as some commit left it, and a read waits for no
write. But what a thread does about a message it does with the chain
held, and while it is held every other thread that has a message of
the chain waits: and a thread that waits is not reading the socket.

Measured on three nodes of one machine, some of what was done so was
long: the work of a header, 7 ms, and so 30 to 190 ms for a message
of four headers with the others queued behind it; the proof of a
block, checked when its last part came, 13 to 60 ms; a block read
and hashed again for each asking where several were asked for
together. A node fetching four blocks at once had thirty-one parts
wait more than 5 ms, over a second in all, and lost datagrams
meanwhile, there being nobody to read them.

Those are done now by the thread that the message came to, before it
takes the chain, or after it has let it go:

- **A header's work.** Which headers of a message are worth it is
  asked of the chain (not known, after a known one, with a claim
  that meets the target: two hashes). The work is done, and the
  chain is told what it came to as the headers are given.
- **A block's proof.** It is checked against what the header
  states, and against nothing of the chain as it is. A block whose
  parts have come is had and waits: the chain does not go over to
  it, or past it, and it is neither kept nor given to others, until
  the thread that had its last part has checked the proof and told
  the chain. A miner checks its own block's proof so, before it
  gives the block.
- **The parts of a block.** They are given from the block as it was
  read for whoever asked last, of the last eight: found with the
  chain held for no longer than it takes to say where the block is,
  and read from the store without it.

The threads take the messages of one answer in whatever order they
come to them, and now the first to be done is not the first that
came: a message of four headers whose work is quick to refuse, or is
done sooner, is taken before the one before it. So headers that were
asked for and come before their turn are kept for their turn, where
they were let fall and asked for again two seconds on: and their
work is done meanwhile, though the header before them is not known
yet. And a node that is to begin from a proof begins as soon as the
outputs are kept, not at the next second.

Run as three processes, with other provers busy on the machine: of
the follower's parts and the late node's, none waited: the only
messages that took more than 5 ms were those whose own work or proof
it was, eighteen in all. The late node asked once for its ten
headers, and had begun from the proof one second after it started.

The rest of what was done with the chain held and was not short by
its nature was then measured, by having every taking of the chain
say how long it was held for, and each was moved out the same way:
by copying out what is wanted, which is little, and doing the work
on the copy.

| | held, before | now |
|---|---|---|
| a miner makes the block that it is to mine | 19 ms, and 78 at the most | under 1 ms |
| a miner gives the block that it mined | 15 ms, 46 at the most | 2.4 ms, 8 at the most |
| a transaction is taken into the pool | 5 ms | under 1 ms |
| the wallet follows the chain | 1.6 ms, more with every output it has | under 1 ms |
| a piece of the outputs is made for a node that begins from a proof | 11 ms, and 69 once | under 1 ms |

- **The block that a miner is to mine** is made from the chain's
  last block as it is copied out ([`Tip`](../src/chain.rs)): its
  header, the outputs and the names, of which a copy is of what is
  in mind and no more. What the pool has is chosen, the prover is
  asked how much of it a proof holds, the block is made, and the
  proof of the block before is read, all with the chain let go.
  And its own header's work is told to the chain as any header's
  is.
- **A block's proof is checked** by the thread that the block came
  to, and nothing else of the block is: its proof stands for its
  transactions' signatures and rules, which are not in it ("A block
  is what it spends, makes and names", below). A transaction that
  comes of a peer, or from the prompt, is held to the rules of the
  next block, its signatures checked, against the last block as it
  is copied out, and the pool takes one that held with no more than
  a look at what it has: unless the chain has gone on meanwhile.
- **The pool is gone through**, when the chain has another last
  block, on a copy of what it held, which is of where the
  transactions are and no more. The pool is then made what that
  came to, with whatever it took meanwhile.
- **The wallet follows** what is copied out for it
  ([`Seen`](../src/chain.rs)): the ids of the chain's blocks from
  the first that the wallet remembers, where each block is to be
  had from that it has not gone through, and the outputs and the
  names. It reads the blocks, and every output where it must, with
  the chain let go. So do the prompt's `scan` and `policy`.
- **The outputs as they were after a block** are come to by taking
  back the blocks since, on a copy, with what takes each back
  copied out with it: and the piece that is asked for is made from
  that. They are kept for the next asking with the blocks that
  were last asked for, apart from the chain.

- **A block is applied to a copy** of the outputs and the names as
  they are after the block before it ([`Tip::ahead`](../src/chain.rs)),
  by the thread that checked its proof and its signatures, or by
  the miner that made it: the outputs that it spends taken out and
  those that it makes put in, with the hashes of the tree above
  them, what takes the block back, and what is to be kept of the
  change. Some 110 microseconds a transaction: 7 ms for a block of
  sixty, and so a fifth of a second for a full block of two
  thousand. The chain is then given what that came to, and when it
  comes to the block it takes it for its own: if the block is the
  one that was applied, its proof and signatures are checked, and
  the state is the one that was copied, which it knows by the
  number of the last change. With the chain held, the follower in
  the test of a node under load (below) was 7 ms about a block of
  sixty and is now 0.1 to 0.5, and the miner 40 microseconds.

  If the chain was set over the store between the copy and the
  giving, what came of the copy is set over the store too: it has
  all that the chain had and more in mind, none of it put after
  the change that the store has all up to. If the state has
  changed at all, what came of the copy is let go, and the chain
  applies the block itself, as it does a block that is not the one
  after its last: one of another chain, or the second of two that
  wait at once, as when a node is catching up.

What is done with the chain held still:

- **A block that is not the one after the last is applied**, as
  above: when the chain goes over to another, or a node that is
  behind has several at once.
- **A block is put together to be kept**, from its transactions
  and its proof, when its proof is found to hold: the whole of it
  is written out again as it came.
- **The parts of a block are put together and hashed** when the
  last comes: 1.6 ms, and 9 at the most.
- **What is copied out** when the chain has another last block: 4
  ms once, of which most is the block itself.

And datagrams are still lost where they come faster than they are
read, as a whole block's do at once on a machine whose cores are all
busy: the threads that read the socket are those that do the work.

### A node under load

A public node is to bear some twenty transactions a second, and more
in bursts, with the blocks coming and its peers asking what peers
ask. There is a test of it, which is left out of the tests that are
run at every change, as the slow ones are:

    cargo test --release --lib -- --ignored --nocapture server_load

Two nodes are run, on this machine. One mines, a block every two
seconds or so, and is given **fifty transactions a second for twenty
seconds**: more than its blocks hold, which are of sixty, so that
its pool grows as a public node's does when more comes than is
mined. The other is the node that is tried. It follows the first, so
every transaction comes to it as one does from a peer (HAVE,
GET_PARTS, PART) and every block likewise. The blocks have proofs
that are of nothing, and cost what a chain's cost: 400 KiB, which
is some 350 datagrams, and 30 ms to check. And six sockets are its
peers: each asks it one thing every twentieth of a second, a PING,
GET_HEADERS, GET_PARTS of a block, GET_STATE, or GET_PARTS of a
transaction that it was just told of, and every second makes itself
known anew with a HELLO and a GET_PEERS, as a node does that has
just heard of it. Each times its answers.

What is printed is how long a transaction took from the one node's
pool to the other's, how long a block took from being mined to
being the node's last, what each peer had to wait for each kind of
answer, and how long the node says it was about each kind of
request. And the test holds the node to bounds that are wide of
those: 99 of 100 transactions there in half a second, blocks in
three quarters of one, answers in a quarter, 95 of 100 askings
answered, and no transaction lost.

The first time it was run, it found the node wanting:

| | as it was | now |
|---|---|---|
| a transaction, from the one pool to the other: 99 of 100 within | 307 ms | 2 ms |
| a block, from mined to the node's last | 880 ms, and 1,170 as the pool grew | 51 ms, 59 at the most |
| GET_HEADERS answered: 99 of 100 within | 92 ms | 3 ms |
| GET_STATE answered: 99 of 100 within | 495 ms | under 1 ms |
| a block of sixty applied, with the chain held | 97 ms | 7 ms, and then 0.3 ms: it is applied to a copy |
| the pool gone through after a block | 1 s, for 600 held | 13 ms, for 500 |

All of it was of four things:

- **The hashes of the tree were read from the store one at a time,
  twice.** A step of the tree wants the 41 hashes beside the way up
  from a leaf, and putting the leaf looked for the same 41 again;
  and of a tree with a few thousand leaves, most of those are of
  empty parts, which the store was asked for every time and had to
  go through its own trie to find wanting. Some 17 microseconds
  each, so 1.4 ms a leaf. Now the hashes are looked for once a step
  ([`Tree::put_beside`](../src/tree.rs)), and what reads the store
  keeps each hash that it has read, or found not to be there
  ([`Stored`](../src/chain.rs)): what one commit left is never
  other than it was, so that is kept for as long as the reader is,
  which is until the next commit. No more than 32,768 of them, some
  three megabytes.
- **The pool went through the tree for every transaction**, when it
  took one and again for each that it held when a block came, to
  find whether it held: 1.5 ms each. Whether a transaction holds is
  a matter of the outputs and the rules, and the tree says nothing
  more of it ([`Outputs::tried`](../src/outputs.rs)): 25
  microseconds each.
- **Signatures were checked again that had been checked.** Those of
  every transaction in the pool, each time a block came; those of a
  block's transactions that the pool had already, to the last byte;
  and those of the miner's own block as it made it.
- **The outputs as they were after a block were made by every
  thread that was asked at once**, each at as much cost as the
  first. Now one makes them, and another that is asked meanwhile
  gives no answer and is asked again, as it is when a datagram is
  lost.

What it leaves to be looked at: that the transactions are given at
an even fifty a second, by one peer, where what comes of many peers
comes unevenly and is told of by each; and that its blocks are of
sixty transactions, where a full one has two thousand.

### Peers that misbehave, serving at a pace, and the pool kept

**Strikes and bans.** A peer that sends what no honest peer sends has
a strike against it ([`Peers::strike`](../src/peers.rs)):

- a header refused for its height, time, target or work;
- among headers asked for, one that does not go on from the one before;
- a part of what was asked for that is longer than any such thing may
  be, of another length or hash than its first part said, or past the
  last part;
- a block, transaction, consensus file or sealed message that is not
  the bytes of the hash it was asked for by;
- a block that is no block or longer than any may be;
- a piece of the state that does not agree with its root;
- a transaction that is unsigned, not whole, or pays out other than
  it takes in. A transaction that merely holds no longer, or not yet,
  is no strike: an honest peer may send one;
- leaves that are not those of their block's header;
- an announcement that is forged (not signed by the keys in it, or with
  a certificate of another wallet), or that is not of the wallet, number
  or way that the peer said it was. One that has run out, or of a name
  that stands for another key now, is no strike: an honest peer may
  give that.

A block whose proof does not hold, or that does not hold once it is
applied, is no strike: a block whose header's work is done, and that
is what its header says it spends and makes, is passed on before its
proof is checked and before it is applied, and its peers are told of
it then, if it is the next block of the chain
([`Chain::held`](../src/chain.rs)). So it is on its way to the peers
of each node in the time it takes to send, and not that time and the
time to check it and to apply it besides. An honest peer may so pass on
a block that it then finds does not hold: it gives it no more, and
whoever had it of that peer does not ask that peer for that block
again, while another can be asked.

What fails before a peer has shown its cookie is not struck against
it, as anyone may send that in another's name. A host whose strikes
reach `--ban-strikes` (5), with no more than ten minutes between one
and the next, is banned for `--ban-seconds` (an hour): its peers are
dropped, live and tried, and none of it is taken again until the ban
ends: it is told nothing but the answer to a HELLO, which any address
is given, and is not tried, though a peer tell of it. A host is an
address, of any port, except on the machine itself, where it is the
address and port. Seeds are never banned. A node that asks for the
peers is told of 64 of them, and in five minutes of the same 64, for
every node that asks, but for any that are peers no more: so the
whole of a node's peers is not had by asking again and again. What a
peer tells of is tried only where it is no nearer than the peer
itself: a peer of the networks that all can reach is not heard of
addresses of this machine (127/8), nor of the networks about it
(private ones, those of a link, a carrier's shared ones, and those set
aside for testing), nor of those that no node is at; a peer of a
private network is heard of the others of such networks, and one of
this machine of all. And none is told of to a peer that it would not
try so. Seeds and the peers the store has are tried whatever they are.
The HELLO that a node sends a peer it has, to ask it again for its peers
or to begin with it again, has a cookie of its own: the answer to it
makes no peer, and so one that came to the node, and was dropped,
does not come back by it as one that the node sought.

**Serving at a pace.** The parts of what peers ask for, which are most
of what a node sends, are not sent as they are made: they wait in a
line for each host ([`Serve`](../src/serve.rs)), and one thread sends
them, a host's part in turn, at no more than
`--serve-chunks-per-second` (8,192) in all, and after a while that none
went, no more than 32 at once. What waits is counted in askings, as the
reference counts it: the parts that answer one asking (one tag, to one
peer) are one job. No more than `--serve-queue-per-peer` (32) jobs
wait of one host, and 4,096 parts of one host: what is asked for past
that is not answered, and is asked for again as a lost part is. So one
peer that asks for much gets no more than its turn, and the node sends
no faster for it. No more than 262,144 parts wait in all, however many
hosts ask (as many as sixty-four hosts' full lines, some 300 MB). But
no place is kept by coming first: where as many wait, a part for a
host that has fewer waiting than another, by more than one, takes the
place of the newest of the host that has the most (of those not being
served now, which are about to be done); and where a host's line is
full, a part for one node behind its address takes the place of the
newest of the node of it that has the most. So hosts that keep much
waiting, however many, do not keep out one that asks for little. Headers that are asked for are not read where the host's line
has no room for them, as the parts of a block are not.

Not every host that waits has its turn at once: only the first
`--serve-peers-at-once` (8), in the order they began to ask, each until
it has had 2,048 parts (about a block) while others wait, or has nothing
more to be sent, and then the next. A host whose line is done keeps its
place for a second, as it may ask for what follows. Where 240 peers ask
a node for the same full block, a node that sent a part to each in turn
would have all of them get it together, after some fifty seconds, and
none could pass it on before; this way eight have it in about two
seconds, and send it on while the rest wait.

**Not mining while behind.** A block made on a chain about to be
replaced is work thrown away. So the miner waits while the outputs it
is to begin from are coming, and while a chain of more work is known of
of which it has not two blocks or more ([`Sync::behind`](../src/sync.rs)):
"Not mining: a chain ahead is coming in, to block N". But it waits no
longer than three blocks' time (ten seconds at the least) for any one
such chain, by its last header, and then mines on, "Mining again", until
a chain ahead with another last header is known of. Waiting wrongly
costs the network a miner; mining wrongly costs the miner its own work.
One block known of and not had is no reason to wait: it may be long in
coming, or not what its header says.

**The pool's size.** A pool holds `--pool-size` MiB of transactions
(64, unless the node is told otherwise; 8 at the least), every one
whole: so whatever a node tells of, it can give, and mine. A payment
is some 2.5 KB as it waits, its signature with it, and some 130 bytes
in a block, which has no signatures: so a block of a miner as it is by
default (60 inputs) is some 150 KB of a pool, and 64 MiB holds some 440
of them; a block as large as the chain takes (2 MB, some 15,000
payments) is some 38 MB, and 64 MiB holds less than two. A node that
mines such blocks is told more; a seed, which has no wallet and mines
nothing, may be told less. A node's pool is its own: what it is told of
it tells of as it comes, so a small one sends on what comes as a large
one does, and only holds less for less long, and asks more of what
comes while it is full. The oldest that a full pool keeps whatever they
pay are a sixteenth of it, 4 MiB at the most. And a block is taken to
have room for as many inputs as the most of the last day's blocks had
(60 at the least), for what a payment is said to pay to be in one soon.

What the pool asks, and how long a node waits on its peers, it is
told, else as here. A time is a number of seconds, or one and `ms`,
`s`, `m`, `h` or `d` (`90s`, `60m`, `12h`, `14d`); a size is a number of
bytes, or one and `k`, `m` or `g` (`256k`, `64m`, `1g`): so it is of every
option that takes either.

| setting | default | what it is |
|---|---|---|
| `--pool-size` | 64m | the transactions the pool holds, every one whole; 8m at the least |
| `--max-tx-size` | 256k | the largest transaction taken from a peer |
| `--min-fee` | 25,000 | base units a unit of weight that a transaction pays at the least; the least output follows it |
| `--weight-input`, `-output`, `-commit`, `-reveal`, `-update` | 1, 3, 3, 4, 1 | what each weighs, in a fee. The node's wallet weighs what it makes so, and makes no output under the least |
| `--fee-half-life` | 12h | what a full pool asks above the least falls halfway back in this |
| `--pool-expiry` | 14d | a transaction that has waited this long is let go |
| `--reserve` | 10 | of a block mined here, so many in a hundred for those that waited longest |
| `--ping-after`, `--peer-drop` | 30s, 90s | a peer quiet this long is sent PING; quiet this long, it is dropped (three PINGs between) |
| `--block-fetches` | 4 | blocks asked for at once |
| `--sync-peers` | 8 | peers that headers, blocks and a state are each asked of at once, as many as there are up to this |
| `--pass-over` | 10m | a block that does not hold, or never comes, is passed over this long |

A peer that has just come to be one is told at once what the chain is
at, and what the pool has: so a node that starts behind asks for what
it lacks at once, and not at the next second.

**The pool kept.** Every 30 seconds, if it changed, the pool is written
to `pool` in the data directory (to `pool.new`, then put in its place):
each transaction, with when it came. When the node starts again, each
is checked as one that came from a peer, and taken if it still holds,
with the time it first came, so it is not newer for having waited.

**The reorg shelf.** A transaction that a reorganisation knocks out of
the pool, as it spends what is no longer there, is not forgotten: it is
put on a shelf (1,024 at the most, and a quarter of the pool's bytes),
and when the chain moves again, each on the shelf that holds again goes
back into the pool and is told of to the peers. One that never holds
again falls off the shelf as newer ones come.

**Confirmations.** The wallet spends an output, and reveals a name
whose commitment is in one, only when it has `--min-confirmations`
blocks over it, counting the block it is in (6, unless the node is told
otherwise; the tests use 1). What is younger is shown as confirming,
with how many blocks it waits, and a payment that needs it says so.

**All of it.** `pay all …` and `send all …` pay all that can be spent,
less the fee, in one output with no change: of the keys that hold the
most first, each whose outputs there is room for in one transaction of
256 KiB at the most ([`Wallet::all`](../src/wallet.rs),
[`MOST_BYTES`](../src/wallet.rs)), as much as a node passes on by
default (`--max-tx-size`): some 110 inputs, as each is some 2,400
bytes with its signature. A key of more outputs is passed over (a
key's outputs are spent all at once). What is left out is said, with
what it comes to, and sending again once the first is in a block pays
it; if every key has more, that is said. A payment of a set amount
that would need a larger transaction is refused, with that said: send
less, or gather the outputs first. The chain has no limit on a
block's inputs, so a transaction of many inputs is mined by what it
pays, as any other.

**Paying itself.** `pay AMOUNT|all` to the wallet's own address (or a
name that stands for it, or a name under a name that it holds) is made
at once, with no slate, to a key of its own that is given to nothing
else ([`Wallet::pay_own`](../src/wallet.rs)): so a miner's wallet, paid
by block after block each to a key of its own, gathers its outputs, as
many at a time as one transaction that the nodes pass on has room for,
so in as few rounds as may be. By files it is `send`, then `receive` of that slate at the
same wallet, then `finalize`: only `receive` of a file answers a slate
that the wallet itself began ([`Wallet::answer_own`](../src/wallet.rs)),
on the row it was begun on, which is then of a payment to itself; one
that comes over the network of a payment that the wallet makes is the
payee's, and is refused as before. No row of a payment to the wallet is
made of either.

**The supply.** Nothing makes coins but what each block is given, and
nothing ends them but their being spent: so what is unspent is, to the
unit, what the blocks so far were given ([`issued`](../src/chain.rs)).
`supply` reads every output and says both, with how much is burned
(paid to the key that no key is), and says if they are not the same.

### A block is what it spends, makes and names

Section 2 has a block list what a node needs to keep the state and
no more, with its proof standing for the rest. What was built had
blocks carry their transactions whole: every input's key, amount,
position and signature, and every policy's leaf, conditions and
signers. An input was 2,373 bytes where it is to be 6, so a body of
two million bytes held some 800 payments of one input and two
outputs where it holds some 15,800 now. And a node that followed
checked every signature again, and every transaction's logic, which
the proof had shown. Now a block is as section 2 has it
([`Body`](../src/body.rs)):

| what | bytes | |
|---|---|---|
| a position spent | 6 | by an input, by an input under a policy, by a reveal of a name (its commitment), by a sweep |
| an output made | 60 | what it is paid to, the amount, its bytes: of no amount, a commitment to a name, which the first 32 bytes are |
| a record of a name put | 132 | by a reveal or an update: the record, and how many outputs were made before it |
| counts | 10 | how many of each |

The positions are in the order that the transactions spend them,
and the outputs and the records in the order that they make them:
which is all that the header's hashes of what is spent and what is
made are over ([`Body::hashes`](../src/body.rs)). So a body is its
header's by those two hashes, before anything is done with it. A
payment of one input and two outputs is 126 bytes of a block
whatever its keys, and whatever its policy; the pool chooses a
block's transactions by that ([`Body::cost`](../src/body.rs)).

What a node that follows does with a block is now:

1. checks its proof, by the header and the proof alone;
2. finds that the body's hashes are the header's;
3. takes out each output that it spends, which is to be there, and
   puts in each that it makes, at the next position, and each record
   among the names ([`Outputs::apply_body`](../src/outputs.rs));
4. finds that the state after is what the header says, and the
   reach of the chain.

It does not check a signature, a sum, a policy, a name's window or
its owner: those are the proof's. A chain that has no proofs, as in
some tests, takes any body that its header says and that spends what
is there: so a node started with `--no-proofs` says so as it starts,
as it does of `--debug`, with a warning that is red at a terminal
unless `NO_COLOR` is set, and in the place of a setting. What a node still checks of a transaction whole is what
comes to its pool: signatures and rules, against the last block.
Whoever mines has the block's transactions whole, from its pool, to
prove; the block that it sends is what they come to.

What this changes elsewhere:

- **Blocks of an earlier build are of the other kind**, which this
  build does not read, from a peer or from a store: every node is to
  start again, from an empty data path. (The protocol's version is
  still 1: nothing is released, and all nodes are started again.)
- **The wallet follows a block** by the positions that it spends
  and the outputs that it makes, its own by what they are paid to,
  and by the records that it puts. The prompt's `block` says what a
  block spent, made and named.
- **What the node logs of a block** is of names: what was committed
  to, and registered or handed on. It no longer says that an output
  was spent under a policy, by which leaf and with how many signing:
  the block does not say.
- **The second stage's proofs**, which are checked against a
  block's transactions, are no longer a chain's: the chain's are the
  third stage's, checked against what the header states. (The code
  that made and checked them is since removed.)

A body of two million bytes, which is the most that one may be, is
now some 15,800 payments of one input and two outputs, and its proof
may be a megabyte besides. Section 8 reckons a block of two megabytes
with its proof in it: some 12,300 payments, which at one block every
ten minutes is some 20 a second. Which of the two is the bound is
not settled here. A miner still puts
no more inputs in a block than its proof's leaves hold (15 a leaf,
and four leaves unless it is told more): what it proves in time is
what is in its blocks.

What bounds a block, for whoever checks it, is its body's bytes, and
nothing else that grows with it: a block's proof is one proof of the
chain, however many leaves it was made of ([`chained`](../src/chained.rs)),
no more than a megabyte; no rule counts its inputs, signatures,
transactions or leaves; and no item of one (an input under a policy of
the most conditions and keys, an update) is more than a part holds.
The rules of a block that count are of names: one commit and five
reveals. So a block of 2,000,000 bytes of anything that holds is a
block, if its proof can be made: a miner told enough leaves
(`--max-block-leaves`) fills one, slowly. A body of more is taken by
no node, whether it came as bytes, which are read no further, or was
made by the node itself, which neither makes nor takes it
([`Chain::build`](../src/chain.rs), `take_block`): so no node has a
block of its own that none other would read. `chain_full` (a slow
test) makes and takes a block of 33,333 outputs, 1,999,990 bytes.

Nor is a transaction bounded by any rule: one of a single input and
output, or one of many thousands of each that is a whole block, whose
items run across as many leaves as they take. What bounds one is how
nodes pass it on. A node asks a peer that tells of a transaction for
it only if it is no more than so many bytes, as it is written whole
(`--max-tx-size`, 256 KiB unless it is told otherwise, and 75,497,472
at the most, as much as a thing asked for in parts may be): an input
is some 2,373 bytes with its signature and an output 60, so some 110
inputs or 4,300 outputs. One of more is not in the node's pool, and is
not passed on by it. A miner's own transaction is held to no such
number, and may be in its blocks however large.

### The network is built in

When the network began and how many zero bits its first target has
were options of each node (`--began`, `--work-zeros`), which every
node of a network had to be given the same, or be of another
network. They are no options now: they are in
[`genesis`](../src/genesis.rs), with all else that a network is, and
a node is of the network that it was built with.

| constant | what | now |
|---|---|---|
| `TIMESTAMP` | the time of the first header, in seconds since 1970 | 1,796,590,594 |
| `INITIAL_DIFFICULTY_ZEROS` | the zero bits of the first target, which is the most that a target is | 6 |
| `NAMED` | the first header's miner's bytes, which tell one network from another | `tabminer: a network for trying..` |
| `NONCE` | what the first header commits to, as its nonce | nothing yet |
| `WORK` | the work: the chain's, and a quick one for the crate's own tests | `Params::MAIN` |

`NONCE` is for what nobody could have known before the network
began: the hash of a Bitcoin block that is new on the day, as
Bitcoin's own first block has a newspaper's words of its day. It is
written as 64 digits of base sixteen, as a block explorer shows it,
and is read when the node is built: anything else, and the node is
not built. The first header has it for its nonce, which is free for
it: the first header is asked to meet no target. Its work is done
with it all the same, as any header's is, so the proof of the block
after it shows the work of a header that has it. Another nonce is
another first header, and so another network.

What the first header commits to, and so what makes another network
with another first header, whose chain has nothing of this one's:
`TIMESTAMP` (its time), `NAMED` (its miner's bytes), `NONCE` (its
nonce), and of `WORK` what its own work is done by (the steps, the
reads, the size of the items and of the cache: its mix is other with
any of them). What it does not commit to is what is of later headers
alone: `INITIAL_DIFFICULTY_ZEROS`, which is no part of any header or
any proof, and of `WORK` how many blocks a cache is kept for and how
large the items grow to. Nodes that differ in those have the one
first header and the one chain, and part at the first block that one
takes and the other does not.

The settings that a node writes as it starts no longer have the two.
To start a network anew, every node is built with what is to be the
new network's, and starts from an empty data path.

### The miner's bytes are a tree of sixteen leaves

A header's 32 bytes `aux` are its miner's own
([`auxiliary`](../src/auxiliary.rs)). Its work is done over them, so
nobody but its miner could have made them other than they are; but
no rule of the chain reads them, and nor does the proof, which takes
them in only as the header's `rest` is hashed, to do the work of the
header before: it never opens that hash. A block holds whatever its
bytes are. So a node that goes by the chain alone, as one that pays by
files does, need never look at them, and nothing that is built on
them can make a block other than valid.

What is built over the chain reads them, by the nodes' convention, as
the root of sixteen leaves of 32 bytes each: a node of the tree the
hash of the two under it, in a domain of its own (`Aux`), four levels
up. A miner with nothing to say leaves every leaf zero, and its bytes
are then zero, not the root of sixteen zeros: a header says at a
glance that it has no leaves. One leaf is shown to be a header's by
the header and the four hashes beside its way up (`path`, `shown`):
236 bytes and 128. What each leaf says is for what reads it: the
first use is a vote for the consensus file that the onion routing
goes by, counted over a window of blocks.

The leaves are in no block, and a block is not other for them: they
come apart from it. A node asks a peer for those of a block with
GET_LEAVES (54 bytes), which LEAVES answers (566 bytes: the block's
id and the sixteen leaves), and a node that has none for it does not
answer. Like every message of the chain, each is heard only with the
echo of a cookie that the node gave, so a node is not made to send
leaves to an address that did not ask. Leaves are taken only from a
peer that they were asked of, and only if they are the root that the
header has; a peer that sends others is told of in the main log.

Each second, a node looks at the last 144 blocks of the chain that it
keeps to (a day of them), and asks for the leaves of those whose
headers say they have some and that it has not: the newest first, no
more than eight at a time, each of the next peer in turn, again of
another after two seconds, and no more than sixteen times in all. A
block's leaves may be had by its miner alone, or by nobody, its miner
having gone, and the node does not ask for ever. It keeps those it
takes in the store, under the block's id, for as long as it keeps the
block, and gives them to whoever asks; it has in mind only those of
the window.

A node's own leaves are those of every block that its miner makes.
They are set at the prompt, a leaf at a time (`leaf INDEX VALUE`, or
`leaf INDEX none`), kept in the store, and are what they were when
the node starts again; `leaves` says what they are, and `leaves
HEIGHT` what a block's are, or that its bytes are zero, or that they
are the root of leaves that the node has not. A block that the node
mines with leaves has them kept with it at once, so its peers can
have them of it from the first.

Each second a node asks for the leaves of the blocks that votes are
counted over (below): the last 144, and the window that decided what
is in force, which ends at the last boundary. That is up to 287
blocks back, and 143 KiB of leaves at the most. Each block's are asked
of one peer after another, every two seconds, sixteen times; and after
that once a minute, for as long as the block is of a window, so that a
node that comes far behind and asks for many at once does not give up
on what its peers have. Every node keeps the leaves it has, and gives
them to whoever asks: they do not depend on the miner that made them
being there.

### The consensus file

The relays that the network's messages go by are listed in a file
that the miners vote for ([`consensus`](../src/consensus.rs)). As
with the leaves it is voted in, nothing of it is a rule of the chain:
a block is valid whatever it votes for, and a node that goes by the
chain alone never counts a vote.

A file is text, a directive to a line, `#` a comment. The first
directive is the mode: `mode init`, in which there are no relays and
the seeds stand in for them, or `mode onion`, with `relay ID
HOST:PORT` lines after it: a relay's id, the hash of its key as 64
digits, and where it is, an IPv4 address or a name, and a port. An
onion file lists 3 to 8,192 relays, none twice, each serving in any
role, in the order of their ids. A directive that is not known is
passed over, so a later node may be told more than this one. A file
is 1 MiB at the most, and is known and voted for by its hash, BLAKE3
in a domain of its own (`Consensus`).

A miner votes by setting leaf 0 to a file's hash. A block whose
miner's bytes are zero, or whose leaf 0 is, votes for nothing; one
whose leaves are not had has a vote that is not known.

| constant | what | value |
|---|---|---|
| `WINDOW` | blocks that votes are counted over | 144, a day |
| `EPOCH` | the file in force changes only at heights that are multiples of this | 144 |
| `GRACE` | blocks from a boundary for which the old file stands beside the new | 6 |
| `SWITCH` | blocks from a boundary after which the new file is preferred | 2 |
| `WAIT` | blocks from a boundary for which a node waits for votes and files it lacks | 2 |
| `MOST` | the most bytes a file may be | 1 MiB |

At each boundary the window that ends there decides. If more than
half its blocks (73 of 144) voted, for whatever file, the file in
force is the most voted of those that are had and are files, a tie
going to the one voted for last. Otherwise, or if no file voted for
is one, nothing is in force and the network is in init mode. So it is
those who make most of the blocks who say which relays there are, and
a few blocks of somebody else's while nobody votes say nothing. A
vote for a file of `mode init` is a vote like any other. Before the
first boundary nothing is decided.

A node that lacks a file that could be in force, or the votes of
blocks that could change the count, does not decide at once: it keeps
to what it went by, asks for what it lacks, and says so once in its
main log ("Consensus not known yet: asking peers for the votes of 3
earlier blocks"); and says so again when it has them ("Consensus known
again at block 720: ..."), if what is in force is as it was. But it
waits so only for `WAIT` blocks from the boundary, counted by the
chain's height, not by its clock. From then on it decides by what it
has: a vote it has not counts for nothing, as a block's that voted for
nothing, and a file it has not counts as no file, as one that is not a
file ("Consensus decided at block 720 by the votes and files that are
had: what was lacking did not come by block 722"). A miner that keeps
its leaves or its file back to itself then says no more than it could
have said openly, by voting for nothing or for what is no file; and it
cannot hold the decision back, nor have the nodes that ran on go by
one file and those that start afresh by another. Every node decides by
the same rule from the chain and what it has, not from what it went by
before, so a node that began a moment ago, or from a proof, decides as
one that ran all along does once it has what that one has: and each
gives what it has to whoever asks, and asks again and again for what
it lacks, so that they come to have the same. What comes late is
counted when it comes, and may change what is in force then, as a
change at a boundary would: the one before stands beside the new for
`GRACE` blocks from the height at which it changes, the new one
preferred from `SWITCH` blocks on, and does not go at once, at a moment
that whoever kept back what came late chose. The same file is decided again at each boundary while the votes keep to it:
`consensus` says when it came to be in force, and the last boundary
that decided it ("decided at block 144, and again at block 720"). When what is in force changes, it says so
("Consensus at block 288: onion mode, by the file ... of 120 votes,
with 40 relays"), and the one before stands beside it from the
boundary for `GRACE` blocks, the new one preferred from `SWITCH`
blocks on: not every node has the deciding block at the same moment.

A node holds the files voted for in the deciding window and in the
window that runs, the one in force, the one before it while a change
lasts, and the one it votes for itself: in its store, not in mind,
so that many votes for many files cost disk and not memory. It gives
them to peers that ask with GET_OBJECT, by the file's hash and as a
file, and lets go of the rest. (A node gives by GET_OBJECT only what
hashes to what is asked for as one of the kind asked for: a miner may
vote for any hash, as the id of a block, which a peer that has the
block is not to give for a file, nor be struck for.) Each second it asks for the
files voted for that it does not have, four at the most at once (`FILES_MOST`),
each of one peer, and of the next peer the next time that file is
asked for, by the file's own count (from a place that its hash gives),
so that no file is asked of one peer every time, however many others
are asked for between: those
asked for the fewest times first, and of those the most voted, so a
hash that nobody has the file of, however many blocks vote for it, is
asked for in its turn and keeps no other from being asked for. A file
comes in parts as a block does, and is taken only if it is the file of
that hash. What came and is no file
is held all the same while it is voted for, so it is not asked for
again and again.

At the prompt, `leaf-file INDEX FILE` sets a leaf to the hash of a
file (the hash above, whatever the leaf). Leaf 0 is the vote: there
the file is to be a consensus file, and the node holds it. Any other
leaf is the file's hash and no more; `leaf INDEX VALUE` sets a leaf
to a hash as it is written, and `leaf 0 none` clears the vote.
`consensus` says what
is in force and since which boundary, the file before while a change
lasts, what is lacking if anything is, and the votes of the last 144
blocks: each file voted for, its votes, the last block that voted for
it, and whether it is had and is a file.

### Seeds

A node makes itself known, as it starts, to the seeds that are built
in ([`genesis`](../src/genesis.rs), `SEEDS`):
`tabernacle1.root.sx:3737` and `tabernacle2.root.sx:3737`. They are
names, looked up by a thread of their own as the node starts, so that
nothing waits on the name service; each IPv4 address that a name is
is tried as a peer of the configuration is. A name that cannot be
looked up is told of once in the main log and looked up again every
minute until it can be. `--seed HOST:PORT` adds a seed, and may be
given many times; `--no-seeds` leaves out those that are built in,
as a node of a network of one's own, or of the tests, is to. The
crate's own tests build with no seeds, as they build with quick work.
The settings that a node writes as it starts have `seeds` and
`no_seeds`.

### Paying online

A wallet may pay another by passing a slate to it and back as files
(`send`, `receive`, `finalize`). It may also do so online: the
slate goes to the other wallet through the nodes that stand between
wallets, and the answer comes back the same way. Nothing of this is of
the chain. A node that never pays or is paid online reads none of it,
and the chain's rules do not read the miner's bytes that will say,
once a consensus file names relays, which nodes those are.

**A wallet's id.** A wallet that is reached online has a key that
signs, SLH-DSA-SHAKE-128s ([`slhdsa`](../src/slhdsa.rs)), made from its seed, so
that a wallet made again from its seed has the same one. Its id is the
hash of that key ([`sealed`](../src/sealed.rs), `id_of`). It is what a
wallet that pays it is given (`address` at the prompt), and it has nothing
to do with the keys that outputs are paid to: those are made anew for
each payment, as for one by file. The chain's own signatures stay
those of hashes alone ([`signature`](../src/signature.rs)): SLH-DSA,
which is of hashes alone too, signs only what wallets say to each
other, which is no block's.

**Its address** ([`address`](../src/address.rs)). The id is written in
bech32m (BIP 350) after the letters `tab`: `tab1` and 58 characters
more, of an alphabet of 32 that leaves out what is easily taken for
something else, the last six a check that finds any four characters
written wrongly. There is no version and no other prefix. It is written
in small letters; one written all in capitals is read the same. The
prompt, the log and the consensus file write and read wallets so; a
name's value is written so too, and read as an address or as 64 digits.

**An announcement.** To be reached, a wallet makes a key to seal to,
ML-KEM-768 ([`mlkem`](../src/mlkem.rs)), and announces it: its key that
signs, the key to seal to, a number that only rises (the time, in
milliseconds, at which it was made), the time it holds until (two
hours), the number of the way that it is said along (nothing, of one
said from an address: below, "Onion mode"), and its signature over the
rest. It makes another every half
hour, and keeps each key for as long as an announcement of it holds,
so that what was sealed to one a while ago is still opened.

**A sealed message.** What is sent to a wallet is sealed to the key
that it announced: encapsulated to it, and under the secret so agreed
(ChaCha20-Poly1305, [`aead`](../src/aead.rs)) a key to seal the answer
to, made for this message alone, the kind of what is said (a slate),
and the slate. Nothing in it says who sent it; the node that passes it
on learns whom it is for and how long it is. The answer is sealed to
the key that the message carried, names the message, and is signed by
the wallet that answers: so the wallet that pays takes an answer only
from the wallet it pays, and to the slate that it sent. Each of the
four is held to its standard's known answers, in the tests
(`testdata/vectors`, and RFC 8439's).

**Relays.** A node run with `--relay` stands between wallets
([`relay`](../src/relay.rs)). A wallet tells each node that it is
reached at, every thirty seconds, that it is there, and the number and
hash of what it last announced (SESSION). The relay asks for the
announcement if it holds an older one, checks it, and from then on
holds a session for the wallet: what is offered for it is passed on
there, and whoever asks is given its announcement. A wallet that says
nothing for a hundred seconds is forgotten. A session moves to another
address only with an announcement of a higher number, so that whoever
has a wallet's announcement, which anyone may ask for, cannot say it
from elsewhere and have the wallet's messages come to them instead.
A relay holds no more than `--max-sessions` sessions (ten thousand),
and no more than sixteen of one host.

**Where a wallet is reached.** At up to three of the nodes that stand
between wallets, chosen by a hash of its id and of the epoch (the
height over 144), so that whoever has the id finds the same ones, and
they change from epoch to epoch. For two blocks either side of where
one epoch gives way to the next, it is reached at the nodes of both, so
that a payer a block ahead or behind still finds it. While no
consensus file names relays (init mode), those nodes are the seeds, in
the order that they are built in: with two seeds, a wallet is reached
at both. So the seeds are to be run with `--relay`. A file of onion
mode in force names the relays instead, which are reached by ways
through other relays (below, "Onion mode").

**A payment** ([`online`](../src/online.rs)): `pay AMOUNT ID [FEE]`.

1. The wallet that pays begins a slate, as for one by file. It asks a
   node that the other is reached at for the other's announcement
   (GET_ANNOUNCE, ANNOUNCE), fetches it, and holds it to the id.
2. It seals the slate to it and offers it to that node (OFFER). The
   node asks for it, and offers it on to the wallet that is paid,
   remembering whom it took it from.
3. That wallet answers the slate with a key of its own, as `receive`
   does, and seals the answer back, signed. The node passes the answer
   back to whoever offered the slate, and tells it what became of what
   it offered (NOTICE): passed on, not passed on for the wallet is not
   there, or refused.
4. The wallet that pays opens the answer, holds it to be of the wallet
   it pays and of the slate it sent, finishes the payment as
   `finalize` does, and gives the transaction to the node.

A node that does not have the wallet, or does not answer within twenty
seconds, is passed over for the next that the wallet is reached at. An
answer is waited for for five minutes. When there is no node left to
try, the payment is given up, and nothing is spent. Each step is told
at the prompt as it comes, above the line being typed, and in the main
log: a payment known by the first four bytes of its slate's id
(`Payment 911dc1ff begun`), passed on, answered and sent, or given up;
on the side that is paid, `Payment 911dc1ff received: 3 to this
wallet`, unverified until a block has it; and on both, when a block
has it.

**Paying a name.** `pay AMOUNT TO [FEE]` takes, for TO, an address
(`tab1…`); a name of the chain, `@name`, which is paid at the address
that its record says it stands for (none if it is not registered, or
stands for nothing); or a name under a name, `label@name` (below). The
row of the payment in `txs` says whom it was to: `to @shop (tab1…)`.

**Names under names** ([`subname`](../src/subname.rs)). The chain keeps
a few names a block. The wallet that a name stands for gives out names
under it, `label@name`, as many as it likes, and the chain knows
nothing of them: `subname set pay@shop tab1…` signs a certificate,
with the wallet's key that signs (the key whose id `@shop` stands
for), that `pay@shop` is the wallet of that address, of a number that
only rises and a time a week ahead; and sends it to that wallet, sealed
as a slate is, of a kind of its own. It is signed again each day while
the name stands for the wallet, and sent again until it is passed on;
`subname drop pay@shop` stops that, and what was given holds as long as
it does. The wallet given it checks it against the chain (it names
this wallet, holds, and is signed by the key the name stands for),
holds it, and is reached by it: at the nodes of the name's point, the
hash of the label and the name, as it is reached at those of its id,
where it says it is there with its announcement and the certificate
after it. A node holds that as the announcement of the point if the
certificate holds and is signed by the key the name stands for on its
chain; a later certificate takes the place of an earlier one, of
whatever wallet, and one that runs out is let go. The node keeps the
highest number that it held for a point, of the key that signed it,
apart from the session, for as long as a certificate may hold (90
days): so one that was ended by a later one is not held again when the
later one's holder is quiet, its way gone, or its certificate run
out. (A node that never saw the later one cannot know of it.) Whoever pays
`pay@shop` asks for the point's announcement, checks the same, and
seals the slate to the holder's key, for the point, which the node
passes it on by; the answer is the holder's, signed by it. A wallet is
reached by five names under names at the most (`--max-names`);
`subnames` says what it gave, and what it holds. A certificate ends
when it runs out, when a later one is given, or when the name stands
for another address: there is no other taking back. (A key that signs
for a name in the place of the wallet's own, as the reference has, is
not here yet.)

Announcements and sealed messages are more than a datagram, and are
fetched as a consensus file is: with GET_OBJECT, by their hash or
id and their kind, and held to it when they have come whole. The messages that carry the
rest are those of [`message`](../src/message.rs), kinds 16 to 21.

### Proofs of payment

A payment shows on the chain as an output to a key that the paid wallet
made for it alone: nothing on the chain says whose. So that a payer can
show that it paid, to whom, how much, and for what (an exchange's
deposit, an invoice), the wallet that is paid signs for it, and the
payer keeps a proof that anyone with the chain's headers can check
([`proofs`](../src/proofs.rs)). Nothing of this is of the chain's
rules: no block, and no block's proof, is other than it was.

**The slate** ([`slate`](../src/slate.rs)) carries, from the payer:

- a **tag**, the hash of the payer's address and a secret drawn for this
  payment alone. The paid wallet cannot tell whose it is;
- a **note**, up to 255 bytes, of what the payment is for (`pay … "NOTE"`,
  `send … "NOTE"`);
- the **name** it is paid to, as written (`@name`, `label@name`), if it
  is paid to one.

The answer carries the key and memo to be paid, as before, and a
**receipt**: the paid wallet's signature, by the key that its address is
the hash of (SLH-DSA), over the output's item (its commitment, memo
and amount), the slate's id, the tag, the note, and the name. The name
is signed for only if the wallet says it is its own: a name whose value
is its address, or a name under a name whose certificate it holds,
signed by whom the name stands for, which goes in the answer too.
Otherwise the answer says no name. A receipt and a certificate come to
some 11 KB, under the 16 KB that a sealed message holds.

**The payer** checks the answer before it signs anything: of the
amount, fee, tag and note that it began, to the name it began or none,
with a receipt that holds of the output it says is to be paid, by the
wallet it meant to pay (online: the wallet the answer came from, which
for a name under a name is the holder its certificate says; by file:
whichever wallet answered). Then it signs the same by its own address's
key, and keeps both with the secret.

So a payer that pays another output than the answer said (another memo,
another amount) has no proof of having paid; and the paid wallet's
receipt, being of the output to the last byte, cannot later be said to
be of some other payment.

**The proof** is the output, its height and position, the hashes beside
its way up the tree of outputs, the names' root, the position that
the next output was to take, and the claim: the receipt, the payer's
word, the secret, the slate's id, the note, and the name with its
certificate. It is checked against what a header states of how far the
chain has come (its reach: the height, the next position, the outputs'
root, the names' root, and the header before): the way up from the
output's leaf, which is of the height that made it, comes to the root
that the header states, and both signatures hold, the payer's tag being
of the address whose key signed. (Against the statement, and not the
state that the header says besides: the statement is what the proof of
the next block is of, so that it is as the rules have it in every
header of a chain that is held to its proofs, of the blocks before the
one that a node began from too, which that node never applied.) The wallet makes it as the block that has the
output comes; against that block, if the wallet comes to it then, or
against a later one at which the output is still there. If the output
was spent before the wallet came to it, the proof is made of the
outputs and names as they were after the block that made it, which the
chain has for as long as it can take blocks back. A block taken back
has the proof made again.

A proof says that one address paid another so much, for what the note
says, in that block: and nothing of what became of the output. It shows
the payer's address to whoever it is given to, and nobody else learns
it. The name in it is the paid wallet's word at the time: `verify-proof`
holds it against the chain as it is when the proof is checked (and a
name under a name against its certificate, which runs out), and says so
if the name stands for that address no longer. The address is what the
proof shows, always. A proof lives in the wallet's file, with the rest
of what it did: a wallet made again from its seed has none.

**Paid as answered.** The wallet that is paid holds a payment to its
own answer, as the payer holds the receipt: a slate's row is "in block
N" only if the output is what the receipt signed, the amount and the
memo of that key. One of the amount and another memo is "in block N,
but not as answered: no proof of it", and the log says so. The coins
are the wallet's either way.

Another memo matters for more than the proof. A wallet made again from
its seed finds its outputs by their memos (the nonce of the key, and a
tag of the seed), and an output to one of its keys under any other memo
it does not find. So the wallet tells of every such output, of a slate
or not, as it comes: the log says "under a memo that is not its own: a
wallet made again from its seed would not find it. 'sweep P' pays it
back to this wallet under its own"; `outputs` says the same of each,
and `balance` how much there is. Nothing is done of itself: `sweep P`
spends that output, with all else that is unspent of its key, to a key
of the wallet's under that key's memo, leaving its fee, and what it
pays back is found again from the seed.

**A burn** is the payment that nobody is paid: an output to the key hash
of all noughts, which no key hashes to, with a memo that is the hash of
what it is for (to whose credit, an address or a name as it is written;
the purpose; and a number drawn for it). Its proof is the output, its
way up, and what the memo is the hash of. Nothing of the chain's rules
knows of burns: such an output is never spent, as nobody has its key.

`verify-proof` says, of a payment:

    The proof holds:
    From: tab1…
    To: tab1… (@shop)
    Amount: 250
    Note: deposit 4821
    Block: 2 (43057e17) (1 confirmation)

and of a burn `Burned:`, `For:`, `Purpose:` and `Block:`.

### Onion mode

While a consensus file of `mode onion` is in force
([`consensus`](../src/consensus.rs): voted for by the miners in leaf 0,
as above), the nodes that a wallet is reached at are relays of that
file, chosen as the seeds are of init mode; and no wallet goes to one
of them as itself. It goes by a **way** through relays, which none of
them can follow ([`onion`](../src/onion.rs), [`way`](../src/way.rs),
[`routed`](../src/routed.rs)), as the reference does.

**A relay** is a node run with `--relay` and a wallet: the file lists
it as `relay ID HOST:PORT`, ID being its wallet's address (`tab1…`,
`address` at its prompt), and it signs with its wallet's key that signs. A file of onion
mode lists three relays at the least. The relays of the file in force
are peers of every node, as the seeds are, and what goes along a way
goes from one peer to the next.

**A way** is of three relays: two drawn by chance from the file (the
first a peer of the node that opens it), and the node that it goes
to; or fewer, where there are not so many others. The first, which
sees where the node is, is never a node that knows its wallet by its
id (the one the way goes to, or another that the wallet is reached
at) while another relay is listed: if none such is a peer yet, the
way waits until one is, and no way is ever opened to the node it goes
to alone. It is opened a relay
at a time. Whoever opens it sends the first relay a key to seal to
(ML-KEM-768) made for the purpose; the relay seals a secret to it, and
sends with what it sealed a certificate of its **handshake key**
(ML-KEM-768 too), which it makes about once a day and signs with its
wallet's key, unless whoever opens the way says that it holds that
certificate already. Whoever opens the way holds the certificate to
the relay's id in the file, seals a second secret to the handshake
key, and sends what it sealed with the next thing that it says: so
that only that relay, and nobody who answers at its address, has the
keys of both secrets, which all that follows is under. A relay signs
nothing as a way is opened. Of the secrets both have their keys, for
the way alone. Whoever opened the way then tells the first,
under those, to go on to the second, and agrees keys with the second
through the first, which learns nothing of them; and so on to the
last. A relay goes on from a way no farther than three relays in
all: each is told by the one before it, as the way is opened, how
many more it may go on to (two, from the first), holds itself to no
more than that whatever it is told, and tells the next one fewer. So
whoever opens a way, and says what it likes along it, has no more
than three relays carry it, nor make keys for it. Every way is opened
so, whatever it is to be, and a relay after the first learns by it
only how many relays are before it on the way, which in a way of
three it knows near enough already. What is said along the way is sealed for the last relay
(ChaCha20-Poly1305) and wrapped once for each relay before it, each of
which takes its wrapping off and passes on what is left, which is to it
nothing that it was given; what comes back is sealed by the last and
wrapped again by each relay nearer, and opened by whoever opened the
way alone. So a relay knows who gave it a thing and whom it gives it
to, and no more: not what it says, not where it began, not where it
ends. What is said is filled out to one of seven lengths (one
datagram, 12, 16, 32, 48 and 80 KiB, and 264 KiB, which holds a
transaction as long as a node takes of a peer unless it is told
otherwise), and saying that a wallet is there, asking after one and
going on to another relay are all of the second, both ways, so that
they look alike to the relays between. What a node keeps to be asked
for by the next along a way is 64 MiB at the most, and 4,096 things;
an eighth of each for one neighbour, and 32 things along one way.
Where there is no more room, in all or for that neighbour, the way
that holds the most (of all, or of that neighbour's; each thing
weighed as its bytes, and as no fewer than sixteen thousand) lets go
of its oldest, while it holds more than the way of what is to be kept
would: so that whoever opens many ways, to one neighbour or to many of
its naming, loses its own first, and keeps out no way that holds
little. A relay passes
nothing along a way twice, nor out of a way's count by more than 64.
The count that a thing has is another on every stretch of the way,
which only the relay between two stretches can tell is of the same
thing, and the numbers that ways are known by are in no order: so
that no two relays of a way know it for one way by what passes. A relay
holds 50,000 ways, 256 of a host that is not a relay of the file,
of which it answers 8 a second; and it lets go of a way that nothing
has passed along for 150 seconds.

**Spare ways.** A wallet that is online keeps two ways open through
two relays each, for nothing yet, each saying every thirty seconds
that it is there. When the wallet pays, one of them goes on to the
relay that the other wallet is reached at, at once: so that a payment
waits for one relay to answer, and not three. A way that the wallet
sends by is for one wallet, or for one transaction given to be told
of, and another spare is opened in its stead.

**Between two nodes of a way**, a step (STEP, 22) carries what is no
more than 1,152 bytes in its own datagram. A longer one, of no more
than sixteen datagrams, goes at once in as many, each marked as a part
of it; and is told of once (CARRY, 23), 400 ms later, by its hash, to
be asked for with GET_OBJECT as anything is that is known by its hash
and is more than a datagram, should a part have been lost. A longer one yet is told of
and asked for: told of again every 400 ms until it is, and kept for 30
seconds.

**Being reached.** A wallet keeps a way to each relay that it is
reached at, and says there what it would say to a relay of init mode:
that it is there, with its announcement (HERE), or still there (STILL),
every thirty seconds; and the relay says what it holds of it (HELD).
The announcement that it says along a way carries the way's own
number, which the wallet and the relay at its end know and nobody else,
under the wallet's signature: so that nobody who has the announcement,
which anyone may ask for, can say it along a way of their own, to be
taken for the wallet. (One said from an address carries none.) A relay
holds the wallet's session at the end of its way, and passes what is
for it down that way (TAKE), and the wallet says when it came (TAKEN),
or that it will not take it, as what it cannot open or what is no
slate (TAKEN with a refusal after the id): either way the relay keeps
it no more. What a relay keeps for one wallet is a share of what it
keeps; where the share is full, it makes room of it, the oldest of the
giver that has most there, so that whoever gives a wallet what it never
takes, of one way or of many, does not keep it from being paid.
A way that is made anew, as when one goes nowhere any more (nothing
said along it is answered in ten seconds), has the wallet say that it
is there along the new one at once.

**Paying.** The wallet that pays has a way to the relay that the
wallet it pays is reached at, which is never the way it is reached by:
the relay at the end of that would know who pays whom. It asks there
what the other announces (ASK, answered ANNOUNCED or ABSENT), and gives
the sealed slate (GIVE), and is told what became of it (NOTICE). The
wallet paid answers along its own way (REPLY), and the relay passes the
answer back along the way that the slate came by (ANSWER). The wallet
online is as it is in init mode: what it would say to a relay is said
along a way, and what comes back is what the relay would have said.
A relay at the end of a way holds what it passes on as it does in init
mode, with the end of a way where an address was, and the two meet:
a wallet reached at an address is given a slate that came by a way,
and the other way about.

**Its transactions, by a relay.** The transaction of a payment that
the wallet makes by onion routing, in onion mode, is told of by none
of its node's peers: whoever it pays knows it when it sees it, and
would learn from the node that first told of it whose node made it.
The node keeps it out of its pool, as any node that has not had it of
a peer does, and gives it along a way to a relay drawn by chance
(PUBLISH), which pools it and tells of it to its peers as if it had
made it, and says whether it took it (PUBLISHED). It comes to the
node's pool as it comes to any, once a peer tells of it. Nor does the
node mine it meanwhile: a block of its own would be the first to have
it, and say whose it is. All else that the wallet makes (a payment by
files, a payment to itself, an operation on a name, a sweep, a burn,
a cancellation or a bump) is told of by the node to its peers, as any
node tells of what it has: so that nothing but a payment by onion
routing has need of the onion layer, or waits for it. **[decided]** A relay that does not take it, or does not say in 45
seconds, has another given it, three relays at the most; then it is
told of by nobody, and the main log says so (`resend` gives it again).
One too long for a way, longer than a node takes of a peer unless it
is told otherwise (256 KiB), is told of by the node, and the log says
that too: none such goes from one node to another as things are. In init mode there are no relays to give it to, and
the node tells of it as it always did: the seeds see whatever passes
through them there.

**When the file changes.** Both files stand for six blocks from the
boundary at which the new one came into force: a wallet is reached at
the relays of both (or at the seeds, where one of them is of init
mode), and a relay goes on with ways of either. For the first two of
those blocks, whoever pays goes by the relays of the file before; from
then on, by the new one's.

`server_paid_by_ways` runs three relays and two wallets as nodes over
their sockets, with a file of onion mode put in force (for the test, as
the votes of a window of blocks would): the wallet paid is reached at a
relay at the end of a way, and is paid along ways, and has the payment
when a block has it. The transaction goes out by a relay: the relay's
log says it took it along a way, and no node had it first from the
paying wallet's.

### The dev networks, and the node at scale

What a node needs with a state of the size of a chain that has run for
years is measured, and not guessed at: by running nodes with such a
state, which is made at once. That is what the **dev networks** are
for ([`dev`](../src/dev.rs)), and they are built only with the `dev`
feature (`cargo build --features dev`). A build without it has none of
what follows, not even its flags; and a node of the main network is
held to all that it ever was in either build, as the flags below are
refused without `--network`, and `--network` names no network but the
two here.

**The networks.** Each is its own first header, and so its own chain:
no node of another network takes a block of it.

- `--network dev`: work that is quick (the tests' parameters), and a
  target that some tries meet. It began at the start of 2025, so that
  a chain of a block every ten minutes is behind its time, and so of
  the greatest target, which does not change.
- `--network dev-main-work`: the main network's work and parameters,
  at a target that every result meets. Every header's work is still
  done again in full, from the seed's text, by whoever takes it: what
  that costs a node is what it costs on the main network.

A dev network's blocks have no proofs. In the place of each is a
stand-in, a hash of the header before, the height and the body
(`dev::Stamps`), which whoever takes the block makes again: so a node
takes the chain from another by its "proof", and the state with it, as
a node of the main network does by the real one. It shows nothing
but that it is of that block, and no signature is checked of any
transaction: whoever runs a dev network trusts its nodes.
`--no-proofs` there is as anywhere (no proofs, and no taking the
state by one).

**What a node of one may be told besides:**

| flag | what it does |
|---|---|
| `--debug-fill-outputs N[,K]` | begin the chain with `N` outputs nobody made, one each `K` positions (5 if not said), the positions between as if spent long ago ([`fill`](../src/fill.rs)): the first header says their root, and they are written to the state before the chain is read, a piece at a time, as a state taken from a peer is. The root is kept in `fill.root` in the data directory, and the state is written to `state.filling` and given the state's name when it is whole |
| `--debug-genesis-outputs N[,K]` | the same chain, of which the node makes only the root: a new node, which is to take the state from a peer (and so is refused with `--no-proofs`) |
| `--debug-fill N[,S]` | each block mined here is full: as many of `N` new outputs and `S` spends of the outputs that the chain began with (`S` is `N` if not said) as fit a body, some 30,300 of each in two million bytes. The spends are scattered over the state as if at random, each once, a block's by its height; what is made comes to what is spent and what the block is given. There are no transactions, and so no signatures. How long each block took to make, and the chain to apply it, is logged (`debug fill: block …`) |
| `--debug-blocks N` | before anything else, make the chain `N` blocks long, of empty blocks ten minutes apart from when the network began, each with its work done at its target |
| `--blocks N` | mine no block above the height `N` |

A node of a dev network logs, too, how long the chain was held for
each block that came from a peer and was applied (`debug apply: …`);
and each flag above is told of as it starts, as `--no-proofs` is, as
what must not be set where it matters.

**The scale tests** ([`tests/scale.rs`](../tests/scale.rs)) run nodes
of these networks as processes, as whoever keeps a node runs them, on
ports 37379 to 37399 of the machine, with their data under the
system's directory for what is passing:

1. *A full block applies on a large state*: a node begins with a
   state of `TABMINER_SCALE_OUTPUTS` outputs (2,000,000 if not said),
   one each five positions, and mines ten full blocks on it; each is
   held to be of nearly two million bytes, and to have been applied in
   a bound that grows with the state.
2. *A fresh node fast-syncs a large state*: a second node, with only
   the root, joins the first after its twelfth block, and takes the
   state as of the eighth by the chain's proof, and the four full
   blocks after it.
3. *A fresh node takes a year's headers*: on `dev-main-work`, a node
   makes a chain of 52,560 empty blocks at once, and a new node takes
   their headers, the work of each done in full, and joins it.

Each prints what it measured as `SCALE` lines: the time of each part,
the most memory that the node held as the system saw it (on Linux),
and the disk that its directory came to. They run on every push at
2,000,000 outputs (`ci.yml`), and every night at 180,000,000, somewhat
more than Bitcoin's, on Linux (x64 and arm64), macOS and Windows
(`scale.yml`), each test a task of its own: a state of that size is
some 13 GB on disk, and twice that for the second test, more than a
runner has free as it comes, so the runner is cleared of what it has
installed for others and the nodes keep their data on its largest
disk.

Measured on a machine of twelve threads, with an SSD:

| | 2,000,000 outputs | 20,000,000 outputs |
|---|---|---|
| state made and written | 1.4 s | 15.6 s |
| the state on disk | 142 MB | 1,478 MB (74 bytes an output) |
| a full block made (1,999,996 bytes, 30,311 spends, 30,302 outputs) | 3.0 s | 3.1 s |
| and applied by the chain | 3.2 s | 3.4 s |
| its root made, by a node that is to take the state | 0.6 s | 3.4 s |
| the state taken by that node | 4.2 s | 43 s |
| each block after it, applied by a node that read none of it | 3.3 s | 3.7 s |
| memory at the most, as the system saw it | 320 to 430 MB | 420 to 680 MB |

A block costs about as much on a state ten times the size: it is the
hashing of the tree's way up from each output, some sixty thousand
ways, and not the reading of them. The state, and taking it, grow with
the state. The headers of a year, 52,560 of them, were made by the one
node in 253 s (their work done once each, at 4.8 ms a header), and
taken by the new node in 32 s, 1,621 a second on twelve threads, each
header's work done again in full: the new node held 93 MB.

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
14. **The setup**, built into the node from a file that a tool
    makes (done: section 12a, "The setup is built in").
15. **The reference prover**: a block's proof from a job, in parts
    that are timed.

Steps 1 to 6 depend on none of the open questions and can begin now.
