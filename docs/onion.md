# Onion mode: design of the changes

Status: agreed, 2026-12-12, but for what is marked **[open]** or
**[measure]**. Steps 1 to 6 of section 12 are built, and the tests
pass; step 7 is dropped (section 8); step 8, the measuring on the
test network, is not done. Where what was built is not what was
agreed, it is marked **[built]** and says why.

This is the design of a set of changes to onion mode: the ways through
relays that a wallet is reached by and pays by (`src/onion.rs`,
`src/way.rs`, `src/routed.rs`, `src/relay.rs`, `src/online.rs`,
`src/sealed.rs`). It follows a review of that code and one payment
traced on the test network. It covers what is there today, what was
found, what changes, and the order to build it in.

Each statement of substance carries one of these marks.

| mark | means |
|---|---|
| **[decided]** | agreed, and to be built as said |
| **[open]** | a question to answer before the part it concerns is built |
| **[measure]** | rests on an estimate, to be replaced by a measurement |
| **[built]** | built otherwise than was agreed, for the reason given |
| **[today]** | a fact about the code as it is, from reading it |

The code was read, not run, except for the one payment traced in
section 3.

## 1. Decisions in brief

| | | |
|---|---|---|
| Signatures off the chain | SLH-DSA (SPHINCS+) at the 128s parameters, in the stead of ML-DSA-65 (Dilithium), everywhere it is used | **[decided]** |
| Key exchange | ML-KEM-768 (Kyber) stays: there is nothing hash-based to put in its stead | **[decided]** |
| A relay's proof of who it is | By a handshake key that it signs about once a day, and not by a signature on every opening | **[decided]** |
| How the handshake key is had | Inside the handshake, from the relay itself, and kept; never fetched for every relay in the background | **[decided]** |
| Where a wallet is reached | At up to three relays, by a hash of its id and the chain's epoch, as today | **[decided]** |
| A way | Two relays drawn by chance, then the relay that the wallet is reached at, as today | **[decided]** |
| Least relays | Three, as today | **[decided]** |
| Addresses of relays | IPv4 only, as today | **[decided]** |
| Spare ways | One or two kept open through two relays, gone on from at payment time, one payment each | **[decided]** |
| Short steps | Sent at once on a way that is open, not told of and asked for | **[decided]** |
| Counts and way numbers | A count that is another at every relay; way numbers at random | **[decided]** |
| A classical exchange beside ML-KEM | Not in this design | **[open]** |
| Hiding when a node is paid | Not in this design | **[open]** |

## 2. Onion mode today

**[today]** throughout.

- A wallet's id, which its address says, is the hash of its ML-DSA-65
  key. A relay is listed in the consensus file by the id of its node's
  wallet and by where it is: a name or an IPv4 address, and a port.
  From 3 to 8,192 relays are listed.
- A wallet is reached at up to three of the listed relays, chosen by a
  hash of its id and the chain's epoch (144 blocks). Near a boundary
  it is reached at those of both epochs.
- To each relay it is reached at, a wallet keeps a way: two other
  relays drawn by chance, the first a peer, and then that relay. It
  says that it is there every 30 seconds along each.
- To pay, a wallet opens a way of the same shape to a relay that the
  payee is reached at, asks it for the payee's announcement (ASK),
  seals the slate to the key announced, and gives it (GIVE). The relay
  passes it down the payee's way. The answer comes back the same way.
- The transaction is given to another relay, along another way, to be
  told of as that relay's own (PUBLISH).
- A way is opened a relay at a time. For each, whoever opens it sends
  a new ML-KEM key (1,216 bytes with what the relay signs); the relay
  seals a secret to it and signs the exchange with its ML-DSA key
  (6,349 bytes). Keys for the hop are of that secret.
- What is said along a way is sealed for the last relay and wrapped
  once for each before it. It is filled out to one of seven lengths,
  from one datagram to 264 KiB.
- A step of more than one datagram (1,152 bytes) is told of by its
  hash (CARRY), asked for (GET_OBJECT), and sent in parts. Every
  opening and its answer go so, whatever their length.
- The key that a wallet announces to be sealed to is made anew every
  30 minutes and kept for 2 hours. The answer to a slate is sealed to
  a key made for that slate alone.

## 3. What was found

### 3.1 Speed

A payment on the test network took about 9 seconds from "begun" to
"passed on" (2026-12-12, 17:13:36 to 17:13:45 UTC, from the payer's
request log). The node spent under a millisecond on each message. The
rest was waiting on relays about 200 ms away by round trip.

| | | |
|---|---|---|
| A way is opened whole when `pay` is typed | about 3 s of the 9 | **[today]** |
| A step of more than a datagram crosses each hop in three legs | about 6 s of the 9, with the above | **[today]** |
| A way is begun on the timer's next tick, not when `pay` is typed | up to half a second | **[today]**, **[measure]** |
| The payee's announcement is asked for at every payment | a round trip | **[today]** |
| `Purpose::Spare` and `Way::extend` are there, and nothing opens a spare | | **[today]** |

### 3.2 Privacy

| | | |
|---|---|---|
| The count of a step is in the clear and the same at every hop | The first and last relay of a way, or whoever watches two links of it, know it for one way without timing anything | **[today]** |
| Way numbers are one number that rises | A neighbour learns how many ways a node opened between two of them | **[today]** |
| A way that is sent by is used again for 120 s, for anything to the same relay | That relay can tie two payments, or a payment and a transaction, to one sender | **[today]** |
| A payment coming down a wallet's way is 16 KiB, where all else on it is a datagram | The first relay, which knows the node's address, sees when it is paid | **[today]** |
| The first relay is drawn anew for every way | In time every relay has seen the node's address | **[today]** |
| With three relays, each is first on one of a wallet's ways and last on another | Timing can tie address to wallet. Only more relays mend it | **[today]** |
| Anyone may ask a relay what a wallet announces | It tells whether a wallet is online | **[today]** |

### 3.3 Security

- Relays sign the exchange, so nobody answers in a relay's stead.
  Whoever opens a way is nobody to the relay. **[today]**
- The relays between take off or put on a wrapping with no check of
  their own; what was changed on the way is caught at the end, by the
  seal. That is enough. **[today]**
- A relay holds a host that is no relay to 256 ways and 8 openings a
  second, and makes it ask for the answer, so that nothing is signed
  for an address that nobody is at. **[today]**
- All of it rests on lattices: ML-DSA for who a relay or wallet is,
  ML-KEM for what is kept from others. **[today]**

## 4. Signatures: SLH-DSA-128s

ML-DSA goes, and SLH-DSA at the 128s parameters is used wherever it
was: the wallet's id and address, announcements, answers to slates,
receipts and proofs of payment, certificates of names under names,
and a relay's key. **[decided]**

Why: these are checked long after they are made, some of them years
after, and a scheme that rests on a hash alone asks nothing new of
the chain, whose transactions are signed with XMSS already. Why 128s:
it is the only one of the family whose signature is of a bearable
length.

| | ML-DSA-65 | SLH-DSA-128s |
|---|---|---|
| Public key | 1,952 | 32 |
| Signature | 3,309 | 7,856 |
| Making a key | under 1 ms | 129 ms |
| Signing | under 1 ms | 314 ms |
| Checking | under 1 ms | 1.4 ms |

(Measured in a release build, on a machine that was mining at the
time. A signature's eight parts are made by a thread each, and a key
by eight: a key that was made is kept, so that a wallet makes its own
once.)

A wallet's key, its announcement, and a relay's certificate are all
made as a node starts: 0.6 seconds and more of a start that took 0.05.
A node that is no relay makes them beside, and its wallet is online a
little after the node is ready (240 to 480 ms to ready, measured). A
relay makes them before it is ready (about 700 ms): a way opened
through a relay that has not its keys yet would be answered nothing.
**[built]**

A build that is not for release took 21 seconds to sign, with nothing
optimized. So such builds, the tests among them, are optimized a
little (`opt-level = 1` in `Cargo.toml`): 0.7 seconds. **[built]**

What grows, in bytes:

| | today | with 128s |
|---|---|---|
| An announcement | 6,469 | 9,096 |
| What an answer is longer than its slate by | 6,399 | 9,026 |
| A receipt's key and signature | 5,261 | 7,888 |
| A certificate of a name under a name | 5,373 | 8,000 |

- An announcement no longer fits the second length that a way fills
  out to (8 KiB), nor does a relay's answer with its certificate.
  That length is raised to 12 KiB, which holds both. **[decided]**
- A wallet signs an announcement every 30 minutes, and an answer and
  a receipt for each payment. Hundreds of milliseconds there is not
  felt. **[decided]**
- A relay must not sign at every opening: section 5.
- Every address changes. It is to be done before the network is
  launched. **[decided]**
- It is made with SHAKE, as the standard has it and as
  `src/keccak.rs` gives: so that it is checked against the standard's
  test vectors. **[decided]**

## 5. A relay's handshake key

A relay that signed every opening with 128s would add hundreds of
milliseconds at each of three relays, and could be kept busy by a few
openings a second. So it signs nothing at an opening. **[decided]**

- About once a day a relay makes an ML-KEM-768 key pair, its
  **handshake key**, and signs a **certificate** of it with its
  SLH-DSA key: the relay's public key, the handshake key, a serial
  that only rises, and the time it holds until. 9,088 bytes.
- It keeps the key before for a while after, so that a way opened as
  the key changes is still opened.
- Whoever opens a way has the certificate from the relay itself, in
  the handshake (section 6), and keeps it while it holds. A node has
  the certificates of the relays of its own ways and of no others.
  Nothing is fetched in the background, and nothing grows with the
  number of relays listed but the consensus file. **[decided]**
- A certificate holds for a day. Longer would make it more often
  kept already; shorter would narrow how long a key that was taken
  lets its taker answer as the relay. Today a relay's key that is
  taken does so for good. **[decided]**

## 6. Opening a way

### 6.1 One relay

1. Whoever opens the way makes an ML-KEM key pair for this relay of
   this way alone, and sends the public key (OPEN), with the serial
   of the relay's certificate if it holds one. About 1,224 bytes.
2. The relay seals a secret to that key and answers (OPENED) with
   what it sealed and a tag: 1,120 bytes, which is one datagram. If
   no serial came, or an old one, its certificate follows: 10,208
   bytes in all.
3. Whoever opens the way checks the certificate: the key in it hashes
   to the relay's id as the consensus file lists it, the signature
   holds, and it has not run out. It seals a second secret to the
   handshake key. What it sealed (1,088 bytes) goes with the next
   thing it sends along the way: the going on to the next relay, or
   the first thing said.
4. The hop's keys are of both secrets and of the whole exchange. From
   the second secret on, everything is under them.

Nothing is signed. Whoever answers in the relay's stead cannot open
the second secret, reads nothing that follows, and answers nothing
that is taken: the way is given up as one that went nowhere.
**[decided]**

- Until the relay has answered something under the full keys, it is
  not known to be the relay. Nothing is said to it before then but
  what is sealed under those keys. A spare, which has nothing to say,
  says PING. **[decided]**
- What went along a way cannot be read afterwards by whoever takes
  the relay's handshake key: the first secret was sealed to a key
  that is gone with the way. **[decided]**
- The serial tells a relay that whoever opens this way went by it
  before, while the certificate held: and nothing of who. **[decided]**
- What is said to a relay before it has the keys says nothing to it.
  So after the first thing said along a way, which carries what the
  keys are made of, nothing more is said until the relay has
  answered: what would be said waits, and is said then. Otherwise a
  short thing could overtake the first, and be lost. **[built]**
- The first thing said to a relay is of the 12 KiB length, whatever
  it is, for what it carries. **[built]**

### 6.2 The second and third

The same, said through the relays before: the last relay of the way
so far is told to go on to the next, with the opening, and says the
answer back. Each relay learns who is before it and who after, and no
keys but its own. As today. **[decided]**

### 6.3 Which relays

As today: the last is the relay that the wallet is reached at; the
two before are drawn by chance of the others, not this node's own,
not one that lately did not answer, the first a peer. **[decided]**

The first, which sees where the node is, is not a relay that knows
the wallet by its id (the one the way goes to, or another that the
wallet is reached at), while any other relay is listed. If no such
other is a peer yet, the way, or the spare, waits for one; a relay
that lately did not answer is gone by all the same, where it is the
only one that will do. No way is opened to the node it goes to alone,
with no relay before it: that node would have where the wallet is
with its id. **[built]**

A relay goes on from a way to three relays in all, and no farther.
Each is told, in the count of the opening (OPEN), how many more it may
go on to: two from the first, whatever whoever opens the way says,
and one fewer from each after. So no relay carries what one opening
says more than once, through however many relays it is told to go
round. Every way is opened so, whatever it is to be: a relay after
the first learns from it only how many relays are before it, which
in a way of three it knows near enough already. **[built]**

With three relays listed there is one way to each relay: by the other
two. A node that is itself a relay has one other to go by, and its
ways are two relays long, as today. Relays are not expected to be
used as wallets, and nothing is done for that case. **[decided]**

## 7. Spare ways

- A node whose wallet is online keeps one or two ways open through
  two relays drawn as in 6.3, for nothing yet (`Purpose::Spare`).
  **[decided]**
- When `pay` is typed, a spare that the payee's relay is not on goes
  on to it by one relay (`Way::extend`), at once and not at the
  timer's next tick. Where no spare will do, a way is opened whole,
  as today. **[decided]**
- With three relays, a spare through two goes on to the third, and
  the payee is reached there as at the others. Two spares through
  different pairs are kept, so that one relay that does not answer
  leaves a spare that will do. **[decided]**
- A way that is sent by is for one wallet: the asking after it, the
  giving to it and its answer. A transaction given to be told of goes
  by a way of its own. So no relay ties payments to two wallets, or a
  payment and a transaction, to one sender by the way they came. A
  spare is opened in the stead of the one that was used. **[built]**:
  the way is let go when nothing has passed along it for two minutes,
  as before, and not at once; a second payment to the same wallet
  within that time goes by the same way.
- A spare does not begin at a relay that the wallet itself is reached
  at, while there are others: that relay knows the wallet by its id,
  at the end of another way. **[built]**
- A wallet that is reached at several relays is paid at one that a
  spare can go on to. **[built]**
- A node that is itself a relay, where three are listed, has no third
  to go on to, and keeps no spares: its ways are opened whole, as
  before. **[built]**
- What is done every second (the ways looked to, the wallet's
  payments gone on with) is done at once when `pay` is typed. Before,
  a payment was not begun until the second was over. **[built]**
- A spare says PING every 30 seconds, as a wallet says that it is
  there, so that its relays keep it. Spares are kept only while a
  wallet is online. **[decided]**

## 8. A payment, whole

1. `pay` is typed. The node finds the relays that the payee is
   reached at, and a spare goes on to one of them.
2. It asks that relay what the payee announces, and checks the
   answer against the address. **[built]**: it is asked for at every
   payment, as before. An announcement kept from the payment before
   would be sealed to a key that the payee has no more, if the payee
   began again in between: and such a payment waits five minutes
   before it is given up. That is not worth the one answer saved.
3. It seals the slate to the key announced, with a key for the answer
   made for this slate, and gives it to the relay.
4. The relay passes it down the payee's way: "passed on".
5. The payee answers, signs the answer with its SLH-DSA key, and
   seals it to the slate's key. It goes back by the relay and the
   payer's way. The payer checks the signature against the address.
6. The payer finishes the transaction and gives it to another relay,
   by another way, to be told of.
7. The payment's way is closed. A spare is opened.

Steps 3 to 6 are as today. The key that the payee announces is as
today: new every 30 minutes, kept 2 hours. A key for each payment
would take a round trip more to the payee, and is not in this design.
**[open]**

## 9. Between neighbours

- **Short steps go at once.** A step of no more than sixteen
  datagrams (18,272 bytes, which holds the 16 KiB length) is sent in
  as many STEPs, each marked as a part, with which part it is and the
  first bytes of the hash of the whole. The neighbour puts them
  together. One leg a hop, where there are three. What is longer is
  told of and asked for, as today. **[decided]**
- **Should a part be lost**, the step is told of once, 400 ms later
  (CARRY), and asked for as before. A neighbour that has the step
  already asks for nothing; and no step is taken twice, in parts and
  then asked for. **[built]**
- **Openings go at once too**, from anyone. **[built]**: every step is
  between peers, and carries the echo that the peer was given at its
  address, so a step from an address that nobody is at is not taken
  in the first place. A relay still answers a host that is no relay
  of the list 8 openings a second and holds 256 ways of it.
- **The count is another on every stretch of a way.** **[built]**: not
  by a number added, as was agreed. Counts rise by one, so two relays
  that are not neighbours would see the same rise, and know the way
  for one. Each relay turns the count by a keyed permutation of 64
  bits (four rounds of halves, keyed of the hop's keys), which
  whoever opened the way can undo: the count on one stretch is
  nothing like the count on the next. The last relay alone has the
  true count of what is sent to it, and holds it to a window of 64, as
  before; a relay between remembers the last 64 counts that passed,
  and passes none twice.
- **And, since**: a relay between that passed none of the last 64
  twice passed an older one again, as whoever was before it, or after
  it, could send whenever they liked: and peeled or covered it with
  the stream it had before. The count is now a block and a place in
  it (the last six bits). A relay moves the block by a number of its
  keys, and shuffles the place by a keyed permutation of that block's
  own: so a count is still another on every stretch, and the order
  that the things of a block go in is another too. But what is of a
  later block is of a later block on every stretch, and each relay
  holds what passes it, either way, to a window of the block of late
  and the one before: nothing older passes, and nothing passes twice.
  What rises together on two stretches so is a block of 64 things,
  which is no more than counting what passes tells. Whoever opens a
  way counts what it sends to each relay that it adds anew, from a
  block after what it sent to the last before it, and further by
  chance; and a relay counts what it says back from after what the
  relay before it said, which that one tells it in the opening's
  count. So what passes each relay rises still as the way goes on, and
  the last relay's count says nothing of how much went before it was
  on the way, nor how far along it is: as it did, being the count of
  all that was ever sent along it, which the first relay could count
  too. **[built]**
- **And, after**: a relay moved blocks by one number both ways, and
  began what it said back further on by a number of the hello, which
  the relay before it passed on: so the first and the last relay of a
  way, putting together where the openings began, had what the middle
  one moves by, and every count of the way on both their stretches
  told them it was one. Now each relay turns what goes out and what
  comes back by a key and a number each, of its keys; begins what it
  says back further on by a number of its keys too (up to 2^50 blocks),
  which no relay sees; and whoever opens a way begins what it sends to
  a relay further on by chance as far. What a relay moves by is four
  times wider again (up to 2^52 blocks). So what two relays of a way
  hold of where stretches began narrows what another moves by to no
  less than a quarter of all it may be; and two relays that would test
  whether a stretch of each is of one way, by whether the one is moved
  from the other by no more than a relay moves, find that so of half
  the pairs that are not one. What goes out says nothing of what comes
  back. What is left them is a bit or two for each pair that they test,
  that it holds over time, and timing: relays that see one way pass
  them, and when, can know it for one by that, as they could before.
  **[built]**
- **What a relay says back** was counted from a number of its own that
  every relay before it saw as it was: the first and the last relay
  of a way knew it for one by that. It is turned at every relay, as
  what goes out is. **[built]**
- **Way numbers** are a hash of a secret number and of how many were
  made: in no order to whoever is given them. **[decided]**
- All of this changes what relays say to each other. The test
  network is begun anew with it: nothing is kept compatible with
  what was before, and the version of the protocol stays 1.
  **[decided]**

- **Found on the way, and mended**: a node told its peers of the
  first transactions of its pool now and then, and when a peer first
  came: its wallet's own among them, that it had given to a relay to
  tell of, if the relay had not yet. They are told of no more until
  the relay has. **[built]**

- **Found on the way, and mended**: a wallet said along its way that
  a message came down it (TAKEN), and its relay answered nothing. A
  way that what is said along it is not answered on within ten
  seconds is given up as one that goes nowhere: so the wallet gave up
  its way after each message that came down it, unless it happened to
  say that it was there in that while, and was out of reach until it
  had another. Anyone that knew its id could have it so as often as
  they liked, with messages that it would not take. The relay answers
  TAKEN now, with NOTED and the id, which says nothing more. **[built]**
- **And**: a relay told a wallet the number of what it held for it,
  along whatever way the wallet said it was there, though it was held
  at the end of another. A wallet that took a new way, where the relay
  did not move what it held to it, took itself to be reached along
  it, and said only that it was still there: which keeps nothing at
  the end of another way, so that what was held was let go when the
  old way had been quiet long enough, and the wallet heard of it only
  then. Now it is told none, unless what is held is at the end of the
  way that it says it is there along, or is of a later number than it
  said (another node's, of the same wallet); and it says that it is
  here again. **[built]**
- **And**: a message given again down a way, by whoever gave it,
  while the relay kept it, was refused, and the payment given up. So
  it was when it had gone down a way of the wallet's that the wallet
  gave up before it came, and whoever paid gave it again, hearing
  nothing. It is passed on anew now, where the wallet is at the end of
  another way than it went down; and else nothing more is done of it.
  **[built]**
- **And**: whom a message came of was remembered for ten minutes,
  though the way it came by was gone, and an answer could no longer go
  down it. Whoever opened many ways, gave one message down each to a
  wallet of their own, and let the ways go, filled what a relay
  remembers with routes of one each, of which none had the most: and
  every payer after was refused. And a payer whose way was made anew,
  giving its message again down the new one, was refused it as another
  would be. Now what is of a way is forgotten with it: the routes of
  what came down it, and what was kept of it. Where routes
  of ways that are open fill all, and no giver has the most, room is
  made of the wallet that most are for, those of wallets that hold no
  session here being counted as of one: so one who would hold them all
  must keep as many ways open, each to a wallet of its own that is
  there, as are remembered, which are more than the sessions a relay
  holds. **[built]**
- **And**: a message for a wallet that was passed on, and let go for
  room before the wallet said that it took it, lost its route: the
  answer was lost, and whoever paid was never told. Now its route is
  kept; whoever gave it is told when the wallet says that it took it;
  and given again by them, it is passed on again. What was never
  passed on, and was asked for a while since (two seconds) and has not
  come, is let go first: what is coming yet goes by its age.
  **[built]**
- **And, since**: the routes of a way that was gone were forgotten
  with it, and whoever had the message's bytes could give it first
  down a way of their own, and have its answer. And where the routes
  of all were full, room was made of the wallet that most were for:
  whoever gave one message each down many ways to a wallet had that
  wallet's true routes forgotten for anyone else's, and then had its
  payers refused. Now routes are kept in a share for each wallet
  (256, and since 1,024), and what is given for one wallet competes only with what is
  given for it: of its share, those whose givers were not told go
  first, then of the giver that has the most, the oldest. A relay
  remembers no fewer routes in all than two for each session that it
  holds, whatever its sessions are set to: where all are full, room is
  made of the wallet that has more than one more than this one would,
  those of wallets that hold no session being counted as of one, and
  so a wallet that has none is never refused. A route whose way is
  gone is kept, with nowhere to go back to, until its time is out.
  Whoever gives a message down a way gives with it 32 bytes that claim
  it, of a secret of the node's and the message's id: given again with
  the same, down another way, the answer goes back down that one too
  (to three at the most), and given by anyone else, it is refused.
  **[built]**
- **And, after**: many that gave one message each, down ways of their
  own, to a wallet that took them, had the route of a true message let
  go while it was on its way to the wallet, as it was the oldest of
  those whose givers were not told yet: its answer came back to
  nothing. Now, of a wallet's share, what was answered goes first;
  then what waits on its answer longer than whoever gave it waits (four
  minutes); then what was not told yet, but never what was passed on
  in the last ten seconds and is on its way yet; then what waits on its
  answer. Where all is on its way, one more is refused. And what a node
  claims a message by is of the relay it gives it to as well, so that a
  relay cannot claim it at another. **[built]**
- **And, after that**: whether a message was on its way was taken of
  whether it was kept, and whoever gave the wallet as many as are kept
  for it, at once, had it let go for room, and then its route. Now it
  is taken of the route alone: not told yet, given in the last ten
  seconds, and the wallet where it was passed on to. And of what is
  kept for a wallet, what is on its way goes last. A wallet's share of
  routes is 1,024 now. What is left: what waits on an answer longer is
  held to the share, and whoever gives a wallet as many as its share
  holds, which it takes, in less time than an answer is waited on
  (four minutes), some four a second, has the oldest of those let go.
  A wallet answers what it takes at once, and what it does not answer
  it refuses (as all but invoices, with `--no-auto-receive`): none waits
  on its owner, so what is let go so has had its answer. Refusing more,
  in its stead, would let the same many keep the wallet from being
  paid. **[built]**
- **And**: two nodes that run the same wallet, saying so of the same
  number, each had the relay hold it at the end of its own way in
  turn: a signature checked each time, and neither told. Now where it
  is held stays so while it is not quiet there (45 seconds): and once
  both are seen to be there, the other is told that it is held
  elsewhere (HELD with a byte more), and warns that the wallet runs
  twice. A wallet whose way was made anew is held at the end of the
  new one once the old is quiet, or gone. **[built]**
- **And, since**: once the other node had been turned away, that was
  kept for good: a wallet whose way was made anew long after was told
  that it ran twice, and waited. Now it is kept of where it was turned
  away, while that place is heard, and let go once it is quiet.
  **[built]**
- **And**: a way that waited for a relay to be a peer, rather than go
  first by one that knows the wallet, waited in silence. It is said in
  the log once, as it begins to wait. The listed relays are sought as
  peers already, as the seeds are. **[built]**

## 10. What is not changed, and what is left

Not changed: three relays a way; the wrapping and the seal; what a
relay keeps of ways and how many; the lengths that what is said is
filled out to, but the second (12 KiB, section 4); where a wallet is reached;
IPv4 only. **[decided]**

Left for later, each **[open]**:

- A classical exchange (X25519) beside ML-KEM, in the hop's keys and
  in what is sealed to a wallet: 32 bytes each way, against lattices
  being broken by an ordinary computer.
- Something that hides when a node is paid: steps of one length, or
  steps that say nothing, sent all the time. Costly.
- A first relay that a node keeps, once many relays are listed.
- A relay more before the one that the payee is reached at, as Tor
  has it for its hidden services. A hop more at every payment.

## 11. What is expected

| | today | expected | |
|---|---|---|---|
| "begun" to "passed on", on the test network | about 9 s | 1 to 2 s | **[measure]** |
| Signatures at a way's opening | 3 | 0 | |
| A relay's answer to an opening | 6,349 bytes, asked for in parts | 1,120 bytes, one datagram | |
| A relay signs | at every opening | about once a day | |

## 12. Order of building

1. Measure: 128s signing and checking, on this code's hash; the pause
   as it is, on the test network.
2. SLH-DSA-128s (`src/slhdsa.rs`), with the standard's test vectors.
3. Put it in the stead of ML-DSA for wallets: ids, announcements,
   answers, receipts, certificates of names. The second length of a
   way settled (section 4).
4. The handshake key, its certificate, and the handshake of section
   6: `src/onion.rs`, `src/way.rs`. ML-DSA is gone after this.
5. Spare ways, a way for each payment, and beginning at once:
   `src/routed.rs`, `src/server.rs`.
6. Short steps at once; counts by relay; way numbers at random.
7. The announcement kept between payments. (Dropped: section 8.)
8. Measure again, on the test network, with all three relays on the
   new build.

Steps 3, 4 and 6 each change what nodes say to each other. They may
be built apart and are to reach the test network together.
