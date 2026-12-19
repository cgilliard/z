//! How a node comes to the chain that its peers have, and tells them
//! of its own: by the messages of the chain ([`crate::message`]).
//!
//! Like the peers ([`crate::peers`]), this reads no clock and no
//! socket: a message that came is given, with the time, and what is
//! to be sent and what is to be kept is given back. Whether a message
//! is to be heard at all, by its echo, is seen to before it is given
//! here.
//!
//! # Headers
//!
//! A node tells each peer of the last header of its chain: when that
//! is a new one, and now and then besides. A node that does not know
//! the header before it asks for the headers of that chain from its
//! own height on ([`Climb`]): of every peer that told of a chain so
//! high, sixty-four at a time, several runs of each at once, and each
//! run of one peer. They are taken in their order, each held to the one
//! before it: those that come before their turn wait for it. If the
//! first that comes does not go on from a header that it knows, the
//! two chains parted earlier, and it asks again from further back: by
//! four, then sixteen more, then sixty-four, until one does. A peer
//! whose headers do not go on from those taken before them is of
//! another chain, and is asked for it after.
//!
//! Headers that come in another order than they were sent, or not at
//! all, are not waited for long: a run that has not come in time is
//! asked of another peer as well.
//!
//! # Blocks
//!
//! What is wanted follows from the headers that are known, and from
//! nothing else: the blocks on the way to the header of the most work,
//! whose transactions are not had ([`Chain::wanted`]). A few are asked
//! for at a time, each of one peer that has it, and no more of one
//! than its share, in parts: the first parts that come say how many
//! bytes there are and what their hash begins with, and the rest are
//! asked for some at a time. When all have come, and are the bytes of
//! that hash, they are given to the chain, which holds them to the
//! rules.
//!
//! # Of many peers
//!
//! The headers, the blocks, and the state that a node begins from are
//! each asked of a crew of peers ([`Crew`]): eight unless the node is
//! told otherwise, or as many as there are, down to one, and others
//! taken on as they come. Each peer is asked for a few things at once,
//! as many as fill the way to it, and for the next as soon as one has
//! come: so one that is quick to send is asked for many, and one that
//! is slow for few. An asking that has not been answered in a few of
//! the peer's round trips has what it was for asked of another as well
//! ([`OVER_TRIPS`]), and whichever answer comes first is taken: so no
//! one peer, slow or silent, holds the rest back for long. When nothing
//! is left that nobody is asked for, a peer with room asks for what
//! another is asked for. A peer that runs out of time again and again
//! is let go, and another taken on in its place; but one that is the
//! only one is asked again, each time after longer. None is struck for
//! being slow: only for what it sends.
//!
//! A place in a crew is kept by what comes, and not by being there. A
//! peer is of the crew of blocks only while it has, by the chain that
//! it told of, one of the blocks that are wanted: one that has none
//! would never be asked for any, and so never be found slow, and would
//! keep its place from one that has them. And an asking for headers is
//! given longer, past its time, only for headers that come in its
//! order: a peer that sends, now and then, headers that are not the
//! next, or none, keeps no asking open by that, and runs out of time
//! as one that sends nothing does.
//!
//! # How much is asked for at once
//!
//! A peer sends what it is asked for, all at once, and keeps nothing
//! of who asked: so it is whoever asks that sets the pace, and how
//! much it asks for at once is how much is on the way at once. That
//! is kept for each peer ([`Link`]), by what came of what was asked
//! of it. It begins at sixty-four parts, is twice as much after each
//! asking that came whole, up to 512, and is what came of it after
//! one that lost more than a part or two in a hundred: from then on
//! it is raised by a little each time, and not doubled, above what
//! the way was seen to bear. A way that loses a part now and then
//! whatever is sent, as one by a satellite does, is held to bear
//! what was asked. What is known of a peer is kept from one block to
//! the next, so that only the first block of a peer begins small.
//!
//! What did not come is asked for again alone, as runs of parts, with
//! what has not been asked for yet after it: and soon. A peer sends
//! the parts in their order, so when the last of an asking has come
//! the others were lost, or are a moment behind it. Where the last
//! has not come, the asking is over when nothing has come for twice
//! the time that the peer takes to answer, which is kept for each
//! peer as well, from an asking to its first part. An asking that
//! nothing comes of is waited on as long as it ever was, and says
//! nothing of the way: the peer may have nothing to send. All of
//! this is looked at many times a second ([`Sync::pace`]), between
//! one tick and the next.
//!
//! On a way that is slow, what is asked of a peer waits its turn
//! behind what was asked of it before: several blocks are asked for
//! together, and a peer answers in the order that it is asked. So
//! while anything comes of a peer, nothing that is asked of it is
//! overdue for not having begun to come. And each asking has a
//! number, which its parts carry in their tag: when a part comes of
//! an asking that was made after another, that other has had all
//! that it is to have, and what is missing of it is asked for again
//! at once. Nor is more asked for at once than comes in a few
//! seconds at the rate that parts are seen to come at ([`DRAIN`]):
//! what a peer sends at once is not to stand in the way, for long,
//! of whatever else it has to say.
//!
//! Transactions that do not hold may be no fault of the block: no
//! header is over the signatures, so a peer can send others than the
//! block's. They are asked for again, of another peer each time. A
//! block that has failed some times, or that nobody sends, is spurned
//! for a while: it and what is after it are not wanted then, and the
//! node goes on to the next best that it knows of. Only for a while,
//! as it may be that the peers that were asked were the ones at fault,
//! or that what was sent was lost on the way.
//!
//! # Transactions
//!
//! A node tells its peers of each transaction that it takes into its
//! pool ([`crate::pool`]), by its id: but not the peer that it had it
//! from. A peer that has not that transaction, and has not asked for
//! it before, asks for it as a block is asked for, in parts, and takes
//! it into its own pool if it would hold in the next block: and so
//! tells its own peers. A peer that is new is told of the first of
//! the pool with the last header, as every peer is now and then.
//!
//! What was asked for once is not asked for again, whatever came of
//! it: it is in the pool, or was in a block, or did not hold. The ids
//! of some thousands are remembered for that.
//!
//! No host is asked for more at once than its share, nor has more
//! waiting to be asked for, whatever its ports; what comes free goes
//! to the host that is asked for the fewest; and one that sends a part
//! now and then is given no longer for it than what has come earns
//! ([`LOOSE_FETCHES`], [`LOOSE_OVER`]).
//!
//! # Beginning from a proof
//!
//! A node that is far behind the chain does not ask for every block.
//! A block's proof is the chain's, with that block in
//! ([`crate::chained`]): so the node takes one block, some way under
//! the best header (the **sync point**: a day of blocks, unless it is
//! told another number), and the outputs as they were after it. With
//! both, the chain begins from there ([`Chain::begin_over`]): the
//! proof is checked against what the header states, the outputs are
//! held to the same, and no block before is applied. The blocks after
//! it are then asked for and applied as any are.
//!
//! It begins under the best header, and not at it, so that what it
//! begins from is not a block that may yet be taken back: it applies
//! the last day's blocks itself, and has what takes each of them
//! back. And the outputs after a block that is a day old are the same
//! for as long as a node takes to get them, from any peer that has
//! that block in its chain and can still go back to it.
//!
//! A node does this when it is more blocks behind the best header
//! than it is set to catch up from by applying them (two days, unless
//! told: twice the sync point at the least, so that a node that has
//! just begun so is not at once so far behind as to begin again); and
//! when the best chain parted from its own before the
//! lowest block that it can go back to, which it cannot go over to
//! any other way. It then begins from a block above where they
//! parted.
//!
//! # The outputs, in pieces
//!
//! The outputs after a block are not given whole. The tree that they
//! are the leaves of ([`crate::outputs`]) is cut where it is ten
//! levels high: a **piece** is the outputs of 1,024 positions that
//! lie together, and is known by the hash of its part of the tree.
//! First the node asks for the **roots**: the next position, and
//! those hashes, one for each piece up to that position. From them
//! alone it makes the root of the whole tree, and holds that and the
//! next position to what the block's header states: so the roots are
//! known to be that chain's before any output has come. Then it asks
//! for the pieces, of the peers that told of a chain as high as the
//! block, many at once, in any order. Each is held to its own root
//! when it comes, by itself: one that is not what its root says is
//! asked for again, of another peer, and nothing else is lost by it.
//!
//! What comes is kept as it comes, a piece at a time, and is not in
//! mind ([`Keep::Piece`], [`crate::pagereceive`]): whoever keeps it
//! tells this of how much it has done, and of the state once all of it
//! has come ([`Sync::staged`]). When it has, and the block is had, the
//! chain begins from there, over that state.
//!
//! A node gives the roots and the pieces of the outputs after any
//! block of its chain that its state can still undo: as they were,
//! from the state as it is and what undoes each block since
//! ([`crate::pagestate::Past`], [`state_bytes`]). Each is made when it
//! is asked for, of the part of the outputs that it is of and no more.
//!
//! # The names, in pieces
//!
//! The names that are registered come with the outputs, and the
//! chain begins over both. Their tree ([`crate::names`]) is not
//! filled from one end, as the outputs' is: a name lies where its
//! hash says, and whoever registers names can have many lie
//! together. So it is not cut at one level. The roots have, after the
//! outputs' roots, the **parts** of the names' tree that the names
//! are given by: each the highest part that has few enough names
//! under it ([`NAMES_A_PIECE`]), by its level and its place, with its
//! hash ([`cut`]). From those the node makes the root of the names'
//! tree, which the block's header states with the outputs' root. A
//! piece of the names ([`NAMED`]) is the names under one of the
//! parts, and is held to that part's hash.

use crate::auxiliary::Leaves;
use crate::backend::Backend;
use crate::body;
use crate::chain::{Chain, Change, Entry, Invalid, Weighed};
use crate::consensus;
use crate::error::Error;
use crate::hash::{Digest, Domain, hash_in};
use crate::header::Header;
use crate::message::{
	CHECK_LEN, Check, Cookie, MAX_ASKED_HEADERS, MAX_ASKED_PARTS, MAX_HAVE, MAX_HEADERS, MAX_RUNS,
	MOST_LENGTH, Message, ROOTS, Run, part_len, parts,
};
use crate::name;
use crate::names::{self, Names};
use crate::outputs::{self, Outputs, Record, Under};
use crate::pagereceive::{Target, check_names, check_piece, check_roots};
use crate::pagestate::Past;
use crate::payment::Transaction;
use crate::pool::Pool;
use crate::request::Whole;
use crate::sealed;
use crate::shares::Shares;
use crate::tree;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

/// How long what was asked for is waited for before it is asked for
/// again, in milliseconds.
pub const ASK_AGAIN: u64 = 2_000;
/// How many parts are asked for at once of a peer that nothing is
/// known of yet: and the most, and the fewest, that are asked for of
/// any ([`Link`]).
pub const WINDOW_FIRST: u16 = 64;
pub const WINDOW_MOST: u16 = MAX_ASKED_PARTS;
pub const WINDOW_LEAST: u16 = 8;
/// One part in so many may be lost of what was asked for, and the way
/// to the peer still be held to have borne it.
pub const LOST_MOST: usize = 32;
/// How long parts that have begun to come are waited for, with no
/// more of them coming, before those that have not come are asked
/// for again: twice the time that the peer takes to answer, and no
/// less and no more than this, in milliseconds.
pub const WAIT_LEAST: u64 = 100;
pub const WAIT_MOST: u64 = 4_000;
/// How many parts all the peers together are asked for at once, before
/// anything is known of what comes: and the fewest, and the most, that
/// they ever are ([`Flow`]). And how many of them a thing that is asked
/// for takes, at the least: so that no more things are asked for at once
/// than what is on the way at once is enough for.
pub const FLOW_FIRST: u32 = 64;
pub const FLOW_LEAST: u32 = 16;
pub const FLOW_MOST: u32 = 64 * WINDOW_MOST as u32;
pub const FLOW_EACH: u32 = 16;
/// Over how long the parts that come are counted, to tell at what rate
/// they come of all the peers together: in milliseconds.
pub const FLOW_OVER: u64 = 500;
/// How long after the last part that was asked for has come the
/// others are waited for, which were sent before it: in
/// milliseconds.
pub const SETTLE: u64 = 20;
/// How long what is asked for at once is to take to come, at the most,
/// at the rate that parts are seen to come at: in milliseconds. A
/// peer sends all that it is asked for at once, and on a slow way it
/// waits there, with whatever else the peer says behind it.
pub const DRAIN: u64 = 4_000;
/// How often what is being asked for is looked at, to ask again for
/// what has not come ([`Sync::pace`]): in milliseconds.
pub const PACE: u64 = 10;
/// How often a peer is told of the last header, though it is not new.
pub const TELL_EVERY: u64 = 30_000;
/// How often, at the most, a peer is told at once what the chain is at
/// and what the pool has ([`Sync::greet`]): in milliseconds. A peer has
/// it done by asking for the peers that the node knows, which it may do
/// as often as it likes.
pub const GREET_EVERY: u64 = 5_000;
/// How often, at the most, a peer that told of a header behind this
/// node's chain is told of the chain's last in answer
/// ([`Sync::tell_back`]): in milliseconds.
pub const TELL_BACK: u64 = 1_000;
/// How many blocks are asked for at once.
pub const FETCHES: usize = 32;
/// How many times a block is asked for again of a peer that does not
/// send it, before it is asked of another: and how many times a block
/// may be sent and not hold, before it is spurned.
pub const TRIES: u32 = 3;
/// How many times headers are asked for again of a peer that does not
/// send them, and of how many peers in turn a block is asked that none
/// of them sends, before it is spurned.
pub const ASKS: u32 = 8;
/// How long a block is spurned for, in milliseconds: after which it
/// is wanted again, as it may have failed by no fault of its own.
pub const SPURN_FOR: u64 = 600_000;
/// Of how many chains the blocks are asked for at once, [`FETCHES`] of
/// each: the chain of the most work first, but one whose blocks have
/// not come, or have not held, after those that nothing is against.
/// And how often the chains are looked for though all that can be is
/// being asked for, in milliseconds: they are long to find.
pub const CHAINS: usize = 4;
pub const SEEK_EVERY: u64 = 1_000;
/// How many headers it is kept of who told of each, before those of
/// headers that are in mind no longer are let go.
const SOURCES: usize = 1 << 13;
/// How many transactions are asked for at once, how many wait to be,
/// and of how many it is remembered that they were. And how many of
/// each are of one host's telling, at the most, whatever its ports
/// ([`crate::serve::host`]): so that a host that tells of many that it
/// does not send takes its share of the room, and leaves the rest to
/// what the others tell of. (The askings that come free go first to
/// the hosts that are asked for the fewest, and not to whoever told
/// first: so hosts that hold every asking between them, each its
/// share, keep none from another that tells of one, for longer than
/// one of theirs is waited on. And where as many wait as may, one that
/// a host tells of that has fewer waiting than another would then have
/// waits all the same, and the oldest of the host that has the most
/// waits no longer, as with the things asked for by their hashes.)
pub const LOOSE_FETCHES: usize = 32;
/// How many things that are asked for by their hashes may be being
/// asked for at once ([`Sync::fetch_object`]), of each kind
/// ([`Object::room`]): consensus files, which are the node's own to
/// want; announcements and sealed messages, of wallets and of the relay;
/// and steps of ways. Each kind has its own room, so that what is told
/// of one kind does not keep the node from asking for another; and so
/// that a peer that offers sealed messages, or steps of ways, without
/// end does not have the node ask for all of them, nor have each part
/// that comes be looked for among them all.
pub const FILES_MOST: usize = 4;
pub const ANNOUNCES_MOST: usize = 256;
pub const SEALED_MOST: usize = 512;
pub const STEPS_MOST: usize = 256;
/// How many of a kind are asked for of one host at the most, whatever
/// its ports ([`crate::serve::host`]): no fewer than a relay asks for of
/// one at once ([`crate::relay::ASKED_EACH`], [`crate::relay::EACH_GIVER`]).
/// (Where as many of a kind are asked for as may be, one of a host that
/// has fewer than another is asked for all the same, and the oldest of
/// the host that has the most is asked for no longer: so whoever tells of
/// the most loses first, and not whoever tells of little.)
pub const ANNOUNCES_EACH: usize = 32;
pub const SEALED_EACH: usize = 64;
pub const STEPS_EACH: usize = 32;
/// And how many bytes the steps of ways that are asked for may be, all
/// together, as far as they are known: each as long as its first part
/// says it is, and nothing until a part of it has come. (Of the others,
/// as many as may be asked for are fewer bytes than this, each as long as
/// one of its kind may be.)
pub const STEPS_BYTES: usize = 48 << 20;
const _: () = assert!(crate::relay::ASKED_EACH <= ANNOUNCES_EACH);
const _: () = assert!(crate::relay::EACH_GIVER <= SEALED_EACH);
pub const LOOSE_EACH: usize = 4;
const WAITING_MOST: usize = 1024;
const WAITING_EACH: usize = 64;
const SEEN_MOST: usize = 4096;
/// How many times more a transaction is asked for of the peer that told
/// of it, after an asking of it came to nothing: as the parts of it, or
/// the asking, may have been lost on the way. Else one that was lost is
/// not had until another peer tells of it, or the same one does after
/// it has asked of so many others since that this one is forgotten
/// ([`SEEN_MOST`]): which, where the node has one peer that tells of
/// transactions, may be many minutes, or never.
const LOOSE_AGAIN: u8 = 2;
/// The most bytes that a transaction is, as it is asked for, unless
/// the node is told otherwise ([`Sync::loose_most`]).
pub const LOOSE_MOST: u32 = 1 << 18;
/// How long a transaction is asked for, in milliseconds, once a part
/// of it has come, beside [`LOOSE_PART`] for each part that has: and
/// no longer, however long its first part says it is, nor than a thing
/// asked for by its hash is given ([`OBJECT_PART`]). So a peer that
/// sends a part now and then, of one that it says is long, holds it
/// from whoever else told of it for no longer than what it has sent
/// earns, and not for as long as all the parts that it says there are
/// would be given. (One that nothing comes of at all is given up after
/// so many askings, each as long as the way to the peer is given
/// ([`TRIES`]).)
///
/// Each part earns half a second: so a peer that sends two parts a
/// second or more, all the while, as an honest one on a slow way does
/// that is asked for a few at once, is waited for until all has come,
/// or the most that anything is given; and one that sends fewer falls
/// behind what it earns, and is given up within some seconds. What it
/// takes to hold a transaction is then to send it, near enough.
pub const LOOSE_OVER: u64 = 4 * ASK_AGAIN;
pub const LOOSE_PART: u64 = 500;

/// Of how many headers it is remembered that their work was done, so
/// that it is not done again for another peer's copy: as many as the
/// chain keeps what came of it for ([`Chain::worked`]).
const WORKED_KEPT: usize = 1024;

/// How long headers are waited for, after some that were not known
/// came, before blocks are asked for without them: in milliseconds.
pub const COMING: u64 = 3 * ASK_AGAIN;
/// How many times beginning from a proof may come to nothing, before
/// a node leaves it for a while ([`SPURN_FOR`]).
pub const QUICK_TRIES: u32 = 8;
/// How many pieces of the outputs are kept as they were made, to be
/// given part by part: and of how many blocks the state as it was
/// after each is kept to make pieces of ([`Past`]).
pub const STATES_SERVED: usize = 32;
pub const VIEWS: usize = 4;
/// How many levels of the outputs' tree a piece of the outputs is:
/// so that it is the outputs of 1,024 positions.
pub const PIECE: usize = 10;
/// The most bytes that a piece is: how many outputs it has, and for
/// each, where it is in the piece, and the output.
pub const PIECE_MOST: u32 = 2 + (1 << PIECE) * (2 + Record::BYTES as u32);
/// The most pieces that are asked of one peer at once: three in four
/// of the askings that a peer holds of one host at once, unless it is
/// told otherwise ([`crate::serve::DEFAULT_QUEUE_EACH`]), so that there
/// is room for blocks besides and none is refused; and no more than a
/// peer keeps as they were made ([`STATES_SERVED`]), so that what is
/// asked for again of one is not made again.
pub const PIECES_A_PEER: usize = crate::serve::DEFAULT_QUEUE_EACH * 3 / 4;
const _: () = assert!(PIECES_A_PEER <= STATES_SERVED);
/// How many parts a piece is taken to be until some have come: after
/// that, how many the last that came were, evened out.
pub const PIECE_PARTS: u32 = 16;
/// The most bytes that the pieces that are being asked for may come
/// to, all together: for what has come of each is kept until all of it
/// has. Some two hundred and fifty pieces of the most bytes, of every
/// peer together, which is more than the ways to eight peers bear at
/// once ([`WINDOW_MOST`]).
pub const PIECES_HELD: usize = 16 << 20;

/// How many peers each kind of thing is asked of at once: the blocks,
/// the headers of a chain ahead, and the state that a node begins from
/// ([`Crew`]). Others take the place of those that are let go, as there
/// are others.
pub const CREW: usize = 8;
/// How long an asking of a peer is waited for, before what it was for
/// is asked of another as well: so many times the time that the peer
/// takes to answer, and no less and no more than this, in milliseconds.
/// Of a peer whose time is not known yet, [`ASK_AGAIN`]. And twice as
/// long for each asking of that peer in a row that ran out of time, up
/// to the most.
pub const OVER_TRIPS: u64 = 4;
pub const OVER_LEAST: u64 = 1_000;
pub const OVER_MOST: u64 = 30_000;
/// How many askings of a peer in a row may run out of time before it is
/// let go, if another can take its place: and for how long it is then
/// passed over, in milliseconds. A peer that is the only one is not let
/// go for that.
pub const LATE_MOST: u32 = 3;
pub const LET_GO_FOR: u64 = 60_000;
/// How long it is remembered, in milliseconds, how many askings of a
/// peer in a row ran out of time, once it has left the crew with
/// nothing that is wanted ([`Crew::top_up`]): so that when it is taken
/// on again, it is as late as it was, and not new. At the chain's tip
/// nothing is wanted between one block and the next, and a peer that
/// tells of each block first and sends none would else come back each
/// time as one never late, and be asked first again, and never be let
/// go. Some blocks' while: and of no more peers than [`LATES_KEPT_MOST`].
pub const LATES_KEPT: u64 = 3_600_000;
pub const LATES_KEPT_MOST: usize = 4 * CREW;
/// How many times as long as blocks have been taking to come, part
/// for part, a block may take, before it is asked of another peer as
/// well, and its peer has run out of time: and how long besides, in
/// milliseconds. Until a block has come whole, by which to tell,
/// [`OVER_MOST`]. So a peer that answers each asking just in time, a
/// few parts at once, holds no block for long that the others would
/// have sent: and on a way that is slow to every peer, none is asked
/// of another for that.
pub const SLOW: u64 = 4;
pub const SLOW_SLACK: u64 = 100;
/// How many askings in a row a peer may send nothing of a consensus
/// file, before the file is asked of the next peer: fewer than of other
/// things ([`TRIES`]), as any peer may have it, and one that has it not
/// sends nothing. And how long a thing that is asked for by its hash
/// may be in coming, in all, though something of it comes each time:
/// [`OVER_MOST`], and so long for each part of it, in milliseconds.
/// After that it is asked for no longer, and whoever wants it asks the
/// next peer: so that a peer that sends it a part at a time keeps it
/// from a node for no longer than that.
pub const FILE_TRIES: u32 = 2;
pub const OBJECT_PART: u64 = 100;
/// How many runs of headers are asked of a peer at once, and how many
/// are being asked for in all, from the next that is to be taken: which
/// is as many as are kept of those that came before their turn.
pub const RANGES: usize = 4;
pub const RANGES_AHEAD: usize = 32;
/// How long a run of headers is waited for, at the most, before it is
/// asked for again: and for how long a peer whose runs do not come is
/// passed over, where others can be asked. Less than of blocks
/// ([`OVER_MOST`], [`LET_GO_FOR`]): a run is small, and is soon asked
/// for again, and what did not come was as likely lost on its way here
/// as not sent. In milliseconds.
pub const HEADERS_WAIT_MOST: u64 = 4_000;
/// How many parts a run of headers is counted as, of what all the peers
/// are asked for at once ([`Flow`]): about as many datagrams as it comes
/// in.
pub const HEADERS_EACH: usize = 16;
/// Of how many peers a header is asked that is known already, to see
/// that the peers are heard at all, while headers that were coming have
/// stopped and nothing else comes.
pub const PROBED: usize = 3;
pub const HEADERS_GONE_FOR: u64 = 10_000;
/// How many times a run of which something came, and not all, is asked
/// for again of the same peer, before the peer is held to have run out
/// of time: what came says that the peer answers, and the rest was lost.
pub const RUN_AGAIN: u8 = 3;
/// How many names a piece of the names has at the most: and the most
/// bytes that such a piece is, which says how many names it has, and
/// each of them. Fewer than a piece of the outputs has outputs, as
/// each name has some hundred and twenty hashes of its own in the
/// tree, which are kept with it.
pub const NAMES_A_PIECE: usize = 1 << 8;
pub const NAMED_MOST: u32 = 2 + (NAMES_A_PIECE * name::Record::BYTES) as u32;
/// How many pieces of a state that is coming may wait to be kept, having
/// come: while more do, no more are asked for ([`Sync::pull_states`]).
pub const KEEPING_MOST: u64 = 4096;
/// How many parts of the names' tree are taken for the names of a
/// block, at the most: as many as sixteen million names are cut into,
/// which a chain of five names a block has after sixty years.
pub const NAME_PARTS_MOST: usize = 1 << 16;
/// What the number of a piece has set, if the piece is of the names:
/// the rest of the number is then which of the parts of the names'
/// tree, as the roots give them, the piece is the names of.
pub const NAMED: u32 = 1 << 31;

/// What the piece `piece` of the outputs after the block of the
/// header `block` is known by, as it comes in parts.
pub fn piece_id(block: &Digest, piece: u32) -> Digest {
	hash_in(Domain::StateOf, &[block, &piece.to_le_bytes()])
}

/// The hash of an empty part of the outputs' tree, of each height.
fn empties() -> &'static [Digest] {
	static MADE: OnceLock<Vec<Digest>> = OnceLock::new();
	MADE.get_or_init(|| {
		let mut empty = vec![tree::EMPTY];
		for level in 0..outputs::HEIGHT {
			empty.push(tree::node(Domain::Outputs, &empty[level], &empty[level]));
		}
		empty
	})
}

/// A part of the names' tree, by its level and its place among the
/// parts of that level: and such parts with their hashes.
pub type Part = (u8, u128);
pub type Parts = Vec<(Part, Digest)>;

/// How many bytes a part of the names' tree is with its hash, as the
/// roots have it: its level, its place, and the hash.
const PART: usize = 1 + 16 + 32;

/// The hash of an empty part of the names' tree, of each height.
fn nothing() -> &'static [Digest] {
	static MADE: OnceLock<Vec<Digest>> = OnceLock::new();
	MADE.get_or_init(|| {
		let mut empty = vec![tree::EMPTY];
		for level in 0..name::HEIGHT {
			empty.push(tree::node(Domain::Names, &empty[level], &empty[level]));
		}
		empty
	})
}

/// The first place and the last that are under `part`.
pub fn span((level, place): Part) -> (u128, u128) {
	match usize::from(level) {
		name::HEIGHT.. => (0, u128::MAX),
		level => (place << level, (place << level) | ((1 << level) - 1)),
	}
}

/// The parts of the names' tree that names at `places` are given by,
/// when those are in order: each the highest part that has no more
/// than [`NAMES_A_PIECE`] names under it, and at least one. From the
/// first place to the last, and every name is under one of them.
pub fn cut(places: &[u128]) -> Vec<Part> {
	cut_by(places, NAMES_A_PIECE)
}

/// The same, with no more than `most` names under a part: which is
/// at least one.
fn cut_by(places: &[u128], most: usize) -> Vec<Part> {
	fn parted(places: &[u128], most: usize, (level, place): (usize, u128), parts: &mut Vec<Part>) {
		if places.is_empty() {
			return;
		}
		if places.len() <= most || level == 0 {
			return parts.push((level as u8, place));
		}
		// Its two halves, at the level below.
		let half = places.partition_point(|at| (at >> (level - 1)) & 1 == 0);
		parted(&places[..half], most, (level - 1, place << 1), parts);
		parted(&places[half..], most, (level - 1, (place << 1) | 1), parts);
	}
	let mut parts = Vec::new();
	parted(places, most, (name::HEIGHT, 0), &mut parts);
	parts
}

/// The roots as they are sent: the next position, the lowest byte
/// first; the root of each piece of the outputs up to it; and each
/// part of the names' tree that the names are given by, in the order
/// of their places, with its level, its place and its hash.
pub fn roots_bytes(next: u64, roots: &[Digest], names: &[(Part, Digest)]) -> Vec<u8> {
	let mut bytes = next.to_le_bytes().to_vec();
	roots.iter().for_each(|root| bytes.extend(root));
	for ((level, place), hash) in names {
		bytes.push(*level);
		bytes.extend(place.to_le_bytes());
		bytes.extend(hash);
	}
	bytes
}

/// The next position, the roots, and the parts of the names' tree,
/// that `bytes` are: none, if they are not a next position, a root
/// for each piece of the outputs up to it, and parts of the names'
/// tree, none of them empty, each wholly after the one before.
pub fn roots_from(bytes: &[u8]) -> Option<(u64, Vec<Digest>, Parts)> {
	let (next, rest) = bytes.split_at_checked(8)?;
	let next = u64::from_le_bytes(next.try_into().ok()?);
	if next > 1 << outputs::HEIGHT {
		return None;
	}
	let pieces = usize::try_from(next.div_ceil(1 << PIECE)).ok()?;
	let (roots, names) = rest.split_at_checked(32 * pieces)?;
	// (Nor more parts of the names than there are for many years of
	// names: the root of the names is made of them all before they are
	// known to be the chain's, which whoever is asked may send any
	// number of, each cut as fine as it likes.)
	if names.len() % PART != 0 || names.len() / PART > NAME_PARTS_MOST {
		return None;
	}
	let hash = |hash: &[u8]| -> Digest { hash.try_into().expect("thirty-two bytes") };
	let mut parts: Parts = Vec::with_capacity(names.len() / PART);
	let mut after = None;
	for part in names.chunks_exact(PART) {
		let (level, place) = (part[0], u128::from_le_bytes(part[1..17].try_into().ok()?));
		let within = match usize::from(level) {
			0 => true,
			name::HEIGHT => place == 0,
			level => level < name::HEIGHT && place >> (name::HEIGHT - level) == 0,
		};
		let (first, last) = span((level, place));
		let hash = hash(&part[17..]);
		if !within || after.is_some_and(|after| first <= after) {
			return None;
		}
		if hash == nothing()[usize::from(level)] {
			return None;
		}
		after = Some(last);
		parts.push(((level, place), hash));
	}
	Some((next, roots.chunks_exact(32).map(hash).collect(), parts))
}

/// The piece `piece` as it is sent, when `records` are its outputs
/// with their positions: how many there are, and for each, where it
/// is in the piece and the output ([`Record::to_bytes`]). Numbers are
/// two bytes, the lowest first.
pub fn piece_bytes(piece: u32, records: &[(u64, Record)]) -> Vec<u8> {
	let first = u64::from(piece) << PIECE;
	let mut bytes = (records.len() as u16).to_le_bytes().to_vec();
	for (position, record) in records {
		bytes.extend(((position - first) as u16).to_le_bytes());
		bytes.extend(record.to_bytes());
	}
	bytes
}

/// The outputs of the piece `piece` that `bytes` are, with their
/// positions: none, if they are not a piece as it is sent, each
/// output after the one before and within the piece.
pub fn piece_from(piece: u32, bytes: &[u8]) -> Option<Vec<(u64, Record)>> {
	let (count, records) = bytes.split_at_checked(2)?;
	let (count, each) = (
		u16::from_le_bytes(count.try_into().ok()?),
		2 + Record::BYTES,
	);
	if records.len() != usize::from(count) * each {
		return None;
	}
	let first = u64::from(piece) << PIECE;
	let mut last = None;
	let mut made = Vec::with_capacity(usize::from(count));
	for record in records.chunks_exact(each) {
		let within = u16::from_le_bytes(record[..2].try_into().ok()?);
		if within >> PIECE != 0 || last.is_some_and(|last| within <= last) {
			return None;
		}
		last = Some(within);
		made.push((first + u64::from(within), Record::from_bytes(&record[2..])?));
	}
	Some(made)
}

/// The hash of a part of the outputs' tree, made a level at a time:
/// from those at the level `from`, each with its place among the parts
/// of that level, up to the one at the level `to`. Those of each level
/// lie one after another, in the order of their places, in one piece of
/// memory: a piece of the state is a thousand of them, and a state is
/// very many pieces.
fn climbed(from: usize, to: usize, mut lowest: Vec<(u64, Digest)>) -> Digest {
	let empty = empties();
	// (In the order of their places, the last of any that are at one.)
	lowest.sort_by_key(|(place, _)| *place);
	lowest.reverse();
	lowest.dedup_by_key(|(place, _)| *place);
	lowest.reverse();
	let mut level = lowest;
	for height in from..to {
		let mut above = Vec::with_capacity(level.len() / 2 + 1);
		let mut at = 0;
		while at < level.len() {
			let (place, hash) = level[at];
			// The other under the same part: the next, if this is the
			// first of the two and the next is the second.
			let next = level.get(at + 1).filter(|(next, _)| *next == place | 1);
			let (first, second) = match (place & 1, next) {
				(0, Some((_, second))) => (hash, *second),
				(0, None) => (hash, empty[height]),
				_ => (empty[height], hash),
			};
			at += 1 + usize::from(place & 1 == 0 && next.is_some());
			let part = tree::node(Domain::Outputs, &first, &second);
			if part != empty[height + 1] {
				above.push((place >> 1, part));
			}
		}
		level = above;
	}
	level.first().map_or(empty[to], |(_, hash)| *hash)
}

/// The root of a piece whose outputs are `records`, with their
/// positions.
pub fn piece_root(records: &[(u64, Record)]) -> Digest {
	let leaves = (records.iter())
		.map(|(position, record)| (*position, record.leaf()))
		.collect();
	climbed(0, PIECE, leaves)
}

/// The root of the whole tree, when `roots` are the roots of its
/// pieces from the first.
pub fn top_root(roots: &[Digest]) -> Digest {
	let full = |(place, root): (usize, &Digest)| {
		(*root != empties()[PIECE]).then_some((place as u64, *root))
	};
	let lowest = roots.iter().enumerate().filter_map(full).collect();
	climbed(PIECE, outputs::HEIGHT, lowest)
}

/// The names of a piece as they are sent, when `records` are in the
/// order of their places: how many there are, in two bytes, the
/// lowest first, and each of them ([`name::Record::to_bytes`]).
pub fn named_bytes(records: &[(u128, name::Record)]) -> Vec<u8> {
	let mut bytes = (records.len() as u16).to_le_bytes().to_vec();
	for (_, record) in records {
		bytes.extend(record.to_bytes());
	}
	bytes
}

/// The names under `part` that `bytes` are, with their places: none,
/// if they are not such a piece as it is sent, with at least one
/// name, each under that part and after the one before.
pub fn named_from(part: Part, bytes: &[u8]) -> Option<Vec<(u128, name::Record)>> {
	let (count, records) = bytes.split_at_checked(2)?;
	let count = usize::from(u16::from_le_bytes(count.try_into().ok()?));
	if count == 0 || count > NAMES_A_PIECE || records.len() != count * name::Record::BYTES {
		return None;
	}
	let (first, last) = span(part);
	let mut made: Vec<(u128, name::Record)> = Vec::with_capacity(count);
	for record in records.chunks_exact(name::Record::BYTES) {
		let record = name::Record::from_bytes(record)?;
		let place = record.name.place();
		let after = made.last().is_none_or(|(before, _)| place > *before);
		if place < first || place > last || !after {
			return None;
		}
		made.push((place, record));
	}
	Some(made)
}

/// The hash of a part of the names' tree, made a level at a time: from
/// `lowest`, which are parts at whatever levels, none of them under
/// another, up to the part at the level `to` that they are all under.
fn risen(lowest: &[(Part, Digest)], to: usize) -> Digest {
	let empty = nothing();
	let mut levels: BTreeMap<usize, BTreeMap<u128, Digest>> = BTreeMap::new();
	for ((level, place), hash) in lowest {
		let level = levels.entry(usize::from(*level)).or_default();
		level.insert(*place, *hash);
	}
	for (height, none) in empty.iter().enumerate().take(to) {
		let Some(level) = levels.remove(&height) else {
			continue;
		};
		let above = levels.entry(height + 1).or_default();
		for place in level.keys().map(|place| place >> 1) {
			if above.contains_key(&place) {
				continue;
			}
			let child = |which: u128| level.get(&((place << 1) | which)).unwrap_or(none);
			above.insert(place, tree::node(Domain::Names, child(0), child(1)));
		}
	}
	let top = levels.get(&to).and_then(|level| level.values().next());
	top.copied().unwrap_or(empty[to])
}

/// The root of the part `part` of the names' tree, when `records` are
/// the names under it, with their places.
pub fn part_root(part: Part, records: &[(u128, name::Record)]) -> Digest {
	let leaf = |(place, record): &(u128, name::Record)| ((0, *place), record.hash());
	let leaves: Parts = records.iter().map(leaf).collect();
	risen(&leaves, usize::from(part.0))
}

/// The root of the whole tree of names, when `parts` are the parts
/// that the names are given by.
pub fn named_root(parts: &[(Part, Digest)]) -> Digest {
	risen(parts, name::HEIGHT)
}

/// What the roots of the outputs after the block of the header
/// `block` are known by, as they come in parts.
pub fn state_id(block: &Digest) -> Digest {
	hash_in(Domain::StateOf, &[block])
}

/// What is to be kept: put in the store, or taken out of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Keep {
	/// A header that was taken.
	Header(Header),
	/// The transactions of the block of a header, as they came: which
	/// the chain took.
	Body(Digest, Vec<u8>),
	/// A header whose transactions are to be kept no longer.
	Forget(Digest),
	/// What became of the state when the chain went from one block to
	/// another: to be written after all that was told of before it,
	/// and so after the block that it came to.
	State(Change),
	/// The state that a node is to begin from: the block that it is as
	/// of, the roots of the pieces of its outputs, and the parts of its
	/// names' tree with their hashes, which are held to that block's
	/// header. What comes of it is kept apart from the state that the
	/// node has, until the chain begins from it.
	Want(Target, Vec<Digest>, Parts),
	/// A piece of the outputs of that state, by its number, as it came;
	/// and the names of a part of its names' tree, by the part's number
	/// among the parts.
	Piece(u32, Vec<(u64, Record)>),
	Names(u32, Vec<(u128, name::Record)>),
	/// What was kept of a state that was coming is to be kept no
	/// longer: none is to come, or another.
	Unstage,
	/// The leaves that the miner's bytes of a header are the root of,
	/// which were taken ([`crate::auxiliary`]): kept with its block.
	Leaves(Digest, Leaves),
	/// The node's own leaves, which were set: those of each block that
	/// its miner makes.
	OwnLeaves(Leaves),
	/// The headers of the chain that a node which has applied nothing
	/// is taking the headers of that are settled by now, and what was
	/// settled over them that is to be so no longer
	/// ([`Chain::sinks`]): kept by their heights, and then in mind no
	/// longer.
	Settled(Vec<Entry>, (u32, u32)),
	/// A consensus file, which came or was given, by its hash
	/// ([`crate::consensus`]); and one that is to be kept no longer.
	File(Digest, Vec<u8>),
	Unfile(Digest),
}

/// A block all of whose parts have come: put by, to be put together
/// and read ([`Gathered::read`]).
pub struct Gathered {
	id: Digest,
	from: SocketAddr,
	check: Check,
	parts: Vec<Option<Vec<u8>>>,
	began: u64,
}

/// A block that came whole, read: its bytes; and, if they are the
/// bytes that they were said to be, the block that they are, if they
/// are one, with what its transactions come to
/// ([`crate::chain::body_of`]).
pub struct Read {
	id: Digest,
	from: SocketAddr,
	began: u64,
	parts: usize,
	bytes: Vec<u8>,
	block: Option<Option<(body::Body, Vec<u8>, Digest)>>,
}

impl Gathered {
	/// Puts the block together, holds it to its hash, and reads it: all
	/// of which is long, of a full block, and is done with nothing held.
	pub fn read(self) -> Read {
		let parts = self.parts.len();
		let bytes: Vec<u8> = self.parts.into_iter().flatten().flatten().collect();
		let held = check_of(&bytes) == self.check;
		let block = held.then(|| {
			let (body, proof) = body::unpack(&bytes)?;
			let (spends, makes) = body.hashes();
			Some((body, proof, crate::chain::body_of(&spends, &makes)))
		});
		Read {
			id: self.id,
			from: self.from,
			began: self.began,
			parts,
			bytes,
			block,
		}
	}
}

/// How many hashes the roots of a state may take to be made with the
/// chain held: more, and they are made with it let go ([`Rooting`]). An
/// honest peer cuts the names' tree into parts next to one another,
/// whose root is soon made; one that cuts it as fine as it can, each
/// part far from the next, would have a hundred levels and more made
/// over each.
pub const ROOTS_HASHES: usize = 1 << 17;
/// How many bytes of roots are read with the chain held, at the most,
/// and of how many parts of the names' tree: more are read with it let
/// go ([`Rooting`]).
pub const ROOTS_BYTES: usize = 4 << 20;
pub const ROOTS_PARTS: usize = NAME_PARTS_MOST / 2;

/// The roots of a state that came whole, and are long to make: to be put
/// together, held to their hash and made, with the chain let go
/// ([`Rooting::made`]), and then held to the block's header
/// ([`Sync::rooted`]).
#[derive(Debug, PartialEq, Eq)]
pub struct Rooting {
	from: SocketAddr,
	id: Digest,
	target: Digest,
	height: u32,
	check: Check,
	parts: Vec<Option<Vec<u8>>>,
}

/// The bytes of `parts`, one after another: each part let go of as soon
/// as it is copied, so that no more than the bytes and a part are held at
/// once, of what may be tens of megabytes.
fn joined(parts: Vec<Option<Vec<u8>>>) -> Vec<u8> {
	let length = parts.iter().flatten().map(Vec::len).sum();
	let mut bytes = Vec::with_capacity(length);
	for part in parts.into_iter().flatten() {
		bytes.extend_from_slice(&part);
	}
	bytes
}

/// The same, made: the state that they state, if they are roots, of the
/// hash that they were said to have.
#[derive(Debug, PartialEq, Eq)]
pub struct Rooted {
	from: SocketAddr,
	id: Digest,
	target: Digest,
	state: Option<(Target, Vec<Digest>, Parts)>,
}

impl Rooting {
	/// Puts the roots together, holds them to their hash, and makes them:
	/// all of which may be long, and is done with nothing held.
	pub fn made(self) -> Rooted {
		// (The bytes are let go of once they are read: the roots are made
		// of what was read of them.)
		let state = {
			let bytes = joined(self.parts);
			let held = check_of(&bytes) == self.check;
			held.then(|| roots_from(&bytes)).flatten()
		};
		let state = state.map(|state| made_roots(self.target, self.height, state));
		Rooted {
			from: self.from,
			id: self.id,
			target: self.target,
			state: state.flatten(),
		}
	}
}

/// The state that `state`, the roots as they came of the block `target`
/// of the height `height`, states: if what it is made of holds to what
/// it states ([`check_roots`]).
fn made_roots(
	target: Digest,
	height: u32,
	(next, roots, parts): (u64, Vec<Digest>, Parts),
) -> Option<(Target, Vec<Digest>, Parts)> {
	let target = Target {
		height,
		id: target,
		next,
		outputs: top_root(&roots),
		names: named_root(&parts),
	};
	check_roots(&target, &roots, &parts).then_some((target, roots, parts))
}

/// Whether the roots `state` are made in no more than so many hashes
/// ([`ROOTS_HASHES`]): as many as the pieces of the outputs, twice; and
/// as many as the places of the names' tree that are above the parts,
/// up to the top, counted level by level as they are found, and no
/// further than there are too many.
fn roots_cheap((_, roots, parts): &(u64, Vec<Digest>, Parts)) -> bool {
	let mut hashes = 2 * roots.len();
	if hashes > ROOTS_HASHES {
		return false;
	}
	let mut levels: BTreeMap<usize, Vec<u128>> = BTreeMap::new();
	for ((level, place), _) in parts {
		levels.entry(usize::from(*level)).or_default().push(*place);
	}
	for height in 0..name::HEIGHT {
		let Some(mut places) = levels.remove(&height) else {
			continue;
		};
		places.iter_mut().for_each(|place| *place >>= 1);
		places.dedup();
		hashes += places.len();
		if hashes > ROOTS_HASHES {
			return false;
		}
		let above = levels.entry(height + 1).or_default();
		above.extend(places);
		above.sort_unstable();
		above.dedup();
	}
	true
}

/// What is to be done about a message, or now that time has gone by.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Outcome {
	/// The messages to send, and where.
	pub send: Vec<(SocketAddr, Message)>,
	pub keep: Vec<Keep>,
	/// Whether the chain that is kept to is another than it was: the
	/// peers are then to be told of it ([`Sync::announce`]).
	pub moved: bool,
	/// The transactions that were taken into the pool, by their ids; and
	/// those that were not, the pool having no room for them that they
	/// paid enough to be given.
	pub pooled: Vec<Digest>,
	pub crowded: Vec<Digest>,
	/// The transactions that have come whole of a peer, each with
	/// the peer: to be held to the rules by whoever has the chain,
	/// with the chain let go, before the pool has them
	/// ([`Sync::loosed`]).
	pub loose: Vec<(Transaction, SocketAddr)>,
	/// The things that were asked for by their hashes and have come
	/// whole ([`Sync::fetch_object`]): of what kind each is, its hash,
	/// which it is held to, its bytes, and the peer it came of.
	pub objects: Vec<(Object, Digest, Vec<u8>, SocketAddr)>,
	/// What came whole by the part that the message was, if anything
	/// did: whether or not it held.
	pub whole: Option<Whole>,
	/// The peers that sent what no honest peer sends: a wrong answer to
	/// what they were asked for, or a header or block that is none
	/// ([`crate::peers::Peers::strike`]).
	pub strikes: Vec<SocketAddr>,
	/// The roots of a state that came whole, to be made with the chain
	/// let go: and then given back ([`Sync::rooted`]).
	pub rooting: Option<Rooting>,
}

/// Whether a header refused for `invalid` is no header that an honest
/// peer sends: not one that goes on from none that is known, or is from
/// later than now, which may be so of an honest one.
/// How many headers of a chain that is weighed are gone through
/// together, in what follows the first going through of it: the id of
/// each so many is kept from the first, and the others are held to
/// that ([`Weigh`]).
pub const WEIGHED_RUN: u32 = 64;

/// How long it is, in milliseconds, before another chain of a peer is
/// weighed, after one of its chains was begun to be.
pub const WEIGH_EVERY: u64 = 600_000;

/// A chain of headers that a peer has, whose headers are light
/// ([`Chain::light`]): none of it is kept until it is seen to be of
/// more work than any chain that is known, and that its work was done.
/// It is gone through three times, each from its first header on, as
/// the peer sends it, with only this in mind:
///
/// - By what its headers claim, which is two hashes each: the work that
///   it would be is added up, and the id of each [`WEIGHED_RUN`]th
///   header noted, and of the last. A chain that never comes to more
///   work than is known ends there, at next to no cost: as one made of
///   headers that cost as little as the chain's first blocks did does,
///   however long it is.
/// - Again, with the work of each header done: the same headers, by the
///   ids that were noted, a run at a time. A header whose work was not
///   done is no header, and whoever sent it is struck.
/// - And again, kept: the same headers, by those ids, with no work done
///   again.
///
/// So what is kept is a chain of more work than the node knew of, whose
/// work was done: and what a peer can have a node do for a chain that is
/// not one, is hash.
struct Weigh {
	/// The header before its first, as the chain begins to be gone
	/// through: and how far it has been, this time.
	start: Weighed,
	at: Weighed,
	stage: Stage,
	count: u32,
	/// The ids that were noted the first time: and how many headers
	/// it then was, when it came to more work than was known.
	ids: Vec<Digest>,
	total: u32,
	/// The headers of the run that is being gone through.
	run: Vec<Header>,
	/// Whether the peer is to be asked for it again, from its first
	/// header on: having been gone through, one way, to where it was of
	/// more work.
	again: bool,
}

impl Weigh {
	/// It has been gone through one way: and is to be again, from its
	/// first header on.
	fn begin_again(&mut self) {
		(self.at, self.count, self.again) = (self.start.clone(), 0, true);
		self.run.clear();
	}
}

/// Which time a chain that is weighed is being gone through
/// ([`Weigh`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
	Claimed,
	Worked,
	Kept,
}

fn condemns_header(invalid: &Invalid) -> bool {
	matches!(
		invalid,
		Invalid::Height | Invalid::Early | Invalid::Target | Invalid::Work
	)
}

/// A thing that is asked for by its hash, of no block: a consensus
/// file ([`crate::consensus`]), or what wallets say to each other through
/// the nodes between them: an announcement, or a sealed message
/// ([`crate::sealed`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Object {
	File,
	Announce,
	Sealed,
	/// A step of a way, that a neighbour told of ([`crate::routed`]).
	Step,
}

impl Object {
	/// The most bytes that one may be.
	fn most(self) -> u32 {
		let most = match self {
			Self::File => consensus::MOST,
			// (With the certificate of a name under a name after it,
			// where it is announced for one: [`crate::subname`].)
			Self::Announce => sealed::ANNOUNCE_LEN + crate::subname::CERT_LEN,
			Self::Sealed => sealed::MAX_SEALED,
			Self::Step => crate::way::MAX_STEP,
		};
		most as u32
	}

	/// How many of this kind may be asked for at once, in all and of one
	/// host, and how many bytes they may be in all ([`FILES_MOST`]).
	fn room(self) -> (usize, usize, usize) {
		let of = |most: usize| most * self.most() as usize;
		match self {
			// (Of whichever peer is next: the node's own.)
			Self::File => (FILES_MOST, FILES_MOST, of(FILES_MOST)),
			Self::Announce => (ANNOUNCES_MOST, ANNOUNCES_EACH, of(ANNOUNCES_MOST)),
			Self::Sealed => (SEALED_MOST, SEALED_EACH, of(SEALED_MOST)),
			Self::Step => (STEPS_MOST, STEPS_EACH, STEPS_BYTES),
		}
	}

	/// The kind's number, as GET_OBJECT says it ([`Message::GetObject`]).
	pub fn code(self) -> u8 {
		match self {
			Self::File => 0,
			Self::Announce => 1,
			Self::Sealed => 2,
			Self::Step => 3,
		}
	}

	/// The kind of the number `code`: none, of a number of no kind.
	pub fn of_code(code: u8) -> Option<Self> {
		[Self::File, Self::Announce, Self::Sealed, Self::Step]
			.into_iter()
			.find(|kind| kind.code() == code)
	}

	/// The hash that `bytes` are of, as one of this kind.
	pub fn hash(self, bytes: &[u8]) -> Digest {
		match self {
			Self::File => consensus::file_hash(bytes),
			Self::Announce => sealed::announce_hash(bytes),
			Self::Sealed => sealed::sealed_id(bytes),
			Self::Step => crate::blake3::hash(bytes),
		}
	}

	/// What one is called in the request log, when it has come whole.
	fn name(self) -> &'static str {
		match self {
			Self::File => "FILE",
			Self::Announce => "ANNOUNCEMENT",
			Self::Sealed => "SEALED",
			Self::Step => "STEP",
		}
	}
}

/// What came whole, for the request log: of the kind `kind`, the bytes
/// `bytes`, in `parts` parts.
fn whole_of(kind: &'static str, bytes: &[u8], parts: usize) -> Whole {
	Whole {
		kind,
		bytes: bytes.len(),
		parts,
	}
}

/// The headers of a chain ahead, as they are asked for: of the peers
/// that told of a chain so high ([`Crew`]), each for a run of them at a
/// time, and several runs of each at once. They are taken in their
/// order, each held to the one before it as it is: those that come
/// before their turn wait for it.
///
/// A run that is not answered in time is asked of another peer as
/// well, and whichever answer comes first is taken: so a peer that is
/// slow, or sends nothing, holds the rest back for no longer than
/// that. When every run up to the highest that was told of is being
/// asked for, a peer with room asks for one that another is asked for
/// too.
struct Climb {
	/// The height of the next header to be taken: and the height that
	/// the climb began from, and how far back from there the next
	/// begins, if the headers there do not go on from one that is
	/// known.
	next: u32,
	bottom: u32,
	back: u32,
	/// When headers that were not known last came, if any have.
	came: Option<u64>,
	crew: Crew,
	/// The peers whose headers were found not to go on from those that
	/// were taken: of another chain, which they are asked for after.
	off: HashSet<SocketAddr>,
	/// The one peer that is asked, if the climb is of that peer's chain
	/// alone ([`Sync::apart`]).
	only: Option<SocketAddr>,
	/// The runs that are being asked for, one after another from the
	/// next header on: each by the height after its last.
	ranges: BTreeMap<u32, Range>,
	/// How many runs each peer is asked for at once: one at first, one
	/// more for each that came whole, up to [`RANGES`], and half as many
	/// after one that did not come. So that a peer is not sent more at
	/// once, before anything is known of the way to it, than comes: the
	/// answers to many runs, of many peers, are many datagrams at once,
	/// and what does not come is waited for.
	rooms: HashMap<SocketAddr, usize>,
	/// The peers that a run of this climb came whole of, and that have
	/// not been let go since: whose word of how high their chain is has
	/// something behind it.
	gave: HashSet<SocketAddr>,
	/// When headers of each peer were last taken, that were not known
	/// before: so that a peer is waited on for having sent some, and not
	/// for ever after ([`Sync::pursue_quick`]).
	took_of: HashMap<SocketAddr, u64>,
}

/// A run of headers, from the height `from`, as it is asked for: of
/// one peer, or more. And the peer that the last of it that was taken
/// came of, whose answer is taken on from rather than another's.
struct Range {
	from: u32,
	source: Option<SocketAddr>,
	asks: Vec<Ask>,
}

/// An asking for a run of headers, of the peer `peer`: when it was
/// made, and when it runs out of time; whether it has, and whether
/// anything of it has come.
///
/// It is given longer, past its time, only for what comes of it in
/// its order: headers that go on from those that the climb has, or
/// from those of it that wait for their turn. Not for what merely
/// comes: a peer that sends a message now and then, of headers that
/// are not the next, or of none, keeps no asking open by that. And no
/// longer than [`OVER_MOST`] from when it was made, however much
/// comes ([`Sync::headers_of`]).
struct Ask {
	peer: SocketAddr,
	asked: u64,
	due: u64,
	late: bool,
	/// Whether anything of it came, since it was made: by which it is
	/// made again of the same peer, when the rest has not come in time,
	/// with nothing held against that peer, so many times
	/// ([`Sync::climb_late`]). Whatever came: the first message of an
	/// answer may be lost on the way, and the rest come, and what comes
	/// then is not in its order. (What came in its order gives it longer
	/// as well: [`Ask::took`].)
	heard: bool,
	/// The headers that came of it before their turn, by the height
	/// of the first of each message: they are taken when their turn
	/// comes. The messages of one answer come one behind another, and
	/// a thread takes each: so the second may well be taken before the
	/// first, whose headers' work is still being done.
	early: BTreeMap<u32, Vec<Header>>,
	/// How many times it was made again, something of it having come
	/// and not all ([`RUN_AGAIN`]).
	again: u8,
}

impl Ask {
	/// Whether all of the run from `from` up to `until` has come of it,
	/// before its turn, and waits for that: it is then waited on for
	/// nothing more, and takes none of its peer's room.
	fn whole(&self, from: u32, until: u32) -> bool {
		self.reach(from) >= until && until > from
	}

	/// The height up to which the headers that came of it before their
	/// turn go on, one after another, from the height `from`: `from`
	/// itself, if none that came is of that height.
	fn reach(&self, from: u32) -> u32 {
		let mut at = from;
		for (first, headers) in self.early.range(from..) {
			if *first != at {
				break;
			}
			at += headers.len() as u32;
		}
		at
	}

	/// Something of it came in its order, at `now`: it is given longer,
	/// but not past [`OVER_MOST`] from when it was made.
	fn took(&mut self, now: u64) {
		let more = (now + HEADERS_WAIT_MOST / 2).min(self.asked.saturating_add(OVER_MOST));
		self.due = self.due.max(more);
	}
}

impl Climb {
	/// Up from the height `next`.
	fn new(next: u32) -> Self {
		Self {
			next,
			bottom: next,
			back: 4,
			came: None,
			crew: Crew::default(),
			off: HashSet::new(),
			only: None,
			ranges: BTreeMap::new(),
			rooms: HashMap::new(),
			gave: HashSet::new(),
			took_of: HashMap::new(),
		}
	}

	/// How many runs are being asked of `peer`, as the tests look at it.
	#[cfg(test)]
	fn load(&self, peer: &SocketAddr) -> usize {
		let of = |range: &Range| range.asks.iter().filter(|ask| ask.peer == *peer).count();
		self.ranges.values().map(of).sum()
	}

	/// How many runs are being asked of `peer` that have not run out of
	/// time: which are those that take of its room.
	fn busy(&self, peer: &SocketAddr) -> usize {
		// (Nor those all of which has come, and waits for its turn: the
		// peer has done what it was asked.)
		let of = |(until, range): (&u32, &Range)| {
			let from = range.from.max(self.next);
			let waited = |ask: &&Ask| ask.peer == *peer && !ask.late && !ask.whole(from, *until);
			range.asks.iter().filter(waited).count()
		};
		self.ranges.iter().map(of).sum()
	}

	/// The run after which every run is waited for and none has come:
	/// by the height after it. A run before it that has not come whole,
	/// of the one peer that is asked for it, is held up: runs after it
	/// have come, of others, and wait on it. That peer is slow, or loses
	/// much, or sends nothing: so the run is asked of another as well,
	/// at once, and not when its time has run out ([`Climb::pick`]).
	fn come_up_to(&self) -> Option<u32> {
		let come = |(until, range): &(&u32, &Range)| {
			let from = range.from.max(self.next);
			range.asks.iter().any(|ask| ask.whole(from, **until))
		};
		self.ranges.iter().rev().find(come).map(|(until, _)| *until)
	}

	/// How many runs `peer` is asked for at once.
	fn room(&self, peer: &SocketAddr) -> usize {
		self.rooms.get(peer).copied().unwrap_or(1).clamp(1, RANGES)
	}

	/// A run came whole of `peer`: it is asked for one more at once.
	fn bore(&mut self, peer: &SocketAddr) {
		let room = (self.room(peer) + 1).min(RANGES);
		self.rooms.insert(*peer, room);
		self.gave.insert(*peer);
	}

	/// A run did not come of `peer`: it is asked for half as many.
	fn bore_less(&mut self, peer: &SocketAddr) {
		let room = (self.room(peer) / 2).max(1);
		self.rooms.insert(*peer, room);
	}

	/// Asks `peer` for nothing more of this climb.
	fn forget(&mut self, peer: &SocketAddr) {
		for range in self.ranges.values_mut() {
			range.asks.retain(|ask| ask.peer != *peer);
		}
	}

	/// The run that all else waits on, by the height after it, if `peer`
	/// is to be asked for it as well: where it has brought more whole than
	/// every peer that it is asked of, is not asked of it, and is asked of
	/// fewer than may be ([`Climb::pick`]).
	fn quicker_for_head(
		&self,
		peer: &SocketAddr,
		tips: &HashMap<SocketAddr, u32>,
	) -> Option<(u32, bool)> {
		let (until, range) = self.ranges.iter().next()?;
		let from = range.from.max(self.next);
		let reaches = tips.get(peer).is_some_and(|tip| *tip >= from);
		let held = range.asks.iter().any(|ask| ask.peer == *peer);
		let whole = range.asks.iter().any(|ask| ask.whole(from, *until));
		let brought = |peer: &SocketAddr| self.crew.brought_all(peer);
		let quicker = range
			.asks
			.iter()
			.all(|ask| brought(peer) > brought(&ask.peer));
		let more = range.asks.len() < 3;
		(reaches && !held && !whole && quicker && more).then_some((*until, false))
	}

	/// Which run `peer` is to ask for next, if any, the height that each
	/// peer's chain is told to go up to being `tips`. A run that nobody
	/// is asked for in time, the lowest first; or else a new one, after
	/// the last; or else, with others in the crew, one that one other
	/// is asked for. The run, by the height after it, and whether it is
	/// asked of this peer again, as no other can be that was not.
	fn pick(&self, peer: &SocketAddr, tips: &HashMap<SocketAddr, u32>) -> Option<(u32, bool)> {
		let tip = |peer: &SocketAddr| tips.get(peer).copied().unwrap_or(0);
		let held = |range: &Range| range.asks.iter().any(|ask| ask.peer == *peer);
		let live = |range: &Range| range.asks.iter().filter(|ask| !ask.late).count();
		let reaches = |peer: &SocketAddr, range: &Range| tip(peer) >= range.from.max(self.next);
		// Another that can be asked for it, and has not been.
		let others = |range: &Range| {
			let mut members = self.crew.members.iter();
			let asked = |other: &SocketAddr| range.asks.iter().any(|ask| ask.peer == *other);
			members.any(|(other, _)| other != peer && reaches(other, range) && !asked(other))
		};
		// (The first, if it is held up, of one that is not asked for it.)
		// (The lowest that is held up, of one that is not asked for it.
		// The run that is next to be taken is asked of a third, where
		// the two that are asked for it have both not sent it: all else
		// waits on it, and the second may be no better than the first.)
		let first = self.ranges.keys().next().copied();
		let asked_most = |until: &u32| if Some(*until) == first { 3 } else { 2 };
		if let Some(come) = self.come_up_to() {
			let held_up = |(until, range): &(&u32, &Range)| {
				let from = range.from.max(self.next);
				let whole = range.asks.iter().any(|ask| ask.whole(from, **until));
				let more = range.asks.len() < asked_most(until);
				more && !whole && !held(range) && reaches(peer, range)
			};
			let before = self.ranges.range(..come);
			if let Some((until, _)) = before.into_iter().find(held_up) {
				return Some((*until, false));
			}
		}
		let again = self.ranges.iter().find(|(_, range)| {
			live(range) == 0 && reaches(peer, range) && !(held(range) && others(range))
		});
		if let Some((until, range)) = again {
			return Some((*until, held(range)));
		}
		let last = self.ranges.keys().next_back().copied().unwrap_or(self.next);
		if last <= tip(peer) && self.ranges.len() < RANGES_AHEAD {
			let until = (last + u32::from(MAX_ASKED_HEADERS)).min(tip(peer) + 1);
			return Some((until, false));
		}
		let twin = |(until, range): &(&u32, &Range)| {
			let more = range.asks.len() < asked_most(until);
			live(range) >= 1 && more && !held(range) && reaches(peer, range)
		};
		let twin = self.ranges.iter().find(twin);
		twin.filter(|_| self.crew.len() > 1)
			.map(|(until, _)| (*until, false))
	}
}

/// How often a place of a full crew goes to a peer that waits for one,
/// at the most, by what the members brought ([`Crew::top_up`]), in
/// milliseconds.
pub const TURN_EVERY: u64 = 15_000;

/// The peers that one kind of thing is asked of ([`CREW`] at the
/// most), each with how many of its askings in a row ran out of time;
/// the peers that were let go, each until when; and of those that left
/// the crew late, having nothing that was wanted, how late, and until
/// when that is remembered ([`LATES_KEPT`]).
///
/// No place is kept against the peers that wait for one: those that can
/// give what is asked and are not of it, where it is full. While one
/// waits, a member that is late gives its place to the one that has
/// waited longest, whatever the crew's size; and each so often
/// ([`TURN_EVERY`]), the member that brought the least whole since the
/// last such turn does. So a crew of peers that are slow, or that were
/// first to tell, does not keep the node from one that is quick. With
/// none waiting, nothing changes. And the members are given out the one
/// that has brought the most first ([`Crew::peers`]).
#[derive(Default)]
struct Crew {
	members: Vec<(SocketAddr, u32)>,
	gone: HashMap<SocketAddr, u64>,
	left: HashMap<SocketAddr, (u32, u64)>,
	/// Of each member, how many things it brought whole since the last
	/// turn, and since it was taken on.
	brought: HashMap<SocketAddr, (u64, u64)>,
	/// When the last turn was.
	turn: u64,
	/// The peers that wait for a place, each since when.
	waiting: HashMap<SocketAddr, u64>,
}

impl Crew {
	/// Keeps to those of `peers` that `can` still give what is asked,
	/// and takes on others that can, up to `most`: but none that was
	/// let go, for as long as it is. One that leaves late, and is taken
	/// on again, is as late as it was.
	fn top_up(
		&mut self,
		peers: &[(SocketAddr, Cookie)],
		most: usize,
		can: impl Fn(&SocketAddr) -> bool,
		now: u64,
	) {
		self.gone.retain(|_, until| *until > now);
		self.left.retain(|_, (_, until)| *until > now);
		let there = |peer: &SocketAddr| echo(peers, peer).is_some() && can(peer);
		let left = &mut self.left;
		self.members.retain(|(peer, late)| {
			let stays = there(peer);
			if !stays && *late > 0 {
				Self::keep_late(left, *peer, *late, now);
			}
			stays
		});
		let brought = &mut self.brought;
		brought.retain(|peer, _| self.members.iter().any(|(member, _)| member == peer));
		for (peer, _) in peers {
			if self.members.len() >= most {
				break;
			}
			let known = self.has(peer) || self.gone.contains_key(peer);
			if !known && can(peer) {
				self.take_on(*peer);
			}
		}
		// Those that wait for a place: and one of the members gives its
		// place to the one that has waited longest, if one is late, or if
		// it is time for a turn.
		let waiting = |(peer, _): &&(SocketAddr, Cookie)| {
			!self.has(peer) && !self.gone.contains_key(peer) && can(peer)
		};
		// (Looked up, and not looked for: the peers are as many as a node
		// has, and this is done for each message of the chain.)
		let now_waiting: HashSet<SocketAddr> = peers
			.iter()
			.filter(waiting)
			.map(|(peer, _)| *peer)
			.collect();
		self.waiting.retain(|peer, _| now_waiting.contains(peer));
		for peer in now_waiting {
			self.waiting.entry(peer).or_insert(now);
		}
		let Some((&next, _)) = self
			.waiting
			.iter()
			.min_by_key(|(peer, since)| (**since, **peer))
		else {
			self.turn = now;
			for brought in self.brought.values_mut() {
				brought.0 = 0;
			}
			return;
		};
		let late = self.members.iter().filter(|(_, late)| *late > 0);
		let late = late
			.max_by_key(|(peer, late)| (*late, *peer))
			.map(|(peer, _)| *peer);
		let turn = now.saturating_sub(self.turn) >= TURN_EVERY;
		let least = || {
			let brought = |peer: &SocketAddr| self.brought.get(peer).map_or(0, |brought| brought.0);
			let members = self.members.iter().map(|(peer, _)| *peer);
			members.min_by_key(|peer| (brought(peer), *peer))
		};
		let Some(leaves) = late.or_else(|| least().filter(|_| turn)) else {
			return;
		};
		if let Some(at) = self
			.members
			.iter()
			.position(|(member, _)| *member == leaves)
		{
			let (_, late) = self.members.remove(at);
			Self::keep_late(&mut self.left, leaves, late, now);
		}
		self.brought.remove(&leaves);
		self.waiting.remove(&next);
		self.take_on(next);
		self.turn = now;
		for brought in self.brought.values_mut() {
			brought.0 = 0;
		}
	}

	/// Takes `peer` on: as late as it was, if it left late.
	fn take_on(&mut self, peer: SocketAddr) {
		let late = self.left.remove(&peer).map_or(0, |(late, _)| late);
		self.members.push((peer, late));
		self.brought.insert(peer, (0, 0));
	}

	/// Remembers in `left` that `peer` left the crew `late`, at `now`:
	/// with as many remembered as may be, in the place of the one that
	/// would be forgotten soonest.
	fn keep_late(
		left: &mut HashMap<SocketAddr, (u32, u64)>,
		peer: SocketAddr,
		late: u32,
		now: u64,
	) {
		if left.len() >= LATES_KEPT_MOST && !left.contains_key(&peer) {
			let soonest = left.iter().min_by_key(|(_, (_, until))| *until);
			if let Some(soonest) = soonest.map(|(peer, _)| *peer) {
				left.remove(&soonest);
			}
		}
		left.insert(peer, (late, now.saturating_add(LATES_KEPT)));
	}

	fn has(&self, peer: &SocketAddr) -> bool {
		self.members.iter().any(|(member, _)| member == peer)
	}

	fn len(&self) -> usize {
		self.members.len()
	}

	/// The members: the one that has brought the most whole since it was
	/// taken on first, so that what is handed out in their order goes
	/// first to those that bring it.
	fn peers(&self) -> Vec<SocketAddr> {
		let mut peers: Vec<SocketAddr> = self.members.iter().map(|(peer, _)| *peer).collect();
		let brought = |peer: &SocketAddr| self.brought.get(peer).map_or(0, |brought| brought.1);
		peers.sort_by_key(|peer| std::cmp::Reverse(brought(peer)));
		peers
	}

	/// How many things `peer` brought whole since it was taken on.
	fn brought_all(&self, peer: &SocketAddr) -> u64 {
		self.brought.get(peer).map_or(0, |brought| brought.1)
	}

	/// How many askings of `peer` in a row have run out of time.
	fn lates(&self, peer: &SocketAddr) -> u32 {
		let member = self.members.iter().find(|(member, _)| member == peer);
		member.map_or(0, |(_, late)| *late)
	}

	/// Something that was asked of `peer` came whole.
	fn served(&mut self, peer: &SocketAddr) {
		if let Some((_, late)) = self.members.iter_mut().find(|(member, _)| member == peer) {
			*late = 0;
			let brought = self.brought.entry(*peer).or_default();
			(brought.0, brought.1) = (brought.0 + 1, brought.1 + 1);
		}
	}

	/// An asking of `peer` ran out of time, at `now`: whether it is let
	/// go for that, others being there to take its place, and how many
	/// of its askings in a row now have.
	fn late(&mut self, peer: &SocketAddr, now: u64) -> (bool, u32) {
		self.late_for(peer, now, LET_GO_FOR)
	}

	/// The same, the peer being let go for `gone` milliseconds if it is.
	fn late_for(&mut self, peer: &SocketAddr, now: u64, gone: u64) -> (bool, u32) {
		// (Alone, where no other is of the crew, nor waits for a place.)
		let alone = self.members.len() <= 1 && self.waiting.keys().all(|other| other == peer);
		let Some((_, late)) = self.members.iter_mut().find(|(member, _)| member == peer) else {
			return (false, 0);
		};
		*late += 1;
		let late = *late;
		let go = !alone && late >= LATE_MOST;
		if go {
			self.let_go(peer, now + gone);
		}
		(go, late)
	}

	/// `peer` sent what no honest peer sends, at `now`: whether it is
	/// let go for that, others being there to take its place, or though
	/// it is `alone`. (Though it is not of the crew now: as one that has
	/// nothing that is wanted at the moment is not. It is not taken on
	/// again when it has, for as long as it is let go.)
	fn bad(&mut self, peer: &SocketAddr, alone: bool, now: u64) -> bool {
		let others = self.members.iter().any(|(member, _)| member != peer);
		let go = alone || others;
		if go {
			self.let_go(peer, now + SPURN_FOR);
		}
		go
	}

	fn let_go(&mut self, peer: &SocketAddr, until: u64) {
		self.members.retain(|(member, _)| member != peer);
		self.left.remove(peer);
		self.brought.remove(peer);
		self.waiting.remove(peer);
		self.gone.insert(*peer, until);
	}

	/// How long an asking of `peer` is waited for, the way to it being
	/// `link` ([`OVER_TRIPS`]).
	fn wait(&self, peer: &SocketAddr, link: Option<&Link>) -> u64 {
		let late = self.members.iter().find(|(member, _)| member == peer);
		let late = late.map_or(0, |(_, late)| (*late).min(8));
		let trip = link.and_then(|link| link.trip);
		let wait = trip.map_or(ASK_AGAIN, |trip| {
			(OVER_TRIPS * trip).clamp(OVER_LEAST, OVER_MOST)
		});
		(wait << late).min(OVER_MOST.max(wait))
	}
}

/// What is being asked for in parts, each thing perhaps of more than
/// one peer at once: each asking by the tag of its fetch, which the
/// parts that answer it carry; and the askings for each thing, and how
/// many of each peer.
#[derive(Default)]
struct Pulls {
	out: HashMap<u64, Pull>,
	of: HashMap<Digest, Vec<u64>>,
	loads: HashMap<SocketAddr, usize>,
	/// How many bytes the askings hold of what came, where that is
	/// counted ([`Pull::held`]).
	bytes: usize,
}

/// An asking for the thing `id`: and when it runs out of time, and
/// whether it has.
struct Pull {
	id: Digest,
	fetch: Fetch,
	due: u64,
	late: bool,
	/// When the thing was first asked for by this asking.
	began: u64,
	/// How many bytes of what came of it are held, where that is counted
	/// ([`Pulls::bytes`]).
	held: usize,
}

impl Pulls {
	/// Asks for `id` by `fetch`, which runs out of time at `due`: what
	/// the asking is known by.
	fn add(&mut self, id: Digest, fetch: Fetch, due: u64) -> u64 {
		let key = fetch.tag;
		*self.loads.entry(fetch.peer).or_default() += 1;
		self.of.entry(id).or_default().push(key);
		let (late, began) = (false, fetch.asked);
		self.out.insert(
			key,
			Pull {
				id,
				fetch,
				due,
				late,
				began,
				held: 0,
			},
		);
		key
	}

	/// The asking of `from` that a part with the tag `tag` answers.
	fn key(&self, from: &SocketAddr, tag: u64) -> Option<u64> {
		let key = tag >> 16;
		let pull = self.out.get(&key);
		pull.filter(|pull| pull.fetch.peer == *from && pull.fetch.is_tagged(tag))
			.map(|_| key)
	}

	fn remove(&mut self, key: u64) -> Option<Pull> {
		let pull = self.out.remove(&key)?;
		self.bytes -= pull.held;
		if let Some(load) = self.loads.get_mut(&pull.fetch.peer) {
			*load -= 1;
			if *load == 0 {
				self.loads.remove(&pull.fetch.peer);
			}
		}
		if let Some(keys) = self.of.get_mut(&pull.id) {
			keys.retain(|of| *of != key);
			if keys.is_empty() {
				self.of.remove(&pull.id);
			}
		}
		Some(pull)
	}

	/// Asks for `id` no longer, of any peer.
	fn remove_all(&mut self, id: &Digest) {
		for key in self.of.get(id).cloned().unwrap_or_default() {
			self.remove(key);
		}
	}

	fn has(&self, id: &Digest) -> bool {
		self.of.contains_key(id)
	}

	/// The askings for `id`.
	fn copies(&self, id: &Digest) -> impl Iterator<Item = &Pull> {
		let keys = self.of.get(id).map_or(&[][..], |keys| &keys[..]);
		keys.iter().filter_map(|key| self.out.get(key))
	}

	/// How many askings for `id` have not run out of time.
	fn live(&self, id: &Digest) -> usize {
		self.copies(id).filter(|pull| !pull.late).count()
	}

	/// Whether `id` is asked of `peer`.
	fn held(&self, id: &Digest, peer: &SocketAddr) -> bool {
		self.copies(id).any(|pull| pull.fetch.peer == *peer)
	}

	/// The askings of `peer`.
	fn of_peer(&self, peer: &SocketAddr) -> Vec<u64> {
		let of = |(key, pull): (&u64, &Pull)| (pull.fetch.peer == *peer).then_some(*key);
		self.out.iter().filter_map(of).collect()
	}

	fn load(&self, peer: &SocketAddr) -> usize {
		self.loads.get(peer).copied().unwrap_or(0)
	}

	/// How many things are being asked for, and how many askings.
	fn len(&self) -> usize {
		self.of.len()
	}

	fn askings(&self) -> usize {
		self.out.len()
	}

	#[cfg(test)]
	fn is_empty(&self) -> bool {
		self.out.is_empty()
	}

	fn clear(&mut self) {
		*self = Self::default();
	}

	/// The things every asking for which has run out of time.
	fn stalled(&self) -> Vec<Digest> {
		let stalled = |(id, _): &(&Digest, &Vec<u64>)| self.live(id) == 0;
		self.of.iter().filter(stalled).map(|(id, _)| *id).collect()
	}

	/// The first asking for `id`, as the tests look at it.
	#[cfg(test)]
	fn first(&self, id: &Digest) -> Option<&Fetch> {
		self.copies(id).next().map(|pull| &pull.fetch)
	}
}

/// What is known of the way to a peer, by what has come of what was
/// asked of it: how many parts are asked for at once, and how long
/// it takes to answer.
///
/// Whoever asks sets the pace: a peer sends what it is asked for,
/// all at once, and keeps nothing of who asked. So how much is asked
/// for at once is how much is on the way at once. After an asking
/// that came whole it is more: twice as much, until some asking has
/// lost a good part of what it was for, and from then on a little
/// more each time above what that one bore. An asking that lost a
/// part or two in a hundred is held to have come whole, for this: a
/// way that loses a part now and then whatever is sent, as one by a
/// satellite does, is not one that bears less. After an asking that
/// lost more, what is asked for at once is what came of it: so a way
/// that let half through is asked for half.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Link {
	window: u16,
	/// What the way was last seen not to bear more than: up to it,
	/// what is asked for at once is doubled, and above it, raised by
	/// a little.
	limit: u16,
	/// How long the peer takes to answer, in milliseconds: from an
	/// asking to the first part of it, evened out over the askings.
	trip: Option<u64>,
	/// How many parts come in a second, while they are coming: of
	/// the askings that were long enough in coming to tell by.
	rate: Option<u64>,
	/// When a part last came of the peer, whatever it was a part of:
	/// and when the latest asking was made that a part has come of.
	/// A peer answers what it is asked in the order that it is
	/// asked, and what it sends comes one behind another: so while
	/// anything comes, the peer is there and the way is in use, and
	/// when a later asking is being answered, an earlier one has
	/// had all that it is to have.
	heard: u64,
	served: u64,
}

impl Default for Link {
	fn default() -> Self {
		Self {
			window: WINDOW_FIRST,
			limit: WINDOW_MOST,
			trip: None,
			rate: None,
			heard: 0,
			served: 0,
		}
	}
}

impl Link {
	/// What is known of the way to a peer that nothing has come of yet:
	/// with `first` parts asked for at once, if the node is told so
	/// many, and else [`WINDOW_FIRST`].
	fn first(first: Option<u16>) -> Self {
		let window = first.unwrap_or(WINDOW_FIRST);
		Self {
			window: window.clamp(WINDOW_LEAST, WINDOW_MOST),
			..Self::default()
		}
	}

	/// Whether anything has ever come of the peer: a part of whatever
	/// asking, in time or not, or the first of an answer.
	fn sends(&self) -> bool {
		self.heard > 0 || self.trip.is_some()
	}

	/// The first part of an asking came after `sample` milliseconds.
	fn timed(&mut self, sample: u64) {
		self.trip = Some(match self.trip {
			Some(trip) => (3 * trip + sample) / 4,
			None => sample,
		});
	}

	/// How long parts that have begun to come are waited for, with
	/// no more of them coming.
	fn quiet(&self) -> u64 {
		self.trip
			.map_or(ASK_AGAIN, |trip| (2 * trip).clamp(WAIT_LEAST, WAIT_MOST))
	}

	/// How long an asking is waited on that nothing has come of.
	fn silent(&self) -> u64 {
		self.quiet().max(ASK_AGAIN)
	}

	/// An asking came whole: and was for as much as is asked for at
	/// once, if `full` is set, so that the way bore that much.
	fn whole(&mut self, full: bool) {
		if !full {
			return;
		}
		let more = match self.window < self.limit {
			true => self.window.saturating_mul(2).min(self.limit),
			false => self.window.saturating_add((self.window / 16).max(1)),
		};
		self.window = more.min(WINDOW_MOST);
	}

	/// Of an asking for `asked` parts, `came` did, and not nothing:
	/// it having been for as much as is asked for at once, if `full`
	/// is set. Where no more than one in thirty-two did not come, or
	/// one part alone, the way bore what was asked, as if all had.
	/// Where more did not, it bore what came: as much of what is
	/// asked for at once as came of what was asked. (An asking for
	/// fewer than is asked for at once, all sent at once, shows that
	/// too, if it was for enough to tell by.)
	fn short(&mut self, came: usize, asked: usize, full: bool) {
		let lost = asked.saturating_sub(came);
		if lost <= (asked / LOST_MOST).max(1) {
			return self.whole(full);
		}
		let bore = match full {
			true => usize::from(self.window) * came / asked.max(1),
			false if asked >= 2 * usize::from(WINDOW_LEAST) => came,
			false => return,
		};
		self.window = (bore.min(usize::from(self.window)) as u16).max(WINDOW_LEAST);
		self.limit = self.window;
	}

	/// Of an asking, `came` parts came between the times `from` and
	/// `to`: at so many a second, if that is enough parts over long
	/// enough to tell by.
	fn flowed(&mut self, came: usize, from: u64, to: u64) {
		if came < usize::from(WINDOW_LEAST) || to <= from {
			return;
		}
		let sample = ((came as u64 - 1) * 1000 / (to - from)).max(1);
		self.rate = Some(match self.rate {
			Some(rate) => (3 * rate + sample) / 4,
			None => sample,
		});
	}

	/// How many parts are asked for at once: what the way bears, and
	/// no more than come in the time that an asking is to take to
	/// come ([`DRAIN`]), at the rate that parts are seen to come at.
	fn most(&self) -> u16 {
		let timely = self.rate.map_or(u64::MAX, |rate| rate * DRAIN / 1000);
		(u64::from(self.window).min(timely) as u16).max(WINDOW_LEAST)
	}
}

/// What all the peers together are asked for at once: for they are all
/// reached by the one way into this node, and what each sends waits
/// there behind what the others send. A peer's own way is kept for
/// each ([`Link`]), and says how much that peer can be asked for: this
/// says how much they can all be asked for together, and is shared out
/// among them.
///
/// It goes as a peer's does. It begins small, is more by as much as
/// each asking that came whole was for, until some asking has lost a
/// good part of what it was for, and from then on a little more each
/// time, a quarter as much again in a round of askings: and after an
/// asking that lost more than a part or two in a hundred, it is less by
/// what was lost. Nor is it more than comes in
/// the time that an asking is to take to come ([`DRAIN`]), at the rate
/// that parts are seen to come at, of all the peers: so that what is
/// asked of one peer does not wait for long behind what was asked of
/// the others.
///
/// And it says how long what is asked for now waits its turn
/// ([`Flow::queue`]): what is on the way already comes first, at that
/// rate. An asking is given so much longer before it is held to have
/// come to nothing: where the peers are many and the way is slow, what
/// one was asked for is long behind what the others send, and to ask
/// for it again then is to have more wait there, and less come.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Flow {
	window: u32,
	limit: u32,
	/// How many parts come in a second, of all the peers, while they
	/// come: the most that was seen of late.
	rate: Option<u64>,
	/// Since when the parts that come are being counted, and how many
	/// have come since.
	since: u64,
	count: u64,
	/// How many parts were on the way, of all the peers, when the askings
	/// that are over were looked at ([`Sync::in_flight`]): a loss is of the
	/// way to them all only in the share that its asking was of that.
	flight: usize,
}

impl Default for Flow {
	fn default() -> Self {
		Self::first(None)
	}
}

impl Flow {
	/// With `first` parts asked for at once, if the node is told so
	/// many, and else [`FLOW_FIRST`].
	fn first(first: Option<u16>) -> Self {
		let window = first.map_or(FLOW_FIRST, u32::from);
		Self {
			window: window.clamp(FLOW_LEAST, FLOW_MOST),
			limit: FLOW_MOST,
			rate: None,
			since: 0,
			count: 0,
			flight: 0,
		}
	}

	/// A part came, of any peer, at `now`.
	fn came(&mut self, now: u64) {
		// (Counted from the first that comes after a while of none.)
		if self.count == 0 || now.saturating_sub(self.since) > 4 * FLOW_OVER {
			(self.since, self.count) = (now, 1);
			return;
		}
		self.count += 1;
		// (A part may be counted after one that came later: each is
		// timed before the node is held to count it.)
		let over = now.saturating_sub(self.since);
		if over < FLOW_OVER {
			return;
		}
		let sample = ((self.count - 1) * 1000 / over).max(1);
		// The most of late: while few are asked for, few come, and
		// that is not what the way bears.
		let fading = self.rate.map_or(0, |rate| rate - rate / 8);
		self.rate = Some(sample.max(fading));
		(self.since, self.count) = (now, 1);
	}

	/// An asking for `asked` parts came whole, which was for as much as
	/// is asked for at once.
	fn whole(&mut self, asked: usize) {
		let asked = asked as u32;
		// (A quarter as much again in each round of askings, above what
		// was once lost at: a way that loses a part now and then,
		// whatever is sent, is found to bear more in a few rounds, and
		// not in a great many.)
		let more = match self.window < self.limit {
			true => asked,
			false => (asked / 4).max(1),
		};
		self.window = self.window.saturating_add(more).min(FLOW_MOST);
	}

	/// Of an asking for `asked` parts, `came` did, and more were lost
	/// than are whatever is sent: what all the peers are asked for is less
	/// by what was lost, in the share that the asking was of all that was
	/// on the way. (A loss comes off the peer's own way in full:
	/// [`Link::short`]. One peer of many, that loses all but a part of
	/// each asking, says little of the way to the others.)
	fn short(&mut self, came: usize, asked: usize) {
		let lost = asked.saturating_sub(came);
		let lost = lost.saturating_mul(asked) / self.flight.max(asked).max(1);
		if lost == 0 {
			return;
		}
		self.window = self.window.saturating_sub(lost as u32).max(FLOW_LEAST);
		self.limit = self.window;
	}

	/// An asking for `asked` parts is over, of which `came` did, and not
	/// nothing: it having been for as much as is asked for at once, if
	/// `full` is set. As of a peer's own way ([`Link::short`]): where no
	/// more than one in thirty-two did not come, all of it is held to
	/// have.
	fn over(&mut self, came: usize, asked: usize, full: bool) {
		let lost = asked.saturating_sub(came);
		if came == 0 {
			return;
		}
		// (And where a quarter of it or more did not, the way did not
		// bear it. Between the two nothing is learnt: what was a moment
		// late, behind what another peer sent, is as what was lost, and
		// one peer's asking says little of the way to them all.)
		let much = lost >= (asked / 4).max(2);
		if lost <= (asked / LOST_MOST).max(1) {
			if full {
				self.whole(asked);
			}
		} else if much && (full || asked >= 2 * usize::from(WINDOW_LEAST)) {
			self.short(came, asked);
		}
	}

	/// How many parts the peers are asked for at once, all together.
	fn most(&self) -> u32 {
		let timely = self.rate.map_or(u64::MAX, |rate| rate * DRAIN / 1000);
		(u64::from(self.window).min(timely) as u32).max(FLOW_LEAST)
	}

	/// How many of them one of `peers` peers is asked for, the way to
	/// it being `link`: its share, and no more than its own way bears.
	#[cfg(test)]
	fn of_peer(&self, link: &Link, peers: usize) -> u16 {
		let share = self.most() / peers.max(1) as u32;
		(share.min(u32::from(link.most())) as u16).max(WINDOW_LEAST)
	}

	/// How many things a peer that is asked for `share` parts at once
	/// is asked for at once.
	fn things(share: u16) -> usize {
		(u32::from(share) / FLOW_EACH).max(1) as usize
	}

	/// How long what is asked for now waits behind the `out` parts that
	/// are on the way already, in milliseconds: at the rate that parts
	/// come at. While that is not known, nothing: little is asked for
	/// until it is.
	fn queue(&self, out: usize) -> u64 {
		let waits = self.rate.map(|rate| out as u64 * 1000 / rate.max(1));
		waits.unwrap_or(0).min(DRAIN / 2)
	}
}

/// The transactions of a block, as they are being asked of a peer:
/// or anything else that comes in parts.
struct Fetch {
	peer: SocketAddr,
	/// What this is known by between the two: the parts that come
	/// say it, and not what they are parts of.
	tag: u64,
	/// The first bytes of the hash of all the bytes, and how many
	/// there are: as the first part that came said.
	whole: Option<(Check, u32)>,
	parts: Vec<Option<Vec<u8>>>,
	/// How many of the parts have not come.
	left: usize,
	/// The asking that is out: its number among the askings for
	/// this, which the parts that answer it say; the parts that were
	/// asked for and have not come, how many of it have, and the
	/// last of it.
	round: u16,
	awaited: BTreeSet<u16>,
	came: usize,
	top: u16,
	/// When it was asked, when the first part of it came, and when a
	/// part last came, or it was asked.
	asked: u64,
	first: u64,
	heard: u64,
	/// Whether it was for as much as is asked for at once: and
	/// whether a part of it has come, by which the answer is timed.
	full: bool,
	timed: bool,
	/// How many askings, one after another, nothing has come of.
	tries: u32,
	/// When it was first asked for.
	began: u64,
	/// How long the asking that is out waits its turn behind what was
	/// on the way when it was made, of all the peers ([`Flow::queue`]):
	/// so much longer it is given, in milliseconds.
	queue: u64,
}

impl Fetch {
	/// Of the peer `peer`, known between the two by `tag`: with
	/// nothing asked for yet.
	fn new(peer: SocketAddr, tag: u64, now: u64) -> Self {
		Self {
			peer,
			tag,
			whole: None,
			parts: Vec::new(),
			left: 0,
			round: 0,
			awaited: BTreeSet::new(),
			came: 0,
			top: 0,
			asked: now,
			first: now,
			heard: now,
			full: false,
			timed: false,
			tries: 0,
			began: now,
			queue: 0,
		}
	}

	/// Begins an asking, for `window` parts at the most: the runs
	/// that are to be asked for. They are the first parts that have
	/// not come: or the first parts of all, while none has and it is
	/// not known how many there are.
	fn round(&mut self, window: u16, now: u64) -> Vec<Run> {
		let window = usize::from(window.clamp(1, MAX_ASKED_PARTS));
		let lack =
			|(index, part): (usize, &Option<Vec<u8>>)| part.is_none().then_some(index as u16);
		let wanted: Vec<u16> = match self.whole {
			None => (0..window as u16).collect(),
			Some(_) => (self.parts.iter().enumerate())
				.filter_map(lack)
				.take(window)
				.collect(),
		};
		let mut runs: Vec<Run> = Vec::new();
		self.awaited.clear();
		for index in wanted {
			// One more of the run before it, if it is the next part
			// after that: or a run of its own, if there may be one.
			let next = |(from, count): &Run| u32::from(*from) + u32::from(*count);
			let follows = runs.last().is_some_and(|run| next(run) == u32::from(index));
			let full = runs.len() == MAX_RUNS;
			match runs.last_mut().filter(|_| follows) {
				Some((_, count)) => *count += 1,
				None if full => break,
				None => runs.push((index, 1)),
			}
			(self.top, _) = (index, self.awaited.insert(index));
		}
		self.full = self.awaited.len() == window;
		self.round = self.round.wrapping_add(1);
		(self.came, self.timed) = (0, false);
		(self.asked, self.heard, self.queue) = (now, now, 0);
		runs
	}

	/// What the asking that is out is known by between the two: the
	/// thing's tag, and the asking's number after it.
	fn tagged(&self) -> u64 {
		self.tag << 16 | u64::from(self.round)
	}

	/// Whether `tag`, as a part has it, is of this: of whichever
	/// asking for it.
	fn is_tagged(&self, tag: u64) -> bool {
		tag >> 16 == self.tag & (u64::MAX >> 16)
	}

	/// Puts the part `index` with the others, when the bytes are said
	/// to begin their hash with `whole.0` and to be `whole.1` in all:
	/// which is to be what the first part that came said, and no more
	/// than `most`. The part answers the asking of the number
	/// `round`, and what its coming says of the way to the peer is
	/// noted in `link`. What came of it is given.
	#[allow(clippy::too_many_arguments)]
	fn place_of(
		&mut self,
		link: &mut Link,
		round: u16,
		whole: (Check, u32),
		index: u16,
		bytes: Vec<u8>,
		now: u64,
		most: u32,
	) -> Came {
		if self.whole.is_none() && whole.1 <= most {
			let count = parts(whole.1) as usize;
			self.whole = Some(whole);
			self.parts = vec![None; count];
			self.left = count;
			// What was asked for past the last part is not to come:
			// and the asking was then not for as much as may be.
			let asked = self.awaited.len();
			self.awaited.retain(|index| usize::from(*index) < count);
			if self.awaited.len() < asked {
				self.full = false;
				self.top = self.top.min(count.saturating_sub(1) as u16);
			}
		}
		if self.whole != Some(whole) {
			return Came::Nothing;
		}
		let Some(part) = self.parts.get_mut(usize::from(index)) else {
			return Came::Nothing;
		};
		// The peer is there, and answering this asking if the part
		// is of it: whether or not the part came before.
		let current = round == self.round;
		link.heard = now;
		if current {
			link.served = link.served.max(self.asked);
		}
		if part.is_some() {
			// It came before: sent twice, or asked for twice.
			return Came::More;
		}
		*part = Some(bytes);
		self.left -= 1;
		(self.heard, self.tries) = (now, 0);
		if self.awaited.remove(&index) {
			self.came += 1;
			// The first part of the asking that is out says how long
			// the peer took to answer: one that answers an earlier
			// asking says nothing of that.
			if !self.timed && current {
				(self.timed, self.first) = (true, now);
				link.timed(now.saturating_sub(self.asked));
			}
		}
		let came = match (self.left, self.awaited.is_empty()) {
			(0, _) => Came::All,
			(_, true) => Came::Round,
			(_, false) => Came::More,
		};
		// All that was asked for has come: the way bore it, at the
		// rate that it came at.
		if came != Came::More {
			if self.timed {
				link.flowed(self.came, self.first, now);
			}
			link.whole(self.full);
		}
		came
	}

	/// The same, of a part that answers the asking that is out.
	#[cfg(test)]
	fn place(
		&mut self,
		link: &mut Link,
		whole: (Check, u32),
		index: u16,
		bytes: Vec<u8>,
		now: u64,
		most: u32,
	) -> Came {
		self.place_of(link, self.round, whole, index, bytes, now, most)
	}

	/// Whether the asking that is out is over at `now`, though not
	/// all of it has come, when the way to the peer is `link`:
	/// nothing more is to be waited for of it.
	///
	/// A peer sends the parts in their order, and answers what it is
	/// asked in the order that it is asked. So when the last part of
	/// the asking has come, or a part of an asking that was made
	/// after it, those that have not come were lost, or are a moment
	/// behind: they are waited for no longer than that. Otherwise the
	/// asking is over when nothing has come for as long as the peer
	/// is given to answer in. While nothing of it has come at all,
	/// that is counted from the last thing that came of the peer,
	/// whatever it was: what was asked for before is on the way
	/// still, and this is behind it.
	fn over(&self, link: &Link, now: u64) -> bool {
		if self.awaited.is_empty() {
			return false;
		}
		let sent = link.served > self.asked || !self.awaited.contains(&self.top);
		let quiet = now.saturating_sub(self.heard);
		let idle = now.saturating_sub(self.asked.max(link.heard));
		match (self.came, sent) {
			(0, true) => true,
			(0, false) => idle >= link.silent() + self.queue,
			(_, true) => quiet >= SETTLE,
			(_, false) => quiet >= link.quiet(),
		}
	}

	/// How many parts the asking that is out was for.
	fn asked_for(&self) -> usize {
		self.came + self.awaited.len()
	}
}

/// How often a node that is behind tells how far it has come, in
/// milliseconds ([`Sync::progress`]).
pub const TOLD_EVERY: u64 = 10_000;

/// How far a node that is behind has come ([`Sync::progress`]): for
/// whoever runs it to see that it goes on, as the headers of a long
/// chain, and the outputs that a node begins from, are long in coming.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Progress {
	/// The headers of a chain ahead: how high those that were taken
	/// go, and how high a chain the peers tell of.
	pub headers: Option<(u32, u32)>,
	/// The outputs that the node is to begin from: how many pieces of
	/// them have come, and of how many, which is none until their
	/// roots have; and the height of the block that they are as of.
	pub state: Option<(usize, usize, u32)>,
	/// The blocks: the height of the node's chain, and of the best
	/// header that is known.
	pub blocks: Option<(u32, u32)>,
}

/// What a node that was behind was taking, each of which is told of when
/// it begins and when it is done ([`Sync::phases`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Taking {
	Headers,
	State,
	Blocks,
}

/// The taking of something begun, or ended ([`Sync::phases`]): of the
/// headers and of the blocks, from which height up to which; of the
/// state, as of the block of which height. And of what ended, how long it
/// took, in milliseconds, and whether all of it came: it may have stopped
/// short, as the headers of a peer that told of more than it has do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
	Begun(Taking, u32, u32),
	Ended {
		taking: Taking,
		from: u32,
		to: u32,
		took: u64,
		whole: bool,
	},
}

/// Whether a node is behind ([`Sync::behind`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Behind {
	No,
	/// The outputs that it is to begin from are coming.
	State,
	/// A chain of more work is known of, of which it has not two blocks
	/// or more: which ends in the header `best`, at `height`.
	Blocks {
		best: Digest,
		height: u32,
	},
}

/// Whether a node is beginning from a proof ([`Sync::pursue_quick`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Quickly {
	/// It is not: the blocks are asked for, of every chain.
	No,
	/// It is to, and what it is to begin from is not known yet: no
	/// block is asked for meanwhile.
	Wait,
	/// It is, from a block of the chain of this header: the other
	/// blocks of that chain are not asked for, and those of the others
	/// are.
	To(Digest),
}

/// What the miner is to do, of a chain ahead of the node's
/// ([`HoldOff::ask`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Now {
	Mine,
	/// Wait: `first`, the first time of asking that it is so of this
	/// chain ahead.
	Wait {
		first: bool,
	},
	/// Mine though a chain ahead is known of, whose blocks have not come
	/// in the time allowed. `first` as above.
	MineAnyway {
		first: bool,
	},
}

/// When a node that knows of a chain ahead of its own stops mining, and
/// for how long.
///
/// A block made on a chain about to be replaced is work thrown away, so
/// a node behind waits. But a node that waits for ever for blocks that
/// do not come makes none: so it waits so long with no block of the
/// chain ahead coming, and then mines on, for as long as it is behind.
/// Waiting wrongly costs the network a miner; mining wrongly costs the
/// miner its own work.
///
/// It is the blocks that it waits for, and not the headers: the wait
/// begins anew when the node's own chain has grown by what came, and
/// not when a chain ahead with another last header is known of. Else
/// whoever makes headers and keeps their blocks back would have every
/// miner that hears of them wait again at each: and once it has waited
/// long enough, it waits no more until it is behind no longer.
pub struct HoldOff {
	/// How long the blocks of a chain ahead are waited for, in
	/// milliseconds.
	limit: u64,
	/// The height of the node's chain when it last grew, or the wait
	/// began: and since when.
	waiting: Option<(u32, u64)>,
	/// Whether the blocks of a chain ahead were waited for long enough.
	given_up: bool,
}

impl HoldOff {
	/// For a chain whose blocks are `spacing` seconds apart: three blocks'
	/// time is waited, ten seconds at the least.
	pub fn new(spacing: u64) -> Self {
		Self {
			limit: spacing.saturating_mul(3).max(10).saturating_mul(1000),
			waiting: None,
			given_up: false,
		}
	}

	/// How long it waits, in milliseconds.
	pub fn limit(&self) -> u64 {
		self.limit
	}

	/// What to do at the time `now`, where a chain ahead is known of
	/// (`ahead`) and the node's own chain is at the height `height`.
	pub fn ask(&mut self, ahead: bool, height: u32, now: u64) -> Now {
		if !ahead {
			(self.waiting, self.given_up) = (None, false);
			return Now::Mine;
		}
		if self.given_up {
			return Now::MineAnyway { first: false };
		}
		match self.waiting {
			// (Blocks came: they are waited for on.)
			Some((at, _)) if height > at => {
				self.waiting = Some((height, now));
				Now::Wait { first: false }
			}
			Some((_, since)) if now.saturating_sub(since) < self.limit => {
				Now::Wait { first: false }
			}
			Some(_) => {
				(self.waiting, self.given_up) = (None, true);
				Now::MineAnyway { first: true }
			}
			None => {
				self.waiting = Some((height, now));
				Now::Wait { first: true }
			}
		}
	}
}

/// How many transactions each host has waiting, and the same by how
/// many ([`Sync::waits`]).
type Waits<'a> = (
	&'a mut HashMap<SocketAddr, usize>,
	&'a mut BTreeSet<(usize, Reverse<SocketAddr>)>,
);

/// What a node does about the chain's messages.
#[derive(Default)]
pub struct Sync {
	/// How many blocks are asked for at once, and how long one that does
	/// not hold or never comes is passed over, in milliseconds, if the
	/// node is told: else [`FETCHES`] and [`SPURN_FOR`].
	pub fetches_at_once: Option<usize>,
	pub pass_over: Option<u64>,
	/// How long headers are waited for, after some that were not known
	/// came, before the node goes on without them, in milliseconds, if
	/// the node is told: else [`COMING`].
	pub headers_wait: Option<u64>,
	/// When a message of the chain last came of any peer: and when the
	/// peers were last asked for one, to see that they are heard at
	/// all ([`Sync::pursue_quick`]).
	heard_at: u64,
	probed_at: u64,
	/// How many peers each kind of thing is asked of at once, at the
	/// most, if the node is told: else [`CREW`].
	pub sync_peers: Option<usize>,
	/// How many parts are asked for at once of a peer that nothing is
	/// known of yet, if the node is told: else [`WINDOW_FIRST`]. From
	/// [`WINDOW_LEAST`] to [`WINDOW_MOST`], which no peer is asked for
	/// more than.
	pub window_first: Option<u16>,
	/// The headers of a chain ahead that are being asked for, if any
	/// are; and the height of the chain that each peer last told of.
	climb: Option<Climb>,
	/// The climbs of the chains of single peers, each asked of that
	/// peer alone, beside the one that all are asked: of a peer that
	/// told of a header that is not known, and is no higher than those
	/// that are. Its chain is another than the one that the others told
	/// of, and they have none of its headers: and it does not wait its
	/// turn behind theirs, which may never be done with, the peers
	/// that told of them sending some and then no more.
	apart: HashMap<SocketAddr, Climb>,
	/// The chains of peers that are being weighed, a peer's one at a
	/// time ([`Weigh`]): and when each peer's was last begun.
	weighs: HashMap<SocketAddr, Weigh>,
	weighed: HashMap<SocketAddr, u64>,
	tips: HashMap<SocketAddr, u32>,
	/// The header that each peer last told of as its last, where that
	/// was taken: by which it is known of which chain the blocks are
	/// that it has, and not only how high it is ([`Sync::holds`]).
	tops: HashMap<SocketAddr, Digest>,
	/// The headers whose work a thread is doing, apart from the chain,
	/// having claimed them ([`Sync::claim`]); and those whose work was
	/// done lately, in the order that it was: so that the work of each
	/// is done once, however many peers send it. And whether any was
	/// done since the headers that came were last taken.
	working: HashSet<Digest>,
	worked: HashSet<Digest>,
	worked_in: VecDeque<Digest>,
	released: bool,
	/// How many times the work of each header was done here, as the
	/// tests count it.
	#[cfg(test)]
	pub(crate) checked: HashMap<Digest, u32>,
	/// The blocks that are being asked for, and the peers that they are
	/// asked of.
	fetches: Pulls,
	crew: Crew,
	/// The first of the blocks that were wanted of each chain, when
	/// they were last looked for ([`Sync::pursue`]): a peer is of the
	/// crew of blocks while it has one of them, or the block that the
	/// node is to begin from, and no longer.
	heads: Vec<Digest>,
	/// The blocks whose transactions were taken, each with the peer that
	/// sent them, until the chain has gone by them: who sent a block that
	/// is found not to hold, though it waited first for the blocks before
	/// it, or for its proof to be checked ([`Sync::forget`]).
	bodied: HashMap<Digest, SocketAddr>,
	/// What is known of the way to each peer that parts were asked
	/// of: and the tag of the last thing that was asked for.
	links: HashMap<SocketAddr, Link>,
	/// And of the way to them all, which is one: how much they are all
	/// asked for at once.
	flow: Flow,
	tags: u64,
	/// When each peer was last told of the last header.
	told: HashMap<SocketAddr, u64>,
	/// When each peer was last told of it in answer to a header behind
	/// it ([`Sync::tell_back`]).
	told_back: HashMap<SocketAddr, u64>,
	/// When each peer was last told at once of the chain and the pool
	/// ([`Sync::greet`]).
	greeted: HashMap<SocketAddr, u64>,
	/// Whether a block whose parts have all come is put by, to be read
	/// by whoever has let go of the chain ([`Sync::take_wholes`]): and
	/// those put by.
	pub beside: bool,
	wholes: Vec<Gathered>,
	/// The transactions of the pool that the peers are not told of: the
	/// wallet's own, given to a relay to tell of as the relay's
	/// ([`crate::way::PUBLISH`]), until the relay has.
	pub withheld: HashSet<Digest>,
	/// Who told of each header whose block is not yet had.
	source: HashMap<Digest, SocketAddr>,
	/// How many times each block was sent and did not hold, and of how
	/// many peers it was asked that did not send it.
	failed: HashMap<Digest, u32>,
	unanswered: HashMap<Digest, u32>,
	/// The peers that sent, for a block, what was not that block: it
	/// is asked of them no more, while another can be asked.
	wrong: HashMap<Digest, Vec<SocketAddr>>,
	/// How long a part of a block has taken to come, of the blocks
	/// that came whole, evened out: in microseconds, from the asking
	/// for the block to the last of it ([`SLOW`]). And how long a
	/// block has, likewise, in milliseconds: by which one is timed
	/// that nothing has come of, so that it is not known how many
	/// parts it is.
	per_part: Option<u64>,
	per_block: Option<u64>,
	/// The blocks that are spurned, each with the time until which it
	/// is.
	spurned: HashMap<Digest, u64>,
	/// How many chains had blocks that were wanted, when they were last
	/// looked for, and when that was ([`CHAINS`]).
	sought: (usize, u64),
	/// When the headers of the chain that a node is to begin from were
	/// last looked at, to settle those far under the last
	/// ([`Sync::lead`]).
	led: u64,
	/// When they were last looked for at all, whatever has come since:
	/// a node that is to begin from a proof looks no more often than
	/// each [`SEEK_EVERY`], while the headers ahead of it are many.
	sought_at: u64,
	/// Whether a node that waits for headers to come was to begin from
	/// a proof, when that was last looked at, and when: the header of
	/// the most work is long to find among many, and is looked for no
	/// more often than each [`SEEK_EVERY`] while they come.
	waited: Option<(u64, Quickly)>,
	/// How far the node had come when that was last told of, and when
	/// ([`Sync::progress`]).
	progressed: Option<(Progress, u64)>,
	/// What the node is taking, of the headers, the state and the blocks
	/// ([`Taking`]): when each began, from which height, and up to which
	/// as far as was last known ([`Sync::phases`]).
	phased: [Option<(u64, u32, u32)>; 3],
	/// The bytes of the block that was last asked for, with their
	/// hash: so that they are not made again for each run of parts.
	served: Option<(Digest, Check, Vec<u8>)>,
	/// The transactions that are being asked for, and those that wait
	/// to be, each with the peer that told of it.
	loose: HashMap<Digest, Fetch>,
	/// The things that are being asked for by their hashes, and of
	/// what kind each is.
	objects: HashMap<Digest, Fetch>,
	/// How many of each kind are asked of each host ([`Sync::object_room`]).
	object_hosts: HashMap<Object, Shares<SocketAddr, Digest, u64>>,
	/// And how many bytes those of each kind are, as far as it is known
	/// ([`Sync::object_bytes`]).
	object_known: HashMap<Object, usize>,
	kinds: HashMap<Digest, Object>,
	waiting: VecDeque<(Digest, SocketAddr)>,
	/// The same, to be looked in: so that whether one waits is not found
	/// by going through all that do.
	waiting_in: HashSet<(Digest, SocketAddr)>,
	/// How many of those that wait each host told of
	/// ([`crate::serve::host`]): none that has none. And the same, by
	/// how many, the host with the most last, and of two that have as
	/// many the one of the lower address: so that whoever has the most
	/// is found at once ([`Sync::wait_room`]).
	waits: HashMap<SocketAddr, usize>,
	waits_most: BTreeSet<(usize, Reverse<SocketAddr>)>,
	/// Of each host, how many of the oldest that it has waiting wait no
	/// longer, to make room, and are yet to be taken out of `waiting`:
	/// which is done when it is next gone through, before anything is
	/// asked for ([`Sync::pursue_loose`]). And how many in all.
	owed: HashMap<SocketAddr, usize>,
	owed_all: usize,
	/// What [`Sync::pursue_loose`] counts into each time, which is kept
	/// only so as not to be made anew each time: how many transactions
	/// each host is being asked for; the peers; the ones that wait that
	/// may be asked for, each by its round and its place; and the places
	/// of those that are.
	loose_hosts: HashMap<SocketAddr, usize>,
	loose_peers: HashSet<SocketAddr>,
	loose_picks: Vec<(usize, usize)>,
	loose_taken: Vec<usize>,
	/// The transactions that this node told of, having them in its pool,
	/// which are not asked for again: and the order that they came
	/// in, so that the oldest make room.
	seen: HashSet<Digest>,
	seen_in: VecDeque<Digest>,
	/// The transactions that were asked for, and of whom: one is not
	/// asked of the same peer again, whether or not it came, and is of
	/// another that tells of it. So a peer that tells of a transaction
	/// first, and sends none, or one that does not hold, does not keep
	/// the node from having it of whoever else does. In the order that
	/// they were asked for, likewise.
	tried: HashSet<(Digest, SocketAddr)>,
	tried_in: VecDeque<(Digest, SocketAddr)>,
	/// How many times the asking of each transaction that is being asked
	/// for, or waits to be, came to nothing ([`LOOSE_AGAIN`]).
	again: HashMap<Digest, u8>,
	/// How many blocks under the best header the block is that the
	/// node begins from, when it begins from the chain's proof:
	/// nothing, if it never does.
	pub point: u32,
	/// How many blocks under the best header the node is to be, at
	/// the least, to begin so though it could apply the blocks:
	/// nothing, if it does only when it cannot go over to the best
	/// chain by taking blocks back.
	pub behind: u32,
	/// The most bytes that a transaction is that a peer tells of, as
	/// it is written whole, for it to be asked for
	/// ([`crate::config::NodeConfig::max_tx_size`]).
	pub loose_most: u32,
	/// The block that the node is to begin from, when it is beginning
	/// from a proof: and how many times that has come to nothing.
	quick_to: Option<Quick>,
	quick_tries: u32,
	/// The roots that are being made with the chain let go, by what they
	/// are known by: they are asked of no other meanwhile ([`Rooting`]).
	rooting: Option<Digest>,
	/// What had come of the state that the node was taking as of a
	/// block that it left for a newer one ([`Sync::retarget`]): its
	/// roots, the parts of its names, and which pieces had come. Those
	/// that are the same of the newer are not asked for again.
	carried: Option<(Vec<Digest>, Parts, Vec<bool>)>,
	/// Until when the node begins from no proof, that having come to
	/// nothing too many times.
	quick_off: u64,
	/// The roots and the pieces of the outputs that are being asked
	/// for, by what each is known by as it comes: and which piece each
	/// is, the roots being [`ROOTS`]. And the pieces among them.
	states: Pulls,
	pieces: HashMap<Digest, u32>,
	asking: BTreeMap<u32, Digest>,
	/// The state that came whole of what whoever keeps the pieces was
	/// given, if one has, and how many of the asks of it that this made
	/// it has done ([`Keep::Want`], [`Keep::Piece`], [`Keep::Names`],
	/// [`Keep::Unstage`]): of as many as this has made.
	staged: Option<(Option<Coming>, u64)>,
	emitted: u64,
	/// Whether what was kept of them is to be kept no longer.
	unstage: bool,
}

/// A state that came whole, to be begun from: the block that it is the
/// state after, and the state, to be read as outputs and names are.
pub type Coming = (Digest, Arc<dyn Under>, Arc<dyn names::Under>);

/// A block that a node is to begin from, the peer that told of it,
/// and how far the outputs and the names after it have come.
///
/// The roots and the pieces are asked of the peers that told of a
/// chain as high as the block ([`Crew`]): each of as many at once as
/// fill the way to it, and given the next that nobody is asked for as
/// soon as one comes. So a peer that is quick to send is asked for
/// many, and one that is slow for few. What is not sent in time is
/// asked of another as well; and when nothing is left that nobody is
/// asked for, a peer with room asks for what another is asked for,
/// and whichever comes first is taken. A peer that sends nothing, time
/// after time, is let go, and another taken on in its place.
struct Quick {
	target: Digest,
	peer: SocketAddr,
	crew: Crew,
	/// The next position, the roots of the pieces of the outputs, and
	/// the parts of the names' tree, when they have come and are what
	/// the block's header states.
	state: Option<(u64, Vec<Digest>, Parts)>,
	/// Which pieces have come, and how many have not. The pieces of
	/// the outputs, and after them those of the names.
	done: Vec<bool>,
	left: usize,
	/// The first piece that has never been asked for, and those that
	/// were and are to be again, none of what was asked having come.
	fresh: usize,
	again: BTreeSet<usize>,
	/// How many parts a piece is, as those that came were.
	per_piece: u32,
}

/// The roots, or the piece `piece`, of the state `past`, as they are
/// sent ([`Message::GetState`]): of the outputs, or of the names, as
/// the piece's number says ([`NAMED`]). None, if there is no such
/// piece.
pub fn state_bytes<B: Backend + 'static>(
	past: &Past<B>,
	piece: u32,
) -> Result<Option<Vec<u8>>, Error> {
	if piece == ROOTS {
		let parts = past.name_parts()?;
		return Ok(Some(roots_bytes(past.next(), past.piece_roots(), &parts)));
	}
	if piece & NAMED != 0 {
		let named = past.names_piece(piece & !NAMED)?;
		return Ok(named.map(|named| named_bytes(&named)));
	}
	Ok(past
		.piece(piece)?
		.map(|records| piece_bytes(piece, &records)))
}

/// What came of a part that was put with the others of what is being
/// asked for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Came {
	/// Nothing: it was not a part of that.
	Nothing,
	/// More of what was asked for are to come.
	More,
	/// All that was asked for has come, and there is more to ask for.
	Round,
	/// All of it has come.
	All,
}

/// The first bytes of the hash of `bytes`, as each part of them says
/// it.
pub(crate) fn check_of(bytes: &[u8]) -> Check {
	let hash = hash_in(Domain::Parts, &[bytes]);
	let mut check = [0; CHECK_LEN];
	check.copy_from_slice(&hash[..CHECK_LEN]);
	check
}

/// Sends `to.0`, with the echo `to.1`, the parts of `bytes` that
/// `runs` ask for, as there are: as parts of what the asking gave the
/// tag `of.0`, whose hash begins with `of.1`.
pub(crate) fn parts_of(
	outcome: &mut Outcome,
	to: (SocketAddr, Cookie),
	of: (u64, Check),
	bytes: &[u8],
	runs: &[Run],
) {
	let length = bytes.len() as u32;
	for (first, count) in runs {
		for index in *first..first.saturating_add(*count) {
			let part = part_len(length, index);
			if part == 0 {
				break;
			}
			let at = usize::from(index) * crate::message::PART_LEN;
			let message = Message::Part {
				echo: to.1,
				tag: of.0,
				check: of.1,
				length,
				index,
				bytes: bytes[at..at + part].to_vec(),
			};
			outcome.send.push((to.0, message));
		}
	}
}

/// The echo of a message to `to`: the last cookie that it gave this
/// node, if it is among `peers`.
pub(crate) fn echo(peers: &[(SocketAddr, Cookie)], to: &SocketAddr) -> Option<Cookie> {
	peers
		.iter()
		.find(|(addr, _)| addr == to)
		.map(|(_, cookie)| *cookie)
}

impl Sync {
	pub fn new() -> Self {
		Self {
			loose_most: LOOSE_MOST,
			..Self::default()
		}
	}

	/// Has all the peers together be asked for `first` parts at once,
	/// before anything is known of what comes ([`Flow`]): and no one
	/// peer for more than that, nor than a peer is ever asked for.
	pub fn budget_first(&mut self, first: u16) {
		self.window_first = Some(first);
		self.flow = Flow::first(Some(first));
	}

	/// The peers that something is being asked of, which has not run out
	/// of time.
	fn coming(&self) -> HashSet<SocketAddr> {
		let live = |pulls: &Pulls| -> Vec<SocketAddr> {
			let live = pulls.out.values().filter(|pull| !pull.late);
			live.map(|pull| pull.fetch.peer).collect()
		};
		let (blocks, pieces) = (live(&self.fetches), live(&self.states));
		blocks.into_iter().chain(pieces).collect()
	}

	/// Of how many peers things are asked at once, at the most: as many
	/// as what all are asked for together is enough for, each a thing
	/// ([`FLOW_EACH`]). On a way that bears little, of few: each of
	/// which then sends what it is asked for, where many would each be
	/// asked for more than comes.
	fn peers_most(&self) -> usize {
		(self.flow.most() / FLOW_EACH).max(1) as usize
	}

	/// Whether `peer` may be asked for a thing: it is being asked for
	/// one already, or fewer peers are than may be.
	fn may_ask(&self, peer: &SocketAddr) -> bool {
		let coming = self.coming();
		coming.contains(peer) || coming.len() < self.peers_most()
	}

	/// How many parts are on the way, of all that is being asked for.
	fn in_flight(&self) -> usize {
		// (Not of what has run out of time, nor of a peer that nothing
		// has ever come of: one that sends nothing has nothing on the
		// way, and what the others are asked for waits behind nothing
		// of its.)
		let of = |fetch: &Fetch| fetch.awaited.len();
		let sends = |peer: &SocketAddr| self.links.get(peer).is_some_and(Link::sends);
		let pulls = |pulls: &Pulls| -> usize {
			let live = pulls.out.values();
			let live = live.filter(|pull| !pull.late && sends(&pull.fetch.peer));
			live.map(|pull| of(&pull.fetch)).sum()
		};
		let loose: usize = self.loose.values().map(of).sum();
		let objects: usize = self.objects.values().map(of).sum();
		pulls(&self.fetches) + pulls(&self.states) + loose + objects
	}

	/// How long what is asked for now waits behind what is on the way
	/// already ([`Flow::queue`]).
	fn queue(&self) -> u64 {
		self.flow.queue(self.in_flight())
	}

	/// The same, of what is asked of `peer`: of any peer, as what one
	/// that has sent nothing yet is asked for waits behind what the
	/// others send as theirs does.
	fn queue_of(&self, _: &SocketAddr) -> u64 {
		self.queue()
	}

	/// How many blocks are asked for at once ([`FETCHES`], unless the node
	/// is told otherwise: [`Sync::fetches_at_once`]).
	fn most_fetches(&self) -> usize {
		self.fetches_at_once.unwrap_or(FETCHES)
	}

	/// How many peers each kind of thing is asked of at once, at the
	/// most ([`CREW`], unless the node is told otherwise).
	fn crew_most(&self) -> usize {
		self.sync_peers.unwrap_or(CREW).max(1)
	}

	/// How long a block that does not hold, or does not come, is passed
	/// over for ([`SPURN_FOR`], unless the node is told otherwise).
	fn spurn_for(&self) -> u64 {
		self.pass_over.unwrap_or(SPURN_FOR)
	}

	/// Takes `header`, which `from` told of, at the time `now`: and
	/// notes that it is to be kept, if it is new. One that is light is
	/// not taken ([`Chain::light`]): if it is of the peer's own chain
	/// (`own`), as one that it told of or was asked for alone, that
	/// chain is weighed by it ([`Weigh`]), and it is as if taken; if it
	/// came of what all are asked, it is refused, and the peer is asked
	/// for its chain alone.
	fn take(
		&mut self,
		chain: &mut Chain,
		header: &Header,
		(from, own): (SocketAddr, bool),
		now: u64,
		outcome: &mut Outcome,
	) -> Result<Digest, Invalid> {
		if let Some(weighed) = self.weigh(chain, header, (from, own), now, outcome) {
			return weighed;
		}
		let new = !chain.knows(header);
		let id = match chain.take_header(header, now / 1000) {
			Err(Invalid::Light) if own => {
				return self.weigh_from(chain, header, from, now, outcome);
			}
			taken => taken?,
		};
		if new {
			self.kept_header(header, id, from, outcome);
		}
		Ok(id)
	}

	/// Notes that `header`, which was taken, and is new, is to be kept:
	/// and who told of it.
	fn kept_header(
		&mut self,
		header: &Header,
		id: Digest,
		from: SocketAddr,
		outcome: &mut Outcome,
	) {
		outcome.keep.push(Keep::Header(*header));
		self.source.insert(id, from);
		// (And what is wanted is looked for anew: there may be
		// another chain to ask for the blocks of.)
		self.sought.1 = 0;
	}

	/// Begins to weigh the chain of `from` at `header`, which is light,
	/// and comes after a header that is known: if none of that peer's
	/// was begun to be weighed of late.
	fn weigh_from(
		&mut self,
		chain: &mut Chain,
		header: &Header,
		from: SocketAddr,
		now: u64,
		outcome: &mut Outcome,
	) -> Result<Digest, Invalid> {
		let of_late = |at: &u64| now.saturating_sub(*at) < WEIGH_EVERY;
		if self.weighed.get(&from).is_some_and(of_late) {
			return Err(Invalid::Light);
		}
		let start = chain.weighs(header).ok_or(Invalid::Orphan)?;
		self.weighed.insert(from, now);
		let weigh = Weigh {
			at: start.clone(),
			start,
			stage: Stage::Claimed,
			count: 0,
			ids: Vec::new(),
			total: 0,
			run: Vec::new(),
			again: false,
		};
		self.weighs.insert(from, weigh);
		let weighed = self.weigh(chain, header, (from, true), now, outcome);
		weighed.unwrap_or(Err(Invalid::Light))
	}

	/// Goes on through the chain of `from` that is being weighed, by
	/// `header`, if it is the next of it ([`Weigh`]): nothing, if it is
	/// not, or no chain of that peer is being weighed. A header that
	/// came of what all are asked is refused, for the peer to be asked
	/// alone. When the chain has been gone through one way, the peer is
	/// to be asked for it again ([`Sync::weigh_again`]), and what comes
	/// of the old asking meanwhile is passed over.
	fn weigh(
		&mut self,
		chain: &mut Chain,
		header: &Header,
		(from, own): (SocketAddr, bool),
		now: u64,
		outcome: &mut Outcome,
	) -> Option<Result<Digest, Invalid>> {
		let weigh = self.weighs.get(&from)?;
		if weigh.again {
			return Some(Ok(header.id()));
		}
		if header.before != weigh.at.id() {
			return None;
		}
		if !own {
			return Some(Err(Invalid::Light));
		}
		let mut weigh = self.weighs.remove(&from)?;
		let id = match chain.weigh(&mut weigh.at, header, now / 1000) {
			Ok(id) => id,
			Err(invalid) => return Some(Err(invalid)),
		};
		weigh.count += 1;
		let run = weigh.count.is_multiple_of(WEIGHED_RUN);
		if weigh.stage == Stage::Claimed {
			// The first time: by what it claims, until it is of more
			// work than any chain that is known.
			let more = chain.outweighed(&weigh.at);
			if run || more {
				weigh.ids.push(id);
			}
			if more {
				(weigh.total, weigh.stage) = (weigh.count, Stage::Worked);
				weigh.begin_again();
			}
			self.weighs.insert(from, weigh);
			return Some(Ok(id));
		}
		// And after: the same headers, a run at a time, by the ids that
		// were noted.
		weigh.run.push(*header);
		let last = weigh.count == weigh.total;
		if run || last {
			let noted = weigh
				.ids
				.get((weigh.count as usize - 1) / WEIGHED_RUN as usize);
			if noted != Some(&id) {
				return Some(Err(Invalid::Work));
			}
			for header in std::mem::take(&mut weigh.run) {
				let taken = match weigh.stage {
					Stage::Kept => chain.restore(&header).map(|id| {
						self.kept_header(&header, id, from, outcome);
					}),
					_ => chain.work_done(&header).then_some(()).ok_or(Invalid::Work),
				};
				if let Err(invalid) = taken {
					return Some(Err(invalid));
				}
			}
		}
		match (last, weigh.stage) {
			// Its work was done: it is asked for once more, to be kept.
			(true, Stage::Worked) => {
				weigh.stage = Stage::Kept;
				weigh.begin_again();
				self.weighs.insert(from, weigh);
			}
			// All of it is kept: the headers after are taken as any are.
			(true, _) => {}
			(false, _) => {
				self.weighs.insert(from, weigh);
			}
		}
		Some(Ok(id))
	}

	/// Asks `peer` for its chain that is being weighed again, from its
	/// first header on, if it has been gone through one way
	/// ([`Weigh`]): of that peer alone.
	fn weigh_again(
		&mut self,
		peer: SocketAddr,
		peers: &[(SocketAddr, Cookie)],
		now: u64,
		outcome: &mut Outcome,
	) {
		let Some(weigh) = self.weighs.get_mut(&peer).filter(|weigh| weigh.again) else {
			return;
		};
		weigh.again = false;
		let own = Climb {
			only: Some(peer),
			..Climb::new(weigh.start.height() + 1)
		};
		self.apart.insert(peer, own);
		self.alone(&peer, |sync| sync.climb_on(peers, now, outcome));
	}

	/// Whether the work of the headers that `peer` was asked for is to
	/// be done as they come: not while its chain is being weighed by
	/// what the headers claim, or kept after their work was done
	/// ([`Weigh`]).
	pub fn works(&self, peer: &SocketAddr) -> bool {
		// (Of its chain alone: what it is asked for with the others is
		// of the chain that all are asked for.)
		let weigh = self
			.weighs
			.get(peer)
			.filter(|_| self.apart.contains_key(peer));
		weigh.is_none_or(|weigh| weigh.stage == Stage::Worked)
	}

	/// Notes that `from` told of a chain that goes up to `height`: of
	/// which it is not known which it is, until the header is taken.
	fn tip(&mut self, from: SocketAddr, height: u32) {
		self.tips.insert(from, height);
		self.tops.remove(&from);
	}

	/// Does `work` with the climb of the chain of `peer` alone in the
	/// place of the one that all are asked, if there is one: what is
	/// done to the climb is done to that one. A climb that is over is
	/// kept no longer.
	fn alone<R>(&mut self, peer: &SocketAddr, work: impl FnOnce(&mut Self) -> R) -> Option<R> {
		let own = self.apart.remove(peer)?;
		let shared = self.climb.replace(own);
		let done = work(self);
		if let Some(own) = std::mem::replace(&mut self.climb, shared) {
			self.apart.insert(*peer, own);
		}
		Some(done)
	}

	/// The peers whose own chains are being asked of them.
	fn apart(&self) -> Vec<SocketAddr> {
		let mut apart: Vec<SocketAddr> = self.apart.keys().copied().collect();
		apart.sort();
		apart
	}

	/// Asks the crew of the climb for the runs of headers that each is
	/// to ask for ([`Climb::pick`]), as far as each has room: by turns,
	/// so that the runs are shared among them. A climb that no peer is
	/// left to ask of is over.
	fn climb_on(&mut self, peers: &[(SocketAddr, Cookie)], now: u64, outcome: &mut Outcome) {
		let most = self.crew_most();
		// (No more runs at once than all the peers are asked for at once
		// is enough for, but one: whatever else is being asked for, as
		// the headers come before the blocks, which are nothing without
		// them, and are little beside them.)
		let (budget, queue) = (self.flow.most() as usize, self.queue());
		let Some(climb) = self.climb.as_mut() else {
			return;
		};
		let tips = &self.tips;
		// (A peer whose own chain is being asked of it is asked for
		// that, and not for this.)
		let (next, off, only, apart) = (climb.next, &climb.off, climb.only, &self.apart);
		let ahead = |peer: &SocketAddr| {
			let asked = match only {
				Some(only) => only == *peer,
				None => !apart.contains_key(peer),
			};
			asked && !off.contains(peer) && tips.get(peer) >= Some(&next)
		};
		climb.crew.top_up(peers, most, ahead, now);
		if climb.crew.len() == 0 {
			self.climb = None;
			return;
		}
		let asks = climb.ranges.values().flat_map(|range| range.asks.iter());
		let mut live = asks.filter(|ask| !ask.late).peekable();
		let slow =
			live.peek().is_some() && live.all(|ask| now.saturating_sub(ask.asked) >= ASK_AGAIN);
		loop {
			let mut given = false;
			for peer in climb.crew.peers() {
				// (What is asked of it again takes no more room.)
				let live: usize = climb.crew.peers().iter().map(|peer| climb.busy(peer)).sum();
				let fits = live == 0 || (live + 1) * HEADERS_EACH <= budget;
				// (One that is asked for nothing is not held by what all
				// are asked for: each of the crew has a run at a time at
				// the least, so that one that is quick is found to be, and
				// is not kept from the climb by those that are slow.)
				// (Once those asked are slow: every run asked for in time
				// has been out for longer than an asking is first given.
				// Until then, as many as what all are asked for is enough
				// for.)
				let busy = climb.busy(&peer);
				let full = busy >= climb.room(&peer) || (!fits && (busy > 0 || !slow));
				// (The run that is next to be taken is asked for whatever
				// room the peer has, where nobody is asked for it in
				// time: all else waits on it.)
				let head = |until: &u32| climb.ranges.keys().next() == Some(until);
				// (One that has no room, but has brought more than every
				// peer that the run all else waits on is asked of, is asked
				// for that run as well: so that those that are slow, and
				// hold the room of all, do not set the pace of the climb.)
				let quicker = full.then(|| climb.quicker_for_head(&peer, tips)).flatten();
				let picked = quicker.or_else(|| climb.pick(&peer, tips));
				let Some((until, again)) =
					picked.filter(|(until, again)| *again || !full || head(until))
				else {
					continue;
				};
				let Some(echo) = echo(peers, &peer) else {
					continue;
				};
				let wait = climb.crew.wait(&peer, self.links.get(&peer));
				let due = now + wait.min(HEADERS_WAIT_MOST) + queue;
				let last = climb.ranges.keys().next_back().copied();
				let range = climb.ranges.entry(until).or_insert_with(|| Range {
					from: last.unwrap_or(next),
					source: None,
					asks: Vec::new(),
				});
				let from = range.from.max(next);
				match range.asks.iter_mut().find(|ask| again && ask.peer == peer) {
					Some(ask) => {
						(ask.asked, ask.due, ask.late, ask.heard) = (now, due, false, false)
					}
					None => range.asks.push(Ask {
						peer,
						asked: now,
						due,
						late: false,
						heard: false,
						early: BTreeMap::new(),
						again: 0,
					}),
				}
				let count = (until - from).min(u32::from(MAX_ASKED_HEADERS)) as u8;
				let message = Message::GetHeaders { echo, from, count };
				outcome.send.push((peer, message));
				given = true;
			}
			if !given {
				break;
			}
		}
	}

	/// Takes the headers of the climb that have come, in their order, as
	/// far as they have: each from the answer that the one before it
	/// came of, where that has it. Headers that do not go on from those
	/// taken before them end what is asked of that peer, or, if they are
	/// the first of the climb, have it begin from further back.
	fn climb_take(
		&mut self,
		chain: &mut Chain,
		peers: &[(SocketAddr, Cookie)],
		now: u64,
		outcome: &mut Outcome,
	) {
		let mut parted = Vec::new();
		while let Some(climb) = self.climb.as_mut() {
			let next = climb.next;
			let Some((&until, range)) = climb.ranges.iter_mut().next() else {
				break;
			};
			if until <= next {
				climb.ranges.remove(&until);
				continue;
			}
			let has = |ask: &Ask| ask.early.contains_key(&next);
			let source = range.source;
			let at = (range.asks.iter())
				.position(|ask| Some(ask.peer) == source && has(ask))
				.or_else(|| range.asks.iter().position(has));
			let Some(at) = at else {
				break;
			};
			// Those whose work another thread is doing it takes, when it
			// has done it: and not this one, which would do it again.
			let working = &self.working;
			let claimed = |headers: &Vec<Header>| {
				let mut ids = headers.iter().map(Header::id);
				ids.any(|id| working.contains(&id))
			};
			if range.asks[at].early.get(&next).is_some_and(claimed) {
				break;
			}
			let peer = range.asks[at].peer;
			// (What is taken of an asking is what it is given longer for.)
			range.asks[at].took(now);
			let headers = range.asks[at]
				.early
				.remove(&next)
				.expect("one that was found");
			range.source = Some(peer);
			let known = outcome.keep.len();
			let mut fault = None;
			for (at, header) in headers.iter().enumerate() {
				let placed = next.checked_add(at as u32) == Some(header.height);
				let own = self
					.climb
					.as_ref()
					.is_some_and(|climb| climb.only.is_some());
				let taken = match placed {
					true => self.take(chain, header, (peer, own), now, outcome),
					false => Err(Invalid::Height),
				};
				if let Err(invalid) = taken {
					fault = Some((invalid, at));
					break;
				}
			}
			let climb = self.climb.as_mut().expect("the climb");
			if outcome.keep.len() > known {
				climb.came = Some(now);
				climb.took_of.insert(peer, now);
			}
			match fault {
				None => climb.next = next + headers.len() as u32,
				// The first does not go on from a header that is known:
				// the chains parted earlier, and the climb begins from
				// further back. From the first of all, they are not
				// chains of one beginning.
				//
				// (Of a peer's own chain, asked of it alone. Where all are
				// asked, one peer's word does not have the climb begin
				// again from further back, for what the others are asked
				// to be asked of them again, down to the first header: it
				// is that peer whose chain is then asked of it alone, as
				// below, and found so.)
				Some((Invalid::Orphan, 0))
					if next == climb.bottom && next > 1 && climb.only.is_some() =>
				{
					climb.next = next.saturating_sub(climb.back).max(1);
					(climb.bottom, climb.back) = (climb.next, climb.back.saturating_mul(4));
					climb.ranges.clear();
					continue;
				}
				// One that does not go on from the one before it, of what
				// was asked: no header that an honest peer sends, as one
				// that is no header is not. One whose first does not go
				// on from those taken is of another chain, which the peer
				// is asked for after this.
				Some((invalid, at)) => {
					if condemns_header(&invalid) || (invalid == Invalid::Orphan && at > 0) {
						outcome.strikes.push(peer);
					}
					climb.next = next + at as u32;
					climb.off.insert(peer);
					climb.forget(&peer);
					climb.crew.members.retain(|(member, _)| *member != peer);
					// And not when this climb is done with, which it
					// may never be: now, of that peer alone.
					// (Or one that is light: its chain is weighed, of that
					// peer alone.)
					let another =
						(invalid == Invalid::Orphan && at == 0) || invalid == Invalid::Light;
					let own = climb.only.is_none() && another;
					// (Nor of a peer whose chain was weighed of late, and
					// is not weighed again yet: it is not asked for only
					// to be passed over.)
					let weighed = self.weighed.get(&peer);
					let weighed = weighed.is_some_and(|at| now.saturating_sub(*at) < WEIGH_EVERY);
					let weighed = weighed && self.weighs.contains_key(&peer);
					if own && !weighed && !self.apart.contains_key(&peer) {
						let own = Climb {
							only: Some(peer),
							..Climb::new(chain.height() + 1)
						};
						self.apart.insert(peer, own);
						parted.push(peer);
					}
					continue;
				}
			}
			// Fewer than a message holds, short of the end of the run,
			// are the last that the peer has: it is asked for no more.
			let ended = headers.len() < MAX_HEADERS && climb.next < until;
			if ended {
				climb.forget(&peer);
				self.tips.insert(peer, climb.next - 1);
			}
			let climb = self.climb.as_mut().expect("the climb");
			for range in climb.ranges.values_mut() {
				for ask in &mut range.asks {
					ask.early.retain(|first, _| *first >= climb.next);
				}
			}
			if climb.next >= until {
				climb.ranges.remove(&until);
				climb.crew.served(&peer);
				climb.bore(&peer);
				self.flow.whole(HEADERS_EACH);
			}
		}
		self.climb_on(peers, now, outcome);
		for peer in parted {
			self.alone(&peer, |sync| sync.climb_on(peers, now, outcome));
		}
	}

	/// Of `headers`, whose work is worth doing before the chain is given
	/// them, those whose work no other thread is doing, nor has done of
	/// late: claimed for the thread that asks, until it tells that it
	/// has done it ([`Sync::worked`]). The others are taken by whichever
	/// thread does their work, when it does.
	pub fn claim(&mut self, headers: Vec<Header>) -> Vec<Header> {
		let mut claimed = Vec::new();
		for header in headers {
			let id = header.id();
			if self.worked.contains(&id) || !self.working.insert(id) {
				continue;
			}
			#[cfg(test)]
			{
				*self.checked.entry(id).or_default() += 1;
			}
			claimed.push(header);
		}
		claimed
	}

	/// The work of the headers `ids`, which were claimed, is done, and
	/// the chain has what came of it: or the thread that claimed them
	/// has let go of them. Kept of as many as the chain keeps of that.
	pub fn worked(&mut self, ids: impl IntoIterator<Item = Digest>) {
		for id in ids {
			if self.working.remove(&id) && self.worked.insert(id) {
				self.worked_in.push_back(id);
				self.released = true;
			}
		}
		while self.worked_in.len() > WORKED_KEPT {
			let oldest = self.worked_in.pop_front().expect("one that is there");
			self.worked.remove(&oldest);
		}
	}

	/// The tag of the next thing that is asked for.
	fn tag(&mut self) -> u64 {
		self.tags += 1;
		self.tags
	}

	/// How many parts are asked for at once of the peer `peer`, for all
	/// that is being asked of it: its share of what all the peers are
	/// asked for together, and no more than the way to it bears
	/// ([`Flow::of_peer`]).
	///
	/// Its share is by the rate that parts come of it, among the peers
	/// that something is being asked of: so that those that send fast
	/// are asked for most of what is asked for, and what one that is
	/// slow, or sends nothing, would have been asked for is not left
	/// unasked. While nothing is known of any, each has as much as
	/// another: and once it is of some, one that nothing has come of yet
	/// has the least that a peer is asked for, by which it is known.
	fn of_peer(&self, peer: &SocketAddr) -> u16 {
		let first = Link::first(self.window_first);
		let link = self.links.get(peer).copied().unwrap_or(first);
		let mut sharing = self.coming();
		sharing.insert(*peer);
		let rate = |peer: &SocketAddr| self.links.get(peer).and_then(|link| link.rate);
		// (One that has answered, of which too little has come to tell
		// the rate by, is taken to send as those do that it is known
		// of.)
		let sends = |peer: &SocketAddr| self.links.get(peer).is_some_and(Link::sends);
		let rates: Vec<u64> = sharing.iter().filter_map(rate).collect();
		let mean = (rates.iter().sum::<u64>() / rates.len().max(1) as u64).max(1);
		let known = sharing.iter().any(sends);
		let weight = |peer: &SocketAddr| match (sends(peer), known) {
			(true, _) => rate(peer).unwrap_or(mean).max(1),
			(false, true) => 0,
			(false, false) => 1,
		};
		let all: u64 = sharing.iter().map(weight).sum();
		let share = u64::from(self.flow.most()) * weight(peer) / all.max(1);
		(share.min(u64::from(link.most())) as u16).max(WINDOW_LEAST)
	}

	/// How many parts are asked for at once of the peer `peer`, for
	/// one of the things that are being asked of it: what the way to
	/// it bears, shared among the blocks and the pieces that are
	/// being asked of it together.
	fn share(&self, peer: &SocketAddr) -> u16 {
		let sharing = (self.fetches.load(peer) + self.states.load(peer)).clamp(1, 64) as u16;
		(self.of_peer(peer) / sharing).max(WINDOW_LEAST)
	}

	/// Asks for the next parts that have not come, of the block that
	/// the asking `key` is for: of the peer that it is asked of, if it
	/// is a peer still.
	fn ask_parts(
		&mut self,
		peers: &[(SocketAddr, Cookie)],
		key: u64,
		now: u64,
		outcome: &mut Outcome,
	) {
		let Some(pull) = self.fetches.out.get(&key) else {
			return;
		};
		// (One that ran out of time asks for no more of it while another
		// asking for it is in time: what it was asked for may still come,
		// and is taken, but it is not to have the way, which is shared,
		// bear the thing twice. [`Sync::pull_blocks`].)
		if pull.late && self.fetches.live(&pull.id) > 0 {
			return;
		}
		let peer = pull.fetch.peer;
		let (window, queue) = (self.share(&peer), self.queue_of(&peer));
		let asked = echo(peers, &peer).zip(self.fetches.out.get_mut(&key));
		let Some((echo, pull)) = asked else {
			self.fetches.remove(key);
			return;
		};
		// (The asking is begun first: its number is in the tag.)
		let runs = pull.fetch.round(window, now);
		pull.fetch.queue = queue;
		let message = Message::GetParts {
			echo,
			id: pull.id,
			tag: pull.fetch.tagged(),
			runs,
		};
		outcome.send.push((peer, message));
	}

	/// The same, of the transaction `id`.
	fn ask_loose(
		&mut self,
		peers: &[(SocketAddr, Cookie)],
		id: &Digest,
		now: u64,
		outcome: &mut Outcome,
	) {
		let Some(peer) = self.loose.get(id).map(|fetch| fetch.peer) else {
			return;
		};
		let (window, queue) = (self.share(&peer), self.queue_of(&peer));
		let asked = echo(peers, &peer).zip(self.loose.get_mut(id));
		let Some((echo, fetch)) = asked else {
			self.loose.remove(id);
			return;
		};
		// (The asking is begun first: its number is in the tag.)
		let runs = fetch.round(window, now);
		fetch.queue = queue;
		let message = Message::GetParts {
			echo,
			id: *id,
			tag: fetch.tagged(),
			runs,
		};
		outcome.send.push((peer, message));
	}

	/// The same, of the thing of the hash `hash` ([`Object`]).
	fn ask_object(
		&mut self,
		peers: &[(SocketAddr, Cookie)],
		hash: &Digest,
		now: u64,
		outcome: &mut Outcome,
	) {
		let Some(peer) = self.objects.get(hash).map(|fetch| fetch.peer) else {
			return;
		};
		let (window, queue) = (self.share(&peer), self.queue_of(&peer));
		let asked = echo(peers, &peer).zip(self.objects.get_mut(hash));
		let Some((echo, fetch)) = asked else {
			self.object_out(hash);
			return;
		};
		let runs = fetch.round(window, now);
		fetch.queue = queue;
		// (Of the kind that it is wanted as: a peer gives nothing else
		// that it has by that hash, as a block of that id.)
		let Some(kind) = self.kinds.get(hash) else {
			return;
		};
		let message = Message::GetObject {
			echo,
			kind: kind.code(),
			id: *hash,
			tag: fetch.tagged(),
			runs,
		};
		outcome.send.push((peer, message));
	}

	/// Asks for the consensus file of the hash `hash`, if it is not
	/// being asked for: it having been asked for `asked` times before,
	/// of the next of `peers` in its own turn ([`Sync::turn_of`]). One
	/// that does not come of that peer is asked for no longer: whoever
	/// wants it asks again, and the next peer is asked.
	pub fn fetch_file(
		&mut self,
		peers: &[(SocketAddr, Cookie)],
		hash: &Digest,
		asked: u32,
		now: u64,
	) -> Outcome {
		self.fetch_turn(peers, (Object::File, hash), None, asked, now)
	}

	/// Asks for the thing of the kind and hash `object`, if it is not
	/// being asked for: of the peer `of`, or with none, of one of
	/// `peers` by its hash. What comes is held to the hash, and is told
	/// of whole ([`Outcome::objects`]). One that does not come of the
	/// peer is asked for no longer.
	pub fn fetch_object(
		&mut self,
		peers: &[(SocketAddr, Cookie)],
		object: (Object, &Digest),
		of: Option<SocketAddr>,
		now: u64,
	) -> Outcome {
		self.fetch_turn(peers, object, of, 0, now)
	}

	/// Which of `count` peers a thing of the hash `hash`, asked for
	/// `asked` times before, is asked of with no peer told: each time of
	/// the next, from a place that its hash gives. So each is asked of
	/// every peer in turn, whatever else is asked for between, and none
	/// is asked of one peer every time: as it would be with one turn for
	/// all, and as many asked for again each round as there are peers.
	fn turn_of(hash: &Digest, asked: u32, count: usize) -> usize {
		let from = u64::from_le_bytes(hash[..8].try_into().expect("eight bytes"));
		(from.wrapping_add(u64::from(asked)) % count.max(1) as u64) as usize
	}

	/// The same, it having been asked for `asked` times before: of the
	/// peer that this says, where `of` is none ([`Sync::turn_of`]).
	fn fetch_turn(
		&mut self,
		peers: &[(SocketAddr, Cookie)],
		(object, hash): (Object, &Digest),
		of: Option<SocketAddr>,
		asked: u32,
		now: u64,
	) -> Outcome {
		let mut outcome = Outcome::default();
		if peers.is_empty() || self.objects.contains_key(hash) {
			return outcome;
		}
		// (No more than so many at once, of its kind: what is not asked
		// for is the teller's to tell of again.)
		let Some(gone) = self.object_room(object, of.as_ref()) else {
			return outcome;
		};
		if let Some(gone) = gone {
			self.object_out(&gone);
		}
		let peer = of.unwrap_or(peers[Self::turn_of(hash, asked, peers.len())].0);
		let tag = self.tag();
		self.objects.insert(*hash, Fetch::new(peer, tag, now));
		self.kinds.insert(*hash, object);
		let holds = self.object_hosts.entry(object).or_default();
		holds.insert(crate::serve::host(&peer), *hash, now);
		self.ask_object(peers, hash, now, &mut outcome);
		outcome
	}

	/// Whether there is room to ask for a thing of the kind `object`, that
	/// the peer `of` told of, or that is the node's own to want: none, if
	/// as many of that kind are asked for of that host as may be, or as
	/// many bytes as may be are. With as many of the kind asked for as may
	/// be, there is room for one that a host told of that has fewer than
	/// another would then have: the one of the host that has the most that
	/// was asked for first is what is to be asked for no longer, and is
	/// given. (Not for the node's own: it asks again.)
	fn object_room(&self, object: Object, of: Option<&SocketAddr>) -> Option<Option<Digest>> {
		let (most, each, bytes) = object.room();
		// (Of how many each host has, as they are counted as they are asked
		// for and let go: without going through all that is asked for.)
		let holds = self.object_hosts.get(&object);
		let own = of.map_or(0, |of| {
			holds.map_or(0, |holds| holds.count(&crate::serve::host(of)))
		});
		if own >= each {
			return None;
		}
		let count = holds.map_or(0, Shares::len);
		if count < most && self.object_bytes(object) < bytes {
			return Some(None);
		}
		// Where as many are asked for as may be, or as many bytes are to come
		// as far as it is known: the oldest of the host that has the most,
		// where this one's would then have no more. So hosts that say of what
		// they tell of that it is as long as it may be, however many, keep no
		// other's from coming ([`crate::shares`]).
		of?;
		holds?.room(own + 1).map(Some)
	}

	/// Notes that the thing of the hash `hash` is said to be `length` bytes,
	/// as the first part of it that came says.
	fn object_said(&mut self, hash: &Digest, length: u32) {
		if let Some(object) = self.kinds.get(hash) {
			*self.object_known.entry(*object).or_default() += length as usize;
		}
	}

	/// Asks for the thing of the hash `hash` no longer: what was asked.
	fn object_out(&mut self, hash: &Digest) -> Option<Fetch> {
		let fetch = self.objects.remove(hash)?;
		if let Some(kind) = self.kinds.remove(hash) {
			if let Some(holds) = self.object_hosts.get_mut(&kind) {
				holds.remove(hash);
			}
			if let (Some(known), Some((_, length))) =
				(self.object_known.get_mut(&kind), fetch.whole)
			{
				*known = known.saturating_sub(length as usize);
			}
		}
		Some(fetch)
	}

	/// The things of the kind `object` that are being asked for.
	#[cfg(test)]
	fn of_kind(&self, object: Object) -> impl Iterator<Item = (&Digest, &Fetch)> {
		let kind = move |hash: &Digest| self.kinds.get(hash) == Some(&object);
		self.objects.iter().filter(move |(hash, _)| kind(hash))
	}

	/// How many bytes the things of the kind `object` that are being asked
	/// for are, as far as it is known: each as long as the first part of
	/// it that came said, and nothing until one has.
	fn object_bytes(&self, object: Object) -> usize {
		self.object_known.get(&object).copied().unwrap_or(0)
	}

	/// Notes that the transaction `id` was asked for, or told of: so
	/// that it is not asked for again.
	fn see(&mut self, id: &Digest) {
		if self.seen.insert(*id) {
			self.seen_in.push_back(*id);
		}
		while self.seen_in.len() > SEEN_MOST {
			let oldest = self.seen_in.pop_front().expect("one that is there");
			self.seen.remove(&oldest);
		}
	}

	/// The messages that tell each of `peers`, but the one at `but`,
	/// of the transactions `ids`, which this node has taken into its
	/// pool.
	pub fn have(
		&mut self,
		ids: &[Digest],
		peers: &[(SocketAddr, Cookie)],
		but: Option<SocketAddr>,
	) -> Vec<(SocketAddr, Message)> {
		ids.iter().for_each(|id| self.see(id));
		let to = peers.iter().filter(|(peer, _)| Some(*peer) != but);
		let told = |(peer, echo): &(SocketAddr, Cookie)| {
			let runs = ids.chunks(MAX_HAVE);
			runs.map(|ids| {
				(
					*peer,
					Message::Have {
						echo: *echo,
						ids: ids.to_vec(),
					},
				)
			})
			.collect::<Vec<_>>()
		};
		to.flat_map(told).collect()
	}

	/// Asks for the transactions that wait to be asked for, as far as
	/// there is room: each of the peer that told of it, and of no host
	/// more at once than its share ([`LOOSE_EACH`]). By turns, the host
	/// that is asked for the fewest first: and of each, what it told of
	/// first. One that is being asked of another peer waits on, for that
	/// to come or not; one that the node has by now, or whose peer is
	/// one no longer, waits no more.
	///
	/// It goes through those that wait twice: once to let go of those
	/// that wait no more, and once to find which are to be asked for.
	fn pursue_loose(&mut self, peers: &[(SocketAddr, Cookie)], now: u64, outcome: &mut Outcome) {
		self.settle_waiting(peers);
		if self.loose.len() >= LOOSE_FETCHES || self.waiting.is_empty() {
			return;
		}
		// (How many each host is asked for: counted into what was
		// counted into before, which keeps its room.)
		let mut hosts = std::mem::take(&mut self.loose_hosts);
		hosts.clear();
		for fetch in self.loose.values() {
			*hosts.entry(crate::serve::host(&fetch.peer)).or_default() += 1;
		}
		// Each that may be asked for, by the round that it is asked in:
		// in the first, each host is asked for one more, in turn, before
		// any is asked for two more; and of each host, what it told of
		// first is first. As far as its share goes.
		let mut picks = std::mem::take(&mut self.loose_picks);
		picks.clear();
		for (at, (id, peer)) in self.waiting.iter().enumerate() {
			if self.loose.contains_key(id) {
				continue;
			}
			let round = hosts.entry(crate::serve::host(peer)).or_default();
			if *round < LOOSE_EACH {
				picks.push((*round, at));
				*round += 1;
			}
		}
		picks.sort_unstable();
		let mut taken = std::mem::take(&mut self.loose_taken);
		taken.clear();
		for (_, at) in &picks {
			if self.loose.len() >= LOOSE_FETCHES {
				break;
			}
			// (Two hosts may have told of the same: it is asked of the
			// first that comes to it.)
			let (id, peer) = self.waiting[*at];
			if self.loose.contains_key(&id) {
				continue;
			}
			taken.push(*at);
			let tag = self.tag();
			self.loose.insert(id, Fetch::new(peer, tag, now));
			if self.tried.insert((id, peer)) {
				self.tried_in.push_back((id, peer));
			}
			while self.tried_in.len() > SEEN_MOST {
				let oldest = self.tried_in.pop_front().expect("one that is there");
				self.tried.remove(&oldest);
			}
			self.ask_loose(peers, &id, now, outcome);
		}
		// Those that are asked for wait no longer.
		taken.sort_unstable();
		let (mut at, mut next) = (0, taken.iter().peekable());
		let (waits, most) = (&mut self.waits, &mut self.waits_most);
		let waiting_in = &mut self.waiting_in;
		self.waiting.retain(|(id, peer)| {
			let asked = next.next_if_eq(&&at).is_some();
			at += 1;
			if asked {
				Self::count_wait((waits, most), crate::serve::host(peer), false);
				waiting_in.remove(&(*id, *peer));
			}
			!asked
		});
		(self.loose_hosts, self.loose_picks, self.loose_taken) = (hosts, picks, taken);
	}

	/// Lets go of those that wait, of which the node has heard by now,
	/// or whose peer is one no longer of `peers`; and of the oldest of
	/// each host that wait no longer, to have made room
	/// ([`Sync::wait_room`]).
	fn settle_waiting(&mut self, peers: &[(SocketAddr, Cookie)]) {
		let mut there = std::mem::take(&mut self.loose_peers);
		there.clear();
		there.extend(peers.iter().map(|(peer, _)| *peer));
		let (waits, most) = (&mut self.waits, &mut self.waits_most);
		let (owed, owed_all, seen) = (&mut self.owed, &mut self.owed_all, &self.seen);
		let waiting_in = &mut self.waiting_in;
		self.waiting.retain(|(id, peer)| {
			if *owed_all > 0 {
				let host = crate::serve::host(peer);
				if let Some(count) = owed.get_mut(&host) {
					*count -= 1;
					*owed_all -= 1;
					if *count == 0 {
						owed.remove(&host);
					}
					waiting_in.remove(&(*id, *peer));
					return false;
				}
			}
			if there.contains(peer) && !seen.contains(id) {
				return true;
			}
			Self::count_wait((waits, most), crate::serve::host(peer), false);
			waiting_in.remove(&(*id, *peer));
			false
		});
		self.loose_peers = there;
	}

	/// Has the transaction `id`, that `peer` told of, wait to be asked
	/// for.
	fn wait(&mut self, id: Digest, peer: SocketAddr) {
		self.waiting.push_back((id, peer));
		self.waiting_in.insert((id, peer));
		let host = crate::serve::host(&peer);
		Self::count_wait((&mut self.waits, &mut self.waits_most), host, true);
	}

	/// Counts one more that the host `host` has waiting, if `more` is
	/// set, and else one fewer: in `waits`, and by how many in `most`.
	fn count_wait((waits, most): Waits, host: SocketAddr, more: bool) {
		let count = waits.get(&host).copied().unwrap_or(0);
		let then = match more {
			true => count + 1,
			false => count.saturating_sub(1),
		};
		most.remove(&(count, Reverse(host)));
		match then {
			0 => waits.remove(&host),
			then => {
				most.insert((then, Reverse(host)));
				waits.insert(host, then)
			}
		};
	}

	/// Whether one more transaction that `peer` told of may wait to be
	/// asked for, with no more than `each` of its host's waiting. With
	/// as many waiting as may, there is room for it if its host has
	/// fewer than another would then have: the oldest of the host that
	/// has the most waits no longer, to make it. So whoever tells of
	/// the most loses first, and not whoever tells of little. (It is
	/// counted so at once, and taken out of the queue when that is next
	/// gone through: [`Sync::settle_waiting`].)
	fn wait_room(&mut self, peer: &SocketAddr, each: usize) -> bool {
		let host = crate::serve::host(peer);
		let own = self.waits.get(&host).copied().unwrap_or(0);
		if own >= each {
			return false;
		}
		if self.waiting.len() - self.owed_all < WAITING_MOST {
			return true;
		}
		// (Of two that have as many, the one of the lower address: so
		// that it is the same whatever order they are kept in.)
		let Some(&(count, Reverse(most))) = self.waits_most.last() else {
			return false;
		};
		if count <= own + 1 {
			return false;
		}
		*self.owed.entry(most).or_default() += 1;
		self.owed_all += 1;
		Self::count_wait((&mut self.waits, &mut self.waits_most), most, false);
		true
	}

	/// The asking of the transaction `id` came to nothing: it is asked for
	/// again of the same peer, after those that wait, if it has not been
	/// so often already ([`LOOSE_AGAIN`]), and there is room.
	fn loose_failed(&mut self, id: &Digest) {
		let Some(fetch) = self.loose.remove(id) else {
			return;
		};
		let again = self.again.entry(*id).or_default();
		*again += 1;
		// (As one that is told of: within its host's share of the room,
		// and pushing out the oldest of the host that has the most.)
		if *again <= LOOSE_AGAIN && self.wait_room(&fetch.peer, WAITING_EACH) {
			self.wait(*id, fetch.peer);
		} else {
			self.again.remove(id);
		}
	}

	/// Notes at the time `now` that the block `id` failed: what was
	/// sent as its transactions did not hold. One that has failed often
	/// enough is spurned.
	fn fail(&mut self, chain: &Chain, id: &Digest, now: u64) {
		self.source.remove(id);
		let failed = self.failed.entry(*id).or_default();
		*failed += 1;
		// Not while a peer that has it is still to be asked: whoever
		// sent what did not hold is no reason to pass over what
		// another may send as it is. (But for so many that did.)
		let failed = *failed;
		if failed >= ASKS || (failed >= TRIES && !self.askable(chain, id)) {
			self.spurn(id, now);
		}
	}

	/// Whether a peer that tells of a chain as high as the block `id`
	/// has not sent, for it, what was not that block.
	fn askable(&self, chain: &Chain, id: &Digest) -> bool {
		let Some(height) = chain.header(id).map(|header| header.height) else {
			return false;
		};
		let wrong = self.wrong.get(id);
		let sent = |peer: &SocketAddr| wrong.is_some_and(|wrong| wrong.contains(peer));
		let mut tips = self.tips.iter();
		tips.any(|(peer, tip)| *tip >= height && !sent(peer))
	}

	/// The peer `peer` sent, for the block `id`, what was not that
	/// block, or did not hold: which no honest peer sends. It is asked
	/// for that block no more while another can be, and for no block
	/// for a while, if others are there to ask.
	fn wronged(&mut self, id: &Digest, peer: SocketAddr, now: u64) {
		self.wrong_of(id, peer);
		// (Others are there to ask if any other peer has told of a chain,
		// though none is of the crew now: the crew is of those that have
		// what is wanted as far as is known, and what this one said it
		// had is not to be believed.)
		let others = self.tips.len() > usize::from(self.tips.contains_key(&peer));
		if self.crew.bad(&peer, others, now) {
			for key in self.fetches.of_peer(&peer) {
				self.fetches.remove(key);
			}
		}
	}

	/// The peer `peer` sent, for the block `id`, what did not hold: it
	/// is asked for that block no more while another can be.
	fn wrong_of(&mut self, id: &Digest, peer: SocketAddr) {
		let wrong = self.wrong.entry(*id).or_default();
		if !wrong.contains(&peer) {
			wrong.push(peer);
		}
	}

	/// Notes at the time `now` that the peer that the block `id` was
	/// asked of did not send it. One that enough peers in turn have
	/// not sent is spurned.
	fn unanswered(&mut self, id: &Digest, now: u64) {
		self.source.remove(id);
		let unanswered = self.unanswered.entry(*id).or_default();
		*unanswered += 1;
		if *unanswered >= ASKS {
			self.spurn(id, now);
		}
	}

	/// Spurns the block `id` from the time `now`, for a while: after
	/// which it begins again with nothing against it.
	fn spurn(&mut self, id: &Digest, now: u64) {
		self.spurned
			.insert(*id, now.saturating_add(self.spurn_for()));
		self.failed.remove(id);
		self.unanswered.remove(id);
		self.wrong.remove(id);
	}

	/// Whether the node is behind, at the time `now` ([`Behind`]): taking
	/// the outputs that it is to begin from, or with a chain of more work
	/// known of, two blocks or more of which it has not.
	pub fn behind(&self, chain: &Chain, now: u64) -> Behind {
		// (A node with a chain of its own is behind as one that waits
		// for blocks is, which it is for no longer than so long: the
		// outputs of a chain far ahead may never come.)
		let taking = |quick: &Quick| quick.state.is_some();
		if self.quick_to.as_ref().is_some_and(taking) && chain.fresh() {
			return Behind::State;
		}
		let spurned = (self.spurned.iter())
			.filter(|(_, until)| **until > now)
			.map(|(id, _)| *id)
			.collect();
		let Some((best, height)) = chain.heaviest(&spurned) else {
			return Behind::No;
		};
		// One block known of and not had is no reason: it may be long in
		// coming, or not what its header says, and one found at the same
		// height as the node's own replaces nothing.
		let parted = chain.parted(&best).unwrap_or(height);
		match height.saturating_sub(parted) > 1 {
			true => Behind::Blocks { best, height },
			false => Behind::No,
		}
	}

	/// The blocks that are spurned at the time `now`.
	fn spurned(&mut self, now: u64) -> HashSet<Digest> {
		self.spurned.retain(|_, until| *until > now);
		self.spurned.keys().copied().collect()
	}

	/// Asks for what a node that is to begin from a proof wants: the
	/// block that it is to begin from, and the outputs after it.
	/// Whether the node is so beginning is given ([`Quickly`]): it
	/// then asks for no other block of that chain, and of another
	/// chain as ever.
	fn pursue_quick(
		&mut self,
		chain: &Chain,
		peers: &[(SocketAddr, Cookie)],
		now: u64,
		outcome: &mut Outcome,
	) -> Quickly {
		if self.point == 0 || chain.proofs().is_none() {
			self.quick_to = None;
			self.unasked();
			return Quickly::No;
		}
		let spurned = self.spurned(now);
		// What was to be begun from is so no longer, if the chain has
		// come to as much another way: or if the block is not to be
		// had, which is one more time that it has come to nothing.
		let begins = |quick: &Quick| chain.begins_at(&quick.target);
		if self.quick_to.as_ref().is_some_and(|quick| !begins(quick)) {
			self.quick_to = None;
			self.unasked();
		}
		// Nor if the block is passed over, as none sends it: the node
		// begins from another, keeping what came that is the same.
		let gone = |quick: &Quick| spurned.contains(&quick.target);
		if self.quick_to.as_ref().is_some_and(gone) {
			self.retarget();
		}
		if now < self.quick_off {
			return Quickly::No;
		}
		// A node with nothing does not ask for the first blocks while
		// headers are still coming: it may be far behind. They are
		// coming while some that were not known have come of late:
		// which is long enough for those that did not come to be asked
		// for again, and come. A peer that only says that it has more,
		// or sends again what is known, keeps nothing waiting.
		//
		// And they are coming while one is owed them that has shown it
		// sends them: a peer that a run of this climb came whole of,
		// which told of a chain well above the headers that have come,
		// and is being asked for more of it, that asking not having run
		// out of time. So what is waited on is what peers do, and not
		// what they say, nor any length of time. An honest peer that is
		// slow keeps the node waiting by sending: one that tells of a
		// high chain and sends nothing of it keeps nothing waiting, and
		// one that sent some and sends no more does so only until its
		// askings have run out of time, after which it is let go and is
		// believed no more until it sends again ([`Sync::climb_late`]);
		// and, where it cannot be let go, as when it is alone, for no
		// longer than a while after headers of it were last taken.
		// A node that begins from a proof under headers that are not
		// the last begins again when the rest come, having taken a
		// state that it had no use for.
		//
		// Nor does the time count while nothing at all comes of any peer:
		// that is no peer keeping headers back, but the way to all of
		// them being down, as one by a satellite is for a while. A node
		// that went on then would begin from a proof far under the
		// chain for want of a few seconds. So where headers have stopped
		// and nothing else has come since, the peers are asked for a
		// header that is known already, each second: one that answers
		// shows that the peers are heard, and the time has run out; and
		// while none does, the headers are waited for.
		let wait = self.headers_wait.unwrap_or(COMING);
		let dark = now.saturating_sub(self.heard_at) >= wait;
		let (tips, point) = (&self.tips, self.point);
		let came = |climb: &Climb| {
			let of_late = |came: u64| now.saturating_sub(came) < wait;
			let far = |peer: &SocketAddr| {
				let told = tips.get(peer).copied().unwrap_or(0);
				told > climb.next.saturating_add(point)
			};
			// (And for no longer than so long after headers of it were
			// last taken: a peer that sent a run and then only keeps an
			// asking open, or sends what is no use, as one that is alone
			// in the crew can, keeps nothing waiting after that.)
			let sent = |peer: &SocketAddr| {
				let took = climb.took_of.get(peer).copied();
				took.is_some_and(|took| now.saturating_sub(took) < wait.max(2 * HEADERS_WAIT_MOST))
			};
			let owed = |peer: &&SocketAddr| {
				climb.crew.has(peer) && far(peer) && climb.busy(peer) > 0 && sent(peer)
			};
			let owed = climb.gave.iter().any(|peer| owed(&peer));
			(
				climb.came.is_some_and(of_late) || owed,
				climb.came.is_some() && dark,
			)
		};
		let (coming, dark) = self.climb.as_ref().map_or((false, false), came);
		if !coming && dark && now.saturating_sub(self.probed_at) >= SEEK_EVERY {
			self.probed_at = now;
			let from = chain.height().max(1);
			for (peer, echo) in peers.iter().take(PROBED) {
				let message = Message::GetHeaders {
					echo: *echo,
					from,
					count: 1,
				};
				outcome.send.push((*peer, message));
			}
		}
		let coming = coming || dark;
		// (Of that chain, the blocks are not asked for meanwhile: of
		// another they are, whose headers are all known, and which is
		// not to wait on headers that may be long in coming.)
		let waits = |best: Option<(Digest, u32)>| match best {
			Some((best, _)) => Quickly::To(best),
			None => Quickly::Wait,
		};
		// (Which is as it was found to be a moment ago, while they
		// come: each message of headers is not to cost a search of all
		// that are known.)
		if self.quick_to.is_none() && coming {
			let of_late = |(at, _): &(u64, Quickly)| now.saturating_sub(*at) < SEEK_EVERY;
			if let Some((_, waited)) = self.waited.filter(of_late) {
				return waited;
			}
		}
		if self.quick_to.is_none() && chain.fresh() && self.behind > 0 && coming {
			let waited = waits(chain.heaviest(&spurned));
			self.waited = Some((now, waited));
			return waited;
		}
		if self.quick_to.is_none() {
			let Some((best, height)) = chain.heaviest(&spurned) else {
				return Quickly::No;
			};
			let Some(parted) = chain.parted(&best) else {
				return Quickly::No;
			};
			// Too far behind to apply the blocks: or with a chain
			// that cannot be taken back to where the best leaves it.
			let far = self.behind > 0 && height.saturating_sub(chain.height()) > self.behind;
			let cut = parted < chain.base();
			if !far && !cut {
				return Quickly::No;
			}
			// While headers are still coming, the best is not known.
			if coming {
				let waited = waits(Some((best, height)));
				self.waited = Some((now, waited));
				return waited;
			}
			// So far under the best header: and of the chain that
			// this one is cut off from, above where it parted.
			let least = if cut { parted + 1 } else { 1 };
			let at = height.saturating_sub(self.point).max(least);
			let target = chain.ancestor(&best, at);
			let Some(target) = target.filter(|target| chain.begins_at(target)) else {
				return Quickly::No;
			};
			if peers.is_empty() {
				return Quickly::Wait;
			}
			// Of the peer that told of it, the first time: which has
			// the outputs after it, if it can still go back so far.
			// And of another each time that this has come to nothing.
			let told = self.source.get(&target).or(self.source.get(&best)).copied();
			let told = told.filter(|peer| self.quick_tries == 0 && echo(peers, peer).is_some());
			let peer = told.unwrap_or(peers[self.quick_tries as usize % peers.len()].0);
			self.quick_to = Some(Quick {
				target,
				peer,
				crew: Crew::default(),
				state: None,
				done: Vec::new(),
				left: 0,
				fresh: 0,
				again: BTreeSet::new(),
				per_piece: PIECE_PARTS,
			});
		}
		// The peers may tell of so much more that a newer block is to be
		// begun from: which is looked for once the headers are had, and
		// nothing of the state asked for meanwhile.
		self.aged(chain, now);
		let Some(quick) = self.quick_to.as_ref() else {
			return Quickly::Wait;
		};
		let (target, teller) = (quick.target, quick.peer);
		let height = chain.header(&target).map_or(0, |header| header.height);
		let told = self.tips.values().max().copied().unwrap_or(0);
		// (While headers that were not known are coming, and no
		// longer: a peer that tells of a chain so high, and sends no
		// header of it, keeps nothing waiting.)
		if told >= height.saturating_add(2 * self.point) && coming {
			return Quickly::To(target);
		}
		// The block, of the peers that have it, as any block is.
		if !chain.has(&target) {
			self.pull_blocks(chain, peers, &[target], true, now, outcome);
		}
		// The roots and the pieces: of the peer that told of the block,
		// and of the others that told of a chain as high as it.
		let tips = &self.tips;
		let can = |peer: &SocketAddr| *peer == teller || tips.get(peer) >= Some(&height);
		let most = self.crew_most();
		let quick = self.quick_to.as_mut().expect("what was just made");
		quick.crew.top_up(peers, most, can, now);
		// With none that can give them, what has come is kept, and the
		// rest is asked for as soon as a peer comes that can give it.
		if quick.crew.len() == 0 {
			return Quickly::To(target);
		}
		self.pull_states(peers, now, outcome);
		Quickly::To(target)
	}

	/// Asks each peer of the crew of the state for as many of the roots
	/// and the pieces as there is room for ([`Sync::piece_room`]), by
	/// turns, for as long as any is given one ([`Sync::next_piece`]):
	/// the roots first, of the peer that told of the block if it is of
	/// the crew.
	fn pull_states(&mut self, peers: &[(SocketAddr, Cookie)], now: u64, outcome: &mut Outcome) {
		let Some(quick) = self.quick_to.as_ref() else {
			return;
		};
		// (No more while whoever keeps the pieces is far behind what
		// has come: they wait in memory to be kept, and a disk that is
		// slower than the peers would have all of a state wait there.)
		let written = self.staged.as_ref().map_or(0, |(_, written)| *written);
		if self.emitted.saturating_sub(written) > KEEPING_MOST {
			return;
		}
		let teller = quick.peer;
		let mut members = quick.crew.peers();
		members.sort_by_key(|peer| *peer != teller);
		let most = PIECES_HELD / PIECE_MOST as usize;
		let mut stalled = self.states.stalled();
		loop {
			let mut given = false;
			for peer in &members {
				let room = self.piece_room(peer);
				if self.states.load(peer) >= room || self.states.askings() >= most {
					continue;
				}
				if !self.may_ask(peer) {
					continue;
				}
				let Some((id, piece)) = self.next_piece(peer, &mut stalled) else {
					continue;
				};
				let Some(quick) = self.quick_to.as_ref() else {
					return;
				};
				let due = now + quick.crew.wait(peer, self.links.get(peer)) + self.queue_of(peer);
				// The roots, asked of another, are let go of where they ran
				// out of time: they are held of one peer at a time.
				if piece == ROOTS {
					let late =
						|(key, pull): (&u64, &Pull)| (pull.id == id && pull.late).then_some(*key);
					let late: Vec<u64> = self.states.out.iter().filter_map(late).collect();
					for key in late {
						self.states.remove(key);
					}
				}
				let tag = self.tag();
				let key = self.states.add(id, Fetch::new(*peer, tag, now), due);
				self.pieces.insert(id, piece);
				if piece != ROOTS {
					self.asking.insert(piece, id);
				}
				self.ask_state(peers, key, now, outcome);
				given = true;
			}
			if !given {
				break;
			}
		}
	}

	/// How many of the pieces are asked of `peer` at once: as many as
	/// fill the way to it, each of as many parts as a piece has been
	/// ([`Link::most`]), and two at the least, so that one is asked for
	/// while another comes. And of the roots, one.
	fn piece_room(&self, peer: &SocketAddr) -> usize {
		let Some(quick) = &self.quick_to else {
			return 0;
		};
		if quick.state.is_none() {
			return 1;
		}
		// (But one, where what is asked of it at once is enough for no
		// more: on a way that bears little.)
		let window = self.of_peer(peer);
		let least = Flow::things(window).min(2);
		(u32::from(window).div_ceil(quick.per_piece.max(1)) as usize).clamp(least, PIECES_A_PEER)
	}

	/// What `peer` is to be asked for next of the state, if anything:
	/// what it is known by as it comes, and which it is. The roots,
	/// until they have come. Else, first, what every asking for ran
	/// out of time (of those that are `stalled`), and was not asked of
	/// this peer; then a piece that was asked for and is to be again;
	/// then the lowest that never was; and when none is left, with
	/// others in the crew, the lowest that one other is asked for.
	fn next_piece(
		&mut self,
		peer: &SocketAddr,
		stalled: &mut Vec<Digest>,
	) -> Option<(Digest, u32)> {
		let quick = self.quick_to.as_mut()?;
		let target = quick.target;
		let Some((_, roots, _)) = &quick.state else {
			// The roots are all that is to be asked for, until they
			// come: of another as well, with others in the crew.
			let (id, states) = (state_id(&target), &self.states);
			if self.rooting == Some(id) {
				return None;
			}
			// (What they may hold, together, is bounded as they come:
			// [`Sync::state_part`]; and one that ran out of time lets go of
			// what it held when they are asked of another:
			// [`Sync::pursue_quick`].)
			let twin = quick.crew.len() > 1 && states.copies(&id).count() < 2;
			let again = (states.live(&id) == 0 || twin) && !states.held(&id, peer);
			return (!states.has(&id) || again).then_some((id, ROOTS));
		};
		// (Of each of the crew once at the most, and one at a time, as
		// each asking runs out of time: those that did count for nothing
		// here.)
		let at = stalled.iter().position(|id| !self.states.held(id, peer));
		if let Some(at) = at {
			let id = stalled.remove(at);
			return self.pieces.get(&id).map(|piece| (id, *piece));
		}
		let outputs = roots.len();
		let number = |index: usize| match index.checked_sub(outputs) {
			Some(names) => NAMED | names as u32,
			None => index as u32,
		};
		let open = |index: usize| !quick.done[index] && !self.asking.contains_key(&number(index));
		while let Some(index) = quick.again.pop_first() {
			if open(index) {
				return Some((piece_id(&target, number(index)), number(index)));
			}
		}
		while quick.fresh < quick.done.len() {
			let index = quick.fresh;
			quick.fresh += 1;
			if open(index) {
				return Some((piece_id(&target, number(index)), number(index)));
			}
		}
		if quick.crew.len() <= 1 {
			return None;
		}
		let twin = |id: &Digest| {
			let states = &self.states;
			states.live(id) == 1 && states.copies(id).count() < 2 && !states.held(id, peer)
		};
		let twin = self.asking.iter().find(|(_, id)| twin(id));
		twin.map(|(piece, id)| (*id, *piece))
	}

	/// Asks for the parts that have not come of the roots, or of the
	/// piece, that the asking `key` is for: of the peer that it is
	/// asked of, which is a peer still.
	fn ask_state(
		&mut self,
		peers: &[(SocketAddr, Cookie)],
		key: u64,
		now: u64,
		outcome: &mut Outcome,
	) {
		let Some(block) = self.quick_to.as_ref().map(|quick| quick.target) else {
			return;
		};
		let Some(pull) = self.states.out.get(&key) else {
			return;
		};
		// (Likewise: [`Sync::ask_parts`].)
		if pull.late && self.states.live(&pull.id) > 0 {
			return;
		}
		let (peer, id) = (pull.fetch.peer, pull.id);
		let Some(piece) = self.pieces.get(&id).copied() else {
			return;
		};
		let (window, queue) = (self.share(&peer), self.queue_of(&peer));
		let asked = echo(peers, &peer).zip(self.states.out.get_mut(&key));
		let Some((echo, pull)) = asked else {
			self.release_state(key);
			return;
		};
		let runs = pull.fetch.round(window, now);
		pull.fetch.queue = queue;
		let message = Message::GetState {
			echo,
			block,
			piece,
			tag: pull.fetch.tagged(),
			runs,
		};
		outcome.send.push((peer, message));
	}

	/// Asks for what the asking `key` was for no longer of its peer:
	/// and it is to be asked for again, if no other asking for it is
	/// out.
	fn release_state(&mut self, key: u64) {
		if let Some(pull) = self.states.remove(key) {
			self.unheld(&pull.id);
		}
	}

	/// The roots, or the piece, known by `id` is to be asked for again,
	/// if no asking for it is out.
	fn unheld(&mut self, id: &Digest) {
		if self.states.has(id) {
			return;
		}
		let Some(piece) = self.pieces.remove(id) else {
			return;
		};
		self.asking.remove(&piece);
		let Some(quick) = self.quick_to.as_mut() else {
			return;
		};
		let outputs = quick.state.as_ref().map_or(0, |state| state.1.len());
		let index = match piece & NAMED {
			_ if piece == ROOTS => return,
			0 => piece as usize,
			_ => outputs + (piece & !NAMED) as usize,
		};
		quick.again.insert(index);
	}

	/// Lets go of what is being asked for of the outputs.
	fn unasked(&mut self) {
		self.states.clear();
		self.pieces.clear();
		self.asking.clear();
	}

	/// Tells this of what whoever keeps the pieces has done: the state
	/// that came whole, if one has, and how many of the asks of it that
	/// this made it has done since the node began. When that is as many
	/// as this has made, and the state is of the block that the node is
	/// to begin from, the chain begins from it.
	pub fn staged(&mut self, coming: Option<Coming>, written: u64) {
		self.staged = Some((coming, written));
	}

	/// Takes the part `index` of the roots, or of the piece, that the
	/// asking `whole.0` is for, whose bytes are said to have the hash
	/// `whole.1` and to be `whole.2` in all. When all of it has come:
	/// the roots are held to what the block's header states, and a
	/// piece to its root. What holds is to be kept, and asked for of no
	/// other; what does not is asked for again, of another if there is
	/// one, and the peer that sent it is struck.
	#[allow(clippy::too_many_arguments)]
	fn state_part(
		&mut self,
		chain: &Chain,
		peers: &[(SocketAddr, Cookie)],
		from: SocketAddr,
		whole: (u64, Check, u32, u16),
		index: u16,
		bytes: Vec<u8>,
		now: u64,
		outcome: &mut Outcome,
	) {
		let (key, check, length, round) = whole;
		let Some(pull) = self.states.out.get_mut(&key) else {
			return;
		};
		let id = pull.id;
		let Some(piece) = self.pieces.get(&id).copied() else {
			return;
		};
		let most = match piece {
			ROOTS => MOST_LENGTH,
			piece if piece & NAMED != 0 => NAMED_MOST,
			_ => PIECE_MOST,
		};
		// What all the askings for the state hold, together, is held to so
		// much ([`PIECES_HELD`]), whichever asking it is of, and whether it
		// was asked for or not: those that ran out of time let go of what
		// they hold first, and where there is room for no more, the part
		// is not taken.
		// (The roots, which come before any piece, may be as long as roots
		// may be: of the one asking that holds anything, and no other.)
		let len = bytes.len();
		let fits = |states: &Pulls| {
			let own = states.out.get(&key).map_or(0, |pull| pull.held);
			let others = states.bytes - own;
			let alone = piece == ROOTS && others == 0 && own + len <= MOST_LENGTH as usize;
			states.bytes + len <= PIECES_HELD || alone
		};
		if !fits(&self.states) {
			let late = |(other, pull): (&u64, &Pull)| {
				(*other != key && pull.late && pull.held > 0).then_some(*other)
			};
			let late: Vec<u64> = self.states.out.iter().filter_map(late).collect();
			for other in late {
				if fits(&self.states) {
					break;
				}
				self.release_state(other);
			}
			if !fits(&self.states) {
				return;
			}
		}
		let Some(pull) = self.states.out.get_mut(&key) else {
			return;
		};
		let had = |pull: &Pull| {
			let part = pull.fetch.parts.get(usize::from(index));
			part.is_some_and(Option::is_some)
		};
		let before = had(pull);
		let first = Link::first(self.window_first);
		let link = self.links.entry(from).or_insert(first);
		let came = pull
			.fetch
			.place_of(link, round, (check, length), index, bytes, now, most);
		if !before && had(pull) {
			pull.held += len;
			self.states.bytes += len;
		}
		if matches!(came, Came::Round | Came::All) {
			self.flow
				.over(pull.fetch.came, pull.fetch.came, pull.fetch.full);
		}
		match came {
			Came::Nothing => return outcome.strikes.push(from),
			Came::More => return,
			// More is coming: the next asking has as long again.
			Came::Round => {
				let quick = self.quick_to.as_ref();
				let wait = quick.map_or(ASK_AGAIN, |quick| {
					quick.crew.wait(&from, self.links.get(&from))
				});
				if let Some(pull) = self.states.out.get_mut(&key) {
					pull.due = now + wait;
				}
				return self.ask_state(peers, key, now, outcome);
			}
			Came::All => {}
		}
		let pull = self.states.remove(key).expect("a fetch that was found");
		let count = pull.fetch.parts.len();
		let length: usize = pull.fetch.parts.iter().flatten().map(Vec::len).sum();
		outcome.whole = Some(Whole {
			kind: "STATE",
			bytes: length,
			parts: count,
		});
		let Some(quick) = self.quick_to.as_mut() else {
			return;
		};
		if piece == ROOTS {
			// Held to what the block's header states, and to all that
			// whoever keeps them holds them to: here, where they are soon
			// read and made; else with the chain let go, and given back
			// ([`Sync::rooted`]), being asked of no other meanwhile. (Not
			// even put together here, where they are long.)
			let target = quick.target;
			let height = chain.header(&target).map_or(0, |header| header.height);
			let rooting = Rooting {
				from,
				id,
				target,
				height,
				check,
				parts: pull.fetch.parts,
			};
			// (How many parts of the names they have is known of their
			// length and of the first of them, which says how many pieces
			// of the outputs they have the roots of: no more is read.)
			let first = rooting.parts.first().and_then(Option::as_ref);
			let next = first
				.and_then(|first| first.get(..8))
				.map(|next| u64::from_le_bytes(next.try_into().expect("eight bytes")));
			let pieces = next.map_or(0, |next| next.div_ceil(1 << PIECE)) as usize;
			let named = length.saturating_sub(8 + 32 * pieces) / PART;
			if length > ROOTS_BYTES || named > ROOTS_PARTS {
				self.rooting = Some(id);
				outcome.rooting = Some(rooting);
				return;
			}
			let bytes = joined(rooting.parts);
			let state = (check_of(&bytes) == check)
				.then(|| roots_from(&bytes))
				.flatten();
			if state.as_ref().is_some_and(|state| !roots_cheap(state)) {
				self.rooting = Some(id);
				let parts = vec![Some(bytes)];
				outcome.rooting = Some(Rooting { parts, ..rooting });
				return;
			}
			drop(bytes);
			let state = state.and_then(|state| made_roots(target, height, state));
			return self.roots_came(chain, (from, id, target), state, now, outcome);
		}
		let bytes = joined(pull.fetch.parts);
		let held = check_of(&bytes) == check;
		let Some((next, roots, parts)) = &quick.state else {
			return;
		};
		// A piece of the outputs, held to its root; or of the names,
		// held to the hash of its part of their tree.
		let made = match piece & NAMED {
			0 => {
				let records = held
					.then_some(&bytes)
					.and_then(|bytes| piece_from(piece, bytes));
				let root = roots.get(piece as usize);
				let fits = |records: &Vec<(u64, Record)>| {
					root.is_some_and(|root| check_piece(root, *next, piece, records))
				};
				let made = records.filter(fits);
				made.map(|records| (piece as usize, Keep::Piece(piece, records)))
			}
			_ => {
				let at = (piece & !NAMED) as usize;
				let made = parts.get(at).filter(|_| held).and_then(|(part, hash)| {
					let named = named_from(*part, &bytes)?;
					check_names(*part, hash, &named).then_some(named)
				});
				made.map(|named| (roots.len() + at, Keep::Names(at as u32, named)))
			}
		};
		let Some((at, keep)) = made else {
			outcome.strikes.push(from);
			return self.state_failed(&id, from, now);
		};
		// Whichever asking for it came first is taken: the others are
		// let go.
		if quick.done.get(at) == Some(&false) {
			quick.done[at] = true;
			quick.left -= 1;
			outcome.keep.push(keep);
			self.emitted += 1;
		}
		quick.crew.served(&from);
		quick.per_piece = ((3 * quick.per_piece + count as u32) / 4).max(1);
		self.states.remove_all(&id);
		self.pieces.remove(&id);
		self.asking.remove(&piece);
	}

	/// The roots of the state of the block `target` that came of `from`,
	/// known by `id`, made: what they state, if they are roots. They are
	/// held to what the block's header states: and if they hold, are what
	/// is wanted from now; if not, the peer is struck, and they are asked
	/// of another. (Not where the node has left that block meanwhile.)
	fn roots_came(
		&mut self,
		chain: &Chain,
		(from, id, target): (SocketAddr, Digest, Digest),
		state: Option<(Target, Vec<Digest>, Parts)>,
		now: u64,
		outcome: &mut Outcome,
	) {
		if self.rooting == Some(id) {
			self.rooting = None;
		}
		let Some(quick) = self
			.quick_to
			.as_mut()
			.filter(|quick| quick.target == target)
		else {
			return;
		};
		let stated = |(made, ..): &(Target, Vec<Digest>, Parts)| {
			chain.states(&made.id, made.next, &made.outputs, &made.names)
		};
		let Some(state) = state.filter(stated) else {
			outcome.strikes.push(from);
			return self.state_failed(&id, from, now);
		};
		let (made, roots, parts) = state;
		let next = made.next;
		// That is what is wanted from now: what was kept of any that
		// came before is let go, or kept where it is of this.
		quick.done = roots.iter().map(|root| *root == empties()[PIECE]).collect();
		quick.done.resize(roots.len() + parts.len(), false);
		// What came of a state that was left for this, and is the
		// same of it, is had: whoever keeps it keeps it so.
		if let Some((had, named, done)) = self.carried.take() {
			for (at, root) in roots.iter().enumerate() {
				quick.done[at] |= had.get(at) == Some(root) && done[at];
			}
			// (Each part found by itself, and not by going through all of
			// those of the state that was left: there may be tens of
			// thousands of each.)
			let was: HashMap<&(Part, Digest), usize> = named
				.iter()
				.enumerate()
				.map(|(at, part)| (part, at))
				.collect();
			for (at, part) in parts.iter().enumerate() {
				let came = was.get(part).is_some_and(|was| done[had.len() + was]);
				quick.done[roots.len() + at] |= came;
			}
		}
		quick.left = quick.done.iter().filter(|done| !**done).count();
		(quick.fresh, quick.again) = (0, BTreeSet::new());
		// (One copy for what is kept, and these for what is asked for: the
		// roots of a large state are tens of megabytes.)
		quick.state = Some((next, roots.clone(), parts.clone()));
		quick.crew.served(&from);
		outcome.keep.push(Keep::Want(made, roots, parts));
		self.emitted += 1;
		self.states.remove_all(&id);
		self.pieces.remove(&id);
	}

	/// The roots that were made with the chain let go ([`Rooting::made`]):
	/// taken as they would have been as they came ([`Sync::roots_came`]).
	pub fn rooted(&mut self, chain: &Chain, rooted: Rooted, now: u64) -> Outcome {
		let mut outcome = Outcome::default();
		let Rooted {
			from,
			id,
			target,
			state,
		} = rooted;
		self.roots_came(chain, (from, id, target), state, now, &mut outcome);
		outcome
	}

	/// The roots, or the piece, known by `id` came of `from` and were
	/// not what they are to be. The peer is let go, though it is the
	/// only one, and what it was asked for is asked of others: or of
	/// one that comes, if none is left.
	fn state_failed(&mut self, id: &Digest, from: SocketAddr, now: u64) {
		let Some(quick) = self.quick_to.as_mut() else {
			return;
		};
		quick.crew.bad(&from, true, now);
		for key in self.states.of_peer(&from) {
			self.release_state(key);
		}
		self.unheld(id);
	}

	/// Leaves the block that the node is to begin from for another,
	/// which is looked for anew: what came of its state is kept, as far
	/// as the other's is the same ([`Sync::carried`]), unless all of it
	/// came, when it is made again of what the peers send.
	fn retarget(&mut self) {
		let Some(quick) = self.quick_to.take() else {
			return;
		};
		if let Some((_, roots, parts)) = quick.state.filter(|_| quick.left > 0) {
			self.carried = Some((roots, parts, quick.done));
		}
		self.unasked();
	}

	/// A state is being taken whose block is as far under what the
	/// peers tell of as the sync point is, again: the node goes on to
	/// take it as of a block that far under the best header now, which
	/// the peers can still go back to, keeping what came that is the
	/// same ([`Sync::retarget`]). (Looked at each second, and when a
	/// peer tells of its chain: the best is long to find.)
	fn aged(&mut self, chain: &Chain, now: u64) {
		let Some(target) = self.quick_to.as_ref().map(|quick| quick.target) else {
			return;
		};
		let Some(height) = chain.header(&target).map(|header| header.height) else {
			return;
		};
		let told = self.tips.values().max().copied().unwrap_or(0);
		if self.point == 0 || told < height.saturating_add(2 * self.point) {
			return;
		}
		let Some((best, best_height)) = chain.heaviest(&self.spurned(now)) else {
			return;
		};
		let at = best_height.saturating_sub(self.point);
		let newer = chain.ancestor(&best, at).filter(|newer| *newer != target);
		if at >= height + self.point && newer.is_some() {
			self.retarget();
		}
	}

	/// Begins the chain from the block that the node is to begin
	/// from, if that block has come, and all the outputs after it,
	/// and the state that they are has been made of them: over that.
	/// If they are not the chain's, by the block's proof, the block has
	/// failed, and the node looks for another to begin from.
	fn begin(&mut self, chain: &mut Chain, now: u64, outcome: &mut Outcome) {
		self.lead(chain, now, outcome);
		let Some(quick) = &self.quick_to else {
			return;
		};
		let (Some((next, ..)), Some((Some(staged), written))) = (&quick.state, &self.staged) else {
			return;
		};
		// The block that is begun from is had, and its proof checked
		// if that is whoever has the chain's to do first.
		let had = chain.has(&quick.target) && !chain.awaits(&quick.target);
		if quick.left > 0 || *written < self.emitted || !had || staged.0 != quick.target {
			return;
		}
		let outputs = Outputs::over(*next, Arc::clone(&staged.1));
		let names = Names::over(Arc::clone(&staged.2));
		let quick = self.quick_to.take().expect("one that is ready");
		self.unasked();
		self.staged = None;
		match chain.begin_over(&quick.target, (outputs, names)) {
			Ok(()) => {
				outcome.moved = true;
				self.quick_tries = 0;
				// Who told of each header up to it is wanted no longer:
				// the blocks before it are not asked for. (As many as
				// the headers that the node took to come here.)
				let base = chain.base();
				let after =
					|id: &Digest| chain.header(id).is_some_and(|header| header.height > base);
				self.source.retain(|id, _| after(id));
				self.source.shrink_to_fit();
			}
			// A block whose proof is none has failed, as any block
			// does.
			Err(Invalid::Proof) => {
				if let Some(peer) = self.bodied.remove(&quick.target) {
					outcome.strikes.push(peer);
					self.wronged(&quick.target, peer, now);
				}
				self.fail(chain, &quick.target, now);
				self.quick_failed(now);
			}
			Err(_) => self.quick_failed(now),
		}
	}

	/// Has a node that has applied nothing, and is taking the headers
	/// of a long chain to begin from a block of it, settle those far
	/// under the last of them: they are kept by their heights, and are
	/// then in mind no longer ([`Chain::sinks`]). So it has not every
	/// header of the chain in mind at once. Looked at no more often
	/// than each [`SEEK_EVERY`].
	///
	/// One that is not to begin from a block, but to apply every block
	/// from the first, goes by the header of each: it takes those that
	/// were settled into mind again ([`Chain::raise`]).
	fn lead(&mut self, chain: &mut Chain, now: u64, outcome: &mut Outcome) {
		if !chain.fresh() || now.saturating_sub(self.led) < SEEK_EVERY {
			return;
		}
		self.led = now;
		// (One that begins from blocks and has given that up for a
		// while has no use for the first blocks either: no peer need
		// have them. It tries again after.)
		let proven = self.point > 0 && chain.proofs().is_some();
		if !proven || self.behind == 0 {
			chain.raise();
			return;
		}
		let (settled, unsettled) = chain.sinks();
		if !settled.is_empty() || unsettled != (0, 0) {
			outcome.keep.push(Keep::Settled(settled, unsettled));
		}
		// Who told of each header that is in mind no longer is wanted
		// no longer either.
		if self.source.len() > SOURCES {
			self.source.retain(|id, _| chain.header(id).is_some());
		}
	}

	/// Notes at the time `now` that beginning from a block has come to
	/// nothing: the node looks for a block to begin from again, and
	/// asks another peer. After enough of that, it begins from no
	/// proof for a while: one that has applied nothing then applies
	/// every block.
	fn quick_failed(&mut self, now: u64) {
		self.quick_to = None;
		self.carried = None;
		self.unstage = true;
		self.unasked();
		self.quick_tries += 1;
		if self.quick_tries >= QUICK_TRIES {
			(self.quick_tries, self.quick_off) = (0, now + self.spurn_for());
		}
	}

	/// Asks for the blocks that are wanted and are not being asked for,
	/// as far as there is room ([`Sync::pull_blocks`]).
	fn pursue(
		&mut self,
		chain: &Chain,
		peers: &[(SocketAddr, Cookie)],
		now: u64,
		outcome: &mut Outcome,
	) {
		// A node that is beginning from a proof asks for no other block
		// of the chain that it is to begin from: but of the others as
		// ever, so that a chain far ahead whose block, or whose outputs,
		// never come keeps it from none that it can have.
		let begun = match self.pursue_quick(chain, peers, now, outcome) {
			Quickly::No => None,
			Quickly::Wait => return,
			Quickly::To(target) => Some(target),
		};
		if peers.is_empty() {
			return;
		}
		// What is wanted is looked for only when there is room for more,
		// or it is a while since it was: it is long to find, where many
		// headers are known.
		let most = self.most_fetches();
		let (chains, since) = self.sought;
		let room = self.fetches.len() < most * chains.max(1);
		// (And a node that is to begin from a proof looks no more often
		// than so, room or none: the headers ahead of it are many, and
		// the blocks of the chain that it is to begin from are not
		// asked for. But at once when a header has come that was not
		// known, unless it waits for the headers still: they come all
		// the time then.)
		let anew = since == 0 && self.quick_to.is_some();
		let of_late = now.saturating_sub(self.sought_at) < SEEK_EVERY;
		let held = begun.is_some() && of_late && !anew;
		if held || (!room && now.saturating_sub(since) < SEEK_EVERY) {
			self.pull_blocks(chain, peers, &[], false, now, outcome);
			return;
		}
		// Of every chain of more work than the node's own, and not of
		// the one of the most work alone: whose blocks may never come,
		// while those of another do. Those that nothing is against
		// first, so that the chains whose blocks do not come are not
		// all that are asked for.
		let mut ways = chain.ways(most, &self.spurned(now));
		ways.sort_by_key(|way| self.against(&way[0]));
		// Not of the chain that is being begun from; nor of one that
		// left the node's own under what it can be taken back to,
		// which is not gone over to by its blocks.
		let height = |id: &Digest| chain.header(id).map(|header| header.height);
		let of = |id: &Digest, other: &Digest| {
			height(id).is_some_and(|at| chain.ancestor(other, at) == Some(*id))
		};
		let apart = |way: &Vec<Digest>| {
			let first = &way[0];
			let begun = begun.is_some_and(|target| of(first, &target) || of(&target, first));
			!begun
				&& chain
					.parted(first)
					.is_some_and(|parted| parted >= chain.base())
		};
		let ways: Vec<Vec<Digest>> = ways.into_iter().filter(apart).take(CHAINS).collect();
		(self.sought, self.sought_at) = ((ways.len(), now), now);
		self.heads.clear();
		self.heads.extend(ways.iter().map(|way| way[0]));
		if ways.is_empty() {
			self.pull_blocks(chain, peers, &[], false, now, outcome);
		}
		for way in ways {
			let last = way.len() < most;
			self.pull_blocks(chain, peers, &way, last, now, outcome);
		}
	}

	/// How many times the block `id` was sent and did not hold, or
	/// was asked of a peer that did not send it.
	fn against(&self, id: &Digest) -> u32 {
		let count = |counted: &HashMap<Digest, u32>| counted.get(id).copied().unwrap_or(0);
		count(&self.failed) + count(&self.unanswered)
	}

	/// Asks for the blocks `wanted`, of one chain, that are not being
	/// asked for, as far as there is room: each of a peer of the crew of
	/// blocks that has it, as its header or the chain that it told of
	/// says, with no more of that chain's of one peer than its share of
	/// [`Sync::most_fetches`]. Of the one
	/// that told of it, first, and else of the one that is asked for the
	/// fewest. Those of which every asking ran out of time are asked of
	/// another as well. And when these are the `last` that are wanted,
	/// all of them being asked for, a peer that is asked for nothing asks
	/// for one that one other is asked for: whichever comes first is
	/// taken.
	fn pull_blocks(
		&mut self,
		chain: &Chain,
		peers: &[(SocketAddr, Cookie)],
		wanted: &[Digest],
		last: bool,
		now: u64,
		outcome: &mut Outcome,
	) {
		// (Of the crew, each peer that has one of the blocks that are
		// wanted, as far as is known, and no other: one that has none is
		// never asked for any, and so would never be found to be slow,
		// and would keep its place from one that has them. Whatever is
		// asked for, of whichever chain: the crew is one for all of them.)
		let most = self.crew_most();
		let (lowest, ours) = self.lowest_heads(chain);
		let (tips, tops) = (&self.tips, &self.tops);
		let can = |peer: &SocketAddr| {
			let Some(tip) = tips.get(peer) else {
				return false;
			};
			let least = match Self::of_ours(chain, tops, peer) {
				true => ours,
				false => lowest,
			};
			least.is_some_and(|least| *tip >= least)
		};
		self.crew.top_up(peers, most, can, now);
		let members = self.crew.peers();
		if members.is_empty() {
			return;
		}
		let room = self.most_fetches().div_ceil(members.len());
		// (No more of one chain are wanted at once than may be asked
		// for: and no more are asked for, of them all, than of so many
		// chains.)
		for id in wanted {
			if self.fetches.len() >= self.most_fetches() * CHAINS {
				break;
			}
			if self.fetches.has(id) {
				continue;
			}
			if let Some(peer) = self.block_peer(chain, id, &members, (wanted, room), false) {
				self.pull_block(peers, id, peer, now, outcome);
			}
		}
		// (Of another, as each asking runs out of time, one at a time:
		// those that ran out of time count for nothing here, as what they
		// bring may never be whole. Of each of the crew once at the most.)
		for id in self.fetches.stalled() {
			let of = std::slice::from_ref(&id);
			if let Some(peer) = self.block_peer(chain, &id, &members, (of, room), false) {
				self.pull_block(peers, &id, peer, now, outcome);
			}
		}
		let all = wanted.iter().all(|id| self.fetches.has(id));
		if !last || !all || members.len() < 2 {
			return;
		}
		for id in wanted {
			let fetches = &self.fetches;
			if fetches.live(id) != 1 || fetches.copies(id).count() >= 2 {
				continue;
			}
			if let Some(peer) = self.block_peer(chain, id, &members, (wanted, room), true) {
				self.pull_block(peers, id, peer, now, outcome);
			}
		}
	}

	/// The height of the lowest of the blocks that are wanted first of
	/// each chain ([`Sync::heads`]), and of the block that the node is
	/// to begin from, if it has it not: and of the lowest of those that
	/// are of the chain that is kept to.
	fn lowest_heads(&self, chain: &Chain) -> (Option<u32>, Option<u32>) {
		let target = self.quick_to.as_ref().map(|quick| quick.target);
		let target = target.filter(|target| !chain.has(target));
		let (mut lowest, mut ours) = (None::<u32>, None::<u32>);
		for id in self.heads.iter().chain(target.iter()) {
			let Some(height) = chain.header(id).map(|header| header.height) else {
				continue;
			};
			lowest = Some(lowest.map_or(height, |lowest| lowest.min(height)));
			if chain.kept(id) {
				ours = Some(ours.map_or(height, |ours| ours.min(height)));
			}
		}
		(lowest, ours)
	}

	/// Whether the last header that `peer` told of is of the chain that
	/// is kept to: so that it has no block of any other, however high
	/// that is.
	fn of_ours(chain: &Chain, tops: &HashMap<SocketAddr, Digest>, peer: &SocketAddr) -> bool {
		tops.get(peer).is_some_and(|top| chain.kept(top))
	}

	/// Whether `peer` has the block `id`, of the height `height`, by
	/// the chain that it last told of: as high, and of the chain that
	/// is kept to if that is, or of another if not. Nothing, if it has
	/// told of no chain.
	fn holds(&self, chain: &Chain, peer: &SocketAddr, id: &Digest, height: u32) -> Option<bool> {
		let tip = self.tips.get(peer)?;
		let ours = Self::of_ours(chain, &self.tops, peer);
		Some(*tip >= height && (!ours || chain.kept(id)))
	}

	/// Which of `members` the block `id` is to be asked of, if any: one
	/// that it is not asked of, with fewer of `way`, the blocks of its
	/// chain that are wanted, asked of it than `room`, or with nothing
	/// asked of it if `idle`: so that what a peer is asked for of a
	/// chain that it does not send leaves room to ask it for another's.
	/// And that has it, by the chain that it told
	/// of, the one that told of its header first. Or, where none is
	/// known to have it, any that has not told of a chain: none that has
	/// told of one that is not as high, which is waited for rather.
	fn block_peer(
		&self,
		chain: &Chain,
		id: &Digest,
		members: &[SocketAddr],
		(way, room): (&[Digest], usize),
		idle: bool,
	) -> Option<SocketAddr> {
		let height = chain.header(id).map(|header| header.height);
		let source = self.source.get(id);
		let fetches = &self.fetches;
		let asked = |peer: &SocketAddr| way.iter().filter(|of| fetches.held(of, peer)).count();
		// (And no more of one peer, of all that it is asked for, than
		// what is asked of it at once is enough for: on a way that bears
		// little, few blocks at once, each of which then comes.)
		// (Of those that have not run out of time: what a peer does not
		// send takes nothing of the way to it.)
		let things = |peer: &SocketAddr| Flow::things(self.of_peer(peer));
		let coming = |peer: &SocketAddr| {
			let of = |pull: &&Pull| pull.fetch.peer == *peer && !pull.late;
			fetches.out.values().filter(of).count()
		};
		let free = |peer: &&SocketAddr| match idle {
			true => fetches.load(peer) == 0 && self.may_ask(peer),
			false => asked(peer) < room && coming(peer) < things(peer) && self.may_ask(peer),
		};
		// Not one that sent what was not this block, while another
		// that tells of it can be asked: though that one is asked for
		// all that it may be, for now.
		let wrong = self.wrong.get(id).filter(|_| self.askable(chain, id));
		let barred = |peer: &&SocketAddr| wrong.is_some_and(|wrong| wrong.contains(peer));
		let open: Vec<&SocketAddr> = (members.iter())
			.filter(free)
			.filter(|peer| !fetches.held(id, peer) && !barred(peer))
			.collect();
		// Each by the chain that it told of; or, of one that has told
		// of none, if it told of the block's header. (One that told of
		// the header may have told of a chain since that is not as high:
		// as it has headers that it has not the blocks of. Nor has one
		// that told of a header of the chain that is kept to, however
		// high, a block of another.)
		let holds =
			|peer: &SocketAddr| height.and_then(|height| self.holds(chain, peer, id, height));
		let has = |peer: &SocketAddr| holds(peer).unwrap_or(Some(peer) == source);
		// (Of the one that told of it, the first time that it is asked
		// for: unless that one has been running out of time.)
		let first = fetches.copies(id).count() == 0;
		let tells = |peer: &&&SocketAddr| Some(**peer) == source && has(peer);
		let told = open
			.iter()
			.find(tells)
			.filter(|peer| first && self.crew.lates(peer) == 0);
		if let Some(told) = told {
			return Some(**told);
		}
		// Of those, the one that is asked for the fewest: and then the
		// one that has run out of time the least, and that answers the
		// soonest, so that those that are slow to send are asked when
		// the others are busy, and not because they come first. (One
		// that nothing has come of yet is after those: it is asked
		// when they are busy, and so known, and one that sends nothing
		// is not asked before those that send.)
		//
		// But the block that the chain is to take next, which all that
		// come after it wait on, is asked of the one that answers the
		// soonest, though it is asked for more than the others: so that
		// those that are slow are asked for what is further on, and do
		// not hold back what has come of the rest.
		let next = way.first() == Some(id);
		let rank = |peer: &&&SocketAddr| {
			let trip = self.links.get(**peer).and_then(|link| link.trip);
			let (load, lates) = (fetches.load(peer), self.crew.lates(peer));
			let trip = trip.unwrap_or(u64::MAX);
			match next {
				true => (0, lates, trip, load),
				false => (load, lates, trip, 0),
			}
		};
		let having = open.iter().filter(|peer| has(peer));
		let least = having.min_by_key(rank).copied();
		let unknown = open.iter().filter(|peer| !self.tips.contains_key(**peer));
		let any = || unknown.min_by_key(rank).copied();
		least.or_else(|| any().filter(|_| !idle)).copied()
	}

	/// Asks `peer` for the block `id`.
	fn pull_block(
		&mut self,
		peers: &[(SocketAddr, Cookie)],
		id: &Digest,
		peer: SocketAddr,
		now: u64,
		outcome: &mut Outcome,
	) {
		let due = now + self.crew.wait(&peer, self.links.get(&peer)) + self.queue_of(&peer);
		let tag = self.tag();
		let key = self.fetches.add(*id, Fetch::new(peer, tag, now), due);
		self.ask_parts(peers, key, now, outcome);
	}

	/// What `chain` has forgotten is to be kept no longer: and has
	/// failed.
	///
	/// A block that the chain forgot did not hold of itself: those before
	/// it held. Whoever sent one whose proof did not hold is struck for it
	/// already ([`Sync::verified`]). Whoever sent one whose proof holds,
	/// but that did not hold once it was applied, is not struck for it,
	/// nor passed over for other blocks: such a block is passed on before
	/// it is applied ([`Chain::held`]), and an honest peer may have sent
	/// one that it had not yet found not to hold. It is asked for that
	/// block no more while another can be.
	fn forget(&mut self, chain: &mut Chain, now: u64, outcome: &mut Outcome) {
		for id in chain.forgotten() {
			if let Some(peer) = self.bodied.remove(&id) {
				self.wrong_of(&id, peer);
			}
			// (Nor is it given any more.)
			if self.served.as_ref().is_some_and(|served| served.0 == id) {
				self.served = None;
			}
			self.fail(chain, &id, now);
			outcome.keep.push(Keep::Forget(id));
		}
		// Those that the chain has gone by, or has not, are waited on no
		// longer.
		let applied = |id: &Digest| {
			let height = chain.header(id).map(|header| header.height);
			height.is_some_and(|height| chain.at(height) == Some(*id))
		};
		self.bodied.retain(|id, _| chain.has(id) && !applied(id));
	}

	/// Takes `message`, which came from `from` at the time `now`, in
	/// milliseconds, and is to be heard. `peers` are those that can be
	/// sent to, each with the echo of what is sent to it
	/// ([`crate::peers::Peers::reachable`]).
	pub fn handle(
		&mut self,
		chain: &mut Chain,
		pool: &mut Pool,
		peers: &[(SocketAddr, Cookie)],
		from: SocketAddr,
		message: Message,
		now: u64,
	) -> Outcome {
		// (The chain first goes on along a way that it stopped short on,
		// if what keeps the state has caught up.)
		let resumed = chain.go_on();
		let mut outcome = self.handled(chain, pool, peers, from, message, now);
		outcome.moved |= resumed;
		self.kept(chain, &mut outcome);
		outcome
	}

	/// Has `outcome` say what is to be kept besides what it says: what
	/// became of the state, if the chain went from one block to
	/// another, after the blocks themselves. And that what was kept of
	/// outputs that were coming is to be kept no longer, if they come
	/// no more.
	fn kept(&mut self, chain: &mut Chain, outcome: &mut Outcome) {
		let changes = chain.changes().into_iter().map(Keep::State);
		outcome.keep.extend(changes);
		if std::mem::take(&mut self.unstage) {
			outcome.keep.push(Keep::Unstage);
			self.emitted += 1;
		}
	}

	/// Whether outputs are coming that the node is to begin from: so
	/// that whoever keeps them is to tell of what it has kept
	/// ([`Sync::staged`]).
	pub fn stages(&self) -> bool {
		self.quick_to.is_some()
	}

	/// What is to be done about `message`, but for the keeping of the
	/// state.
	fn handled(
		&mut self,
		chain: &mut Chain,
		pool: &mut Pool,
		peers: &[(SocketAddr, Cookie)],
		from: SocketAddr,
		message: Message,
		now: u64,
	) -> Outcome {
		let mut outcome = Outcome::default();
		self.heard_at = self.heard_at.max(now);
		// (The rate that parts come at is learnt of what answers an asking
		// of all the peers' budget: not of a part that answers nothing, as
		// any peer may send, while nothing is asked for.)
		if matches!(message, Message::Headers { .. }) {
			self.flow.came(now);
		}
		// Headers held back while another thread did their work, which
		// it has done, are taken now.
		if std::mem::take(&mut self.released) {
			self.climb_take(chain, peers, now, &mut outcome);
			for peer in self.apart() {
				self.alone(&peer, |sync| {
					sync.climb_take(chain, peers, now, &mut outcome)
				});
			}
		}
		match message {
			// One whose work another thread is doing, that thread takes.
			Message::Tip { header, .. } if self.working.contains(&header.id()) => {
				self.tip(from, header.height);
			}
			Message::Tip { header, .. } => {
				// A header that goes on from none that is known, and is
				// higher than this node's chain: the headers between
				// are asked for.
				let taken = self.take(chain, &header, (from, true), now, &mut outcome);
				self.weigh_again(from, peers, now, &mut outcome);
				self.tell_back(chain, &header, from, peers, now, &mut outcome);
				// (Nor is one that could be no header: as one that claims
				// to be higher than a chain can be by its time. Whoever
				// tells of it is not asked for its chain, and its height
				// is not what the node takes itself to be behind.)
				let unknown = taken == Err(Invalid::Orphan);
				let none = unknown && !chain.plausible(&header, now / 1000);
				// (But one that is only from later than a header may be
				// yet is no lie: a clock that is behind takes an honest
				// header for one, and its teller is not struck for it.)
				let early = header.time > (now / 1000).saturating_add(crate::chain::AHEAD);
				if taken.as_ref().is_err_and(condemns_header) || (none && !early) {
					outcome.strikes.push(from);
				}
				// Of the peers that told of so high a chain, as many as
				// are ahead are asked: and one that tells of it while
				// they are, is asked with them. A state being taken may
				// be as of a block too old by now.
				if !none {
					self.tip(from, header.height);
					if let Ok(id) = &taken {
						self.tops.insert(from, *id);
					}
				}
				self.aged(chain, now);
				let ahead = header.height > chain.height();
				// (Not the chain of a peer that was weighed of late, and is
				// not weighed again yet: it is not asked for only to be
				// passed over.)
				let weighed = self.weighed.get(&from);
				let weighed = weighed.is_some_and(|at| now.saturating_sub(*at) < WEIGH_EVERY);
				let weighed = weighed && self.weighs.contains_key(&from);
				if unknown && ahead && !none && !weighed {
					let height = chain.height() + 1;
					// One that is no higher than the headers that are
					// known, and is not of them, is of another chain than
					// theirs: which that peer alone is asked for, beside
					// what the others are asked, as those that told of the
					// higher have none of it. So a chain of less work is
					// known of too, and its blocks asked for, though the
					// headers or the blocks of the greater never come.
					let top = chain.heaviest(&HashSet::new()).map(|(_, top)| top);
					let apart = top.is_some_and(|top| header.height <= top);
					if apart && !self.apart.contains_key(&from) {
						if let Some(climb) = self.climb.as_mut() {
							climb.forget(&from);
						}
						let own = Climb {
							only: Some(from),
							..Climb::new(height)
						};
						self.apart.insert(from, own);
					}
					// (The others from after the best header that is
					// known, which may be far above the node's own chain,
					// as of a node that was taking the headers when it
					// was last stopped: those are not asked for again.
					// If the peers' chain is another, it is found by
					// going back from there.)
					if !apart {
						let from = top.unwrap_or(chain.height()) + 1;
						self.climb.get_or_insert_with(|| Climb::new(from));
					}
					self.climb_on(peers, now, &mut outcome);
					self.alone(&from, |sync| sync.climb_on(peers, now, &mut outcome));
				}
			}
			Message::GetHeaders {
				from: first, count, ..
			} => {
				let Some(echo) = echo(peers, &from) else {
					return outcome;
				};
				let until = first.saturating_add(u32::from(count));
				// (All that are asked for, read together: those far
				// down a long chain are in the store.)
				let all = chain.headers_from(first, (until - first) as usize);
				let mut runs = all.chunks(MAX_HEADERS);
				let mut height = first;
				loop {
					let headers: Vec<Header> = runs.next().unwrap_or_default().to_vec();
					// One with none says that there are none from
					// there: which is said once, of the first.
					let (some, full) = (!headers.is_empty(), headers.len() == MAX_HEADERS);
					if some || height == first {
						let message = Message::Headers {
							echo,
							from: height,
							headers,
						};
						outcome.send.push((from, message));
					}
					height = height.saturating_add(MAX_HEADERS as u32);
					if !full || height >= until {
						break;
					}
				}
			}
			Message::Headers {
				from: first,
				headers,
				..
			} => self.headers(chain, peers, from, first, &headers, now, &mut outcome),
			Message::GetParts { id, tag, runs, .. } => {
				let Some(echo) = echo(peers, &from) else {
					return outcome;
				};
				if self.served.as_ref().is_none_or(|served| served.0 != id) {
					// A block, though its proof is not checked yet
					// ([`Chain::held`]): or a transaction of the pool, as
					// the body of a block that has it alone.
					// (Not what is withheld: [`Sync::withheld`].)
					let loose = || {
						let withheld = self.withheld.contains(&id);
						(pool.get(&id).filter(|_| !withheld))
							.map(|transaction| body::encode(std::slice::from_ref(transaction)))
					};
					let Some(bytes) = chain.block(&id).or_else(loose) else {
						return outcome;
					};
					self.served = Some((id, check_of(&bytes), bytes));
				}
				let (_, check, bytes) = self.served.as_ref().expect("what was just made");
				parts_of(&mut outcome, (from, echo), (tag, *check), bytes, &runs);
			}
			// The state as of a block is given by whoever has the state,
			// with the chain let go ([`state_bytes`]): not here.
			Message::GetState { .. } => {}
			Message::Part {
				tag,
				check,
				length,
				index,
				bytes,
				..
			} => {
				// Which of the things that are being asked of that
				// peer it is a part of, by the tag that the asking
				// gave: a piece of the outputs, a transaction, or a
				// block.
				let of = |fetches: &HashMap<Digest, Fetch>| {
					let tagged =
						|(_, fetch): &(&Digest, &Fetch)| fetch.peer == from && fetch.is_tagged(tag);
					fetches.iter().find(tagged).map(|(id, _)| *id)
				};
				let state = self.states.key(&from, tag);
				let (loose, block) = (of(&self.loose), self.fetches.key(&from, tag));
				let object = of(&self.objects);
				if let Some(hash) = object {
					let whole = (hash, check, length, tag as u16);
					self.object_part(peers, from, whole, index, bytes, now, &mut outcome);
				} else if let Some(key) = state {
					self.flow.came(now);
					let whole = (key, check, length, tag as u16);
					self.state_part(chain, peers, from, whole, index, bytes, now, &mut outcome);
				} else if let Some(id) = loose {
					let whole = (id, check, length, tag as u16);
					self.loose_part(peers, from, whole, index, bytes, now, &mut outcome);
				} else if let Some(key) = block {
					self.flow.came(now);
					let whole = (key, check, length, tag as u16);
					self.part(chain, peers, from, whole, index, bytes, now, &mut outcome);
				}
			}
			Message::Have { ids, .. } => {
				// Those that this node has not, and has not asked
				// for, wait to be asked for.
				// (Each of whoever tells of it, and not of the first alone:
				// and of one host's telling, however many ports it tells
				// by, no more than its share.)
				// (Each looked up, and not looked for among all that wait;
				// and those that wait are gone through only where one more
				// does: a HAVE that adds nothing, as of what the node has,
				// or of a peer whose share is full, is a few steps.)
				let mut added = false;
				for id in ids {
					let known = pool.get(&id).is_some() || self.seen.contains(&id);
					if known || self.tried.contains(&(id, from)) {
						continue;
					}
					if self.waiting_in.contains(&(id, from)) {
						continue;
					}
					if self.wait_room(&from, WAITING_EACH) {
						self.wait(id, from);
						added = true;
					}
				}
				if added {
					self.pursue_loose(peers, now, &mut outcome);
				}
			}
			// The messages of the peers are not for this to take.
			_ => {}
		}
		self.begin(chain, now, &mut outcome);
		self.pursue(chain, peers, now, &mut outcome);
		outcome
	}

	/// Takes the headers `headers`, which `from` sent as those of its
	/// chain from the height `first` on: if they were asked of it, and
	/// are not taken yet. They wait for their turn, and are taken in it.
	#[allow(clippy::too_many_arguments)]
	fn headers(
		&mut self,
		chain: &mut Chain,
		peers: &[(SocketAddr, Cookie)],
		from: SocketAddr,
		first: u32,
		headers: &[Header],
		now: u64,
		outcome: &mut Outcome,
	) {
		// Of its own chain, if that is being asked of it: and else of
		// the one that all are asked.
		let own = self.alone(&from, |sync| {
			sync.headers_of(chain, peers, from, first, headers, now, outcome)
		});
		if own.is_none() {
			self.headers_of(chain, peers, from, first, headers, now, outcome);
		}
		// (And its chain that is being weighed is asked for again, if it
		// has been gone through one way.)
		self.weigh_again(from, peers, now, outcome);
	}

	/// The same, of the climb that is in the place of the one that all
	/// are asked ([`Sync::alone`]).
	#[allow(clippy::too_many_arguments)]
	fn headers_of(
		&mut self,
		chain: &mut Chain,
		peers: &[(SocketAddr, Cookie)],
		from: SocketAddr,
		first: u32,
		headers: &[Header],
		now: u64,
		outcome: &mut Outcome,
	) {
		let Some(climb) = self.climb.as_mut() else {
			return;
		};
		if headers.len() > MAX_HEADERS || first < climb.next {
			return;
		}
		let next = climb.next;
		let range = climb.ranges.range_mut(first.saturating_add(1)..).next();
		let range = range.filter(|(_, range)| range.from <= first);
		let head = range
			.as_ref()
			.map_or(next, |(_, range)| range.from.max(next));
		let ask = range.and_then(|(_, range)| range.asks.iter_mut().find(|ask| ask.peer == from));
		let Some(ask) = ask else {
			return;
		};
		// The first that comes of an asking says how long the peer
		// takes to answer.
		if !ask.heard {
			ask.heard = true;
			let first = Link::first(self.window_first);
			let link = self.links.entry(from).or_insert(first);
			link.timed(now.saturating_sub(ask.asked));
		}
		match headers.is_empty() {
			// While it comes in its order, it has not run out of time:
			// what is long in coming here, the work of each header being
			// done as it comes, is not asked for again for that. (But
			// not for headers that are not the next of it, nor for those
			// that came before, nor for none: whatever comes of it now
			// and then, an asking whose head never comes runs out of
			// time.)
			false => {
				let reach = ask.reach(head);
				ask.early.entry(first).or_insert_with(|| headers.to_vec());
				if ask.reach(head) > reach {
					ask.took(now);
				}
			}
			// None from there: the peer's chain ends before it.
			true => {
				let tip = first.saturating_sub(1).max(next.saturating_sub(1));
				let tip = self.tips.get(&from).map_or(tip, |known| tip.min(*known));
				self.tips.insert(from, tip);
				let climb = self.climb.as_mut().expect("the climb");
				for range in climb.ranges.values_mut() {
					if range.from >= first {
						range.asks.retain(|ask| ask.peer != from);
					}
				}
			}
		}
		self.climb_take(chain, peers, now, outcome);
	}

	/// Whether headers from the height `first` on are waited for of
	/// the peer `from`: asked for, and not yet come. The work of such
	/// headers is worth doing though the header before them is not
	/// known yet, which is on its way too: once, for each height that
	/// a message of them may begin at, so that a peer has no more work
	/// done than it was asked for headers.
	pub fn expects(&self, from: &SocketAddr, first: u32) -> bool {
		let Some(climb) = self.apart.get(from).or(self.climb.as_ref()) else {
			return false;
		};
		// (And not come before: the headers of a message that the peer
		// sends again, or others from the same height, are waited for
		// no longer, and their work is not done on its word.)
		let waits = |ask: &Ask| ask.peer == *from && !ask.early.contains_key(&first);
		let asked = |range: &Range| {
			let within = range.from <= first && first >= climb.next;
			within && range.asks.iter().any(waits)
		};
		let range = climb.ranges.range(first.saturating_add(1)..).next();
		range.is_some_and(|(_, range)| asked(range))
	}

	/// Takes the part `index` of the transactions of the block that the
	/// asking `whole.0` is for, whose bytes are said to have the hash
	/// `whole.1` and to be `whole.2` in all. When all of it has come and
	/// the chain has it, it is asked of no other peer.
	#[allow(clippy::too_many_arguments)]
	fn part(
		&mut self,
		chain: &mut Chain,
		peers: &[(SocketAddr, Cookie)],
		from: SocketAddr,
		whole: (u64, Check, u32, u16),
		index: u16,
		bytes: Vec<u8>,
		now: u64,
		outcome: &mut Outcome,
	) {
		let (key, check, length, round) = whole;
		let Some(pull) = self.fetches.out.get_mut(&key) else {
			return;
		};
		let id = pull.id;
		let most = body::BLOCK_MOST as u32;
		let first = Link::first(self.window_first);
		let link = self.links.entry(from).or_insert(first);
		let came = pull
			.fetch
			.place_of(link, round, (check, length), index, bytes, now, most);
		if matches!(came, Came::Round | Came::All) {
			self.flow
				.over(pull.fetch.came, pull.fetch.came, pull.fetch.full);
		}
		// All of it came: it is not one that none sends, however many
		// times it did not come before. (A part of it is not enough
		// for that: or peers that sent a part each, and no more, would
		// have the node ask for it of one after another for ever, and
		// never spurn it.)
		if came == Came::All {
			self.unanswered.remove(&id);
		}
		match came {
			// (A part that is of none of what was asked: longer than any
			// block, of another length or hash than the rest, or past
			// the last.)
			Came::Nothing => return outcome.strikes.push(from),
			Came::More => return,
			// More is coming: the next asking has as long again.
			Came::Round => {
				let wait = self.crew.wait(&from, self.links.get(&from));
				if let Some(pull) = self.fetches.out.get_mut(&key) {
					pull.due = now + wait;
				}
				return self.ask_parts(peers, key, now, outcome);
			}
			Came::All => {}
		}
		// All of it: which is to be the bytes of that hash, and the
		// transactions of the block. To put it together, hash it and
		// read it is long, of a full block: it is done by whoever has let
		// go of the chain, where that is done ([`Sync::take_wholes`]), and
		// taken then ([`Sync::whole`]).
		let pull = self.fetches.remove(key).expect("a fetch that was found");
		let whole = Gathered {
			id,
			from,
			check,
			parts: pull.fetch.parts,
			began: pull.began,
		};
		if self.beside {
			return self.wholes.push(whole);
		}
		let read = whole.read();
		self.whole_taken(chain, read, now, outcome);
	}

	/// The blocks whose parts have all come, put by: each to be read
	/// with the chain let go of ([`Gathered::read`]), and taken
	/// ([`Sync::whole`]).
	pub fn take_wholes(&mut self) -> Vec<Gathered> {
		std::mem::take(&mut self.wholes)
	}

	/// A block that came whole, and was read with the chain let go of,
	/// is taken, at `now`: and what follows of that is done, as when a
	/// block's last part has come.
	pub fn whole(
		&mut self,
		chain: &mut Chain,
		peers: &[(SocketAddr, Cookie)],
		read: Read,
		now: u64,
	) -> Outcome {
		let resumed = chain.go_on();
		let mut outcome = Outcome::default();
		self.whole_taken(chain, read, now, &mut outcome);
		outcome.moved |= resumed;
		self.begin(chain, now, &mut outcome);
		self.pursue(chain, peers, now, &mut outcome);
		self.kept(chain, &mut outcome);
		outcome
	}

	/// The block `read`, which came whole and was read, is the chain's
	/// to take.
	fn whole_taken(&mut self, chain: &mut Chain, read: Read, now: u64, outcome: &mut Outcome) {
		let Read {
			id,
			from,
			began,
			parts,
			bytes,
			block,
		} = read;
		outcome.whole = Some(whole_of("BLOCK", &bytes, parts));
		let held = block.is_some();
		let was = chain.best();
		if held {
			self.bodied.insert(id, from);
		}
		let taken = block.map(|block| match block {
			Some((body, proof, said)) => chain.take_said(&id, body, proof, said),
			None => Err(Invalid::Malformed),
		});
		// The chain may be at another block though a block on the way
		// did not hold: as far as the blocks before that one.
		outcome.moved = chain.best() != was;
		// What the chain has of it is to be kept: though another block,
		// which waited, did not hold when this one came. What the
		// chain forgot, it tells of: and what was no block at all, or
		// not the bytes that it was said to be, has failed.
		let none = matches!(
			taken,
			None | Some(Err(Invalid::Malformed)) | Some(Err(Invalid::Body))
		);
		// Not the bytes of that hash, or no block, or not what the
		// header says that its block spends and makes, or a longer one
		// than any may be: what no honest peer sends.
		if none || matches!(taken, Some(Err(Invalid::Large))) {
			outcome.strikes.push(from);
			self.wronged(&id, from, now);
		}
		// Had, it is asked of no other: and how long it took says how
		// long a block takes.
		if chain.has(&id) {
			self.fetches.remove_all(&id);
			self.crew.served(&from);
			let took = now.saturating_sub(began);
			// (Evened out towards the quicker sooner than towards the
			// slower: so that peers that are slow to send, though they
			// be many, do not make slow what a block is held to.)
			let even = |was: Option<u64>, sample: u64| match was {
				Some(was) if sample < was => Some((was + sample) / 2),
				Some(was) => Some((7 * was + sample) / 8),
				None => Some(sample),
			};
			self.per_part = even(self.per_part, took * 1000 / parts.max(1) as u64);
			self.per_block = even(self.per_block, took);
		}
		match chain.has(&id) {
			// Its proof is to be checked first, by whoever has the
			// chain: the peers are told of it when it holds
			// ([`Sync::proven`]), and it is kept when it is applied
			// ([`Sync::verified`]).
			true if chain.awaits(&id) => {}
			true => {
				outcome.keep.push(Keep::Body(id, bytes));
				self.source.remove(&id);
				self.wrong.remove(&id);
				self.failed.remove(&id);
			}
			false if none => self.fail(chain, &id, now),
			false => {}
		}
		self.forget(chain, now, outcome);
	}

	/// The proof `proof` of the block of the header `id`, which the
	/// chain has waiting for it ([`Chain::unverified`]), was checked and
	/// holds, and the block is not applied yet: it is given to whoever
	/// asks for it from now on ([`Chain::proven`]), and `peers` are told
	/// of it, but the one that it came from, if it is the next block of
	/// the chain. So a block goes on to the next node in the time that
	/// its proof takes to check, which is little, and not in the time
	/// that applying it takes besides. (Of a block that comes after the
	/// next, as when the node is far behind, they are not told: so many
	/// would come of it, and they have it already.)
	pub fn proven(
		&mut self,
		chain: &mut Chain,
		peers: &[(SocketAddr, Cookie)],
		(id, proof): (&Digest, &[u8]),
	) -> Outcome {
		let mut outcome = Outcome::default();
		if !chain.proven(id, proof) {
			return outcome;
		}
		let header = chain.header(id).copied();
		let Some(header) = header.filter(|header| header.before == chain.best()) else {
			return outcome;
		};
		let from = self.bodied.get(id).copied();
		let others = peers.iter().filter(|(peer, _)| Some(*peer) != from);
		let tip = |(peer, echo): &(SocketAddr, Cookie)| {
			let echo = *echo;
			(*peer, Message::Tip { echo, header })
		};
		outcome.send.extend(others.map(tip));
		outcome
	}

	/// The proof `proof` of the block of the header `id`, which the
	/// chain had waiting for it ([`Chain::unverified`]), was checked:
	/// and holds, or does not. The chain goes on by the block, if it
	/// holds, and it is to be kept: and what follows of that is done,
	/// as when a block's last part has come.
	pub fn verified(
		&mut self,
		chain: &mut Chain,
		peers: &[(SocketAddr, Cookie)],
		(id, proof): (&Digest, &[u8]),
		held: Option<bool>,
		now: u64,
	) -> Outcome {
		let mut outcome = Outcome::default();
		let was = chain.best();
		// A proof that was checked and does not hold is what no honest
		// peer sends ([`Sync::forget`]): but one that could not be checked
		// here (none) is no peer's doing.
		if held.is_none() {
			self.bodied.remove(id);
		}
		let verified = chain.verified(id, proof, held.unwrap_or(false));
		// A proof that does not hold is what no honest peer sends: none
		// gives a block before its proof is found to hold. (Whoever sent
		// one that holds, but that does not hold once it is applied, is
		// not struck for it ([`Sync::forget`]).)
		if verified == Err(Invalid::Proof)
			&& let Some(peer) = self.bodied.remove(id)
		{
			outcome.strikes.push(peer);
			self.wronged(id, peer, now);
		}
		outcome.moved = chain.best() != was;
		if chain.has(id) && !chain.awaits(id) {
			if let Some(bytes) = chain.block(id) {
				outcome.keep.push(Keep::Body(*id, bytes));
			}
			self.source.remove(id);
			self.wrong.remove(id);
			self.failed.remove(id);
		}
		// One that did not hold is forgotten by the chain, which
		// tells of it.
		self.forget(chain, now, &mut outcome);
		self.begin(chain, now, &mut outcome);
		self.pursue(chain, peers, now, &mut outcome);
		self.kept(chain, &mut outcome);
		outcome
	}

	/// Takes the part `index` of the transaction `whole.0`, likewise:
	/// which, when all of it has come, is told of, to be held to the
	/// rules of the next block and taken into the pool
	/// ([`Sync::loosed`]).
	#[allow(clippy::too_many_arguments)]
	fn loose_part(
		&mut self,
		peers: &[(SocketAddr, Cookie)],
		from: SocketAddr,
		whole: (Digest, Check, u32, u16),
		index: u16,
		bytes: Vec<u8>,
		now: u64,
		outcome: &mut Outcome,
	) {
		let (id, check, length, round) = whole;
		let Some(fetch) = self.loose.get_mut(&id) else {
			return;
		};
		let first = Link::first(self.window_first);
		let link = self.links.entry(from).or_insert(first);
		let most = self.loose_most;
		// (What comes of it is not learnt from by the flow of all that is
		// asked, but by the peer's own: it is asked of whoever told of it,
		// whom anyone may be, and a peer that sends little of each would
		// else have every other peer asked for little.)
		let came = fetch.place_of(link, round, (check, length), index, bytes, now, most);
		let unknown = fetch.whole.is_none();
		let asking = self.loose.len();
		match came {
			// One that is more than a transaction may be is asked
			// for no longer.
			// (A peer may take longer ones than this node: no strike.)
			Came::Nothing if unknown => drop(self.loose.remove(&id)),
			Came::Nothing => outcome.strikes.push(from),
			Came::More => {}
			Came::Round => self.ask_loose(peers, &id, now, outcome),
			Came::All => {
				let fetch = self.loose.remove(&id).expect("a fetch that was found");
				let parts = fetch.parts.len();
				let bytes: Vec<u8> = fetch.parts.into_iter().flatten().flatten().collect();
				outcome.whole = Some(whole_of("TRANSACTION", &bytes, parts));
				// The bytes of that hash: and one transaction, of that
				// id.
				let held = check_of(&bytes) == check;
				let all = held.then(|| body::decode(&bytes)).flatten();
				let one = all.and_then(|mut all| (all.len() == 1).then(|| all.remove(0)));
				let one = one.filter(|transaction| transaction.id() == id);
				if one.is_none() {
					outcome.strikes.push(from);
				}
				// Whether it would hold in the next block is long to
				// see, its signatures being checked for that: it is
				// for whoever has the chain to see with the chain let
				// go, and then to say ([`Sync::loosed`]).
				outcome
					.loose
					.extend(one.map(|transaction| (transaction, from)));
			}
		}
		// (Those that wait are gone through only where one that was asked
		// for is no longer, and there is room to ask for another: not for a
		// part that came before, again and again.)
		if self.loose.len() < asking {
			self.pursue_loose(peers, now, outcome);
		}
	}

	/// Takes the part `index` of the thing of the hash `whole.0`,
	/// likewise: which, when all of it has come and it is of that hash,
	/// is told of.
	#[allow(clippy::too_many_arguments)]
	fn object_part(
		&mut self,
		peers: &[(SocketAddr, Cookie)],
		from: SocketAddr,
		whole: (Digest, Check, u32, u16),
		index: u16,
		bytes: Vec<u8>,
		now: u64,
		outcome: &mut Outcome,
	) {
		let (hash, check, length, round) = whole;
		let Some(object) = self.kinds.get(&hash).copied() else {
			return;
		};
		let Some(fetch) = self
			.objects
			.get_mut(&hash)
			.filter(|fetch| fetch.peer == from)
		else {
			return;
		};
		let first = Link::first(self.window_first);
		let link = self.links.entry(from).or_insert(first);
		let most = object.most();
		let was_unknown = fetch.whole.is_none();
		// (Nor of these, likewise.)
		let came = fetch.place_of(link, round, (check, length), index, bytes, now, most);
		let unknown = fetch.whole.is_none();
		if was_unknown && !unknown {
			self.object_said(&hash, length);
		}
		// One whose length is known now, where there is no room for so many
		// bytes of its kind ([`Object::room`]): room is made of the host that
		// has the most, by its oldest, while this one's host would have no
		// more; and else it is asked for no longer, as if there had been no
		// room to ask for it. So hosts that say that what they tell of is as
		// long as it may be keep no other's from coming.
		if was_unknown && !unknown && !matches!(came, Came::All) {
			let host = crate::serve::host(&from);
			while self.object_bytes(object) > object.room().2 {
				let holds = self.object_hosts.get(&object);
				let own = holds.map_or(0, |holds| holds.count(&host));
				match holds.and_then(|holds| holds.room(own)) {
					Some(gone) if gone != hash => drop(self.object_out(&gone)),
					_ => {
						self.object_out(&hash);
						return;
					}
				}
			}
		}
		match came {
			// One that is more than one of its kind may be is asked for
			// no longer.
			Came::Nothing if unknown => {
				self.object_out(&hash);
			}
			Came::Nothing => outcome.strikes.push(from),
			Came::More => {}
			Came::Round => self.ask_object(peers, &hash, now, outcome),
			Came::All => {
				let fetch = self.object_out(&hash).expect("a fetch that was found");
				let parts = fetch.parts.len();
				let bytes: Vec<u8> = fetch.parts.into_iter().flatten().flatten().collect();
				outcome.whole = Some(whole_of(object.name(), &bytes, parts));
				match object.hash(&bytes) == hash {
					true => outcome.objects.push((object, hash, bytes, from)),
					false => outcome.strikes.push(from),
				}
			}
		}
	}

	/// Takes `transaction` into the pool, which came whole of the
	/// peer `from`: and tells the other peers of it, if it is taken.
	///
	/// `checked` is what came of holding it to the rules of the next
	/// block with the chain let go ([`crate::pool::holds`]): the last
	/// block of the chain as it was then, and whether the transaction
	/// held. If the chain is at that block still, the pool takes one
	/// that held with no more ado. If the chain has gone on, or
	/// nothing was checked, it is held to the rules here. `seconds` is
	/// the time, for what the pool asks.
	pub fn loosed(
		&mut self,
		chain: &Chain,
		pool: &mut Pool,
		peers: &[(SocketAddr, Cookie)],
		(transaction, from): (Transaction, SocketAddr),
		(checked, seconds): (Option<(Digest, bool)>, u64),
	) -> Outcome {
		let mut outcome = Outcome::default();
		let id = transaction.id();
		let taken = match checked.filter(|(at, _)| *at == chain.best()) {
			Some((_, true)) => pool.take_checked(transaction, seconds),
			Some((_, false)) => return outcome,
			None => {
				let state = (chain.outputs(), chain.names());
				pool.take(transaction, state, chain.height() + 1, seconds)
			}
		};
		match taken {
			Ok(_) => {
				outcome.pooled.push(id);
				outcome.send.extend(self.have(&[id], peers, Some(from)));
			}
			Err(crate::pool::Unwanted::Full) => outcome.crowded.push(id),
			Err(_) => {}
		}
		outcome
	}

	/// What is to be done at the time `now`: each peer that has not
	/// been told of the last header for a while is told; what was
	/// asked for and has not come is asked for again, or given up; and
	/// the blocks that are wanted are asked for.
	pub fn tick(
		&mut self,
		chain: &mut Chain,
		pool: &Pool,
		peers: &[(SocketAddr, Cookie)],
		now: u64,
	) -> Outcome {
		// The chain begins from outputs that have all come, once they
		// are all kept: which may be now, with nothing having come.
		let mut outcome = Outcome {
			moved: chain.go_on(),
			..Outcome::default()
		};
		self.begin(chain, now, &mut outcome);
		self.ticked(chain, pool, peers, now, &mut outcome);
		self.kept(chain, &mut outcome);
		outcome
	}

	/// What is to be done now that time has gone by, but for beginning
	/// the chain and the keeping of the state.
	fn ticked(
		&mut self,
		chain: &Chain,
		pool: &Pool,
		peers: &[(SocketAddr, Cookie)],
		now: u64,
		outcome: &mut Outcome,
	) {
		self.told.retain(|peer, _| echo(peers, peer).is_some());
		let due =
			|told: Option<&u64>| told.is_none_or(|told| now.saturating_sub(*told) >= TELL_EVERY);
		let to: Vec<(SocketAddr, Cookie)> = peers
			.iter()
			.filter(|(peer, _)| due(self.told.get(peer)))
			.copied()
			.collect();
		outcome.send.extend(self.announce(chain, &to, now));
		// And of the first of the pool, with it: but what the wallet gave
		// to a relay to tell of, which nobody is to learn of from here.
		let mut ids = pool.ids(MAX_HAVE);
		ids.retain(|id| !self.withheld.contains(id));
		if !ids.is_empty() {
			let told = to.iter().map(|(peer, echo)| {
				(
					*peer,
					Message::Have {
						echo: *echo,
						ids: ids.clone(),
					},
				)
			});
			outcome.send.extend(told);
		}
		// Parts, and headers that have not come.
		self.links.retain(|peer, _| echo(peers, peer).is_some());
		self.tips.retain(|peer, _| echo(peers, peer).is_some());
		self.tops.retain(|peer, _| echo(peers, peer).is_some());
		self.weighs.retain(|peer, _| echo(peers, peer).is_some());
		self.weighed
			.retain(|_, at| now.saturating_sub(*at) < WEIGH_EVERY);
		self.aged(chain, now);
		self.paced(peers, now, outcome);
		self.pursue_loose(peers, now, outcome);
		self.pursue(chain, peers, now, outcome);
	}

	/// Looks at what is being asked for, at the time `now`, between
	/// one tick and the next: parts that are waited for no longer are
	/// asked for again, with what that says of the way to the peer.
	/// It is quick.
	pub fn pace(&mut self, chain: &mut Chain, peers: &[(SocketAddr, Cookie)], now: u64) -> Outcome {
		let mut outcome = Outcome::default();
		let mut stirred = self.paced(peers, now, &mut outcome);
		// And a node that is to begin from outputs that have all
		// come begins as soon as they are kept: which it is told of
		// between one message and the next.
		if self.quick_to.is_some() {
			self.begin(chain, now, &mut outcome);
			self.kept(chain, &mut outcome);
			// Begun: the blocks after it are asked for now, and not at the
			// next tick.
			stirred |= self.quick_to.is_none();
		}
		// What is to be asked of another is asked now.
		if stirred {
			self.pursue(chain, peers, now, &mut outcome);
			self.kept(chain, &mut outcome);
		}
		outcome
	}

	/// What the node has begun to take, or is done taking, since this
	/// was last asked, at the time `now`: the headers of a chain ahead,
	/// the state that it is to begin from, and the blocks. So that
	/// whoever runs it sees when each began and how long it took. Not of
	/// a header or a block by itself, as each new one of the chain is:
	/// of two or more.
	///
	/// It is asked as each message comes, and so goes by nothing that
	/// is long to find: whether blocks are being taken, by how high the
	/// header of the most work that is known is over the chain, and not
	/// by going back along that header's chain ([`Sync::behind`]).
	pub fn phases(&mut self, chain: &Chain, now: u64) -> Vec<Phase> {
		let told = self.tips.values().max().copied().unwrap_or(0);
		// (Each: from where and up to where it is now, if it is being
		// taken; and whether what was being taken has all come.)
		let headers = (self.climb.as_ref())
			.map(|climb| (climb.next.saturating_sub(1), told))
			.filter(|(taken, told)| taken + 1 < *told);
		let state = self.quick_to.as_ref().map(|quick| {
			let height = chain.header(&quick.target);
			let height = height.map_or(0, |header| header.height);
			(height, height)
		});
		// (Not of a chain that has yet to begin, while its headers come
		// or the state that it is to begin from does: no block is asked
		// for meanwhile, as [`Sync::progress`] has it.)
		let waits = self
			.waited
			.is_some_and(|(at, _)| now.saturating_sub(at) < COMING);
		let begins = chain.fresh() && (state.is_some() || headers.is_some() || waits);
		let best = chain.known_height();
		let blocks = Some((chain.height(), best)).filter(|(at, best)| !begins && at + 1 < *best);
		// (How high the headers that are known go: those of the climb,
		// while there is one, and after it the header of the most work
		// that is known.)
		let known = match &self.climb {
			Some(climb) => climb.next.saturating_sub(1),
			None => chain.known_height(),
		};
		let now_at = [
			(Taking::Headers, headers, known),
			(Taking::State, state, chain.begun()),
			(Taking::Blocks, blocks, chain.height()),
		];
		let mut phases = Vec::new();
		for (at, (taking, now_is, came)) in now_at.into_iter().enumerate() {
			match (self.phased[at], now_is) {
				(None, Some((from, to))) => {
					self.phased[at] = Some((now, from, to));
					phases.push(Phase::Begun(taking, from, to));
				}
				// (Up to wherever it is to go by now: a chain grows while
				// it is taken.)
				(Some((began, from, _)), Some((_, to))) => {
					self.phased[at] = Some((began, from, to));
				}
				(Some((began, from, to)), None) => {
					self.phased[at] = None;
					phases.push(Phase::Ended {
						taking,
						from,
						to,
						took: now.saturating_sub(began),
						// (To within one of the last: a header or a block
						// by itself is not waited on here, as none is
						// when it begins.)
						whole: came.saturating_add(u32::from(taking != Taking::State)) >= to,
					});
				}
				(None, None) => {}
			}
		}
		phases
	}

	/// How far a node that is behind has come, at the time `now`, if it
	/// is to be told of: it is behind, and has come further than when
	/// that was last told, which is not less than a while ago
	/// ([`TOLD_EVERY`]). The first time, at once.
	pub fn progress(&mut self, chain: &Chain, now: u64) -> Option<Progress> {
		let told = self.tips.values().max().copied().unwrap_or(0);
		let climbed = |climb: &Climb| (climb.next.saturating_sub(1), told);
		// (While they come, or are yet to: not of headers that were
		// told of and have stopped coming, as those of a peer that told
		// of more than it has do.)
		let of_late = |at: u64| now.saturating_sub(at) < COMING;
		let coming = |climb: &&Climb| climb.came.is_none_or(of_late);
		let headers = self.climb.as_ref().filter(coming).map(climbed);
		let state = self.quick_to.as_ref().map(|quick| {
			let height = chain
				.header(&quick.target)
				.map_or(0, |header| header.height);
			let pieces = quick.state.as_ref().map_or(0, |_| quick.done.len());
			(pieces.saturating_sub(quick.left), pieces, height)
		});
		// Not while a chain yet to begin waits for the outputs it is
		// to begin from: the blocks below those are never asked for,
		// and to tell of block 0 of them would mislead.
		// Nor while it waits for the headers of a chain that it is to
		// begin from a block of: it asks for no block of that chain
		// meanwhile.
		let begins = state.is_some() && chain.fresh();
		let waits = self.waited.is_some_and(|(at, _)| of_late(at));
		let blocks = match self.behind(chain, now) {
			Behind::Blocks { height, .. } if !begins && !waits => Some((chain.height(), height)),
			Behind::Blocks { .. } | Behind::State | Behind::No => None,
		};
		let progress = Progress {
			headers: headers.filter(|(taken, told)| taken < told),
			state,
			blocks,
		};
		if progress == Progress::default() {
			self.progressed = None;
			return None;
		}
		// At once, too, when it begins on what it was not last told to
		// be at: which may be over before it is next told of.
		let begun = |was: &Progress| {
			(was.headers.is_none() && progress.headers.is_some())
				|| (was.state.is_none() && progress.state.is_some())
				|| (was.blocks.is_none() && progress.blocks.is_some())
		};
		let due = self.progressed.is_none_or(|(was, at)| {
			was != progress && (begun(&was) || now.saturating_sub(at) >= TOLD_EVERY)
		});
		due.then(|| {
			self.progressed = Some((progress, now));
			progress
		})
	}

	/// When what is being asked for is next to be looked at
	/// ([`Sync::pace`]), by the time `now`: none, while nothing is
	/// asked for, when there is nothing to look at until something
	/// comes or the next tick. So that whoever looks sleeps until
	/// then, and does not wake every so often to find nothing.
	///
	/// It is never later than when an asking is over, and may be
	/// earlier: while parts of a thing are coming, and while outputs
	/// that the node is to begin from are being kept, it is [`PACE`]
	/// from now, as what ends those is told of by no time.
	pub fn due(&self, now: u64) -> Option<u64> {
		let mut due: Option<u64> = None;
		let mut at = |when: u64| due = Some(due.map_or(when, |due| due.min(when)));
		if self.quick_to.is_some() {
			at(now + PACE);
		}
		let over = |fetch: &Fetch| {
			if fetch.awaited.is_empty() {
				return None;
			}
			let first = Link::first(self.window_first);
			let link = self.links.get(&fetch.peer).copied().unwrap_or(first);
			let sent = link.served > fetch.asked || !fetch.awaited.contains(&fetch.top);
			Some(match (fetch.came, sent) {
				(0, true) => now,
				(0, false) => fetch.asked.max(link.heard).saturating_add(link.silent()),
				_ => now + PACE,
			})
		};
		for pull in self.fetches.out.values().chain(self.states.out.values()) {
			over(&pull.fetch).into_iter().for_each(&mut at);
			if !pull.late {
				at(pull.due);
			}
		}
		for pull in self.fetches.out.values().filter(|pull| !pull.late) {
			at(self.slow_at(pull));
		}
		for pull in self.states.out.values().filter(|pull| !pull.late) {
			at(pull.began.saturating_add(OVER_MOST));
		}
		for fetch in self.loose.values().chain(self.objects.values()) {
			over(fetch).into_iter().for_each(&mut at);
		}
		for fetch in self.objects.values() {
			at(Self::object_over(fetch));
		}
		for climb in self.climb.iter().chain(self.apart.values()) {
			let asks = climb.ranges.values().flat_map(|range| &range.asks);
			asks.filter(|ask| !ask.late).for_each(|ask| at(ask.due));
		}
		due
	}

	/// The askings that are over though not all of them has come
	/// ([`Fetch::over`]), among `fetches`: each with its peer, how
	/// many parts of it came, and how many it was for.
	fn overdue(
		&self,
		fetches: &HashMap<Digest, Fetch>,
		now: u64,
	) -> Vec<(Digest, SocketAddr, usize)> {
		let over = |(_, fetch): &(&Digest, &Fetch)| {
			let first = Link::first(self.window_first);
			let link = self.links.get(&fetch.peer).copied().unwrap_or(first);
			fetch.over(&link, now)
		};
		let found = fetches.iter().filter(over);
		found
			.map(|(id, fetch)| (*id, fetch.peer, fetch.came))
			.collect()
	}

	/// An asking of `fetch` is over, with `came` of its parts: the
	/// way to the peer bore so much of what was asked. Whether
	/// nothing came at all, and that more times than a peer is given.
	fn fell_short(
		(links, flow): (&mut HashMap<SocketAddr, Link>, Option<&mut Flow>),
		fetch: &mut Fetch,
		came: usize,
	) -> bool {
		if came > 0 {
			if let Some(flow) = flow {
				flow.over(came, fetch.asked_for(), fetch.full);
			}
			// (Of nothing coming, nothing is learnt: the peer may
			// have nothing to send.)
			let link = links.entry(fetch.peer).or_default();
			if fetch.timed {
				link.flowed(came, fetch.first, fetch.heard);
			}
			link.short(came, fetch.asked_for(), fetch.full);
			return false;
		}
		fetch.tries += 1;
		fetch.tries > TRIES
	}

	/// Looks at what is being asked for, at the time `now`: whether
	/// anything that was asked of a peer is to be asked of another now.
	fn paced(&mut self, peers: &[(SocketAddr, Cookie)], now: u64, outcome: &mut Outcome) -> bool {
		let mut stirred = self.climb_late(peers, now, outcome);
		// And of each peer whose own chain is asked of it, while it is
		// a peer.
		self.apart.retain(|peer, _| echo(peers, peer).is_some());
		for peer in self.apart() {
			let late = self.alone(&peer, |sync| sync.climb_late(peers, now, outcome));
			stirred |= late == Some(true);
		}
		// (What is on the way, of all the peers, as the askings that are
		// over are looked at: [`Flow::short`].)
		self.flow.flight = self.in_flight();
		// Blocks: one that a peer sends nothing of, time after time, is
		// asked of it no longer.
		for (key, came) in self.overdue_pulls(&self.fetches, now) {
			let Some(pull) = self.fetches.out.get_mut(&key) else {
				continue;
			};
			match Self::fell_short(
				(&mut self.links, Some(&mut self.flow)),
				&mut pull.fetch,
				came,
			) {
				true => {
					let (id, peer, late) = (pull.id, pull.fetch.peer, pull.late);
					self.fetches.remove(key);
					if !self.fetches.has(&id) {
						self.unanswered(&id, now);
					}
					// (An asking that nothing came of is as much against its
					// peer as one that ran out of time: else one that sends
					// nothing is never late, and keeps its place for ever.)
					if !late && self.crew.late(&peer, now).0 {
						for key in self.fetches.of_peer(&peer) {
							self.fetches.remove(key);
						}
					}
					stirred = true;
				}
				false => self.ask_parts(peers, key, now, outcome),
			}
		}
		// And one that a peer has not sent in time is asked of another
		// as well: a peer that runs out of time again and again is let
		// go. In time for each asking: and for the block, by how long
		// blocks take ([`SLOW`]).
		for key in self.slow(now) {
			if let Some(pull) = self.fetches.out.get_mut(&key) {
				pull.due = pull.due.min(now);
			}
		}
		for (key, peer) in Self::ran_late(&mut self.fetches, now) {
			stirred = true;
			if !self.fetches.out.contains_key(&key) {
				continue;
			}
			if self.crew.late(&peer, now).0 {
				for key in self.fetches.of_peer(&peer) {
					self.fetches.remove(key);
				}
			}
		}
		// And transactions: one that does not come is asked for again of
		// the same peer, a few times, after the others that wait; and then
		// no more, until it is told of again by a peer that this node has
		// not asked.
		for (id, _, came) in self.overdue(&self.loose, now) {
			let fetch = self.loose.get_mut(&id).expect("a fetch that was found");
			match Self::fell_short((&mut self.links, None), fetch, came) {
				true => self.loose_failed(&id),
				false => self.ask_loose(peers, &id, now, outcome),
			}
		}
		// Nor one that has been too long in coming, though something of it
		// comes each time ([`LOOSE_OVER`]).
		let over: Vec<Digest> = (self.loose.iter())
			.filter(|(_, fetch)| now >= Self::loose_over(fetch))
			.map(|(id, _)| *id)
			.collect();
		for id in over {
			self.loose_failed(&id);
		}
		// (What is asked for of none any more, nor waits to be, is not
		// counted.)
		let waits: HashSet<Digest> = self.waiting.iter().map(|(id, _)| *id).collect();
		(self.again).retain(|id, _| self.loose.contains_key(id) || waits.contains(id));
		self.pursue_loose(peers, now, outcome);
		// And things asked for by their hashes, likewise: one that does
		// not come of a peer is asked of the next when it is next
		// wanted.
		for (hash, _, came) in self.overdue(&self.objects, now) {
			let fetch = self.objects.get_mut(&hash).expect("a fetch that was found");
			let file = self.kinds.get(&hash) == Some(&Object::File);
			let short = Self::fell_short((&mut self.links, None), fetch, came);
			match short || (file && fetch.tries >= FILE_TRIES) {
				true => {
					self.object_out(&hash);
				}
				false => self.ask_object(peers, &hash, now, outcome),
			}
		}
		// Nor one that has been too long in coming, though something of
		// it comes each time.
		let long = |(_, fetch): &(&Digest, &Fetch)| now >= Self::object_over(fetch);
		let long: Vec<Digest> = (self.objects.iter().filter(long))
			.map(|(hash, _)| *hash)
			.collect();
		for hash in long {
			self.object_out(&hash);
		}
		// And the state that a node is to begin from, as blocks are.
		// When the only peer that can give it has run out of time too
		// many times, it is not to be had.
		for (key, came) in self.overdue_pulls(&self.states, now) {
			let Some(pull) = self.states.out.get_mut(&key) else {
				continue;
			};
			match Self::fell_short(
				(&mut self.links, Some(&mut self.flow)),
				&mut pull.fetch,
				came,
			) {
				true => {
					self.release_state(key);
					stirred = true;
				}
				false => self.ask_state(peers, key, now, outcome),
			}
		}
		// (And when it has been asked for as long as anything is
		// waited for, though something of it comes each time.)
		for pull in self.states.out.values_mut() {
			if now >= pull.began.saturating_add(OVER_MOST) {
				pull.due = pull.due.min(now);
			}
		}
		for (key, peer) in Self::ran_late(&mut self.states, now) {
			stirred = true;
			let Some(quick) = self.quick_to.as_mut() else {
				break;
			};
			if !self.states.out.contains_key(&key) {
				continue;
			}
			if quick.crew.late(&peer, now).0 {
				for key in self.states.of_peer(&peer) {
					self.release_state(key);
				}
			}
		}
		stirred
	}

	/// The askings among `pulls` that are over though not all of them
	/// has come ([`Fetch::over`]): each with how many parts of it came.
	fn overdue_pulls(&self, pulls: &Pulls, now: u64) -> Vec<(u64, usize)> {
		let over = |(_, pull): &(&u64, &Pull)| {
			let link = self
				.links
				.get(&pull.fetch.peer)
				.copied()
				.unwrap_or_default();
			pull.fetch.over(&link, now)
		};
		let found = pulls.out.iter().filter(over);
		found.map(|(key, pull)| (*key, pull.fetch.came)).collect()
	}

	/// When a thing that is asked for by its hash, by `fetch`, has been
	/// as long in coming as it may be ([`OBJECT_PART`]).
	fn object_over(fetch: &Fetch) -> u64 {
		let parts = fetch.parts.len() as u64;
		fetch.began.saturating_add(OVER_MOST + parts * OBJECT_PART)
	}

	/// When a transaction that is asked for, by `fetch`, has been as
	/// long in coming as it may be: as long as a thing asked for by its
	/// hash is given, and, once some of it has come, no longer than
	/// [`LOOSE_OVER`] and [`LOOSE_PART`] for each part that has. So
	/// what is given for it is earned by what comes, and not by what
	/// the first part says is to come: and what comes steadily, though
	/// slowly, earns all the time that it takes.
	fn loose_over(fetch: &Fetch) -> u64 {
		let over = Self::object_over(fetch);
		let came = (fetch.parts.len() - fetch.left) as u64;
		match came {
			0 => over,
			came => over.min(fetch.began.saturating_add(LOOSE_OVER + came * LOOSE_PART)),
		}
	}

	/// When the asking `pull`, for a block, has been as long as a
	/// block is given to come in ([`SLOW`]): of so many parts, as far
	/// as that is known, and with as many others asked of its peer,
	/// which answers them one after another.
	fn slow_at(&self, pull: &Pull) -> u64 {
		let parts = pull.fetch.parts.len() as u64;
		let load = self.fetches.load(&pull.fetch.peer).max(1) as u64;
		let usual = match parts {
			0 => self.per_block,
			parts => self.per_part.map(|per_part| parts * per_part / 1000),
		};
		let within = usual.map_or(OVER_MOST, |usual| SLOW_SLACK + SLOW * load * usual);
		pull.began.saturating_add(within)
	}

	/// The askings for blocks that have not run out of time, and have
	/// been as long as a block is given to come in, by `now`.
	fn slow(&self, now: u64) -> Vec<u64> {
		let slow = |(_, pull): &(&u64, &Pull)| !pull.late && now >= self.slow_at(pull);
		let found = self.fetches.out.iter().filter(slow);
		found.map(|(key, _)| *key).collect()
	}

	/// The askings among `pulls` that have run out of time by `now`,
	/// and had not before, each with its peer: noted as having.
	fn ran_late(pulls: &mut Pulls, now: u64) -> Vec<(u64, SocketAddr)> {
		let mut late = Vec::new();
		for (key, pull) in pulls.out.iter_mut() {
			if !pull.late && now >= pull.due {
				pull.late = true;
				late.push((*key, pull.fetch.peer));
			}
		}
		late
	}

	/// The runs of headers that have not come in time, at `now`: each
	/// is asked of another peer ([`Sync::climb_on`]), and a peer that
	/// runs out of time again and again is let go. The only one left is
	/// asked again, each time after longer, for as long as it is a peer.
	/// Whether any had.
	fn climb_late(
		&mut self,
		peers: &[(SocketAddr, Cookie)],
		now: u64,
		outcome: &mut Outcome,
	) -> bool {
		let Some(climb) = self.climb.as_mut() else {
			return false;
		};
		// A run of which something came, and not all, is asked for again
		// of the same peer, at once, and nothing is held against the
		// peer: it answers, and the rest was lost on the way, as when
		// more comes at once than this node takes, or as the first
		// message of the answer may be, and not the rest. What came is
		// kept. (So many times, and no more: [`RUN_AGAIN`]. Whatever came,
		// of use or not, so that a peer that sends what is no use gains
		// no more than so many askings for it. What holds an asking off
		// its time is another thing: only what came in its order does
		// ([`Ask::took`]).)
		let (mut late, mut again) = (Vec::new(), Vec::new());
		let next = climb.next;
		for (until, range) in climb.ranges.iter_mut() {
			let from = range.from.max(next);
			for ask in &mut range.asks {
				// (Nor one all of which has come, and waits for its turn.)
				if ask.late || now < ask.due || ask.whole(from, *until) {
					continue;
				}
				let reached = echo(peers, &ask.peer).filter(|_| ask.heard && ask.again < RUN_AGAIN);
				match reached {
					Some(echo) => {
						let wait = climb.crew.wait(&ask.peer, self.links.get(&ask.peer));
						(ask.asked, ask.due) = (now, now + wait.min(HEADERS_WAIT_MOST));
						(ask.heard, ask.again) = (false, ask.again + 1);
						let count = (*until - from).min(u32::from(MAX_ASKED_HEADERS)) as u8;
						again.push((ask.peer, Message::GetHeaders { echo, from, count }));
					}
					None => {
						ask.late = true;
						late.push(ask.peer);
					}
				}
			}
		}
		let any = !late.is_empty() || !again.is_empty();
		// (Fewer at once, of one of which a run did not come whole.)
		for (peer, _) in &again {
			climb.bore_less(peer);
		}
		outcome.send.extend(again);
		if late.is_empty() {
			return any;
		}
		for peer in late {
			climb.bore_less(&peer);
			// (One that is let go is believed no more of how high its
			// chain is, until a run comes whole of it again.)
			if climb.crew.late_for(&peer, now, HEADERS_GONE_FOR).0 {
				climb.forget(&peer);
				climb.gave.remove(&peer);
			}
		}
		self.climb_on(peers, now, outcome);
		true
	}

	/// The peer `from` told of `header`, which is known and is behind
	/// this node's chain: it is told of the chain's last header in
	/// answer, at once, and no oftener than [`TELL_BACK`]. A node that
	/// starts behind tells its peers where it is when it comes to them:
	/// and a peer that knew it already, as one that was stopped and
	/// started again, does not greet it ([`Sync::greet`]), so that it
	/// would wait to be told at that peer's next turn
	/// ([`TELL_EVERY`]), not knowing meanwhile that it is behind.
	///
	/// It is one message for one that came, of the same size: and the
	/// peer does not answer it in turn, the header being ahead of its
	/// own.
	fn tell_back(
		&mut self,
		chain: &Chain,
		header: &Header,
		from: SocketAddr,
		peers: &[(SocketAddr, Cookie)],
		now: u64,
		outcome: &mut Outcome,
	) {
		let Some(echo) = echo(peers, &from) else {
			return;
		};
		let behind = match (chain.work(&header.id()), chain.work(&chain.best())) {
			(Some(theirs), Some(ours)) => theirs < ours,
			_ => false,
		};
		let of_late = |at: &u64| now.saturating_sub(*at) < TELL_BACK;
		if !behind || self.told_back.get(&from).is_some_and(of_late) {
			return;
		}
		self.told_back
			.retain(|peer, at| *peer != from && of_late(at));
		self.told_back.insert(from, now);
		outcome
			.send
			.extend(self.announce(chain, &[(from, echo)], now));
	}

	/// The messages that tell each of `peers` of the last header of
	/// the chain, at the time `now`.
	pub fn announce(
		&mut self,
		chain: &Chain,
		peers: &[(SocketAddr, Cookie)],
		now: u64,
	) -> Vec<(SocketAddr, Message)> {
		let header = *chain
			.header(&chain.best())
			.expect("the header of the last block");
		let tell = |(peer, echo): &(SocketAddr, Cookie)| {
			(
				*peer,
				Message::Tip {
					echo: *echo,
					header,
				},
			)
		};
		self.told.extend(peers.iter().map(|(peer, _)| (*peer, now)));
		peers.iter().map(tell).collect()
	}

	/// What a peer that has just come to be one is told at once, at the
	/// time `now`: the chain's last header, and the first of the pool. So
	/// whichever of the two is behind asks the other for what it lacks
	/// then, and not at the next tick. Not a peer that was told so a
	/// moment ago ([`GREET_EVERY`]): it is told again at its turn.
	pub fn greet(
		&mut self,
		chain: &Chain,
		pool: &Pool,
		peer: (SocketAddr, Cookie),
		now: u64,
	) -> Vec<(SocketAddr, Message)> {
		let of_late = |at: &u64| now.saturating_sub(*at) < GREET_EVERY;
		if self.greeted.get(&peer.0).is_some_and(of_late) {
			return Vec::new();
		}
		self.greeted.retain(|_, at| of_late(at));
		self.greeted.insert(peer.0, now);
		let mut send = self.announce(chain, &[peer], now);
		let mut ids = pool.ids(MAX_HAVE);
		ids.retain(|id| !self.withheld.contains(id));
		if !ids.is_empty() {
			let (to, echo) = peer;
			send.push((to, Message::Have { echo, ids }));
		}
		send
	}
}

#[cfg(test)]
mod test {
	use crate::chain::test::{Stamped, Stated};
	use crate::chain::{Block, COIN, Chain, Network, Proofs, UNDO};
	use crate::hash::{Digest, Domain};
	use crate::header::Header;
	use crate::kept::{InMind, Kept};
	use crate::message::{Check, Cookie, MAX_RUNS, Message, PART_LEN, ROOTS, Run};
	use crate::name::{self, Name, Op};
	use crate::names::{self, Names};
	use crate::outputs::{self, Outputs, Record};
	use crate::pagereceive::{self, Receiving};
	use crate::pagestate::{Snapshot, State};
	use crate::pagetest::MemBackend;
	use crate::payment::{Input, Output, Transaction, commitment};
	use crate::pool::{Pool, Unwanted};
	use crate::signature::Secret;
	use crate::sync::{
		ASK_AGAIN, Came, Climb, FETCHES, Fetch, Flow, HEADERS_WAIT_MOST, Keep, LOOSE_EACH,
		LOOSE_MOST, Link, NAMED, NAMES_A_PIECE, OVER_MOST, Outcome, PACE, PIECE, Part, Parts,
		SETTLE, SPURN_FOR, STATES_SERVED, Sync, TELL_EVERY, TRIES, WAIT_LEAST, WAIT_MOST,
		WINDOW_FIRST, WINDOW_LEAST, WINDOW_MOST, check_of, cut, cut_by, echo, named_bytes,
		named_from, named_root, part_root, parts_of, piece_bytes, piece_from, piece_id, piece_root,
		roots_bytes, roots_from, span, state_bytes, state_id, top_root,
	};
	use crate::target::{Schedule, Target};
	use crate::tree::Tree;
	use crate::work::Params;
	use std::cell::Cell;
	use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
	use std::net::SocketAddr;
	use std::rc::Rc;
	use std::sync::atomic::Ordering;
	use std::sync::{Arc, Mutex, OnceLock};

	const BEGAN: u64 = 1_000_000;
	/// The time of the tests, in milliseconds: when a chain of a
	/// hundred blocks is due.
	const NOW: u64 = (BEGAN + 600 * 100) * 1000;

	fn network() -> Network {
		Network {
			start: None,
			began: BEGAN,
			named: [0xaa; 32],
			nonce: [0; 32],
			schedule: Schedule::main(Target::of_zeros(2), Target::MOST),
			work: Params {
				steps: 2,
				reads: 2,
				log_items: 6,
				log_most: 8,
				epoch: 10,
				log_cache: 6,
			},
		}
	}

	/// A key for the tests, of sixteen leaves, made once.
	fn key() -> &'static Secret {
		static KEY: OnceLock<Secret> = OnceLock::new();
		KEY.get_or_init(|| Secret::new(&[6; 32], 4))
	}

	fn paid(amount: u64, memo: u8) -> Output {
		Output {
			key: key().public().hash(),
			amount,
			memo: [memo; 20],
		}
	}

	/// The transaction that takes what a block is given.
	fn reward(memo: u8) -> Transaction {
		Transaction {
			inputs: Vec::new(),
			outputs: vec![paid(1500 * COIN, memo)],
			operations: Vec::new(),
			..Transaction::default()
		}
	}

	/// The transaction that takes what a block is given, in `count`
	/// outputs: so many that the block is of many parts, as a block is
	/// of what it makes, and not of its transactions' signatures.
	fn spread(memo: u8, count: u64) -> Transaction {
		let (all, each) = (1500 * COIN, 1500 * COIN / count);
		let mut outputs: Vec<Output> = (0..count).map(|_| paid(each, memo)).collect();
		outputs[0].amount += all - each * count;
		Transaction {
			outputs,
			..Transaction::default()
		}
	}

	/// A transaction that spends the outputs at the positions
	/// `spent`, each of what a block is given, and makes one of all of
	/// it.
	fn spending(spent: &[u64]) -> Transaction {
		let public = key().public();
		let amount = 1500 * COIN;
		let named: Vec<_> = spent
			.iter()
			.map(|position| (commitment(&public.hash(), amount), *position))
			.collect();
		let outputs = vec![paid(amount * spent.len() as u64, 99)];
		let id = Transaction::id_of(&named, &outputs);
		let input = |(leaf, position): (usize, &u64)| Input {
			key: public,
			amount,
			position: *position,
			signature: key().sign(leaf as u32, &id),
		};
		Transaction {
			inputs: spent.iter().enumerate().map(input).collect(),
			outputs,
			operations: Vec::new(),
			..Transaction::default()
		}
	}

	/// A node: its chain, what it does about the chain's messages, and
	/// all that it was told to keep. And its state, which what it is
	/// told to keep of the state is done to as the thread that writes
	/// does it ([`Kept`]); and the roots and the pieces of the state
	/// after some blocks of its chain, as they were last asked for, each
	/// by what it is known by, with its hash.
	struct Node {
		chain: Chain,
		sync: Sync,
		pool: Pool,
		kept: Vec<Keep>,
		state: Kept<MemBackend>,
		served: VecDeque<(Digest, Check, Vec<u8>)>,
		/// The node whose chain and state this one answers from, as if
		/// they were its own, if any: it asks for nothing itself.
		mirror: Option<usize>,
		/// The blocks whose proofs wait to be checked until the test
		/// says ([`Net::check`]), where they are not checked at once.
		later: Option<Vec<crate::chain::Unverified>>,
		/// Whether the blocks whose proofs hold wait to be applied until
		/// the test says ([`Net::apply`]); and those that wait so.
		applies_later: bool,
		proven: Vec<(Digest, Vec<u8>)>,
	}

	impl Node {
		/// The roots, or the piece `piece`, of the state as it was after
		/// the block `block`, as they are sent: if that block is of the
		/// chain, and the chain can go back to it, as its state can.
		fn state_bytes(&self, block: &Digest, piece: u32) -> Option<Vec<u8>> {
			let height = self.chain.header(block)?.height;
			if self.chain.at(height) != Some(*block) || height < self.chain.base() {
				return None;
			}
			let past = self.state.state().past(height).unwrap()?;
			assert_eq!(past.tip(), (height, *block));
			state_bytes(&past, piece).unwrap()
		}

		/// What the node does about a message that asks for the state
		/// after a block: it sends what was asked for of it, made as it
		/// is asked for, and kept as it was made while its parts are
		/// asked for.
		fn serve(
			&mut self,
			peers: &[(SocketAddr, Cookie)],
			from: SocketAddr,
			asked: &Message,
		) -> Outcome {
			let made = match asked {
				Message::GetState { block, piece, .. } => self.state_bytes(block, *piece),
				_ => None,
			};
			self.serve_made(peers, from, asked, made)
		}

		/// The same, the bytes asked for being `made`, if they are not
		/// kept as they were made already.
		fn serve_made(
			&mut self,
			peers: &[(SocketAddr, Cookie)],
			from: SocketAddr,
			asked: &Message,
			made: Option<Vec<u8>>,
		) -> Outcome {
			let mut outcome = Outcome::default();
			let Message::GetState {
				block,
				piece,
				tag,
				runs,
				..
			} = asked
			else {
				return outcome;
			};
			let Some(echo) = echo(peers, &from) else {
				return outcome;
			};
			let id = match *piece {
				ROOTS => state_id(block),
				piece => piece_id(block, piece),
			};
			if !self.served.iter().any(|served| served.0 == id) {
				let Some(bytes) = made else {
					return outcome;
				};
				let check = check_of(&bytes);
				self.served.truncate(STATES_SERVED - 1);
				self.served.push_front((id, check, bytes));
			}
			let served = self.served.iter().find(|served| served.0 == id);
			let (_, check, bytes) = served.expect("what was just made");
			parts_of(&mut outcome, (from, echo), (*tag, *check), bytes, runs);
			outcome
		}

		/// Does to the node's state what `keeps` ask of it, and tells
		/// the node of it, as when the thread that writes has done it.
		fn keep(&mut self, keeps: &[Keep]) {
			let of_state = |keep: &&Keep| {
				matches!(keep, Keep::State(_) | Keep::Unstage)
					|| matches!(keep, Keep::Want(..) | Keep::Piece(..) | Keep::Names(..))
			};
			let state: Vec<Keep> = keeps.iter().filter(of_state).cloned().collect();
			self.state.keep(state).unwrap();
			let (coming, done) = self.state.coming();
			self.sync.staged(coming, done);
		}
	}

	/// A state at the beginning of the chain, which keeps what undoes as
	/// many blocks as a chain takes back.
	fn begun_state() -> Kept<MemBackend> {
		let first = network().beginning().id();
		let state = State::create(MemBackend::new(), UNDO, 0, first).unwrap();
		Kept::new(state, Box::new(InMind))
	}

	/// Some nodes, each a peer of every other, and the messages that
	/// are on their way between them.
	struct Net {
		nodes: Vec<Node>,
		sent: VecDeque<(usize, usize, Message)>,
		/// Where the messages take time on their way ([`Net::run`]):
		/// how long each takes to come from and to each node, in
		/// milliseconds; and those on their way, by when each comes.
		timing: bool,
		lag: Vec<u64>,
		timed: BTreeMap<(u64, usize), (usize, usize, Message)>,
		/// What is done to each message as it is sent, from one node to
		/// another, at a time: how much longer it takes than it would,
		/// or none, if it is lost.
		#[allow(clippy::type_complexity)]
		meddle: Option<Box<dyn FnMut(usize, usize, &Message, u64) -> Option<u64>>>,
		/// The nodes that are no peers of the others, for now; each
		/// asking that was sent, from and to which node; and each peer
		/// that a node struck.
		away: Vec<bool>,
		asked: Vec<(usize, usize, Message)>,
		struck: Vec<(usize, SocketAddr)>,
		now: u64,
		/// How many messages have been sent, and whether the message of
		/// each number is lost.
		count: usize,
		lost: fn(usize) -> bool,
		/// The numbers of other messages that are lost.
		dropped: Vec<usize>,
		/// The kind of each message that was sent, lost or not.
		names: Vec<&'static str>,
	}

	fn addr(node: usize) -> SocketAddr {
		format!("10.0.0.{}:3737", node + 1).parse().unwrap()
	}

	fn node_of(addr: &SocketAddr) -> usize {
		(0..250).find(|node| self::addr(*node) == *addr).unwrap()
	}

	impl Net {
		fn new(nodes: usize) -> Self {
			let node = |_| Node {
				chain: Chain::new(network()),
				sync: Sync::new(),
				pool: Pool::with_policy(crate::pool::Policy::NONE),
				kept: Vec::new(),
				state: begun_state(),
				served: VecDeque::new(),
				mirror: None,
				later: None,
				applies_later: false,
				proven: Vec::new(),
			};
			Self {
				nodes: (0..nodes).map(node).collect(),
				sent: VecDeque::new(),
				timing: false,
				lag: vec![0; nodes],
				timed: BTreeMap::new(),
				meddle: None,
				away: vec![false; nodes],
				asked: Vec::new(),
				struck: Vec::new(),
				now: NOW,
				count: 0,
				lost: |_| false,
				dropped: Vec::new(),
				names: Vec::new(),
			}
		}

		/// The peers of the node `of`: all the others, each with a
		/// cookie that says whose it is.
		fn peers(&self, of: usize) -> Vec<(SocketAddr, Cookie)> {
			if self.away[of] {
				return Vec::new();
			}
			let others = (0..self.nodes.len()).filter(|other| *other != of && !self.away[*other]);
			others
				.map(|other| (addr(other), [other as u8; 16]))
				.collect()
		}

		/// Does what `outcome` says, which the node `at` came to.
		fn act(&mut self, at: usize, mut outcome: Outcome) {
			// Roots that are long to make are made, as with the chain let
			// go, and given back.
			if let Some(rooting) = outcome.rooting.take() {
				let rooted = rooting.made();
				let node = &mut self.nodes[at];
				let more = node.sync.rooted(&node.chain, rooted, self.now);
				outcome.send.extend(more.send);
				outcome.keep.extend(more.keep);
				outcome.strikes.extend(more.strikes);
			}
			// Transactions that came whole are held to the rules,
			// and the pool has those that hold.
			for loose in std::mem::take(&mut outcome.loose) {
				let peers = self.peers(at);
				let node = &mut self.nodes[at];
				let taken = node
					.sync
					.loosed(&node.chain, &mut node.pool, &peers, loose, (None, 0));
				outcome.send.extend(taken.send);
				outcome.pooled.extend(taken.pooled);
			}
			for (to, message) in outcome.send {
				// As it goes on the wire, and is read from it.
				let read = Message::decode(&message.encode()).unwrap();
				assert_eq!(read, message);
				assert!(message.encode().len() < 1200);
				self.count += 1;
				self.names.push(read.name());
				let to = node_of(&to);
				if read.name().starts_with("GET_") {
					self.asked.push((at, to, read.clone()));
				}
				let now = self.now;
				let more = match self.meddle.as_mut() {
					Some(meddle) => meddle(at, to, &read, now),
					None => Some(0),
				};
				let lost = (self.lost)(self.count) || self.dropped.contains(&self.count);
				match (more, lost, self.timing) {
					(None, ..) | (_, true, _) => {}
					(Some(_), false, false) => self.sent.push_back((at, to, read)),
					(Some(more), false, true) => {
						let due = now + self.lag[at] + self.lag[to] + more;
						self.timed.insert((due, self.count), (at, to, read));
					}
				}
			}
			// What is to be kept of the state is kept, and the node is
			// told of it as it is when the thread that writes has done
			// it.
			let struck = outcome.strikes.iter().map(|peer| (at, *peer));
			self.struck.extend(struck);
			let node = &mut self.nodes[at];
			node.keep(&outcome.keep);
			node.kept.extend(outcome.keep);
			if outcome.moved {
				self.settle_pool(at);
				self.announce(at);
			}
		}

		/// The node `at` goes through its pool, its chain having
		/// another last block.
		fn settle_pool(&mut self, at: usize) {
			let node = &mut self.nodes[at];
			node.pool.settle(
				(node.chain.outputs(), node.chain.names()),
				node.chain.height() + 1,
			);
		}

		/// The node `at` is given `transaction` by whoever made it:
		/// it takes it into its pool, if it would hold, and tells its
		/// peers.
		fn submit(&mut self, at: usize, transaction: Transaction) -> Result<Digest, Unwanted> {
			let peers = self.peers(at);
			let node = &mut self.nodes[at];
			let id = node.pool.take(
				transaction,
				(node.chain.outputs(), node.chain.names()),
				node.chain.height() + 1,
				0,
			)?;
			let send = node.sync.have(&[id], &peers, None);
			let outcome = Outcome {
				send,
				..Outcome::default()
			};
			self.act(at, outcome);
			Ok(id)
		}

		/// The node `at` tells its peers of its last header.
		fn announce(&mut self, at: usize) {
			let peers = self.peers(at);
			let host = self.nodes[at].mirror.unwrap_or(at);
			let node = &mut self.nodes[host];
			let send = node.sync.announce(&node.chain, &peers, self.now);
			let outcome = Outcome {
				send,
				..Outcome::default()
			};
			self.act(at, outcome);
		}

		/// Delivers every message that is on its way, and those that
		/// are sent because of them: how many were delivered.
		fn deliver(&mut self) -> usize {
			let mut delivered = 0;
			while let Some((from, to, message)) = self.sent.pop_front() {
				self.deliver_one(from, to, message);
				delivered += 1;
			}
			delivered
		}

		/// Delivers `message`, from the node `from` to the node `to`.
		fn deliver_one(&mut self, from: usize, to: usize, message: Message) {
			let peers = self.peers(to);
			let host = self.nodes[to].mirror.unwrap_or(to);
			// The state is given by whoever has it, with the chain
			// let go, as the server does.
			if let Message::GetState { block, piece, .. } = &message {
				let id = match *piece {
					ROOTS => state_id(block),
					piece => piece_id(block, piece),
				};
				let kept = self.nodes[to].served.iter().any(|served| served.0 == id);
				let made = (!kept).then(|| self.nodes[host].state_bytes(block, *piece));
				let node = &mut self.nodes[to];
				let outcome = node.serve_made(&peers, addr(from), &message, made.flatten());
				self.act(to, outcome);
				return;
			}
			// A node that answers from another's chain answers what it
			// is asked, and takes nothing.
			if host != to {
				if matches!(
					message,
					Message::GetHeaders { .. } | Message::GetParts { .. }
				) {
					let node = &mut self.nodes[host];
					let outcome = node.sync.handle(
						&mut node.chain,
						&mut node.pool,
						&peers,
						addr(from),
						message,
						self.now,
					);
					self.act(to, outcome);
				}
				return;
			}
			let node = &mut self.nodes[to];
			let outcome = node.sync.handle(
				&mut node.chain,
				&mut node.pool,
				&peers,
				addr(from),
				message,
				self.now,
			);
			// The proofs of blocks that wait to be checked apart
			// from the chain are checked, as whoever has the chain
			// checks them when it has let it go.
			let mut waiting = node.chain.unverified();
			if let Some(later) = node.later.as_mut() {
				later.append(&mut waiting);
			}
			self.act(to, outcome);
			self.check_these(to, waiting);
		}

		/// The node `at` checks the proofs of the blocks that waited for
		/// the test to say ([`Node::later`]).
		fn check(&mut self, at: usize) {
			let waiting = self.nodes[at].later.as_mut().map(std::mem::take);
			self.check_these(at, waiting.unwrap_or_default());
		}

		/// The node `at` applies the blocks whose proofs were found to
		/// hold, and that waited for the test to say ([`Node::applies_later`]).
		fn apply(&mut self, at: usize) {
			let peers = self.peers(at);
			for (id, proof) in std::mem::take(&mut self.nodes[at].proven) {
				let node = &mut self.nodes[at];
				let block = (&id, &proof[..]);
				let outcome =
					node.sync
						.verified(&mut node.chain, &peers, block, Some(true), self.now);
				self.act(at, outcome);
			}
		}

		/// The node `to` checks the proofs of `waiting`, as whoever has
		/// the chain checks them when it has let it go.
		fn check_these(&mut self, to: usize, waiting: Vec<crate::chain::Unverified>) {
			let peers = self.peers(to);
			for (id, header, _, proof) in waiting {
				let node = &mut self.nodes[to];
				let proofs = node.chain.proofs().expect("proofs, where one waits");
				let held = proofs
					.verify(&header, &proof)
					.expect("proofs checked apart");
				let block = (&id, &proof[..]);
				// Given to others once its proof holds, before it is
				// applied ([`Net::apply_later`]), as whoever has the chain
				// gives it.
				if held {
					let outcome = node.sync.proven(&mut node.chain, &peers, block);
					self.act(to, outcome);
					if self.nodes[to].applies_later {
						self.nodes[to].proven.push((id, proof));
						continue;
					}
				}
				let node = &mut self.nodes[to];
				let outcome =
					node.sync
						.verified(&mut node.chain, &peers, block, Some(held), self.now);
				self.act(to, outcome);
			}
		}

		/// Lets the nodes go on, with the messages taking the time that
		/// they take on their way ([`Net::lag`]), until `done` says that
		/// they are done: in steps of a hundredth of a second, each node
		/// looking at what it asks for at each, and ticking each second.
		/// How long that took, in milliseconds: none, if it took longer
		/// than `most`.
		fn run(&mut self, most: u64, done: impl Fn(&Net) -> bool) -> Option<u64> {
			self.timing = true;
			let began = self.now;
			let waiting = std::mem::take(&mut self.sent);
			for (at, (from, to, message)) in waiting.into_iter().enumerate() {
				self.timed.insert((self.now, at), (from, to, message));
			}
			while self.now - began <= most {
				while let Some(entry) = self.timed.first_entry() {
					if entry.key().0 > self.now {
						break;
					}
					let (from, to, message) = entry.remove();
					self.deliver_one(from, to, message);
				}
				if done(self) {
					return Some(self.now - began);
				}
				self.pace(PACE);
				if (self.now - began).is_multiple_of(1000) {
					self.tick_now();
				}
			}
			None
		}

		/// A second goes by, and every node does what it does then.
		fn tick(&mut self) {
			self.now += 1000;
			self.tick_now();
		}

		/// Every node does what it does each second.
		fn tick_now(&mut self) {
			let own: Vec<usize> = (0..self.nodes.len())
				.filter(|at| self.nodes[*at].mirror.is_none())
				.collect();
			for at in own {
				let peers = self.peers(at);
				let node = &mut self.nodes[at];
				let outcome = node
					.sync
					.tick(&mut node.chain, &node.pool, &peers, self.now);
				self.act(at, outcome);
			}
		}

		/// So many milliseconds go by, and every node looks at what it
		/// is asking for: as it does between one second and the next.
		fn pace(&mut self, millis: u64) {
			self.now += millis;
			let own: Vec<usize> = (0..self.nodes.len())
				.filter(|at| self.nodes[*at].mirror.is_none())
				.collect();
			for at in own {
				let peers = self.peers(at);
				let node = &mut self.nodes[at];
				let outcome = node.sync.pace(&mut node.chain, &peers, self.now);
				self.act(at, outcome);
			}
		}

		/// The node `at` does what it does as time goes by, with none
		/// having gone by: as it does when what it was to keep is
		/// kept.
		fn wake(&mut self, at: usize) {
			let peers = self.peers(at);
			let node = &mut self.nodes[at];
			let outcome = node
				.sync
				.tick(&mut node.chain, &node.pool, &peers, self.now);
			self.act(at, outcome);
		}

		/// Lets the nodes go on, for `seconds` at the most, until they
		/// all keep to one chain: whether they came to.
		fn settle(&mut self, seconds: usize) -> bool {
			for _ in 0..seconds {
				self.deliver();
				let best = self.nodes[0].chain.best();
				if self.nodes.iter().all(|node| node.chain.best() == best) {
					return true;
				}
				self.tick();
			}
			false
		}

		/// The node `at` makes a block of `transactions` and takes it:
		/// its id.
		fn grow(&mut self, at: usize, transactions: Vec<Transaction>) -> Digest {
			let node = &mut self.nodes[at];
			let block = mined(&node.chain, transactions);
			let id = node.chain.take_header(&block.header, NOW / 1000).unwrap();
			assert_eq!(node.chain.take_body(&id, block.body), Ok(true));
			// The state is kept, as whoever has the chain has it kept.
			let changes: Vec<Keep> = node.chain.changes().into_iter().map(Keep::State).collect();
			node.keep(&changes);
			id
		}
	}

	/// A block of `transactions` after the last of `chain`, on time,
	/// with its work done.
	fn mined(chain: &Chain, transactions: Vec<Transaction>) -> Block {
		let time = BEGAN + 600 * u64::from(chain.height() + 1);
		let mut block = chain.build(transactions, time, [0; 32]).unwrap();
		assert!(chain.mine(&mut block.header, 0, 10_000));
		block
	}

	#[test]
	fn sync_block_crew_not_filled_by_peers_whose_tips_are_low() {
		// A node knows the headers of a few blocks ahead, and not their
		// bodies. Eight peers, the first by their addresses, told of no
		// chain but the first block; the ninth told of the chain ahead.
		// The ninth is the one that has the blocks, and they are to be
		// asked of it: the eight that cannot give them are not to hold
		// every place in the crew of blocks, so that nothing is asked.
		let mut net = Net::new(1);
		let ids: Vec<Digest> = (1..=5u8)
			.map(|memo| net.grow(0, vec![reward(memo)]))
			.collect();
		let theirs = &net.nodes[0].chain;
		let mut chain = Chain::new(network());
		for id in &ids {
			let header = *theirs.header(id).unwrap();
			chain.take_header(&header, NOW / 1000).unwrap();
		}
		assert_eq!(chain.height(), 0);
		let pool = Pool::with_policy(crate::pool::Policy::NONE);
		let mut sync = Sync::new();
		let peers: Vec<(SocketAddr, Cookie)> =
			(0..9).map(|node| (addr(node), [node as u8; 16])).collect();
		for node in 0..8 {
			sync.tips.insert(addr(node), 0);
		}
		sync.tips.insert(addr(8), 5);
		let mut asked = Vec::new();
		for tick in 0..4 {
			let outcome = sync.tick(&mut chain, &pool, &peers, NOW + tick * ASK_AGAIN);
			asked.extend(
				outcome
					.send
					.into_iter()
					.filter(|(_, message)| message.name() == "GET_PARTS")
					.map(|(peer, _)| peer),
			);
		}
		assert!(
			asked.contains(&addr(8)),
			"no block was asked of the peer that has them: asked of {asked:?}, the crew being {:?}",
			sync.crew.peers()
		);
	}

	/// Two chains that part after the second block: the first of five
	/// blocks, which the second node has whole; and the second, of
	/// more work, of seven, whose headers only it is told of by the
	/// ninth peer. The eight before it tell of the last of the first.
	/// The node's chain, and the headers of the second, as told of.
	fn parted_crew() -> (Chain, Vec<Digest>, Vec<(SocketAddr, Cookie)>, Sync) {
		let mut net = Net::new(2);
		for memo in 1..=2 {
			let id = net.grow(0, vec![reward(memo)]);
			let (header, body) = {
				let chain = &net.nodes[0].chain;
				(*chain.header(&id).unwrap(), chain.body(&id).unwrap())
			};
			let chain = &mut net.nodes[1].chain;
			chain.take_header(&header, NOW / 1000).unwrap();
			assert_eq!(chain.take_body(&id, body), Ok(true));
		}
		let theirs: Vec<Digest> = (3..=7u8)
			.map(|memo| net.grow(0, vec![reward(memo)]))
			.collect();
		let ours = (103..=105u8)
			.map(|memo| net.grow(1, vec![reward(memo)]))
			.last();
		let ours = *net.nodes[1].chain.header(&ours.unwrap()).unwrap();
		let theirs: Vec<Header> = (theirs.iter())
			.map(|id| *net.nodes[0].chain.header(id).unwrap())
			.collect();
		let mut chain = std::mem::replace(&mut net.nodes[1].chain, Chain::new(network()));
		assert_eq!(chain.height(), 5);
		let mut pool = Pool::with_policy(crate::pool::Policy::NONE);
		let mut sync = Sync::new();
		let peers: Vec<(SocketAddr, Cookie)> =
			(0..9).map(|node| (addr(node), [node as u8; 16])).collect();
		let tip = |header: Header| Message::Tip {
			echo: [0; 16],
			header,
		};
		for node in 0..8 {
			sync.handle(&mut chain, &mut pool, &peers, addr(node), tip(ours), NOW);
		}
		for header in &theirs {
			sync.handle(&mut chain, &mut pool, &peers, addr(8), tip(*header), NOW);
		}
		assert_eq!(sync.tips.get(&addr(0)), Some(&5));
		assert_eq!(sync.tips.get(&addr(8)), Some(&7));
		let ids = theirs.iter().map(Header::id).collect();
		(chain, ids, peers, sync)
	}

	#[test]
	fn sync_block_crew_not_filled_by_peers_of_another_chain_as_high() {
		// The eight that tell of the node's own chain tell of one as
		// high as the first blocks of the other: yet they have none of
		// those, which are of the other chain, and only the ninth, that
		// told of it, has. That they are high enough is not that they
		// can give them: they are not to fill the crew of blocks so that
		// the one that has them is never asked.
		let (mut chain, ids, peers, mut sync) = parted_crew();
		let pool = Pool::with_policy(crate::pool::Policy::NONE);
		let outcome = sync.tick(&mut chain, &pool, &peers, NOW + ASK_AGAIN);
		let asked: Vec<(SocketAddr, Digest)> = (outcome.send.into_iter())
			.filter_map(|(peer, message)| match message {
				Message::GetParts { id, .. } => Some((peer, id)),
				_ => None,
			})
			.collect();
		assert!(
			asked
				.iter()
				.any(|(peer, id)| *peer == addr(8) && *id == ids[0]),
			"the first block of the other chain was not asked of the one that has it: \
			 its blocks asked of {:?}, the crew being {:?}",
			asked.iter().map(|(peer, _)| *peer).collect::<Vec<_>>(),
			sync.crew.peers()
		);
	}

	#[test]
	fn sync_block_crew_not_filled_by_peers_whose_tips_are_low_when_beginning() {
		// A node with nothing, that is to begin from a proof, knows the
		// headers of nine blocks. Eight peers, the first by their
		// addresses, told of no chain but the first block; the ninth
		// told of all nine. The block that the node is to begin from is
		// asked for of the same crew as any block: and is to be asked
		// of the ninth, that has it, and not wait on the eight for ever.
		let (mut net, ..) = proven(9, true);
		let headers: Vec<Header> = (1..=9)
			.map(|height| {
				let chain = &net.nodes[0].chain;
				*chain.header(&chain.at(height).unwrap()).unwrap()
			})
			.collect();
		let node = &mut net.nodes[1];
		for header in &headers {
			node.chain.take_header(header, NOW / 1000).unwrap();
		}
		assert_eq!(node.chain.height(), 0);
		let peers: Vec<(SocketAddr, Cookie)> =
			(0..9).map(|node| (addr(node), [node as u8; 16])).collect();
		for node in 0..8 {
			net.nodes[1].sync.tips.insert(addr(node), 0);
		}
		net.nodes[1].sync.tips.insert(addr(8), 9);
		let seventh = net.nodes[0].chain.at(7);
		let node = &mut net.nodes[1];
		let mut asked = Vec::new();
		for tick in 0..4 {
			let outcome =
				node.sync
					.tick(&mut node.chain, &node.pool, &peers, NOW + tick * ASK_AGAIN);
			asked.extend(
				outcome
					.send
					.into_iter()
					.filter(|(_, message)| message.name() == "GET_PARTS")
					.map(|(peer, _)| peer),
			);
		}
		let target = node.sync.quick_to.as_ref().map(|quick| quick.target);
		assert_eq!(target, seventh, "the node is to begin from the seventh");
		assert!(
			asked.contains(&addr(8)),
			"the block to begin from was not asked of the peer that has it: asked of {asked:?}, \
			 the crew being {:?}",
			node.sync.crew.peers()
		);
	}

	#[test]
	fn sync_crew_keeps_lates_of_one_that_leaves() {
		// A peer of the crew ran out of time twice. Then nothing is
		// wanted for a while, as at the chain's tip between blocks, and
		// the crew is of none. When something is wanted again and the
		// peer is taken on again, how often it ran out of time is still
		// counted: once more, and it is let go.
		let mut crew = super::Crew::default();
		let peers: Vec<(SocketAddr, Cookie)> =
			(0..3).map(|node| (addr(node), [node as u8; 16])).collect();
		crew.top_up(&peers, super::CREW, |_| true, NOW);
		for _ in 0..super::LATE_MOST - 1 {
			assert!(!crew.late(&addr(0), NOW).0);
		}
		crew.top_up(&peers, super::CREW, |_| false, NOW + 1000);
		assert_eq!(crew.len(), 0);
		crew.top_up(&peers, super::CREW, |_| true, NOW + 600_000);
		assert_eq!(
			crew.lates(&addr(0)),
			super::LATE_MOST - 1,
			"its lates were forgotten when it left the crew"
		);
		assert!(crew.late(&addr(0), NOW + 600_000).0, "not let go");
	}

	#[test]
	fn sync_block_crew_lets_go_of_one_late_at_each_block() {
		// At the chain's tip, a peer tells of each block first and never
		// sends it: it is asked first, runs out of time, and the block
		// comes of another. Between blocks nothing is wanted. At the next
		// block, it is not to be asked first as though it had never run
		// out of time: each block would wait on it for as long as an
		// asking is waited on.
		let mut net = Net::new(1);
		let ids: Vec<Digest> = (1..=4u8)
			.map(|memo| net.grow(0, vec![reward(memo)]))
			.collect();
		let theirs = &net.nodes[0].chain;
		let blocks: Vec<(Header, crate::body::Body)> = (ids.iter())
			.map(|id| (*theirs.header(id).unwrap(), theirs.body(id).unwrap()))
			.collect();
		let mut chain = Chain::new(network());
		let pool = Pool::with_policy(crate::pool::Policy::NONE);
		let mut sync = Sync::new();
		let peers: Vec<(SocketAddr, Cookie)> =
			(0..2).map(|node| (addr(node), [node as u8; 16])).collect();
		let (teller, other) = (addr(0), addr(1));
		let mut now = NOW;
		let mut firsts = Vec::new();
		for (height, (header, body)) in blocks.iter().enumerate() {
			let id = header.id();
			chain.take_header(header, NOW / 1000).unwrap();
			sync.source.insert(id, teller);
			for peer in [teller, other] {
				sync.tips.insert(peer, height as u32 + 1);
			}
			let outcome = sync.tick(&mut chain, &pool, &peers, now);
			let asked = |outcome: &Outcome| {
				(outcome.send.iter())
					.filter(|(_, message)| message.name() == "GET_PARTS")
					.map(|(peer, _)| *peer)
					.collect::<Vec<_>>()
			};
			firsts.push(asked(&outcome).first().copied());
			// It runs out of time, and the block comes of the other.
			now += super::OVER_MOST;
			sync.tick(&mut chain, &pool, &peers, now);
			assert_eq!(chain.take_body(&id, body.clone()), Ok(true));
			now += 1000;
			sync.tick(&mut chain, &pool, &peers, now);
		}
		assert!(
			firsts
				.iter()
				.filter(|first| **first == Some(teller))
				.count()
				< blocks.len(),
			"the peer that never sends was asked first at every block: {firsts:?}"
		);
	}

	#[test]
	fn sync_follows() {
		// A node with a chain, and one with none: the second is told
		// of the first's last header, asks for the headers before it
		// and then for the blocks, and comes to the same chain.
		let mut net = Net::new(2);
		for memo in 1..=9 {
			net.grow(0, vec![reward(memo)]);
		}
		net.grow(0, vec![spending(&[0, 1]), reward(10)]);
		net.announce(0);
		assert!(net.settle(3));
		let (ours, theirs) = (&net.nodes[1], &net.nodes[0]);
		assert_eq!(
			(ours.chain.height(), ours.chain.best()),
			(10, theirs.chain.best())
		);
		assert_eq!(ours.chain.outputs().root(), theirs.chain.outputs().root());
		// It was told to keep each header, each block's transactions,
		// and what each block did to the state, after the block: and
		// the first node nothing.
		let headers = ours
			.kept
			.iter()
			.filter(|keep| matches!(keep, Keep::Header(_)))
			.count();
		let bodies = ours
			.kept
			.iter()
			.filter(|keep| matches!(keep, Keep::Body(..)))
			.count();
		assert_eq!((headers, bodies, ours.kept.len()), (10, 10, 30));
		let states: Vec<(usize, u32)> = ours
			.kept
			.iter()
			.enumerate()
			.filter_map(|(at, keep)| match keep {
				Keep::State(change) => Some((at, change.height)),
				_ => None,
			})
			.collect();
		assert_eq!(
			states.iter().map(|(_, height)| *height).collect::<Vec<_>>(),
			(1..=10).collect::<Vec<_>>()
		);
		for (at, height) in &states {
			let id = ours.chain.at(*height).unwrap();
			let block = |keep: &Keep| matches!(keep, Keep::Body(of, _) if *of == id);
			assert!(ours.kept[..*at].iter().any(block), "block {}", height);
		}
		assert!(theirs.kept.is_empty());
		// Nothing is being asked for any longer.
		assert!(ours.sync.climb.is_none() && ours.sync.fetches.is_empty());
		assert!(ours.sync.source.is_empty());

		// A new block is told of at once: its header goes on from one
		// that is known, and its transactions are asked for.
		let id = net.grow(0, vec![reward(11)]);
		net.announce(0);
		assert!(net.deliver() > 0);
		assert_eq!(net.nodes[1].chain.best(), id);
		// And the node that took it tells its peers in its turn: which
		// know it already.
		assert_eq!(net.nodes[1].kept.len(), 33);
		assert!(net.nodes[0].kept.is_empty());
	}

	#[test]
	fn sync_tells() {
		// A node tells each peer of its last header when it first has
		// the peer, and now and then after: not every second.
		let mut net = Net::new(3);
		net.grow(0, vec![reward(1)]);
		net.tick();
		let tips = |net: &Net| {
			net.sent
				.iter()
				.filter(|(from, _, message)| *from == 0 && message.name() == "TIP")
				.count()
		};
		assert_eq!(tips(&net), 2);
		assert!(net.settle(3));
		assert_eq!(net.nodes[2].chain.height(), 1);
		net.tick();
		assert_eq!(tips(&net), 0);
		net.deliver();
		net.now += TELL_EVERY;
		net.tick();
		assert_eq!(tips(&net), 2);
	}

	#[test]
	fn sync_parted() {
		// Two nodes whose chains parted at the beginning: the one of
		// less work asks for the other's headers from its own height,
		// finds that they do not go on from its own, asks from further
		// back, and takes the other chain.
		let mut net = Net::new(2);
		for memo in 1..=7 {
			net.grow(0, vec![reward(memo)]);
		}
		for memo in 101..=103 {
			net.grow(1, vec![reward(memo)]);
		}
		let theirs = net.nodes[0].chain.best();
		net.announce(0);
		net.announce(1);
		assert!(net.settle(3));
		assert_eq!(net.nodes[1].chain.best(), theirs);
		assert_eq!(net.nodes[1].chain.height(), 7);
		// The node of the greater chain was told of a header that is
		// no higher than its own, and asked for nothing.
		assert!(net.nodes[0].kept.is_empty());
		assert_eq!(net.nodes[0].chain.best(), theirs);
	}

	#[test]
	fn sync_deep() {
		// Chains that part deep under the last header: more than a
		// run of headers back.
		let mut net = Net::new(2);
		for memo in 1..=3 {
			let id = net.grow(0, vec![reward(memo)]);
			let (header, body) = {
				let chain = &net.nodes[0].chain;
				(*chain.header(&id).unwrap(), chain.body(&id).unwrap())
			};
			let chain = &mut net.nodes[1].chain;
			chain.take_header(&header, NOW / 1000).unwrap();
			assert_eq!(chain.take_body(&id, body), Ok(true));
		}
		for memo in 1..=72u32 {
			net.grow(0, vec![reward(memo as u8)]);
		}
		for memo in 1..=70u32 {
			net.grow(1, vec![reward(100 + memo as u8)]);
		}
		assert_eq!(
			(net.nodes[0].chain.height(), net.nodes[1].chain.height()),
			(75, 73)
		);
		let theirs = net.nodes[0].chain.best();
		net.announce(0);
		assert!(net.settle(5));
		assert_eq!(
			(net.nodes[1].chain.best(), net.nodes[1].chain.height()),
			(theirs, 75)
		);
		assert_eq!(
			net.nodes[1].chain.outputs().root(),
			net.nodes[0].chain.outputs().root()
		);
	}

	#[test]
	fn sync_lossy() {
		// With one message in three lost on the way, the nodes still
		// come to one chain: what does not come is asked for again.
		let mut net = Net::new(3);
		net.lost = |count| crate::blake3::hash(&count.to_le_bytes())[0].is_multiple_of(3);
		for memo in 1..=20 {
			net.grow(0, vec![reward(memo)]);
		}
		net.grow(
			0,
			vec![spending(&(0..12).collect::<Vec<u64>>()), reward(21)],
		);
		net.announce(0);
		assert!(net.settle(600));
		for node in &net.nodes {
			assert_eq!(node.chain.height(), 21);
			assert!(node.sync.fetches.is_empty());
		}
	}

	#[test]
	fn sync_parts() {
		// A block whose transactions are more than one run of parts:
		// the runs are asked for one after another.
		let mut net = Net::new(2);
		for memo in 1..=14 {
			net.grow(0, vec![reward(memo)]);
		}
		let id = net.grow(
			0,
			vec![spending(&(0..14).collect::<Vec<u64>>()), spread(15, 600)],
		);
		let bytes = crate::body::pack(&net.nodes[0].chain.body(&id).unwrap(), &[]);
		assert!(bytes.len() > 32 * 1024);
		net.announce(0);
		assert!(net.settle(3));
		assert_eq!(net.nodes[1].chain.best(), id);
		assert!(net.nodes[1].kept.contains(&Keep::Body(id, bytes)));
		// No more are asked for at once than there is room for.
		let mut net = Net::new(2);
		for memo in 1..=14 {
			net.grow(0, vec![reward(memo)]);
		}
		net.announce(0);
		while net.nodes[1].sync.fetches.is_empty() {
			let (from, to, message) = net.sent.pop_front().unwrap();
			let peers = net.peers(to);
			let node = &mut net.nodes[to];
			let outcome = node.sync.handle(
				&mut node.chain,
				&mut node.pool,
				&peers,
				addr(from),
				message,
				NOW,
			);
			net.act(to, outcome);
		}
		assert!(net.nodes[1].sync.fetches.len() <= FETCHES);
		assert!(net.settle(3));
	}

	/// What the node `at` of `net` sends when `message` comes to it
	/// from the node `from`.
	fn answered(net: &mut Net, at: usize, from: usize, message: Message) -> Vec<Message> {
		let peers = net.peers(at);
		let node = &mut net.nodes[at];
		let outcome = match message {
			Message::GetState { .. } => node.serve(&peers, addr(from), &message),
			message => node.sync.handle(
				&mut node.chain,
				&mut node.pool,
				&peers,
				addr(from),
				message,
				NOW,
			),
		};
		node.keep(&outcome.keep);
		node.kept.extend(outcome.keep);
		outcome
			.send
			.into_iter()
			.map(|(_, message)| message)
			.collect()
	}

	#[test]
	fn sync_serves() {
		// What a node answers: the headers of its chain from a height,
		// four to a message, and the parts of a block.
		let mut net = Net::new(2);
		let ids: Vec<Digest> = (1..=10)
			.map(|memo| net.grow(0, vec![reward(memo)]))
			.collect();
		let asked = |from: u32, count: u8| Message::GetHeaders {
			echo: [0; 16],
			from,
			count,
		};
		let sizes = |messages: &[Message]| -> Vec<(u32, usize)> {
			let size = |message: &Message| match message {
				Message::Headers { from, headers, .. } => (*from, headers.len()),
				_ => panic!("not headers"),
			};
			messages.iter().map(size).collect()
		};
		assert_eq!(
			sizes(&answered(&mut net, 0, 1, asked(1, 64))),
			[(1, 4), (5, 4), (9, 2)]
		);
		assert_eq!(sizes(&answered(&mut net, 0, 1, asked(3, 4))), [(3, 4)]);
		assert_eq!(
			sizes(&answered(&mut net, 0, 1, asked(3, 6))),
			[(3, 4), (7, 2)]
		);
		assert_eq!(sizes(&answered(&mut net, 0, 1, asked(7, 8))), [(7, 4)]);
		assert_eq!(sizes(&answered(&mut net, 0, 1, asked(0, 1))), [(0, 1)]);
		// From beyond its chain, one message that says there are none.
		assert_eq!(sizes(&answered(&mut net, 0, 1, asked(11, 64))), [(11, 0)]);
		assert_eq!(
			sizes(&answered(&mut net, 0, 1, asked(u32::MAX, 64))),
			[(u32::MAX, 0)]
		);
		// The echo of each is the cookie that the node it answers gave.
		let answer = answered(&mut net, 0, 1, asked(1, 1));
		assert_eq!(answer[0].chain_echo(), Some(&[1; 16]));
		// The parts of a block: of one that it has not, nothing.
		let parts = |id: Digest, from: u16, count: u16| Message::GetParts {
			echo: [0; 16],
			id,
			tag: 7,
			runs: vec![(from, count)],
		};
		// Each part has the tag that the asking gave, and the first
		// bytes of the hash of the whole.
		let block = net.nodes[0].chain.block(&ids[4]).unwrap();
		let answer = answered(&mut net, 0, 1, parts(ids[4], 0, 16));
		let [
			Message::Part {
				tag,
				check,
				index,
				bytes,
				..
			},
		] = &answer[..]
		else {
			panic!("not one part");
		};
		assert_eq!((*tag, *check, *index), (7, check_of(&block), 0));
		assert_eq!(*bytes, block);
		assert!(answered(&mut net, 0, 1, parts(ids[4], 1, 16)).is_empty());
		assert!(answered(&mut net, 0, 1, parts([9; 32], 0, 16)).is_empty());
		// And to one that is no peer, or no longer one, nothing.
		assert!(answered(&mut net, 0, 5, asked(1, 4)).is_empty());
		assert!(answered(&mut net, 0, 5, parts(ids[4], 0, 16)).is_empty());
		// A message of the peers' is not this one's to take.
		let ping = Message::Ping {
			cookie: [0; 16],
			echo: [0; 16],
		};
		assert!(answered(&mut net, 0, 1, ping).is_empty());
	}

	/// What `message`, from the node `from`, comes to at the node `at`:
	/// the peers struck for it.
	fn struck(net: &mut Net, at: usize, from: usize, message: Message) -> Vec<SocketAddr> {
		let peers = net.peers(at);
		let node = &mut net.nodes[at];
		let outcome = node.sync.handle(
			&mut node.chain,
			&mut node.pool,
			&peers,
			addr(from),
			message,
			NOW,
		);
		node.keep(&outcome.keep);
		node.kept.extend(outcome.keep);
		outcome.strikes
	}

	#[test]
	fn sync_hold_off() {
		// A chain ahead is waited for so long with none of its blocks
		// coming, then mined on: for as long as the node is behind, and
		// though another chain ahead is known of meanwhile. While its
		// blocks come, it is waited for on. And none, none.
		use crate::sync::{HoldOff, Now};
		let mut hold = HoldOff::new(2);
		assert_eq!(hold.limit(), 10_000);
		assert_eq!(hold.ask(false, 5, 0), Now::Mine);
		assert_eq!(hold.ask(true, 5, 0), Now::Wait { first: true });
		assert_eq!(hold.ask(true, 5, 9_999), Now::Wait { first: false });
		// A block came: the wait is from then.
		assert_eq!(hold.ask(true, 6, 9_999), Now::Wait { first: false });
		assert_eq!(hold.ask(true, 6, 19_998), Now::Wait { first: false });
		assert_eq!(hold.ask(true, 6, 19_999), Now::MineAnyway { first: true });
		assert_eq!(hold.ask(true, 6, 30_000), Now::MineAnyway { first: false });
		// A block of its own, or a header more ahead, is nothing to it.
		assert_eq!(hold.ask(true, 7, 30_000), Now::MineAnyway { first: false });
		assert_eq!(hold.ask(false, 7, 30_000), Now::Mine);
		assert_eq!(hold.ask(true, 7, 30_000), Now::Wait { first: true });
		assert_eq!(HoldOff::new(600).limit(), 1_800_000);
	}

	#[test]
	fn sync_behind() {
		// Behind: by a chain of two blocks or more that the node has not;
		// not by one.
		use crate::sync::Behind;
		let mut net = Net::new(2);
		let sync = Sync::new();
		assert_eq!(sync.behind(&net.nodes[1].chain, NOW), Behind::No);
		let first = net.grow(0, vec![reward(1)]);
		let header = *net.nodes[0].chain.header(&first).unwrap();
		net.nodes[1].chain.take_header(&header, NOW / 1000).unwrap();
		assert_eq!(sync.behind(&net.nodes[1].chain, NOW), Behind::No);
		let second = net.grow(0, vec![reward(2)]);
		let header = *net.nodes[0].chain.header(&second).unwrap();
		net.nodes[1].chain.take_header(&header, NOW / 1000).unwrap();
		let behind = Behind::Blocks {
			best: second,
			height: 2,
		};
		assert_eq!(sync.behind(&net.nodes[1].chain, NOW), behind);
	}

	#[test]
	fn sync_strikes() {
		// A header that is no header, told of, is struck against whoever
		// told of it: one that goes on from none known, or is of later
		// than now, is not, as an honest peer may tell of such. And a part
		// of what was asked for that is of another length than the first
		// part said is struck too.
		let mut net = Net::new(3);
		let id = net.grow(0, vec![reward(1)]);
		let header = *net.nodes[0].chain.header(&id).unwrap();
		let tip = |header: Header| Message::Tip {
			echo: [0; 16],
			header,
		};
		let wrong = Header {
			height: header.height + 5,
			..header
		};
		assert_eq!(struck(&mut net, 1, 0, tip(wrong)), [addr(0)]);
		let orphan = Header {
			before: [9; 32],
			..header
		};
		assert!(struck(&mut net, 1, 0, tip(orphan)).is_empty());
		// The block asked for, and a part of another length.
		assert!(struck(&mut net, 1, 0, tip(header)).is_empty());
		let asked = answered(&mut net, 2, 0, tip(header));
		let Some(Message::GetParts { tag, .. }) = asked.first() else {
			panic!("{:?}", asked);
		};
		let part = |length: u32| Message::Part {
			echo: [0; 16],
			tag: *tag,
			check: [1; 8],
			length,
			index: 0,
			bytes: vec![0; 5],
		};
		assert!(struck(&mut net, 2, 0, part(5000)).is_empty());
		assert_eq!(struck(&mut net, 2, 0, part(6000)), [addr(0)]);
	}

	#[test]
	fn sync_flow_out_of_order() {
		// Parts are timed by the threads that take them, before the node
		// is held: so one may be counted after another that came later.
		// It is counted as having come with it, and the rate is still
		// what came in the time.
		let mut flow = Flow::first(None);
		flow.came(1_000);
		flow.came(990);
		assert_eq!(flow.rate, None);
		for at in 0..=super::FLOW_OVER {
			flow.came(1_000 + at);
			flow.came(999 + at);
		}
		let rate = flow.rate.expect("a rate, of a while of parts");
		assert!((1_900..=2_100).contains(&rate), "{rate}");
	}

	#[test]
	fn sync_window_first() {
		// A node that is told how many parts to ask of a peer at once,
		// before anything is known of the way to it, asks for so many:
		// and for no more than a peer is ever asked for, whatever it is
		// told.
		for (told, asks) in [
			(None, WINDOW_FIRST),
			(Some(256), 256),
			(Some(4096), WINDOW_MOST),
		] {
			let mut net = Net::new(2);
			if let Some(told) = told {
				net.nodes[1].sync.budget_first(told);
			}
			let id = net.grow(0, vec![reward(1)]);
			let header = *net.nodes[0].chain.header(&id).unwrap();
			let tip = Message::Tip {
				echo: [0; 16],
				header,
			};
			let asked = answered(&mut net, 1, 0, tip);
			let [Message::GetParts { runs, .. }] = &asked[..] else {
				panic!("not asked for");
			};
			assert_eq!(&runs[..], &[(0, asks)][..], "{:?}", told);
		}
	}

	#[test]
	fn sync_unasked() {
		// What was not asked for is not taken: headers, and parts.
		let mut net = Net::new(3);
		let id = net.grow(0, vec![reward(1)]);
		let header = *net.nodes[0].chain.header(&id).unwrap();
		let headers = Message::Headers {
			echo: [0; 16],
			from: 1,
			headers: vec![header],
		};
		assert!(answered(&mut net, 1, 0, headers.clone()).is_empty());
		assert!(net.nodes[1].chain.header(&id).is_none());
		let part = |tag: u64| Message::Part {
			echo: [0; 16],
			tag,
			check: [1; 8],
			length: 5,
			index: 0,
			bytes: vec![0; 5],
		};
		assert!(answered(&mut net, 1, 0, part(1)).is_empty());
		// With the header told of, its block is asked of the node that
		// told: and parts from another are not taken, nor parts of
		// another thing than the first part said.
		let tip = Message::Tip {
			echo: [0; 16],
			header,
		};
		let asked = answered(&mut net, 1, 0, tip);
		// The first parts are asked for, as many as are asked of a
		// peer that nothing is known of: under a tag.
		let [
			Message::GetParts {
				id: of, tag, runs, ..
			},
		] = &asked[..]
		else {
			panic!("not asked for");
		};
		assert_eq!((*of, &runs[..]), (id, &[(0, WINDOW_FIRST)][..]));
		let tag = *tag;
		answered(&mut net, 1, 2, part(tag));
		assert!(
			net.nodes[1]
				.sync
				.fetches
				.first(&id)
				.unwrap()
				.whole
				.is_none()
		);
		// Nor a part with another tag than the asking gave.
		answered(&mut net, 1, 0, part(tag + (1 << 16)));
		assert!(
			net.nodes[1]
				.sync
				.fetches
				.first(&id)
				.unwrap()
				.whole
				.is_none()
		);
		// Bytes that are not of the hash that they were said to have
		// are no block: it has failed once, and is asked for again,
		// as another thing.
		let again = answered(&mut net, 1, 0, part(tag));
		let [
			Message::GetParts {
				tag: next, runs, ..
			},
		] = &again[..]
		else {
			panic!("not asked for again");
		};
		assert!(*next != tag && runs[0].0 == 0);
		assert_eq!(net.nodes[1].sync.failed[&id], 1);
	}

	#[test]
	fn sync_out_of_turn() {
		// Headers that come before their turn are not taken, and those
		// that are not at the height that they are said to be end the
		// asking.
		let mut net = Net::new(2);
		let ids: Vec<Digest> = (1..=6)
			.map(|memo| net.grow(0, vec![reward(memo)]))
			.collect();
		let header = |at: usize| *net.nodes[0].chain.header(&ids[at]).unwrap();
		let (second, fifth, last) = (header(1), header(4), header(5));
		let asked = answered(
			&mut net,
			1,
			0,
			Message::Tip {
				echo: [0; 16],
				header: last,
			},
		);
		assert!(matches!(
			asked[..],
			[Message::GetHeaders {
				from: 1,
				count: 6,
				..
			}]
		));
		let headers = |from: u32, header| Message::Headers {
			echo: [0; 16],
			from,
			headers: vec![header],
		};
		assert!(answered(&mut net, 1, 0, headers(5, fifth)).is_empty());
		assert_eq!(net.nodes[1].sync.climb.as_ref().unwrap().next, 1);
		assert!(net.nodes[1].chain.header(&ids[4]).is_none());
		answered(&mut net, 1, 0, headers(1, second));
		assert!(net.nodes[1].sync.climb.is_none());
		assert!(net.nodes[1].chain.header(&ids[1]).is_none());
		// A header that is no higher than the node's own chain is not
		// asked after, whatever it goes on from.
		let low = crate::header::Header {
			before: [7; 32],
			height: 0,
			..last
		};
		assert!(
			answered(
				&mut net,
				1,
				0,
				Message::Tip {
					echo: [0; 16],
					header: low
				}
			)
			.is_empty()
		);
		assert!(net.nodes[1].sync.climb.is_none());
	}

	#[test]
	fn sync_climb_not_held_by_drips() {
		// Peers that fill the crew of a climb, and answer each asking
		// with one header that is not the first of the run, sent again
		// and again, keep the asking from ever running out of time: the
		// run is never asked of another, and the climb goes nowhere,
		// though an honest peer that has the chain is there to be asked.
		// So it should not be: an asking whose head never comes runs
		// out of time however much else comes of it, and its peer is
		// let go in the end, and another asked.
		let mut net = Net::new(4);
		for memo in 1..=20 {
			net.grow(3, vec![reward(memo)]);
		}
		let best = net.nodes[3].chain.best();
		let tip = *net.nodes[3].chain.header(&best).unwrap();
		// Two in the crew, and two that drip, which are first among the
		// peers and so are taken into it.
		net.nodes[0].sync.sync_peers = Some(2);
		let peers = net.peers(0);
		let mut now = NOW;
		let mut coming: Vec<(usize, Message)> = [1, 2, 3]
			.into_iter()
			.map(|from| {
				(
					from,
					Message::Tip {
						echo: [0; 16],
						header: tip,
					},
				)
			})
			.collect();
		let mut drips: HashMap<usize, Message> = HashMap::new();
		let mut asked_honest = 0;
		while now < NOW + 60_000 {
			let mut outcome = Outcome::default();
			for (from, message) in std::mem::take(&mut coming) {
				let node = &mut net.nodes[0];
				let had = node.sync.handle(
					&mut node.chain,
					&mut node.pool,
					&peers,
					addr(from),
					message,
					now,
				);
				outcome.send.extend(had.send);
			}
			now += 100;
			let node = &mut net.nodes[0];
			outcome
				.send
				.extend(node.sync.pace(&mut node.chain, &peers, now).send);
			if (now - NOW).is_multiple_of(1000) {
				let ticked = node.sync.tick(&mut node.chain, &node.pool, &peers, now);
				outcome.send.extend(ticked.send);
			}
			// Each that drips sends its one header again, now and then.
			if (now - NOW).is_multiple_of(1500) {
				coming.extend(drips.iter().map(|(from, drip)| (*from, drip.clone())));
			}
			for (to, message) in outcome.send {
				let Message::GetHeaders { from, count, .. } = message else {
					continue;
				};
				match node_of(&to) {
					3 => {
						asked_honest += 1;
						let honest = net.peers(3);
						let node = &mut net.nodes[3];
						let answer = node.sync.handle(
							&mut node.chain,
							&mut node.pool,
							&honest,
							addr(0),
							message,
							now,
						);
						coming.extend(answer.send.into_iter().map(|(_, sent)| (3, sent)));
					}
					drip => {
						let last = from + u32::from(count) - 1;
						let drip_of = Message::Headers {
							echo: [0; 16],
							from: last,
							headers: vec![tip],
						};
						drips.insert(drip, drip_of.clone());
						coming.push((drip, drip_of));
					}
				}
			}
		}
		let climbed = net.nodes[0].sync.climb.as_ref().map(|climb| climb.next);
		let known = net.nodes[0].chain.header(&best).is_some();
		assert!(
			asked_honest > 0 && known,
			"after a minute the honest peer was asked {} times, the climb is at {:?}, \
			 and the last header is known: {}",
			asked_honest,
			climbed,
			known
		);
	}

	/// A climb of node 0 for a chain of twenty blocks that node 3 has,
	/// whose crew of two is filled by nodes 1 and 2, which drip: each
	/// asking of one of them is answered by what `drip` gives, of the
	/// dripper, the run asked (from, count), and how many it has sent
	/// before; and the dripper sends again what `drip` gives every
	/// 1500 ms. After a minute: how many times the honest peer was
	/// asked, where the climb is, and whether the last header is known.
	fn dripped_climb(
		drip: impl Fn(&Net, usize, u32, u8, u32) -> Message,
	) -> (usize, Option<u32>, bool) {
		let mut net = Net::new(4);
		for memo in 1..=20 {
			net.grow(3, vec![reward(memo)]);
		}
		let best = net.nodes[3].chain.best();
		let tip = *net.nodes[3].chain.header(&best).unwrap();
		net.nodes[0].sync.sync_peers = Some(2);
		let peers = net.peers(0);
		let mut now = NOW;
		let mut coming: Vec<(usize, Message)> = [1, 2, 3]
			.into_iter()
			.map(|from| {
				let header = tip;
				let echo = [0; 16];
				(from, Message::Tip { echo, header })
			})
			.collect();
		// What each that drips was last asked, and how many it has sent.
		let mut asked: HashMap<usize, (u32, u8)> = HashMap::new();
		let mut sent: HashMap<usize, u32> = HashMap::new();
		let mut asked_honest = 0;
		while now < NOW + 60_000 {
			let mut outcome = Outcome::default();
			for (from, message) in std::mem::take(&mut coming) {
				let node = &mut net.nodes[0];
				let had = node.sync.handle(
					&mut node.chain,
					&mut node.pool,
					&peers,
					addr(from),
					message,
					now,
				);
				outcome.send.extend(had.send);
			}
			now += 100;
			let node = &mut net.nodes[0];
			outcome
				.send
				.extend(node.sync.pace(&mut node.chain, &peers, now).send);
			if (now - NOW).is_multiple_of(1000) {
				let ticked = node.sync.tick(&mut node.chain, &node.pool, &peers, now);
				outcome.send.extend(ticked.send);
			}
			let mut answer = |net: &Net,
			                  asked: &HashMap<usize, (u32, u8)>,
			                  dripper: usize,
			                  coming: &mut Vec<(usize, Message)>| {
				let Some((from, count)) = asked.get(&dripper).copied() else {
					return;
				};
				let nth = sent.entry(dripper).or_default();
				coming.push((dripper, drip(net, dripper, from, count, *nth)));
				*nth += 1;
			};
			if (now - NOW).is_multiple_of(1500) {
				for dripper in [1, 2] {
					answer(&net, &asked, dripper, &mut coming);
				}
			}
			for (to, message) in outcome.send {
				let Message::GetHeaders { from, count, .. } = message else {
					continue;
				};
				match node_of(&to) {
					3 => {
						asked_honest += 1;
						let honest = net.peers(3);
						let node = &mut net.nodes[3];
						let answer = node.sync.handle(
							&mut node.chain,
							&mut node.pool,
							&honest,
							addr(0),
							message,
							now,
						);
						coming.extend(answer.send.into_iter().map(|(_, sent)| (3, sent)));
					}
					dripper => {
						asked.insert(dripper, (from, count));
						answer(&net, &asked, dripper, &mut coming);
					}
				}
			}
		}
		let climbed = net.nodes[0].sync.climb.as_ref().map(|climb| climb.next);
		let known = net.nodes[0].chain.header(&best).is_some();
		(asked_honest, climbed, known)
	}

	/// The header of node 3's chain at the height `height`.
	fn header_at(net: &Net, height: u32) -> Header {
		let chain = &net.nodes[3].chain;
		let mut id = chain.best();
		loop {
			let header = *chain.header(&id).unwrap();
			if header.height == height {
				return header;
			}
			id = header.before;
		}
	}

	#[test]
	fn sync_climb_not_held_by_drips_from_new_heights() {
		// The same, but each drip is at a height of the run that the
		// dripper has not sent before: so that it is no message sent
		// again, and its headers are new, and they are not those that the
		// climb waits on. However new what comes of an asking is, an
		// asking whose head never comes runs out of time.
		let (asked_honest, climbed, known) = dripped_climb(|net, _, from, count, nth| {
			let last = from + u32::from(count) - 1;
			// (From the last down, and never the first of the run.)
			let first = last - nth % (u32::from(count) - 1);
			let tip = header_at(net, 20);
			Message::Headers {
				echo: [0; 16],
				from: first,
				headers: vec![tip],
			}
		});
		assert!(
			asked_honest > 0 && known,
			"after a minute the honest peer was asked {} times, the climb is at {:?}, \
			 and the last header is known: {}",
			asked_honest,
			climbed,
			known
		);
	}

	#[test]
	fn sync_climb_not_held_by_empty_drips() {
		// The same, but each drip is an empty message, at a height
		// within the run past its first: which says that the dripper's
		// chain ends there, which is still past where the climb is, and
		// has no headers to be kept or weighed at all. It holds the
		// asking off its time no less, though nothing came of it.
		let (asked_honest, climbed, known) =
			dripped_climb(|_, _, from, count, _| Message::Headers {
				echo: [0; 16],
				from: from + u32::from(count) - 1,
				headers: Vec::new(),
			});
		assert!(
			asked_honest > 0 && known,
			"after a minute the honest peer was asked {} times, the climb is at {:?}, \
			 and the last header is known: {}",
			asked_honest,
			climbed,
			known
		);
	}

	#[test]
	fn sync_climb_not_held_by_drips_after_a_true_head() {
		// The same, but each dripper first sends one full message of
		// true headers, the first at the head of the run and the second
		// after it, so that something of each asking was taken in time;
		// and then drips. An asking that brought something once, and
		// then nothing that the climb can take, runs out of time all
		// the same, and its peer is let go in the end.
		let (asked_honest, climbed, known) = dripped_climb(|net, dripper, from, count, nth| {
			if nth == 0 {
				let first = from + crate::message::MAX_HEADERS as u32 * (dripper as u32 - 1);
				let headers = (first..first + crate::message::MAX_HEADERS as u32)
					.map(|height| header_at(net, height))
					.collect();
				return Message::Headers {
					echo: [0; 16],
					from: first,
					headers,
				};
			}
			Message::Headers {
				echo: [0; 16],
				from: from + u32::from(count) - 1,
				headers: vec![header_at(net, 20)],
			}
		});
		// (The true headers were taken: the climb went past them.)
		assert!(climbed.is_none_or(|next| next > 2 * crate::message::MAX_HEADERS as u32));
		assert!(
			asked_honest > 0 && known,
			"after a minute the honest peer was asked {} times, the climb is at {:?}, \
			 and the last header is known: {}",
			asked_honest,
			climbed,
			known
		);
	}

	#[test]
	fn sync_climb_first_headers_lost_not_late() {
		// An honest peer on a way that loses a datagram now and then:
		// of its answer to the first asking of each run, the first
		// message is lost, and the rest come. Its answer was heard, and
		// so it is asked again at no cost: it is not held to have run
		// out of time, as one that sent nothing is, nor let go for it.
		let mut net = Net::new(4);
		for memo in 1..=20 {
			net.grow(3, vec![reward(memo)]);
		}
		let best = net.nodes[3].chain.best();
		let tip = *net.nodes[3].chain.header(&best).unwrap();
		let peers = net.peers(0);
		let mut now = NOW;
		let echo = [0; 16];
		let mut coming = vec![Message::Tip { echo, header: tip }];
		let mut runs: std::collections::HashSet<u32> = Default::default();
		let mut lates = 0;
		while now < NOW + 30_000 {
			let mut outcome = Outcome::default();
			for message in std::mem::take(&mut coming) {
				let node = &mut net.nodes[0];
				let (chain, pool) = (&mut node.chain, &mut node.pool);
				let had = node.sync.handle(chain, pool, &peers, addr(1), message, now);
				outcome.send.extend(had.send);
			}
			now += 100;
			let node = &mut net.nodes[0];
			outcome
				.send
				.extend(node.sync.pace(&mut node.chain, &peers, now).send);
			if (now - NOW).is_multiple_of(1000) {
				let ticked = node.sync.tick(&mut node.chain, &node.pool, &peers, now);
				outcome.send.extend(ticked.send);
			}
			let climb = node.sync.climb.as_ref();
			lates = lates.max(climb.map_or(0, |climb| climb.crew.lates(&addr(1))));
			for (to, message) in outcome.send {
				let Message::GetHeaders { from, .. } = message else {
					continue;
				};
				assert_eq!(to, addr(1));
				// (Node 3 answers for the peer: it has the chain.)
				let honest = net.peers(3);
				let node = &mut net.nodes[3];
				let (chain, pool) = (&mut node.chain, &mut node.pool);
				let answer = node
					.sync
					.handle(chain, pool, &honest, addr(0), message, now);
				let mut answer = answer.send.into_iter().map(|(_, sent)| sent);
				if runs.insert(from) {
					answer.next();
				}
				coming.extend(answer);
			}
		}
		let known = net.nodes[0].chain.header(&best).is_some();
		assert!(known, "the last header is not known");
		assert_eq!(
			lates, 0,
			"the peer was held to have run out of time for a datagram lost"
		);
	}

	#[test]
	fn sync_spurns() {
		// A block whose transactions never hold is asked for some
		// times, and then is wanted no longer: nor is what is after it.
		let mut net = Net::new(2);
		let first = net.grow(0, vec![reward(1)]);
		let second = net.grow(0, vec![reward(2)]);
		let (one, two) = {
			let chain = &net.nodes[0].chain;
			(
				*chain.header(&first).unwrap(),
				*chain.header(&second).unwrap(),
			)
		};
		// The node that has them sends, for the first, the body of
		// another block: which is a body, and of the hash that it
		// says, and not that block's.
		let wrong = crate::body::pack(&crate::body::Body::of(&[reward(9)]), &[]);
		let part = |tag: u64| Message::Part {
			echo: [0; 16],
			tag,
			check: check_of(&wrong),
			length: wrong.len() as u32,
			index: 0,
			bytes: wrong.clone(),
		};
		for header in [one, two] {
			answered(
				&mut net,
				1,
				0,
				Message::Tip {
					echo: [0; 16],
					header,
				},
			);
		}
		for failed in 1..=TRIES {
			assert!(net.nodes[1].sync.fetches.has(&first));
			let tag = net.nodes[1].sync.fetches.first(&first).unwrap().tagged();
			// Each time, a strike against the peer that sent it.
			assert_eq!(struck(&mut net, 1, 0, part(tag)), [addr(0)]);
			// The last time, it is spurned: with nothing against it
			// when it is wanted again.
			let counted = net.nodes[1].sync.failed.get(&first).copied();
			assert_eq!(counted, Some(failed).filter(|failed| *failed < TRIES));
		}
		let node = &net.nodes[1];
		assert!(node.sync.spurned.contains_key(&first));
		assert!(!node.sync.fetches.has(&first));
		let spurned = node.sync.spurned.keys().copied().collect();
		assert!(node.chain.wanted(4, &spurned).is_empty());
		assert_eq!(node.chain.height(), 0);
		// It was told to keep the headers, and no transactions: which
		// were never taken for the block's, as they were not what its
		// header says, so that there was nothing to forget.
		let forgets = node
			.kept
			.iter()
			.filter(|keep| **keep == Keep::Forget(first))
			.count();
		assert_eq!((forgets, node.kept.len()), (0, 2));
	}

	#[test]
	fn sync_withheld() {
		// A node that tells of a chain of more work, and sends its
		// headers and none of its blocks, keeps no node from a chain of
		// less work whose blocks do come: which is taken meanwhile,
		// with nothing passed over first.
		let mut net = Net::new(3);
		for memo in 1..=5 {
			net.grow(0, vec![reward(memo)]);
		}
		let lesser: Vec<Digest> = (101..=102)
			.map(|memo| net.grow(1, vec![reward(memo)]))
			.collect();
		let heavy = net.nodes[0].chain.best();
		net.meddle = Some(Box::new(|from, _, message, _| {
			let withheld = from == 0 && matches!(message, Message::Part { .. });
			(!withheld).then_some(0)
		}));
		net.announce(0);
		net.deliver();
		// The headers of the greater chain are known, and its blocks
		// are asked for: and then the other is told of.
		assert!(net.nodes[2].chain.header(&heavy).is_some());
		assert_eq!(net.nodes[2].chain.height(), 0);
		net.announce(1);
		for _ in 0..5 {
			net.deliver();
			net.tick();
		}
		let node = &net.nodes[2];
		assert_eq!((node.chain.height(), node.chain.best()), (2, lesser[1]));
		assert!(node.sync.spurned.is_empty());
		// The blocks of the greater chain are wanted still, and it is
		// gone over to when they come.
		assert!(!node.sync.fetches.is_empty());
		net.meddle = None;
		assert!(net.settle(60));
		assert_eq!(net.nodes[2].chain.best(), heavy);
	}

	#[test]
	fn sync_climbs_apart() {
		// Whether the other chain is lower than the headers that came
		// of the greater, or higher: when the peer that told of it is
		// found to be of another chain by the headers that it sends.
		climbs_apart(2);
		climbs_apart(5);
	}

	fn climbs_apart(blocks: u8) {
		// A node that sends some of the headers of a chain of more
		// work, and then no more of them, keeps no node from the
		// headers of another chain: which are asked of the peer that
		// told of it, beside those, and its blocks taken.
		let mut net = Net::new(3);
		for memo in 1..=8 {
			net.grow(0, vec![reward(memo)]);
		}
		let mut lesser: Vec<Digest> = (1..=blocks)
			.map(|memo| net.grow(1, vec![reward(100 + memo)]))
			.collect();
		let height = u32::from(blocks);
		let heavy = net.nodes[0].chain.best();
		net.meddle = Some(Box::new(|from, _, message, _| {
			let lost = match message {
				Message::Headers { from: first, .. } => *first > 4,
				Message::Part { .. } => true,
				_ => false,
			};
			(from != 0 || !lost).then_some(0)
		}));
		net.announce(0);
		net.deliver();
		let node = &net.nodes[2];
		let fourth = net.nodes[0].chain.at(4).unwrap();
		assert!(node.chain.header(&fourth).is_some() && node.chain.header(&heavy).is_none());
		assert!(node.sync.climb.is_some() && node.sync.apart.is_empty());
		net.announce(1);
		for _ in 0..5 {
			net.deliver();
			net.tick();
		}
		let node = &net.nodes[2];
		assert_eq!(
			(node.chain.height(), node.chain.best()),
			(height, lesser[blocks as usize - 1])
		);
		// The headers of the greater chain are asked for still: and its
		// being told of again takes nothing from the other, which is
		// gone on with.
		assert!(node.sync.climb.is_some() && node.sync.apart.is_empty());
		net.announce(0);
		lesser.push(net.grow(1, vec![reward(120)]));
		net.announce(1);
		net.deliver();
		let node = &net.nodes[2];
		assert_eq!(
			(node.chain.height(), node.chain.best()),
			(height + 1, lesser[blocks as usize])
		);
		assert!(node.chain.header(&heavy).is_none());
		// And when the rest of them come, and the blocks, the greater
		// chain is gone over to.
		net.meddle = None;
		assert!(net.settle(60));
		assert_eq!(net.nodes[2].chain.best(), heavy);
	}

	#[test]
	fn sync_announced_named() {
		// An announcement comes whole with the certificate of a name
		// under a name after it, as a wallet that is reached by such a
		// name announces it: and nothing longer does.
		let named = crate::sealed::ANNOUNCE_LEN + crate::subname::CERT_LEN;
		let fetched = |length: usize| {
			let mut net = Net::new(2);
			let bytes = vec![7u8; length];
			let hash = super::Object::Announce.hash(&bytes);
			let peers = net.peers(1);
			let node = &mut net.nodes[1];
			let kind = (super::Object::Announce, &hash);
			let asked = node.sync.fetch_object(&peers, kind, Some(addr(0)), NOW);
			let mut asks: VecDeque<Message> = asked.send.into_iter().map(|(_, ask)| ask).collect();
			let mut whole = Vec::new();
			while let Some(Message::GetObject { tag, runs, .. }) = asks.pop_front() {
				let mut given = Outcome::default();
				let of = (tag, check_of(&bytes));
				parts_of(&mut given, (addr(1), [0; 16]), of, &bytes, &runs);
				for (_, part) in given.send {
					let outcome = node.sync.handle(
						&mut node.chain,
						&mut node.pool,
						&peers,
						addr(0),
						part,
						NOW,
					);
					whole.extend(outcome.objects);
					asks.extend(outcome.send.into_iter().map(|(_, ask)| ask));
				}
			}
			(whole, bytes, hash)
		};
		let (whole, bytes, hash) = fetched(named);
		assert_eq!(whole, [(super::Object::Announce, hash, bytes, addr(0))]);
		assert!(fetched(named + 1).0.is_empty());
	}

	#[test]
	fn sync_objects_bounded() {
		// A host that offers sealed messages without end, each another,
		// and sends none of them: the node asks it for so many at once,
		// from whatever port it offers them, and no more.
		use super::{Object, SEALED_EACH, SEALED_MOST, STEPS_BYTES, STEPS_MOST};
		let mut net = Net::new(20);
		let mut peers = net.peers(1);
		let other_port = SocketAddr::new(addr(0).ip(), 4747);
		let cookie = peers.iter().find(|(at, _)| *at == addr(0)).unwrap().1;
		peers.push((other_port, cookie));
		let node = &mut net.nodes[1];
		let ask = |node: &mut Node, peers: &[_], (object, at): (Object, u32), of| {
			let hash = object.hash(&at.to_le_bytes());
			let asked = node.sync.fetch_object(peers, (object, &hash), of, NOW);
			!asked.send.is_empty()
		};
		let of_port = |at: u32| [addr(0), other_port][at as usize % 2];
		let asked = (0..2 * SEALED_EACH as u32)
			.filter(|at| ask(node, &peers, (Object::Sealed, *at), Some(of_port(*at))))
			.count();
		assert_eq!(asked, SEALED_EACH);
		// Of many hosts, as many as there is room for of the kind: and then,
		// of a host that has fewer than another, all the same, for the first
		// of the host that has the most.
		let mut at = 1000;
		for host in 2..19 {
			for _ in 0..SEALED_EACH {
				ask(node, &peers, (Object::Sealed, at), Some(addr(host)));
				at += 1;
			}
		}
		let sealed = |node: &Node| node.sync.of_kind(Object::Sealed).count();
		assert_eq!(sealed(node), SEALED_MOST);
		assert!(ask(node, &peers, (Object::Sealed, at), Some(addr(19))));
		assert_eq!(sealed(node), SEALED_MOST);
		// And the node's own consensus file, and what is of another kind,
		// are asked for all the same.
		assert!(ask(node, &peers, (Object::File, 1), None));
		assert!(ask(node, &peers, (Object::Step, 1), Some(addr(2))));
		assert!(ask(node, &peers, (Object::Announce, 1), Some(addr(2))));

		// Steps of ways: each as long as its first part says, and nothing
		// until one has come. As many are asked for as there is room for.
		let mut net = Net::new(20);
		let peers = net.peers(1);
		let node = &mut net.nodes[1];
		let of = |at: u32| Some(addr(2 + at as usize % 18));
		// (And then by turns, the host that has the most giving way: but no
		// more are asked for at once than there is room for.)
		let asked = (0..2 * STEPS_MOST as u32)
			.filter(|at| ask(node, &peers, (Object::Step, *at), of(*at)))
			.count();
		assert!(asked >= STEPS_MOST);
		assert_eq!(node.sync.objects.len(), STEPS_MOST);
		// But not more bytes than so many, as far as they are known.
		let step = crate::way::MAX_STEP;
		let fill = STEPS_BYTES / step;
		let gone: Vec<Digest> = node.sync.objects.keys().skip(fill).copied().collect();
		for hash in gone {
			node.sync.object_out(&hash);
		}
		let hashes: Vec<Digest> = node.sync.objects.keys().copied().collect();
		for hash in &hashes {
			let fetch = node.sync.objects.get_mut(hash).unwrap();
			fetch.whole = Some((Default::default(), step as u32));
			node.sync.object_said(hash, step as u32);
		}
		// One whose first part says that it is longer than there is room
		// for: room is made of the host that has the most, by its oldest,
		// this one's having fewer; and no more bytes are to come than so
		// many, as far as they are known.
		let left = STEPS_BYTES - fill * step;
		for length in [left + 1, left] {
			let bytes = vec![length as u8; length];
			let hash = Object::Step.hash(&bytes);
			let kind = (Object::Step, &hash);
			let asked = node.sync.fetch_object(&peers, kind, Some(addr(0)), NOW);
			let Some((_, Message::GetObject { tag, runs, .. })) = asked.send.first() else {
				panic!("not asked for");
			};
			let mut given = Outcome::default();
			parts_of(
				&mut given,
				(addr(1), [0; 16]),
				(*tag, check_of(&bytes)),
				&bytes,
				runs,
			);
			let part = given.send.swap_remove(0).1;
			let (chain, pool) = (&mut node.chain, &mut node.pool);
			node.sync.handle(chain, pool, &peers, addr(0), part, NOW);
			assert!(node.sync.objects.contains_key(&hash), "{length}");
			assert!(node.sync.object_bytes(Object::Step) <= STEPS_BYTES);
		}
		// And of a host that has few, by turns.
		assert!(ask(node, &peers, (Object::Step, 1 << 20), Some(addr(0))));
	}

	#[test]
	fn sync_steps_said_long_by_a_few_hosts_keep_no_other_step_from_coming() {
		// A few hosts tell of steps of ways, no more each than one host
		// is asked for at once, and send of each the first part alone:
		// which says that the step is as long as one may be, whatever it
		// was told of as. So as many bytes are to come, as far as it is
		// known, as all the steps that are asked for may be. The step
		// that another host tells of is asked for all the same, and
		// comes: an opening, which is of two parts, that a part of was
		// lost on its way.
		use super::{Object, STEPS_BYTES, STEPS_EACH};
		let mut net = Net::new(20);
		let peers = net.peers(1);
		let node = &mut net.nodes[1];
		let step = crate::way::MAX_STEP;
		let (fill, left) = (STEPS_BYTES / step, STEPS_BYTES % step);
		let many = fill + usize::from(left > 0);
		let few = many.div_ceil(STEPS_EACH);
		for at in 0..many {
			let hash = Object::Step.hash(&(at as u32).to_le_bytes());
			let of = Some(addr(2 + at % few));
			node.sync
				.fetch_object(&peers, (Object::Step, &hash), of, NOW);
		}
		// What the first part of each said that it is: the last of them
		// as long as there is room left for.
		let hashes: Vec<Digest> = node.sync.objects.keys().copied().collect();
		for (at, hash) in hashes.iter().enumerate() {
			let length = if at < fill { step } else { left } as u32;
			let fetch = node.sync.objects.get_mut(hash).unwrap();
			fetch.whole = Some((Default::default(), length));
			node.sync.object_said(hash, length);
		}
		let bytes = vec![7u8; crate::onion::HELLO_LEN];
		let hash = Object::Step.hash(&bytes);
		let other = addr(19);
		let kind = (Object::Step, &hash);
		let asked = node.sync.fetch_object(&peers, kind, Some(other), NOW);
		let mut asks: VecDeque<Message> = asked.send.into_iter().map(|(_, ask)| ask).collect();
		let mut whole = Vec::new();
		while let Some(Message::GetObject { tag, runs, .. }) = asks.pop_front() {
			let mut given = Outcome::default();
			let of = (tag, check_of(&bytes));
			parts_of(&mut given, (addr(1), [0; 16]), of, &bytes, &runs);
			for (_, part) in given.send {
				let (chain, pool) = (&mut node.chain, &mut node.pool);
				let outcome = node.sync.handle(chain, pool, &peers, other, part, NOW);
				whole.extend(outcome.objects);
				asks.extend(outcome.send.into_iter().map(|(_, ask)| ask));
			}
		}
		assert!(
			whole == [(Object::Step, hash, bytes, other)],
			"the step of another host does not come, {} hosts having said of {} steps that they are as long as all may be",
			few,
			many
		);
	}

	#[test]
	fn sync_file_silent() {
		// A peer that sends nothing of a consensus file is asked for it
		// twice, and no more: the next peer is asked then, and not
		// after as long as a block is waited for.
		let mut net = Net::new(4);
		let hash = super::Object::File.hash(b"mode init");
		let peers = net.peers(1);
		let node = &mut net.nodes[1];
		let asked = node.sync.fetch_file(&peers, &hash, 0, NOW);
		let of = |asked: &Outcome| match &asked.send[..] {
			[(peer, Message::GetObject { .. })] => *peer,
			other => panic!("{other:?}"),
		};
		let first = of(&asked);
		let (mut now, mut again) = (NOW, 0);
		while node.sync.objects.contains_key(&hash) {
			now += PACE;
			let outcome = node.sync.pace(&mut node.chain, &peers, now);
			again += outcome.send.len();
			assert!(outcome.send.iter().all(|(peer, _)| *peer == first));
			assert!(now - NOW <= super::FILE_TRIES as u64 * ASK_AGAIN + PACE);
		}
		assert_eq!(again as u32, super::FILE_TRIES - 1);
		assert_eq!(node.sync.due(now), None);
		// Whoever wants it asks again: the next peer is asked.
		let asked = node.sync.fetch_file(&peers, &hash, 1, now);
		assert_ne!(of(&asked), first);
	}

	#[test]
	fn sync_file_dripped() {
		// A peer that sends a consensus file a part at a time, each
		// just before it would be asked for again, so that something of
		// it is always coming: it is asked for the file no longer when
		// that has been too long, and the next peer is asked.
		let mut net = Net::new(4);
		let bytes = vec![b'#'; 200_000];
		let hash = super::Object::File.hash(&bytes);
		let count = u64::from(crate::message::parts(bytes.len() as u32));
		let peers = net.peers(1);
		let node = &mut net.nodes[1];
		let asked = node.sync.fetch_file(&peers, &hash, 0, NOW);
		let (first, mut ask) = match asked.send.into_iter().next() {
			Some((peer, Message::GetObject { tag, runs, .. })) => (peer, (tag, runs)),
			other => panic!("{other:?}"),
		};
		// The parts of what was last asked for, one at a time.
		let parts = |(tag, runs): &(u64, Vec<Run>)| -> VecDeque<Message> {
			let mut given = Outcome::default();
			let of = (*tag, check_of(&bytes));
			parts_of(&mut given, (addr(1), [0; 16]), of, &bytes, runs);
			given.send.into_iter().map(|(_, part)| part).collect()
		};
		let mut coming = parts(&ask);
		let (mut now, mut came, mut whole) = (NOW, 0, false);
		while node.sync.objects.contains_key(&hash) {
			now += PACE;
			let mut sent = Vec::new();
			if (now - NOW).is_multiple_of(1_900)
				&& let Some(part) = coming.pop_front()
			{
				let outcome =
					node.sync
						.handle(&mut node.chain, &mut node.pool, &peers, first, part, now);
				whole |= !outcome.objects.is_empty();
				sent.extend(outcome.send);
				came += 1;
			}
			sent.extend(node.sync.pace(&mut node.chain, &peers, now).send);
			for (peer, message) in sent {
				assert_eq!(peer, first);
				if let Message::GetObject { tag, runs, .. } = message {
					ask = (tag, runs);
					coming = parts(&ask);
				}
			}
			assert!(now - NOW <= OVER_MOST + count * super::OBJECT_PART + PACE);
		}
		// (Parts came all the while, and not all of them: it was not
		// for nothing coming that it was let go.)
		assert!(!whole && came >= 15 && came < count, "{came} {count}");
		assert!(now - NOW >= OVER_MOST);
		let asked = node.sync.fetch_file(&peers, &hash, 1, now);
		assert!(matches!(&asked.send[..], [(peer, _)] if *peer != first));
	}

	#[test]
	fn sync_file_not_pinned_to_one_peer() {
		// As many consensus files as there are peers are wanted, and
		// none comes: each is asked for in turn, round after round. Each
		// is to be asked of another peer each time, and not of the same
		// one every round, as it would be if the turn were one for all:
		// one that has a file would then never be asked for it.
		let mut net = Net::new(5);
		let peers = net.peers(1);
		let hashes: Vec<Digest> = (0..peers.len() as u8)
			.map(|at| super::Object::File.hash(&[at]))
			.collect();
		let node = &mut net.nodes[1];
		let mut of_first = std::collections::HashSet::new();
		for round in 0..peers.len() {
			for hash in &hashes {
				let asked = node.sync.fetch_file(&peers, hash, round as u32, NOW);
				let [(peer, Message::GetObject { .. })] = &asked.send[..] else {
					panic!("not asked: {:?}", asked.send);
				};
				if hash == &hashes[0] {
					of_first.insert(*peer);
				}
				// It does not come: it is asked for no longer.
				node.sync.object_out(hash);
			}
		}
		assert_eq!(
			of_first.len(),
			peers.len(),
			"the first file was not asked of every peer in turn: {of_first:?}"
		);
	}

	#[test]
	fn sync_file_voted_by_the_id_of_what_a_peer_has_strikes_no_honest_peer() {
		// A miner votes for a consensus file by whatever hash it will:
		// as the id of a block of the chain, or of a transaction of the
		// pools. The node asks a peer for the file of that hash, as it
		// does every file that is voted for and not had: and the peer,
		// which is honest, sends what it has by that id, the asking not
		// saying of what kind it is. That is no file of that hash, and
		// is not held: but the peer did what every honest peer does, and
		// is not to be struck for it. Else one vote has every node
		// strike each of its peers in turn, for as long as the vote is
		// counted, and ban them all.
		let mut net = settled(2);
		let block = net.nodes[0].chain.best();
		let pooled = net.submit(0, spending(&[0])).unwrap();
		for (hash, what) in [(block, "a block"), (pooled, "a transaction of its pool")] {
			// (The peer has something by that id, which is no file.)
			let peer = &net.nodes[0];
			assert!(peer.chain.block(&hash).is_some() || peer.pool.get(&hash).is_some());
			let peers = net.peers(1);
			let asked = net.nodes[1].sync.fetch_file(&peers, &hash, 0, NOW);
			assert!(matches!(&asked.send[..], [(_, Message::GetObject { .. })]));
			let mut asks: VecDeque<Message> = asked.send.into_iter().map(|(_, ask)| ask).collect();
			let (mut strikes, mut files) = (Vec::new(), Vec::new());
			while let Some(ask) = asks.pop_front() {
				if !matches!(ask, Message::GetObject { .. }) {
					continue;
				}
				// What the peer answers, the node takes.
				for part in answered(&mut net, 0, 1, ask) {
					let node = &mut net.nodes[1];
					let outcome = node.sync.handle(
						&mut node.chain,
						&mut node.pool,
						&peers,
						addr(0),
						part,
						NOW,
					);
					strikes.extend(outcome.strikes);
					files.extend(outcome.objects);
					asks.extend(outcome.send.into_iter().map(|(_, ask)| ask));
				}
			}
			// It is no file, and is taken for none.
			assert!(files.is_empty());
			assert!(
				strikes.is_empty(),
				"the honest peer was struck for sending {what} that it has by the id \
				 that a miner voted for as a file: {strikes:?}"
			);
		}
	}

	#[test]
	fn sync_due() {
		// A node that asks for nothing has nothing to look at until
		// something comes: one that asks for a block is to look when
		// the asking is over, and no later than it runs out of time;
		// and when the block has come, has nothing to look at again.
		let mut net = Net::new(2);
		assert_eq!(net.nodes[1].sync.due(NOW), None);
		let id = net.grow(0, vec![reward(1)]);
		let header = *net.nodes[0].chain.header(&id).unwrap();
		let tip = Message::Tip {
			echo: [0; 16],
			header,
		};
		let asked = answered(&mut net, 1, 0, tip);
		assert!(matches!(asked[..], [Message::GetParts { .. }]));
		let node = &net.nodes[1];
		let late = node.sync.fetches.out.values().map(|pull| pull.due).min();
		let due = node.sync.due(NOW);
		assert!(
			due.is_some_and(|due| due > NOW) && due <= late,
			"{:?} {:?}",
			due,
			late
		);
		// (While nothing of it has come, it is not looked at every so
		// often: which is how a node that waits wakes seldom.)
		assert!(due.unwrap() >= NOW + 10 * PACE);
		net.announce(0);
		assert!(net.settle(3));
		assert_eq!(net.nodes[1].sync.due(net.now), None);
	}

	#[test]
	fn sync_progress() {
		// A node that is behind tells how far it has come: at once,
		// and then when it has come further, no oftener than every so
		// often; and nothing when it is behind no longer.
		let mut net = Net::new(2);
		for memo in 1..=9 {
			net.grow(0, vec![reward(memo)]);
		}
		let progress = |net: &mut Net| {
			let (now, node) = (net.now, &mut net.nodes[1]);
			node.sync.progress(&node.chain, now)
		};
		assert_eq!(progress(&mut net), None);
		// The headers come, and none of the blocks.
		net.meddle = Some(Box::new(|_, _, message, _| {
			(!matches!(message, Message::Part { .. })).then_some(0)
		}));
		net.announce(0);
		net.deliver();
		let behind = super::Progress {
			blocks: Some((0, 9)),
			..super::Progress::default()
		};
		assert_eq!(progress(&mut net), Some(behind));
		assert_eq!(progress(&mut net), None);
		// A header more is told of, and does not come: that it is
		// behind in headers is told at once, though no time has gone.
		net.meddle = Some(Box::new(|_, _, message, _| {
			(!matches!(message, Message::Part { .. } | Message::Headers { .. })).then_some(0)
		}));
		net.grow(0, vec![reward(10)]);
		net.grow(0, vec![reward(11)]);
		net.announce(0);
		net.deliver();
		// (From the nine that it has: those are not asked for again.)
		let told = progress(&mut net).expect("told at once");
		assert_eq!((told.headers, told.blocks), (Some((9, 11)), Some((0, 9))));
		assert_eq!(progress(&mut net), None);
		net.now += super::TOLD_EVERY;
		assert_eq!(progress(&mut net), None);
		// The blocks come: all of them, and it is behind no longer.
		net.meddle = None;
		assert!(net.settle(30));
		assert_eq!(net.nodes[1].chain.height(), 11);
		assert_eq!(progress(&mut net), None);
	}

	/// A net of `nodes` nodes that all keep to one chain, of three
	/// blocks, each of which paid the tests' key what a block is
	/// given.
	fn settled(nodes: usize) -> Net {
		let mut net = Net::new(nodes);
		for memo in 1..=3 {
			net.grow(0, vec![reward(memo)]);
		}
		net.announce(0);
		assert!(net.settle(3));
		net.deliver();
		net.names.clear();
		net
	}

	/// How many messages of the kind `name` have been sent in `net`.
	fn sent(net: &Net, name: &str) -> usize {
		net.names.iter().filter(|sent| **sent == name).count()
	}

	#[test]
	fn sync_relays() {
		// A transaction that is given to one node comes to the pools
		// of all: each asks for it once, of the node that told it.
		let mut net = settled(3);
		let spend = spending(&[0]);
		let id = spend.id();
		assert_eq!(net.submit(1, spend.clone()), Ok(id));
		net.deliver();
		for node in &net.nodes {
			assert_eq!(node.pool.get(&id), Some(&spend));
			assert!(node.sync.loose.is_empty() && node.sync.waiting.is_empty());
		}
		// The node that had it told two peers, and each of those told
		// the other, which had it: so it was asked for twice, and no
		// more.
		assert_eq!((sent(&net, "HAVE"), sent(&net, "GET_PARTS")), (4, 2));
		assert_eq!(
			sent(&net, "PART"),
			2 * crate::body::encode(std::slice::from_ref(&spend))
				.len()
				.div_ceil(1024)
		);
		// One that a node has is not taken twice, nor told of again.
		assert_eq!(net.submit(2, spend.clone()), Err(Unwanted::Known));
		// It is mined: and with the block, each pool has it no longer.
		let mined = net.grow(0, vec![spend.clone(), reward(4)]);
		net.settle_pool(0);
		net.announce(0);
		assert!(net.settle(3));
		net.deliver();
		for node in &net.nodes {
			assert_eq!(node.chain.best(), mined);
			assert!(node.pool.is_empty());
		}
		// Told of again, it is not asked for again: nor is it by a
		// node that is told of it many times over.
		net.names.clear();
		let have = Message::Have {
			echo: [0; 16],
			ids: vec![id, id],
		};
		for _ in 0..3 {
			assert!(answered(&mut net, 2, 1, have.clone()).is_empty());
		}
	}

	#[test]
	fn sync_relay_lost() {
		// A transaction whose parts are lost on the way, each time it is
		// asked for, is asked for again of the peer that told of it, a few
		// times, though it would not be asked for of that peer again for
		// being told of it again: and is had once they come.
		let mut net = settled(2);
		let lost = std::rc::Rc::new(std::cell::Cell::new(true));
		let losing = std::rc::Rc::clone(&lost);
		net.meddle = Some(Box::new(move |_, _, message, _| {
			let part = matches!(message, Message::Part { .. });
			(!(part && losing.get())).then_some(0)
		}));
		let spend = spending(&[1]);
		let id = net.submit(0, spend.clone()).unwrap();
		net.deliver();
		assert!(net.nodes[1].pool.is_empty());
		// Until its asking comes to nothing: then it waits to be asked
		// for again.
		let mut waited = 0;
		while !net.nodes[1].sync.again.contains_key(&id) {
			net.now += 1000;
			net.tick();
			net.deliver();
			waited += 1;
			assert!(waited < 60, "never given up");
		}
		lost.set(false);
		for _ in 0..10 {
			net.now += 1000;
			net.tick();
			net.deliver();
		}
		assert_eq!(net.nodes[1].pool.get(&id), Some(&spend));
		let sync = &net.nodes[1].sync;
		assert!(sync.loose.is_empty() && sync.waiting.is_empty() && sync.again.is_empty());
		// But no more than so many times: one that never comes is given
		// up, and nothing of it is kept.
		let mut net = settled(2);
		net.meddle = Some(Box::new(|_, _, message, _| {
			(!matches!(message, Message::Part { .. })).then_some(0)
		}));
		let id = net.submit(0, spending(&[1])).unwrap();
		net.deliver();
		let asked = |net: &Net| {
			let of = |(_, _, message): &&(usize, usize, Message)| matches!(message, Message::GetParts { id: of, .. } if *of == id);
			net.asked.iter().filter(of).count()
		};
		for _ in 0..300 {
			net.now += 1000;
			net.tick();
			net.deliver();
		}
		let sync = &net.nodes[1].sync;
		assert!(sync.loose.is_empty() && sync.waiting.is_empty() && sync.again.is_empty());
		assert!(net.nodes[1].pool.is_empty());
		let fetches = asked(&net);
		for _ in 0..60 {
			net.now += 1000;
			net.tick();
			net.deliver();
		}
		assert_eq!(asked(&net), fetches);
	}

	#[test]
	fn sync_relays_late() {
		// A peer that was not told of a transaction when it came is
		// told of it later, with the last header.
		let mut net = settled(2);
		net.lost = |_| true;
		let spend = spending(&[1]);
		let id = net.submit(0, spend).unwrap();
		net.deliver();
		assert!(net.nodes[1].pool.is_empty());
		net.lost = |_| false;
		net.now += TELL_EVERY;
		net.tick();
		assert!(sent(&net, "HAVE") >= 2 && sent(&net, "TIP") >= 2);
		net.deliver();
		assert!(net.nodes[1].pool.get(&id).is_some());
		// With nothing in the pool, nothing is told of but the header.
		let mut net = settled(2);
		net.now += TELL_EVERY;
		net.tick();
		assert_eq!((sent(&net, "HAVE"), sent(&net, "TIP")), (0, 2));
	}

	#[test]
	fn sync_relay_bounds() {
		// No more transactions are asked of one peer at once than its
		// share: the rest wait, and are asked for as those come or are
		// given up.
		let mut net = settled(2);
		let ids: Vec<Digest> = (1..=12u8).map(|id| [id; 32]).collect();
		let have = Message::Have {
			echo: [0; 16],
			ids: ids.clone(),
		};
		let asked = answered(&mut net, 1, 0, have);
		assert_eq!(asked.len(), LOOSE_EACH);
		assert!(
			asked
				.iter()
				.all(|message| matches!(message, Message::GetParts { runs, .. } if runs[0].0 == 0))
		);
		let sync = &net.nodes[1].sync;
		assert_eq!(
			(sync.loose.len(), sync.waiting.len()),
			(LOOSE_EACH, 12 - LOOSE_EACH)
		);
		// The peer has none of them: each is asked for a few times,
		// and then no more, and those that waited are asked for in
		// their turn; and each of them so again, after the rest, so many
		// times ([`LOOSE_AGAIN`]).
		let mut asked = 0;
		for _ in 0..120 {
			net.now += ASK_AGAIN;
			let peers = net.peers(1);
			let node = &mut net.nodes[1];
			let outcome = node.sync.tick(&mut node.chain, &node.pool, &peers, net.now);
			asked += outcome
				.send
				.iter()
				.filter(|(_, message)| message.name() == "GET_PARTS")
				.count();
		}
		let fetches = 12 * (1 + u32::from(super::LOOSE_AGAIN));
		assert_eq!(asked as u32, fetches * (1 + TRIES) - LOOSE_EACH as u32);
		let sync = &net.nodes[1].sync;
		assert!(sync.loose.is_empty() && sync.waiting.is_empty());
		assert!(net.nodes[1].pool.is_empty());
		// What was asked for is not asked of that peer again, though it
		// never came.
		let again = Message::Have {
			echo: [0; 16],
			ids: ids.clone(),
		};
		assert!(answered(&mut net, 1, 0, again).is_empty());
		assert!(net.nodes[1].sync.waiting.is_empty());
	}

	#[test]
	fn sync_relay_shares() {
		// A peer that tells of many transactions and sends none takes
		// its share of what is asked for and of what waits, and no
		// more: and what it told of first, another that tells of it is
		// asked for, so that the first does not keep the node from it.
		let mut net = settled(3);
		let ids: Vec<Digest> = (0..200u8).map(|id| [id; 32]).collect();
		for ids in ids.chunks(32) {
			let have = Message::Have {
				echo: [0; 16],
				ids: ids.to_vec(),
			};
			answered(&mut net, 1, 0, have);
		}
		let first = net.peers(1)[0].0;
		let of = |net: &Net, peer: SocketAddr| {
			let sync = &net.nodes[1].sync;
			let asked = sync.loose.values().filter(|fetch| fetch.peer == peer);
			let waits = sync.waiting.iter().filter(|(_, by)| *by == peer);
			(asked.count(), waits.count())
		};
		assert_eq!(of(&net, first), (LOOSE_EACH, super::WAITING_EACH));
		// The other tells of one that the first is being asked for, and
		// of one that it is not: the second is asked of it at once, and
		// the first waits, to be asked of it when the first peer has
		// not sent it.
		let other = net.peers(1)[1].0;
		let have = Message::Have {
			echo: [0; 16],
			ids: vec![[0; 32], [250; 32]],
		};
		let asked = answered(&mut net, 1, 2, have);
		assert_eq!(asked.len(), 1);
		assert_eq!(of(&net, other), (1, 1));
		for _ in 0..=TRIES {
			net.now += ASK_AGAIN;
			let peers = net.peers(1);
			let node = &mut net.nodes[1];
			node.sync.tick(&mut node.chain, &node.pool, &peers, net.now);
		}
		let sync = &net.nodes[1].sync;
		assert_eq!(
			sync.loose.get(&[0; 32]).map(|fetch| fetch.peer),
			Some(other)
		);
	}

	#[test]
	fn sync_relay_few_peers_hold_every_slot() {
		// Eight peers that tell of many transactions, send none, and
		// tell of new ones as the old are given up, hold every asking
		// between them, their share each: so that one transaction that
		// an honest peer tells of is never asked of it, though it waits
		// for two minutes.
		let mut net = Net::new(2);
		let peers: Vec<(SocketAddr, Cookie)> = (2..=10)
			.map(|node| (addr(node), [node as u8; 16]))
			.collect();
		let honest = addr(10);
		let mut fresh = 0u32;
		let mut ids = |count: usize| -> Vec<Digest> {
			(0..count)
				.map(|_| {
					fresh += 1;
					let mut id = [7; 32];
					id[..4].copy_from_slice(&fresh.to_le_bytes());
					id
				})
				.collect()
		};
		let tell = |net: &mut Net, from: SocketAddr, ids: Vec<Digest>| {
			let node = &mut net.nodes[1];
			let have = Message::Have { echo: [0; 16], ids };
			let now = net.now;
			(node.sync).handle(&mut node.chain, &mut node.pool, &peers, from, have, now)
		};
		for node in 2..=9 {
			tell(&mut net, addr(node), ids(64));
		}
		assert_eq!(net.nodes[1].sync.loose.len(), super::LOOSE_FETCHES);
		let wanted = [9; 32];
		let mut asked = tell(&mut net, honest, vec![wanted]).send;
		let mut asked_honest = false;
		for _ in 0..1200 {
			asked_honest |= asked
				.iter()
				.any(|(to, message)| *to == honest && message.name() == "GET_PARTS");
			if asked_honest {
				break;
			}
			net.now += 100;
			let node = &mut net.nodes[1];
			asked = node
				.sync
				.tick(&mut node.chain, &node.pool, &peers, net.now)
				.send;
			// (Each of the eight tells of as many new ones as room was
			// made for.)
			for node in 2..=9 {
				let waits = (net.nodes[1].sync.waiting.iter())
					.filter(|(_, by)| *by == addr(node))
					.count();
				let more = super::WAITING_EACH - waits;
				if more > 0 {
					asked.extend(tell(&mut net, addr(node), ids(more)).send);
				}
			}
		}
		assert!(
			asked_honest,
			"the honest peer's transaction was not asked for in two minutes: {} asked, {} waiting",
			net.nodes[1].sync.loose.len(),
			net.nodes[1].sync.waiting.len()
		);
	}

	#[test]
	fn sync_relay_full_waiting_drops_honest_have() {
		// Sixteen peers that tell of as many transactions as they may,
		// and of more as those are asked for, fill all the room there is
		// to wait in between them: so that the one transaction that an
		// honest peer tells of is neither asked for nor waits to be, but
		// is let fall at once.
		let mut net = Net::new(2);
		let peers: Vec<(SocketAddr, Cookie)> = (2..=18)
			.map(|node| (addr(node), [node as u8; 16]))
			.collect();
		let honest = addr(18);
		let tell = |net: &mut Net, from: SocketAddr, ids: Vec<Digest>| {
			let node = &mut net.nodes[1];
			let have = Message::Have { echo: [0; 16], ids };
			let now = net.now;
			(node.sync).handle(&mut node.chain, &mut node.pool, &peers, from, have, now)
		};
		// (Each tells of so many more again as were asked of it at once.)
		for node in (2..=17).chain(2..=17) {
			let ids = (0..(super::WAITING_EACH + LOOSE_EACH) as u16)
				.map(|at| {
					let mut id = [node as u8; 32];
					id[..2].copy_from_slice(&at.to_le_bytes());
					id
				})
				.collect();
			tell(&mut net, addr(node), ids);
		}
		let wanted = [0xee; 32];
		tell(&mut net, honest, vec![wanted]);
		let sync = &net.nodes[1].sync;
		let asked = sync
			.loose
			.get(&wanted)
			.is_some_and(|fetch| fetch.peer == honest);
		let waits = sync.waiting.contains(&(wanted, honest));
		assert!(
			asked || waits,
			"the honest peer's transaction was let fall: {} asked, {} waiting",
			sync.loose.len(),
			sync.waiting.len()
		);
	}

	#[test]
	fn sync_relay_full_waiting_makes_each_have_dear() {
		// Sixteen peers that tell of as many transactions as they may,
		// and send none, fill all the room there is to wait in. Each
		// HAVE that one of them sends after that adds nothing, its share
		// being full, and asks for nothing: and yet the node goes
		// through all that wait for it, with the chain held, so that it
		// is many times as long about it as about the same HAVE of a
		// peer that is alone in telling. Which is what a host is to be
		// kept from: making the node's work on each datagram of its
		// own as long as all the others together have made room for.
		let peers: Vec<(SocketAddr, Cookie)> = (2..=17)
			.map(|node| (addr(node), [node as u8; 16]))
			.collect();
		let tell = |net: &mut Net, from: SocketAddr, ids: Vec<Digest>| {
			let node = &mut net.nodes[1];
			let have = Message::Have { echo: [0; 16], ids };
			let now = net.now;
			(node.sync).handle(&mut node.chain, &mut node.pool, &peers, from, have, now)
		};
		// (Each tells of so many more again as were asked of it at once.)
		let fill = |net: &mut Net, tellers: std::ops::RangeInclusive<usize>| {
			for node in tellers.clone().chain(tellers) {
				let ids = (0..(super::WAITING_EACH + LOOSE_EACH) as u16)
					.map(|at| {
						let mut id = [node as u8; 32];
						id[..2].copy_from_slice(&at.to_le_bytes());
						id
					})
					.collect();
				tell(net, addr(node), ids);
			}
		};
		// How long the node is about a thousand of them, each of one
		// that was not told of: the least of some rounds, so that what
		// else the machine does is not counted.
		let mut fresh = 0u32;
		let mut about = |net: &mut Net| {
			let round = |net: &mut Net, fresh: &mut u32| {
				let began = std::time::Instant::now();
				for _ in 0..1000 {
					*fresh += 1;
					let mut id = [0xee; 32];
					id[..4].copy_from_slice(&fresh.to_le_bytes());
					let asked = tell(net, addr(2), vec![id]);
					assert!(asked.send.is_empty());
				}
				began.elapsed()
			};
			(0..8).map(|_| round(net, &mut fresh)).min().unwrap()
		};
		let mut alone = Net::new(2);
		fill(&mut alone, 2..=2);
		assert_eq!(alone.nodes[1].sync.waiting.len(), super::WAITING_EACH);
		let mut full = Net::new(2);
		fill(&mut full, 2..=17);
		assert_eq!(full.nodes[1].sync.waiting.len(), super::WAITING_MOST);
		let (few, many) = (about(&mut alone), about(&mut full));
		// (Nothing came of any of them.)
		assert_eq!(alone.nodes[1].sync.waiting.len(), super::WAITING_EACH);
		assert_eq!(full.nodes[1].sync.waiting.len(), super::WAITING_MOST);
		assert!(
			many <= 3 * few,
			"a HAVE that adds nothing is {:?} a thousand with all the room taken, and {:?} with one peer's share of it",
			many,
			few
		);
	}

	/// A node that sixteen peers have each told of as many transactions
	/// as may wait and be asked for of one, and sent none, when
	/// `tellers` are those peers: with its peers, which are those
	/// sixteen and one more that told of nothing.
	fn told_by(tellers: std::ops::RangeInclusive<usize>) -> (Net, Vec<(SocketAddr, Cookie)>) {
		let mut net = Net::new(2);
		let peers: Vec<(SocketAddr, Cookie)> = (2..=18)
			.map(|node| (addr(node), [node as u8; 16]))
			.collect();
		// (Each tells of so many more again as were asked of it at once.)
		for teller in tellers.clone().chain(tellers) {
			let ids = (0..(super::WAITING_EACH + LOOSE_EACH) as u16)
				.map(|at| {
					let mut id = [teller as u8; 32];
					id[..2].copy_from_slice(&at.to_le_bytes());
					id
				})
				.collect();
			let node = &mut net.nodes[1];
			let have = Message::Have { echo: [0; 16], ids };
			let (chain, pool) = (&mut node.chain, &mut node.pool);
			(node.sync).handle(chain, pool, &peers, addr(teller), have, net.now);
		}
		(net, peers)
	}

	/// How long the node at 1 of `net` is about a thousand of `message`
	/// from `from`, none of which it sends anything for: the least of
	/// some rounds, so that what else the machine does is not counted.
	fn about_each(
		net: &mut Net,
		peers: &[(SocketAddr, Cookie)],
		from: SocketAddr,
		message: &Message,
	) -> std::time::Duration {
		let mut round = || {
			let began = std::time::Instant::now();
			for _ in 0..1000 {
				let node = &mut net.nodes[1];
				let (chain, pool) = (&mut node.chain, &mut node.pool);
				let done = (node.sync).handle(chain, pool, peers, from, message.clone(), net.now);
				assert!(done.send.is_empty() && done.strikes.is_empty());
			}
			began.elapsed()
		};
		(0..8).map(|_| round()).min().unwrap()
	}

	#[test]
	fn sync_relay_full_waiting_makes_have_of_what_the_node_told_dear() {
		// A peer that has nothing waiting, and tells the node of nothing
		// that it has not: of the transactions that the node itself told
		// its peers of, as many as one HAVE holds, as any peer does of
		// what is in its pool each time its turn to tell comes. None of
		// them is to wait, the node having each: and yet each is looked
		// for among all that wait, one after another, before that is
		// gone by, and all that wait are gone through once more after.
		// So with all the room taken by sixteen others the node is many
		// times as long about that one datagram, with the chain held, as
		// with one peer's share taken: for a peer that holds no share
		// itself, and of which nothing is counted.
		let told: Vec<Digest> = (0..crate::message::MAX_HAVE as u8)
			.map(|at| {
				let mut id = [0xdd; 32];
				id[31] = at;
				id
			})
			.collect();
		let about = |tellers: std::ops::RangeInclusive<usize>| {
			let (mut net, peers) = told_by(tellers.clone());
			let sync = &mut net.nodes[1].sync;
			assert_eq!(sync.have(&told, &peers, None).len(), peers.len());
			let waits = tellers.count() * super::WAITING_EACH;
			assert_eq!(sync.waiting.len(), waits);
			let have = Message::Have {
				echo: [0; 16],
				ids: told.clone(),
			};
			let about = about_each(&mut net, &peers, addr(18), &have);
			// (Nothing came of any of them.)
			assert_eq!(net.nodes[1].sync.waiting.len(), waits);
			about
		};
		let (few, many) = (about(2..=2), about(2..=17));
		assert!(
			many <= 3 * few,
			"a HAVE of what the node told of is {:?} a thousand with all the room taken, and {:?} with one peer's share of it",
			many,
			few
		);
	}

	#[test]
	fn sync_relay_full_waiting_makes_each_part_dear() {
		// Not a HAVE alone: a peer that is asked for a transaction that
		// it told of sends the last part of it, and then the same part
		// again and again, which is no lie of it, a part being sent twice
		// where it was asked for twice. Each brings nothing, and frees no
		// asking: and for each the node goes through all that wait to be
		// asked for, with the chain held. So with all the room taken by
		// sixteen peers it is many times as long about each part of one
		// of them as with that one's share alone: and one that is kept
		// from telling without end is not kept from this.
		let about = |tellers: std::ops::RangeInclusive<usize>| {
			let (mut net, peers) = told_by(tellers.clone());
			let waits = tellers.count() * super::WAITING_EACH;
			let sync = &net.nodes[1].sync;
			assert_eq!(sync.waiting.len(), waits);
			let asked = sync.loose.values().find(|fetch| fetch.peer == addr(2));
			let tag = asked.expect("one that it is asked for").tagged();
			// (The last part of two, which is of one byte: so that it is
			// not all of it, and the datagram is as short as a HAVE of
			// one.)
			let length = PART_LEN as u32 + 1;
			let part = Message::Part {
				echo: [0; 16],
				tag,
				check: [1; 8],
				length,
				index: 1,
				bytes: vec![0; crate::message::part_len(length, 1)],
			};
			let node = &mut net.nodes[1];
			let (chain, pool) = (&mut node.chain, &mut node.pool);
			(node.sync).handle(chain, pool, &peers, addr(2), part.clone(), net.now);
			let asking = node.sync.loose.len();
			let about = about_each(&mut net, &peers, addr(2), &part);
			// (Nothing came of any of them.)
			let sync = &net.nodes[1].sync;
			assert_eq!((sync.waiting.len(), sync.loose.len()), (waits, asking));
			about
		};
		let (few, many) = (about(2..=2), about(2..=17));
		assert!(
			many <= 3 * few,
			"a part that came before is {:?} a thousand with all the room taken, and {:?} with one peer's share of it",
			many,
			few
		);
	}

	#[test]
	fn sync_step_told_again_goes_through_all_that_is_asked_for() {
		// The same of the things that are asked for by their hashes,
		// whose room is kept as that of the transactions that wait. A
		// neighbour tells of more steps of ways than it is asked for at
		// once: those past its share are not asked for, and wait with
		// whoever takes the steps ([`crate::routed::Routed::told`]), to
		// be asked for when it tells of them again. So it tells of one
		// of them again, and again: and each time the node goes through
		// every thing that is being asked for, of every kind and of
		// every host, to find that the neighbour's share is full, which
		// it was the time before. With as many asked for as may be, of
		// eight hosts, it is many times as long about each such datagram,
		// with the chain held, as with that neighbour's share alone.
		use super::{ANNOUNCES_EACH, Object, SEALED_EACH, STEPS_EACH};
		let about = |hosts: std::ops::RangeInclusive<usize>| {
			let mut net = Net::new(2);
			let peers: Vec<(SocketAddr, Cookie)> =
				(2..=9).map(|node| (addr(node), [node as u8; 16])).collect();
			let mut routed = crate::routed::Routed::new(1);
			let (now, length) = (net.now, crate::onion::HELLO_LEN as u32);
			let sync = &mut net.nodes[1].sync;
			// (As the node does when a neighbour tells of a step.)
			let mut tell = |sync: &mut Sync, from: SocketAddr, count: u64| {
				let hash = Object::Step.hash(&count.to_le_bytes());
				let step = (count, crate::way::OPEN, count);
				let asks = routed.told(from, step, (hash, length), now);
				asks.then(|| sync.fetch_object(&peers, (Object::Step, &hash), Some(from), now))
			};
			let mut count = 0;
			for host in hosts.clone() {
				let from = addr(host);
				for kind in [Object::Announce, Object::Sealed] {
					let each = match kind {
						Object::Announce => ANNOUNCES_EACH,
						_ => SEALED_EACH,
					};
					for _ in 0..each {
						count += 1;
						let hash = kind.hash(&u64::to_le_bytes(count));
						sync.fetch_object(&peers, (kind, &hash), Some(from), now);
					}
				}
				for _ in 0..STEPS_EACH {
					count += 1;
					let asked = tell(sync, from, count).expect("one that is taken");
					assert_eq!(asked.send.len(), 1);
				}
			}
			let all = hosts.count() * (ANNOUNCES_EACH + SEALED_EACH + STEPS_EACH);
			assert_eq!(sync.objects.len(), all);
			// One more of the first, past its share: not asked for, and
			// not when it is told of again.
			count += 1;
			let mut round = || {
				let began = std::time::Instant::now();
				for _ in 0..1000 {
					let asked = tell(sync, addr(2), count);
					assert!(asked.is_none_or(|asked| asked.send.is_empty()));
				}
				began.elapsed()
			};
			let about = (0..8).map(|_| round()).min().unwrap();
			// (Nothing came of any of them.)
			assert_eq!(sync.objects.len(), all);
			about
		};
		let (few, many) = (about(2..=2), about(2..=9));
		assert!(
			many <= 3 * few,
			"a step told of again, past its teller's share, is {:?} a thousand with all the room taken, and {:?} with one host's share of it",
			many,
			few
		);
	}

	#[test]
	fn sync_relay_one_host_takes_one_share() {
		// One host that comes as two peers, by two ports, takes the
		// share of each: twice as many askings, and twice as much room
		// to wait in, as one host is given of the things that are asked
		// for by their hashes ([`super::ANNOUNCES_EACH`]).
		let mut net = Net::new(2);
		let first: SocketAddr = "10.0.0.3:3737".parse().unwrap();
		let second: SocketAddr = "10.0.0.3:3738".parse().unwrap();
		let peers = vec![(first, [1; 16]), (second, [2; 16])];
		for (at, from) in [first, second].into_iter().enumerate() {
			let ids = (0..super::WAITING_EACH as u8)
				.map(|id| {
					let mut id = [id; 32];
					id[31] = at as u8;
					id
				})
				.collect();
			let node = &mut net.nodes[1];
			let have = Message::Have { echo: [0; 16], ids };
			(node.sync).handle(&mut node.chain, &mut node.pool, &peers, from, have, net.now);
		}
		let sync = &net.nodes[1].sync;
		let host = crate::serve::host(&first);
		let of_host = |peer: &SocketAddr| crate::serve::host(peer) == host;
		let asked = sync
			.loose
			.values()
			.filter(|fetch| of_host(&fetch.peer))
			.count();
		let waits = sync.waiting.iter().filter(|(_, by)| of_host(by)).count();
		assert!(
			asked <= LOOSE_EACH && waits <= super::WAITING_EACH,
			"one host holds {asked} askings and {waits} waiting"
		);
	}

	#[test]
	fn sync_relay_first_tellers_hold_one_transaction() {
		// Eight peers that tell of a transaction before an honest one
		// does, and each send a part of it now and then, of a length that
		// is long, and never the whole: each is asked for it in turn, as
		// long as anything is, before the honest peer is asked at all.
		// So one transaction is kept from the node for many minutes.
		let mut net = Net::new(2);
		let peers: Vec<(SocketAddr, Cookie)> = (2..=10)
			.map(|node| (addr(node), [node as u8; 16]))
			.collect();
		let honest = addr(10);
		let wanted = [9; 32];
		let length = LOOSE_MOST;
		let top = (length as usize).div_ceil(crate::message::PART_LEN) as u16 - 1;
		// (The askings that each of the eight is yet to answer, and
		// when they were made.)
		let mut pending: Vec<(u64, SocketAddr, Message)> = Vec::new();
		let mut asked_honest = false;
		let take = |sent: Vec<(SocketAddr, Message)>,
		            now: u64,
		            pending: &mut Vec<(u64, SocketAddr, Message)>,
		            honest_asked: &mut bool| {
			for (to, message) in sent {
				if message.name() != "GET_PARTS" {
					continue;
				}
				match to == honest {
					true => *honest_asked = true,
					false => pending.push((now, to, message)),
				}
			}
		};
		for node in 2..=10 {
			let node_ = &mut net.nodes[1];
			let have = Message::Have {
				echo: [0; 16],
				ids: vec![wanted],
			};
			let from = addr(node);
			let sent = (node_.sync)
				.handle(
					&mut node_.chain,
					&mut node_.pool,
					&peers,
					from,
					have,
					net.now,
				)
				.send;
			take(sent, net.now, &mut pending, &mut asked_honest);
		}
		let began = net.now;
		while !asked_honest && net.now < began + 120_000 {
			net.now += 100;
			let now = net.now;
			// Each asking is answered with the last part that it asked
			// for, a while after it was made, and no more.
			let due: Vec<_> = pending
				.iter()
				.filter(|(at, ..)| now >= at + 1_500)
				.cloned()
				.collect();
			pending.retain(|(at, ..)| now < at + 1_500);
			for (_, from, message) in due {
				let Message::GetParts { tag, runs, .. } = message else {
					continue;
				};
				let Some(&(first, count)) = runs.last() else {
					continue;
				};
				let index = (first + count - 1).min(top);
				let part = Message::Part {
					echo: [0; 16],
					tag,
					check: [1; 8],
					length,
					index,
					bytes: vec![0; crate::message::part_len(length, index)],
				};
				let node = &mut net.nodes[1];
				let outcome =
					(node.sync).handle(&mut node.chain, &mut node.pool, &peers, from, part, now);
				assert!(outcome.strikes.is_empty());
				take(outcome.send, now, &mut pending, &mut asked_honest);
			}
			let node = &mut net.nodes[1];
			let sent = node
				.sync
				.tick(&mut node.chain, &node.pool, &peers, now)
				.send;
			take(sent, now, &mut pending, &mut asked_honest);
		}
		let held = net.nodes[1].sync.loose.get(&wanted).map(|fetch| fetch.peer);
		assert!(
			asked_honest,
			"the honest peer was not asked for the transaction in two minutes: asked of {held:?}"
		);
	}

	#[test]
	fn sync_relay_slow_and_steady_not_cut() {
		// An honest peer on a slow way sends a large transaction four
		// parts a second, all the while, as one that is asked for a few
		// at once on a way of a megabit a second does. Parts come all
		// the time: it is not given up for being long in coming, nor
		// begun again from nothing.
		let mut net = Net::new(2);
		let from = addr(2);
		let peers: Vec<(SocketAddr, Cookie)> = vec![(from, [2; 16])];
		let wanted = [9; 32];
		let count: u16 = 100;
		let length = u32::from(count) * PART_LEN as u32;
		let node = &mut net.nodes[1];
		let have = Message::Have {
			echo: [0; 16],
			ids: vec![wanted],
		};
		let (chain, pool) = (&mut node.chain, &mut node.pool);
		let mut sent = node
			.sync
			.handle(chain, pool, &peers, from, have, net.now)
			.send;
		// The parts asked for and not yet sent, each with its tag, in
		// the order they were asked for: one is sent each 250 ms.
		let mut queued: VecDeque<(u64, u16)> = VecDeque::new();
		let mut given: std::collections::HashSet<u16> = Default::default();
		let began = net.now;
		while given.len() < usize::from(count) - 4 {
			for (_, message) in std::mem::take(&mut sent) {
				let Message::GetParts { tag, runs, .. } = message else {
					continue;
				};
				for (first, run) in runs {
					for index in first..first + run {
						let queued_already = queued.iter().any(|(_, at)| *at == index);
						if index < count && !given.contains(&index) && !queued_already {
							queued.push_back((tag, index));
						}
					}
				}
			}
			net.now += 50;
			let now = net.now;
			let node = &mut net.nodes[1];
			if (now - began).is_multiple_of(250)
				&& let Some((tag, index)) = queued.pop_front()
			{
				let part = Message::Part {
					echo: [0; 16],
					tag,
					check: [1; 8],
					length,
					index,
					bytes: vec![0; crate::message::part_len(length, index)],
				};
				given.insert(index);
				let (chain, pool) = (&mut node.chain, &mut node.pool);
				sent.extend(node.sync.handle(chain, pool, &peers, from, part, now).send);
			}
			sent.extend(node.sync.pace(&mut node.chain, &peers, now).send);
			if (now - began).is_multiple_of(1000) {
				sent.extend(
					node.sync
						.tick(&mut node.chain, &node.pool, &peers, now)
						.send,
				);
			}
			let fetch = node.sync.loose.get(&wanted);
			let came = fetch.map(|fetch| fetch.parts.len() - fetch.left);
			assert_eq!(
				came,
				Some(given.len()),
				"given up, or begun again, after {} ms with {} parts sent",
				now - began,
				given.len()
			);
			assert!(now - began < 60_000, "nothing more was asked for");
		}
	}

	#[test]
	fn sync_relay_flow() {
		// A peer that tells of transactions, and sends a part of each at a
		// time of a length that is long, has what is asked of it cut: but
		// not what is asked of every peer. Nor is each asked of it for
		// longer than anything is waited for.
		let mut net = settled(2);
		let most = net.nodes[1].sync.flow.window;
		let ids: Vec<Digest> = (1..=LOOSE_EACH as u8).map(|id| [id; 32]).collect();
		let have = Message::Have {
			echo: [0; 16],
			ids: ids.clone(),
		};
		let mut asked = answered(&mut net, 1, 0, have);
		assert_eq!(asked.len(), LOOSE_EACH);
		let length = LOOSE_MOST - 1;
		let top = (length as usize).div_ceil(crate::message::PART_LEN) as u16 - 1;
		let began = net.now;
		for round in 0..40 {
			let peers = net.peers(1);
			for message in std::mem::take(&mut asked) {
				let Message::GetParts { tag, runs, .. } = message else {
					continue;
				};
				// (The last that was asked for.)
				let Some(&(first, count)) = runs.last() else {
					continue;
				};
				let index = (first + count - 1).min(top);
				let part = Message::Part {
					echo: [0; 16],
					tag,
					check: [1; 8],
					length,
					index,
					bytes: vec![0; crate::message::part_len(length, index)],
				};
				let node = &mut net.nodes[1];
				let from = addr(0);
				let outcome = (node.sync).handle(
					&mut node.chain,
					&mut node.pool,
					&peers,
					from,
					part,
					net.now,
				);
				assert!(outcome.strikes.is_empty());
			}
			net.now += ASK_AGAIN;
			let node = &mut net.nodes[1];
			let outcome = node.sync.tick(&mut node.chain, &node.pool, &peers, net.now);
			let parts = |(_, message): &(SocketAddr, Message)| message.name() == "GET_PARTS";
			asked = outcome
				.send
				.into_iter()
				.filter(parts)
				.map(|(_, message)| message)
				.collect();
			assert!(net.nodes[1].sync.flow.window >= most, "round {round}");
		}
		// Asked for as long as anything is, and then no longer: but for
		// being asked for again so many times, each as long ([`LOOSE_AGAIN`]).
		let over = OVER_MOST + (top as u64 + 1) * super::OBJECT_PART;
		net.now = net.now.max(began + over);
		for _ in 0..=super::LOOSE_AGAIN {
			let peers = net.peers(1);
			let node = &mut net.nodes[1];
			node.sync.tick(&mut node.chain, &node.pool, &peers, net.now);
			net.now += over;
		}
		assert!(net.nodes[1].sync.loose.is_empty());
	}

	#[test]
	fn sync_objects_flow() {
		// The same, of things asked for by their hashes: a peer that
		// tells of steps of ways, and sends a part of each at a time of a
		// length that is long, has what is asked of it cut, and not what
		// is asked of every peer.
		use super::Object;
		let mut net = settled(2);
		let most = net.nodes[1].sync.flow.window;
		let peers = net.peers(1);
		let mut asked = Vec::new();
		for at in 1..=4u8 {
			let hash = Object::Step.hash(&[at; 32]);
			let node = &mut net.nodes[1];
			let outcome =
				node.sync
					.fetch_object(&peers, (Object::Step, &hash), Some(addr(0)), net.now);
			asked.extend(outcome.send.into_iter().map(|(_, message)| message));
		}
		assert_eq!(asked.len(), 4);
		let length = crate::way::MAX_STEP as u32 - 1;
		let top = (length as usize).div_ceil(crate::message::PART_LEN) as u16 - 1;
		let mut shorted = 0;
		for round in 0..40 {
			let peers = net.peers(1);
			for message in std::mem::take(&mut asked) {
				let Message::GetObject { tag, runs, .. } = message else {
					continue;
				};
				// (The last that was asked for.)
				let Some(&(first, count)) = runs.last() else {
					continue;
				};
				let index = (first + count - 1).min(top);
				shorted += usize::from(first > 0 || count > 1);
				let part = Message::Part {
					echo: [0; 16],
					tag,
					check: [1; 8],
					length,
					index,
					bytes: vec![0; crate::message::part_len(length, index)],
				};
				let node = &mut net.nodes[1];
				let outcome = (node.sync).handle(
					&mut node.chain,
					&mut node.pool,
					&peers,
					addr(0),
					part,
					net.now,
				);
				assert!(outcome.strikes.is_empty());
			}
			net.now += ASK_AGAIN;
			let node = &mut net.nodes[1];
			let outcome = node.sync.tick(&mut node.chain, &node.pool, &peers, net.now);
			let parts = |(_, message): &(SocketAddr, Message)| message.name() == "GET_OBJECT";
			asked = outcome
				.send
				.into_iter()
				.filter(parts)
				.map(|(_, message)| message)
				.collect();
			assert!(net.nodes[1].sync.flow.window >= most, "round {round}");
		}
		// (Each was asked for more than came of it, time after time.)
		assert!(shorted > 40, "{}", shorted);
	}

	#[test]
	fn sync_relay_most() {
		// How many bytes a transaction may be, as it is asked for, is
		// the node's to say: one of more is not had, and one of no more
		// comes to its pool.
		let spend = spending(&[0]);
		let length = crate::body::encode(std::slice::from_ref(&spend)).len() as u32;
		assert!(length < LOOSE_MOST);
		assert_eq!(Sync::new().loose_most, LOOSE_MOST);
		for (most, taken) in [(length - 1, false), (length, true)] {
			let mut net = settled(2);
			net.nodes[1].sync.loose_most = most;
			let id = spend.id();
			assert_eq!(net.submit(0, spend.clone()), Ok(id));
			net.deliver();
			let node = &net.nodes[1];
			assert_eq!(node.pool.get(&id).is_some(), taken, "{}", most);
			assert!(node.sync.loose.is_empty());
		}
	}

	#[test]
	fn sync_withholds() {
		// What is in the pool is told of to the peers now and then, and
		// to a peer that has just come to be one: but not what is
		// withheld, which is the wallet's own, given to a relay to tell
		// of.
		let spend = spending(&[0]);
		let mut net = settled(2);
		let id = spend.id();
		assert_eq!(net.submit(0, spend), Ok(id));
		net.deliver();
		let haves = |net: &Net| {
			let have = |sent: &&(usize, usize, Message)| sent.0 == 0 && sent.2.name() == "HAVE";
			net.sent.iter().filter(have).count()
		};
		net.sent.clear();
		net.nodes[0].sync.withheld.insert(id);
		net.now += TELL_EVERY;
		net.tick();
		assert_eq!(haves(&net), 0);
		let node = &mut net.nodes[0];
		let peer = (SocketAddr::from(([10, 0, 0, 9], 3737)), [0; 16]);
		let greeted = node.sync.greet(&node.chain, &node.pool, peer, net.now);
		assert!(greeted.iter().all(|(_, message)| message.name() != "HAVE"));
		net.deliver();
		net.sent.clear();
		net.nodes[0].sync.withheld.clear();
		net.now += TELL_EVERY;
		net.tick();
		assert_eq!(haves(&net), 1);
		let node = &mut net.nodes[0];
		let greeted = node.sync.greet(&node.chain, &node.pool, peer, net.now);
		assert!(greeted.iter().any(|(_, message)| message.name() == "HAVE"));
		// And not again at once, however often it has it done: after a
		// while.
		let again = node.sync.greet(&node.chain, &node.pool, peer, net.now + 1);
		assert!(again.is_empty());
		let later = net.now + super::GREET_EVERY;
		let again = node.sync.greet(&node.chain, &node.pool, peer, later);
		assert!(!again.is_empty());
	}

	#[test]
	fn sync_withheld_not_given_by_id() {
		// What is withheld is the wallet's own, given to a relay to tell
		// of: the peers are not told of it, and neither is one of them
		// that asks for it by its id given it, as it is given a block.
		// Whoever knows the id, as that relay does, would else ask every
		// node, and have it of the one that it came from.
		let spend = spending(&[0]);
		let mut net = settled(2);
		let id = spend.id();
		let node = &mut net.nodes[0];
		let state = (node.chain.outputs(), node.chain.names());
		let taken = node.pool.take(spend, state, node.chain.height() + 1, 0);
		assert_eq!(taken, Ok(id));
		node.sync.withheld.insert(id);
		let block = node.chain.best();
		let asks = |id: Digest| Message::GetParts {
			echo: [0; 16],
			id,
			tag: 1,
			runs: vec![(0, 1)],
		};
		assert_eq!(answered(&mut net, 0, 1, asks(block)).len(), 1);
		let given = answered(&mut net, 0, 1, asks(id));
		assert!(
			given.is_empty(),
			"a transaction that is withheld was given to a peer that asked for it by its id"
		);
	}

	#[test]
	fn sync_tells_back() {
		// A node that is behind tells a peer where it is, and the peer,
		// which is ahead and told it nothing, tells it of its chain in
		// answer: at once, so that the node comes to it then, and not
		// when the peer next tells all. Not again within a while; and a
		// node that is not ahead answers nothing.
		let mut net = Net::new(2);
		for memo in 1..=3 {
			net.grow(0, vec![reward(memo)]);
		}
		// (With no tick between: nothing is told but in answer.)
		net.announce(1);
		net.deliver();
		assert_eq!(net.nodes[1].chain.height(), 3);
		// (It is behind again, by a block that it was not told of.)
		net.grow(0, vec![reward(4)]);
		net.names.clear();
		net.announce(1);
		net.deliver();
		assert_eq!(sent(&net, "TIP"), 1);
		assert_eq!(net.nodes[1].chain.height(), 3);
		net.now += super::TELL_BACK;
		net.announce(1);
		net.deliver();
		assert_eq!(net.nodes[1].chain.height(), 4);
		net.names.clear();
		net.announce(0);
		net.announce(1);
		net.deliver();
		assert_eq!(sent(&net, "TIP"), 2);
	}

	#[test]
	fn sync_relay_refuses() {
		// What comes as a transaction and is none: bytes that are not
		// of the hash that they were said to have, that are no
		// transaction, that are two, or one of another id; and one of
		// more bytes than a transaction may be. None is taken, and
		// none is told of.
		let spend = spending(&[0]);
		let other = spending(&[1]);
		let bytes_of = |all: &[Transaction]| crate::body::encode(all);
		let hash_of = |bytes: &[u8]| check_of(bytes);
		let tag_of = |net: &Net, id: &Digest| net.nodes[1].sync.loose[id].tagged();
		let cases: Vec<(Vec<u8>, Option<[u8; 8]>)> = vec![
			(bytes_of(std::slice::from_ref(&spend)), Some([9; 8])),
			(b"none".to_vec(), None),
			(bytes_of(&[spend.clone(), other.clone()]), None),
			(bytes_of(std::slice::from_ref(&other)), None),
		];
		for (bytes, hash) in cases {
			let mut net = settled(2);
			let id = spend.id();
			answered(
				&mut net,
				1,
				0,
				Message::Have {
					echo: [0; 16],
					ids: vec![id],
				},
			);
			let hash = hash.unwrap_or_else(|| hash_of(&bytes));
			let length = bytes.len() as u32;
			let tag = tag_of(&net, &id);
			let mut sent = Vec::new();
			for (index, part) in bytes.chunks(PART_LEN).enumerate() {
				let part = Message::Part {
					echo: [0; 16],
					tag,
					check: hash,
					length,
					index: index as u16,
					bytes: part.to_vec(),
				};
				sent.extend(answered(&mut net, 1, 0, part));
			}
			assert!(sent.is_empty(), "{:?}", sent);
			let node = &net.nodes[1];
			assert!(node.pool.is_empty() && node.sync.loose.is_empty());
		}
		// One that is too long is given up at its first part.
		let mut net = settled(2);
		let id = spend.id();
		answered(
			&mut net,
			1,
			0,
			Message::Have {
				echo: [0; 16],
				ids: vec![id],
			},
		);
		let long = Message::Part {
			echo: [0; 16],
			tag: tag_of(&net, &id),
			check: [1; 8],
			length: LOOSE_MOST + 1,
			index: 0,
			bytes: vec![0; PART_LEN],
		};
		assert!(answered(&mut net, 1, 0, long).is_empty());
		assert!(net.nodes[1].sync.loose.is_empty());
		// And a part from a peer that was not asked is no part of it.
		let mut net = settled(3);
		answered(
			&mut net,
			1,
			0,
			Message::Have {
				echo: [0; 16],
				ids: vec![id],
			},
		);
		let bytes = bytes_of(std::slice::from_ref(&spend));
		let part = Message::Part {
			echo: [0; 16],
			tag: tag_of(&net, &id),
			check: hash_of(&bytes),
			length: bytes.len() as u32,
			index: 0,
			bytes: bytes[..PART_LEN].to_vec(),
		};
		answered(&mut net, 1, 2, part);
		assert!(net.nodes[1].sync.loose[&id].whole.is_none());
		// A transaction that would not hold is asked for, and not
		// taken: here, one that spends what is not there.
		let absent = spending(&[7]);
		let mut net = settled(2);
		let id = absent.id();
		answered(
			&mut net,
			1,
			0,
			Message::Have {
				echo: [0; 16],
				ids: vec![id],
			},
		);
		let bytes = bytes_of(std::slice::from_ref(&absent));
		let tag = tag_of(&net, &id);
		for (index, part) in bytes.chunks(PART_LEN).enumerate() {
			let part = Message::Part {
				echo: [0; 16],
				tag,
				check: hash_of(&bytes),
				length: bytes.len() as u32,
				index: index as u16,
				bytes: part.to_vec(),
			};
			assert!(answered(&mut net, 1, 0, part).is_empty());
		}
		assert!(net.nodes[1].pool.is_empty());
	}

	#[test]
	fn sync_keeps_asking() {
		// A peer that does not answer is asked again, after a while
		// longer than the first time, but never longer than the most that
		// headers are waited for: and for as long as it is a peer. So for
		// headers; and a block is asked for again after it is passed over
		// for a while.
		let mut net = Net::new(2);
		for memo in 1..=6 {
			net.grow(0, vec![reward(memo)]);
		}
		net.lost = |_| true;
		let far = *net.nodes[0]
			.chain
			.header(&net.nodes[0].chain.best())
			.unwrap();
		answered(
			&mut net,
			1,
			0,
			Message::Tip {
				echo: [0; 16],
				header: far,
			},
		);
		assert!(net.nodes[1].sync.climb.is_some());
		// For an hour.
		let mut asked = vec![NOW];
		for _ in 0..1800 {
			net.now += ASK_AGAIN;
			let peers = net.peers(1);
			let node = &mut net.nodes[1];
			let outcome = node.sync.tick(&mut node.chain, &node.pool, &peers, net.now);
			let headers = |(_, message): &&(SocketAddr, Message)| message.name() == "GET_HEADERS";
			if outcome.send.iter().any(|sent| headers(&sent)) {
				asked.push(net.now);
			}
		}
		let gaps: Vec<u64> = asked.windows(2).map(|pair| pair[1] - pair[0]).collect();
		let most = HEADERS_WAIT_MOST + ASK_AGAIN;
		assert!(gaps.iter().all(|gap| *gap <= most), "{:?}", gaps);
		assert!(gaps[1] > gaps[0], "{:?}", gaps);
		assert!(asked.len() > 100 && net.now - asked.last().unwrap() <= most);
		assert!(net.nodes[1].sync.climb.is_some());
		// A block: its header is known, and its transactions never
		// come.
		let first = net.nodes[0].chain.at(1).unwrap();
		let near = *net.nodes[0].chain.header(&first).unwrap();
		answered(
			&mut net,
			1,
			0,
			Message::Tip {
				echo: [0; 16],
				header: near,
			},
		);
		assert!(net.nodes[1].sync.fetches.has(&first));
		for _ in 0..40 {
			net.now += ASK_AGAIN;
			let peers = net.peers(1);
			let node = &mut net.nodes[1];
			node.sync.tick(&mut node.chain, &node.pool, &peers, net.now);
		}
		assert!(net.nodes[1].sync.spurned.contains_key(&first));
		assert!(net.nodes[1].sync.fetches.is_empty());
		// Only for a while: it is then wanted again, and asked for.
		net.now += SPURN_FOR;
		let peers = net.peers(1);
		let node = &mut net.nodes[1];
		let outcome = node.sync.tick(&mut node.chain, &node.pool, &peers, net.now);
		assert!(node.sync.spurned.is_empty());
		assert!(node.sync.fetches.has(&first));
		assert!(
			outcome
				.send
				.iter()
				.any(|(_, message)| message.name() == "GET_PARTS")
		);
		node.sync.fetches.clear();
		// With no peer at all, nothing is asked for.
		let node = &mut net.nodes[1];
		let outcome = node.sync.tick(&mut node.chain, &node.pool, &[], net.now);
		assert_eq!(outcome, Outcome::default());
	}

	/// Two nodes whose blocks have proofs, the first with a chain of
	/// `blocks`. The second begins from a proof, two blocks under the
	/// best header, if it is more than four behind. With who makes
	/// the first's proofs, and who checks the second's, which takes
	/// them or does not.
	fn proven(blocks: u8, takes: bool) -> (Net, Arc<Stamped>, Arc<Stamped>) {
		proven_among(2, blocks, takes)
	}

	/// The same, among `nodes` nodes: those after the second take the
	/// proofs, and apply every block.
	fn proven_among(nodes: usize, blocks: u8, takes: bool) -> (Net, Arc<Stamped>, Arc<Stamped>) {
		let (makes, checks) = (Stamped::new(true), Stamped::new(takes));
		let mut net = Net::new(nodes);
		for node in &mut net.nodes {
			node.chain = Chain::new(network()).proven_by(Stamped::new(true));
		}
		net.nodes[0].chain = Chain::new(network()).proven_by(makes.clone());
		net.nodes[1].chain = Chain::new(network()).proven_by(checks.clone());
		(net.nodes[1].sync.point, net.nodes[1].sync.behind) = (2, 4);
		for memo in 1..=blocks {
			grow_proven(&mut net, 0, &makes, memo);
		}
		(net, makes, checks)
	}

	/// The node `at` of `net` makes a block, with its proof, and takes
	/// it: its id.
	fn grow_proven(net: &mut Net, at: usize, makes: &Stamped, memo: u8) -> Digest {
		grow_proven_of(net, at, makes, vec![reward(memo)])
	}

	/// The same, with a block of `transactions`.
	fn grow_proven_of(
		net: &mut Net,
		at: usize,
		makes: &Stamped,
		transactions: Vec<Transaction>,
	) -> Digest {
		let node = &mut net.nodes[at];
		let chain = &mut node.chain;
		let block = mined(chain, transactions);
		let id = chain.take_header(&block.header, NOW / 1000).unwrap();
		let before = *chain.header(&block.header.before).unwrap();
		let proof = makes.make(chain.outputs(), chain.names(), &before, &block.body, None);
		assert_eq!(chain.take_block(&id, block.body, proof.unwrap()), Ok(true));
		let changes: Vec<Keep> = chain.changes().into_iter().map(Keep::State).collect();
		node.keep(&changes);
		id
	}

	/// What is done with each message of a net on its way
	/// ([`Net::meddle`]).
	type Meddle = Box<dyn FnMut(usize, usize, &Message, u64) -> Option<u64>>;

	/// A net of ten nodes, all but the second with a chain of
	/// `blocks` blocks, and the second with none, as it comes to them:
	/// what goes between it and any other takes thirty milliseconds.
	/// The third node on, `bad` of them, are the bad ones.
	fn among_bad(blocks: u8) -> Net {
		among_bad_of(blocks, 1)
	}

	/// The same, each block making `outputs` outputs: so that it is of
	/// many parts, if they are many.
	fn among_bad_of(blocks: u8, outputs: u64) -> Net {
		let mut net = Net::new(10);
		net.away[1] = true;
		for memo in 1..=blocks {
			net.grow(0, vec![spread(memo, outputs)]);
		}
		net.announce(0);
		let height = u32::from(blocks);
		assert!((0..60).any(|_| {
			net.deliver();
			net.tick();
			(2..10).all(|at| net.nodes[at].chain.height() == height)
		}));
		net.away[1] = false;
		net
	}

	/// Lets the second node of `net` take the chain of the others, for
	/// `most` milliseconds at the most, once they have all told of it:
	/// how long it took, if it did, and the longest that its chain
	/// stood still. Whatever a bad node (`bad`) is asked for of a
	/// block, `forged` is sent in the place of the block, if it gives
	/// anything; and a bad node is a peer no longer when it has been
	/// struck five times, as one that is banned.
	fn taken_among(
		net: &mut Net,
		bad: std::ops::Range<usize>,
		forged: impl Fn(&Net, &Digest) -> Option<Vec<u8>>,
		most: u64,
	) -> (Option<u64>, u64) {
		let asked = net.asked.len();
		taken_among_since(net, asked, bad, forged, most)
	}

	/// The same, the bad nodes answering what they were asked for
	/// since so many askings were made as `asked`.
	fn taken_among_since(
		net: &mut Net,
		asked: usize,
		bad: std::ops::Range<usize>,
		forged: impl Fn(&Net, &Digest) -> Option<Vec<u8>>,
		most: u64,
	) -> (Option<u64>, u64) {
		let heavy = net.nodes[0].chain.best();
		for at in (2..net.nodes.len()).chain([0]) {
			net.announce(at);
		}
		let began = net.now;
		let (mut seen, mut told) = (asked, net.struck.len());
		let (mut stood, mut moved, mut height) = (0, began, 0);
		while net.now - began < most {
			let asked: Vec<_> = net.asked[seen..].to_vec();
			seen = net.asked.len();
			for (from, to, message) in asked {
				let Message::GetParts { tag, id, .. } = message else {
					continue;
				};
				if from != 1 || !bad.contains(&to) || net.away[to] {
					continue;
				}
				let Some(bytes) = forged(net, &id) else {
					continue;
				};
				assert_eq!(crate::message::parts(bytes.len() as u32), 1);
				let part = Message::Part {
					echo: [1; 16],
					tag,
					check: check_of(&bytes),
					length: bytes.len() as u32,
					index: 0,
					bytes,
				};
				let peers = net.peers(1);
				let node = &mut net.nodes[1];
				let outcome = node.sync.handle(
					&mut node.chain,
					&mut node.pool,
					&peers,
					addr(to),
					part,
					net.now,
				);
				net.act(1, outcome);
			}
			net.run(10, |_| false);
			if (net.now - began).is_multiple_of(1000) {
				net.tick_now();
			}
			for (_, peer) in net.struck[told..].iter().copied() {
				let strikes = net.struck.iter().filter(|(_, of)| *of == peer).count();
				net.away[node_of(&peer)] |= strikes >= 5;
			}
			told = net.struck.len();
			let ours = &net.nodes[1].chain;
			if ours.height() != height {
				(height, stood, moved) = (ours.height(), stood.max(net.now - moved), net.now);
			}
			if ours.best() == heavy {
				return (Some(net.now - began), stood);
			}
		}
		(None, stood.max(net.now - moved))
	}

	#[test]
	fn sync_wrong_blocks() {
		// Peers that send, for every block that they are asked for,
		// the transactions of another, at once: they are struck, and
		// asked no more, and keep the node from no block. It takes the
		// chain of the others in little longer than with none such.
		let wrong = crate::body::pack(&crate::body::Body::of(&[reward(99)]), &[]);
		let lost = |bad: std::ops::Range<usize>| -> Meddle {
			Box::new(move |from, to, message, _| {
				let part = matches!(message, Message::Part { .. });
				let lost = part && to == 1 && bad.contains(&from);
				(!lost).then_some(if from == 1 || to == 1 { 30 } else { 0 })
			})
		};
		let mut net = among_bad(40);
		net.meddle = Some(lost(0..0));
		let (clean, _) = taken_among(&mut net, 0..0, |_, _| None, 60_000);
		let clean = clean.expect("the chain, with no bad peer");
		for bad in [2..3, 2..4, 2..6] {
			let mut net = among_bad(40);
			net.meddle = Some(lost(bad.clone()));
			let forged = |_: &Net, _: &Digest| Some(wrong.clone());
			let (took, stood) = taken_among(&mut net, bad.clone(), forged, 60_000);
			let took = took.expect("the chain, though some peers are bad");
			eprintln!("wrong blocks, bad {bad:?}: {took} ms (clean {clean} ms), stood {stood} ms");
			assert!(took <= clean + 1_000, "{took} {clean}");
			assert!(net.nodes[1].sync.spurned.is_empty());
			for liar in bad {
				assert!(net.struck.contains(&(1, addr(liar))));
			}
		}
	}

	#[test]
	fn sync_wrong_proofs() {
		// A peer that sends each block as it is, with a proof that
		// does not hold: which is not seen until the proof is checked.
		// It is struck, and the block is asked of another, and not of
		// it again: nothing is passed over.
		let mut net = Net::new(3);
		let stated: Vec<Arc<Stated>> = (0..2).map(|_| Arc::new(Stated::default())).collect();
		for (node, stated) in net.nodes.iter_mut().zip(&stated) {
			node.chain = Chain::new(network()).proven_by(stated.clone());
			node.chain.defer_proofs();
		}
		for memo in 1..=12 {
			let chain = &mut net.nodes[0].chain;
			let block = mined(chain, vec![reward(memo)]);
			let id = chain.take_header(&block.header, NOW / 1000).unwrap();
			let proof = block.header.statement.to_vec();
			assert_eq!(chain.take_block(&id, block.body, proof.clone()), Ok(false));
			assert_eq!(chain.verified(&id, &proof, true), Ok(true));
			chain.changes();
		}
		let heavy = net.nodes[0].chain.best();
		net.meddle = Some(Box::new(|from, to, _, _| {
			(from != 2).then_some(if from == 1 || to == 1 { 30 } else { 0 })
		}));
		// (It tells of the chain, as one that has it.)
		let header = *net.nodes[0].chain.header(&heavy).unwrap();
		let peers = net.peers(1);
		let node = &mut net.nodes[1];
		let message = Message::Tip {
			echo: [1; 16],
			header,
		};
		let outcome = node.sync.handle(
			&mut node.chain,
			&mut node.pool,
			&peers,
			addr(2),
			message,
			net.now,
		);
		net.act(1, outcome);
		let forged = |net: &Net, id: &Digest| {
			let bytes = net.nodes[0].chain.block(id)?;
			let (body, _) = crate::body::unpack(&bytes)?;
			Some(crate::body::pack(&body, &[9; 32]))
		};
		let (took, _) = taken_among(&mut net, 2..3, forged, 60_000);
		eprintln!("wrong proofs: {took:?} ms, struck {:?}", net.struck);
		assert!(took.is_some_and(|took| took <= 3_000), "{took:?}");
		assert!(net.struck.contains(&(1, addr(2))));
		assert!(net.nodes[1].sync.spurned.is_empty());
	}

	#[test]
	fn sync_passes_on_before_applied() {
		// A block whose proof is checked and holds is passed on before it
		// is applied: and is given no more if it does not hold once it is.
		// Whoever passed it on is not struck for that, and the next block
		// is passed on by the same node as any is. But a block whose proof
		// is not checked yet is not passed on; and whoever sent one whose
		// proof does not hold is struck.
		//
		// The first makes blocks whose proofs hold; the fourth others. The
		// second is between: the third and the fourth hear only it, and
		// the first and the third do not hear each other.
		let mut net = Net::new(4);
		for node in &mut net.nodes {
			node.chain = Chain::new(network()).proven_by(Arc::new(Stated::default()));
			node.chain.defer_proofs();
		}
		let make = |net: &mut Net, at: usize, holds: bool| -> Digest {
			let chain = &mut net.nodes[at].chain;
			let block = mined(chain, vec![reward(at as u8 + 10 * chain.height() as u8)]);
			let id = chain.take_header(&block.header, NOW / 1000).unwrap();
			let proof = match holds {
				true => block.header.statement.to_vec(),
				false => vec![9; 32],
			};
			assert_eq!(chain.take_block(&id, block.body, proof.clone()), Ok(false));
			assert_eq!(chain.verified(&id, &proof, true), Ok(true));
			chain.changes();
			id
		};
		net.meddle = Some(Box::new(|from, to, _, _| {
			let pair = (from.min(to), from.max(to));
			(!matches!(pair, (0, 2) | (0, 3) | (2, 3))).then_some(0)
		}));
		let first = make(&mut net, 0, true);
		net.announce(0);
		for _ in 0..10 {
			net.deliver();
			net.tick();
		}
		assert!(net.nodes.iter().all(|node| node.chain.best() == first));
		let asked = |net: &Net, at: usize, of: usize, block: Digest| {
			let asked = |(by, to, message): &&(usize, usize, Message)| {
				let parts = matches!(message, Message::GetParts { id, .. } if *id == block);
				*by == at && *to == of && parts
			};
			net.asked.iter().any(|asking| asked(&asking))
		};

		// The fourth's block, whose proof does not hold: the second has
		// it, and checks its proof later. Until then it gives none of it,
		// nor tells of it.
		net.nodes[1].later = Some(Vec::new());
		let forged = make(&mut net, 3, false);
		net.announce(3);
		net.deliver();
		let ours = &net.nodes[1].chain;
		assert!(ours.awaits(&forged) && ours.held(&forged).is_none());
		assert!(!asked(&net, 2, 1, forged));
		let parts = |id: Digest| Message::GetParts {
			echo: [2; 16],
			id,
			tag: 1,
			runs: vec![(0, 1)],
		};
		assert!(answered(&mut net, 1, 2, parts(forged)).is_empty());
		// Its proof does not hold: the fourth is struck for it.
		net.check(1);
		net.deliver();
		assert!(!net.nodes[1].chain.has(&forged));
		assert_eq!(net.struck, [(1, addr(3))]);
		assert!(!asked(&net, 2, 1, forged));
		net.struck.clear();
		net.nodes[1].later = None;

		// A block whose proof holds, but whose header states what the
		// chain does not come to with it, which the second has of the
		// first (the fourth being let go of, for what it sent): the second
		// checks its proof, and tells of it and gives it before it applies
		// it.
		net.nodes[1].applies_later = true;
		let (wrong, bytes) = {
			let chain = &net.nodes[0].chain;
			let mut block = mined(chain, vec![reward(77)]);
			block.header.statement = [7; 32];
			assert!(chain.mine(&mut block.header, 0, 10_000));
			let bytes =
				crate::body::pack(&crate::body::Body::of(&block.body), &block.header.statement);
			(block.header, bytes)
		};
		let id = wrong.id();
		let tip = Message::Tip {
			echo: [1; 16],
			header: wrong,
		};
		let asks = answered(&mut net, 1, 0, tip);
		let Some(Message::GetParts { tag, runs, .. }) = asks
			.iter()
			.find(|message| matches!(message, Message::GetParts { id: of, .. } if *of == id))
		else {
			panic!("not asked for: {asks:?}");
		};
		let mut given = Outcome::default();
		let check = check_of(&bytes);
		parts_of(&mut given, (addr(1), [1; 16]), (*tag, check), &bytes, runs);
		for (_, part) in given.send {
			net.deliver_one(0, 1, part);
		}
		let ours = &net.nodes[1].chain;
		assert!(ours.awaits(&id) && ours.held(&id).is_some());
		assert_eq!(ours.best(), first);
		net.deliver();
		// The third had it of the second, before the second applied it,
		// and found that it does not hold: it keeps to the chain that it
		// had, and strikes nobody.
		assert!(asked(&net, 2, 1, id));
		assert_eq!(net.nodes[2].chain.best(), first);
		assert!(!net.nodes[2].chain.has(&id));
		// The second finds so too, when it applies it: it has it no
		// longer, and gives none of it. And it strikes nobody.
		net.apply(1);
		net.deliver();
		let ours = &net.nodes[1].chain;
		assert!(!ours.has(&id) && ours.held(&id).is_none());
		assert_eq!(ours.best(), first);
		assert!(answered(&mut net, 1, 2, parts(id)).is_empty());
		assert!(net.struck.is_empty(), "{:?}", net.struck);

		// The first's next block holds: the third has it of the second
		// before the second applies it, and the one after; and every node
		// but the fourth is at it.
		net.away[3] = true;
		let next = make(&mut net, 0, true);
		net.announce(0);
		net.deliver();
		assert!(asked(&net, 2, 1, next));
		assert_eq!(net.nodes[1].chain.best(), first);
		assert_eq!(net.nodes[2].chain.best(), next);
		net.apply(1);
		net.nodes[1].applies_later = false;
		let last = make(&mut net, 0, true);
		net.announce(0);
		for _ in 0..10 {
			net.deliver();
			net.tick();
		}
		for node in &net.nodes[..3] {
			assert_eq!((node.chain.height(), node.chain.best()), (3, last));
		}
		assert!(net.struck.is_empty(), "{:?}", net.struck);
	}

	#[test]
	fn sync_slow_blocks() {
		// Peers that send every block that they are asked for, each a
		// second and a half after: in time for each asking, as they are
		// timed, and long after the others would have sent it. The
		// block is asked of another as well, by how long blocks take:
		// and the chain stands still for no longer than that.
		let slow = |bad: std::ops::Range<usize>| -> Meddle {
			Box::new(move |from, to, message, _| {
				let part = matches!(message, Message::Part { .. });
				let slow = part && to == 1 && bad.contains(&from);
				Some(match (slow, from == 1 || to == 1) {
					(true, _) => 1_500,
					(false, true) => 30,
					(false, false) => 0,
				})
			})
		};
		let mut net = among_bad(60);
		net.meddle = Some(slow(0..0));
		let (clean, _) = taken_among(&mut net, 0..0, |_, _| None, 60_000);
		let clean = clean.expect("the chain, with no slow peer");
		for bad in [2..3, 2..4, 2..6] {
			let mut net = among_bad(60);
			net.meddle = Some(slow(bad.clone()));
			let (took, stood) = taken_among(&mut net, bad.clone(), |_, _| None, 60_000);
			let took = took.expect("the chain, though some peers are slow");
			eprintln!("slow blocks, bad {bad:?}: {took} ms (clean {clean} ms), stood {stood} ms");
			assert!(took <= clean + 1_500, "{took} {clean}");
		}
	}

	#[test]
	fn sync_dripped_blocks() {
		// Peers that send a block of many parts a part at a time, each
		// a quarter of a second after the last: so that something of
		// it is always coming. The block is asked of another as well
		// when it has been as long as so many parts take of the
		// others, and the chain is not kept waiting on it.
		let drip = |bad: std::ops::Range<usize>| -> Meddle {
			Box::new(move |from, to, message, _| {
				Some(match message {
					Message::Part { index, .. } if to == 1 && bad.contains(&from) => {
						250 * (u64::from(*index) + 1)
					}
					_ if from == 1 || to == 1 => 30,
					_ => 0,
				})
			})
		};
		let parts = |net: &Net| {
			let chain = &net.nodes[0].chain;
			let bytes = chain.block(&chain.best()).unwrap();
			crate::message::parts(bytes.len() as u32)
		};
		let mut net = among_bad_of(16, 150);
		assert!(parts(&net) >= 6, "{}", parts(&net));
		net.meddle = Some(drip(0..0));
		let (clean, _) = taken_among(&mut net, 0..0, |_, _| None, 60_000);
		let clean = clean.expect("the chain, with no slow peer");
		for bad in [2..4, 2..6] {
			let mut net = among_bad_of(16, 150);
			net.meddle = Some(drip(bad.clone()));
			let (took, stood) = taken_among(&mut net, bad.clone(), |_, _| None, 60_000);
			let took = took.expect("the chain, though some peers are slow");
			eprintln!(
				"dripped blocks, bad {bad:?}: {took} ms (clean {clean} ms), stood {stood} ms"
			);
			assert!(took <= clean + 1_500, "{took} {clean}");
		}
	}

	/// A node at the tip of a chain of three blocks is told of the
	/// fourth by eight peers at once, and a second after by a ninth,
	/// which has it and sends what it is asked for of it. The eight
	/// send it too, unless they `drip`: then each answers every asking
	/// a second and a half after, with one part more of a thing that it
	/// says is as long as a block may be, and that is no block. How
	/// long the node is in having the block, in milliseconds, if it has
	/// it within `most`: and the peers that it asked for it, in the
	/// order that each was first asked.
	fn told_first_by_eight(drip: bool, most: u64) -> (Option<u64>, Vec<SocketAddr>) {
		let mut net = Net::new(1);
		let ids: Vec<Digest> = (1..=4u8)
			.map(|memo| net.grow(0, vec![reward(memo)]))
			.collect();
		let theirs = &net.nodes[0].chain;
		let mut chain = Chain::new(network());
		for id in &ids[..3] {
			let header = *theirs.header(id).unwrap();
			chain.take_header(&header, NOW / 1000).unwrap();
			assert_eq!(chain.take_body(id, theirs.body(id).unwrap()), Ok(true));
		}
		chain.changes();
		let new = ids[3];
		let header = *theirs.header(&new).unwrap();
		let bytes = theirs.block(&new).unwrap();
		let check = check_of(&bytes);
		let mut pool = Pool::with_policy(crate::pool::Policy::NONE);
		let mut sync = Sync::new();
		let peers: Vec<(SocketAddr, Cookie)> =
			(0..9).map(|node| (addr(node), [node as u8; 16])).collect();
		let ninth = addr(8);
		// What is on its way to the node, by when it comes: the eight
		// tell of the block now, and the ninth a second later.
		let mut coming: BTreeMap<(u64, usize), (SocketAddr, Message)> = BTreeMap::new();
		for node in 0..9 {
			let at = NOW + if node == 8 { 1_000 } else { 0 };
			let tip = Message::Tip {
				echo: [0; 16],
				header,
			};
			coming.insert((at, node), (addr(node), tip));
		}
		let (mut sent, mut asked, mut now) = (9, Vec::new(), NOW);
		while now - NOW <= most {
			let mut outcomes = Vec::new();
			while let Some(entry) = coming.first_entry() {
				if entry.key().0 > now {
					break;
				}
				let (from, message) = entry.remove();
				outcomes.push(sync.handle(&mut chain, &mut pool, &peers, from, message, now));
			}
			if chain.best() == new {
				return (Some(now - NOW), asked);
			}
			now += PACE;
			outcomes.push(sync.pace(&mut chain, &peers, now));
			if (now - NOW).is_multiple_of(1000) {
				outcomes.push(sync.tick(&mut chain, &pool, &peers, now));
			}
			for (to, message) in outcomes.into_iter().flat_map(|outcome| outcome.send) {
				let Message::GetParts { id, tag, runs, .. } = message else {
					continue;
				};
				let Some((first, _)) = runs.first().filter(|_| id == new) else {
					continue;
				};
				if !asked.contains(&to) {
					asked.push(to);
				}
				let drips = drip && to != ninth;
				let mut given = Outcome::default();
				match drips {
					// The first part that it is asked for, which has
					// not come yet: and no more.
					true => {
						let part = Message::Part {
							echo: [0; 16],
							tag,
							check: [1; 8],
							length: crate::body::BLOCK_MOST as u32,
							index: *first,
							bytes: vec![0; crate::message::PART_LEN],
						};
						given.send.push((to, part));
					}
					false => parts_of(&mut given, (to, [0; 16]), (tag, check), &bytes, &runs),
				}
				let lag = if drips { 1_500 } else { 30 };
				for (_, part) in given.send {
					coming.insert((now + lag, sent), (to, part));
					sent += 1;
				}
			}
		}
		(None, asked)
	}

	#[test]
	fn sync_block_dripped_by_first_tellers_comes_of_another() {
		// At the chain's tip, eight peers tell of each new block before
		// any other does, as those can that do not check it first: and
		// send it a part at a time, one for each asking, of a thing as
		// long as a block may be, so that something of it is always
		// coming and nothing ever comes whole. A ninth peer tells of
		// the block a second later, and has it. The block is to be had
		// of the ninth, and the node is not to stand a block behind for
		// as long as the eight care to go on: within ten minutes, which
		// is as long as a block is in being made.
		//
		// (With the eight sending the block as it is, it comes at once:
		// so it is not for how the peers are made here that it does not
		// come.)
		let (clean, _) = told_first_by_eight(false, 60_000);
		assert!(clean.is_some_and(|took| took <= 1_000), "{clean:?}");
		let (took, asked) = told_first_by_eight(true, 600_000);
		assert!(
			took.is_some(),
			"the block did not come in ten minutes, though the ninth peer ({}) told of it \
			 and has it: it was asked of {asked:?} alone",
			addr(8)
		);
	}

	/// How the peers that tell of a block first send it, in the tests
	/// of what such peers keep a node from.
	#[derive(Clone, Copy, PartialEq, Eq)]
	enum Sent {
		/// As it is, as the others do.
		Whole,
		/// For each asking, a second and a half after it, the first
		/// part that it was for, and no more: of a thing that is said
		/// to be as long as a block may be, and that is no block.
		Dripped,
		/// Of such a thing, a part each four tenths of a second from
		/// the first asking on, in their order, whatever is asked
		/// after: as a peer sends by a way that bears little.
		Steadily,
		/// Nothing at all.
		Nothing,
	}

	/// A node at the tip of a chain of three blocks is told of the
	/// fourth by the first `first` of its peers, one after another at
	/// the same moment, and `after` milliseconds later by `others`
	/// more, which have it and send what they are asked for of it,
	/// thirty milliseconds after. The first send it as `sent` says.
	/// With `trips`, the node has been answered by every one of them
	/// before: by each of the first within so many milliseconds as the
	/// first of the two, and by each of the others within the second.
	/// How long the node is in having the block, in milliseconds, if
	/// it has it within `most`: and the peers that it asked for it, in
	/// the order that each was first asked.
	fn told_first(
		(first, others, after): (usize, usize, u64),
		sent: Sent,
		trips: Option<(u64, u64)>,
		most: u64,
	) -> (Option<u64>, Vec<SocketAddr>) {
		let mut net = Net::new(1);
		let ids: Vec<Digest> = (1..=4u8)
			.map(|memo| net.grow(0, vec![reward(memo)]))
			.collect();
		let theirs = &net.nodes[0].chain;
		let mut chain = Chain::new(network());
		for id in &ids[..3] {
			let header = *theirs.header(id).unwrap();
			chain.take_header(&header, NOW / 1000).unwrap();
			assert_eq!(chain.take_body(id, theirs.body(id).unwrap()), Ok(true));
		}
		chain.changes();
		let new = ids[3];
		let header = *theirs.header(&new).unwrap();
		let bytes = theirs.block(&new).unwrap();
		let check = check_of(&bytes);
		let mut pool = Pool::with_policy(crate::pool::Policy::NONE);
		let mut sync = Sync::new();
		let all = first + others;
		let peers: Vec<(SocketAddr, Cookie)> = (0..all)
			.map(|node| (addr(node), [node as u8; 16]))
			.collect();
		if let Some((firsts, rest)) = trips {
			for node in 0..all {
				let link = sync.links.entry(addr(node)).or_default();
				link.timed(if node < first { firsts } else { rest });
			}
		}
		// What is on its way to the node, by when it comes.
		let mut coming: BTreeMap<(u64, usize), (SocketAddr, Message)> = BTreeMap::new();
		for node in 0..all {
			let at = NOW + if node < first { 0 } else { after };
			let tip = Message::Tip {
				echo: [0; 16],
				header,
			};
			coming.insert((at, node), (addr(node), tip));
		}
		// A part of what is no block, and is said to be as long as one
		// may be.
		let junk = |tag: u64, index: u16| Message::Part {
			echo: [0; 16],
			tag,
			check: [1; 8],
			length: crate::body::BLOCK_MOST as u32,
			index,
			bytes: vec![0; crate::message::PART_LEN],
		};
		let (mut count, mut asked, mut now) = (all, Vec::new(), NOW);
		while now - NOW <= most {
			let mut outcomes = Vec::new();
			while let Some(entry) = coming.first_entry() {
				if entry.key().0 > now {
					break;
				}
				let (from, message) = entry.remove();
				outcomes.push(sync.handle(&mut chain, &mut pool, &peers, from, message, now));
			}
			if chain.best() == new {
				return (Some(now - NOW), asked);
			}
			now += PACE;
			outcomes.push(sync.pace(&mut chain, &peers, now));
			if (now - NOW).is_multiple_of(1000) {
				outcomes.push(sync.tick(&mut chain, &pool, &peers, now));
			}
			for (to, message) in outcomes.into_iter().flat_map(|outcome| outcome.send) {
				let Message::GetParts { id, tag, runs, .. } = message else {
					continue;
				};
				let Some((from, _)) = runs.first().filter(|_| id == new) else {
					continue;
				};
				let begun = asked.contains(&to);
				if !begun {
					asked.push(to);
				}
				let mut given = Vec::new();
				match (node_of(&to) < first, sent) {
					(false, _) | (true, Sent::Whole) => {
						let mut whole = Outcome::default();
						parts_of(&mut whole, (to, [0; 16]), (tag, check), &bytes, &runs);
						given.extend(whole.send.into_iter().map(|(_, part)| (30, part)));
					}
					(true, Sent::Dripped) => given.push((1_500, junk(tag, *from))),
					// (All that it is to send within the time, from
					// its first asking: by that asking's tag, which
					// says what it is a part of.)
					(true, Sent::Steadily) if !begun => {
						let parts = (most - (now - NOW)) / 400;
						given.extend((0..parts).map(|at| (400 * (at + 1), junk(tag, at as u16))));
					}
					(true, Sent::Steadily | Sent::Nothing) => {}
				}
				for (lag, part) in given {
					coming.insert((now + lag, count), (to, part));
					count += 1;
				}
			}
		}
		(None, asked)
	}

	#[test]
	fn sync_block_dripped_by_three_comes_of_another_of_the_crew() {
		// At the chain's tip, three peers tell of a new block before
		// any other does, and five more a moment after: all eight are
		// of the crew of blocks, and it is not full. The three answer
		// sooner than the five, as those do that are nearer. And each
		// sends the block a part at a time, one for each asking, of a
		// thing as long as a block may be: so that something of it is
		// always coming and nothing ever comes whole. The block is
		// asked of the first that told of it, and of the second with
		// it; and when both have run out of time, of the one that
		// answers the soonest, which is the third. With three askings
		// out, none of which ever ends, it is asked of no other: though
		// five of the crew have it, and are asked for nothing. It is to
		// be had of one of those, and the node is not to stand a block
		// behind for as long as the three care to go on: within ten
		// minutes, which is as long as a block is in being made.
		//
		// (With the three sending the block as it is, it comes at
		// once.)
		let (plan, trips) = ((3, 5, 10), Some((5, 60)));
		let (clean, _) = told_first(plan, Sent::Whole, trips, 60_000);
		assert!(clean.is_some_and(|took| took <= 1_000), "{clean:?}");
		let (took, asked) = told_first(plan, Sent::Dripped, trips, 600_000);
		assert!(
			took.is_some(),
			"the block did not come in ten minutes, though five peers of the crew told of it \
			 and have it: it was asked of {asked:?} alone"
		);
	}

	#[test]
	fn sync_block_sent_steadily_by_first_tellers_comes_of_another() {
		// The eight that tell of each new block first send it steadily,
		// and slowly: a part each four tenths of a second, of a thing
		// as long as a block may be, as a peer sends a full block by a
		// way that bears little. It is more than a quarter of an hour
		// in coming so, and is no block when it has all come. So much
		// comes of each asking, and so evenly, that whatever time an
		// asking is given by what has come of it, as an asking for a
		// transaction is, these are given: an asking that ends only
		// when nothing comes of it, or when it has not earned its time,
		// ends none of these. A ninth peer tells of the block a second
		// later, and has it. What is long in coming of some, however
		// steadily, is to be asked of another that has it meanwhile:
		// the block is to be had of the ninth within ten minutes, which
		// is as long as a block is in being made.
		//
		// (With the eight sending the block as it is, it comes at
		// once.)
		let plan = (8, 1, 1_000);
		let (clean, _) = told_first(plan, Sent::Whole, None, 60_000);
		assert!(clean.is_some_and(|took| took <= 1_000), "{clean:?}");
		let (took, asked) = told_first(plan, Sent::Steadily, None, 600_000);
		assert!(
			took.is_some(),
			"the block did not come in ten minutes, though the ninth peer ({}) told of it \
			 and has it: it was asked of {asked:?} alone",
			addr(8)
		);
	}

	#[test]
	fn sync_block_unsent_by_first_tellers_comes_of_another() {
		// The eight that tell of each new block first send nothing of
		// it at all. Each has answered the node before, in six tenths
		// of a second: so an asking of one of them is given some two
		// seconds and a half, and twice as long each time that one of
		// its askings has run out of time. But an asking that nothing
		// comes of is asked again three times, each after two seconds,
		// and is then over: after eight seconds, which is before the
		// third asking of a peer has run out of the ten that it is
		// given. So no peer of the eight runs out of time a third time,
		// none is let go, the crew stays full of them, and the block is
		// asked of them in turn without end. A ninth peer tells of the
		// block a second later, and has it. An asking that came to
		// nothing is as much against its peer as one that ran out of
		// time, and a crew that is full of such is not closed to one
		// that has the block: it is to be had of the ninth within ten
		// minutes, which is as long as a block is in being made.
		//
		// (With the eight sending the block as it is, it comes at
		// once.)
		let (plan, trips) = ((8, 1, 1_000), Some((600, 60)));
		let (clean, _) = told_first(plan, Sent::Whole, trips, 60_000);
		assert!(clean.is_some_and(|took| took <= 1_000), "{clean:?}");
		let (took, asked) = told_first(plan, Sent::Nothing, trips, 600_000);
		assert!(
			took.is_some(),
			"the block did not come in ten minutes, though the ninth peer ({}) told of it \
			 and has it: it was asked of {asked:?} alone",
			addr(8)
		);
	}

	/// A node with nothing begins from a proof, the state being of two
	/// pieces, among `others` peers that have the chain: and the first
	/// node, which has it too, is a peer of it only from a second after
	/// it has asked the others for the state, and sends what it is
	/// asked for of it. If the others `drip`, each sends, of whatever
	/// it is asked for of the state, one part for each asking, a second
	/// and a half after: the first that the asking was for, and no
	/// more. (And the blocks as they are.) If `long`, what each of them
	/// sends as the roots of the state is a thing of a thousand parts,
	/// which is no roots. How long after the first node came the second
	/// has begun, in milliseconds, if it has within `most`: and the net.
	fn begun_with_one_come_after(
		others: usize,
		(drip, long): (bool, bool),
		most: u64,
	) -> (Option<u64>, Net) {
		let nodes = others + 2;
		let mut net = held_by(nodes, 1_100, 5);
		net.lag = vec![20; nodes];
		let height = net.nodes[0].chain.height();
		let target = net.nodes[0].chain.at(height - 2).unwrap();
		if long {
			let bytes = vec![0; 1000 * PART_LEN];
			for node in net.nodes.iter_mut().skip(2) {
				let served = (state_id(&target), check_of(&bytes), bytes.clone());
				node.served.push_back(served);
			}
		}
		// (The first part that each asking for the state was for, by
		// the asking's tag: the parts of anything else are let by.)
		let mut firsts: HashMap<u64, u16> = HashMap::new();
		net.meddle = Some(Box::new(move |from, to, message, _| match message {
			Message::GetState { tag, runs, .. } if drip && to >= 2 => {
				firsts.insert(*tag, runs.first().map_or(0, |run| run.0));
				Some(0)
			}
			Message::Part { tag, index, .. } if from >= 2 => match firsts.get(tag) {
				Some(first) => (index == first).then_some(1_500),
				None => Some(0),
			},
			_ => Some(0),
		}));
		net.away[0] = true;
		(2..nodes).for_each(|at| net.announce(at));
		// The roots, where they never come: and else the pieces.
		let asked = |net: &Net| match long {
			true => !asked_of(net, "GET_STATE").is_empty(),
			false => !pieces_asked(net).is_empty(),
		};
		assert!(net.run(60_000, asked).is_some());
		net.run(1_000, |_| false);
		net.away[0] = false;
		net.announce(0);
		let took = net.run(most, caught);
		(took, net)
	}

	#[test]
	fn sync_state_roots_dripped_by_the_crew_come_of_one_that_came_after() {
		// A node with nothing is to begin from a proof. The eight peers
		// that it has fill the crew of the state: and each sends, as
		// the roots of the state, a part for each asking, a second and
		// a half after, of a thing far longer than the roots are. (What
		// is sent as the roots may be said to be of sixty-four million
		// bytes, and is held to nothing until all of it has come.) A
		// ninth peer comes a moment after, which has the state, and
		// sends what it is asked for. The roots are asked of each of
		// the eight in turn, as the asking of the one before runs out
		// of time: once, for an asking that never ends. So none of them
		// runs out of time again, none is let go, the ninth is never
		// taken on, and the node never begins. The roots, and the state
		// after them, are to be had of the ninth: within ten minutes,
		// where they come within seconds of peers that send them.
		let (clean, _) = begun_with_one_come_after(8, (false, false), 60_000);
		assert!(clean.is_some_and(|took| took <= 10_000), "{clean:?}");
		let (took, net) = begun_with_one_come_after(8, (true, true), 600_000);
		let quick = net.nodes[1].sync.quick_to.as_ref();
		let asked: Vec<SocketAddr> = asked_of(&net, "GET_STATE").into_iter().map(addr).collect();
		assert!(
			took.is_some(),
			"the node has not begun in ten minutes, though a peer ({}) that has the state \
			 came: the state was asked of {asked:?} alone, the crew of the state being {:?}",
			addr(0),
			quick.map(|quick| quick.crew.peers())
		);
	}

	#[test]
	fn sync_state_piece_dripped_by_three_comes_of_another_of_the_crew() {
		// A node with nothing is to begin from a proof, and has three
		// peers: each sends what it is asked for of the state as it
		// is, but a part for each asking, a second and a half after.
		// A fourth peer comes a moment after the pieces were first
		// asked for, which has the state and sends what it is asked
		// for: the crew of the state is not full, and it is of it. A
		// piece is asked of one of the three, and of the next when
		// that one has run out of time, and of the third: and with
		// three askings out it is asked of no other, so that the
		// fourth, of which both pieces would come in a round trip, is
		// never asked for either. The node then begins when the three
		// have sent the greater piece a part at a time, which is some
		// minutes: and none of them is let go for it, as the piece
		// came of it in the end. A piece that three are long in
		// sending is to be asked of another of the crew that has it:
		// and the node begins within a minute of that one's coming.
		let (clean, _) = begun_with_one_come_after(3, (false, false), 60_000);
		assert!(clean.is_some_and(|took| took <= 10_000), "{clean:?}");
		let (took, net) = begun_with_one_come_after(3, (true, false), 60_000);
		let quick = net.nodes[1].sync.quick_to.as_ref();
		let asked: BTreeMap<SocketAddr, BTreeSet<u32>> = (pieces_asked(&net).into_iter())
			.map(|(node, pieces)| (addr(node), pieces))
			.collect();
		assert!(
			took.is_some(),
			"the node has not begun a minute after a peer ({}) that has the state came: the \
			 pieces were asked of {asked:?} alone, the crew of the state being {:?}",
			addr(0),
			quick.map(|quick| quick.crew.peers())
		);
	}

	#[test]
	fn sync_one_part_of_each_asking() {
		// A peer that sends, of each asking for the parts of a block, the
		// last part that was asked for and no other: so that the asking
		// is over a moment after, with all but one part of it lost. And
		// one block in three it sends whole, so that it is not let go for
		// running out of time. What is lost of its askings says nothing
		// of the way to the others, and is to take nothing from what they
		// are asked for: the node takes the chain of the four others in
		// little longer than with none such. (And not with what all the
		// peers are asked for at once brought down to the least that it
		// may be, and the others asked for a thing at a time.)
		let one = |bad: std::ops::Range<usize>| -> Meddle {
			// The last part that each asking of such a peer was for.
			let mut tops: HashMap<u64, u16> = HashMap::new();
			Box::new(move |from, to, message, _| {
				let lag = if from == 1 || to == 1 { 30 } else { 0 };
				match message {
					Message::GetParts { tag, runs, .. } if from == 1 && bad.contains(&to) => {
						let top = runs.iter().map(|(from, count)| from + count - 1).max();
						tops.insert(*tag, top.unwrap_or(0));
						Some(lag)
					}
					// (A block in three whole: by the number of the asking
					// for it.)
					Message::Part {
						tag, index, length, ..
					} if to == 1 && bad.contains(&from) && (tag >> 16) % 3 != 0 => {
						let last = crate::message::parts(*length) as u16 - 1;
						let top = tops.get(tag).copied().unwrap_or(0).min(last);
						(*index == top).then_some(lag)
					}
					_ => Some(lag),
				}
			})
		};
		// Five peers with a chain of blocks of a hundred parts each: the
		// first's, which the others answer from. The second node has
		// nothing.
		let held = || {
			let mut net = Net::new(6);
			for node in net.nodes.iter_mut().skip(2) {
				node.mirror = Some(0);
			}
			for memo in 1..=24 {
				net.grow(0, vec![spread(memo, 2000)]);
			}
			net
		};
		let mut net = held();
		net.meddle = Some(one(0..0));
		let (clean, _) = taken_among(&mut net, 0..0, |_, _| None, 60_000);
		let clean = clean.expect("the chain, with no such peer");
		for bad in [2..3, 2..4] {
			let mut net = held();
			net.meddle = Some(one(bad.clone()));
			let (took, stood) = taken_among(&mut net, 0..0, |_, _| None, 60_000);
			let took = took.expect("the chain, though some peers send a part of each asking");
			eprintln!(
				"one part of each asking, bad {bad:?}: {took} ms (clean {clean} ms), stood {stood} ms"
			);
			assert!(
				took <= clean + 1_500,
				"with {} of five peers sending one part of each asking, the chain took {took} ms: \
				 and {clean} ms with none such",
				bad.len()
			);
		}
	}

	#[test]
	fn sync_peers_that_lose_a_part_in_three_slow_not_the_others() {
		// Three peers of seven lose one part in three of what they send,
		// as those do that are reached by a poor way, or that have more
		// asked of them than they have room to send: each sends every
		// block that it is asked for in the end, none sends nothing, and
		// nothing tells them from honest peers, which they may be. What
		// their askings lose is theirs, and says nothing of the way to
		// the four others: the node takes the chain in little longer
		// than with none such, the four being asked for what the three
		// are slow to bring. (And not with what all the peers are asked
		// for at once made less by every asking of the three, and more
		// by a quarter of each of the others'.)
		let lossy = |bad: std::ops::Range<usize>| -> Meddle {
			let mut sent = 0u64;
			Box::new(move |from, to, message, _| {
				let lag = if from == 1 || to == 1 { 30 } else { 0 };
				let part = matches!(message, Message::Part { .. });
				let theirs = part && to == 1 && bad.contains(&from);
				sent += u64::from(theirs);
				(!(theirs && sent.is_multiple_of(3))).then_some(lag)
			})
		};
		// Seven peers with a chain of blocks of a hundred parts each: the
		// first's, which the others answer from. The second node has
		// nothing.
		let held = || {
			let mut net = Net::new(8);
			for node in net.nodes.iter_mut().skip(2) {
				node.mirror = Some(0);
			}
			for memo in 1..=24 {
				net.grow(0, vec![spread(memo, 2000)]);
			}
			net
		};
		let mut net = held();
		net.meddle = Some(lossy(0..0));
		let (clean, _) = taken_among(&mut net, 0..0, |_, _| None, 60_000);
		let clean = clean.expect("the chain, with no such peer");
		let mut net = held();
		net.meddle = Some(lossy(2..5));
		let (took, stood) = taken_among(&mut net, 0..0, |_, _| None, 60_000);
		let took = took.expect("the chain, though three peers lose a part in three");
		eprintln!(
			"three of seven lose a part in three: {took} ms (clean {clean} ms), stood {stood} ms"
		);
		assert!(net.struck.is_empty(), "{:?}", net.struck);
		assert!(
			took <= clean + 1_500,
			"with three of seven peers losing one part in three, the chain took {took} ms: \
			 and {clean} ms with none such"
		);
	}

	#[test]
	fn sync_one_part_of_each_asking_for_the_state() {
		// The same of the state that a node begins from, which is asked
		// for by its pieces as a block is by its parts, of the peers that
		// told of a chain as high: two of five send, of each asking for
		// the roots or for a piece, the last part that was asked for and
		// no other. What is lost of their askings is to take nothing from
		// what the three others are asked for: the node begins from the
		// proof, and comes to the chain, in little longer than with none
		// such. (And not with what all the peers are asked for at once
		// brought down to the least that it may be, for seconds on end.)
		let one = |bad: std::ops::Range<usize>| -> Meddle {
			// The last part that each asking of such a peer was for.
			let mut tops: HashMap<u64, u16> = HashMap::new();
			Box::new(move |from, to, message, _| match message {
				Message::GetState { tag, runs, .. } if from == 1 && bad.contains(&to) => {
					let top = runs.iter().map(|(from, count)| from + count - 1).max();
					tops.insert(*tag, top.unwrap_or(0));
					Some(0)
				}
				Message::Part {
					tag, index, length, ..
				} if to == 1 && tops.contains_key(tag) => {
					let last = crate::message::parts(*length) as u16 - 1;
					(*index == tops[tag].min(last)).then_some(0)
				}
				_ => Some(0),
			})
		};
		// A state of thirty-two pieces, held by five peers, a round trip
		// of sixty milliseconds away.
		let begun = |bad: std::ops::Range<usize>| {
			let mut net = held_by(6, 32 * 1024 - 8, 5);
			net.meddle = Some(one(bad));
			let took = taken(&mut net, 15);
			assert!(net.struck.is_empty(), "{:?}", net.struck);
			took
		};
		let (clean, took) = (begun(0..0), begun(2..4));
		eprintln!("one part of each asking for the state: {took} ms (clean {clean} ms)");
		assert!(
			took <= clean + 1_500,
			"with two of five peers sending one part of each asking for the state, the node \
			 was {took} ms in beginning from the proof: and {clean} ms with none such"
		);
	}

	#[test]
	fn sync_parts_of_nothing_while_idle_slow_not_the_next_block() {
		// A node that has taken the chain of its five peers, a round trip
		// of a hundred milliseconds away: more than a thousand parts, in
		// long enough to tell at what rate parts come, which is some
		// thousands a second. Then it has nothing to ask for, and for a
		// minute one of the peers sends it a part of nothing, five in
		// three seconds: a part that answers no asking, which is let lie,
		// and is nothing that a peer is struck for. After that a block of
		// some hundreds of parts is made, and all tell of it. What a peer
		// sent unasked, while nothing was asked for, says nothing of what
		// the way to the others bears: the block comes in little longer
		// than where no such part was sent. (And not a few parts at a
		// time: the parts of that minute having been taken for the rate
		// that parts come at, and what all the peers are asked for at
		// once held to four seconds of it.)
		let next = |drips: bool| -> (u64, usize) {
			let mut net = Net::new(6);
			for node in net.nodes.iter_mut().skip(2) {
				node.mirror = Some(0);
			}
			for memo in 1..=12 {
				net.grow(0, vec![spread(memo, 2000)]);
			}
			net.meddle = Some(Box::new(|from, to, _, _| {
				Some(if from == 1 || to == 1 { 50 } else { 0 })
			}));
			let (took, _) = taken_among(&mut net, 0..0, |_, _| None, 60_000);
			assert!(took.is_some_and(|took| took > 500), "{took:?}");
			// The minute: a part of nothing each six tenths of a second.
			for step in 1..=300u64 {
				net.run(190, |_| false);
				if step.is_multiple_of(5) {
					net.tick_now();
				}
				if !drips || !step.is_multiple_of(3) {
					continue;
				}
				let part = Message::Part {
					echo: [1; 16],
					tag: u64::MAX,
					check: [1; 8],
					length: 1,
					index: 0,
					bytes: vec![0],
				};
				let peers = net.peers(1);
				let node = &mut net.nodes[1];
				let outcome = node.sync.handle(
					&mut node.chain,
					&mut node.pool,
					&peers,
					addr(2),
					part,
					net.now,
				);
				net.act(1, outcome);
			}
			assert!(net.struck.is_empty(), "{:?}", net.struck);
			// The block, and how many askings it came in.
			let asked = net.asked.len();
			net.grow(0, vec![spread(99, 16_000)]);
			let (took, _) = taken_among(&mut net, 0..0, |_, _| None, 60_000);
			let parts = |(from, _, message): &&(usize, usize, Message)| {
				*from == 1 && matches!(message, Message::GetParts { .. })
			};
			let askings = net.asked[asked..].iter().filter(parts).count();
			(took.expect("the block"), askings)
		};
		let (clean, few) = next(false);
		let (took, askings) = next(true);
		eprintln!(
			"a block after a minute of parts of nothing: {took} ms in {askings} askings (with \
			 none such {clean} ms in {few})"
		);
		assert!(
			took <= 2 * clean,
			"after a minute in which one peer sent a part of nothing now and then, the next \
			 block took {took} ms to come, in {askings} askings: and {clean} ms in {few} with \
			 no such part sent"
		);
	}

	#[test]
	fn sync_wrong_block_told_first() {
		// A peer that is the first to tell of each new block, and
		// sends another's transactions for it: the block is asked of
		// the next that tells of it, and is not passed over.
		let mut net = among_bad(5);
		let (took, _) = taken_among(&mut net, 0..0, |_, _| None, 10_000);
		assert!(took.is_some());
		net.meddle = Some(Box::new(|from, to, message, _| {
			let part = matches!(message, Message::Part { .. });
			(!(part && from == 2 && to == 1)).then_some(0)
		}));
		let wrong = crate::body::pack(&crate::body::Body::of(&[reward(99)]), &[]);
		for memo in 6..=8 {
			let asked = net.asked.len();
			let next = net.grow(0, vec![reward(memo)]);
			let header = *net.nodes[0].chain.header(&next).unwrap();
			let peers = net.peers(1);
			let node = &mut net.nodes[1];
			let message = Message::Tip {
				echo: [1; 16],
				header,
			};
			let outcome = node.sync.handle(
				&mut node.chain,
				&mut node.pool,
				&peers,
				addr(2),
				message,
				net.now,
			);
			net.act(1, outcome);
			let forged = |_: &Net, _: &Digest| Some(wrong.clone());
			let (took, _) = taken_among_since(&mut net, asked, 2..3, forged, 10_000);
			assert!(took.is_some_and(|took| took <= 1_000), "{took:?}");
			assert!(net.nodes[1].sync.spurned.is_empty());
		}
		assert!(net.struck.contains(&(1, addr(2))));
	}

	#[test]
	#[ignore]
	fn sync_pulls_silent() {
		// Of four peers, one, two or three that send no part of
		// anything: the state, and the blocks after it, come of the
		// others, in little longer than with all of them sending.
		let all = all_quick();
		for bad in [1usize, 2, 3] {
			let mut net = held_by(5, SIXTEEN, 5);
			net.meddle = Some(Box::new(move |from, to, message, _| {
				let silent = to == 1 && (2..2 + bad).contains(&from);
				(!(silent && matches!(message, Message::Part { .. }))).then_some(0)
			}));
			let took = taken(&mut net, 20);
			eprintln!("silent {bad} of 4: {took} ms, all quick: {all} ms");
			assert!(took <= all + 1_500, "{took} {all}");
		}
	}

	#[test]
	fn sync_tip_lie() {
		// A peer that tells of a chain far higher than any, and sends
		// no header of it, keeps a node that is to begin from a proof
		// from nothing: the state is taken of the others meanwhile.
		let (mut net, _, _) = proven_among(3, 9, true);
		let heavy = net.nodes[0].chain.best();
		net.meddle = Some(Box::new(|from, to, _, _| {
			(from != 2 && to != 2).then_some(0)
		}));
		let mut header = *net.nodes[0].chain.header(&heavy).unwrap();
		let peers = net.peers(1);
		let tell = |net: &mut Net, header: Header| {
			let node = &mut net.nodes[1];
			let message = Message::Tip {
				echo: [1; 16],
				header,
			};
			let outcome = node.sync.handle(
				&mut node.chain,
				&mut node.pool,
				&peers,
				addr(2),
				message,
				net.now,
			);
			net.act(1, outcome);
		};
		// One that is higher than a chain could be by now is no header:
		// what it claims of its work meets no target of that height.
		// Whoever tells of it is struck, and not taken to be so high.
		(header.height, header.before) = (100_000, header.body);
		tell(&mut net, header);
		assert_eq!(net.nodes[1].sync.tips.get(&addr(2)), None);
		assert_eq!(net.struck, [(1, addr(2))]);
		// One that is somewhat higher than any can claim what would
		// meet its target, with no work done: and is taken to be.
		header.height = 100;
		let now = net.now / 1000;
		while !net.nodes[1].chain.plausible(&header, now) {
			header.nonce[0] += 1;
		}
		tell(&mut net, header);
		assert_eq!(net.nodes[1].sync.tips.get(&addr(2)), Some(&100));
		net.announce(0);
		let begun = (0..30).any(|_| {
			net.deliver();
			net.tick();
			net.nodes[1].chain.best() == heavy
		});
		assert!(begun);
		assert_eq!(net.nodes[1].chain.base(), 7);
	}

	#[test]
	fn sync_begins_withheld() {
		// A node that is far behind a chain whose headers come, and of
		// which no block and nothing of the outputs does, is kept by
		// it from no other chain: it takes the blocks of one of less
		// work as they come, while it waits to begin from the greater.
		let (mut net, makes, _) = proven_among(3, 9, true);
		let heavy = net.nodes[0].chain.best();
		let mut lesser = Vec::new();
		for memo in 101..=103 {
			lesser.push(grow_proven(&mut net, 2, &makes, memo));
		}
		net.meddle = Some(Box::new(|from, _, message, _| {
			let withheld = from == 0 && matches!(message, Message::Part { .. });
			(!withheld).then_some(0)
		}));
		net.announce(0);
		net.deliver();
		let node = &net.nodes[1];
		assert!(node.chain.header(&heavy).is_some() && node.sync.quick_to.is_some());
		assert_eq!(node.chain.height(), 0);
		net.announce(2);
		for _ in 0..5 {
			net.deliver();
			net.tick();
		}
		let node = &net.nodes[1];
		assert_eq!((node.chain.height(), node.chain.best()), (3, lesser[2]));
		assert!(node.sync.quick_to.is_some() && node.sync.spurned.is_empty());
		// And goes on with it, block by block, though it is to begin
		// from the other still: as a node that mines is not kept from
		// mining by it for ever.
		let next = grow_proven(&mut net, 2, &makes, 104);
		net.announce(2);
		net.deliver();
		let node = &net.nodes[1];
		assert_eq!((node.chain.height(), node.chain.best()), (4, next));
		assert!(matches!(
			node.sync.behind(&node.chain, net.now),
			super::Behind::Blocks { best, .. } if best == heavy
		));
		// When the greater chain is given, it is begun from.
		net.meddle = None;
		assert!(net.settle(60));
		let node = &net.nodes[1];
		assert_eq!((node.chain.best(), node.chain.base()), (heavy, 7));
	}

	/// The blocks that `node` was told to keep the state as begun
	/// anew from: each time as what was kept of it piece by piece,
	/// with nothing of it told again.
	fn bases(node: &Node) -> Vec<Digest> {
		let base = |keep: &Keep| match keep {
			Keep::State(change) if change.anew => {
				assert!(change.staged && change.records.is_empty() && change.named.is_empty());
				Some(change.to)
			}
			_ => None,
		};
		node.kept.iter().filter_map(base).collect()
	}

	/// The block of the node `at` of `net` at the height `height`.
	fn base_at(net: &Net, at: usize, height: u32) -> Digest {
		net.nodes[at].chain.at(height).unwrap()
	}

	/// The state as of a block of the height 3 and of no id, as it comes
	/// from another node, whole: its next position and the roots of its
	/// outputs and of its names are `state`, the roots of its pieces
	/// `roots` and the parts of its names `parts`; and the pieces are
	/// `pieces`, and those of the names `named`.
	fn received(
		(next, outputs, names): (u64, Digest, Digest),
		roots: &[Digest],
		parts: &[(Part, Digest)],
		pieces: &[(u32, Vec<(u64, Record)>)],
		named: &[(u32, Vec<(u128, name::Record)>)],
	) -> Arc<Snapshot<MemBackend>> {
		let target = pagereceive::Target {
			height: 3,
			id: [3; 32],
			next,
			outputs,
			names,
		};
		let mut receiving = Receiving::create(MemBackend::new(), target, roots, parts).unwrap();
		let pieces: Vec<(u32, &[(u64, Record)])> =
			pieces.iter().map(|(at, r)| (*at, &r[..])).collect();
		receiving.put_pieces(&pieces).unwrap();
		let named: Vec<(u32, &[(u128, name::Record)])> =
			named.iter().map(|(at, r)| (*at, &r[..])).collect();
		receiving.put_names(&named).unwrap();
		Arc::new(receiving.finish(UNDO).unwrap().snapshot())
	}

	#[test]
	fn sync_sequences_fuzz() {
		// Three nodes that keep to the rules, and a fourth that does not,
		// through a great many turns of events, in an order of no
		// pattern: the three make blocks, on whatever each has, so that
		// their chains part and come together; what they send each other
		// is lost, or comes late and out of its order; and the fourth
		// sends them messages that are well made and are not what it was
		// asked, or are of nothing that there is: headers of any chain
		// here in any order, tips that are old, or were changed after
		// their work was done, parts of nothing, and askings for what
		// there is none of.
		//
		// Whatever the order, nothing brings a node to a stop; no node
		// that keeps to the rules is struck by another; and once nothing
		// more is lost, the three come to one chain.
		let (tries, seed) = crate::testing::fuzz_params(12, 0x5e90);
		for n in 0..tries {
			let mut chance = crate::testing::Tries(seed.wrapping_mul(0x9e37).wrapping_add(n) | 1);
			let mut net = Net::new(4);
			for memo in 1..=3 {
				net.grow(0, vec![reward(memo)]);
			}
			net.announce(0);
			let mut memo = 10u8;
			let bad = 3;
			for _ in 0..(30 + chance.under(60)) {
				match chance.under(12) {
					// A node makes a block or a few, and tells of it.
					0..=2 => {
						let at = chance.under(3);
						for _ in 0..1 + chance.under(3) {
							memo = memo.wrapping_add(1);
							net.grow(at, vec![reward(memo)]);
						}
						net.announce(at);
					}
					// Time goes by.
					3 | 4 => net.tick(),
					// The fourth sends something.
					5..=7 => {
						let to = chance.under(3);
						let message = forged(&net, &mut chance);
						net.deliver_one(bad, to, message);
					}
					// Some of what is on its way comes: or is lost, or
					// waits behind what was sent after it.
					_ => {
						for _ in 0..chance.under(24) {
							let Some((from, to, message)) = net.sent.pop_front() else {
								break;
							};
							match chance.under(10) {
								0 => {}
								1 | 2 => net.sent.push_back((from, to, message)),
								_ => net.deliver_one(from, to, message),
							}
						}
					}
				}
			}
			// None of the three struck another of them.
			let honest = |(by, whom): &(usize, SocketAddr)| *by == bad || *whom == addr(bad);
			assert!(
				net.struck.iter().all(honest),
				"seed {} try {}: {:?}",
				seed,
				n,
				net.struck
			);
			// And with nothing more lost, they come to one chain: that
			// of whichever has the most work, when one of them has made
			// a block more, so that no two are of the same.
			let one = |net: &Net| {
				let best = net.nodes[0].chain.best();
				net.nodes[..3].iter().all(|node| node.chain.best() == best)
			};
			let mut came = false;
			for _ in 0..6 {
				for _ in 0..1500 {
					net.deliver();
					if one(&net) {
						break;
					}
					net.tick();
				}
				came = one(&net);
				if came {
					break;
				}
				memo = memo.wrapping_add(1);
				net.grow(0, vec![reward(memo)]);
				net.announce(0);
			}
			let heights: Vec<u32> = net.nodes.iter().map(|node| node.chain.height()).collect();
			assert!(came, "seed {} try {}: heights {:?}", seed, n, heights);
		}
	}

	/// A message that is well made, of what the nodes of `net` have or
	/// of nothing: as a peer that does not keep to the rules sends.
	fn forged(net: &Net, chance: &mut crate::testing::Tries) -> Message {
		let echo = [3; 16];
		// Any header that any node has, by its height.
		let header = |chance: &mut crate::testing::Tries| -> Header {
			let chain = &net.nodes[chance.under(4)].chain;
			let height = chance.under(chain.height() as usize + 1) as u32;
			let id = chain.at(height).expect("a block of the chain");
			*chain.header(&id).expect("its header")
		};
		match chance.under(8) {
			0 => Message::Tip {
				echo,
				header: header(chance),
			},
			// Changed after its work was done.
			1 => {
				let mut changed = header(chance);
				match chance.under(4) {
					0 => changed.time += 1,
					1 => changed.height += 1 + chance.under(50) as u32,
					2 => changed.before[chance.under(32)] ^= 1,
					_ => changed.mix[0] ^= 1,
				}
				Message::Tip {
					echo,
					header: changed,
				}
			}
			2 | 3 => {
				let mut headers: Vec<Header> =
					(0..chance.under(5)).map(|_| header(chance)).collect();
				if chance.under(2) == 0 {
					headers.sort_by_key(|header| header.height);
				}
				let from = match (headers.first(), chance.under(3)) {
					(Some(first), 0) => first.height,
					_ => chance.under(40) as u32,
				};
				Message::Headers {
					echo,
					from,
					headers,
				}
			}
			4 => Message::GetHeaders {
				echo,
				from: [0, 1, 5, 1000, u32::MAX][chance.under(5)],
				count: chance.next() as u8,
			},
			5 => Message::GetParts {
				echo,
				id: match chance.under(2) {
					0 => header(chance).id(),
					_ => [chance.next() as u8; 32],
				},
				tag: chance.next() % 8,
				runs: (0..chance.under(4))
					.map(|_| (chance.next() as u16, chance.next() as u16))
					.collect(),
			},
			6 => Message::Part {
				echo,
				tag: chance.next() % 64,
				check: check_of(&[chance.next() as u8; 4]),
				length: [0, 1, 300, 5000, u32::MAX][chance.under(5)],
				index: chance.under(6) as u16,
				bytes: vec![chance.next() as u8; chance.under(200)],
			},
			_ => Message::Have {
				echo,
				ids: (0..chance.under(5))
					.map(|_| [chance.next() as u8; 32])
					.collect(),
			},
		}
	}

	#[test]
	fn sync_fuzz() {
		// The state as it comes to a node that begins from a proof: the
		// roots of its pieces, a piece of the outputs, and a piece of
		// the names, each as a peer sends it, and a great many things
		// that are nearly each. Nothing that is read brings the node to
		// a stop, and what is read is written as the bytes that it was
		// read from.
		let record = |position: u64| Record {
			commitment: [position as u8; 32],
			memo: [(position >> 8) as u8; 20],
			amount: position + 1,
			made: 3,
		};
		let part = |seed: u8| ((seed % 4, u128::from(seed)), [seed; 32]);
		let names: Vec<(Part, Digest)> = Vec::new();
		let samples = [
			roots_bytes(2060, &[[1; 32], [2; 32], [3; 32]], &names),
			roots_bytes(5, &[[4; 32]], &[part(1)]),
			roots_bytes(0, &[], &[]),
		];
		crate::testing::fuzz_decoder("roots_from", &samples, 20_000, |bytes| {
			let (next, roots, names) = roots_from(bytes)?;
			let _ = top_root(&roots);
			Some(Some(roots_bytes(next, &roots, &names)))
		});
		let first = 2u64 << PIECE;
		let own: Vec<(u64, Record)> = [0, 5, 9, 1023]
			.iter()
			.map(|at| (first + at, record(first + at)))
			.collect();
		let samples = [piece_bytes(2, &own), piece_bytes(2, &own[..1])];
		let read = crate::testing::fuzz_decoder("piece_from", &samples, 20_000, |bytes| {
			let records = piece_from(2, bytes)?;
			let _ = piece_root(&records);
			Some(Some(piece_bytes(2, &records)))
		});
		assert!(read > 0);
		// The names: under whichever part of their tree has them all.
		let named = |name: &str| name::Record {
			name: Name::new(name).unwrap(),
			owner: [1; 32],
			value: [2; 32],
			memo: crate::name::unnumbered([3; 32]),
		};
		let mut records: Vec<(u128, name::Record)> = ["alice", "bob", "carol"]
			.iter()
			.map(|name| (named(name).name.place(), named(name)))
			.collect();
		records.sort_by_key(|(place, _)| *place);
		let bytes = named_bytes(&records);
		let parts = (0..=128u8).map(|level| (level, 0u128));
		let whole: Vec<Part> = parts
			.filter(|part| named_from(*part, &bytes).is_some())
			.collect();
		assert!(!whole.is_empty());
		let part = whole[0];
		crate::testing::fuzz_decoder("named_from", &[bytes], 20_000, |bytes| {
			let records = named_from(part, bytes)?;
			Some(Some(named_bytes(&records)))
		});
	}

	#[test]
	fn sync_pieces() {
		// Outputs of three pieces: the first with some spent, the
		// second with all spent, the third begun. From the roots
		// alone, the root of the tree: and from each piece alone, its
		// root.
		let record = |position: u64| Record {
			commitment: [position as u8; 32],
			memo: [(position >> 8) as u8; 20],
			amount: position + 1,
			made: 3,
		};
		let spent = |position: &u64| position % 7 == 3 || (1024..2048).contains(position);
		let next = 2060;
		let records: Vec<(u64, Record)> = (0..next)
			.filter(|position| !spent(position))
			.map(|position| (position, record(position)))
			.collect();
		let mut tree = Tree::new(outputs::HEIGHT, Domain::Outputs);
		for (position, record) in &records {
			tree.put(u128::from(*position), record.leaf());
		}
		let empty = Tree::new(PIECE, Domain::Outputs).root();
		let root = |piece: u128| tree.kept_at(PIECE, piece).unwrap_or(empty);
		let roots: Vec<Digest> = (0..3).map(root).collect();
		assert!(roots[0] != empty && roots[1] == empty && roots[2] != empty);
		assert_eq!(
			roots_from(&roots_bytes(next, &roots, &[])),
			Some((next, roots.clone(), Vec::new()))
		);
		let top = top_root(&roots);
		assert_eq!(top, tree.root());
		// Kept as they come, they are the tree: and outputs over what
		// was kept are those outputs.
		let mut pieces = Vec::new();
		for piece in 0..3 {
			let first = u64::from(piece) << PIECE;
			let within = |(position, _): &&(u64, Record)| (first..first + 1024).contains(position);
			let own: Vec<(u64, Record)> = records.iter().filter(within).copied().collect();
			let bytes = piece_bytes(piece, &own);
			assert_eq!(bytes.len(), 2 + 66 * own.len());
			assert_eq!(piece_from(piece, &bytes), Some(own.clone()));
			let root = piece_root(&own);
			assert_eq!(root, roots[piece as usize]);
			if !own.is_empty() {
				pieces.push((piece, own));
			}
			// A piece that is short of an output, or has one that is
			// other than it was, is of another root.
			if let Some((_, rest)) = piece_from(piece, &bytes).unwrap().split_first() {
				assert_ne!(piece_root(rest), root);
			}
		}
		let none = Names::new().root();
		let made = received((next, tree.root(), none), &roots, &[], &pieces, &[]);
		assert_eq!(made.counts(), (records.len() as u64, 0));
		let over = Outputs::over(next, made);
		assert_eq!(
			(over.root(), over.records()),
			(tree.root(), records.clone())
		);
		for position in [0, 3, 1023, 1500, 2059] {
			assert_eq!(over.beside(position), tree.beside(u128::from(position)));
			assert_eq!(
				over.record(position),
				(!spent(&position)).then_some(record(position))
			);
		}

		// No outputs: no piece, and the root of a tree with no leaf.
		let none = Some((0, Vec::new(), Vec::new()));
		assert_eq!(roots_from(&roots_bytes(0, &[], &[])), none);
		assert_eq!(top_root(&[]), Outputs::new().root());
		// Roots that are not one for each piece up to the next
		// position are none: nor is a next position that a tree has
		// no place for.
		let bytes = roots_bytes(next, &roots, &[]);
		assert_eq!(roots_from(&bytes[..bytes.len() - 1]), None);
		assert_eq!(roots_from(&roots_bytes(next, &roots[..2], &[])), None);
		assert_eq!(roots_from(&roots_bytes(2048, &roots, &[])), None);
		assert_eq!(roots_from(&roots_bytes(1 << 42, &[], &[])), None);
		assert_eq!(roots_from(&[0; 7]), None);
		// And a piece: its outputs each after the one before, each
		// within the piece, and as many as it says.
		let some = [(2048, record(1)), (2050, record(2))];
		let bytes = piece_bytes(2, &some);
		assert_eq!(piece_from(2, &bytes), Some(some.to_vec()));
		assert_eq!(piece_from(2, &bytes[..bytes.len() - 1]), None);
		assert_eq!(piece_from(2, &[bytes.as_slice(), &[0]].concat()), None);
		let mut again = bytes.clone();
		again[68..70].copy_from_slice(&[0, 0]);
		assert_eq!(piece_from(2, &again), None);
		again[68..70].copy_from_slice(&1024u16.to_le_bytes());
		assert_eq!(piece_from(2, &again), None);
		again[68..70].copy_from_slice(&1023u16.to_le_bytes());
		assert_eq!(piece_from(2, &again).unwrap()[1].0, 2048 + 1023);
		assert_eq!(piece_from(2, &[]), None);
		assert_eq!(piece_from(2, &[0, 0]), Some(Vec::new()));
		// What each is known by as it comes is its own.
		assert_ne!(piece_id(&[1; 32], 0), state_id(&[1; 32]));
		assert_ne!(piece_id(&[1; 32], 0), piece_id(&[1; 32], 1));
		assert_ne!(piece_id(&[1; 32], 0), piece_id(&[2; 32], 0));
	}

	#[test]
	fn sync_begins() {
		// A node that is told of a chain that it is far behind asks
		// for the headers, for the block that is two under the best
		// and for the outputs after it: and begins from there, by the
		// one proof, with no block before applied. The two blocks
		// after, it asks for and applies as any.
		let (mut net, makes, checks) = proven(9, true);
		net.announce(0);
		assert!(net.settle(3));
		let (ours, theirs) = (&net.nodes[1], &net.nodes[0]);
		assert_eq!((ours.chain.height(), ours.chain.base()), (9, 7));
		assert_eq!((ours.chain.begun(), theirs.chain.begun()), (7, 0));
		assert_eq!(ours.chain.outputs().root(), theirs.chain.outputs().root());
		assert_eq!(checks.checks.load(Ordering::Relaxed), 3);
		// Three blocks were asked for, and the outputs: their roots,
		// and the one piece that they are. And are to be kept, with
		// all the headers: the outputs as they came, and none of them
		// with the state as it is told of after.
		assert_eq!((sent(&net, "GET_PARTS"), sent(&net, "GET_STATE")), (3, 2));
		assert_eq!(bases(ours), [base_at(&net, 0, 7)]);
		assert_eq!(ours.state.coming().1, 2);
		let state = ours.state.state();
		assert_eq!((state.begun(), ours.state.snapshot().counts().0), (7, 9));
		// In mind are the two outputs of the blocks that it applied,
		// with the hashes over them: and none of the seven that came.
		assert_eq!(ours.chain.in_mind().0, 2 + 42 + 4);
		let kept = |keep: &&Keep| matches!(keep, Keep::Body(..));
		assert_eq!(ours.kept.iter().filter(kept).count(), 3);
		let kept = |keep: &&Keep| matches!(keep, Keep::Header(..));
		assert_eq!(ours.kept.iter().filter(kept).count(), 9);
		for height in 0..=9 {
			assert_eq!(ours.chain.at(height), theirs.chain.at(height));
		}
		let has = |height: u32| ours.chain.has(&ours.chain.at(height).unwrap());
		assert!(!has(6) && has(7) && has(8) && has(9));
		assert!(ours.sync.states.is_empty() && ours.sync.quick_to.is_none());
		// It goes on as any node does: and begins from nothing again.
		let next = grow_proven(&mut net, 0, &makes, 10);
		net.announce(0);
		assert!(net.settle(3));
		let ours = &net.nodes[1];
		assert_eq!((ours.chain.height(), ours.chain.base()), (10, 7));
		assert_eq!((ours.chain.best(), bases(ours).len()), (next, 1));
		assert!(ours.sync.quick_to.is_none());
		assert_eq!((sent(&net, "GET_PARTS"), sent(&net, "GET_STATE")), (4, 2));

		// A chain that it is not far behind is applied, each block:
		// four blocks are not more than four.
		let (mut net, makes, checks) = proven(4, true);
		net.announce(0);
		assert!(net.settle(3));
		let ours = &net.nodes[1];
		assert_eq!((ours.chain.height(), ours.chain.base()), (4, 0));
		assert_eq!(checks.checks.load(Ordering::Relaxed), 4);
		assert!(bases(ours).is_empty());
		// And a node that has a chain begins as one with none does,
		// when it is far behind: here twelve blocks, of which it
		// applies fewer than all, and is at the last.
		for memo in 5..=16 {
			grow_proven(&mut net, 0, &makes, memo);
		}
		net.announce(0);
		assert!(net.settle(4));
		let ours = &net.nodes[1];
		assert_eq!((ours.chain.height(), ours.chain.base()), (16, 14));
		assert_eq!(bases(ours), [base_at(&net, 0, 14)]);
		assert!(checks.checks.load(Ordering::Relaxed) < 16);
		// Five are more than four.
		let (mut net, ..) = proven(5, true);
		net.announce(0);
		assert!(net.settle(3));
		let ours = &net.nodes[1];
		assert_eq!((ours.chain.height(), ours.chain.base()), (5, 3));

		// Any chain is applied, each block, by a node that is never to
		// begin from a proof: or is to only when it cannot go over to
		// the chain another way: or has no proofs.
		for (point, behind, proofs) in [(0, 4, true), (2, 0, true), (2, 4, false)] {
			let (mut net, ..) = proven(9, true);
			(net.nodes[1].sync.point, net.nodes[1].sync.behind) = (point, behind);
			if !proofs {
				net.nodes[1].chain = Chain::new(network());
			}
			net.announce(0);
			assert!(net.settle(3));
			let ours = &net.nodes[1];
			assert_eq!((ours.chain.height(), ours.chain.base()), (9, 0));
			assert!(bases(ours).is_empty());
		}
	}

	#[test]
	fn sync_begins_pieces() {
		// Outputs of more than one piece, of which one is more than
		// one message asks for: the node asks for each, some parts at
		// a time, holds each to its root, and begins from them all.
		let (mut net, makes, _) = proven(0, true);
		let many = 1030;
		let mut outputs: Vec<Output> = (0..many).map(|at| paid(1, at as u8)).collect();
		outputs[0].amount = 1500 * COIN - (many - 1);
		let first = Transaction {
			inputs: Vec::new(),
			outputs,
			operations: Vec::new(),
			..Transaction::default()
		};
		grow_proven_of(&mut net, 0, &makes, vec![first]);
		for memo in 2..=7 {
			grow_proven(&mut net, 0, &makes, memo);
		}
		net.announce(0);
		assert!(net.settle(4));
		let (ours, theirs) = (&net.nodes[1], &net.nodes[0]);
		assert_eq!((ours.chain.height(), ours.chain.base()), (7, 5));
		assert_eq!(ours.chain.outputs().root(), theirs.chain.outputs().root());
		assert_eq!(bases(ours), [base_at(&net, 0, 5)]);
		// The roots, and each of the two pieces in one asking, the
		// first being of some sixty parts: kept as the top of the tree
		// and the two pieces.
		assert_eq!(sent(&net, "GET_STATE"), 1 + 1 + 1);
		assert_eq!(ours.state.coming().1, 3);
		assert_eq!(ours.state.snapshot().counts().0, 1036);
		let (view, _) = theirs.chain.view_at(&base_at(&net, 0, 5)).unwrap();
		let past = ours.state.state().past(5).unwrap().unwrap();
		assert_eq!(past.roots().0, view.root());
		assert_eq!(past.piece(1).unwrap().unwrap(), view.range(1024, 2048));
		// Of all that, the node has in mind what the two blocks that
		// it applied did.
		assert!(ours.chain.in_mind().0 < 2 * 44);
		for position in [0, 500, 1023, 1024, 1035] {
			let (had, have) = (ours.chain.outputs(), theirs.chain.outputs());
			assert_eq!(had.record(position), have.record(position));
			assert_eq!(had.beside(position), have.beside(position));
		}
	}

	/// A name's record, for the tests: of the owner `owner`.
	fn named(name: &str, owner: [u8; 32]) -> name::Record {
		name::Record {
			name: Name::new(name).unwrap(),
			owner,
			value: [3; 32],
			memo: crate::name::unnumbered([4; 32]),
		}
	}

	#[test]
	fn sync_named() {
		// The names, as they are given to a node that begins from a
		// proof: by parts of their tree, each with few enough names
		// under it, and the names under each part as a piece.
		let mut names = Names::new();
		for at in 0..40 {
			names.put(named(&format!("name_{}", at), [at; 32]));
		}
		let all = names.range(0, u128::MAX);
		let places: Vec<u128> = all.iter().map(|(place, _)| *place).collect();
		// With four names to a part at the most: every name is under
		// one part, each part has one to four, and the part above it
		// has more.
		let parts = cut_by(&places, 4);
		let under = |part: Part| {
			let (first, last) = span(part);
			names.range(first, last)
		};
		let mut hashed: Parts = Vec::new();
		for part in &parts {
			assert!((1..=4).contains(&under(*part).len()));
			assert!(under((part.0 + 1, part.1 >> 1)).len() > 4);
			let hash = names.node(usize::from(part.0), part.1).unwrap();
			hashed.push((*part, hash));
		}
		let within: usize = parts.iter().map(|part| under(*part).len()).sum();
		assert_eq!(within, 40);
		assert!(parts.len() > 10 && parts.iter().any(|part| part.0 != parts[0].0));
		// As the roots have them: and the root of the whole tree is
		// made from them.
		let bytes = roots_bytes(0, &[], &hashed);
		assert_eq!(bytes.len(), 8 + 49 * hashed.len());
		assert_eq!(roots_from(&bytes), Some((0, Vec::new(), hashed.clone())));
		// And not more parts than the names of many years are cut into,
		// each a name's own place: though they follow one another.
		let many = super::NAME_PARTS_MOST as u128 + 1;
		let fine: super::Parts = (0..many).map(|place| ((0, place), [1; 32])).collect();
		assert_eq!(roots_from(&roots_bytes(0, &[], &fine)), None);
		let fine = &fine[..super::NAME_PARTS_MOST];
		assert!(roots_from(&roots_bytes(0, &[], fine)).is_some());
		let root = named_root(&hashed);
		assert_eq!(root, names.root());
		// Kept as they come, the pieces are the tree: and names over
		// what was kept are those names.
		let mut pieces = Vec::new();
		for (at, (part, hash)) in hashed.iter().enumerate() {
			let own = under(*part);
			let bytes = named_bytes(&own);
			assert_eq!(bytes.len(), 2 + 128 * own.len());
			assert_eq!(named_from(*part, &bytes), Some(own.clone()));
			let made = part_root(*part, &own);
			assert_eq!(made, *hash);
			// Short of a name, a piece is of another hash: and it is
			// no piece of a part that its names are not under.
			assert_ne!(part_root(*part, &own[1..]), *hash);
			let other = (part.0, part.1 ^ 1);
			assert_eq!(named_from(other, &bytes), None);
			pieces.push((at as u32, own));
		}
		let empty = Outputs::new().root();
		let made = received((0, empty, names.root()), &[], &hashed, &[], &pieces);
		assert_eq!(made.counts(), (0, 40));
		let over = Names::over(made);
		assert_eq!((over.root(), over.in_mind()), (names.root(), 0));
		assert_eq!(over.range(0, u128::MAX), all);
		for (place, record) in &all {
			assert_eq!(over.at(*place), Some(*record));
			assert_eq!(over.beside(*place), names.beside(*place));
		}

		// Few names are one part, which is the whole tree: and its
		// piece is all of them.
		assert_eq!(cut(&places), [(128, 0)]);
		let whole = [((128, 0), names.root())];
		assert_eq!(named_root(&whole), names.root());
		assert_eq!(part_root((128, 0), &all), names.root());
		// No names: no part, and the root of a tree with no leaf.
		assert_eq!(cut(&[]), []);
		assert_eq!(named_root(&[]), Names::new().root());
		// One name more than a piece has, all with the same bits
		// first: the tree is parted where they part.
		let dense: Vec<u128> = (0..=NAMES_A_PIECE as u128).collect();
		assert_eq!(cut(&dense), [(8, 0), (8, 1)]);
		assert_eq!(span((8, 1)), (256, 511));
		let high: Vec<u128> = dense.iter().map(|at| u128::MAX - 256 + at).collect();
		let last = u128::MAX >> 8;
		assert_eq!(cut(&high), [(8, last - 1), (8, last)]);
		// Down to the leaves, where two names are side by side.
		assert_eq!(cut_by(&[4, 5, 1 << 127], 1), [(0, 4), (0, 5), (127, 1)]);
		assert_eq!(span((0, 7)), (7, 7));
		assert_eq!(span((128, 0)), (0, u128::MAX));

		// Roots whose parts are not parts of the tree, each wholly
		// after the one before and not empty, are none.
		let (first, second) = (hashed[0], hashed[1]);
		let roots = |parts: &[(Part, Digest)]| roots_from(&roots_bytes(0, &[], parts));
		assert!(roots(&[first, second]).is_some());
		assert_eq!(roots(&[second, first]), None);
		assert_eq!(roots(&[first, first]), None);
		// A part that is under another.
		let (level, place) = first.0;
		assert_eq!(roots(&[((level + 1, place >> 1), [7; 32]), first]), None);
		assert_eq!(roots(&[first, ((level + 1, place >> 1), [7; 32])]), None);
		// A level that the tree has not, and a place that the level
		// has not.
		assert_eq!(roots(&[((129, 0), [7; 32])]), None);
		assert_eq!(roots(&[((128, 1), [7; 32])]), None);
		assert_eq!(roots(&[((127, 2), [7; 32])]), None);
		assert!(roots(&[((127, 1), [7; 32])]).is_some());
		assert!(roots(&[((0, u128::MAX), [7; 32])]).is_some());
		// An empty part, which the roots do not give.
		assert_eq!(roots(&[((0, 5), [0; 32])]), None);
		let empty = Names::new().root();
		assert_eq!(roots(&[((128, 0), empty)]), None);
		let bytes = roots_bytes(0, &[], &[first]);
		assert_eq!(roots_from(&bytes[..bytes.len() - 1]), None);
		// And a piece: its names each after the one before, at least
		// one, no more than a piece has, and as many as it says.
		let some = &all[..3];
		let bytes = named_bytes(some);
		assert_eq!(named_from((128, 0), &bytes), Some(some.to_vec()));
		assert_eq!(named_from((128, 0), &bytes[..bytes.len() - 1]), None);
		assert_eq!(named_from((128, 0), &named_bytes(&[])), None);
		assert_eq!(
			named_from((128, 0), &named_bytes(&[some[1], some[0]])),
			None
		);
		assert_eq!(
			named_from((128, 0), &named_bytes(&[some[0], some[0]])),
			None
		);
		let mut many = vec![0; 2 + 128 * (NAMES_A_PIECE + 1)];
		many[..2].copy_from_slice(&(NAMES_A_PIECE as u16 + 1).to_le_bytes());
		assert_eq!(named_from((128, 0), &many), None);
		// Bytes that are no name.
		let mut wrong = bytes.clone();
		wrong[2] = b'A';
		assert_eq!(named_from((128, 0), &wrong), None);
	}

	#[test]
	fn sync_begins_named() {
		// A node that begins from a proof is given the names with the
		// outputs: as they were after the block that it begins from,
		// held to what that block's header states. What the blocks
		// after it do to the names, the node does.
		let (mut net, makes, _) = proven(0, true);
		let owner = key().public();
		let records = ["alice", "bob", "carol"].map(|name| named(name, owner.hash()));
		let with = |operations: Vec<Op>, memo: u8| Transaction {
			operations,
			..reward(memo)
		};
		// A commitment a block, each the second output of its block:
		// and all three revealed in one, as many blocks after the last
		// of them as a name may be.
		for (at, record) in records.iter().enumerate() {
			let commit = Op::Commit {
				commit: record.commit(&[at as u8; 32]),
				memo: [0; 20],
			};
			grow_proven_of(&mut net, 0, &makes, vec![with(vec![commit], at as u8)]);
		}
		let reveal = |(at, record): (usize, &name::Record)| Op::Reveal {
			record: *record,
			salt: [at as u8; 32],
			position: 2 * at as u64 + 1,
		};
		let reveals: Vec<Op> = records.iter().enumerate().map(reveal).collect();
		for memo in 10..=14 {
			grow_proven(&mut net, 0, &makes, memo);
		}
		grow_proven_of(&mut net, 0, &makes, vec![with(reveals, 4)]);
		for memo in 5..=6 {
			grow_proven(&mut net, 0, &makes, memo);
		}
		// After the block that the node is to begin from, one of the
		// names is handed on.
		let later = named("alice", [9; 32]).with_serial(1);
		let update = Op::Update {
			record: later,
			was: records[0].hash(),
			key: owner,
			signature: key().sign(0, &later.to_sign(&records[0].hash())),
		};
		grow_proven_of(&mut net, 0, &makes, vec![with(vec![update], 7)]);
		grow_proven(&mut net, 0, &makes, 8);
		net.announce(0);
		assert!(net.settle(4));
		let (ours, theirs) = (&net.nodes[1], &net.nodes[0]);
		assert_eq!((ours.chain.height(), ours.chain.base()), (13, 11));
		assert_eq!(bases(ours), [base_at(&net, 0, 11)]);
		assert_eq!(ours.chain.names().root(), theirs.chain.names().root());
		assert_eq!(ours.chain.outputs().root(), theirs.chain.outputs().root());
		// The roots, the one piece of the outputs, and the one piece
		// of the names: kept as the tops of the two trees, and the
		// two pieces.
		assert_eq!(sent(&net, "GET_STATE"), 3);
		assert_eq!(ours.state.coming().1, 3);
		assert_eq!(ours.state.snapshot().counts().1, 3);
		// What was kept is the names as they were after that block,
		// and their tree: before the name was handed on.
		let (_, view) = theirs.chain.view_at(&base_at(&net, 0, 11)).unwrap();
		assert_eq!(view.record(&later.name), Some(records[0]));
		let past = ours.state.state().past(11).unwrap().unwrap();
		let parts = past.name_parts().unwrap().len() as u32;
		let kept: Vec<(u128, name::Record)> = (0..parts)
			.flat_map(|at| past.names_piece(at).unwrap().unwrap())
			.collect();
		assert_eq!(kept, view.range(0, u128::MAX));
		assert_eq!(past.roots().1, view.root());
		// And the names are as the chain's are: of which the node has
		// in mind what the blocks that it applied did.
		for record in [later, records[1], records[2]] {
			let (had, have) = (ours.chain.names(), theirs.chain.names());
			assert_eq!(had.record(&record.name), Some(record));
			let place = record.name.place();
			assert_eq!(had.beside(place), have.beside(place));
		}
		assert_eq!(
			ours.chain.names().minded().0,
			[(later.name.place(), Some(later))]
		);
		assert!(ours.chain.in_mind().0 < 2 * 44 + 130);
	}

	/// A chain of eleven blocks with their proofs, among `nodes` nodes,
	/// in which a name is committed to and then revealed, as many
	/// blocks later as it may be: with its record.
	fn proven_named(nodes: usize) -> (Net, name::Record) {
		let (mut net, makes, _) = proven_among(nodes, 0, true);
		let record = named("alice", [1; 32]);
		let commit = Op::Commit {
			commit: record.commit(&[0; 32]),
			memo: [0; 20],
		};
		let reveal = Op::Reveal {
			record,
			salt: [0; 32],
			position: 1,
		};
		let with = |operation: Op, memo: u8| Transaction {
			operations: vec![operation],
			..reward(memo)
		};
		grow_proven_of(&mut net, 0, &makes, vec![with(commit, 1)]);
		for memo in 2..=6 {
			grow_proven(&mut net, 0, &makes, memo);
		}
		grow_proven_of(&mut net, 0, &makes, vec![with(reveal, 7)]);
		for memo in 8..=11 {
			grow_proven(&mut net, 0, &makes, memo);
		}
		(net, record)
	}

	#[test]
	fn sync_named_not() {
		// Names that are not what the block's header states are not
		// begun from. What a node gives of them, first: the one part,
		// which is the whole tree, and the one name.
		let state = |block: Digest, piece: u32| Message::GetState {
			echo: [0; 16],
			block,
			piece,
			tag: u64::from(piece) + 1,
			runs: vec![(0, 16)],
		};
		let given = |net: &mut Net, piece: u32| {
			let target = net.nodes[0].chain.at(9).unwrap();
			match &answered(net, 0, 1, state(target, piece))[..] {
				[] => None,
				[Message::Part { bytes, .. }] => Some(bytes.clone()),
				_ => panic!("not one part"),
			}
		};
		let hash = |bytes: &Vec<u8>| check_of(bytes);
		let (mut net, record) = proven_named(2);
		let target = net.nodes[0].chain.at(9).unwrap();
		let (next, roots, parts) = roots_from(&given(&mut net, ROOTS).unwrap()).unwrap();
		let names = net.nodes[0].chain.names().root();
		assert_eq!(parts, [((128, 0), names)]);
		let place = record.name.place();
		let piece = given(&mut net, NAMED).unwrap();
		assert_eq!(named_from((128, 0), &piece), Some(vec![(place, record)]));
		assert_eq!(given(&mut net, NAMED | 1), None);

		// A peer that gives roots whose part of the names is of
		// another tree: the node keeps nothing of them, and waits for a
		// peer that gives the chain's ([`waits_for_good`]).
		let (mut net, _) = proven_named(3);
		let bytes = roots_bytes(next, &roots, &[((128, 0), [7; 32])]);
		let served = (state_id(&target), hash(&bytes), bytes);
		net.nodes[0].served.push_front(served);
		let wanted = |net: &Net| {
			net.nodes[1]
				.kept
				.iter()
				.any(|keep| matches!(keep, Keep::Want(..)))
		};
		waits_for_good(&mut net, target, |net| assert!(!wanted(net)));
		assert_eq!(
			net.nodes[1].chain.names().record(&record.name),
			Some(record)
		);

		// A peer that gives the roots, and names that are not those
		// of their part: another record, or bytes that are no piece.
		// Likewise, keeping what came.
		let other = named("alice", [2; 32]);
		for bytes in [named_bytes(&[(place, other)]), vec![1; 2000]] {
			let (mut net, _) = proven_named(3);
			let served = (piece_id(&target, NAMED), hash(&bytes), bytes);
			net.nodes[0].served.push_front(served);
			waits_for_good(&mut net, target, |net| assert!(wanted(net)));
			assert_eq!(
				net.nodes[1].chain.names().record(&record.name),
				Some(record)
			);
		}

		// With another peer that has that chain, it asks that one for
		// the names: and begins from the block.
		let (mut net, _) = proven_named(3);
		let bytes = named_bytes(&[(place, other)]);
		let served = (piece_id(&target, NAMED), hash(&bytes), bytes);
		net.nodes[0].served.push_front(served);
		net.announce(0);
		assert!(net.settle(10));
		let ours = &net.nodes[1];
		assert_eq!((ours.chain.height(), ours.chain.base()), (11, 9));
		assert_eq!(bases(ours), [target]);
		let state = ours.state.snapshot();
		assert_eq!(names::Under::record(&*state, place), Some(record));
		assert_eq!(ours.chain.names().root(), names);
		assert_eq!(ours.chain.names().in_mind(), 0);
	}

	#[test]
	fn sync_tip_lie_after() {
		// A peer that sends the headers of the chain, as the others do,
		// and then tells of one far higher and sends nothing of it: the
		// node waits on what that peer is asked for, as on any that has
		// shown that it sends, and for no longer than those askings take
		// to run out of time. Then it begins from a proof, under the
		// headers that it has.
		let (mut net, _, _) = proven_among(3, 9, true);
		let heavy = net.nodes[0].chain.best();
		net.nodes[2].mirror = Some(0);
		net.meddle = Some(Box::new(|from, _, message, _| {
			let above = matches!(message, Message::Headers { from, .. } if *from > 9);
			(from != 2 || !above).then_some(0)
		}));
		let began = net.now;
		net.announce(0);
		net.announce(2);
		net.deliver();
		assert!(net.nodes[1].chain.header(&heavy).is_some());
		let mut header = *net.nodes[0].chain.header(&heavy).unwrap();
		(header.height, header.before) = (100, header.body);
		while !net.nodes[1].chain.plausible(&header, net.now / 1000) {
			header.nonce[0] += 1;
		}
		let peers = net.peers(1);
		let node = &mut net.nodes[1];
		let message = Message::Tip {
			echo: [2; 16],
			header,
		};
		let outcome = node.sync.handle(
			&mut node.chain,
			&mut node.pool,
			&peers,
			addr(2),
			message,
			net.now,
		);
		net.act(1, outcome);
		assert_eq!(net.nodes[1].sync.tips.get(&addr(2)), Some(&100));
		let begun = (0..60).any(|_| {
			net.deliver();
			net.tick();
			net.nodes[1].chain.best() == heavy
		});
		let took = net.now - began;
		assert!(begun && took <= 20_000, "{} after {} ms", begun, took);
		assert!(net.nodes[1].chain.base() > 0);
	}

	#[test]
	fn sync_tip_lie_during() {
		// A peer that sends runs of the headers, as the others do, and
		// while they still come tells of a chain far higher, and sends
		// nothing of it: it is the one peer left to ask once the others'
		// headers end, and cannot be let go for that. The node waits on it
		// for no longer than a while after its headers were last taken,
		// and begins from a proof under the headers that it has.
		let (mut net, _, _) = proven_among(3, 90, true);
		let heavy = net.nodes[0].chain.best();
		net.nodes[2].mirror = Some(0);
		let lied = std::rc::Rc::new(std::cell::Cell::new(false));
		let lies = std::rc::Rc::clone(&lied);
		net.meddle = Some(Box::new(move |from, _, message, _| {
			let above = matches!(message, Message::Headers { from, .. } if *from > 90);
			(from != 2 || !lies.get() || !above).then_some(0)
		}));
		let began = net.now;
		net.announce(0);
		net.announce(2);
		// Message by message, until the run that the peer is asked for
		// is coming: then it tells of more, and its run comes whole, and
		// the others' headers end.
		while let Some((from, to, message)) = net.sent.pop_front() {
			net.deliver_one(from, to, message);
			let climb = net.nodes[1].sync.climb.as_ref();
			if climb.is_some_and(|climb| (66..90).contains(&climb.next)) {
				break;
			}
		}
		lied.set(true);
		net.nodes[1].sync.tip(addr(2), 1000);
		net.deliver();
		let climb = net.nodes[1].sync.climb.as_ref();
		assert!(climb.is_some_and(|climb| climb.gave.contains(&addr(2)) && climb.next > 90));
		let begun = (0..60).any(|_| {
			net.deliver();
			net.tick();
			net.nodes[1].chain.best() == heavy
		});
		let took = net.now - began;
		assert!(begun && took <= 30_000, "{} after {} ms", begun, took);
		assert!(net.nodes[1].chain.base() > 0);
	}

	#[test]
	fn sync_waits_in_the_dark() {
		// Headers have come, with more to come, and then nothing comes
		// of any peer at all, as when the way to all of them is down:
		// the node does not go on without the headers for that, however
		// long it lasts. It asks the peers for a header that it has, each
		// second, to see whether they are heard. When one answers, the
		// peers are heard, the headers have had their time, and it goes
		// on: so a peer that keeps headers back, the others being heard,
		// keeps the node no longer than before.
		let (mut net, ..) = proven_among(3, 3, true);
		net.nodes[1].sync.tip(addr(2), 10);
		let dark = std::rc::Rc::new(std::cell::Cell::new(false));
		let down = std::rc::Rc::clone(&dark);
		net.meddle = Some(Box::new(move |from, _, _, _| {
			(from != 2 && !down.get()).then_some(0)
		}));
		net.announce(0);
		net.deliver();
		assert!(
			net.nodes[1]
				.chain
				.header(&net.nodes[0].chain.best())
				.is_some()
		);
		dark.set(true);
		net.names.clear();
		for _ in 0..120 {
			net.deliver();
			net.tick();
		}
		let ours = &net.nodes[1];
		assert!(ours.chain.height() == 0 && ours.sync.fetches.is_empty());
		assert!(ours.sync.quick_to.is_none());
		// (Asked each second, once the headers' time was over: of the
		// peers that there are, a few bytes each. With what the peer
		// that told of more is asked again and again.)
		let probes = sent(&net, "GET_HEADERS");
		assert!((100..=3 * 120).contains(&probes), "{}", probes);
		// The way is there again, and the one peer sends no more than
		// before: the other answers, and the node goes on.
		dark.set(false);
		for _ in 0..5 {
			net.deliver();
			net.tick();
		}
		net.deliver();
		assert_eq!(net.nodes[1].chain.height(), 3);
		assert!(net.struck.is_empty());
		// A node that is told to wait longer for headers does.
		let (mut net, ..) = proven_among(3, 3, true);
		net.nodes[1].sync.headers_wait = Some(30_000);
		net.nodes[1].sync.tip(addr(2), 10);
		net.meddle = Some(Box::new(|from, _, _, _| (from != 2).then_some(0)));
		net.announce(0);
		for _ in 0..20 {
			net.deliver();
			net.tick();
		}
		assert_eq!(net.nodes[1].chain.height(), 0);
		for _ in 0..20 {
			net.deliver();
			net.tick();
		}
		net.deliver();
		assert_eq!(net.nodes[1].chain.height(), 3);
	}

	#[test]
	fn sync_waits_for_headers() {
		// A node with nothing asks for no block while headers that it
		// did not know are still coming: it may be far behind, and
		// then asks for none of the first. But headers that came long
		// ago, or a climb that is over, keep nothing waiting.
		let climb = |came: Option<u64>| {
			let mut climb = Climb::new(1);
			climb.came = came;
			climb
		};
		let (mut net, ..) = proven(3, true);
		net.nodes[1].sync.climb = Some(climb(Some(NOW - 10 * ASK_AGAIN)));
		net.announce(0);
		net.deliver();
		assert!(net.nodes[1].sync.climb.is_none());
		assert_eq!(net.nodes[1].chain.height(), 3);
		// Headers that have just come, with more to come of a peer that
		// told of a higher chain and has not sent them: they are waited
		// for, while they come and for a while after, and no longer.
		let (mut net, ..) = proven_among(3, 3, true);
		net.nodes[1].sync.tip(addr(2), 10);
		net.meddle = Some(Box::new(|from, _, _, _| (from != 2).then_some(0)));
		net.announce(0);
		net.deliver();
		let ours = &net.nodes[1];
		assert!(ours.chain.header(&net.nodes[0].chain.best()).is_some());
		assert!(ours.chain.height() == 0 && ours.sync.fetches.is_empty());
		assert!(
			ours.sync
				.climb
				.as_ref()
				.is_some_and(|climb| climb.next == 4)
		);
		for _ in 0..10 {
			net.deliver();
			net.tick();
		}
		net.deliver();
		assert_eq!(net.nodes[1].chain.height(), 3);
		// A node that is never to begin from a proof waits for none.
		let (mut net, ..) = proven_among(3, 3, true);
		net.nodes[1].sync.point = 0;
		net.nodes[1].sync.tip(addr(2), 10);
		net.meddle = Some(Box::new(|from, _, _, _| (from != 2).then_some(0)));
		net.announce(0);
		net.deliver();
		assert_eq!(net.nodes[1].chain.height(), 3);
	}

	/// The second node of `net`, whose peer the first gives it a state
	/// that is not the chain's: for a while it begins from nothing, and
	/// applies no block, waiting for the state, with that peer struck;
	/// and `then` holds of `net`. Then a peer comes that answers from
	/// the first's chain, as the first does but for that, and it begins
	/// from the block `target`. (The third node is that peer, and is no
	/// peer of any until then.)
	fn waits_for_good(net: &mut Net, target: Digest, then: impl Fn(&Net)) {
		net.nodes[2].mirror = Some(0);
		net.away[2] = true;
		net.announce(0);
		for _ in 0..5 {
			net.deliver();
			net.tick();
		}
		net.deliver();
		let ours = &net.nodes[1];
		assert_eq!((ours.chain.height(), ours.chain.base()), (0, 0));
		assert!(ours.sync.quick_to.is_some() && bases(ours).is_empty());
		assert!(net.struck.contains(&(1, addr(0))));
		then(net);
		net.away[2] = false;
		net.announce(2);
		for _ in 0..10 {
			net.deliver();
			net.tick();
		}
		net.deliver();
		let ours = &net.nodes[1];
		assert_eq!(bases(ours), [target]);
		assert_eq!(ours.chain.best(), net.nodes[0].chain.best());
		assert_eq!(
			ours.chain.outputs().root(),
			net.nodes[0].chain.outputs().root()
		);
	}

	#[test]
	fn sync_begins_not() {
		// A peer that gives roots that are not those of the outputs
		// after the block: the node begins from nothing of them, and
		// keeps nothing. Struck, the peer is asked no more for the
		// state, and the node waits, applying no block, until a peer
		// comes that gives it: and then begins from it. So with bytes
		// that are no roots, and bytes that are not of the hash that
		// they were said to have.
		let other = roots_bytes(0, &[], &[]);
		let hash = |bytes: &Vec<u8>| check_of(bytes);
		let none = vec![1; 2000];
		let wanted = |net: &Net| {
			net.nodes[1]
				.kept
				.iter()
				.any(|keep| matches!(keep, Keep::Want(..)))
		};
		for (bytes, hash) in [
			(other.clone(), hash(&other)),
			(none.clone(), hash(&none)),
			(none.clone(), [7; 8]),
		] {
			let (mut net, ..) = proven_among(3, 6, true);
			let target = net.nodes[0].chain.at(4).unwrap();
			let served = (state_id(&target), hash, bytes);
			net.nodes[0].served.push_front(served);
			waits_for_good(&mut net, target, |net| assert!(!wanted(net)));
			assert_eq!(net.nodes[1].sync.quick_tries, 0);
		}

		// A peer that gives the roots, and a piece that is not what
		// its root says: outputs that are not those, or bytes that are
		// no piece. Likewise, keeping what came meanwhile.
		for bytes in [piece_bytes(0, &[]), vec![1; 2000]] {
			let (mut net, ..) = proven_among(3, 6, true);
			let target = net.nodes[0].chain.at(4).unwrap();
			let served = (piece_id(&target, 0), hash(&bytes), bytes);
			net.nodes[0].served.push_front(served);
			waits_for_good(&mut net, target, |net| assert!(wanted(net)));
		}

		// With another peer that has that chain, it asks that one for
		// the piece: and begins from the block, the rest of what came
		// being kept as it was.
		let (mut net, ..) = proven_among(3, 6, true);
		let height = net.nodes[0].chain.height();
		let target = net.nodes[0].chain.at(height - 2).unwrap();
		let bytes = piece_bytes(0, &[]);
		let served = (piece_id(&target, 0), hash(&bytes), bytes);
		net.nodes[0].served.push_front(served);
		net.announce(0);
		assert!(net.settle(10));
		let ours = &net.nodes[1];
		assert_eq!((ours.chain.height(), ours.chain.base()), (6, 4));
		assert_eq!((bases(ours), ours.sync.quick_tries), (vec![target], 0));
		let past = ours.state.state().past(4).unwrap().unwrap();
		assert_eq!(past.piece(0).unwrap().unwrap().len(), 4);
		assert_eq!(net.nodes[2].chain.base(), 0);
		assert!(sent(&net, "GET_STATE") >= 3);

		// A proof that the node finds to be none: it begins from no
		// block, and applies none.
		let (mut net, _, checks) = proven(6, false);
		net.announce(0);
		assert!(!net.settle(120));
		let ours = &net.nodes[1];
		assert_eq!((ours.chain.height(), ours.chain.base()), (0, 0));
		assert!(checks.checks.load(Ordering::Relaxed) >= 3);
		assert!(bases(ours).is_empty());

		// What it asks for is lost, and the chain goes on meanwhile:
		// the peer still has the outputs after that block, which it
		// can go back to, and the node begins from it when it asks
		// again.
		let (mut net, makes, _) = proven(6, true);
		net.announce(0);
		net.lost = |count| count > 4;
		assert_eq!(net.deliver(), 4);
		assert!(net.nodes[1].sync.quick_to.is_some());
		net.lost = |_| false;
		grow_proven(&mut net, 0, &makes, 7);
		net.announce(0);
		assert!(net.settle(60));
		let ours = &net.nodes[1];
		assert_eq!((ours.chain.height(), ours.chain.base()), (7, 4));
		assert_eq!(bases(ours), [base_at(&net, 0, 4)]);

		// A node begins from outputs only when all that it kept of
		// them is kept: until whoever keeps them says so, it waits.
		let (mut net, ..) = proven(6, true);
		net.announce(0);
		net.deliver();
		let peers = net.peers(1);
		let node = &mut net.nodes[1];
		assert!(
			node.sync
				.quick_to
				.as_ref()
				.is_some_and(|quick| quick.left == 0)
		);
		let (coming, done) = node.state.coming();
		assert_eq!((node.chain.base(), done, node.sync.emitted), (0, 2, 2));
		node.sync.staged(coming.clone(), 1);
		let outcome = node.sync.tick(&mut node.chain, &node.pool, &peers, net.now);
		assert!(!outcome.moved && node.chain.base() == 0);
		node.sync.staged(None, 2);
		let outcome = node.sync.tick(&mut node.chain, &node.pool, &peers, net.now);
		assert!(!outcome.moved && node.chain.base() == 0);
		node.sync.staged(coming, 2);
		let outcome = node.sync.tick(&mut node.chain, &node.pool, &peers, net.now);
		assert!(outcome.moved && node.chain.base() == 4);
	}

	#[test]
	fn sync_roots_of_fine_names_hold_not_the_chain() {
		use std::time::{Duration, Instant};
		// A peer that is asked for the roots gives as many parts of the
		// names' tree as are taken at the most, each a name's own place
		// and far from the next: bytes that are roots as they are sent,
		// and of the hash that they were said to have. They are not the
		// chain's, and the node begins from nothing of them. But the
		// root of the names is not to be made of them, a hundred levels
		// and more over each, while the chain is held: for no other
		// message is handled meanwhile, by any thread, and a peer would
		// have so long of the node for each strike.
		let (mut net, ..) = proven(6, true);
		let target = net.nodes[0].chain.at(4).unwrap();
		let fine: Parts = (0..super::NAME_PARTS_MOST as u128)
			.map(|at| ((0, at << 112), [1; 32]))
			.collect();
		let bytes = roots_bytes(0, &[], &fine);
		assert!(roots_from(&bytes).is_some());
		let count = super::parts(bytes.len() as u32) as usize;
		let served = (state_id(&target), check_of(&bytes), bytes);
		net.nodes[0].served.push_front(served);
		net.announce(0);
		// Each message is given to the node as the server gives it,
		// with the chain held: how many parts came, and how long the
		// message that was longest in the handling was.
		let (mut came, mut longest) = (0, Duration::ZERO);
		while let Some((from, to, message)) = net.sent.pop_front() {
			if to != 1 {
				net.deliver_one(from, to, message);
				continue;
			}
			came += usize::from(message.name() == "PART");
			let peers = net.peers(1);
			let node = &mut net.nodes[1];
			let (chain, pool) = (&mut node.chain, &mut node.pool);
			let began = Instant::now();
			let outcome = node
				.sync
				.handle(chain, pool, &peers, addr(from), message, net.now);
			longest = longest.max(began.elapsed());
			let waiting = node.chain.unverified();
			net.act(1, outcome);
			net.check_these(1, waiting);
		}
		// The roots came, every part of them: and nothing is kept of
		// them, nor does the node begin from any block.
		assert!(came >= count);
		let ours = &net.nodes[1];
		assert!(!ours.kept.iter().any(|keep| matches!(keep, Keep::Want(..))));
		assert_eq!((ours.chain.height(), ours.chain.base()), (0, 0));
		assert!(
			longest < Duration::from_millis(250),
			"the chain was held for {:?} over one message of a peer",
			longest
		);
	}

	/// The node of `net` that begins from a proof is given `bytes` for
	/// the roots by the peer that told of the block, which gives them
	/// as it is asked for them: each message that comes to the node is
	/// handled as the server gives it, with the chain held. How many
	/// parts came, and how long the message that was longest in the
	/// handling was.
	fn roots_given(net: &mut Net, bytes: Vec<u8>) -> (usize, std::time::Duration) {
		use std::time::{Duration, Instant};
		let target = net.nodes[0].chain.at(4).unwrap();
		let served = (state_id(&target), check_of(&bytes), bytes);
		net.nodes[0].served.push_front(served);
		net.announce(0);
		let (mut came, mut longest) = (0, Duration::ZERO);
		while let Some((from, to, message)) = net.sent.pop_front() {
			if to != 1 {
				net.deliver_one(from, to, message);
				continue;
			}
			came += usize::from(message.name() == "PART");
			let peers = net.peers(1);
			let node = &mut net.nodes[1];
			let (chain, pool) = (&mut node.chain, &mut node.pool);
			let began = Instant::now();
			let outcome = node
				.sync
				.handle(chain, pool, &peers, addr(from), message, net.now);
			longest = longest.max(began.elapsed());
			let waiting = node.chain.unverified();
			net.act(1, outcome);
			net.check_these(1, waiting);
		}
		(came, longest)
	}

	#[test]
	fn sync_roots_of_spread_names_above_the_leaves_hold_not_the_chain() {
		use std::time::Duration;
		// No part of the names' tree that an honest peer gives is lower
		// than a piece of the names is high: the eighth level, which has
		// as many places under it as a piece has names. But to refuse
		// the parts below that is not enough. A peer gives as many parts
		// as are taken at the most, each at that level, and each far
		// from the next: and the root of the names is made of them a
		// hundred levels and more over each, as of the leaves, with the
		// chain held, before they are found not to be the chain's.
		let (mut net, ..) = proven(6, true);
		let level = super::NAMES_A_PIECE.trailing_zeros() as u8;
		let spread: Parts = (0..super::NAME_PARTS_MOST as u128)
			.map(|at| ((level, at << 104), [1; 32]))
			.collect();
		let bytes = roots_bytes(0, &[], &spread);
		assert!(roots_from(&bytes).is_some());
		let count = super::parts(bytes.len() as u32) as usize;
		let (came, longest) = roots_given(&mut net, bytes);
		// The roots came, every part of them: and nothing is kept of
		// them, nor does the node begin from any block.
		assert!(came >= count);
		let ours = &net.nodes[1];
		assert!(!ours.kept.iter().any(|keep| matches!(keep, Keep::Want(..))));
		assert_eq!((ours.chain.height(), ours.chain.base()), (0, 0));
		assert!(
			longest < Duration::from_millis(250),
			"the chain was held for {:?} over one message of a peer",
			longest
		);
	}

	#[test]
	fn sync_roots_of_many_pieces_hold_not_the_chain() {
		use std::time::Duration;
		// Nor is it the names alone that the roots are made of before
		// they are held to the header. A peer gives no part of the names
		// at all, and the root of a piece of the outputs for as many
		// pieces as the most bytes that roots may be have room for: some
		// two million of them, none empty. They are put together, their
		// hash is made, and the root of the outputs is made of them
		// level by level, all with the chain held: and only then are
		// they found not to be the chain's, whose few blocks have made
		// no more outputs than one piece has room for.
		let (mut net, ..) = proven(6, true);
		let pieces = (super::MOST_LENGTH as usize - 8) / 32;
		let roots = vec![[1; 32]; pieces];
		let bytes = roots_bytes((pieces as u64) << PIECE, &roots, &[]);
		assert!(bytes.len() <= super::MOST_LENGTH as usize && roots_from(&bytes).is_some());
		let count = super::parts(bytes.len() as u32) as usize;
		let (came, longest) = roots_given(&mut net, bytes);
		assert!(came >= count);
		let ours = &net.nodes[1];
		assert!(!ours.kept.iter().any(|keep| matches!(keep, Keep::Want(..))));
		assert_eq!((ours.chain.height(), ours.chain.base()), (0, 0));
		assert!(
			longest < Duration::from_millis(250),
			"the chain was held for {:?} over one message of a peer",
			longest
		);
	}

	#[test]
	fn sync_roots_as_they_come_are_within_what_may_be_held() {
		// What has come of the roots is kept until all of them have, as
		// what has come of a piece is: and the roots are asked of two
		// peers at once, where two can give them. Each of the two says
		// that they are twelve million bytes, which is less than all the
		// pieces that are being asked for may come to together, and
		// sends every part but the last, asked for or not. The node is
		// to hold no more of what it asks for of the state, of every
		// peer together, than the most that it may: though it is the
		// roots, and though each asking by itself is within that.
		let (mut net, ..) = proven_among(3, 6, true);
		net.nodes[2].mirror = Some(0);
		net.announce(0);
		net.announce(2);
		// The askings for the roots, as they are sent: each of which
		// peer, and by which tag. The peers answer them themselves.
		let mut asked: Vec<(usize, u64)> = Vec::new();
		while let Some((from, to, message)) = net.sent.pop_front() {
			match message {
				Message::GetState {
					piece: ROOTS, tag, ..
				} if from == 1 => asked.push((to, tag)),
				message => net.deliver_one(from, to, message),
			}
		}
		assert!(!asked.is_empty());
		let length: u32 = 12 << 20;
		assert!((length as usize) < super::PIECES_HELD);
		let count = super::parts(length) as u16;
		let peers = net.peers(1);
		let mut given = 0;
		for (peer, tag) in asked {
			for index in 0..count - 1 {
				let part = Message::Part {
					echo: [0; 16],
					tag,
					check: [peer as u8; 8],
					length,
					index,
					bytes: vec![7; super::part_len(length, index)],
				};
				let node = &mut net.nodes[1];
				let (chain, pool) = (&mut node.chain, &mut node.pool);
				node.sync
					.handle(chain, pool, &peers, addr(peer), part, net.now);
				given += super::part_len(length, index);
			}
		}
		// All that was sent is held, of all that the node asks for of
		// the state: or less than that, and no more than may be.
		let sync = &net.nodes[1].sync;
		let part = |part: &Option<Vec<u8>>| part.as_ref().map_or(0, |part| part.len());
		let held = |pull: &super::Pull| pull.fetch.parts.iter().map(part).sum::<usize>();
		let held: usize = sync.states.out.values().map(held).sum();
		assert!(held <= given);
		assert!(
			held <= super::PIECES_HELD,
			"{} bytes of the roots are held, of {} askings",
			held,
			sync.states.askings()
		);
	}

	#[test]
	fn sync_roots_asked_of_one_after_another_are_within_what_may_be_held() {
		// Nor is it only of two peers at once that the roots are asked.
		// An asking that has run out of time is kept, with all that came
		// of it, for as long as its peer is of the crew: and when every
		// asking for the roots has run out of time, they are asked of
		// one more peer that can give them, and so of each of the crew
		// in turn. Five peers each say that the roots are five million
		// bytes, and send every part but the last: two such askings are
		// well within what may be held, and so is each alone. But as one
		// after another runs out of time, what the node holds of them
		// all is to be no more than the most that it may.
		let (mut net, ..) = proven_among(6, 6, true);
		for node in &mut net.nodes[2..6] {
			node.mirror = Some(0);
		}
		for peer in [0, 2, 3, 4, 5] {
			net.announce(peer);
		}
		let length: u32 = 5 << 20;
		assert!(2 * (length as usize) < super::PIECES_HELD);
		let count = super::parts(length) as u16;
		let held = |net: &Net| -> (usize, usize) {
			let states = &net.nodes[1].sync.states;
			let part = |part: &Option<Vec<u8>>| part.as_ref().map_or(0, |part| part.len());
			let held = |pull: &super::Pull| pull.fetch.parts.iter().map(part).sum::<usize>();
			(states.out.values().map(held).sum(), states.askings())
		};
		// Each asking for the roots is answered by its peer, the first
		// time that it is made: and then nothing more comes of it,
		// however many times the last part is asked for again.
		let mut answered: Vec<(usize, u64)> = Vec::new();
		let mut most = (0, 0);
		for _ in 0..4 {
			while let Some((from, to, message)) = net.sent.pop_front() {
				let tag = match message {
					Message::GetState {
						piece: ROOTS, tag, ..
					} if from == 1 => tag,
					message => {
						net.deliver_one(from, to, message);
						continue;
					}
				};
				if answered.contains(&(to, tag >> 16)) {
					continue;
				}
				answered.push((to, tag >> 16));
				for index in 0..count - 1 {
					let part = Message::Part {
						echo: [0; 16],
						tag,
						check: [to as u8; 8],
						length,
						index,
						bytes: vec![7; super::part_len(length, index)],
					};
					let peers = net.peers(1);
					let node = &mut net.nodes[1];
					let (chain, pool) = (&mut node.chain, &mut node.pool);
					let outcome = node
						.sync
						.handle(chain, pool, &peers, addr(to), part, net.now);
					net.act(1, outcome);
				}
			}
			most = most.max(held(&net));
			// As long goes by as anything is waited for.
			net.now += OVER_MOST + 1000;
			net.tick_now();
		}
		assert!(!answered.is_empty());
		assert!(
			most.0 <= super::PIECES_HELD,
			"{} bytes of the roots were held at once, of {} askings",
			most.0,
			most.1
		);
	}

	/// The headers of a chain of `top` blocks, each on time and with
	/// its work done: nothing else of that chain is made. Those at
	/// `heights` state that no output is unspent after their blocks,
	/// and that the names' tree is the one that `parts` are the parts
	/// of: as the headers of a chain with so many names do.
	fn stating(top: u32, heights: &[u32], parts: &Parts) -> Vec<Header> {
		let mut chain = Chain::new(network());
		let (outputs, names) = (top_root(&[]), named_root(parts));
		let first = network().beginning();
		let now = BEGAN + 600 * u64::from(top);
		let mut before = first.id();
		let mut headers = Vec::new();
		for height in 1..=top {
			let time = BEGAN + 600 * u64::from(height);
			let mut header = Header {
				before,
				height,
				time,
				..first
			};
			if heights.contains(&height) {
				let reach = crate::reach::Reach {
					height,
					next: 0,
					outputs,
					names,
					tip: before,
				};
				header.state = crate::chain::state_of(&outputs, &names);
				header.statement = reach.hash();
			}
			assert!(chain.mine(&mut header, 0, 10_000));
			before = chain.take_header(&header, now).unwrap();
			headers.push(header);
		}
		headers
	}

	/// The node of `net` that begins from a proof takes `headers`, at
	/// the time of the last of them, and its peer tells it of that one:
	/// the tag of the asking for the roots that the node then sends.
	fn told_asks(net: &mut Net, headers: &[Header]) -> u64 {
		let last = *headers.last().unwrap();
		net.now = last.time * 1000;
		let (now, peers) = (net.now, net.peers(1));
		let node = &mut net.nodes[1];
		for header in headers {
			node.chain.take_header(header, now / 1000).unwrap();
		}
		let tip = Message::Tip {
			echo: [0; 16],
			header: last,
		};
		let (chain, pool) = (&mut node.chain, &mut node.pool);
		let outcome = node.sync.handle(chain, pool, &peers, addr(0), tip, now);
		let roots = |(_, message): &(SocketAddr, Message)| match message {
			Message::GetState {
				piece: ROOTS, tag, ..
			} => Some(*tag),
			_ => None,
		};
		outcome
			.send
			.iter()
			.find_map(roots)
			.expect("roots asked for")
	}

	/// The peer of the node of `net` that begins from a proof answers
	/// the asking of the tag `tag` with `bytes`, every part of them:
	/// each is handled as the server gives it, with the chain held, and
	/// what the node is to keep of them is noted. How long the part
	/// that was longest in the handling took.
	fn roots_told(net: &mut Net, tag: u64, bytes: &[u8]) -> std::time::Duration {
		use std::time::{Duration, Instant};
		let (check, length) = (check_of(bytes), bytes.len() as u32);
		let (now, peers) = (net.now, net.peers(1));
		let mut longest = Duration::ZERO;
		for (index, part) in bytes.chunks(PART_LEN).enumerate() {
			let part = Message::Part {
				echo: [0; 16],
				tag,
				check,
				length,
				index: index as u16,
				bytes: part.to_vec(),
			};
			let node = &mut net.nodes[1];
			let (chain, pool) = (&mut node.chain, &mut node.pool);
			let began = Instant::now();
			let outcome = node.sync.handle(chain, pool, &peers, addr(0), part, now);
			longest = longest.max(began.elapsed());
			node.kept.extend(outcome.keep);
		}
		longest
	}

	#[test]
	fn sync_roots_as_fine_as_a_tall_chain_has_names_hold_not_the_chain() {
		use std::time::Duration;
		// To take no more parts of the names' tree than the chain can
		// have names by its height is not enough either: a chain of
		// some months has as many as are taken at the most. And where
		// the chain has so many names, a peer need not lie. The header
		// states a tree of names, fewer of them than the chain has
		// blocks, each far from the next: and the peer gives that tree
		// cut as fine as it can be, each name a part by itself, which
		// is the tree that the header states and no other. Its root is
		// made a hundred levels and more over each part, and made again
		// to hold the parts to it, and again for whoever keeps them,
		// all with the chain held: and the peer is not struck, having
		// sent what is true.
		let names = 1u32 << 14;
		let fine: Parts = (0..u128::from(names))
			.map(|at| ((0, at << 114), [1; 32]))
			.collect();
		let headers = stating(names + 66, &[names + 64], &fine);
		let (mut net, ..) = proven(0, true);
		let tag = told_asks(&mut net, &headers);
		let longest = roots_told(&mut net, tag, &roots_bytes(0, &[], &fine));
		assert!(
			longest < Duration::from_millis(250),
			"the chain was held for {:?} over one message of a peer",
			longest
		);
	}

	#[test]
	fn sync_roots_after_a_state_was_left_hold_not_the_chain() {
		use std::time::Duration;
		// Nor is the making of the two roots all that is done with the
		// chain held when the roots have come. A chain of some millions
		// of names is cut into tens of thousands of parts by an honest
		// peer, each a few levels under the top and next to the one
		// before: their root is soon made. The node takes them, and
		// asks for the names. The chain goes on four blocks meanwhile,
		// and the node leaves that state for one as of a later block,
		// keeping what came that is the same: and the names are the
		// same. When the roots of the later state come, each part is
		// looked for among those of the state that was left: which is
		// to take no longer, to speak of, than it took to take the
		// same roots with nothing left before. (Half as many parts as
		// are taken at the most: of all of them it is four times as
		// long.)
		let names = 1u32 << 15;
		let parts: Parts = (0..u128::from(names))
			.map(|at| ((113, at), [1; 32]))
			.collect();
		let bytes = roots_bytes(0, &[], &parts);
		let headers = stating(names + 70, &[names + 64, names + 68], &parts);
		let (first, later) = headers.split_at(names as usize + 66);
		let (mut net, ..) = proven(0, true);
		let tag = told_asks(&mut net, first);
		let alone = roots_told(&mut net, tag, &bytes);
		// They are the roots that the header states: the node takes
		// them, and is to keep them.
		let wanted = |net: &Net| {
			let want = |keep: &&Keep| matches!(keep, Keep::Want(..));
			net.nodes[1].kept.iter().filter(want).count()
		};
		assert_eq!(wanted(&net), 1);
		let tag = told_asks(&mut net, later);
		let after = roots_told(&mut net, tag, &bytes);
		assert!(
			after < Duration::from_millis(100).max(4 * alone),
			"the chain was held for {:?} over one message of a peer: for {:?} with no state left",
			after,
			alone
		);
	}

	#[test]
	fn sync_serves_outputs() {
		// A node gives the roots and the pieces of the outputs after
		// any block of its chain that it can go back to, in parts as a
		// block is given.
		let (mut net, makes, _) = proven(5, true);
		let state = |block: Digest, piece: u32| Message::GetState {
			echo: [0; 16],
			block,
			piece,
			tag: u64::from(piece) + 1,
			runs: vec![(0, 16)],
		};
		let bytes = |messages: Vec<Message>| -> Option<(u64, Vec<u8>)> {
			match &messages[..] {
				[] => None,
				[Message::Part { tag, bytes, .. }] => Some((*tag, bytes.clone())),
				_ => panic!("not one part"),
			}
		};
		let at = |net: &Net, height: u32| net.nodes[0].chain.at(height).unwrap();
		let asked = |net: &mut Net, from: usize, height: u32, piece: u32| {
			let block = at(net, height);
			// Each part has the tag that the asking gave.
			let (tag, bytes) = bytes(answered(net, 0, from, state(block, piece)))?;
			assert_eq!(tag, u64::from(piece) + 1);
			Some(bytes)
		};
		// The roots: the next position, and the root of the one piece
		// that five outputs are. They are what the block's header
		// states, and no other's.
		let was = asked(&mut net, 1, 5, ROOTS).unwrap();
		let (next, roots, parts) = roots_from(&was).unwrap();
		assert_eq!((was.len(), next, roots.len()), (40, 5, 1));
		let chain = &net.nodes[0].chain;
		assert_eq!(top_root(&roots), chain.outputs().root());
		// With no names: no part of their tree, whose root is that
		// of a tree with no leaf.
		let none = named_root(&parts);
		assert_eq!((parts.len(), none), (0, Names::new().root()));
		assert!(chain.states(&at(&net, 5), next, &top_root(&roots), &none));
		assert!(!chain.states(&at(&net, 4), next, &top_root(&roots), &none));
		assert!(!chain.states(&at(&net, 5), next + 1, &top_root(&roots), &none));
		assert!(!chain.states(&at(&net, 5), next, &top_root(&roots), &[9; 32]));
		assert!(!chain.states(&[9; 32], next, &top_root(&roots), &none));
		assert_eq!(asked(&mut net, 1, 5, NAMED), None);
		// And the piece: the outputs, which are of that root.
		let piece = asked(&mut net, 1, 5, 0).unwrap();
		assert_eq!(piece.len(), 2 + 66 * 5);
		let records = piece_from(0, &piece).unwrap();
		assert_eq!(records, net.nodes[0].chain.outputs().records());
		assert_eq!(piece_root(&records), roots[0]);
		assert_eq!(asked(&mut net, 1, 5, 1), None);
		// Those after the block before: as they were then.
		let fourth = asked(&mut net, 1, 4, 0).unwrap();
		assert_eq!(piece_from(0, &fourth).unwrap(), records[..4]);
		let fourth_roots = asked(&mut net, 1, 4, ROOTS).unwrap();
		let (next, roots, _) = roots_from(&fourth_roots).unwrap();
		assert_eq!(next, 4);
		let chain = &net.nodes[0].chain;
		assert!(chain.states(&at(&net, 4), 4, &top_root(&roots), &none));
		// After the first block of all there are none: the roots are
		// none, and there is no piece.
		assert_eq!(asked(&mut net, 1, 0, ROOTS), Some(vec![0; 8]));
		assert_eq!(asked(&mut net, 1, 0, 0), None);
		// Not those after a block that it does not know: and to one
		// that is no peer, nothing.
		let unknown = state([9; 32], ROOTS);
		assert!(answered(&mut net, 0, 1, unknown).is_empty());
		assert_eq!(asked(&mut net, 5, 5, ROOTS), None);
		// Nor those after a block that it cannot go back to: but for
		// what it was asked for when it still could, which one who is
		// part way through has to the end.
		net.nodes[0].chain.keep_undo(2);
		assert_eq!(net.nodes[0].chain.base(), 3);
		let third = asked(&mut net, 1, 3, 0).unwrap();
		assert_eq!(piece_from(0, &third).unwrap(), records[..3]);
		assert_eq!(asked(&mut net, 1, 2, 0), None);
		assert_eq!(asked(&mut net, 1, 2, ROOTS), None);
		assert_eq!(asked(&mut net, 1, 4, 0), Some(fourth.clone()));
		let next = grow_proven(&mut net, 0, &makes, 6);
		assert_eq!(net.nodes[0].chain.base(), 4);
		assert_eq!(asked(&mut net, 1, 3, 0), Some(third));
		assert_eq!(asked(&mut net, 1, 3, ROOTS), None);
		assert_eq!(asked(&mut net, 1, 2, 0), None);
		// The chain having gone on, those after a block that it can
		// go back to are made again, and are what they were.
		assert_eq!(asked(&mut net, 1, 5, ROOTS), Some(was.clone()));
		net.nodes[0].served.clear();
		assert_eq!(asked(&mut net, 1, 5, ROOTS), Some(was));
		assert_eq!(asked(&mut net, 1, 4, 0), Some(fourth));
		assert_eq!(asked(&mut net, 1, 4, ROOTS), Some(fourth_roots));
		let sixth = asked(&mut net, 1, 6, 0).unwrap();
		assert_eq!(piece_from(0, &sixth).unwrap().len(), 6);
		// Of so many are they kept as they were asked for, and of no
		// more.
		assert_eq!(net.nodes[0].served.len(), 4);
		for piece in 1..40 {
			let id = piece_id(&next, piece);
			net.nodes[0].served.push_front((id, [0; 8], Vec::new()));
		}
		assert!(asked(&mut net, 1, 6, ROOTS).is_some());
		assert_eq!(net.nodes[0].served.len(), STATES_SERVED);
		// What a block is asked for by is not what the outputs after
		// it are.
		assert_ne!(state_id(&next), next);
		assert_ne!(state_id(&next), state_id(&at(&net, 5)));
	}

	#[test]
	fn sync_begins_again() {
		// A node that cannot take its chain back to where a chain of
		// more work parted from it: it began from a proof after that,
		// or keeps what takes back fewer blocks. It goes over by
		// beginning again, from a block of that chain above where
		// they parted, the same way. A node that can take its blocks
		// back goes over as it always did.
		let makes = Stamped::new(true);
		let mut net = Net::new(3);
		for node in &mut net.nodes {
			node.chain = Chain::new(network()).proven_by(Stamped::new(true));
		}
		(net.nodes[1].sync.point, net.nodes[1].sync.behind) = (2, 4);
		for memo in 1..=6 {
			grow_proven(&mut net, 0, &makes, memo);
		}
		for memo in 101..=108 {
			grow_proven(&mut net, 2, &makes, memo);
		}
		// The second node hears of the first's chain alone, at first.
		let peers = net.peers(0);
		let node = &mut net.nodes[0];
		let send = node.sync.announce(&node.chain, &peers[..1], NOW);
		let outcome = Outcome {
			send,
			..Outcome::default()
		};
		net.act(0, outcome);
		for _ in 0..3 {
			net.deliver();
			net.wake(1);
		}
		net.deliver();
		let first = net.nodes[0].chain.best();
		let ours = &net.nodes[1].chain;
		assert_eq!((ours.best(), ours.height(), ours.base()), (first, 6, 4));
		// And then of the other, which parted at the beginning: it
		// begins two under that chain's best.
		let last = net.nodes[2].chain.best();
		net.announce(2);
		assert!(net.settle(10));
		let ours = &net.nodes[1];
		assert_eq!(
			(ours.chain.best(), ours.chain.height(), ours.chain.base()),
			(last, 8, 6)
		);
		assert_eq!(
			ours.chain.outputs().root(),
			net.nodes[2].chain.outputs().root()
		);
		assert_eq!(bases(ours).len(), 2);
		assert_eq!(bases(ours)[1], base_at(&net, 2, 6));
		let first = &net.nodes[0].chain;
		assert_eq!((first.best(), first.base(), first.begun()), (last, 0, 0));
		// A chain that goes on from where it is, it follows as any
		// node does.
		let next = grow_proven(&mut net, 2, &makes, 109);
		net.announce(2);
		assert!(net.settle(3));
		let ours = &net.nodes[1];
		assert_eq!(
			(ours.chain.best(), ours.chain.base(), bases(ours).len()),
			(next, 6, 2)
		);

		// A node that applied every block, and keeps what takes back
		// the last two: a chain that parted three back is one that it
		// begins again from, above where they parted and no lower,
		// though that is less than two under the best.
		let mut net = Net::new(2);
		for node in &mut net.nodes {
			node.chain = Chain::new(network()).proven_by(Stamped::new(true));
		}
		(net.nodes[1].sync.point, net.nodes[1].sync.behind) = (2, 4);
		for memo in 1..=3 {
			grow_proven(&mut net, 0, &makes, memo);
		}
		net.announce(0);
		assert!(net.settle(3));
		for memo in 4..=6 {
			grow_proven(&mut net, 1, &makes, memo);
		}
		net.nodes[1].chain.keep_undo(2);
		assert_eq!(net.nodes[1].chain.base(), 4);
		for memo in 104..=107 {
			grow_proven(&mut net, 0, &makes, memo);
		}
		let last = net.nodes[0].chain.best();
		net.announce(0);
		assert!(net.settle(10));
		let ours = &net.nodes[1];
		assert_eq!(
			(ours.chain.best(), ours.chain.height(), ours.chain.base()),
			(last, 7, 5)
		);
		assert_eq!(bases(ours), [base_at(&net, 0, 5)]);
	}

	#[test]
	fn sync_fetch() {
		// What is asked for of a thing in parts, and when an asking
		// is over though not all of it has come.
		let peer = addr(0);
		let bytes: Vec<u8> = (0..30 * PART_LEN - 7).map(|at| at as u8).collect();
		let whole = (check_of(&bytes), bytes.len() as u32);
		let part = |index: usize| bytes.chunks(PART_LEN).nth(index).unwrap().to_vec();
		let most = u32::MAX;
		// The first asking: the first parts, as many as the window,
		// it not being known how many there are.
		let mut fetch = Fetch::new(peer, 9, 0);
		assert_eq!(fetch.round(64, 0), [(0, 64)]);
		assert_eq!((fetch.asked_for(), fetch.full, fetch.top), (64, true, 63));
		assert_eq!(fetch.tagged(), 9 << 16 | 1);
		assert!(fetch.is_tagged(9 << 16 | 5) && !fetch.is_tagged(10 << 16 | 1));
		// Nothing of it has come: it is waited on as long as anything
		// is that a peer does not answer, and no trip shortens that.
		let (unknown, mut link) = (Link::default(), Link::default());
		link.timed(10);
		for link in [&unknown, &link] {
			assert!(!fetch.over(link, ASK_AGAIN - 1) && fetch.over(link, ASK_AGAIN));
		}
		// While other things come of the peer, it is behind them on
		// the way, and is waited on from the last of them.
		let busy = Link {
			heard: 1500,
			..Link::default()
		};
		assert!(!fetch.over(&busy, 1500 + ASK_AGAIN - 1) && fetch.over(&busy, 1500 + ASK_AGAIN));
		// But when a part has come of what was asked of the peer
		// after this, it has sent all that it had of this: nothing.
		let passed = Link {
			heard: 1500,
			served: 1,
			..Link::default()
		};
		assert!(fetch.over(&passed, 1500));
		// The first part: it says how many there are, which is fewer
		// than was asked for. So the asking was not for as much as
		// may be, and its last part is the thing's last. And it says
		// how long the peer took to answer.
		let mut link = Link::default();
		assert_eq!(
			fetch.place(&mut link, whole, 0, part(0), 10, most),
			Came::More
		);
		assert_eq!((link.trip, link.heard, link.served), (Some(10), 10, 0));
		let known = (fetch.asked_for(), fetch.full, fetch.top, fetch.left);
		assert_eq!(known, (30, false, 29, 29));
		// More come: none of them times the answer again, and one
		// that comes twice is one part.
		assert_eq!(
			fetch.place(&mut link, whole, 5, part(5), 12, most),
			Came::More
		);
		assert_eq!(
			fetch.place(&mut link, whole, 5, part(5), 13, most),
			Came::More
		);
		assert_eq!((fetch.came, fetch.left, fetch.heard), (2, 28, 12));
		assert_eq!((link.trip, link.heard), (Some(10), 13));
		// What is no part of it: of another whole, or past its end.
		let other = ([7; 8], whole.1);
		assert_eq!(
			fetch.place(&mut link, other, 6, part(6), 14, most),
			Came::Nothing
		);
		assert_eq!(
			fetch.place(&mut link, whole, 30, part(6), 14, most),
			Came::Nothing
		);
		assert_eq!((fetch.left, link.heard), (28, 13));
		// With parts coming and the last not come, it is over when
		// nothing has come for twice the peer's time to answer, and no
		// less than a tenth of a second.
		assert_eq!((link.quiet(), link.silent()), (WAIT_LEAST, ASK_AGAIN));
		assert!(!fetch.over(&link, 12 + WAIT_LEAST - 1) && fetch.over(&link, 12 + WAIT_LEAST));
		let mut far = Link::default();
		far.timed(600);
		assert_eq!((far.quiet(), far.silent()), (1200, ASK_AGAIN));
		assert!(!fetch.over(&far, 1211) && fetch.over(&far, 1212));
		far.timed(9000);
		assert_eq!(
			(far.trip, far.quiet(), far.silent()),
			(Some(2700), WAIT_MOST, WAIT_MOST)
		);
		// With the last come, the others were sent before it: they
		// are waited for a moment, and no longer. And so when what
		// was asked of the peer after this is being answered.
		let later = Link { served: 1, ..far };
		assert!(!fetch.over(&later, 12 + SETTLE - 1) && fetch.over(&later, 12 + SETTLE));
		assert_eq!(
			fetch.place(&mut link, whole, 29, part(29), 20, most),
			Came::More
		);
		for link in [&link, &far] {
			assert!(!fetch.over(link, 20 + SETTLE - 1) && fetch.over(link, 20 + SETTLE));
		}
		// The next asking is for those that have not come, as runs:
		// as many as the window. It has the next number.
		assert_eq!(fetch.round(64, 200), [(1, 4), (6, 23)]);
		assert_eq!((fetch.asked_for(), fetch.full, fetch.top), (27, false, 28));
		assert_eq!(fetch.round(10, 200), [(1, 4), (6, 6)]);
		assert_eq!((fetch.asked_for(), fetch.full, fetch.top), (10, true, 11));
		assert_eq!(fetch.tagged(), 9 << 16 | 3);
		// A part that answers an earlier asking is a part all the
		// same: but it does not say how long the peer took to answer
		// this one, nor that this one is being answered.
		let came = fetch.place_of(&mut link, 1, whole, 1, part(1), 250, most);
		assert_eq!((came, fetch.came, fetch.timed), (Came::More, 1, false));
		assert_eq!((link.trip, link.heard, link.served), (Some(10), 250, 0));
		assert_eq!(
			fetch.place(&mut link, whole, 2, part(2), 300, most),
			Came::More
		);
		assert_eq!((link.trip, link.served, fetch.first), (Some(32), 200, 300));
		// All that was asked for has come, with more to ask for: the
		// way bore it. And then all of it.
		for index in [3, 4, 6, 7, 8, 9, 10] {
			assert_eq!(
				fetch.place(&mut link, whole, index, part(index.into()), 300, most),
				Came::More
			);
		}
		assert_eq!(link.window, WINDOW_FIRST);
		assert_eq!(
			fetch.place(&mut link, whole, 11, part(11), 300, most),
			Came::Round
		);
		assert_eq!(link.window, 2 * WINDOW_FIRST);
		assert!(!fetch.over(&link, 1 << 40));
		assert_eq!(fetch.round(64, 300), [(12, 17)]);
		for index in 12..28 {
			assert_eq!(
				fetch.place(&mut link, whole, index, part(index.into()), 300, most),
				Came::More
			);
		}
		assert_eq!(
			fetch.place(&mut link, whole, 28, part(28), 300, most),
			Came::All
		);
		assert_eq!(link.window, 2 * WINDOW_FIRST);
		let all: Vec<u8> = fetch.parts.into_iter().flatten().flatten().collect();
		assert_eq!(all, bytes);
		// No more runs than a message has: of parts that came every
		// other one, the first sixteen that did not.
		let long: Vec<u8> = vec![5; 40 * PART_LEN];
		let whole_long = (check_of(&long), long.len() as u32);
		let mut fetch = Fetch::new(peer, 9, 0);
		fetch.round(64, 0);
		for index in (0..40).step_by(2) {
			fetch.place(&mut link, whole_long, index, vec![5; PART_LEN], 0, most);
		}
		let runs = fetch.round(64, 0);
		let odd: Vec<Run> = (0..MAX_RUNS as u16).map(|at| (2 * at + 1, 1)).collect();
		assert_eq!(runs, odd);
		assert_eq!((fetch.asked_for(), fetch.full, fetch.top), (16, false, 31));
		// A thing that is more than it may be is no thing.
		let mut fetch = Fetch::new(peer, 9, 0);
		fetch.round(64, 0);
		assert_eq!(
			fetch.place(&mut link, whole, 0, part(0), 0, whole.1 - 1),
			Came::Nothing
		);
		assert!(fetch.whole.is_none());
	}

	#[test]
	fn sync_link() {
		// How much is asked for at once of a peer, by what came of
		// what was asked.
		let mut link = Link::default();
		assert_eq!((link.window, link.limit), (WINDOW_FIRST, WINDOW_MOST));
		// An asking that was not for as much as may be says nothing.
		link.whole(false);
		assert_eq!(link.window, 64);
		// Twice as much after each that came whole: to the most.
		let grown: Vec<u16> = (0..5).map(|_| (link.whole(true), link.window).1).collect();
		assert_eq!(grown, [128, 256, 512, 512, 512]);
		// A part or two lost in a hundred: the way bore it.
		link.short(500, 512, true);
		assert_eq!((link.window, link.limit), (512, WINDOW_MOST));
		let mut small = Link::default();
		small.short(62, 64, true);
		assert_eq!(small.window, 128);
		// One part alone, of however few.
		small.short(9, 10, false);
		small.short(9, 10, true);
		assert_eq!((small.window, small.limit), (256, WINDOW_MOST));
		// More lost: it bore what came, and from there what is asked
		// for is raised by a little, not doubled.
		link.short(300, 512, true);
		assert_eq!((link.window, link.limit), (300, 300));
		link.whole(true);
		assert_eq!(link.window, 318);
		link.short(315, 318, true);
		assert_eq!(link.window, 337);
		link.short(100, 337, true);
		assert_eq!((link.window, link.limit), (100, 100));
		// An asking for fewer than may be at once: what came of it is
		// what the way bore, if it was for enough to tell by.
		link.short(3, 9, false);
		assert_eq!((link.window, link.limit), (100, 100));
		link.short(60, 90, false);
		assert_eq!((link.window, link.limit), (60, 60));
		// Never fewer than the fewest: and from below what the way
		// was seen to bear, twice as much again up to it.
		link.short(1, 60, false);
		assert_eq!((link.window, link.limit), (WINDOW_LEAST, WINDOW_LEAST));
		link.limit = 100;
		let grown: Vec<u16> = (0..6).map(|_| (link.whole(true), link.window).1).collect();
		assert_eq!(grown, [16, 32, 64, 100, 106, 112]);
		// The time to answer is evened out.
		assert_eq!(link.trip, None);
		link.timed(600);
		link.timed(200);
		assert_eq!(link.trip, Some(500));
		// No more is asked for at once than comes in four seconds,
		// at the rate that parts are seen to come at: which is told
		// by an asking of enough parts, over some time.
		let mut link = Link {
			window: 512,
			..Link::default()
		};
		assert_eq!(link.most(), 512);
		link.flowed(7, 0, 1000);
		link.flowed(100, 500, 500);
		assert_eq!((link.rate, link.most()), (None, 512));
		link.flowed(101, 0, 10_000);
		assert_eq!((link.rate, link.most()), (Some(10), 40));
		link.flowed(41, 0, 400);
		assert_eq!((link.rate, link.most()), (Some(32), 128));
		link.flowed(9, 0, 60_000);
		link.rate = Some(1);
		assert_eq!(link.most(), WINDOW_LEAST);
		link.rate = Some(100_000);
		assert_eq!(link.most(), 512);
	}

	/// A way to a peer, as a thing is fetched over it: how long an
	/// asking takes there and back, which of the parts that are sent
	/// are lost, by their number among all that are sent, and how
	/// many parts of one asking it lets through.
	struct Way {
		trip: u64,
		lost: fn(usize) -> bool,
		burst: usize,
	}

	/// Fetches `bytes` over `way`, from a peer that `link` is what is
	/// known of the way to: how many askings it took, how many parts
	/// were sent, and how long it was.
	fn fetched(bytes: &[u8], link: &mut Link, way: &Way) -> (usize, usize, u64) {
		let peer = addr(0);
		// (The hash of the whole is made once, as whoever serves a
		// thing makes it once.)
		let check = check_of(bytes);
		let mut links = HashMap::from([(peer, *link)]);
		let mut fetch = Fetch::new(peer, 1, 0);
		let (mut now, mut askings, mut sent) = (0, 0, 0);
		loop {
			let runs = fetch.round(links[&peer].window, now);
			askings += 1;
			assert!(!runs.is_empty() && runs.len() <= MAX_RUNS && askings < 1000);
			let asked = Message::GetParts {
				echo: [0; 16],
				id: [0; 32],
				tag: 1,
				runs: runs.clone(),
			};
			assert_eq!(Message::decode(&asked.encode()), Ok(asked));
			let mut outcome = Outcome::default();
			parts_of(&mut outcome, (peer, [0; 16]), (1, check), bytes, &runs);
			now += way.trip;
			let mut last = Came::Nothing;
			for (at, (_, message)) in outcome.send.into_iter().enumerate() {
				sent += 1;
				let Message::Part {
					check,
					length,
					index,
					bytes,
					..
				} = message
				else {
					panic!("not a part");
				};
				if (way.lost)(sent) || at >= way.burst {
					continue;
				}
				let link = links.get_mut(&peer).unwrap();
				last = fetch.place(link, (check, length), index, bytes, now, u32::MAX);
			}
			match last {
				Came::All => break,
				Came::Round => continue,
				_ => {}
			}
			// It is looked at every so often, until the asking is
			// over: and what came of it is what the way bore.
			while !fetch.over(&links[&peer], now) {
				now += PACE;
			}
			let came = fetch.came;
			let gone = Sync::fell_short((&mut links, Some(&mut Flow::default())), &mut fetch, came);
			assert!(!gone, "nothing came, too many times");
		}
		let all: Vec<u8> = fetch.parts.into_iter().flatten().flatten().collect();
		assert!(all == bytes);
		*link = links[&peer];
		(askings, sent, now)
	}

	#[test]
	fn sync_window() {
		// A full block, fetched over ways of several kinds.
		let parts = 2400;
		let bytes: Vec<u8> = (0..parts * PART_LEN - 100)
			.map(|at| (at / 7) as u8)
			.collect();
		// A way that loses nothing: twice as much each time, to the
		// most. And from the same peer again, the most from the first.
		let clean = Way {
			trip: 100,
			lost: |_| false,
			burst: usize::MAX,
		};
		let mut link = Link::default();
		assert_eq!(fetched(&bytes, &mut link, &clean), (7, parts, 700));
		assert_eq!((link.window, link.limit, link.trip), (512, 512, Some(100)));
		assert_eq!(fetched(&bytes, &mut link, &clean), (5, parts, 500));

		// By a satellite: six tenths of a second there and back, and
		// one part in a hundred lost. What is asked for at once grows
		// as if nothing were lost, only what was lost is sent again,
		// and it is known for lost a moment after the last part of
		// an asking has come.
		let far = Way {
			trip: 600,
			lost: |sent| sent.is_multiple_of(100),
			burst: usize::MAX,
		};
		let mut link = Link::default();
		let (askings, sent, took) = fetched(&bytes, &mut link, &far);
		println!(
			"by a satellite: {} askings, {} parts sent, {} ms",
			askings, sent, took
		);
		assert_eq!((askings, sent), (8, parts + 24));
		assert_eq!((link.window, link.trip), (512, Some(600)));
		assert!((4_800..6_500).contains(&took), "{}", took);
		// As it was before this: sixteen parts to an asking, one
		// asking at a time, and two seconds for each that lost a
		// part. (For the measure of it.)
		let before = (bytes.len().div_ceil(1024).div_ceil(16) as u64) * 600;
		assert!(before > 15 * took, "{} against {}", before, took);
		// And from that peer again.
		let (askings, _, took) = fetched(&bytes, &mut link, &far);
		assert!(askings <= 6 && took < 4_500, "{} in {}", askings, took);

		// A way that lets a hundred parts through of each asking, and
		// no more: what is asked for at once comes to that, and stays
		// by it, with little sent for nothing.
		let narrow = Way {
			trip: 100,
			lost: |_| false,
			burst: 100,
		};
		let mut link = Link::default();
		let (askings, sent, _) = fetched(&bytes, &mut link, &narrow);
		println!(
			"a hundred parts at once: {} askings, {} parts sent",
			askings, sent
		);
		assert!((100..=106).contains(&link.window), "{:?}", link);
		assert_eq!(link.limit, 100);
		assert!(
			askings <= 26 && sent <= parts + parts / 20,
			"{} {}",
			askings,
			sent
		);

		// A way that loses one part in ten: it is asked for little
		// at once, and all of the thing comes.
		let poor = Way {
			trip: 100,
			lost: |sent| sent.is_multiple_of(10),
			burst: usize::MAX,
		};
		let mut link = Link::default();
		let (askings, sent, _) = fetched(&bytes[..300 * PART_LEN], &mut link, &poor);
		println!(
			"one in ten lost: {} askings, {} parts sent, {:?}",
			askings, sent, link
		);
		assert!(
			link.window < 64 && sent <= 300 + 300 / 8,
			"{:?} {}",
			link,
			sent
		);

		// A thing of three parts says nothing of how much the way
		// bears: nor does one that an asking for the most just holds.
		let mut link = Link::default();
		assert_eq!(
			fetched(&bytes[..3 * PART_LEN], &mut link, &clean),
			(1, 3, 100)
		);
		assert_eq!(link.window, WINDOW_FIRST);
		assert_eq!(fetched(&bytes[..64 * PART_LEN], &mut link, &clean).0, 1);
		assert_eq!(link.window, 2 * WINDOW_FIRST);
	}

	/// Two nodes, the first with fourteen blocks that the second has
	/// too, and one more that it has not, of some thirty parts: its
	/// id, and how many parts it is.
	fn parted() -> (Net, Digest, usize) {
		let mut net = Net::new(2);
		for memo in 1..=14 {
			net.grow(0, vec![reward(memo)]);
		}
		net.announce(0);
		assert!(net.settle(3));
		let spends = spending(&(0..14).collect::<Vec<u64>>());
		let id = net.grow(0, vec![spends, spread(15, 600)]);
		let bytes = net.nodes[0].chain.block(&id).unwrap();
		let parts = bytes.len().div_ceil(PART_LEN);
		assert!((24..64).contains(&parts));
		net.names.clear();
		net.count = 0;
		(net, id, parts)
	}

	/// The runs that the GET_PARTS messages on their way ask for.
	fn asked_runs(net: &Net) -> Vec<Vec<Run>> {
		let runs = |(_, _, message): &(usize, usize, Message)| match message {
			Message::GetParts { runs, .. } => Some(runs.clone()),
			_ => None,
		};
		net.sent.iter().filter_map(runs).collect()
	}

	#[test]
	fn sync_asks_again() {
		// A part that is lost on the way is asked for again, alone,
		// a moment after the last part came: and not two seconds on.
		let (mut net, id, parts) = parted();
		// The messages: the header told of, the asking, and the
		// parts. The tenth part is lost.
		net.dropped = vec![2 + 10];
		net.announce(0);
		net.deliver();
		assert_eq!(net.names[..3], ["TIP", "GET_PARTS", "PART"]);
		assert_eq!(sent(&net, "PART"), parts);
		let fetch = &net.nodes[1].sync.fetches.first(&id).unwrap();
		assert_eq!(
			(fetch.left, fetch.came, fetch.asked_for()),
			(1, parts - 1, parts)
		);
		net.pace(SETTLE - 1);
		assert!(asked_runs(&net).is_empty());
		net.pace(1);
		assert_eq!(asked_runs(&net), [vec![(9, 1)]]);
		net.deliver();
		assert_eq!(net.nodes[1].chain.best(), id);
		assert_eq!(
			(sent(&net, "GET_PARTS"), sent(&net, "PART")),
			(2, parts + 1)
		);
		// One part lost says nothing of what the way bears: nor does
		// an asking that was not for as much as may be at once.
		let link = net.nodes[1].sync.links[&addr(0)];
		let known = (link.window, link.limit, link.trip);
		assert_eq!(known, (WINDOW_FIRST, WINDOW_MOST, Some(0)));

		// The last part lost: there is nothing to say that the peer
		// has sent it, and it is asked for again when nothing has
		// come for as long as the peer is given to answer in.
		let (mut net, id, parts) = parted();
		net.dropped = vec![2 + parts];
		net.announce(0);
		net.deliver();
		net.pace(SETTLE);
		assert!(asked_runs(&net).is_empty());
		net.pace(WAIT_LEAST - SETTLE - 1);
		assert!(asked_runs(&net).is_empty());
		net.pace(1);
		assert_eq!(asked_runs(&net), [vec![(parts as u16 - 1, 1)]]);
		net.deliver();
		assert_eq!(net.nodes[1].chain.best(), id);

		// The asking itself lost: nothing comes, and it is asked
		// again as anything is that a peer does not answer. Nothing
		// is learnt of the way by that.
		let (mut net, id, parts) = parted();
		net.dropped = vec![2];
		net.announce(0);
		net.deliver();
		assert_eq!(sent(&net, "PART"), 0);
		net.pace(ASK_AGAIN - 1);
		assert!(asked_runs(&net).is_empty());
		net.pace(1);
		assert_eq!(asked_runs(&net), [vec![(0, WINDOW_FIRST)]]);
		assert_eq!(net.nodes[1].sync.fetches.first(&id).unwrap().tries, 1);
		let link = net.nodes[1].sync.links[&addr(0)];
		assert_eq!(
			(link.window, link.limit, link.trip),
			(WINDOW_FIRST, WINDOW_MOST, Some(0))
		);
		net.deliver();
		assert_eq!(net.nodes[1].chain.best(), id);
		assert_eq!(sent(&net, "PART"), parts);
		assert_eq!(net.nodes[1].sync.links[&addr(0)].window, WINDOW_FIRST);

		// A peer of which little is asked at once, as one whose way
		// lost much: a block of it takes more askings, each for twice
		// as much, and what is known of the way is kept for the next.
		let (mut net, id, parts) = parted();
		let narrow = Link {
			window: WINDOW_LEAST,
			..Link::default()
		};
		net.nodes[1].sync.links.insert(addr(0), narrow);
		net.announce(0);
		net.deliver();
		assert_eq!(net.nodes[1].chain.best(), id);
		assert_eq!((sent(&net, "GET_PARTS"), sent(&net, "PART")), (3, parts));
		assert_eq!(net.nodes[1].sync.links[&addr(0)].window, 4 * WINDOW_LEAST);
		// And what is known of a peer that is one no longer is let go.
		let node = &mut net.nodes[1];
		node.sync.tick(&mut node.chain, &node.pool, &[], NOW + 1000);
		assert!(node.sync.links.is_empty());
	}

	/// A way that is narrow: how many bits it carries in a second,
	/// how long a datagram is on it each way, in milliseconds, how
	/// many datagrams wait at its narrow place before more are let
	/// fall, and which of those that are sent are lost besides.
	struct Narrow {
		rate: u64,
		delay: u64,
		queue: usize,
		lost: fn(usize) -> bool,
	}

	/// What came of fetching over a narrow way.
	#[derive(Debug)]
	struct Crawl {
		/// How long it took, in milliseconds: none, if it was not
		/// done in the time that it was given.
		took: Option<u64>,
		/// How many parts were sent, and how many askings.
		sent: usize,
		askings: usize,
		/// How many askings nothing had come of when they were given
		/// up, and how many times a thing was let go for that.
		silent: usize,
		gone: usize,
		link: Link,
	}

	/// Fetches `count` things of `bytes` each, `together` of them at
	/// once, over `way`, from one peer: as a node does, looking at
	/// what it asks for every hundredth of a second, for `most`
	/// milliseconds at the most. The datagrams go through the way's
	/// narrow place one behind another, each taking as long as its
	/// bits take at the way's rate.
	fn crawled(bytes: &[u8], count: usize, together: usize, way: &Narrow, most: u64) -> Crawl {
		crawled_of(bytes, (count, together, 1), way, most)
	}

	/// The same, from `peers` peers, all through the one narrow place:
	/// as the peers of a node are all reached by its own way to them.
	/// No more of one peer at once than its share of `together`, and
	/// than what is asked of it at once is enough for
	/// ([`Flow::things`]).
	fn crawled_of(
		bytes: &[u8],
		(count, together, peers): (usize, usize, usize),
		way: &Narrow,
		most: u64,
	) -> Crawl {
		let check = check_of(bytes);
		let mut links: HashMap<SocketAddr, Link> = HashMap::new();
		let mut flow = Flow::default();
		let mut fetches: Vec<Option<Fetch>> = Vec::new();
		let (mut begun, mut done) = (0, 0);
		// Askings on their way to the peers, and parts on their way
		// back: each with when it comes, in microseconds.
		let mut asked: VecDeque<(u64, u64, Vec<Run>)> = VecDeque::new();
		let mut coming: VecDeque<(u64, usize, Message)> = VecDeque::new();
		// When each datagram that waits at the narrow place leaves it.
		let mut leaving: VecDeque<u64> = VecDeque::new();
		let mut crawl = Crawl {
			took: None,
			sent: 0,
			askings: 0,
			silent: 0,
			gone: 0,
			link: Link::default(),
		};
		let delay = way.delay * 1000;
		let mut now = 0u64;
		while now <= most {
			let micros = now * 1000;
			let link_of = |links: &HashMap<SocketAddr, Link>, peer: &SocketAddr| {
				links.get(peer).copied().unwrap_or_default()
			};
			let load = |fetches: &[Option<Fetch>], peer: &SocketAddr| {
				let of = |fetch: &&Fetch| fetch.peer == *peer;
				fetches.iter().flatten().filter(of).count()
			};
			// As many are asked for together as may be: each of the
			// peer that is asked for the fewest, which has room.
			while begun < count && fetches.iter().flatten().count() < together {
				let room = |peer: &SocketAddr| {
					let share = flow.of_peer(&link_of(&links, peer), peers);
					Flow::things(share).min(together.div_ceil(peers))
				};
				let free = (0..peers)
					.map(addr)
					.filter(|peer| load(&fetches, peer) < room(peer))
					.min_by_key(|peer| load(&fetches, peer));
				let Some(peer) = free else {
					break;
				};
				fetches.push(Some(Fetch::new(peer, fetches.len() as u64 + 1, now)));
				begun += 1;
			}
			let window = |flow: &Flow,
			              links: &HashMap<SocketAddr, Link>,
			              fetches: &[Option<Fetch>],
			              peer: &SocketAddr| {
				let share = flow.of_peer(&link_of(links, peer), peers);
				let sharing = load(fetches, peer).max(1) as u16;
				(share / sharing).max(WINDOW_LEAST)
			};
			// What is to be asked for now: of the things just begun,
			// and of those whose asking is over.
			let mut asking = Vec::new();
			for (at, fetch) in fetches.iter_mut().enumerate() {
				let Some(held) = fetch else {
					continue;
				};
				let link = link_of(&links, &held.peer);
				if held.awaited.is_empty() && held.left == 0 && held.whole.is_none() {
					asking.push(at);
				} else if held.over(&link, now) {
					let came = held.came;
					crawl.silent += usize::from(came == 0);
					match Sync::fell_short((&mut links, Some(&mut flow)), held, came) {
						// Let go: and asked for anew, as of a peer that
						// is the only one.
						true => {
							crawl.gone += 1;
							let peer = held.peer;
							*fetch = Some(Fetch::new(
								peer,
								1000 + crawl.gone as u64 * 1000 + at as u64,
								now,
							));
							asking.push(at);
						}
						false => asking.push(at),
					}
				}
			}
			// The parts that have come.
			while coming.front().is_some_and(|(at, ..)| *at <= micros) {
				let (_, of, message) = coming.pop_front().expect("one that is there");
				let Message::Part {
					tag,
					check,
					length,
					index,
					bytes,
					..
				} = message
				else {
					panic!("not a part");
				};
				flow.came(now);
				let Some(fetch) = fetches[of].as_mut().filter(|fetch| fetch.is_tagged(tag)) else {
					continue;
				};
				let link = links.entry(fetch.peer).or_default();
				let whole = (check, length);
				let came = fetch.place_of(link, tag as u16, whole, index, bytes, now, u32::MAX);
				if matches!(came, Came::Round | Came::All) {
					flow.over(fetch.came, fetch.came, fetch.full);
				}
				match came {
					Came::Round => asking.push(of),
					Came::All => {
						fetches[of] = None;
						done += 1;
					}
					_ => {}
				}
			}
			if done == count {
				crawl.took = Some(now);
				break;
			}
			asking.sort();
			asking.dedup();
			for at in asking {
				let Some(peer) = fetches[at].as_ref().map(|fetch| fetch.peer) else {
					continue;
				};
				let share = window(&flow, &links, &fetches, &peer);
				let out: usize = (fetches.iter().flatten())
					.map(|fetch| fetch.awaited.len())
					.sum();
				if let Some(fetch) = fetches[at].as_mut() {
					let runs = fetch.round(share, now);
					fetch.queue = flow.queue(out);
					asked.push_back((micros + delay, fetch.tagged(), runs));
					crawl.askings += 1;
				}
			}
			// The peers: what each is asked for, it sends, all at once.
			while asked.front().is_some_and(|(at, ..)| *at <= micros) {
				let (came, tag, runs) = asked.pop_front().expect("one that is there");
				let of = |fetch: &Option<Fetch>| {
					fetch.as_ref().is_some_and(|fetch| fetch.is_tagged(tag))
				};
				let Some(of) = fetches.iter().position(of) else {
					continue;
				};
				let mut outcome = Outcome::default();
				parts_of(&mut outcome, (addr(0), [0; 16]), (tag, check), bytes, &runs);
				for (_, message) in outcome.send {
					crawl.sent += 1;
					while leaving.front().is_some_and(|left| *left <= came) {
						leaving.pop_front();
					}
					if (way.lost)(crawl.sent) || leaving.len() >= way.queue {
						continue;
					}
					let bits = message.encode().len() as u64 * 8;
					let free = leaving.back().copied().unwrap_or(0).max(came);
					let leaves = free + bits * 1_000_000 / way.rate;
					leaving.push_back(leaves);
					coming.push_back((leaves + delay, of, message));
				}
			}
			now += PACE;
		}
		crawl.link = links.get(&addr(0)).copied().unwrap_or_default();
		crawl
	}

	#[test]
	fn sync_narrow_shared() {
		// Blocks fetched of several peers at once over a way that is
		// slow, which all of them are reached by: what one sends waits
		// there behind what the others send. All of the blocks come, in
		// little more than the time that their bytes take at the way's
		// rate, and with little sent for nothing: however many the
		// peers, and however long the line at the way's narrow place.
		// (What came of each is printed, with --nocapture.)
		let small: Vec<u8> = vec![7; 365 * PART_LEN];
		let none: fn(usize) -> bool = |_| false;
		let some: fn(usize) -> bool = |sent| sent.is_multiple_of(100);
		let way = |rate: u64, delay: u64, queue: usize, lost: fn(usize) -> bool| Narrow {
			rate,
			delay,
			queue,
			lost,
		};
		let ways = [
			("50 Mbit/s, 60 ms", way(50_000_000, 30, 1000, none)),
			("10 Mbit/s, 100 ms, 1% lost", way(10_000_000, 50, 500, some)),
			(
				"satellite: 2 Mbit/s, 600 ms, 1% lost",
				way(2_000_000, 300, 1000, some),
			),
			("3G: 1 Mbit/s, 200 ms", way(1_000_000, 100, 300, none)),
			(
				"EDGE: 200 kbit/s, 500 ms, 1% lost",
				way(200_000, 250, 300, some),
			),
			(
				"EDGE, and no more than 30 wait",
				way(200_000, 250, 30, none),
			),
		];
		for (name, way) in &ways {
			for (peers, together) in [(1, 32), (3, 4), (3, 32), (8, 32)] {
				let count = if way.rate < 1_000_000 { 8 } else { 32 };
				let parts = count * small.len() / PART_LEN;
				let ideal = (parts as u64 * 1196 * 8 * 1000) / way.rate;
				let crawl = crawled_of(&small, (count, together, peers), way, 4 * ideal + 120_000);
				println!(
					"{:38} {} peers, {:>2} at once: at best {:>6.1} s, took {:>6.1?} s: {:>5}/{:<5} parts sent, \
					{:>4} askings, {:>3} silent, {:>2} let go",
					name,
					peers,
					together,
					ideal as f64 / 1000.0,
					crawl.took.map(|took| took as f64 / 1000.0),
					crawl.sent,
					parts,
					crawl.askings,
					crawl.silent,
					crawl.gone
				);
				// All of it, in little more than the way allows at best:
				// with no more than a quarter sent for nothing, and
				// nothing let go.
				let took = crawl.took.unwrap_or_else(|| panic!("{}: never", name));
				let slack = ideal * 35 / 100 + 10 * 2 * way.delay;
				assert!(took <= ideal + slack, "{} {}: {:?}", name, peers, crawl);
				assert!(
					crawl.sent <= parts + parts / 4,
					"{} {}: {:?}",
					name,
					peers,
					crawl
				);
				assert_eq!(crawl.gone, 0, "{} {}: {:?}", name, peers, crawl);
			}
		}
	}

	#[test]
	fn sync_narrow_ways() {
		// Blocks fetched over ways that are slow: one by one, as a
		// node does that keeps up with the chain, and four at once,
		// as one does that is behind it. All of them come, in little
		// more than the time that their bytes take at the way's rate:
		// nothing is asked for again that was only waiting its turn,
		// and nothing is let go. (What came of each is printed, with
		// --nocapture.)
		let small: Vec<u8> = vec![7; 365 * PART_LEN];
		let full: Vec<u8> = vec![7; 2100 * PART_LEN];
		let none: fn(usize) -> bool = |_| false;
		let some: fn(usize) -> bool = |sent| sent.is_multiple_of(100);
		let way = |rate: u64, delay: u64, queue: usize, lost: fn(usize) -> bool| Narrow {
			rate,
			delay,
			queue,
			lost,
		};
		let ways = [
			(
				"satellite: 2 Mbit/s, 600 ms, 1% lost",
				way(2_000_000, 300, 1000, some),
				true,
			),
			("3G: 1 Mbit/s, 200 ms", way(1_000_000, 100, 300, none), true),
			(
				"EDGE: 200 kbit/s, 500 ms, 1% lost",
				way(200_000, 250, 300, some),
				true,
			),
			(
				"EDGE, and no more than 30 wait",
				way(200_000, 250, 30, none),
				true,
			),
			("64 kbit/s, 100 ms", way(64_000, 50, 300, none), true),
			(
				"GPRS: 40 kbit/s, 800 ms, 1% lost",
				way(40_000, 400, 100, some),
				false,
			),
			("9.6 kbit/s, 1 s", way(9_600, 500, 50, none), false),
		];
		for (name, way, all) in &ways {
			let cases = [
				("a block of 410 KiB", &small, 1, 1),
				("a full block", &full, 1, 1),
				("8 blocks of 410 KiB, 4 at once", &small, 8, 4),
			];
			// (The slowest ways are tried with the one block: the
			// others are hours of them.)
			let tried = if *all { &cases[..] } else { &cases[..1] };
			for (what, bytes, count, together) in tried {
				let parts = count * bytes.len() / PART_LEN;
				let ideal = (parts as u64 * 1196 * 8 * 1000) / way.rate;
				let crawl = crawled(bytes, *count, *together, way, 2 * ideal + 60_000);
				let took = crawl
					.took
					.unwrap_or_else(|| panic!("{}, {}: never", name, what));
				println!(
					"{:38} {:32} at best {:>6.1} s, took {:>6.1} s: {:>4}/{:<4} parts sent, {:>3} askings, \
					{} at once at the end",
					name,
					what,
					ideal as f64 / 1000.0,
					took as f64 / 1000.0,
					crawl.sent,
					parts,
					crawl.askings,
					crawl.link.most()
				);
				// Within twice what the way allows at best, and a few
				// journeys: no more than an eighth sent for nothing, or
				// a quarter on a way of a part a second, which the
				// first asking is far too much for.
				let spare = if way.rate < 20_000 {
					parts / 4
				} else {
					parts / 8
				};
				assert!(
					took <= 2 * ideal + 10 * 2 * way.delay,
					"{} {}: {:?}",
					name,
					what,
					crawl
				);
				assert!(
					crawl.sent <= parts + spare,
					"{} {}: {:?}",
					name,
					what,
					crawl
				);
				assert!(
					crawl.gone == 0 && crawl.silent <= 6,
					"{} {}: {:?}",
					name,
					what,
					crawl
				);
				// And what is behind is fetched as fast as the way
				// carries it: within a twentieth. (Within an eighth,
				// where few datagrams wait at the narrow place: what is
				// asked for at once is soon more again after a part is
				// lost, which is right on a way that loses one now and
				// then, and is too much here, where every part past
				// those few is lost.)
				let slack = if way.queue <= 30 {
					ideal / 8
				} else {
					ideal / 20
				};
				if *together > 1 {
					assert!(
						took <= ideal + slack + 2000,
						"{} {}: {:?}",
						name,
						what,
						crawl
					);
				}
			}
		}
	}

	#[test]
	fn sync_proofs_apart() {
		// Where the proofs of blocks are checked apart from the chain,
		// a block whose parts have all come waits for that: it is
		// kept, and the chain goes on by it, when its proof is found
		// to hold.
		let mut net = Net::new(2);
		let stated: Vec<Arc<Stated>> = (0..2).map(|_| Arc::new(Stated::default())).collect();
		for (node, stated) in net.nodes.iter_mut().zip(&stated) {
			node.chain = Chain::new(network()).proven_by(stated.clone());
			node.chain.defer_proofs();
		}
		// The first makes blocks, each with the proof that holds.
		let mut ids = Vec::new();
		for memo in 1..=6 {
			let chain = &mut net.nodes[0].chain;
			let block = mined(chain, vec![reward(memo)]);
			let id = chain.take_header(&block.header, NOW / 1000).unwrap();
			let proof = block.header.statement.to_vec();
			assert_eq!(chain.take_block(&id, block.body, proof.clone()), Ok(false));
			assert_eq!(chain.verified(&id, &proof, true), Ok(true));
			chain.changes();
			ids.push(id);
		}
		net.announce(0);
		assert!(net.settle(3));
		let ours = &net.nodes[1];
		assert_eq!((ours.chain.height(), ours.chain.best()), (6, ids[5]));
		// Each was checked once, apart: the chain checked none.
		let counts = |stated: &Stated| {
			let count = |count: &std::sync::atomic::AtomicUsize| {
				count.load(std::sync::atomic::Ordering::Relaxed)
			};
			(count(&stated.apart), count(&stated.checks))
		};
		assert_eq!(counts(&stated[1]), (6, 0));
		// And each is kept, as it came, in the order of the chain.
		let kept = |node: &Node| -> Vec<Digest> {
			let body = |keep: &Keep| match keep {
				Keep::Body(id, _) => Some(*id),
				_ => None,
			};
			node.kept.iter().filter_map(body).collect()
		};
		let mut bodies = kept(ours);
		bodies.sort_by_key(|id| ours.chain.header(id).unwrap().height);
		assert_eq!(bodies, ids);
		let block = net.nodes[0].chain.block(&ids[2]).unwrap();
		assert!(ours.kept.contains(&Keep::Body(ids[2], block)));

		// A peer whose blocks have proofs that do not hold: none of
		// them is kept, the chain goes nowhere, and they are asked
		// for again until they are spurned.
		let mut net = Net::new(2);
		let stated = Arc::new(Stated::default());
		net.nodes[1].chain = Chain::new(network()).proven_by(stated.clone());
		net.nodes[1].chain.defer_proofs();
		for memo in 1..=2 {
			net.grow(0, vec![reward(memo)]);
		}
		net.announce(0);
		assert!(!net.settle(3));
		let ours = &net.nodes[1];
		assert_eq!(ours.chain.height(), 0);
		assert!(kept(ours).is_empty());
		let spurned = ours.sync.spurned.len();
		assert!(counts(&stated).0 >= 2, "{:?}", counts(&stated));
		assert!(
			ours.sync.failed.len() + spurned > 0,
			"{:?} {}",
			ours.sync.failed,
			spurned
		);
	}

	#[test]
	fn sync_headers_early() {
		// The messages of one answer are each taken by a thread of
		// its own, and those of headers whose work is done first are
		// taken first: headers that come before their turn are kept
		// for it, and not asked for again.
		let mut net = Net::new(2);
		let ids: Vec<Digest> = (1..=10)
			.map(|memo| net.grow(0, vec![reward(memo)]))
			.collect();
		let headers: Vec<Header> = (ids.iter())
			.map(|id| *net.nodes[0].chain.header(id).unwrap())
			.collect();
		// Told of the last: the node asks for the headers from the
		// first.
		let tip = Message::Tip {
			echo: [0; 16],
			header: headers[9],
		};
		let asked = answered(&mut net, 1, 0, tip);
		assert!(matches!(asked[..], [Message::GetHeaders { from: 1, .. }]));
		let sync = &net.nodes[1].sync;
		assert!(sync.expects(&addr(0), 1) && sync.expects(&addr(0), 9));
		assert!(!sync.expects(&addr(0), 65) && !sync.expects(&addr(2), 1));
		// They come the last first.
		let answer = |first: u32, of: &[Header]| Message::Headers {
			echo: [0; 16],
			from: first,
			headers: of.to_vec(),
		};
		assert!(answered(&mut net, 1, 0, answer(9, &headers[8..])).is_empty());
		assert!(answered(&mut net, 1, 0, answer(5, &headers[4..8])).is_empty());
		assert!(net.nodes[1].chain.header(&ids[4]).is_none());
		let early = |net: &Net| {
			let climb = net.nodes[1].sync.climb.as_ref().unwrap();
			let range = climb.ranges.values().next().unwrap();
			range.asks.iter().map(|ask| ask.early.len()).sum::<usize>()
		};
		assert_eq!(early(&net), 2);
		// What was not asked for, or is past what was, is not kept.
		assert!(answered(&mut net, 1, 0, answer(70, &headers[4..8])).is_empty());
		assert!(answered(&mut net, 1, 2, answer(5, &headers[4..8])).is_empty());
		assert_eq!(early(&net), 2);
		// The first comes: all ten are taken, in their order, and
		// the blocks are asked for.
		let asked = answered(&mut net, 1, 0, answer(1, &headers[..4]));
		assert!(ids.iter().all(|id| net.nodes[1].chain.header(id).is_some()));
		assert!(net.nodes[1].sync.climb.is_none());
		assert!(
			asked
				.iter()
				.all(|message| matches!(message, Message::GetParts { .. }))
		);
		// (As many as what is asked of a peer at once is enough for, at
		// first: fewer than are asked for at once when more is known of
		// the way.)
		assert_eq!(asked.len(), Flow::things(WINDOW_FIRST).min(FETCHES));
		// And no headers are asked for a second time.
		net.now += ASK_AGAIN;
		net.wake(1);
		assert_eq!(sent(&net, "GET_HEADERS"), 0);
	}

	/// A net of `nodes` nodes, every one of which but the second has the
	/// same chain, with proofs: the first's, which the others answer
	/// from as if it were their own ([`Node::mirror`]). Its first block
	/// makes `outputs` outputs, so that the state is of many pieces, and
	/// `blocks` more are each of the reward. The second has nothing,
	/// and begins from a proof two under the best header.
	fn held_by(nodes: usize, outputs: u64, blocks: u8) -> Net {
		// The first block is made once, for every test that has it: it
		// is long to make.
		type Made = Mutex<HashMap<u64, (Block, Vec<u8>)>>;
		static MADE: OnceLock<Made> = OnceLock::new();
		let makes = Stamped::new(true);
		let mut net = Net::new(nodes);
		for node in &mut net.nodes {
			node.chain = Chain::new(network()).proven_by(Stamped::new(true));
		}
		(net.nodes[1].sync.point, net.nodes[1].sync.behind) = (2, 4);
		for node in net.nodes.iter_mut().take(nodes).skip(2) {
			node.mirror = Some(0);
		}
		let take = |net: &mut Net, (block, proof): (Block, Vec<u8>)| {
			let node = &mut net.nodes[0];
			let id = node.chain.take_header(&block.header, NOW / 1000).unwrap();
			let taken = node.chain.take_block(&id, block.body, proof);
			assert_eq!(taken, Ok(true));
			let changes: Vec<Keep> = node.chain.changes().into_iter().map(Keep::State).collect();
			node.keep(&changes);
		};
		let make = |chain: &Chain, transactions: Vec<Transaction>| {
			let block = mined(chain, transactions);
			let before = *chain.header(&block.header.before).unwrap();
			let proof = makes.make(chain.outputs(), chain.names(), &before, &block.body, None);
			(block, proof.unwrap())
		};
		// Some thousands to a block, as many as a block holds.
		let first = outputs.min(16_000);
		if first > 0 {
			let made = MADE.get_or_init(|| Mutex::new(HashMap::new()));
			let mut made = made.lock().unwrap();
			let block = (made.entry(first))
				.or_insert_with(|| make(&net.nodes[0].chain, vec![spread(0, first)]))
				.clone();
			drop(made);
			take(&mut net, block);
		}
		let mut left = outputs - first;
		while left > 0 {
			let count = left.min(16_000);
			let block = make(&net.nodes[0].chain, vec![spread(0, count)]);
			take(&mut net, block);
			left -= count;
		}
		for memo in 1..=blocks {
			let block = make(&net.nodes[0].chain, vec![reward(memo)]);
			take(&mut net, block);
		}
		net
	}

	/// Each node of `net` but the second tells the others of its last
	/// header: and the second is to come to the same chain.
	fn told(net: &mut Net) {
		for at in (0..net.nodes.len()).filter(|at| *at != 1) {
			net.announce(at);
		}
	}

	/// Whether the second node of `net` has come to the chain of the
	/// first, by beginning from a proof.
	fn caught(net: &Net) -> bool {
		let (ours, theirs) = (&net.nodes[1].chain, &net.nodes[0].chain);
		ours.best() == theirs.best() && ours.base() > 0
	}

	/// The pieces of the state that the second node of `net` asked each
	/// other node for, the roots not among them.
	fn pieces_asked(net: &Net) -> HashMap<usize, BTreeSet<u32>> {
		let mut asked: HashMap<usize, BTreeSet<u32>> = HashMap::new();
		for (from, to, message) in &net.asked {
			if let (1, Message::GetState { piece, .. }) = (*from, message)
				&& *piece != ROOTS
			{
				asked.entry(*to).or_default().insert(*piece);
			}
		}
		asked
	}

	/// How long the second node of `net` takes to come to the chain of
	/// the first, each message taking `lag` milliseconds from and to
	/// each node, so that a round trip between two is four times that:
	/// a minute at the most.
	fn taken(net: &mut Net, lag: u64) -> u64 {
		let nodes = net.nodes.len();
		net.lag = vec![lag; nodes];
		told(net);
		let took = net.run(60_000, caught);
		took.expect("the chain, taken in time")
	}

	/// The nodes that the second asked for messages of the kind `name`.
	fn asked_of(net: &Net, name: &str) -> BTreeSet<usize> {
		let of = |(from, to, message): &(usize, usize, Message)| {
			(*from == 1 && message.name() == name).then_some(*to)
		};
		net.asked.iter().filter_map(of).collect()
	}

	/// The outputs of the state of the tests of many peers: sixteen
	/// pieces, more than are asked for at once of a few peers. (Long to
	/// make, but for an optimised build: the tests of it are slow ones.)
	const SIXTEEN: u64 = 16 * 1024 - 8;

	#[test]
	#[ignore]
	fn sync_pulls_spread() {
		// Six peers that have the state: each is asked for pieces, and
		// none for more than half, though a peer with room asks for what
		// another is asked for, once none is left that nobody is. The
		// blocks after it, too, are asked of more than one.
		let mut net = held_by(7, SIXTEEN, 5);
		taken(&mut net, 20);
		let asked = pieces_asked(&net);
		let pieces: BTreeSet<u32> = asked.values().flatten().copied().collect();
		assert_eq!(pieces.len(), 16);
		for at in [0, 2, 3, 4, 5, 6] {
			let of = asked.get(&at).map_or(0, BTreeSet::len);
			assert!((1..=8).contains(&of), "{:?}", asked);
		}
		assert!(asked_of(&net, "GET_PARTS").len() >= 3);
		let ours = &net.nodes[1];
		assert_eq!(
			ours.chain.outputs().root(),
			net.nodes[0].chain.outputs().root()
		);
		assert_eq!((ours.sync.quick_tries, ours.sync.quick_off), (0, 0));
		assert!(net.struck.is_empty());
	}

	#[test]
	#[ignore]
	fn sync_pulls_one_peer() {
		// From one peer alone, all of it is asked of that peer: and in
		// no longer than of six, but for a few round trips.
		let mut one = held_by(2, SIXTEEN, 5);
		let alone = taken(&mut one, 20);
		assert_eq!(pieces_asked(&one).keys().collect::<Vec<_>>(), [&0]);
		assert_eq!(pieces_asked(&one)[&0].len(), 16);
		let mut six = held_by(7, SIXTEEN, 5);
		let together = taken(&mut six, 20);
		assert!(alone <= together + 5 * 80, "{} {}", alone, together);
	}

	#[test]
	#[ignore]
	fn sync_pulls_joins() {
		// A sync that begins with one peer takes on others as they come,
		// and asks them for pieces too.
		let mut net = held_by(6, SIXTEEN, 5);
		net.lag = vec![20; 6];
		(2..6).for_each(|at| net.away[at] = true);
		told(&mut net);
		assert_eq!(net.run(120, |_| false), None);
		assert!(!caught(&net) && net.nodes[1].sync.quick_to.is_some());
		(2..6).for_each(|at| net.away[at] = false);
		(2..6).for_each(|at| net.announce(at));
		assert!(net.run(60_000, caught).is_some());
		let asked = pieces_asked(&net);
		assert!(
			(2..6).filter(|at| asked.contains_key(at)).count() >= 2,
			"{:?}",
			asked
		);
	}

	#[test]
	#[ignore]
	fn sync_pulls_unanswered() {
		// Peers that never give the state, of five: the rest give it,
		// and the sync is not left for that.
		let mut net = held_by(6, SIXTEEN, 5);
		let deaf = |_, to, message: &Message, _| match message {
			Message::GetState { .. } if to == 3 || to == 4 => None,
			_ => Some(0),
		};
		net.meddle = Some(Box::new(deaf));
		taken(&mut net, 20);
		let ours = &net.nodes[1];
		assert_eq!((ours.sync.quick_tries, ours.sync.quick_off), (0, 0));
		assert_eq!(bases(ours).len(), 1);
		assert!(net.struck.is_empty());
	}

	#[test]
	#[ignore]
	fn sync_pulls_bad() {
		// A peer that gives pieces that are not their roots': it is
		// struck, and the state comes of the others.
		let mut net = held_by(5, SIXTEEN, 5);
		let height = net.nodes[0].chain.height();
		let target = net.nodes[0].chain.at(height - 2).unwrap();
		let bytes = piece_bytes(0, &[]);
		for piece in 0..16 {
			let served = (piece_id(&target, piece), check_of(&bytes), bytes.clone());
			net.nodes[2].served.push_back(served);
		}
		// (It answers first.)
		net.meddle = Some(Box::new(|from, _, _, _| {
			Some(if from == 2 { 0 } else { 40 })
		}));
		taken(&mut net, 20);
		let struck = &net.struck;
		assert!(
			struck.iter().all(|struck| *struck == (1, addr(2))),
			"{:?}",
			struck
		);
		assert!(!net.struck.is_empty());
		let ours = &net.nodes[1];
		assert_eq!(
			ours.chain.outputs().root(),
			net.nodes[0].chain.outputs().root()
		);
		assert_eq!(ours.sync.quick_tries, 0);
	}

	/// How long the second node of a net of five, all of whose peers
	/// are quick, takes to begin from a proof: of the net that the
	/// tests of slow and failing peers are of, timed once for them all.
	fn all_quick() -> u64 {
		static ALL: OnceLock<u64> = OnceLock::new();
		*ALL.get_or_init(|| taken(&mut held_by(5, SIXTEEN, 5), 20))
	}

	#[test]
	#[ignore]
	fn sync_pulls_slow() {
		// Of four peers, one whose round trip is fifteen times the
		// others': the sync takes little longer than with all quick.
		let all = all_quick();
		let mut net = held_by(5, SIXTEEN, 5);
		net.meddle = Some(Box::new(|from, to, _, _| {
			Some(if from == 2 || to == 2 { 1160 } else { 0 })
		}));
		let slowed = taken(&mut net, 20);
		eprintln!("slowed: {} ms, all quick: {} ms", slowed, all);
		assert!(slowed * 2 <= all * 3, "{} {}", slowed, all);
	}

	#[test]
	#[ignore]
	fn sync_pulls_withheld() {
		// A peer that gives every piece but the last: the last is asked
		// of another as well, and the sync takes little longer for it.
		let all = all_quick();
		let mut net = held_by(5, SIXTEEN, 5);
		// (Whichever peer is asked for the last first.)
		let mut keeper = None;
		let last = move |_, to, message: &Message, _| match message {
			Message::GetState { piece: 15, .. } if *keeper.get_or_insert(to) == to => None,
			_ => Some(0),
		};
		net.meddle = Some(Box::new(last));
		let withheld = taken(&mut net, 20);
		eprintln!("withheld: {} ms, all quick: {} ms", withheld, all);
		assert!(withheld * 2 <= all * 3, "{} {}", withheld, all);
		let asked = pieces_asked(&net);
		assert!(asked.values().filter(|pieces| pieces.contains(&15)).count() >= 2);
	}

	#[test]
	#[ignore]
	fn sync_pulls_teller_silent() {
		// The peer that told of the block that the node begins from is
		// silent once the roots have come: the rest comes of the others.
		let all = all_quick();
		let mut net = held_by(5, SIXTEEN, 5);
		let silent = |from, _, _: &Message, now| (from != 0 || now < NOW + 100).then_some(0);
		net.meddle = Some(Box::new(silent));
		let without = taken(&mut net, 20);
		eprintln!("teller silent: {} ms, all quick: {} ms", without, all);
		assert!(without * 2 <= all * 3, "{} {}", without, all);
		assert!(net.nodes[1].sync.quick_tries == 0);
	}

	#[test]
	#[ignore]
	fn sync_pulls_trickle() {
		// A peer that sends a part at a time, each a little under a
		// second after the one before: it is asked for little, and the
		// sync takes little longer for it.
		let all = all_quick();
		let mut net = held_by(5, SIXTEEN, 5);
		let mut free = 0;
		let trickle = move |from, _, message: &Message, now: u64| {
			if from != 2 || message.name() != "PART" {
				return Some(0);
			}
			free = free.max(now) + 900;
			Some(free - now)
		};
		net.meddle = Some(Box::new(trickle));
		let trickled = taken(&mut net, 20);
		eprintln!("trickled: {} ms, all quick: {} ms", trickled, all);
		assert!(trickled * 2 <= all * 3, "{} {}", trickled, all);
		assert!(
			pieces_asked(&net)[&2].len() <= 4,
			"{:?}",
			pieces_asked(&net)
		);
	}

	/// A net of `nodes` nodes, every one of which but the second has the
	/// first's chain of `blocks` blocks, with no proofs, and answers from
	/// it ([`Node::mirror`]). The second has nothing, and applies every
	/// block.
	fn chain_held_by(nodes: usize, blocks: u32) -> Net {
		let mut net = Net::new(nodes);
		for node in net.nodes.iter_mut().take(nodes).skip(2) {
			node.mirror = Some(0);
		}
		// At a time when the last is due.
		let seconds = BEGAN + 600 * u64::from(blocks + 1);
		net.now = seconds * 1000;
		for memo in 0..blocks {
			let node = &mut net.nodes[0];
			let block = mined(&node.chain, vec![reward(memo as u8)]);
			let id = node.chain.take_header(&block.header, seconds).unwrap();
			assert_eq!(node.chain.take_body(&id, block.body), Ok(true));
			let changes: Vec<Keep> = node.chain.changes().into_iter().map(Keep::State).collect();
			node.keep(&changes);
		}
		net
	}

	/// Whether the second node of `net` has the chain of the first.
	fn same(net: &Net) -> bool {
		net.nodes[1].chain.best() == net.nodes[0].chain.best()
	}

	#[test]
	#[ignore]
	fn sync_pulls_headers() {
		// Of five peers that are ahead, the runs of headers are asked of
		// all at once: one of each at first, nothing being known of the
		// way to any, and more of each as its runs come. And the blocks
		// of several.
		let mut net = chain_held_by(6, 1000);
		told(&mut net);
		while net
			.sent
			.front()
			.is_some_and(|(_, _, message)| message.name() == "TIP")
		{
			let (from, to, message) = net.sent.pop_front().unwrap();
			net.deliver_one(from, to, message);
		}
		let climb = net.nodes[1].sync.climb.as_ref().unwrap();
		let loads: Vec<usize> = (0..6).map(|at| climb.load(&addr(at))).collect();
		// (Of as many of them as what is asked for at once is enough
		// for, at first: four runs.)
		assert!(loads.iter().all(|load| *load <= 1), "{:?}", loads);
		assert_eq!(loads.iter().sum::<usize>(), 4, "{:?}", loads);
		// Each run asked of one, and each peer for another run.
		let first: BTreeSet<SocketAddr> = (climb.ranges.values())
			.map(|range| range.asks[0].peer)
			.collect();
		assert_eq!(first.len(), 4);
		assert!(climb.ranges.values().all(|range| range.asks.len() == 1));
		assert_eq!(climb.ranges.len(), 4);
		// With those come, each is asked for more at once than before.
		net.deliver();
		let sync = &net.nodes[1].sync;
		let more = |at: usize| {
			sync.climb
				.as_ref()
				.is_none_or(|climb| climb.room(&addr(at)) >= 2)
		};
		assert!((2..5).all(more));
		net.lag = vec![20; 6];
		assert!(net.run(60_000, same).is_some());
		let (ours, theirs) = (&net.nodes[1].chain, &net.nodes[0].chain);
		for height in [1, 64, 65, 150, 640, 999, 1000] {
			assert_eq!(ours.at(height), theirs.at(height));
		}
		assert!(asked_of(&net, "GET_PARTS").len() >= 3);
		assert!(net.struck.is_empty());
	}

	#[test]
	#[ignore]
	fn sync_pulls_withheld_headers() {
		// A peer that never gives a run of headers in the middle: it is
		// asked of another, and nothing waits for long on it.
		let mut quick = chain_held_by(5, 200);
		quick.lag = vec![20; 5];
		told(&mut quick);
		let all = quick.run(60_000, same).unwrap();
		let mut net = chain_held_by(5, 200);
		let middle = |_, to, message: &Message, _| match message {
			Message::GetHeaders { from, .. } if to == 2 && (100..200).contains(from) => None,
			_ => Some(0),
		};
		net.meddle = Some(Box::new(middle));
		net.lag = vec![20; 5];
		told(&mut net);
		let withheld = net.run(60_000, same).unwrap();
		eprintln!("withheld: {} ms, all quick: {} ms", withheld, all);
		assert!(withheld * 2 <= all * 3, "{} {}", withheld, all);
	}

	#[test]
	#[ignore]
	fn sync_pulls_latency_large() {
		// With a round trip of eighty milliseconds, the state of
		// ninety-six pieces, of one peer and of more: slow, but for an
		// optimised build.
		let outputs = 96 * 1024 - 8;
		for peers in [1, 2, 4, 8] {
			let mut net = held_by(peers + 1, outputs, 5);
			let took = taken(&mut net, 20);
			eprintln!("{} peers: {} ms", peers, took);
		}
	}

	#[test]
	fn sync_headers_lost() {
		// Of four peers, the headers of a chain of some hundreds of
		// blocks: and for the first seconds much of what the peers send
		// does not come, as when more comes at once than a node takes.
		// The headers come all the same, and soon after: the peers are
		// not passed over for what was lost on the way, nor waited on for
		// long. (Before, three of the four were let go for a minute, and
		// the last asked again after half a minute: the node stood at
		// the headers that it had, and began from a proof under those.)
		let known = |net: &Net| {
			let best = net.nodes[0].chain.best();
			net.nodes[1].chain.header(&best).is_some()
		};
		for lost in 0..3 {
			let nodes = 5;
			let mut net = chain_held_by(nodes, 861);
			net.lag = vec![20; nodes];
			let (began, count) = (net.now, std::cell::Cell::new(0usize));
			net.meddle = Some(Box::new(move |_, to, message, now| {
				let Message::Headers { from, .. } = message else {
					return Some(0);
				};
				if to != 1 || now - began >= 3_000 {
					return Some(0);
				}
				count.set(count.get() + 1);
				// A third of them, half of them, or all above the first
				// few hundred.
				let comes = match lost {
					0 => count.get() % 3 != 0,
					1 => count.get() % 2 != 0,
					_ => *from <= 384,
				};
				comes.then_some(0)
			}));
			told(&mut net);
			let took = net.run(60_000, known);
			assert!(
				took.is_some_and(|took| took <= 12_000),
				"{}: {:?}",
				lost,
				took
			);
		}
	}

	#[test]
	fn sync_climb_not_held_by_slow_crew_while_quick_peer_waits() {
		// Nine peers have a chain of some thousands of blocks, and tell
		// of it. The eight whose addresses come first fill the crew of
		// the climb, and each answers every asking truly, but slowly: a
		// message of four headers each 1800 ms, in their order. Each
		// that comes gives its asking longer, and the run is whole just
		// within the longest that an asking may be given: so none of
		// them ever runs out of time, none is let go, and the ninth,
		// which would send each run in one round trip, is never taken
		// on. So it should not be: where a peer that has the chain is
		// there to be asked, a crew that is slow does not keep the
		// headers from the node, and within a minute it knows them all,
		// as of that peer alone it would within seconds.
		const HEADERS: u32 = 2000;
		const DRIP: u64 = 1800;
		let nodes = 10;
		let mut net = chain_held_by(nodes, HEADERS);
		net.lag = vec![20; nodes];
		let slow = |node: usize| node != 1 && node != 9;
		// (The runs that each of the slow was asked for, by where each
		// begins: a message of its answer is of the run that begins
		// nearest below it, and is so many messages into it.)
		let mut runs: HashMap<usize, BTreeSet<u32>> = HashMap::new();
		net.meddle = Some(Box::new(move |from, to, message, _| match message {
			Message::GetHeaders { from: first, .. } if slow(to) => {
				runs.entry(to).or_default().insert(*first);
				Some(0)
			}
			Message::Headers { from: first, .. } if slow(from) => {
				let run = runs.get(&from)?.range(..=*first).next_back()?;
				let nth = (*first - *run) / crate::message::MAX_HEADERS as u32;
				Some(DRIP * u64::from(nth + 1))
			}
			_ => Some(0),
		}));
		told(&mut net);
		let known = |net: &Net| {
			let best = net.nodes[0].chain.best();
			net.nodes[1].chain.header(&best).is_some()
		};
		let took = net.run(60_000, known);
		let sync = &net.nodes[1].sync;
		let climbed = sync.climb.as_ref().map(|climb| climb.next);
		let crew = sync.climb.as_ref().map(|climb| climb.crew.peers());
		let crew: Vec<usize> = crew.unwrap_or_default().iter().map(node_of).collect();
		let asked_quick = asked_of(&net, "GET_HEADERS").contains(&9);
		assert!(
			took.is_some(),
			"after a minute the last of {} headers is not known: the climb is at {:?}, its \
			 crew is {:?}, and the quick peer was asked for headers: {}",
			HEADERS,
			climbed,
			crew,
			asked_quick
		);
	}

	/// What is done with the messages of a net whose nodes that are
	/// `slow` answer every asking for headers truly, and slowly: each
	/// message of four headers of a run 1800 ms after the one before
	/// it, in their order. Each that comes gives its asking longer, and
	/// the run is whole just within the longest that an asking may be
	/// given: so no asking of such a node ever runs out of time.
	fn headers_dripped_by(slow: impl Fn(usize) -> bool + 'static) -> Meddle {
		const DRIP: u64 = 1800;
		// (The runs that each of the slow was asked for, by where each
		// begins: a message of its answer is of the run that begins
		// nearest below it, and is so many messages into it.)
		let mut runs: HashMap<usize, BTreeSet<u32>> = HashMap::new();
		Box::new(move |from, to, message, _| match message {
			Message::GetHeaders { from: first, .. } if slow(to) => {
				runs.entry(to).or_default().insert(*first);
				Some(0)
			}
			Message::Headers { from: first, .. } if slow(from) => {
				let run = runs.get(&from)?.range(..=*first).next_back()?;
				let nth = (*first - *run) / crate::message::MAX_HEADERS as u32;
				Some(DRIP * u64::from(nth + 1))
			}
			_ => Some(0),
		})
	}

	/// Whether the second node of `net` knows the last header of the
	/// chain of the first.
	fn headers_known(net: &Net) -> bool {
		let best = net.nodes[0].chain.best();
		net.nodes[1].chain.header(&best).is_some()
	}

	/// Where the climb of the second node of `net` is, and the nodes of
	/// its crew, if it is climbing: and how many runs of headers it has
	/// asked the node `of` for.
	fn climb_of(net: &Net, of: usize) -> (Option<u32>, Vec<usize>, usize) {
		let climb = net.nodes[1].sync.climb.as_ref();
		let crew = climb.map(|climb| climb.crew.peers()).unwrap_or_default();
		let run = |(from, to, message): &&(usize, usize, Message)| {
			*from == 1 && *to == of && message.name() == "GET_HEADERS"
		};
		(
			climb.map(|climb| climb.next),
			crew.iter().map(node_of).collect(),
			net.asked.iter().filter(run).count(),
		)
	}

	#[test]
	fn sync_climb_not_held_by_slow_crew_whose_quick_member_is_last() {
		// Eight peers have a chain of some thousands of blocks, and tell
		// of it: no more than fill the crew of the climb, so that every
		// one of them is of it, and none waits. Seven answer every asking
		// truly and slowly, and are never out of time; the eighth, whose
		// address comes last, would send each run in one round trip. The
		// runs are handed out in the order of the crew, as far as what
		// all are asked for at once is enough for: so those that come
		// first are asked for nearly all of them, each for more at once
		// as its runs come whole, and the quick one for next to none;
		// and the run that all the rest wait on is asked of the first of
		// the crew. So it should not be: a peer of the crew that sends
		// at once is not kept waiting behind those that do not, wherever
		// its address comes, and within a minute the node knows all the
		// headers, as it does within seconds where the quick one comes
		// first. (Taking a peer that waits into the crew mends nothing
		// here: none waits, and the quick one is of it already.)
		const HEADERS: u32 = 2000;
		let (nodes, quick) = (9, 8);
		let mut net = chain_held_by(nodes, HEADERS);
		net.lag = vec![20; nodes];
		net.meddle = Some(headers_dripped_by(move |node| node != 1 && node != quick));
		told(&mut net);
		let took = net.run(60_000, headers_known);
		let (climbed, crew, asked) = climb_of(&net, quick);
		assert!(
			took.is_some(),
			"after a minute the last of {} headers is not known: the climb is at {:?}, its \
			 crew is {:?}, and the quick peer, the last of it, was asked for {} runs",
			HEADERS,
			climbed,
			crew,
			asked
		);
	}

	#[test]
	fn sync_climb_not_held_by_slow_crew_of_first_tellers() {
		// Eight peers tell a node of a chain of some thousands of blocks
		// before any other does, and fill the crew of the climb: each
		// answers every asking truly and slowly, and is never out of
		// time. Five seconds after, a ninth tells of the chain, which
		// would send each run in one round trip: and its address comes
		// before all of theirs. It is never taken on, for no place of the
		// crew is ever free: not by its address, which is the first, but
		// because a place once taken is kept for as long as its peer is
		// in time. So it should not be: whoever told first, a crew that
		// is slow does not keep the headers from the node while a peer
		// that has the chain waits, and within a minute of that peer's
		// telling it knows them all. (Filling the crew in another order
		// than that of the addresses mends nothing here: it was full
		// before the quick peer came.)
		const HEADERS: u32 = 2000;
		let (nodes, quick) = (10, 0);
		let mut net = chain_held_by(nodes, HEADERS);
		net.lag = vec![20; nodes];
		net.meddle = Some(headers_dripped_by(move |node| node != 1 && node != quick));
		net.away[quick] = true;
		told(&mut net);
		assert_eq!(net.run(5_000, headers_known), None);
		net.away[quick] = false;
		net.announce(quick);
		let took = net.run(60_000, headers_known);
		let (climbed, crew, asked) = climb_of(&net, quick);
		assert!(
			took.is_some(),
			"a minute after the quick peer told of the chain the last of {} headers is not \
			 known: the climb is at {:?}, its crew is {:?}, and the quick peer was asked for \
			 {} runs",
			HEADERS,
			climbed,
			crew,
			asked
		);
	}

	#[test]
	fn sync_blocks_not_held_by_slow_crew_while_quick_peer_waits() {
		// Nine peers have a chain of some hundreds of blocks, and tell of
		// it. The eight whose addresses come first fill the crew of the
		// blocks, and each sends every block that it is asked for, 900
		// ms after: in time for each asking, and for the block, as
		// blocks are found to take, no block ever coming of any other
		// peer by which to tell. So none of them ever runs out of time,
		// none is let go, and the ninth, which would send each block at
		// once, is never asked for one. So it should not be: where a
		// peer that has the blocks is there to be asked, a crew that is
		// slow does not keep them from the node, and within a minute it
		// has the chain, as of that peer alone it has in a quarter of
		// that.
		const BLOCKS: u32 = 800;
		let (nodes, quick) = (10, 9);
		let mut net = chain_held_by(nodes, BLOCKS);
		net.lag = vec![20; nodes];
		net.meddle = Some(Box::new(move |from, to, message, _| {
			let part = matches!(message, Message::Part { .. });
			Some(if part && to == 1 && from != quick {
				900
			} else {
				0
			})
		}));
		told(&mut net);
		let took = net.run(60_000, same);
		let ours = &net.nodes[1];
		let crew: Vec<usize> = ours.sync.crew.peers().iter().map(node_of).collect();
		assert!(
			took.is_some(),
			"after a minute the node has {} blocks of {}: the crew of the blocks is {:?}, and \
			 the quick peer was asked for blocks: {}",
			ours.chain.height(),
			BLOCKS,
			crew,
			asked_of(&net, "GET_PARTS").contains(&quick)
		);
	}

	#[test]
	fn sync_crew_of_one_lets_go_of_peer_that_sends_nothing() {
		// A node that is told to take of one peer at a time
		// (--sync-peers 1) has two peers that tell of a chain. The one
		// whose address comes first is the whole crew: of the headers, of
		// the blocks, and of the state that a node begins from. And it
		// sends nothing of what it is asked for. A peer that is the only
		// one of a crew is not let go for running out of time, as there
		// is none to take its place: but that is told by the crew, which
		// is of one however many peers there are, and not by the peers.
		// One is there to take its place, which has all that is asked
		// for and would send it at once, and is never asked: the node
		// stands where it is for as long as the first is a peer. So it
		// should not be: a peer that sends nothing is let go where
		// another can be asked, however few are asked at once, and
		// within a minute the node has what it asked for, as it has
		// within seconds where the crew is of two.
		let taken = |kind: usize, crew: usize| -> Option<u64> {
			let mut net = match kind {
				2 => held_by(3, 1_100, 5),
				_ => chain_held_by(3, 200),
			};
			net.lag = vec![20; 3];
			net.nodes[1].sync.sync_peers = Some(crew);
			// (The first node is asked, and gives nothing: the third has
			// the same chain, and gives what it is asked for.)
			net.meddle = Some(Box::new(move |_, to, message, _| {
				let asks = match kind {
					0 => matches!(message, Message::GetHeaders { .. }),
					1 => matches!(message, Message::GetParts { .. }),
					_ => matches!(message, Message::GetState { .. }),
				};
				(!(asks && to == 0)).then_some(0)
			}));
			told(&mut net);
			match kind {
				0 => net.run(60_000, headers_known),
				1 => net.run(60_000, same),
				_ => net.run(60_000, caught),
			}
		};
		let kinds = ["the headers", "the blocks", "the state to begin from"];
		let mut kept = Vec::new();
		for (kind, what) in kinds.into_iter().enumerate() {
			let two = taken(kind, 2);
			assert!(
				two.is_some_and(|took| took <= 15_000),
				"{what}, with a crew of two: {two:?}"
			);
			if taken(kind, 1).is_none() {
				kept.push(what);
			}
		}
		assert!(
			kept.is_empty(),
			"with a crew of one, a peer that sends nothing of what it is asked for kept the node \
			 for a minute from {kept:?}: though another peer has them, and sent them within \
			 seconds where the crew was of two"
		);
	}

	/// How long the second node of `net` takes to come to the chain of
	/// the first, and how many parts it was sent, when all that is sent
	/// to it goes through one narrow place: of `rate` bits a second,
	/// where no more than `queue` datagrams wait, each then `delay`
	/// milliseconds on its way. None, if not within `most` milliseconds.
	fn taken_narrowly(net: &mut Net, way: (u64, u64, usize), most: u64) -> (Option<u64>, usize) {
		taken_narrowly_of(net, way, None, most)
	}

	/// The same, where the node `short`, if any, sends seven in ten of
	/// the parts that it is asked for, and not the rest: as a peer does
	/// that would have the node take the way to be worse than it is.
	fn taken_narrowly_of(
		net: &mut Net,
		(rate, delay, queue): (u64, u64, usize),
		short: Option<usize>,
		most: u64,
	) -> (Option<u64>, usize) {
		let nodes = net.nodes.len();
		net.lag = vec![0; nodes];
		// When each datagram that waits at the narrow place leaves it,
		// in microseconds.
		let mut leaving: VecDeque<u64> = VecDeque::new();
		let mut parts = 0usize;
		net.meddle = Some(Box::new(move |from, to, message, now| {
			let part = matches!(message, Message::Part { .. });
			let narrow = part || matches!(message, Message::Headers { .. });
			if to != 1 || !narrow {
				return Some(delay);
			}
			if part && Some(from) == short {
				parts += 1;
				if matches!(parts % 10, 2 | 5 | 8) {
					return None;
				}
			}
			let micros = now * 1000;
			while leaving.front().is_some_and(|left| *left <= micros) {
				leaving.pop_front();
			}
			if leaving.len() >= queue {
				return None;
			}
			let bits = message.encode().len() as u64 * 8;
			let free = leaving.back().copied().unwrap_or(0).max(micros);
			let leaves = free + bits * 1_000_000 / rate;
			leaving.push_back(leaves);
			Some((leaves - micros) / 1000 + delay)
		}));
		net.names.clear();
		told(net);
		let took = net.run(most, caught);
		net.meddle = None;
		(took, sent(net, "PART"))
	}

	#[test]
	#[ignore]
	fn sync_pulls_short() {
		// One peer among several sends seven in ten of the parts that it
		// is asked for, each time, and never the rest: as a peer does
		// that would have the node take the way to all of them to bear
		// less than it does, what all are asked for at once being one
		// thing for them all. The node comes to the chain in little
		// longer than where every peer sends all: what is lost of one
		// peer's askings takes little from what the others are asked
		// for, which is more again with each of theirs that comes whole.
		// (What came of each is printed, with --nocapture.)
		let outputs = 96 * 1024 - 8;
		let ways = [
			("50 Mbit/s, 60 ms", (50_000_000, 30, 1000)),
			("10 Mbit/s, 100 ms", (10_000_000, 50, 500)),
			("3G: 1 Mbit/s, 200 ms", (1_000_000, 100, 300)),
		];
		for (name, way) in ways {
			for peers in [3, 8] {
				let mut times = Vec::new();
				for short in [None, Some(2)] {
					let mut net = held_by(peers + 1, outputs, 5);
					let (took, parts) = taken_narrowly_of(&mut net, way, short, 600_000);
					println!(
						"{:22} {} peers, one sending seven in ten: {:5}: took {:>6.1?} s, {:>5} parts sent",
						name,
						peers,
						short.is_some(),
						took.map(|took| took as f64 / 1000.0),
						parts
					);
					times.push(took.unwrap_or_else(|| panic!("{}, {} peers: never", name, peers)));
					assert!(net.struck.is_empty());
				}
				// Within a quarter, and a few journeys.
				let most = times[0] + times[0] / 4 + 10 * 2 * way.1;
				assert!(times[1] <= most, "{} {}: {:?}", name, peers, times);
			}
		}
	}

	#[test]
	#[ignore]
	fn sync_pulls_narrow() {
		// A node that begins from a proof, of three peers and of eight,
		// all reached by one way that is slow: the state in its pieces,
		// and then the blocks. It comes to the chain in little more than
		// the time that the bytes take at the way's rate, with little
		// sent for nothing: what one peer sends waits behind what the
		// others send, and is not asked for again for that. (What came
		// of each is printed, with --nocapture.)
		let outputs = 96 * 1024 - 8;
		// What is sent where nothing is narrow, of one peer: which is
		// what is wanted, nothing being asked of two.
		let mut net = held_by(2, outputs, 5);
		let wanted = {
			let (took, parts) = taken_narrowly(&mut net, (1_000_000_000, 1, 100_000), 60_000);
			assert!(took.is_some());
			parts
		};
		let ways = [
			("10 Mbit/s, 100 ms", (10_000_000, 50, 500)),
			("satellite: 2 Mbit/s, 600 ms", (2_000_000, 300, 1000)),
			("3G: 1 Mbit/s, 200 ms", (1_000_000, 100, 300)),
			("EDGE: 200 kbit/s, 500 ms", (200_000, 250, 300)),
			("EDGE, and no more than 30 wait", (200_000, 250, 30)),
		];
		for (name, way) in ways {
			for peers in [3, 8] {
				let mut net = held_by(peers + 1, outputs, 5);
				let ideal = wanted as u64 * 1196 * 8 * 1000 / way.0;
				let (took, parts) = taken_narrowly(&mut net, way, 3 * ideal + 120_000);
				println!(
					"{:32} {} peers: at best {:>6.1} s, took {:>6.1?} s: {:>5}/{:<5} parts sent",
					name,
					peers,
					ideal as f64 / 1000.0,
					took.map(|took| took as f64 / 1000.0),
					parts,
					wanted
				);
				let took = took.unwrap_or_else(|| panic!("{}, {} peers: never", name, peers));
				// (Twice both, on the slowest way: where few datagrams
				// wait at the narrow place, the least that a peer is
				// asked for, of each of many peers, is more than waits
				// there, and the rest is lost and asked for again; and
				// where many wait, the first that many peers are asked
				// for is long in coming, and some of it is asked for
				// twice. How much is by the order that the peers are
				// taken in, which is another each time. It comes all the
				// same.)
				let most = if way.2 <= 30 || way.0 <= 200_000 {
					2
				} else {
					1
				};
				assert!(
					took <= most * (ideal + ideal / 2) + 20 * 2 * way.1,
					"{} {}",
					name,
					peers
				);
				// (With what is asked of two peers at the last, when those
				// that are done have nothing else to ask for: which is
				// the more of so little, the more peers there are.)
				let spare = most as usize * wanted / 2;
				assert!(parts <= wanted + spare, "{} {}", name, peers);
				assert!(net.struck.is_empty());
			}
		}
	}

	#[test]
	#[ignore]
	fn sync_pulls_headers_latency() {
		// With a round trip of eighty milliseconds, 640 headers
		// come in some round trips, several runs being asked at once:
		// and of four peers, no slower than of one.
		let known = |net: &Net| {
			let best = net.nodes[0].chain.best();
			net.nodes[1].chain.header(&best).is_some()
		};
		let mut took = Vec::new();
		for nodes in [2, 5] {
			let mut net = chain_held_by(nodes, 640);
			net.lag = vec![20; nodes];
			told(&mut net);
			took.push(net.run(60_000, known).unwrap());
		}
		eprintln!(
			"headers of one peer: {} ms; of four: {} ms",
			took[0], took[1]
		);
		assert!(took[0] <= 6 * 80, "{:?}", took);
		assert!(took[1] <= took[0], "{:?}", took);
	}

	#[test]
	#[ignore]
	fn sync_pulls_headers_of_eight() {
		// The headers of a chain of some thousands of blocks, of eight
		// peers, by ways of several round trips: with all of them good,
		// and with two of them silent, slow, narrow, losing much, or answering
		// each asking with the first of it and no more. How long it
		// takes, and how many headers a second that is: with two that
		// are not good, no more than three times as long as with none,
		// as the six that are good give what the two do not. (Printed,
		// with --nocapture. The work of the headers is not counted
		// here: it is the node's own, whatever the way.)
		const HEADERS: u32 = 4000;
		type Meddle = Box<dyn FnMut(usize, usize, &Message, u64) -> Option<u64>>;
		type Case = (&'static str, fn() -> Option<Meddle>);
		let cases: [Case; 6] = [
			("all good", || None),
			("two silent", || {
				Some(Box::new(move |from, to, message: &Message, _| {
					let silent = (from == 2 || from == 3 || to == 2 || to == 3)
						&& matches!(
							message,
							Message::Headers { .. } | Message::GetHeaders { .. }
						);
					(!silent).then_some(0)
				}))
			}),
			("two slow (2 s more)", || {
				Some(Box::new(move |from, _, message: &Message, _| {
					let slow =
						(from == 2 || from == 3) && matches!(message, Message::Headers { .. });
					Some(if slow { 2_000 } else { 0 })
				}))
			}),
			("two send 100 messages a second", || {
				// (Each of their messages waits behind those before it,
				// ten milliseconds each: as by a narrow way.)
				let mut free = [0u64; 2];
				Some(Box::new(move |from, _, message: &Message, now| {
					let narrow =
						(from == 2 || from == 3) && matches!(message, Message::Headers { .. });
					if !narrow {
						return Some(0);
					}
					let at = free[from - 2].max(now) + 10;
					free[from - 2] = at;
					Some(at - now)
				}))
			}),
			("two lose 1 in 3", || {
				let mut count = 0u64;
				Some(Box::new(move |from, _, message: &Message, _| {
					count += 1;
					let lossy =
						(from == 2 || from == 3) && matches!(message, Message::Headers { .. });
					(!(lossy && count.is_multiple_of(3))).then_some(0)
				}))
			}),
			("two give the first of each", || {
				let mut last = [0u32; 2];
				Some(Box::new(move |from, _, message: &Message, _| {
					let Message::Headers { headers, .. } = message else {
						return Some(0);
					};
					if from != 2 && from != 3 {
						return Some(0);
					}
					// (The first message of an answer is the one whose
					// headers do not go on from the last that it sent.)
					let first = headers.first().map_or(0, |header| header.height);
					let goes_on = first == last[from - 2] + 1;
					last[from - 2] = headers.last().map_or(0, |header| header.height);
					(!goes_on).then_some(0)
				}))
			}),
		];
		for lag in [10u64, 50, 150, 300] {
			let mut good = None;
			for (name, meddle) in &cases {
				let mut net = chain_held_by(9, HEADERS);
				net.lag = vec![lag; 9];
				net.meddle = meddle();
				told(&mut net);
				// (When each quarter of them was known: the first has
				// what it takes to find which peers are not to be asked,
				// and the last is how fast they come after.)
				let began = net.now;
				let quarter = |at: u32| net.nodes[0].chain.at(HEADERS * at / 4).unwrap();
				let marks = [quarter(1), quarter(2), quarter(3), quarter(4)];
				let came = std::cell::RefCell::new([None::<u64>; 4]);
				let known = |net: &Net| {
					let mut came = came.borrow_mut();
					for (at, mark) in marks.iter().enumerate() {
						if came[at].is_none() && net.nodes[1].chain.header(mark).is_some() {
							came[at] = Some(net.now - began);
						}
					}
					came[3].is_some()
				};
				let took = net.run(600_000, known);
				let came = came.into_inner();
				let last = came[3].zip(came[2]).map(|(all, most)| all - most);
				let rate = last.map(|last| u64::from(HEADERS / 4) * 1000 / last.max(1));
				println!(
					"round trip {:>4} ms, {:28}: {:>7?} ms, quarters at {:?}, at the last {:?} a second",
					4 * lag,
					name,
					took,
					came.map(|came| came.unwrap_or(0)),
					rate
				);
				let took = took.unwrap_or_else(|| panic!("{} at {} ms: never", name, lag));
				let good = *good.get_or_insert(took);
				assert!(took <= 3 * good, "{} at {} ms: {} ms", name, lag, took);
			}
		}
	}

	#[test]
	#[ignore]
	fn sync_pulls_state_of_eight() {
		// The state of ninety-six pieces, and the blocks after it, of
		// eight peers, by ways of several round trips: with all of them
		// good, and with two of them silent, slow, narrow, or losing
		// much of what they send. How long it takes: with two that are
		// not good, no more than three times as long as with none.
		// (Printed, with --nocapture.)
		let outputs = 96 * 1024 - 8;
		type Meddle = Box<dyn FnMut(usize, usize, &Message, u64) -> Option<u64>>;
		type Case = (&'static str, fn() -> Option<Meddle>);
		// (What the two send of what they are asked for by its parts:
		// the pieces of the state, and the blocks.)
		fn theirs(from: usize, message: &Message) -> bool {
			(from == 2 || from == 3) && matches!(message, Message::Part { .. })
		}
		let cases: [Case; 5] = [
			("all good", || None),
			("two silent", || {
				Some(Box::new(|from, _, message: &Message, _| {
					(!theirs(from, message)).then_some(0)
				}))
			}),
			("two slow (2 s more)", || {
				Some(Box::new(|from, _, message: &Message, _| {
					Some(if theirs(from, message) { 2_000 } else { 0 })
				}))
			}),
			("two send 200 parts a second", || {
				let mut free = [0u64; 2];
				Some(Box::new(move |from, _, message: &Message, now| {
					if !theirs(from, message) {
						return Some(0);
					}
					let at = free[from - 2].max(now) + 5;
					free[from - 2] = at;
					Some(at - now)
				}))
			}),
			("two lose 1 in 3", || {
				let mut count = 0u64;
				Some(Box::new(move |from, _, message: &Message, _| {
					count += 1;
					(!(theirs(from, message) && count.is_multiple_of(3))).then_some(0)
				}))
			}),
		];
		for lag in [10u64, 50, 150] {
			let mut good = None;
			for (name, meddle) in &cases {
				let mut net = held_by(9, outputs, 5);
				net.lag = vec![lag; 9];
				net.meddle = meddle();
				told(&mut net);
				let took = net.run(600_000, caught);
				println!("round trip {:>4} ms, {:28}: {:>7?} ms", 4 * lag, name, took);
				let took = took.unwrap_or_else(|| panic!("{} at {} ms: never", name, lag));
				let good = *good.get_or_insert(took);
				assert!(
					took <= 3 * good + 3_000,
					"{} at {} ms: {} ms",
					name,
					lag,
					took
				);
				assert!(net.struck.is_empty(), "{}: {:?}", name, net.struck);
			}
		}
	}

	/// The first node of `net`, as [`held_by`] makes it, makes one more
	/// block of the reward, with its proof.
	fn grow_held(net: &mut Net, memo: u8) {
		let node = &mut net.nodes[0];
		let block = mined(&node.chain, vec![reward(memo)]);
		let before = *node.chain.header(&block.header.before).unwrap();
		let (outputs, names) = (node.chain.outputs(), node.chain.names());
		let proof = Stamped::new(true).make(outputs, names, &before, &block.body, None);
		let id = node.chain.take_header(&block.header, NOW / 1000).unwrap();
		let taken = node.chain.take_block(&id, block.body, proof.unwrap());
		assert_eq!(taken, Ok(true));
		let changes: Vec<Keep> = node.chain.changes().into_iter().map(Keep::State).collect();
		node.keep(&changes);
	}

	/// How many times the second node of `net` was told to keep the
	/// piece `piece` of a state that was coming.
	fn kept_piece(net: &Net, piece: u32) -> usize {
		let of = |keep: &&Keep| matches!(keep, Keep::Piece(at, _) if *at == piece);
		net.nodes[1].kept.iter().filter(of).count()
	}

	#[test]
	fn sync_pulls_resumes() {
		// A node that is taking the state of its one peer, which goes
		// away part way: it keeps what came, and waits. Meanwhile the
		// chain goes on, so far that the node goes on to a newer block
		// when the peer is back: and of the state as of that block, the
		// pieces that are the same are not asked for again.
		let mut net = held_by(2, 1_100, 5);
		net.lag = vec![20; 2];
		// At first only the first piece comes.
		let open = Rc::new(Cell::new(false));
		let opened = Rc::clone(&open);
		net.meddle = Some(Box::new(move |_, _, message: &Message, _| match message {
			Message::GetState { piece, .. } if *piece != 0 && *piece != ROOTS && !opened.get() => {
				None
			}
			_ => Some(0),
		}));
		told(&mut net);
		assert!(net.run(10_000, |net| kept_piece(net, 0) == 1).is_some());
		let first = bases(&net.nodes[1]);
		assert!(first.is_empty());
		// It tells of the state that it waits for, and not of blocks.
		let (now, ours) = (net.now, &mut net.nodes[1]);
		let progress = ours.sync.progress(&ours.chain, now).unwrap();
		assert!(progress.state.is_some() && progress.blocks.is_none());
		// Away for ten minutes, while the chain goes on.
		net.away[0] = true;
		assert_eq!(net.run(600_000, |_| false), None);
		let ours = &net.nodes[1];
		assert!(ours.sync.quick_to.is_some() && ours.chain.height() == 0);
		for memo in 10..15 {
			grow_held(&mut net, memo);
		}
		// Back.
		net.away[0] = false;
		open.set(true);
		net.announce(0);
		assert!(net.run(60_000, caught).is_some());
		let (ours, theirs) = (&net.nodes[1], &net.nodes[0]);
		let height = theirs.chain.height();
		assert_eq!(bases(ours), [theirs.chain.at(height - 2).unwrap()]);
		assert_eq!(ours.chain.outputs().root(), theirs.chain.outputs().root());
		assert_eq!(kept_piece(&net, 0), 1);
		assert!(!net.nodes[1].kept.contains(&Keep::Unstage));
		assert_eq!(net.nodes[1].sync.quick_tries, 0);
	}

	#[test]
	fn sync_pulls_all_bad() {
		// Every peer that has the state gives pieces that are not their
		// roots': each is struck, and the node waits for one that gives
		// them, applying no block meanwhile. When one comes, it takes the
		// state of it.
		let mut net = held_by(5, 1_100, 5);
		let height = net.nodes[0].chain.height();
		let target = net.nodes[0].chain.at(height - 2).unwrap();
		let bytes = piece_bytes(0, &[]);
		for at in [0, 2, 3] {
			for piece in 0..2 {
				let served = (piece_id(&target, piece), check_of(&bytes), bytes.clone());
				net.nodes[at].served.push_back(served);
			}
		}
		net.lag = vec![20; 5];
		net.away[4] = true;
		told(&mut net);
		assert_eq!(net.run(30_000, caught), None);
		let ours = &net.nodes[1];
		assert!(ours.sync.quick_to.is_some() && ours.chain.height() == 0);
		for at in [0, 2, 3] {
			assert!(net.struck.contains(&(1, addr(at))), "{:?}", net.struck);
		}
		net.away[4] = false;
		net.announce(4);
		assert!(net.run(60_000, caught).is_some());
		assert_eq!(bases(&net.nodes[1]), [target]);
	}

	/// The node `at` of `net` makes `count` blocks, each a second after
	/// the last, the first that long after `from`, and takes them:
	/// their headers. With `from` the beginning they are far ahead of a
	/// block each ten minutes, and so each of more work than the last;
	/// with it now, they are as late as blocks may be, and of little.
	fn grow_at(net: &mut Net, at: usize, count: u32, from: u64) -> Vec<Header> {
		let mut headers = Vec::new();
		for _ in 0..count {
			let node = &mut net.nodes[at];
			let height = node.chain.height() + 1;
			let paid = vec![reward((height % 251) as u8)];
			let time = from + u64::from(height);
			let mut block = node.chain.build(paid, time, [0; 32]).unwrap();
			assert!(node.chain.mine(&mut block.header, 0, 1_000_000));
			let id = node.chain.take_header(&block.header, NOW / 1000).unwrap();
			assert_eq!(node.chain.take_body(&id, block.body), Ok(true));
			let changes: Vec<Keep> = node.chain.changes().into_iter().map(Keep::State).collect();
			node.keep(&changes);
			headers.push(block.header);
		}
		headers
	}

	#[test]
	fn sync_weighs() {
		// A peer tells of a long chain of headers that cost little: as
		// one that leaves the chain at its first block, with times as
		// late as may be, does. None of it is kept, and no work is done
		// for it: it is weighed, by what its headers claim, and is the
		// lesser. The node goes on as it was.
		let mut net = Net::new(3);
		net.away[2] = true;
		let ours = grow_at(&mut net, 0, 700, BEGAN);
		assert_eq!(grow_at(&mut net, 1, 700, BEGAN), ours);
		// (Longer than the nodes' own, which is what has them ask for
		// it: and of less work.)
		let light = grow_at(&mut net, 2, 720, NOW / 1000);
		let best = net.nodes[1].chain.best();
		net.away[2] = false;
		net.announce(2);
		for _ in 0..40 {
			net.deliver();
			net.tick();
		}
		for at in [0, 1] {
			let node = &net.nodes[at];
			assert_eq!((node.chain.best(), node.chain.height()), (best, 700));
			assert!(
				light
					.iter()
					.all(|header| node.chain.header(&header.id()).is_none())
			);
			let kept = |keep: &Keep| matches!(keep, Keep::Header(header) if light.contains(header));
			assert!(!node.kept.iter().any(kept));
			// All of it was gone through, the one time.
			let weigh = &node.sync.weighs[&addr(2)];
			assert_eq!(
				(weigh.stage, weigh.count, weigh.total),
				(super::Stage::Claimed, 720, 0)
			);
			assert_eq!((weigh.at.height(), weigh.ids.len()), (720, 11));
			assert_eq!(node.chain.heaviest(&std::collections::HashSet::new()), None);
		}
		assert!(net.struck.is_empty(), "{:?}", net.struck);
		// And it is not asked for again, though the peer tells of it
		// again: not for a while.
		let asked = net.asked.len();
		net.announce(2);
		for _ in 0..5 {
			net.deliver();
			net.tick();
		}
		let more = |(from, to, message): &(usize, usize, Message)| {
			*from != 2 && *to == 2 && matches!(message, Message::GetHeaders { .. })
		};
		assert_eq!(
			net.asked[asked..]
				.iter()
				.filter(|asked| more(asked))
				.count(),
			0
		);
		// The chain goes on, and the nodes with it.
		let next = grow_at(&mut net, 0, 1, BEGAN);
		net.announce(0);
		for _ in 0..5 {
			net.deliver();
			net.tick();
		}
		assert_eq!(net.nodes[1].chain.best(), next[0].id());
	}

	#[test]
	fn sync_weighs_heavier() {
		// A chain whose headers are light, and which is of more work
		// than the node's own for all that, being longer: it is weighed,
		// then gone through again with the work of each header done,
		// and then kept. And the node goes over to it.
		let mut net = Net::new(3);
		net.away[2] = true;
		let ours = grow_at(&mut net, 0, 700, BEGAN);
		assert_eq!(grow_at(&mut net, 1, 700, BEGAN), ours);
		let other = grow_at(&mut net, 2, 800, NOW / 1000);
		let last = other[799].id();
		net.away[2] = false;
		net.announce(2);
		let known = |net: &Net| net.nodes[1].chain.header(&last).is_some();
		assert!((0..200).any(|_| {
			net.deliver();
			net.tick();
			known(&net)
		}));
		let node = &net.nodes[1];
		assert!(!node.sync.weighs.contains_key(&addr(2)));
		assert!(
			other
				.iter()
				.all(|header| node.chain.header(&header.id()).is_some())
		);
		let kept = |keep: &Keep| matches!(keep, Keep::Header(header) if other.contains(header));
		assert_eq!(node.kept.iter().filter(|keep| kept(keep)).count(), 800);
		assert!(net.struck.is_empty(), "{:?}", net.struck);
		// (Its headers were asked for three times over, and no more.)
		let asked = |(from, to, message): &(usize, usize, Message)| match message {
			Message::GetHeaders { count, .. } if *from == 1 && *to == 2 => u32::from(*count),
			_ => 0,
		};
		let asked: u32 = net.asked.iter().map(asked).sum();
		assert!((2400..5000).contains(&asked), "{}", asked);
		assert!(net.settle(600));
		assert_eq!(net.nodes[1].chain.best(), last);
	}

	#[test]
	fn sync_weighs_unworked() {
		// A chain that claims more work than the node's own, of headers
		// whose work was not done: which costs whoever makes it two
		// hashes a try. It is weighed, and is the greater by what it
		// claims: and is then found out by the first run of it, none of
		// it kept, and whoever sent it is one that sent no header.
		let mut net = Net::new(2);
		grow_at(&mut net, 1, 700, BEGAN);
		let (network, late) = (network(), NOW / 1000);
		let first = network.beginning();
		let mut before = (first.id(), 0, first.time);
		let mut made = Vec::new();
		let node = &mut net.nodes[1];
		let (peer, now) = (addr(0), NOW);
		let mut outcome = Outcome::default();
		while !node.sync.weighs.get(&peer).is_some_and(|weigh| weigh.again) {
			let target = network.schedule.after(BEGAN, before.1, before.2);
			let mut header = Header {
				before: before.0,
				height: before.1 + 1,
				time: late + u64::from(before.1) + 1,
				body: [0; 32],
				state: [0; 32],
				statement: [0; 32],
				aux: [0; 32],
				mix: [7; 32],
				nonce: [0; 32],
			};
			let claims = |header: &Header| {
				let claimed = crate::work::claimed(&header.work(), &header.nonce, &header.mix);
				target.met(&claimed)
			};
			while !claims(&header) {
				let tried = u64::from_le_bytes(header.nonce[..8].try_into().unwrap());
				header.nonce[..8].copy_from_slice(&(tried + 1).to_le_bytes());
			}
			let taken = node
				.sync
				.take(&mut node.chain, &header, (peer, true), now, &mut outcome);
			assert_eq!(taken, Ok(header.id()));
			before = (header.id(), header.height, header.time);
			made.push(header);
			assert!(made.len() < 2000);
		}
		let weigh = &node.sync.weighs[&peer];
		assert_eq!((weigh.stage, weigh.count), (super::Stage::Worked, 0));
		assert_eq!(weigh.total as usize, made.len());
		assert!(outcome.keep.is_empty() && node.chain.header(&made[0].id()).is_none());
		// It is asked for again, to have its work done: and the first
		// run of it is not what it claimed.
		node.sync.weigh_again(peer, &[], now, &mut outcome);
		let mut take = |header: &Header| {
			node.sync
				.take(&mut node.chain, header, (peer, true), now, &mut outcome)
		};
		for header in &made[..super::WEIGHED_RUN as usize - 1] {
			assert_eq!(take(header), Ok(header.id()));
		}
		let found = take(&made[super::WEIGHED_RUN as usize - 1]);
		assert_eq!(found, Err(super::Invalid::Work));
		assert!(super::condemns_header(&super::Invalid::Work));
		assert!(!node.sync.weighs.contains_key(&peer));
		assert!(outcome.keep.is_empty());
		assert!(
			made.iter()
				.all(|header| node.chain.header(&header.id()).is_none())
		);
	}

	#[test]
	fn sync_headers_on() {
		// A node that has headers and not their blocks, as one that was
		// stopped while it took them, is asked no header again when it
		// hears of the chain: it asks for those after the best that it
		// has. And if the chain that it hears of is another, it finds
		// where they part by going back from there.
		let mut net = Net::new(3);
		for memo in 1..=20 {
			net.grow(0, vec![reward(memo)]);
		}
		let at = |net: &Net, node: usize, height: u32| {
			let chain = &net.nodes[node].chain;
			*chain.header(&chain.at(height).unwrap()).unwrap()
		};
		for height in 1..=12 {
			let header = at(&net, 0, height);
			net.nodes[1].chain.take_header(&header, NOW / 1000).unwrap();
		}
		net.away[2] = true;
		net.meddle = Some(Box::new(|_, _, message, _| {
			(!matches!(message, Message::Part { .. })).then_some(0)
		}));
		net.announce(0);
		net.deliver();
		let asked = |net: &Net| -> Vec<u32> {
			let from = |(from, _, message): &(usize, usize, Message)| match message {
				Message::GetHeaders { from: first, .. } if *from == 1 => Some(*first),
				_ => None,
			};
			net.asked.iter().filter_map(from).collect()
		};
		assert_eq!(asked(&net).iter().min(), Some(&13));
		let best = net.nodes[0].chain.best();
		assert!(net.nodes[1].chain.header(&best).is_some());
		// Of another chain than the one that it has the headers of:
		// which it is asked from further and further back, until what
		// comes goes on from a header that it has.
		for memo in 101..=130 {
			net.grow(2, vec![reward(memo)]);
		}
		let (other, sent) = (net.nodes[2].chain.best(), asked(&net).len());
		(net.away[0], net.away[2]) = (true, false);
		net.announce(2);
		for _ in 0..10 {
			net.deliver();
			net.tick();
		}
		assert!(net.nodes[1].chain.header(&other).is_some());
		let again = asked(&net)[sent..].to_vec();
		assert_eq!((again.first(), again.iter().min()), (Some(&21), Some(&1)));
	}

	#[test]
	fn sync_progress_waits() {
		// A node that is to begin from a block of a chain whose headers
		// are coming tells of the headers, and not of blocks: it asks
		// for none of that chain meanwhile.
		let (mut net, _, _) = proven_among(2, 9, true);
		// (The first of them come, and no more: nor any block.)
		net.meddle = Some(Box::new(|_, _, message, _| match message {
			Message::Part { .. } => None,
			Message::Headers { from, .. } if *from > 4 => None,
			_ => Some(0),
		}));
		net.announce(0);
		net.deliver();
		let node = &mut net.nodes[1];
		assert!(node.sync.waited.is_some() && node.sync.quick_to.is_none());
		let behind = node.sync.behind(&node.chain, net.now);
		assert!(matches!(behind, super::Behind::Blocks { height: 4, .. }));
		let told = node
			.sync
			.progress(&node.chain, net.now)
			.expect("told at once");
		assert_eq!((told.headers, told.blocks), (Some((4, 9)), None));
	}
}
