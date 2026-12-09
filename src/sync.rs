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
//! is a new one, and now and then besides. A peer that does not know
//! the header before it asks for the headers of that chain from its
//! own height on, sixty-four at a time. If the first that comes does
//! not go on from a header that it knows, the two chains parted
//! earlier, and it asks again from further back: by four, then
//! sixteen more, then sixty-four, until one does.
//!
//! Headers that come in another order than they were sent, or not at
//! all, are not waited for long: what has not come is asked for again
//! from where the node has got to.
//!
//! # Blocks
//!
//! What is wanted follows from the headers that are known, and from
//! nothing else: the blocks on the way to the header of the most work,
//! whose transactions are not had ([`Chain::wanted`]). A few are asked
//! for at a time, each of one peer, in parts: the first parts that
//! come say how many bytes there are and what their hash begins
//! with, and the rest are asked for some at a time. When all have
//! come, and are the bytes of that hash, they are given to the chain,
//! which holds them to the rules.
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
//! for the pieces, several at once. Each is held to its own root when
//! it comes, by itself: one that is not what its root says is asked
//! for again, of another peer, and nothing else is lost by it.
//!
//! What comes is kept as it comes, a piece at a time, and is not in
//! mind ([`Keep::Piece`]): whoever keeps it tells this of how much it
//! has kept ([`Sync::staged`]). When all of it is kept and the block
//! is had, the chain begins from there, over what was kept.
//!
//! A node gives the roots and the pieces of the outputs after any
//! block of its chain that it can still go back to: those as they
//! are, with the blocks after that one taken back. Each is made when
//! it is asked for, of the part of the outputs that it is of and no
//! more.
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
use crate::body;
use crate::chain::{Chain, Change, Invalid, Piece};
use crate::consensus;
use crate::hash::{Digest, Domain, hash_in};
use crate::header::Header;
use crate::message::{
	CHECK_LEN, Check, Cookie, MAX_ASKED_HEADERS, MAX_ASKED_PARTS, MAX_HAVE, MAX_HEADERS, MAX_RUNS,
	MOST_LENGTH, Message, ROOTS, Run, part_len, parts,
};
use crate::name;
use crate::names::{self, Names};
use crate::outputs::{self, Outputs, Record, Under};
use crate::payment::Transaction;
use crate::pool::Pool;
use crate::request::Whole;
use crate::sealed;
use crate::tree;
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
/// How many blocks are asked for at once.
pub const FETCHES: usize = 4;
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
/// How many transactions are asked for at once, how many wait to be,
/// and of how many it is remembered that they were.
pub const LOOSE_FETCHES: usize = 8;
const WAITING_MOST: usize = 1024;
const SEEN_MOST: usize = 4096;
/// The most bytes that a transaction is, as it is asked for, unless
/// the node is told otherwise ([`Sync::loose_most`]).
pub const LOOSE_MOST: u32 = 1 << 18;

/// How long headers that were asked for are waited for at the least,
/// before they are asked for again: the work of each is done before it
/// is taken, which may take a while of a full message of them.
pub const HEADERS_LEAST: u64 = 500;

/// How long headers are waited for, after some that were not known
/// came of the same peer, before blocks are asked for without them: in
/// milliseconds.
pub const COMING: u64 = 3 * ASK_AGAIN;
/// How many times beginning from a proof may come to nothing, before
/// a node leaves it for a while ([`SPURN_FOR`]).
pub const QUICK_TRIES: u32 = 8;
/// How many pieces of the outputs are kept as they were made, to be
/// given part by part: and of how many blocks the outputs after each
/// are kept in view, to make pieces of.
pub const STATES_SERVED: usize = 32;
pub const VIEWS: usize = 2;
/// How many levels of the outputs' tree a piece of the outputs is:
/// so that it is the outputs of 1,024 positions.
pub const PIECE: usize = 10;
/// How many pieces are asked for at once.
pub const PIECES: usize = 8;
/// The most bytes that a piece is: how many outputs it has, and for
/// each, where it is in the piece, and the output.
pub const PIECE_MOST: u32 = 2 + (1 << PIECE) * (2 + Record::BYTES as u32);
/// How many times a piece may fail to come, or be other than its
/// root says, before the whole of it is left.
pub const PIECE_TRIES: u32 = 16;
/// How many names a piece of the names has at the most: and the most
/// bytes that such a piece is, which says how many names it has, and
/// each of them. Fewer than a piece of the outputs has outputs, as
/// each name has some hundred and twenty hashes of its own in the
/// tree, which are kept with it.
pub const NAMES_A_PIECE: usize = 1 << 8;
pub const NAMED_MOST: u32 = 2 + (NAMES_A_PIECE * name::Record::BYTES) as u32;
/// What the number of a piece has set, if the piece is of the names:
/// the rest of the number is then which of the parts of the names'
/// tree, as the roots give them, the piece is the names of.
pub const NAMED: u32 = 1 << 31;
/// Of how many blocks the parts that the names after each are given
/// by are kept, once made.
pub const CUTS: usize = 2;

/// What the piece `piece` of the outputs after the block of the
/// header `block` is known by, as it comes in parts.
pub fn piece_id(block: &Digest, piece: u32) -> Digest {
	hash_in(Domain::StateOf, &[block, &piece.to_le_bytes()])
}

/// Hashes of the outputs' tree, each with its level and its place.
type Nodes = Vec<((u8, u64), Digest)>;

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
	if names.len() % PART != 0 || names.len() / PART >= NAMED as usize {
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

/// The hashes of a part of the outputs' tree, a level at a time: from
/// those at the level `from`, each with its place among the parts of
/// that level, up to the one at the level `to`. Each that is not of an
/// empty part is given, with its level and its place: but those at
/// the level `from`, which whoever gave them has. And the one at the
/// top, whatever it is.
fn climbed(from: usize, to: usize, lowest: BTreeMap<u64, Digest>) -> (Digest, Nodes) {
	let empty = empties();
	let (mut level, mut nodes) = (lowest, Vec::new());
	for height in from..to {
		let mut above = BTreeMap::new();
		let places: Vec<u64> = level.keys().map(|place| place >> 1).collect();
		for place in places {
			let child = |which: u64| level.get(&(2 * place + which)).unwrap_or(&empty[height]);
			let hash = tree::node(Domain::Outputs, child(0), child(1));
			if hash != empty[height + 1] && above.insert(place, hash).is_none() {
				nodes.push(((height as u8 + 1, place), hash));
			}
		}
		level = above;
	}
	let top = level.values().next().copied().unwrap_or(empty[to]);
	(top, nodes)
}

/// The root of the piece `piece` whose outputs are `records`, with
/// their positions: and each hash of its part of the tree that is not
/// of an empty part, from the leaves to under the root, with its level
/// and its place.
pub fn piece_nodes(piece: u32, records: &[(u64, Record)]) -> (Digest, Nodes) {
	let leaves: BTreeMap<u64, Digest> = records
		.iter()
		.map(|(position, record)| (*position, record.leaf()))
		.collect();
	let mut nodes: Nodes = leaves
		.iter()
		.map(|(place, hash)| ((0, *place), *hash))
		.collect();
	let (root, above) = climbed(0, PIECE, leaves);
	// The root itself is with the roots, and not with the piece.
	let within = above
		.into_iter()
		.filter(|((level, place), _)| (usize::from(*level), *place) != (PIECE, u64::from(piece)));
	nodes.extend(within);
	(root, nodes)
}

/// The root of the whole tree, when `roots` are the roots of its
/// pieces from the first: and each hash from those roots up that is
/// not of an empty part, with its level and its place.
pub fn top_nodes(roots: &[Digest]) -> (Digest, Nodes) {
	let full = |(place, root): (usize, &Digest)| {
		(*root != empties()[PIECE]).then_some((place as u64, *root))
	};
	let lowest: BTreeMap<u64, Digest> = roots.iter().enumerate().filter_map(full).collect();
	let mut nodes: Nodes = lowest
		.iter()
		.map(|(place, hash)| ((PIECE as u8, *place), *hash))
		.collect();
	let (root, above) = climbed(PIECE, outputs::HEIGHT, lowest);
	nodes.extend(above);
	(root, nodes)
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

/// The hashes of a part of the names' tree, a level at a time: from
/// `lowest`, which are parts at whatever levels, none of them under
/// another, up to the part at the level `to` that they are all under.
/// The hash of that part, and each that was made on the way, with its
/// level and its place.
fn risen(lowest: &[(Part, Digest)], to: usize) -> (Digest, Parts) {
	let empty = nothing();
	let mut levels: BTreeMap<usize, BTreeMap<u128, Digest>> = BTreeMap::new();
	for ((level, place), hash) in lowest {
		let level = levels.entry(usize::from(*level)).or_default();
		level.insert(*place, *hash);
	}
	let mut made = Vec::new();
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
			let hash = tree::node(Domain::Names, child(0), child(1));
			above.insert(place, hash);
			made.push(((height as u8 + 1, place), hash));
		}
	}
	let top = levels.get(&to).and_then(|level| level.values().next());
	(top.copied().unwrap_or(empty[to]), made)
}

/// The root of the part `part` of the names' tree, when `records` are
/// the names under it, with their places: and each hash of that part
/// of the tree that is not of an empty part, from the leaves to under
/// its root, with its level and its place.
pub fn named_nodes(part: Part, records: &[(u128, name::Record)]) -> (Digest, Parts) {
	let leaf = |(place, record): &(u128, name::Record)| ((0, *place), record.hash());
	let leaves: Parts = records.iter().map(leaf).collect();
	let (root, above) = risen(&leaves, usize::from(part.0));
	// The root itself is with the roots, and not with the piece: as
	// the one leaf of a part that is a leaf is.
	let mut nodes = match part.0 {
		0 => Vec::new(),
		_ => leaves,
	};
	nodes.extend(above.into_iter().filter(|(at, _)| at.0 != part.0));
	(root, nodes)
}

/// The root of the whole tree of names, when `parts` are the parts
/// that the names are given by: and each hash from those parts up,
/// with its level and its place.
pub fn named_top(parts: &[(Part, Digest)]) -> (Digest, Parts) {
	let (root, above) = risen(parts, name::HEIGHT);
	let mut nodes = parts.to_vec();
	nodes.extend(above);
	(root, nodes)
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
	/// A piece of the outputs that a node is to begin from, as it
	/// came: to be kept with those that came before it, apart from
	/// the state that the node has, until the chain begins from them.
	Piece(Piece),
	/// What was kept of outputs that were coming is to be kept no
	/// longer: others are to come.
	Unstage,
	/// The leaves that the miner's bytes of a header are the root of,
	/// which were taken ([`crate::auxiliary`]): kept with its block.
	Leaves(Digest, Leaves),
	/// The node's own leaves, which were set: those of each block that
	/// its miner makes.
	OwnLeaves(Leaves),
	/// A consensus file, which came or was given, by its hash
	/// ([`crate::consensus`]); and one that is to be kept no longer.
	File(Digest, Vec<u8>),
	Unfile(Digest),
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
	/// The transactions that were taken into the pool, by their ids.
	pub pooled: Vec<Digest>,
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
}

/// Whether a header refused for `invalid` is no header that an honest
/// peer sends: not one that goes on from none that is known, or is from
/// later than now, which may be so of an honest one.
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
			Self::Announce => sealed::ANNOUNCE_LEN,
			Self::Sealed => sealed::MAX_SEALED,
			Self::Step => crate::way::MAX_STEP,
		};
		most as u32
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

/// The headers that are being asked of a peer.
struct Seek {
	/// The height of the next that is waited for, and the height that
	/// was asked up to.
	next: u32,
	until: u32,
	/// How far back the next asking is from, if the headers that come
	/// do not go on from one that is known.
	back: u32,
	asked: u64,
	tries: u32,
	/// When headers that were not known last came of it, if any have.
	came: Option<u64>,
	/// The headers that were asked for and came before their turn,
	/// by the height of the first of each message: they are taken
	/// when their turn comes. The messages of one answer come one
	/// behind another, and a thread takes each: so the second may
	/// well be taken before the first, whose headers' work is still
	/// being done.
	early: BTreeMap<u32, Vec<Header>>,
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
		(self.asked, self.heard) = (now, now);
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
			(0, false) => idle >= link.silent(),
			(_, true) => quiet >= SETTLE,
			(_, false) => quiet >= link.quiet(),
		}
	}

	/// How many parts the asking that is out was for.
	fn asked_for(&self) -> usize {
		self.came + self.awaited.len()
	}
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
/// do not come makes none: so it waits so long for the blocks of any one
/// chain ahead (by its last header), and then mines on until a chain
/// ahead with another last header is known of. Waiting wrongly costs the
/// network a miner; mining wrongly costs the miner its own work.
pub struct HoldOff {
	/// How long the blocks of a chain ahead are waited for, in
	/// milliseconds.
	limit: u64,
	/// The chain ahead being waited for, by its last header, and since
	/// when.
	waiting: Option<(Digest, u64)>,
	/// The chain ahead that was waited for long enough.
	given_up: Option<Digest>,
}

impl HoldOff {
	/// For a chain whose blocks are `spacing` seconds apart: three blocks'
	/// time is waited, ten seconds at the least.
	pub fn new(spacing: u64) -> Self {
		Self {
			limit: spacing.saturating_mul(3).max(10).saturating_mul(1000),
			waiting: None,
			given_up: None,
		}
	}

	/// How long it waits, in milliseconds.
	pub fn limit(&self) -> u64 {
		self.limit
	}

	/// What to do at the time `now`, where the chain ahead that is known
	/// of ends in the header `ahead`: none, if there is none.
	pub fn ask(&mut self, ahead: Option<Digest>, now: u64) -> Now {
		let Some(ahead) = ahead else {
			(self.waiting, self.given_up) = (None, None);
			return Now::Mine;
		};
		if self.given_up == Some(ahead) {
			return Now::MineAnyway { first: false };
		}
		match self.waiting {
			Some((chain, since)) if chain == ahead => {
				if now.saturating_sub(since) < self.limit {
					return Now::Wait { first: false };
				}
				(self.waiting, self.given_up) = (None, Some(ahead));
				Now::MineAnyway { first: true }
			}
			_ => {
				self.waiting = Some((ahead, now));
				Now::Wait { first: true }
			}
		}
	}
}

/// What a node does about the chain's messages.
#[derive(Default)]
pub struct Sync {
	/// How many blocks are asked for at once, and how long one that does
	/// not hold or never comes is passed over, in milliseconds, if the
	/// node is told: else [`FETCHES`] and [`SPURN_FOR`].
	pub fetches_at_once: Option<usize>,
	pub pass_over: Option<u64>,
	seeks: HashMap<SocketAddr, Seek>,
	fetches: HashMap<Digest, Fetch>,
	/// The blocks whose transactions were taken, each with the peer that
	/// sent them, until the chain has gone by them: who sent a block that
	/// is found not to hold, though it waited first for the blocks before
	/// it, or for its proof to be checked ([`Sync::forget`]).
	bodied: HashMap<Digest, SocketAddr>,
	/// What is known of the way to each peer that parts were asked
	/// of: and the tag of the last thing that was asked for.
	links: HashMap<SocketAddr, Link>,
	tags: u64,
	/// When each peer was last told of the last header.
	told: HashMap<SocketAddr, u64>,
	/// Who told of each header whose block is not yet had.
	source: HashMap<Digest, SocketAddr>,
	/// How many times each block was sent and did not hold, and of how
	/// many peers it was asked that did not send it.
	failed: HashMap<Digest, u32>,
	unanswered: HashMap<Digest, u32>,
	/// The blocks that are spurned, each with the time until which it
	/// is.
	spurned: HashMap<Digest, u64>,
	/// The bytes of the block that was last asked for, with their
	/// hash: so that they are not made again for each run of parts.
	served: Option<(Digest, Check, Vec<u8>)>,
	/// The transactions that are being asked for, and those that wait
	/// to be, each with the peer that told of it.
	loose: HashMap<Digest, Fetch>,
	/// The things that are being asked for by their hashes, and of
	/// what kind each is: and which peer is asked next, for one that
	/// any may give.
	objects: HashMap<Digest, Fetch>,
	kinds: HashMap<Digest, Object>,
	object_turn: usize,
	waiting: VecDeque<(Digest, SocketAddr)>,
	/// The transactions that were asked for or told of by this node,
	/// which are not asked for again: and the order that they came
	/// in, so that the oldest make room.
	seen: HashSet<Digest>,
	seen_in: VecDeque<Digest>,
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
	/// Until when the node begins from no proof, that having come to
	/// nothing too many times.
	quick_off: u64,
	/// The roots and the pieces of the outputs that are being asked
	/// for, by what each is known by as it comes: and which piece each
	/// is, the roots being [`ROOTS`]. And the pieces among them.
	states: HashMap<Digest, Fetch>,
	pieces: HashMap<Digest, u32>,
	asking: BTreeSet<u32>,
	/// What whoever keeps the pieces has kept of them, to be read as
	/// outputs are: and how many pieces it has kept in all, of as many
	/// as this has given it to keep.
	staged: Option<(Coming, u64)>,
	emitted: u64,
	/// Whether what was kept of them is to be kept no longer.
	unstage: bool,
	/// The roots and the pieces of the outputs after some blocks of
	/// this node's chain, as they were asked for of late: each by
	/// what it is known by, with its hash. And the outputs after those
	/// blocks, in view.
	state_served: VecDeque<(Digest, Check, Vec<u8>)>,
	views: VecDeque<(Digest, (Outputs, Names))>,
	/// The parts of the names' tree that the names after some of
	/// those blocks are given by: which are made from all the names,
	/// and so are kept though the chain goes on.
	cuts: VecDeque<(Digest, Arc<Vec<Part>>)>,
	/// The chain's last block when those were made: outputs are in
	/// view for as long as it is that, and are made again after.
	viewed: Digest,
}

/// What a state that is coming is read from, as it is kept: its
/// outputs, and its names.
pub type Coming = (Arc<dyn Under>, Arc<dyn names::Under>);

/// A block that a node is to begin from, the peer that told of it,
/// and how far the outputs and the names after it have come.
struct Quick {
	target: Digest,
	peer: SocketAddr,
	/// The next position, the roots of the pieces of the outputs, and
	/// the parts of the names' tree, when they have come and are what
	/// the block's header states.
	state: Option<(u64, Vec<Digest>, Parts)>,
	/// Which pieces have come, and how many have not: and the first
	/// that has not. The pieces of the outputs, and after them those
	/// of the names.
	done: Vec<bool>,
	left: usize,
	first: usize,
	/// How many times a piece did not come, or was not its root's.
	failed: u32,
}

/// Whether the piece `piece` is one that the parts of the names are
/// wanted for ([`cuts_of`]): the roots, or a piece of the names.
pub(crate) fn names_wanted(piece: u32) -> bool {
	piece == ROOTS || piece & NAMED != 0
}

/// The piece `piece` of `outputs`, as it is sent: if there is one.
pub(crate) fn outputs_piece(outputs: &Outputs, piece: u32) -> Option<Vec<u8>> {
	let pieces = outputs.next().div_ceil(1 << PIECE);
	let first = u64::from(piece) << PIECE;
	let records = outputs.range(first, first + (1 << PIECE));
	(u64::from(piece) < pieces).then(|| piece_bytes(piece, &records))
}

/// The parts that the names `names` are given by: made by going
/// through the places of all of them.
pub(crate) fn cuts_of(names: &Names) -> Vec<Part> {
	let mut places = Vec::new();
	names.each(0, u128::MAX, &mut |place, _| places.push(place));
	cut(&places)
}

/// The roots, or the piece `piece` of the names, of the outputs and
/// the names `view`, as they are sent: when the names are given by
/// the parts `parts`.
pub(crate) fn named_piece(view: &(Outputs, Names), parts: &[Part], piece: u32) -> Option<Vec<u8>> {
	let (outputs, names) = view;
	if piece == ROOTS {
		let pieces = outputs.next().div_ceil(1 << PIECE);
		let root = |piece: u64| outputs.node(PIECE, piece).unwrap_or(empties()[PIECE]);
		let roots: Vec<Digest> = (0..pieces).map(root).collect();
		let hashed = |part: &Part| Some((*part, names.node(usize::from(part.0), part.1)?));
		let parts: Option<Parts> = parts.iter().map(hashed).collect();
		return Some(roots_bytes(outputs.next(), &roots, &parts?));
	}
	let (first, last) = span(*parts.get((piece & !NAMED) as usize)?);
	Some(named_bytes(&names.range(first, last)))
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

	/// How many blocks are asked for at once ([`FETCHES`], unless the node
	/// is told otherwise: [`Sync::fetches_at_once`]).
	fn most_fetches(&self) -> usize {
		self.fetches_at_once.unwrap_or(FETCHES)
	}

	/// How long a block that does not hold, or does not come, is passed
	/// over for ([`SPURN_FOR`], unless the node is told otherwise).
	fn spurn_for(&self) -> u64 {
		self.pass_over.unwrap_or(SPURN_FOR)
	}

	/// Takes `header`, which `from` told of, at the time `now`: and
	/// notes that it is to be kept, if it is new.
	fn take(
		&mut self,
		chain: &mut Chain,
		header: &Header,
		from: SocketAddr,
		now: u64,
		outcome: &mut Outcome,
	) -> Result<Digest, Invalid> {
		let new = chain.header(&header.id()).is_none();
		let id = chain.take_header(header, now / 1000)?;
		if new {
			outcome.keep.push(Keep::Header(*header));
			self.source.insert(id, from);
		}
		Ok(id)
	}

	/// Asks `peer` for the headers that are being asked of it, from the
	/// next that is waited for.
	fn ask_headers(
		&mut self,
		peers: &[(SocketAddr, Cookie)],
		peer: SocketAddr,
		now: u64,
		outcome: &mut Outcome,
	) {
		let (Some(seek), Some(echo)) = (self.seeks.get_mut(&peer), echo(peers, &peer)) else {
			self.seeks.remove(&peer);
			return;
		};
		(seek.until, seek.asked) = (seek.next.saturating_add(u32::from(MAX_ASKED_HEADERS)), now);
		seek.early.clear();
		let message = Message::GetHeaders {
			echo,
			from: seek.next,
			count: MAX_ASKED_HEADERS,
		};
		outcome.send.push((peer, message));
	}

	/// The tag of the next thing that is asked for.
	fn tag(&mut self) -> u64 {
		self.tags += 1;
		self.tags
	}

	/// How many parts are asked for at once of the peer `peer`, for
	/// one of the things that are being asked of it: what the way to
	/// it bears, shared among the blocks and the pieces that are
	/// being asked of it together.
	fn share(&self, peer: &SocketAddr) -> u16 {
		let of = |fetches: &HashMap<Digest, Fetch>| {
			let asked = fetches.values().filter(|fetch| fetch.peer == *peer);
			asked.count()
		};
		let sharing = (of(&self.fetches) + of(&self.states)).clamp(1, 64) as u16;
		let window = self.links.get(peer).map_or(WINDOW_FIRST, Link::most);
		(window / sharing).max(WINDOW_LEAST)
	}

	/// Asks for the next parts that have not come, of the block
	/// `id`: of the peer that it is being asked of, if it is a peer
	/// still.
	fn ask_parts(
		&mut self,
		peers: &[(SocketAddr, Cookie)],
		id: &Digest,
		now: u64,
		outcome: &mut Outcome,
	) {
		let Some(peer) = self.fetches.get(id).map(|fetch| fetch.peer) else {
			return;
		};
		let window = self.share(&peer);
		let asked = echo(peers, &peer).zip(self.fetches.get_mut(id));
		let Some((echo, fetch)) = asked else {
			self.fetches.remove(id);
			return;
		};
		// (The asking is begun first: its number is in the tag.)
		let runs = fetch.round(window, now);
		let message = Message::GetParts {
			echo,
			id: *id,
			tag: fetch.tagged(),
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
		let window = self.share(&peer);
		let asked = echo(peers, &peer).zip(self.loose.get_mut(id));
		let Some((echo, fetch)) = asked else {
			self.loose.remove(id);
			return;
		};
		// (The asking is begun first: its number is in the tag.)
		let runs = fetch.round(window, now);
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
		let window = self.share(&peer);
		let asked = echo(peers, &peer).zip(self.objects.get_mut(hash));
		let Some((echo, fetch)) = asked else {
			self.objects.remove(hash);
			self.kinds.remove(hash);
			return;
		};
		let runs = fetch.round(window, now);
		let message = Message::GetParts {
			echo,
			id: *hash,
			tag: fetch.tagged(),
			runs,
		};
		outcome.send.push((peer, message));
	}

	/// Asks for the consensus file of the hash `hash`, if it is not
	/// being asked for: of the next of `peers` in turn. One that does
	/// not come of that peer is asked for no longer: whoever wants it
	/// asks again, and the next peer is asked.
	pub fn fetch_file(
		&mut self,
		peers: &[(SocketAddr, Cookie)],
		hash: &Digest,
		now: u64,
	) -> Outcome {
		self.fetch_object(peers, (Object::File, hash), None, now)
	}

	/// Asks for the thing of the kind and hash `object`, if it is not
	/// being asked for: of the peer `of`, or with none, of the next of
	/// `peers` in turn. What comes is held to the hash, and is told of
	/// whole ([`Outcome::objects`]). One that does not come of the peer
	/// is asked for no longer.
	pub fn fetch_object(
		&mut self,
		peers: &[(SocketAddr, Cookie)],
		(object, hash): (Object, &Digest),
		of: Option<SocketAddr>,
		now: u64,
	) -> Outcome {
		let mut outcome = Outcome::default();
		if peers.is_empty() || self.objects.contains_key(hash) {
			return outcome;
		}
		let peer = match of {
			Some(peer) => peer,
			None => {
				self.object_turn = self.object_turn.wrapping_add(1);
				peers[self.object_turn % peers.len()].0
			}
		};
		let tag = self.tag();
		self.objects.insert(*hash, Fetch::new(peer, tag, now));
		self.kinds.insert(*hash, object);
		self.ask_object(peers, hash, now, &mut outcome);
		outcome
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
	/// there is room: each of the peer that told of it.
	fn pursue_loose(&mut self, peers: &[(SocketAddr, Cookie)], now: u64, outcome: &mut Outcome) {
		while self.loose.len() < LOOSE_FETCHES {
			let Some((id, peer)) = self.waiting.pop_front() else {
				return;
			};
			if echo(peers, &peer).is_none() || self.loose.contains_key(&id) {
				continue;
			}
			let tag = self.tag();
			self.loose.insert(id, Fetch::new(peer, tag, now));
			self.see(&id);
			self.ask_loose(peers, &id, now, outcome);
		}
	}

	/// Notes at the time `now` that the block `id` failed: what was
	/// sent as its transactions did not hold. One that has failed often
	/// enough is spurned.
	fn fail(&mut self, id: &Digest, now: u64) {
		self.source.remove(id);
		let failed = self.failed.entry(*id).or_default();
		*failed += 1;
		if *failed >= TRIES {
			self.spurn(id, now);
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
	}

	/// Whether the node is behind, at the time `now` ([`Behind`]): taking
	/// the outputs that it is to begin from, or with a chain of more work
	/// known of, two blocks or more of which it has not.
	pub fn behind(&self, chain: &Chain, now: u64) -> Behind {
		let taking = |quick: &Quick| quick.state.is_some();
		if self.quick_to.as_ref().is_some_and(taking) {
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
	/// Whether the node is so beginning is given: it then asks for no
	/// other block.
	fn pursue_quick(
		&mut self,
		chain: &Chain,
		peers: &[(SocketAddr, Cookie)],
		now: u64,
		outcome: &mut Outcome,
	) -> bool {
		if self.point == 0 || chain.proofs().is_none() {
			self.quick_to = None;
			self.unasked();
			return false;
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
		let gone = |quick: &Quick| spurned.contains(&quick.target);
		if self.quick_to.as_ref().is_some_and(gone) {
			self.quick_failed(now);
		}
		if now < self.quick_off {
			return false;
		}
		// A node with nothing does not ask for the first blocks while
		// headers are still coming: it may be far behind. They are
		// coming while some that were not known have come of late:
		// which is long enough for those that did not come to be asked
		// for again, and come. A peer that only says that it has more,
		// or sends again what is known, keeps nothing waiting.
		let came = |seek: &Seek| {
			seek.came
				.is_some_and(|came| now.saturating_sub(came) < COMING)
		};
		let coming = self.seeks.values().any(came);
		if self.quick_to.is_none() && chain.fresh() && self.behind > 0 && coming {
			return true;
		}
		if self.quick_to.is_none() {
			let Some((best, height)) = chain.heaviest(&spurned) else {
				return false;
			};
			let Some(parted) = chain.parted(&best) else {
				return false;
			};
			// Too far behind to apply the blocks: or with a chain
			// that cannot be taken back to where the best leaves it.
			let far = self.behind > 0 && height.saturating_sub(chain.height()) > self.behind;
			let cut = parted < chain.base();
			if !far && !cut {
				return false;
			}
			// While headers are still coming, the best is not known.
			if coming {
				return true;
			}
			// So far under the best header: and of the chain that
			// this one is cut off from, above where it parted.
			let least = if cut { parted + 1 } else { 1 };
			let at = height.saturating_sub(self.point).max(least);
			let target = chain.ancestor(&best, at);
			let Some(target) = target.filter(|target| chain.begins_at(target)) else {
				return false;
			};
			if peers.is_empty() {
				return true;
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
				state: None,
				done: Vec::new(),
				left: 0,
				first: 0,
				failed: 0,
			});
		}
		let quick = self.quick_to.as_mut().expect("what was just made");
		let (target, peer) = (quick.target, quick.peer);
		if !chain.has(&target) && !self.fetches.contains_key(&target) {
			let tag = self.tag();
			self.fetches.insert(target, Fetch::new(peer, tag, now));
			self.ask_parts(peers, &target, now, outcome);
		}
		// The roots first: and then the pieces that have not come and
		// are not being asked for, the lowest first, as many at once as
		// there is room for. Each of the peer that told of the block:
		// or of others in turn, once one of them has failed.
		let quick = self.quick_to.as_mut().expect("what was just made");
		let mut wanted = Vec::new();
		match &quick.state {
			None => wanted.push((state_id(&target), ROOTS)),
			Some(_) => {
				while quick.done.get(quick.first) == Some(&true) {
					quick.first += 1;
				}
				let room = PIECES.saturating_sub(self.asking.len());
				let pieces = (quick.first..quick.done.len()).filter(|piece| !quick.done[*piece]);
				// As it is asked for: a piece of the names by which
				// of them it is.
				let outputs = quick.state.as_ref().map_or(0, |state| state.1.len());
				let number = |piece: usize| match piece.checked_sub(outputs) {
					Some(names) => NAMED | names as u32,
					None => piece as u32,
				};
				let pieces = pieces
					.map(number)
					.filter(|piece| !self.asking.contains(piece));
				wanted.extend(
					pieces
						.take(room)
						.map(|piece| (piece_id(&target, piece), piece)),
				);
			}
		}
		let failed = quick.failed as usize;
		for (id, piece) in wanted {
			if self.states.contains_key(&id) {
				continue;
			}
			let of = match (failed, peers.len()) {
				(0, _) | (_, 0) => peer,
				(turn, others) => peers[(turn + piece as usize) % others].0,
			};
			let tag = self.tag();
			self.states.insert(id, Fetch::new(of, tag, now));
			self.pieces.insert(id, piece);
			if piece != ROOTS {
				self.asking.insert(piece);
			}
			self.ask_state(peers, &id, now, outcome);
		}
		true
	}

	/// Asks for the parts that have not come of the roots, or of the
	/// piece, that is known by `id`: of the peer that it is being
	/// asked of, which is a peer still.
	fn ask_state(
		&mut self,
		peers: &[(SocketAddr, Cookie)],
		id: &Digest,
		now: u64,
		outcome: &mut Outcome,
	) {
		let (Some(quick), Some(piece)) = (&self.quick_to, self.pieces.get(id).copied()) else {
			return;
		};
		let block = quick.target;
		let Some(peer) = self.states.get(id).map(|fetch| fetch.peer) else {
			return;
		};
		let window = self.share(&peer);
		let asked = echo(peers, &peer).zip(self.states.get_mut(id));
		let Some((echo, fetch)) = asked else {
			self.states.remove(id);
			self.pieces.remove(id);
			self.asking.remove(&piece);
			return;
		};
		let runs = fetch.round(window, now);
		let message = Message::GetState {
			echo,
			block,
			piece,
			tag: fetch.tagged(),
			runs,
		};
		outcome.send.push((peer, message));
	}

	/// Lets go of what is being asked for of the outputs.
	fn unasked(&mut self) {
		self.states.clear();
		self.pieces.clear();
		self.asking.clear();
	}

	/// Tells this of what whoever keeps the pieces has kept of them:
	/// `under`, which is read as outputs and names are, and how many
	/// pieces in all it has kept since the node began. When that is as
	/// many as this has given it, and all have come, the chain begins
	/// from them.
	pub fn staged(&mut self, under: Coming, written: u64) {
		self.staged = Some((under, written));
	}

	/// The roots, or the piece `piece`, of the outputs and the names
	/// after the block of the header `block`, as they are sent: if
	/// that block is of this node's chain and it can still go back to
	/// it, and there is such a piece.
	fn state_piece(&mut self, chain: &Chain, block: &Digest, piece: u32) -> Option<Vec<u8>> {
		if self.viewed != chain.best() {
			self.views.clear();
			self.viewed = chain.best();
		}
		if !self.views.iter().any(|(of, _)| of == block) {
			let view = chain.view_at(block)?;
			self.views.truncate(VIEWS - 1);
			self.views.push_front((*block, view));
		}
		let (_, view) = self.views.iter().find(|(of, _)| of == block)?;
		if !names_wanted(piece) {
			return outputs_piece(&view.0, piece);
		}
		// The parts that the names are given by: made once, by going
		// through the places of all of them, and kept.
		if !self.cuts.iter().any(|(of, _)| of == block) {
			self.cuts.truncate(CUTS - 1);
			self.cuts.push_front((*block, Arc::new(cuts_of(&view.1))));
		}
		let (_, parts) = self.cuts.iter().find(|(of, _)| of == block)?;
		named_piece(view, parts, piece)
	}

	/// Takes the part `index` of the roots, or of the piece, that is
	/// known by `whole.0`, whose bytes are said to have the hash
	/// `whole.1` and to be `whole.2` in all. When all of it has come:
	/// the roots are held to what the block's header states, and a
	/// piece to its root. What holds is to be kept; a piece that does
	/// not is asked for again, of another; and roots that do not are
	/// not that chain's, so that the whole is left.
	#[allow(clippy::too_many_arguments)]
	fn state_part(
		&mut self,
		chain: &Chain,
		peers: &[(SocketAddr, Cookie)],
		from: SocketAddr,
		whole: (Digest, Check, u32, u16),
		index: u16,
		bytes: Vec<u8>,
		now: u64,
		outcome: &mut Outcome,
	) {
		let (id, check, length, round) = whole;
		let Some(piece) = self.pieces.get(&id).copied() else {
			return;
		};
		let Some(fetch) = self.states.get_mut(&id).filter(|fetch| fetch.peer == from) else {
			return;
		};
		let most = match piece {
			ROOTS => MOST_LENGTH,
			piece if piece & NAMED != 0 => NAMED_MOST,
			_ => PIECE_MOST,
		};
		let link = self.links.entry(from).or_default();
		let came = fetch.place_of(link, round, (check, length), index, bytes, now, most);
		match came {
			Came::Nothing => return outcome.strikes.push(from),
			Came::More => return,
			Came::Round => return self.ask_state(peers, &id, now, outcome),
			Came::All => {}
		}
		let fetch = self.states.remove(&id).expect("a fetch that was found");
		self.pieces.remove(&id);
		self.asking.remove(&piece);
		let parts = fetch.parts.len();
		let bytes: Vec<u8> = fetch.parts.into_iter().flatten().flatten().collect();
		outcome.whole = Some(whole_of("STATE", &bytes, parts));
		let held = check_of(&bytes) == check;
		let Some(quick) = self.quick_to.as_mut() else {
			return;
		};
		if piece == ROOTS {
			let roots = Some(&bytes)
				.filter(|_| held)
				.and_then(|bytes| roots_from(bytes));
			let stated = |(next, roots, parts): &(u64, Vec<Digest>, Parts)| {
				let (outputs, names) = (top_nodes(roots).0, named_top(parts).0);
				chain.states(&quick.target, *next, &outputs, &names)
			};
			let Some((next, roots, parts)) = roots.filter(stated) else {
				outcome.strikes.push(from);
				return self.quick_failed(now);
			};
			// What was kept of any that came before is let go: and
			// the tops of the two trees are the first of what is kept.
			quick.done = roots.iter().map(|root| *root == empties()[PIECE]).collect();
			quick.done.resize(roots.len() + parts.len(), false);
			quick.left = quick.done.iter().filter(|done| !**done).count();
			quick.first = 0;
			let top = Piece {
				nodes: top_nodes(&roots).1,
				naming: named_top(&parts).1,
				..Piece::default()
			};
			quick.state = Some((next, roots, parts));
			outcome.keep.push(Keep::Unstage);
			outcome.keep.push(Keep::Piece(top));
			self.emitted += 1;
			return;
		}
		let Some((_, roots, parts)) = &quick.state else {
			return;
		};
		// A piece of the names: held to the hash of its part of their
		// tree.
		let made = match piece & NAMED {
			0 => {
				let records = Some(&bytes)
					.filter(|_| held)
					.and_then(|bytes| piece_from(piece, bytes));
				let made = records.map(|records| (piece_nodes(piece, &records), records));
				let root = roots.get(piece as usize);
				let made = made.filter(|((made, _), _)| Some(made) == root);
				made.map(|((_, nodes), records)| {
					let made = Piece {
						records,
						nodes,
						..Piece::default()
					};
					(piece as usize, made)
				})
			}
			_ => {
				let at = (piece & !NAMED) as usize;
				let made = parts.get(at).filter(|_| held).and_then(|(part, hash)| {
					let named = named_from(*part, &bytes)?;
					let (root, naming) = named_nodes(*part, &named);
					(root == *hash).then_some((named, naming))
				});
				made.map(|(named, naming)| {
					let piece = Piece {
						named,
						naming,
						..Piece::default()
					};
					(roots.len() + at, piece)
				})
			}
		};
		match made {
			Some((at, piece)) if quick.done.get(at) == Some(&false) => {
				quick.done[at] = true;
				quick.left -= 1;
				outcome.keep.push(Keep::Piece(piece));
				self.emitted += 1;
			}
			Some(_) => {}
			None => {
				outcome.strikes.push(from);
				self.piece_failed(now);
			}
		}
	}

	/// Notes that a piece did not come, or was not what its root says:
	/// it is asked for again, of another peer. After enough of that
	/// the whole is left.
	fn piece_failed(&mut self, now: u64) {
		let failed = self.quick_to.as_mut().map(|quick| {
			quick.failed += 1;
			quick.failed
		});
		if failed.is_some_and(|failed| failed > PIECE_TRIES) {
			self.quick_failed(now);
		}
	}

	/// Begins the chain from the block that the node is to begin
	/// from, if that block has come, and all the outputs after it,
	/// and all of them are kept: over what was kept. If they are not
	/// the chain's, by the block's proof, the block has failed, and
	/// the node looks for another to begin from.
	fn begin(&mut self, chain: &mut Chain, now: u64, outcome: &mut Outcome) {
		let Some(quick) = &self.quick_to else {
			return;
		};
		let (Some((next, ..)), Some((staged, written))) = (&quick.state, &self.staged) else {
			return;
		};
		// The block that is begun from is had, and its proof checked
		// if that is whoever has the chain's to do first.
		let had = chain.has(&quick.target) && !chain.awaits(&quick.target);
		if quick.left > 0 || *written < self.emitted || !had {
			return;
		}
		let outputs = Outputs::over(*next, Arc::clone(&staged.0));
		let names = Names::over(Arc::clone(&staged.1));
		let quick = self.quick_to.take().expect("one that is ready");
		self.unasked();
		self.staged = None;
		match chain.begin_over(&quick.target, (outputs, names)) {
			Ok(()) => {
				outcome.moved = true;
				self.quick_tries = 0;
			}
			// A block whose proof is none has failed, as any block
			// does.
			Err(Invalid::Proof) => {
				self.fail(&quick.target, now);
				self.quick_failed(now);
			}
			Err(_) => self.quick_failed(now),
		}
	}

	/// Notes at the time `now` that beginning from a block has come to
	/// nothing: the node looks for a block to begin from again, and
	/// asks another peer. After enough of that, it begins from no
	/// proof for a while: one that has applied nothing then applies
	/// every block.
	fn quick_failed(&mut self, now: u64) {
		self.quick_to = None;
		self.unstage = true;
		self.unasked();
		self.quick_tries += 1;
		if self.quick_tries >= QUICK_TRIES {
			(self.quick_tries, self.quick_off) = (0, now + self.spurn_for());
		}
	}

	/// Asks for the blocks that are wanted and are not being asked for,
	/// as far as there is room: each of the peer that told of it, or
	/// of another if that one is a peer no more.
	fn pursue(
		&mut self,
		chain: &Chain,
		peers: &[(SocketAddr, Cookie)],
		now: u64,
		outcome: &mut Outcome,
	) {
		if self.pursue_quick(chain, peers, now, outcome) {
			return;
		}
		if self.fetches.len() >= self.most_fetches() || peers.is_empty() {
			return;
		}
		let spurned = self.spurned(now);
		for id in chain.wanted(self.most_fetches(), &spurned) {
			if self.fetches.len() >= self.most_fetches() {
				break;
			}
			if self.fetches.contains_key(&id) {
				continue;
			}
			// Of the peer that told of it, the first time: and of
			// another each time that it has failed or was not sent.
			let count =
				|counts: &HashMap<Digest, u32>| counts.get(&id).copied().unwrap_or(0) as usize;
			let turn = count(&self.failed) + count(&self.unanswered);
			let told = self
				.source
				.get(&id)
				.filter(|peer| echo(peers, peer).is_some());
			let peer = told.copied().unwrap_or(peers[turn % peers.len()].0);
			let tag = self.tag();
			self.fetches.insert(id, Fetch::new(peer, tag, now));
			self.ask_parts(peers, &id, now, outcome);
		}
	}

	/// What `chain` has forgotten is to be kept no longer: and has
	/// failed.
	///
	/// A block that the chain forgot did not hold of itself: those before
	/// it held. Whoever sent it sent what no honest peer sends.
	fn forget(&mut self, chain: &mut Chain, now: u64, outcome: &mut Outcome) {
		for id in chain.forgotten() {
			self.fail(&id, now);
			outcome.keep.push(Keep::Forget(id));
			outcome.strikes.extend(self.bodied.remove(&id));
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
		let mut outcome = self.handled(chain, pool, peers, from, message, now);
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
		match message {
			Message::Tip { header, .. } => {
				// A header that goes on from none that is known, and is
				// higher than this node's chain: the headers between
				// are asked for.
				let taken = self.take(chain, &header, from, now, &mut outcome);
				if taken.as_ref().is_err_and(condemns_header) {
					outcome.strikes.push(from);
				}
				let ahead = header.height > chain.height();
				if taken == Err(Invalid::Orphan) && ahead && !self.seeks.contains_key(&from) {
					let seek = Seek {
						next: chain.height() + 1,
						until: 0,
						back: 4,
						asked: now,
						tries: 0,
						came: None,
						early: BTreeMap::new(),
					};
					self.seeks.insert(from, seek);
					self.ask_headers(peers, from, now, &mut outcome);
				}
			}
			Message::GetHeaders {
				from: first, count, ..
			} => {
				let Some(echo) = echo(peers, &from) else {
					return outcome;
				};
				let until = first.saturating_add(u32::from(count));
				let header =
					|height: u32| chain.at(height).and_then(|id| chain.header(&id)).copied();
				let mut height = first;
				loop {
					let run = height..until.min(height.saturating_add(MAX_HEADERS as u32));
					let headers: Vec<Header> = run.map_while(header).collect();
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
					// A block: or a transaction of the pool, as the body
					// of a block that has it alone.
					let loose = || {
						pool.get(&id)
							.map(|transaction| body::encode(std::slice::from_ref(transaction)))
					};
					let block = Some(()).filter(|()| !chain.awaits(&id));
					let block = block.and_then(|()| chain.block(&id));
					let Some(bytes) = block.or_else(loose) else {
						return outcome;
					};
					self.served = Some((id, check_of(&bytes), bytes));
				}
				let (_, check, bytes) = self.served.as_ref().expect("what was just made");
				parts_of(&mut outcome, (from, echo), (tag, *check), bytes, &runs);
			}
			Message::GetState {
				block,
				piece,
				tag,
				runs,
				..
			} => {
				let Some(echo) = echo(peers, &from) else {
					return outcome;
				};
				// The roots, or a piece, of the outputs after a block
				// of this chain: made as it is asked for, and kept as
				// it was made while its parts are asked for.
				let id = match piece {
					ROOTS => state_id(&block),
					piece => piece_id(&block, piece),
				};
				if !self.state_served.iter().any(|served| served.0 == id) {
					let Some(bytes) = self.state_piece(chain, &block, piece) else {
						return outcome;
					};
					let check = check_of(&bytes);
					self.state_served.truncate(STATES_SERVED - 1);
					self.state_served.push_front((id, check, bytes));
				}
				let served = self.state_served.iter().find(|served| served.0 == id);
				let (_, check, bytes) = served.expect("what was just made");
				parts_of(&mut outcome, (from, echo), (tag, *check), bytes, &runs);
			}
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
				let (state, loose, block) = (of(&self.states), of(&self.loose), of(&self.fetches));
				let object = of(&self.objects);
				if let Some(hash) = object {
					let whole = (hash, check, length, tag as u16);
					self.object_part(peers, from, whole, index, bytes, now, &mut outcome);
				} else if let Some(id) = state {
					let whole = (id, check, length, tag as u16);
					self.state_part(chain, peers, from, whole, index, bytes, now, &mut outcome);
				} else if let Some(id) = loose {
					let whole = (id, check, length, tag as u16);
					self.loose_part(peers, from, whole, index, bytes, now, &mut outcome);
				} else if let Some(id) = block {
					let whole = (id, check, length, tag as u16);
					self.part(chain, peers, from, whole, index, bytes, now, &mut outcome);
				}
			}
			Message::Have { ids, .. } => {
				// Those that this node has not, and has not asked
				// for, wait to be asked for.
				for id in ids {
					let known = pool.get(&id).is_some() || self.seen.contains(&id);
					let waits = self.waiting.iter().any(|(waiting, _)| *waiting == id);
					if !known && !waits && self.waiting.len() < WAITING_MOST {
						self.waiting.push_back((id, from));
					}
				}
				self.pursue_loose(peers, now, &mut outcome);
			}
			// The messages of the peers are not for this to take.
			_ => {}
		}
		self.begin(chain, now, &mut outcome);
		self.pursue(chain, peers, now, &mut outcome);
		outcome
	}

	/// Takes the headers `headers`, which `from` sent as those of its
	/// chain from the height `first` on.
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
		// Only what was asked for. What comes before its turn is kept
		// for its turn: and taken then, after what is taken here.
		let Some(seek) = self.seeks.get_mut(&from) else {
			return;
		};
		if first > seek.next && first < seek.until && headers.len() <= MAX_HEADERS {
			seek.early.entry(first).or_insert_with(|| headers.to_vec());
			return;
		}
		if seek.next != first {
			return;
		}
		let mut turn = Some((first, headers.to_vec()));
		while let Some((first, headers)) = turn.take() {
			let ended = self.headers_in_turn(chain, peers, from, first, &headers, now, outcome);
			if ended {
				return;
			}
			let seek = self.seeks.get_mut(&from);
			turn = seek.and_then(|seek| Some((seek.next, seek.early.remove(&seek.next)?)));
		}
	}

	/// Takes the headers `headers`, which are the next that are
	/// waited for of the peer `from`: whether that is the end of what
	/// is taken of it for now, with nothing to take after them that
	/// came before its turn.
	#[allow(clippy::too_many_arguments)]
	fn headers_in_turn(
		&mut self,
		chain: &mut Chain,
		peers: &[(SocketAddr, Cookie)],
		from: SocketAddr,
		first: u32,
		headers: &[Header],
		now: u64,
		outcome: &mut Outcome,
	) -> bool {
		let known = outcome.keep.len();
		for (at, header) in headers.iter().enumerate() {
			let placed = first.checked_add(at as u32) == Some(header.height);
			let taken = match placed {
				true => self.take(chain, header, from, now, outcome),
				false => Err(Invalid::Height),
			};
			let seek = self.seeks.get_mut(&from).expect("a seek that was found");
			match taken {
				Ok(_) => {}
				// The first does not go on from a header that is known:
				// the chains parted earlier, and it is asked from
				// further back. From the first of all, they are not
				// chains of one beginning.
				Err(Invalid::Orphan) if at == 0 && first > 1 => {
					seek.next = first.saturating_sub(seek.back).max(1);
					seek.back = seek.back.saturating_mul(4);
					self.ask_headers(peers, from, now, outcome);
					return true;
				}
				// One that does not go on from the one before it, of what
				// was asked: no header that an honest peer sends, as one
				// that is no header is not.
				Err(invalid) => {
					if condemns_header(&invalid) || (invalid == Invalid::Orphan && at > 0) {
						outcome.strikes.push(from);
					}
					self.seeks.remove(&from);
					return true;
				}
			}
		}
		let seek = self.seeks.get_mut(&from).expect("a seek that was found");
		(seek.next, seek.tries, seek.asked) = (first + headers.len() as u32, 0, now);
		if outcome.keep.len() > known {
			seek.came = Some(now);
		}
		// Fewer than a message holds are the last that there are.
		if headers.len() < MAX_HEADERS {
			self.seeks.remove(&from);
			return true;
		}
		if seek.next >= seek.until {
			self.ask_headers(peers, from, now, outcome);
			return true;
		}
		false
	}

	/// Whether headers from the height `first` on are waited for of
	/// the peer `from`: asked for, and not yet come. The work of such
	/// headers is worth doing though the header before them is not
	/// known yet, which is on its way too.
	pub fn expects(&self, from: &SocketAddr, first: u32) -> bool {
		let asked = |seek: &Seek| seek.next <= first && first < seek.until;
		self.seeks.get(from).is_some_and(asked)
	}

	/// Takes the part `index` of the transactions of the block
	/// `whole.0`, whose bytes are said to have the hash `whole.1` and to
	/// be `whole.2` in all.
	#[allow(clippy::too_many_arguments)]
	fn part(
		&mut self,
		chain: &mut Chain,
		peers: &[(SocketAddr, Cookie)],
		from: SocketAddr,
		whole: (Digest, Check, u32, u16),
		index: u16,
		bytes: Vec<u8>,
		now: u64,
		outcome: &mut Outcome,
	) {
		let (id, check, length, round) = whole;
		// Only of what is being asked of that peer.
		let Some(fetch) = self.fetches.get_mut(&id).filter(|fetch| fetch.peer == from) else {
			return;
		};
		let most = body::BLOCK_MOST as u32;
		let link = self.links.entry(from).or_default();
		let came = fetch.place_of(link, round, (check, length), index, bytes, now, most);
		match came {
			// (A part that is of none of what was asked: longer than any
			// block, of another length or hash than the rest, or past
			// the last.)
			Came::Nothing => return outcome.strikes.push(from),
			Came::More => return,
			Came::Round => return self.ask_parts(peers, &id, now, outcome),
			Came::All => {}
		}
		// All of it: which is to be the bytes of that hash, and the
		// transactions of the block.
		let fetch = self.fetches.remove(&id).expect("a fetch that was found");
		let parts = fetch.parts.len();
		let bytes: Vec<u8> = fetch.parts.into_iter().flatten().flatten().collect();
		outcome.whole = Some(whole_of("BLOCK", &bytes, parts));
		let held = check_of(&bytes) == check;
		let was = chain.best();
		if held {
			self.bodied.insert(id, from);
		}
		let taken = held.then(|| chain.take_packed(&id, &bytes));
		// The chain may be at another block though a block on the way
		// did not hold: as far as the blocks before that one.
		outcome.moved = chain.best() != was;
		// What the chain has of it is to be kept: though another block,
		// which waited, did not hold when this one came. What the
		// chain forgot, it tells of: and what was no block at all, or
		// not the bytes that it was said to be, has failed.
		let none = matches!(taken, None | Some(Err(Invalid::Malformed)));
		// Not the bytes of that hash, or no block, or a longer one than
		// any may be: what no honest peer sends.
		if none || matches!(taken, Some(Err(Invalid::Large))) {
			outcome.strikes.push(from);
		}
		match chain.has(&id) {
			// Its proof is to be checked first, by whoever has the
			// chain: it is kept when that is done, if it holds
			// ([`Sync::verified`]).
			true if chain.awaits(&id) => {}
			true => {
				outcome.keep.push(Keep::Body(id, bytes));
				self.source.remove(&id);
			}
			false if none => self.fail(&id, now),
			false => {}
		}
		self.forget(chain, now, outcome);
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
		let _ = chain.verified(id, proof, held.unwrap_or(false));
		outcome.moved = chain.best() != was;
		if chain.has(id) && !chain.awaits(id) {
			if let Some(bytes) = chain.block(id) {
				outcome.keep.push(Keep::Body(*id, bytes));
			}
			self.source.remove(id);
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
		let link = self.links.entry(from).or_default();
		let most = self.loose_most;
		let came = fetch.place_of(link, round, (check, length), index, bytes, now, most);
		let unknown = fetch.whole.is_none();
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
		self.pursue_loose(peers, now, outcome);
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
		let link = self.links.entry(from).or_default();
		let most = object.most();
		let came = fetch.place_of(link, round, (check, length), index, bytes, now, most);
		let unknown = fetch.whole.is_none();
		match came {
			// One that is more than one of its kind may be is asked for
			// no longer.
			Came::Nothing if unknown => {
				self.objects.remove(&hash);
				self.kinds.remove(&hash);
			}
			Came::Nothing => outcome.strikes.push(from),
			Came::More => {}
			Came::Round => self.ask_object(peers, &hash, now, outcome),
			Came::All => {
				let fetch = self.objects.remove(&hash).expect("a fetch that was found");
				self.kinds.remove(&hash);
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
		if taken.is_ok() {
			outcome.pooled.push(id);
			outcome.send.extend(self.have(&[id], peers, Some(from)));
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
		let mut outcome = Outcome::default();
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
		// Outputs that are in view are those of the chain as it was:
		// they are let go when it has gone on.
		if self.viewed != chain.best() {
			self.views.clear();
		}
		self.told.retain(|peer, _| echo(peers, peer).is_some());
		let due =
			|told: Option<&u64>| told.is_none_or(|told| now.saturating_sub(*told) >= TELL_EVERY);
		let to: Vec<(SocketAddr, Cookie)> = peers
			.iter()
			.filter(|(peer, _)| due(self.told.get(peer)))
			.copied()
			.collect();
		outcome.send.extend(self.announce(chain, &to, now));
		// And of the first of the pool, with it.
		let ids = pool.ids(MAX_HAVE);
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
		self.paced(peers, now, &mut outcome);
		// And a node that is to begin from outputs that have all
		// come begins as soon as they are kept: which it is told of
		// between one message and the next.
		if self.quick_to.is_some() {
			self.begin(chain, now, &mut outcome);
			self.kept(chain, &mut outcome);
			// Begun: the blocks after it are asked for now, and not at the
			// next tick.
			if self.quick_to.is_none() {
				self.pursue(chain, peers, now, &mut outcome);
			}
		}
		outcome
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
			let link = self.links.get(&fetch.peer).copied().unwrap_or_default();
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
	fn fell_short(links: &mut HashMap<SocketAddr, Link>, fetch: &mut Fetch, came: usize) -> bool {
		if came > 0 {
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

	fn paced(&mut self, peers: &[(SocketAddr, Cookie)], now: u64, outcome: &mut Outcome) {
		// Headers that have not come: asked for again once the peer has
		// taken as long as it takes to answer ([`Link::quiet`]), as parts
		// are, and not a moment that is long to wait for every time one
		// answer of many is lost. Of a peer that nothing is known of yet,
		// after [`ASK_AGAIN`].
		let links = &self.links;
		let wait = |peer: &SocketAddr| {
			let quiet = |link: &Link| link.quiet().max(HEADERS_LEAST);
			links.get(peer).map_or(ASK_AGAIN, quiet)
		};
		let late = |peer: &SocketAddr, seek: &Seek| now.saturating_sub(seek.asked) >= wait(peer);
		let seeking: Vec<SocketAddr> = (self.seeks.iter())
			.filter(|(peer, seek)| late(peer, seek))
			.map(|(peer, _)| *peer)
			.collect();
		for peer in seeking {
			let seek = self.seeks.get_mut(&peer).expect("a seek that was found");
			seek.tries += 1;
			match seek.tries > ASKS {
				true => drop(self.seeks.remove(&peer)),
				false => self.ask_headers(peers, peer, now, outcome),
			}
		}
		// Blocks: one that a peer sends nothing of is asked of
		// another.
		for (id, _, came) in self.overdue(&self.fetches, now) {
			let fetch = self.fetches.get_mut(&id).expect("a fetch that was found");
			match Self::fell_short(&mut self.links, fetch, came) {
				true => {
					self.fetches.remove(&id);
					self.unanswered(&id, now);
				}
				false => self.ask_parts(peers, &id, now, outcome),
			}
		}
		// And transactions: one that does not come is asked for no
		// more, until it is told of again by a peer that this node has
		// not asked.
		for (id, _, came) in self.overdue(&self.loose, now) {
			let fetch = self.loose.get_mut(&id).expect("a fetch that was found");
			match Self::fell_short(&mut self.links, fetch, came) {
				true => drop(self.loose.remove(&id)),
				false => self.ask_loose(peers, &id, now, outcome),
			}
		}
		// And things asked for by their hashes, likewise: one that does
		// not come of a peer is asked of the next when it is next
		// wanted.
		for (hash, _, came) in self.overdue(&self.objects, now) {
			let fetch = self.objects.get_mut(&hash).expect("a fetch that was found");
			match Self::fell_short(&mut self.links, fetch, came) {
				true => {
					self.objects.remove(&hash);
					self.kinds.remove(&hash);
				}
				false => self.ask_object(peers, &hash, now, outcome),
			}
		}
		// And the outputs that a node is to begin from. Roots that do
		// not come are not to be had of that peer, and the node looks
		// for a block to begin from again. A piece that does not come
		// is asked for of another.
		for (id, _, came) in self.overdue(&self.states, now) {
			let Some(fetch) = self.states.get_mut(&id) else {
				continue;
			};
			let gone = Self::fell_short(&mut self.links, fetch, came);
			let piece = self.pieces.get(&id).copied();
			match (gone, piece) {
				(false, _) => self.ask_state(peers, &id, now, outcome),
				(true, Some(piece)) if piece != ROOTS => {
					self.states.remove(&id);
					self.pieces.remove(&id);
					self.asking.remove(&piece);
					self.piece_failed(now);
				}
				(true, _) => self.quick_failed(now),
			}
		}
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
	/// then, and not at the next tick.
	pub fn greet(
		&mut self,
		chain: &Chain,
		pool: &Pool,
		peer: (SocketAddr, Cookie),
		now: u64,
	) -> Vec<(SocketAddr, Message)> {
		let mut send = self.announce(chain, &[peer], now);
		let ids = pool.ids(MAX_HAVE);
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
	use crate::chain::{Block, COIN, Chain, Network, Piece, Proofs};
	use crate::hash::{Digest, Domain};
	use crate::header::Header;
	use crate::message::{Cookie, MAX_RUNS, Message, PART_LEN, ROOTS, Run};
	use crate::name::{self, Name, Op};
	use crate::names::{self, Names};
	use crate::outputs::{self, Outputs, Record, Under};
	use crate::payment::{Input, Output, Transaction, commitment};
	use crate::pool::{Pool, Unwanted};
	use crate::signature::Secret;
	use crate::sync::{
		ASK_AGAIN, ASKS, Came, Coming, FETCHES, Fetch, Keep, LOOSE_FETCHES, LOOSE_MOST, Link,
		NAMED, NAMES_A_PIECE, Outcome, PACE, PIECE, Part, Parts, SETTLE, SPURN_FOR, STATES_SERVED,
		Seek, Sync, TELL_EVERY, TRIES, VIEWS, WAIT_LEAST, WAIT_MOST, WINDOW_FIRST, WINDOW_LEAST,
		WINDOW_MOST, check_of, cut, cut_by, named_bytes, named_from, named_nodes, named_top,
		parts_of, piece_bytes, piece_from, piece_id, piece_nodes, roots_bytes, roots_from, span,
		state_id, top_nodes,
	};
	use crate::target::{Schedule, Target};
	use crate::tree::Tree;
	use crate::work::Params;
	use std::collections::{BTreeMap, HashMap, VecDeque};
	use std::net::SocketAddr;
	use std::sync::atomic::Ordering;
	use std::sync::{Arc, OnceLock};

	const BEGAN: u64 = 1_000_000;
	/// The time of the tests, in milliseconds: when a chain of a
	/// hundred blocks is due.
	const NOW: u64 = (BEGAN + 600 * 100) * 1000;

	fn network() -> Network {
		Network {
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

	/// What a node has kept of outputs that are coming to it, as a
	/// store would have it.
	#[derive(Clone, Default, PartialEq, Debug)]
	struct Staged {
		records: BTreeMap<u64, Record>,
		nodes: BTreeMap<(usize, u64), Digest>,
		named: BTreeMap<u128, name::Record>,
		naming: BTreeMap<(usize, u128), Digest>,
	}

	impl Staged {
		fn keep(&mut self, piece: &Piece) {
			self.records.extend(piece.records.iter().copied());
			let node = |((level, place), hash): &((u8, u64), Digest)| {
				((usize::from(*level), *place), *hash)
			};
			self.nodes.extend(piece.nodes.iter().map(node));
			self.named.extend(piece.named.iter().copied());
			let part = |((level, place), hash): &((u8, u128), Digest)| {
				((usize::from(*level), *place), *hash)
			};
			self.naming.extend(piece.naming.iter().map(part));
		}

		/// What is kept, as it is now: to be read as the outputs
		/// and as the names.
		fn under(&self) -> Coming {
			let kept = Arc::new(self.clone());
			(kept.clone(), kept)
		}
	}

	impl names::Under for Staged {
		fn record(&self, place: u128) -> Option<name::Record> {
			self.named.get(&place).copied()
		}

		fn node(&self, level: usize, place: u128) -> Option<Digest> {
			self.naming.get(&(level, place)).copied()
		}

		fn records(&self, from: u128, last: u128, visit: &mut dyn FnMut(u128, name::Record)) {
			self.named
				.range(from..=last)
				.for_each(|(place, record)| visit(*place, *record));
		}
	}

	impl Under for Staged {
		fn record(&self, position: u64) -> Option<Record> {
			self.records.get(&position).copied()
		}

		fn node(&self, level: usize, place: u64) -> Option<Digest> {
			self.nodes.get(&(level, place)).copied()
		}

		fn records(&self, from: u64, until: u64, visit: &mut dyn FnMut(u64, Record)) {
			self.records
				.range(from..until)
				.for_each(|(position, record)| visit(*position, *record));
		}

		fn nodes(&self, visit: &mut dyn FnMut((usize, u64), Digest)) {
			self.nodes.iter().for_each(|(at, hash)| visit(*at, *hash));
		}

		fn commitments(&self, visit: &mut dyn FnMut(u64, u32) -> bool) {
			let commitments = self.records.iter().filter(|(_, record)| record.amount == 0);
			for (position, record) in commitments {
				if !visit(*position, record.made) {
					break;
				}
			}
		}
	}

	/// A node: its chain, what it does about the chain's messages, and
	/// all that it was told to keep. And what it has kept of outputs
	/// that are coming, in how many pieces.
	struct Node {
		chain: Chain,
		sync: Sync,
		pool: Pool,
		kept: Vec<Keep>,
		staged: Staged,
		pieces: u64,
	}

	/// Some nodes, each a peer of every other, and the messages that
	/// are on their way between them.
	struct Net {
		nodes: Vec<Node>,
		sent: VecDeque<(usize, usize, Message)>,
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
				staged: Staged::default(),
				pieces: 0,
			};
			Self {
				nodes: (0..nodes).map(node).collect(),
				sent: VecDeque::new(),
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
			let others = (0..self.nodes.len()).filter(|other| *other != of);
			others
				.map(|other| (addr(other), [other as u8; 16]))
				.collect()
		}

		/// Does what `outcome` says, which the node `at` came to.
		fn act(&mut self, at: usize, mut outcome: Outcome) {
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
				if !(self.lost)(self.count) && !self.dropped.contains(&self.count) {
					self.sent.push_back((at, node_of(&to), read));
				}
			}
			// What is to be kept of outputs that are coming is kept,
			// and the node is told of it as it is when a store has
			// written it.
			let node = &mut self.nodes[at];
			let was = node.pieces;
			for keep in &outcome.keep {
				match keep {
					Keep::Piece(piece) => {
						node.staged.keep(piece);
						node.pieces += 1;
					}
					Keep::Unstage => node.staged = Staged::default(),
					_ => {}
				}
			}
			if node.pieces > was {
				node.sync.staged(node.staged.under(), node.pieces);
			}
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
			let node = &mut self.nodes[at];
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
				let peers = self.peers(to);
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
				let waiting = node.chain.unverified();
				self.act(to, outcome);
				for (id, header, _, proof) in waiting {
					let node = &mut self.nodes[to];
					let proofs = node.chain.proofs().expect("proofs, where one waits");
					let held = proofs
						.verify(&header, &proof)
						.expect("proofs checked apart");
					let block = (&id, &proof[..]);
					let outcome =
						node.sync
							.verified(&mut node.chain, &peers, block, Some(held), self.now);
					self.act(to, outcome);
				}
				delivered += 1;
			}
			delivered
		}

		/// A second goes by, and every node does what it does then.
		fn tick(&mut self) {
			self.now += 1000;
			for at in 0..self.nodes.len() {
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
			for at in 0..self.nodes.len() {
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
			let chain = &mut self.nodes[at].chain;
			let block = mined(chain, transactions);
			let id = chain.take_header(&block.header, NOW / 1000).unwrap();
			assert_eq!(chain.take_body(&id, block.body), Ok(true));
			// The state is whoever keeps it's to keep: here, no one.
			chain.changes();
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
		assert!(ours.sync.seeks.is_empty() && ours.sync.fetches.is_empty());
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
		let outcome = node.sync.handle(
			&mut node.chain,
			&mut node.pool,
			&peers,
			addr(from),
			message,
			NOW,
		);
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
		node.kept.extend(outcome.keep);
		outcome.strikes
	}

	#[test]
	fn sync_hold_off() {
		// A chain ahead is waited for so long, then mined on: until one
		// with another last header is known of, which is waited for
		// anew. And none, none.
		use crate::sync::{HoldOff, Now};
		let mut hold = HoldOff::new(2);
		assert_eq!(hold.limit(), 10_000);
		assert_eq!(hold.ask(None, 0), Now::Mine);
		assert_eq!(hold.ask(Some([1; 32]), 0), Now::Wait { first: true });
		assert_eq!(hold.ask(Some([1; 32]), 9_999), Now::Wait { first: false });
		assert_eq!(
			hold.ask(Some([1; 32]), 10_000),
			Now::MineAnyway { first: true }
		);
		assert_eq!(
			hold.ask(Some([1; 32]), 20_000),
			Now::MineAnyway { first: false }
		);
		assert_eq!(hold.ask(Some([2; 32]), 20_000), Now::Wait { first: true });
		assert_eq!(hold.ask(None, 20_000), Now::Mine);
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
		assert!(net.nodes[1].sync.fetches[&id].whole.is_none());
		// Nor a part with another tag than the asking gave.
		answered(&mut net, 1, 0, part(tag + (1 << 16)));
		assert!(net.nodes[1].sync.fetches[&id].whole.is_none());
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
				count: 64,
				..
			}]
		));
		let headers = |from: u32, header| Message::Headers {
			echo: [0; 16],
			from,
			headers: vec![header],
		};
		assert!(answered(&mut net, 1, 0, headers(5, fifth)).is_empty());
		assert_eq!(net.nodes[1].sync.seeks[&addr(0)].next, 1);
		assert!(net.nodes[1].chain.header(&ids[4]).is_none());
		answered(&mut net, 1, 0, headers(1, second));
		assert!(net.nodes[1].sync.seeks.is_empty());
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
		assert!(net.nodes[1].sync.seeks.is_empty());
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
			assert!(net.nodes[1].sync.fetches.contains_key(&first));
			let tag = net.nodes[1].sync.fetches[&first].tagged();
			// Each time, a strike against the peer that sent it.
			assert_eq!(struck(&mut net, 1, 0, part(tag)), [addr(0)]);
			// The last time, it is spurned: with nothing against it
			// when it is wanted again.
			let counted = net.nodes[1].sync.failed.get(&first).copied();
			assert_eq!(counted, Some(failed).filter(|failed| *failed < TRIES));
		}
		let node = &net.nodes[1];
		assert!(node.sync.spurned.contains_key(&first));
		assert!(!node.sync.fetches.contains_key(&first));
		let spurned = node.sync.spurned.keys().copied().collect();
		assert!(node.chain.wanted(4, &spurned).is_empty());
		assert_eq!(node.chain.height(), 0);
		// It was told to keep the headers, and no transactions: each
		// time that they were taken, it was told to forget them.
		let forgets = node
			.kept
			.iter()
			.filter(|keep| **keep == Keep::Forget(first))
			.count();
		assert_eq!((forgets as u32, node.kept.len() as u32), (TRIES, 2 + TRIES));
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
		// No more transactions are asked for at once than there is
		// room for: the rest wait, and are asked for as those come or
		// are given up.
		let mut net = settled(2);
		let ids: Vec<Digest> = (1..=12u8).map(|id| [id; 32]).collect();
		let have = Message::Have {
			echo: [0; 16],
			ids: ids.clone(),
		};
		let asked = answered(&mut net, 1, 0, have);
		assert_eq!(asked.len(), LOOSE_FETCHES);
		assert!(
			asked
				.iter()
				.all(|message| matches!(message, Message::GetParts { runs, .. } if runs[0].0 == 0))
		);
		let sync = &net.nodes[1].sync;
		assert_eq!(
			(sync.loose.len(), sync.waiting.len()),
			(LOOSE_FETCHES, 12 - LOOSE_FETCHES)
		);
		// The peer has none of them: each is asked for a few times,
		// and then no more, and those that waited are asked for in
		// their turn.
		let mut asked = 0;
		for _ in 0..12 {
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
		assert_eq!(asked as u32, 12 * TRIES + (12 - LOOSE_FETCHES as u32));
		let sync = &net.nodes[1].sync;
		assert!(sync.loose.is_empty() && sync.waiting.is_empty());
		assert!(net.nodes[1].pool.is_empty());
		// What was asked for is not asked for again, though it never
		// came.
		let again = Message::Have { echo: [0; 16], ids };
		assert!(answered(&mut net, 1, 0, again).is_empty());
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
	fn sync_gives_up() {
		// A peer that does not answer is asked again a few times, and
		// then no more: for headers, and for a block.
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
		assert_eq!(net.nodes[1].sync.seeks.len(), 1);
		let mut asked = 0;
		for _ in 0..20 {
			net.now += ASK_AGAIN;
			let peers = net.peers(1);
			let node = &mut net.nodes[1];
			let outcome = node.sync.tick(&mut node.chain, &node.pool, &peers, net.now);
			asked += outcome
				.send
				.iter()
				.filter(|(_, message)| message.name() == "GET_HEADERS")
				.count();
		}
		assert_eq!(asked as u32, ASKS);
		assert!(net.nodes[1].sync.seeks.is_empty());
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
		assert!(net.nodes[1].sync.fetches.contains_key(&first));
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
		assert!(node.sync.fetches.contains_key(&first));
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
		let chain = &mut net.nodes[at].chain;
		let block = mined(chain, transactions);
		let id = chain.take_header(&block.header, NOW / 1000).unwrap();
		let before = *chain.header(&block.header.before).unwrap();
		let proof = makes.make(chain.outputs(), chain.names(), &before, &block.body, None);
		assert_eq!(chain.take_block(&id, block.body, proof.unwrap()), Ok(true));
		chain.changes();
		id
	}

	/// The blocks that `node` was told to keep the state as begun
	/// anew from: each time as what was kept of it piece by piece,
	/// with nothing of it told again.
	fn bases(node: &Node) -> Vec<Digest> {
		let base = |keep: &Keep| match keep {
			Keep::State(change) if change.anew => {
				assert!(change.staged && change.records.is_empty() && change.nodes.is_empty());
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
		let (top, above) = top_nodes(&roots);
		assert_eq!(top, tree.root());
		// Kept as they come, they are the tree, each hash of it and
		// no other: and outputs over what was kept are those outputs.
		let mut staged = Staged::default();
		staged.keep(&Piece {
			nodes: above,
			..Piece::default()
		});
		for piece in 0..3 {
			let first = u64::from(piece) << PIECE;
			let within = |(position, _): &&(u64, Record)| (first..first + 1024).contains(position);
			let own: Vec<(u64, Record)> = records.iter().filter(within).copied().collect();
			let bytes = piece_bytes(piece, &own);
			assert_eq!(bytes.len(), 2 + 66 * own.len());
			assert_eq!(piece_from(piece, &bytes), Some(own.clone()));
			let (root, nodes) = piece_nodes(piece, &own);
			assert_eq!(root, roots[piece as usize]);
			staged.keep(&Piece {
				records: own,
				nodes,
				..Piece::default()
			});
			// A piece that is short of an output, or has one that is
			// other than it was, is of another root.
			if let Some((_, rest)) = piece_from(piece, &bytes).unwrap().split_first() {
				assert_ne!(piece_nodes(piece, rest).0, root);
			}
		}
		let narrow =
			|((level, place), hash): ((usize, u128), Digest)| ((level, place as u64), hash);
		let whole: BTreeMap<(usize, u64), Digest> = tree.parts().map(narrow).collect();
		assert_eq!(staged.nodes, whole);
		assert_eq!(staged.records.len(), records.len());
		let over = Outputs::over(next, Arc::new(staged));
		assert_eq!(
			(over.root(), over.records()),
			(tree.root(), records.clone())
		);
		for position in [0, 3, 1023, 1500, 2059] {
			assert_eq!(over.beside(position), tree.beside(u128::from(position)));
			assert_eq!(
				over.record(position),
				Some(record(position)).filter(|_| !spent(&position))
			);
		}

		// No outputs: no piece, and the root of a tree with no leaf.
		let none = Some((0, Vec::new(), Vec::new()));
		assert_eq!(roots_from(&roots_bytes(0, &[], &[])), none);
		assert_eq!(top_nodes(&[]), (Outputs::new().root(), Vec::new()));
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
		assert_eq!((ours.pieces, ours.staged.records.len()), (2, 7));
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
		assert_eq!((ours.pieces, ours.staged.records.len()), (3, 1034));
		let (view, _) = theirs.chain.view_at(&base_at(&net, 0, 5)).unwrap();
		let all: BTreeMap<(usize, u64), Digest> = view.nodes().into_iter().collect();
		assert_eq!(ours.staged.nodes, all);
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
			memo: [4; 32],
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
		let (root, above) = named_top(&hashed);
		assert_eq!(root, names.root());
		// Kept as they come, the pieces are the tree, each hash of it
		// and no other: and names over what was kept are those names.
		let mut staged = Staged::default();
		staged.keep(&Piece {
			naming: above,
			..Piece::default()
		});
		for (part, hash) in &hashed {
			let own = under(*part);
			let bytes = named_bytes(&own);
			assert_eq!(bytes.len(), 2 + 128 * own.len());
			assert_eq!(named_from(*part, &bytes), Some(own.clone()));
			let (made, naming) = named_nodes(*part, &own);
			assert_eq!(made, *hash);
			// Short of a name, a piece is of another hash: and it is
			// no piece of a part that its names are not under.
			assert_ne!(named_nodes(*part, &own[1..]).0, *hash);
			let other = (part.0, part.1 ^ 1);
			assert_eq!(named_from(other, &bytes), None);
			staged.keep(&Piece {
				named: own,
				naming,
				..Piece::default()
			});
		}
		let whole: BTreeMap<(usize, u128), Digest> = (names.minded().1.into_iter())
			.filter_map(|(at, hash)| Some((at, hash?)))
			.collect();
		assert_eq!(staged.naming, whole);
		assert_eq!(staged.named.len(), 40);
		let over = Names::over(Arc::new(staged));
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
		assert_eq!(named_top(&whole), (names.root(), whole.to_vec()));
		assert_eq!(named_nodes((128, 0), &all).0, names.root());
		// No names: no part, and the root of a tree with no leaf.
		assert_eq!(cut(&[]), []);
		assert_eq!(named_top(&[]), (Names::new().root(), Vec::new()));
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
		// and all three revealed in the fourth.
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
		grow_proven_of(&mut net, 0, &makes, vec![with(reveals, 4)]);
		for memo in 5..=6 {
			grow_proven(&mut net, 0, &makes, memo);
		}
		// After the block that the node is to begin from, one of the
		// names is handed on.
		let later = named("alice", [9; 32]);
		let update = Op::Update {
			record: later,
			key: owner,
			signature: key().sign(0, &later.to_sign()),
		};
		grow_proven_of(&mut net, 0, &makes, vec![with(vec![update], 7)]);
		grow_proven(&mut net, 0, &makes, 8);
		net.announce(0);
		assert!(net.settle(4));
		let (ours, theirs) = (&net.nodes[1], &net.nodes[0]);
		assert_eq!((ours.chain.height(), ours.chain.base()), (8, 6));
		assert_eq!(bases(ours), [base_at(&net, 0, 6)]);
		assert_eq!(ours.chain.names().root(), theirs.chain.names().root());
		assert_eq!(ours.chain.outputs().root(), theirs.chain.outputs().root());
		// The roots, the one piece of the outputs, and the one piece
		// of the names: kept as the tops of the two trees, and the
		// two pieces.
		assert_eq!(sent(&net, "GET_STATE"), 3);
		assert_eq!((ours.pieces, ours.staged.named.len()), (3, 3));
		// What was kept is the names as they were after that block,
		// with every hash of their tree: before the name was handed
		// on.
		let (_, view) = theirs.chain.view_at(&base_at(&net, 0, 6)).unwrap();
		assert_eq!(view.record(&later.name), Some(records[0]));
		let kept: Vec<(u128, name::Record)> = (ours.staged.named.iter())
			.map(|(place, record)| (*place, *record))
			.collect();
		assert_eq!(kept, view.range(0, u128::MAX));
		let whole: BTreeMap<(usize, u128), Digest> = (view.minded().1.into_iter())
			.filter_map(|(at, hash)| Some((at, hash?)))
			.collect();
		assert_eq!(ours.staged.naming, whole);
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

	/// A chain of six blocks with their proofs, among `nodes` nodes,
	/// in which a name is committed to and then revealed: with its
	/// record.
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
		for (memo, operation) in [(1, commit), (2, reveal)] {
			let with = Transaction {
				operations: vec![operation],
				..reward(memo)
			};
			grow_proven_of(&mut net, 0, &makes, vec![with]);
		}
		for memo in 3..=6 {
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
			let target = net.nodes[0].chain.at(4).unwrap();
			match &answered(net, 0, 1, state(target, piece))[..] {
				[] => None,
				[Message::Part { bytes, .. }] => Some(bytes.clone()),
				_ => panic!("not one part"),
			}
		};
		let hash = |bytes: &Vec<u8>| check_of(bytes);
		let (mut net, record) = proven_named(2);
		let target = net.nodes[0].chain.at(4).unwrap();
		let (next, roots, parts) = roots_from(&given(&mut net, ROOTS).unwrap()).unwrap();
		let names = net.nodes[0].chain.names().root();
		assert_eq!(parts, [((128, 0), names)]);
		let place = record.name.place();
		let piece = given(&mut net, NAMED).unwrap();
		assert_eq!(named_from((128, 0), &piece), Some(vec![(place, record)]));
		assert_eq!(given(&mut net, NAMED | 1), None);

		// A peer that gives roots whose part of the names is of
		// another tree: the node begins from nothing of them, keeps
		// nothing, and comes to apply every block.
		let bytes = roots_bytes(next, &roots, &[((128, 0), [7; 32])]);
		let served = (state_id(&target), hash(&bytes), bytes);
		net.nodes[0].sync.state_served.push_front(served);
		net.announce(0);
		assert!(net.settle(3));
		let ours = &net.nodes[1];
		assert_eq!((ours.chain.height(), ours.chain.base()), (6, 0));
		assert!(bases(ours).is_empty() && ours.pieces == 0);
		assert_eq!(ours.chain.names().record(&record.name), Some(record));

		// A peer that gives the roots, and names that are not those
		// of their part: another record, or bytes that are no piece.
		// The node asks again, and with no other peer to ask, comes
		// to apply every block. What it kept meanwhile is kept no
		// longer.
		let other = named("alice", [2; 32]);
		for bytes in [named_bytes(&[(place, other)]), vec![1; 2000]] {
			let (mut net, _) = proven_named(2);
			let served = (piece_id(&target, NAMED), hash(&bytes), bytes);
			net.nodes[0].sync.state_served.push_front(served);
			net.announce(0);
			assert!(net.settle(3));
			let ours = &net.nodes[1];
			assert_eq!((ours.chain.height(), ours.chain.base()), (6, 0));
			assert!(bases(ours).is_empty() && ours.pieces > 0);
			assert_eq!(ours.staged, Staged::default());
			assert_eq!(ours.chain.names().record(&record.name), Some(record));
		}

		// With another peer that has that chain, it asks that one for
		// the names: and begins from the block.
		let (mut net, _) = proven_named(3);
		let bytes = named_bytes(&[(place, other)]);
		let served = (piece_id(&target, NAMED), hash(&bytes), bytes);
		net.nodes[0].sync.state_served.push_front(served);
		net.announce(0);
		assert!(net.settle(10));
		let ours = &net.nodes[1];
		assert_eq!((ours.chain.height(), ours.chain.base()), (6, 4));
		assert_eq!(bases(ours), [target]);
		assert_eq!(ours.staged.named.get(&place), Some(&record));
		assert_eq!(ours.chain.names().root(), names);
		assert_eq!(ours.chain.names().in_mind(), 0);
	}

	#[test]
	fn sync_waits_for_headers() {
		// A node with nothing asks for no block while headers that it
		// did not know are still coming: it may be far behind, and
		// then asks for none of the first. But a peer that has only
		// said that it has more, and sent none, keeps nothing waiting.
		let seek = |came: Option<u64>| Seek {
			next: 1,
			until: 0,
			back: 4,
			asked: NOW,
			tries: 0,
			came,
			early: BTreeMap::new(),
		};
		let (mut net, ..) = proven(3, true);
		net.nodes[1].sync.seeks.insert(addr(7), seek(None));
		net.announce(0);
		net.deliver();
		assert!(net.nodes[1].sync.seeks.contains_key(&addr(7)));
		assert_eq!(net.nodes[1].chain.height(), 3);
		// One whose headers have just come is waited for: for as long
		// as they are asked for again after, and no longer.
		let (mut net, ..) = proven(3, true);
		net.nodes[1].sync.seeks.insert(addr(7), seek(Some(NOW)));
		net.announce(0);
		net.deliver();
		let ours = &net.nodes[1];
		assert!(ours.chain.header(&net.nodes[0].chain.best()).is_some());
		assert!(ours.chain.height() == 0 && ours.sync.fetches.is_empty());
		assert!(net.settle(4));
		assert_eq!(net.nodes[1].chain.height(), 3);
		// A node that is never to begin from a proof waits for none.
		let (mut net, ..) = proven(3, true);
		net.nodes[1].sync.point = 0;
		net.nodes[1].sync.seeks.insert(addr(7), seek(Some(NOW)));
		net.announce(0);
		net.deliver();
		assert_eq!(net.nodes[1].chain.height(), 3);
	}

	#[test]
	fn sync_begins_not() {
		// A peer that gives roots that are not those of the outputs
		// after the block: the node begins from nothing of them, and
		// keeps nothing. It asks again, and after some times applies
		// every block, as it would have. So with bytes that are no
		// roots, and bytes that are not of the hash that they were
		// said to have.
		let other = roots_bytes(0, &[], &[]);
		let hash = |bytes: &Vec<u8>| check_of(bytes);
		let none = vec![1; 2000];
		for (bytes, hash) in [
			(other.clone(), hash(&other)),
			(none.clone(), hash(&none)),
			(none.clone(), [7; 8]),
		] {
			let (mut net, ..) = proven(6, true);
			let target = net.nodes[0].chain.at(4).unwrap();
			let served = (state_id(&target), hash, bytes);
			net.nodes[0].sync.state_served.push_front(served);
			net.announce(0);
			assert!(net.settle(3));
			let ours = &net.nodes[1];
			assert_eq!((ours.chain.height(), ours.chain.base()), (6, 0));
			assert!(ours.sync.quick_tries == 0 && ours.sync.quick_off > NOW);
			assert!(bases(ours).is_empty() && ours.pieces == 0);
			assert_eq!(
				ours.chain.outputs().root(),
				net.nodes[0].chain.outputs().root()
			);
		}

		// A peer that gives the roots, and a piece that is not what
		// its root says: outputs that are not those, or bytes that are
		// no piece. The node asks for the piece again, and with no
		// other peer to ask, comes to apply every block. What it kept
		// meanwhile is kept no longer.
		for bytes in [piece_bytes(0, &[]), vec![1; 2000]] {
			let (mut net, ..) = proven(6, true);
			let target = net.nodes[0].chain.at(4).unwrap();
			let served = (piece_id(&target, 0), hash(&bytes), bytes);
			net.nodes[0].sync.state_served.push_front(served);
			net.announce(0);
			assert!(net.settle(3));
			let ours = &net.nodes[1];
			assert_eq!((ours.chain.height(), ours.chain.base()), (6, 0));
			assert!(ours.sync.quick_tries == 0 && ours.sync.quick_off > NOW);
			assert!(bases(ours).is_empty() && ours.pieces > 0);
			assert_eq!(ours.staged, Staged::default());
			assert!(matches!(
				ours.kept.last(),
				Some(Keep::Unstage) | Some(Keep::State(_))
			));
		}

		// With another peer that has that chain, it asks that one for
		// the piece: and begins from the block, the rest of what came
		// being kept as it was.
		let (mut net, ..) = proven_among(3, 6, true);
		let target = net.nodes[0].chain.at(4).unwrap();
		let bytes = piece_bytes(0, &[]);
		let served = (piece_id(&target, 0), hash(&bytes), bytes);
		net.nodes[0].sync.state_served.push_front(served);
		net.announce(0);
		assert!(net.settle(10));
		let ours = &net.nodes[1];
		assert_eq!((ours.chain.height(), ours.chain.base()), (6, 4));
		assert_eq!((bases(ours), ours.sync.quick_tries), (vec![target], 0));
		assert_eq!(ours.staged.records.len(), 4);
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
		assert_eq!(
			(node.chain.base(), node.pieces, node.sync.emitted),
			(0, 2, 2)
		);
		node.sync.staged(node.staged.under(), 1);
		let outcome = node.sync.tick(&mut node.chain, &node.pool, &peers, net.now);
		assert!(!outcome.moved && node.chain.base() == 0);
		node.sync.staged(node.staged.under(), 2);
		let outcome = node.sync.tick(&mut node.chain, &node.pool, &peers, net.now);
		assert!(outcome.moved && node.chain.base() == 4);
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
		assert_eq!(top_nodes(&roots).0, chain.outputs().root());
		// With no names: no part of their tree, whose root is that
		// of a tree with no leaf.
		let none = named_top(&parts).0;
		assert_eq!((parts.len(), none), (0, Names::new().root()));
		assert!(chain.states(&at(&net, 5), next, &top_nodes(&roots).0, &none));
		assert!(!chain.states(&at(&net, 4), next, &top_nodes(&roots).0, &none));
		assert!(!chain.states(&at(&net, 5), next + 1, &top_nodes(&roots).0, &none));
		assert!(!chain.states(&at(&net, 5), next, &top_nodes(&roots).0, &[9; 32]));
		assert!(!chain.states(&[9; 32], next, &top_nodes(&roots).0, &none));
		assert_eq!(asked(&mut net, 1, 5, NAMED), None);
		// And the piece: the outputs, which are of that root.
		let piece = asked(&mut net, 1, 5, 0).unwrap();
		assert_eq!(piece.len(), 2 + 66 * 5);
		let records = piece_from(0, &piece).unwrap();
		assert_eq!(records, net.nodes[0].chain.outputs().records());
		assert_eq!(piece_nodes(0, &records).0, roots[0]);
		assert_eq!(asked(&mut net, 1, 5, 1), None);
		// Those after the block before: as they were then.
		let fourth = asked(&mut net, 1, 4, 0).unwrap();
		assert_eq!(piece_from(0, &fourth).unwrap(), records[..4]);
		let fourth_roots = asked(&mut net, 1, 4, ROOTS).unwrap();
		let (next, roots, _) = roots_from(&fourth_roots).unwrap();
		assert_eq!(next, 4);
		let chain = &net.nodes[0].chain;
		assert!(chain.states(&at(&net, 4), 4, &top_nodes(&roots).0, &none));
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
		net.nodes[0].sync.state_served.clear();
		assert_eq!(asked(&mut net, 1, 5, ROOTS), Some(was));
		assert_eq!(asked(&mut net, 1, 4, 0), Some(fourth));
		assert_eq!(asked(&mut net, 1, 4, ROOTS), Some(fourth_roots));
		let sixth = asked(&mut net, 1, 6, 0).unwrap();
		assert_eq!(piece_from(0, &sixth).unwrap().len(), 6);
		// Of so many are they kept as they were asked for, and of no
		// more: and the outputs after so many blocks in view.
		let served = &net.nodes[0].sync;
		assert_eq!((served.state_served.len(), served.views.len()), (4, VIEWS));
		for piece in 1..40 {
			let id = piece_id(&next, piece);
			net.nodes[0]
				.sync
				.state_served
				.push_front((id, [0; 8], Vec::new()));
		}
		assert!(asked(&mut net, 1, 6, ROOTS).is_some());
		assert_eq!(net.nodes[0].sync.state_served.len(), STATES_SERVED);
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
			let gone = Sync::fell_short(&mut links, &mut fetch, came);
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
		let fetch = &net.nodes[1].sync.fetches[&id];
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
		assert_eq!(net.nodes[1].sync.fetches[&id].tries, 1);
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
		let peer = addr(0);
		let check = check_of(bytes);
		let mut links: HashMap<SocketAddr, Link> = HashMap::new();
		let mut fetches: Vec<Option<Fetch>> = Vec::new();
		let (mut begun, mut done) = (0, 0);
		// Askings on their way to the peer, and parts on their way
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
			// As many are asked for together as may be.
			while begun < count && fetches.iter().flatten().count() < together {
				fetches.push(Some(Fetch::new(peer, fetches.len() as u64 + 1, now)));
				begun += 1;
			}
			let sharing = fetches.iter().flatten().count().max(1) as u16;
			let window = |links: &HashMap<SocketAddr, Link>| {
				let window = links.get(&peer).map_or(WINDOW_FIRST, Link::most);
				(window / sharing).max(WINDOW_LEAST)
			};
			// What is to be asked for now: of the things just begun,
			// and of those whose asking is over.
			let mut asking = Vec::new();
			for (at, fetch) in fetches.iter_mut().enumerate() {
				let Some(held) = fetch else {
					continue;
				};
				let link = links.get(&peer).copied().unwrap_or_default();
				if held.awaited.is_empty() && held.left == 0 && held.whole.is_none() {
					asking.push(at);
				} else if held.over(&link, now) {
					let came = held.came;
					crawl.silent += usize::from(came == 0);
					match Sync::fell_short(&mut links, held, came) {
						// Let go: and asked for anew, as of a peer that
						// is the only one.
						true => {
							crawl.gone += 1;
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
				let Some(fetch) = fetches[of].as_mut().filter(|fetch| fetch.is_tagged(tag)) else {
					continue;
				};
				let link = links.entry(peer).or_default();
				let whole = (check, length);
				let came = fetch.place_of(link, tag as u16, whole, index, bytes, now, u32::MAX);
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
				let share = window(&links);
				if let Some(fetch) = fetches[at].as_mut() {
					let runs = fetch.round(share, now);
					asked.push_back((micros + delay, fetch.tagged(), runs));
					crawl.askings += 1;
				}
			}
			// The peer: what it is asked for, it sends, all at once.
			while asked.front().is_some_and(|(at, ..)| *at <= micros) {
				let (came, tag, runs) = asked.pop_front().expect("one that is there");
				let of = |fetch: &Option<Fetch>| {
					fetch.as_ref().is_some_and(|fetch| fetch.is_tagged(tag))
				};
				let Some(of) = fetches.iter().position(of) else {
					continue;
				};
				let mut outcome = Outcome::default();
				parts_of(&mut outcome, (peer, [0; 16]), (tag, check), bytes, &runs);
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
		crawl.link = links.get(&peer).copied().unwrap_or_default();
		crawl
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
					crawl.gone == 0 && crawl.silent <= 4,
					"{} {}: {:?}",
					name,
					what,
					crawl
				);
				// And what is behind is fetched as fast as the way
				// carries it: within a twentieth.
				if *together > 1 {
					assert!(
						took <= ideal + ideal / 20 + 2000,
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
		assert_eq!(net.nodes[1].sync.seeks[&addr(0)].early.len(), 2);
		// What was not asked for, or is past what was, is not kept.
		assert!(answered(&mut net, 1, 0, answer(70, &headers[4..8])).is_empty());
		assert!(answered(&mut net, 1, 2, answer(5, &headers[4..8])).is_empty());
		assert_eq!(net.nodes[1].sync.seeks[&addr(0)].early.len(), 2);
		// The first comes: all ten are taken, in their order, and
		// the blocks are asked for.
		let asked = answered(&mut net, 1, 0, answer(1, &headers[..4]));
		assert!(ids.iter().all(|id| net.nodes[1].chain.header(id).is_some()));
		assert!(!net.nodes[1].sync.seeks.contains_key(&addr(0)));
		assert!(
			asked
				.iter()
				.all(|message| matches!(message, Message::GetParts { .. }))
		);
		assert_eq!(asked.len(), FETCHES);
		// And no headers are asked for a second time.
		net.now += ASK_AGAIN;
		net.wake(1);
		assert_eq!(sent(&net, "GET_HEADERS"), 0);
	}
}
