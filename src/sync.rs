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
//! for at a time, each of one peer, in parts: the first run of parts
//! says how many bytes there are and what their hash is, and the rest
//! are asked for a run at a time. When all have come, and are the
//! bytes of that hash, they are given to the chain, which holds them
//! to the rules.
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
//! than it is set to catch up from by applying them (a week, unless
//! told); and when the best chain parted from its own before the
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

use crate::body;
use crate::chain::{Chain, Change, Invalid, Piece};
use crate::hash::{Digest, Domain, hash_in};
use crate::header::Header;
use crate::message::{
	Cookie, MAX_ASKED_HEADERS, MAX_ASKED_PARTS, MAX_HAVE, MAX_HEADERS, MOST_LENGTH, Message, ROOTS,
	part_len, parts,
};
use crate::name;
use crate::names::{self, Names};
use crate::outputs::{self, Outputs, Record, Under};
use crate::pool::Pool;
use crate::tree;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::sync::{Arc, OnceLock};

/// How long what was asked for is waited for before it is asked for
/// again, in milliseconds.
pub const ASK_AGAIN: u64 = 2_000;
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
/// The most bytes that a transaction is, as it is asked for.
pub const LOOSE_MOST: u32 = 1 << 18;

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
}

/// The transactions of a block, as they are being asked of a peer.
struct Fetch {
	peer: SocketAddr,
	/// The hash of all the bytes, and how many there are: as the first
	/// part that came said.
	whole: Option<(Digest, u32)>,
	parts: Vec<Option<Vec<u8>>>,
	/// How many of the parts have been asked for, from the first.
	until: usize,
	asked: u64,
	tries: u32,
}

/// What a node does about the chain's messages.
#[derive(Default)]
pub struct Sync {
	seeks: HashMap<SocketAddr, Seek>,
	fetches: HashMap<Digest, Fetch>,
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
	served: Option<(Digest, Digest, Vec<u8>)>,
	/// The transactions that are being asked for, and those that wait
	/// to be, each with the peer that told of it.
	loose: HashMap<Digest, Fetch>,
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
	state_served: VecDeque<(Digest, Digest, Vec<u8>)>,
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

/// What came of a part that was put with the others of what is being
/// asked for.
enum Came {
	/// Nothing: it was not a part of that.
	Nothing,
	/// More are to come: and all that was asked for has, if this is
	/// set, so that the next run is to be asked for.
	More(bool),
	/// All of it has come.
	All,
}

/// Puts the part `index` with those of `fetch`, when the bytes are
/// said to have the hash `whole.0` and to be `whole.1` in all: which
/// is to be what the first part that came said, and no more than
/// `most`.
fn place(
	fetch: &mut Fetch,
	whole: (Digest, u32),
	index: u16,
	bytes: Vec<u8>,
	now: u64,
	most: u32,
) -> Came {
	if fetch.whole.is_none() && whole.1 <= most {
		fetch.whole = Some(whole);
		fetch.parts = vec![None; parts(whole.1) as usize];
	}
	if fetch.whole != Some(whole) {
		return Came::Nothing;
	}
	let Some(part) = fetch.parts.get_mut(usize::from(index)) else {
		return Came::Nothing;
	};
	*part = Some(bytes);
	(fetch.asked, fetch.tries) = (now, 0);
	if fetch.parts.iter().all(Option::is_some) {
		return Came::All;
	}
	let come = fetch.parts.iter().take_while(|part| part.is_some()).count();
	Came::More(come >= fetch.until)
}

/// Asks for the next run of the parts that have not come, of what is
/// being asked for under `id` among `fetches`.
fn ask(
	fetches: &mut HashMap<Digest, Fetch>,
	peers: &[(SocketAddr, Cookie)],
	id: &Digest,
	now: u64,
	outcome: &mut Outcome,
) {
	let Some(fetch) = fetches.get_mut(id) else {
		return;
	};
	let Some(echo) = echo(peers, &fetch.peer) else {
		fetches.remove(id);
		return;
	};
	let from = fetch.parts.iter().position(Option::is_none).unwrap_or(0);
	(fetch.until, fetch.asked) = (from + usize::from(MAX_ASKED_PARTS), now);
	let message = Message::GetParts {
		echo,
		id: *id,
		from: from as u16,
		count: MAX_ASKED_PARTS,
	};
	outcome.send.push((fetch.peer, message));
}

/// Sends `to.0`, with the echo `to.1`, the parts of `bytes` from the
/// part `first` on, as many as `count`, and as there are: as parts of
/// what is known by `of.0` and has the hash `of.1`.
fn parts_of(
	outcome: &mut Outcome,
	to: (SocketAddr, Cookie),
	of: (Digest, Digest),
	bytes: &[u8],
	first: u16,
	count: u8,
) {
	let length = bytes.len() as u32;
	for index in first..first.saturating_add(u16::from(count)) {
		let part = part_len(length, index);
		if part == 0 {
			break;
		}
		let at = usize::from(index) * crate::message::PART_LEN;
		let message = Message::Part {
			echo: to.1,
			id: of.0,
			hash: of.1,
			length,
			index,
			bytes: bytes[at..at + part].to_vec(),
		};
		outcome.send.push((to.0, message));
	}
}

/// The echo of a message to `to`: the last cookie that it gave this
/// node, if it is among `peers`.
fn echo(peers: &[(SocketAddr, Cookie)], to: &SocketAddr) -> Option<Cookie> {
	peers
		.iter()
		.find(|(addr, _)| addr == to)
		.map(|(_, cookie)| *cookie)
}

impl Sync {
	pub fn new() -> Self {
		Self::default()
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
		let message = Message::GetHeaders {
			echo,
			from: seek.next,
			count: MAX_ASKED_HEADERS,
		};
		outcome.send.push((peer, message));
	}

	/// Asks for the next run of the parts that have not come, of the
	/// block `id`.
	fn ask_parts(
		&mut self,
		peers: &[(SocketAddr, Cookie)],
		id: &Digest,
		now: u64,
		outcome: &mut Outcome,
	) {
		ask(&mut self.fetches, peers, id, now, outcome);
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
			let fetch = Fetch {
				peer,
				whole: None,
				parts: Vec::new(),
				until: 0,
				asked: now,
				tries: 0,
			};
			self.loose.insert(id, fetch);
			self.see(&id);
			ask(&mut self.loose, peers, &id, now, outcome);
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
		self.spurned.insert(*id, now.saturating_add(SPURN_FOR));
		self.failed.remove(id);
		self.unanswered.remove(id);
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
		let fetch = |peer: SocketAddr| Fetch {
			peer,
			whole: None,
			parts: Vec::new(),
			until: 0,
			asked: now,
			tries: 0,
		};
		if !chain.has(&target) && !self.fetches.contains_key(&target) {
			self.fetches.insert(target, fetch(peer));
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
			self.states.insert(id, fetch(of));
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
		let Some(fetch) = self.states.get_mut(id) else {
			return;
		};
		let Some(echo) = echo(peers, &fetch.peer) else {
			self.states.remove(id);
			self.pieces.remove(id);
			self.asking.remove(&piece);
			return;
		};
		let from = fetch.parts.iter().position(Option::is_none).unwrap_or(0);
		(fetch.until, fetch.asked) = (from + usize::from(MAX_ASKED_PARTS), now);
		let message = Message::GetState {
			echo,
			block: quick.target,
			piece,
			from: from as u16,
			count: MAX_ASKED_PARTS,
		};
		outcome.send.push((fetch.peer, message));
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
		let (_, (view, names)) = self.views.iter().find(|(of, _)| of == block)?;
		let pieces = view.next().div_ceil(1 << PIECE);
		if piece != ROOTS && piece & NAMED == 0 {
			let first = u64::from(piece) << PIECE;
			let records = view.range(first, first + (1 << PIECE));
			return (u64::from(piece) < pieces).then(|| piece_bytes(piece, &records));
		}
		// The parts that the names are given by: made once, by going
		// through the places of all of them, and kept.
		if !self.cuts.iter().any(|(of, _)| of == block) {
			let mut places = Vec::new();
			names.each(0, u128::MAX, &mut |place, _| places.push(place));
			self.cuts.truncate(CUTS - 1);
			self.cuts.push_front((*block, Arc::new(cut(&places))));
		}
		let (_, parts) = self.cuts.iter().find(|(of, _)| of == block)?;
		if piece == ROOTS {
			let root = |piece: u64| view.node(PIECE, piece).unwrap_or(empties()[PIECE]);
			let roots: Vec<Digest> = (0..pieces).map(root).collect();
			let hashed = |part: &Part| Some((*part, names.node(usize::from(part.0), part.1)?));
			let parts: Option<Parts> = parts.iter().map(hashed).collect();
			return Some(roots_bytes(view.next(), &roots, &parts?));
		}
		let (first, last) = span(*parts.get((piece & !NAMED) as usize)?);
		Some(named_bytes(&names.range(first, last)))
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
		whole: (Digest, Digest, u32),
		index: u16,
		bytes: Vec<u8>,
		now: u64,
		outcome: &mut Outcome,
	) {
		let (id, hash, length) = whole;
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
		match place(fetch, (hash, length), index, bytes, now, most) {
			Came::Nothing | Came::More(false) => return,
			Came::More(true) => return self.ask_state(peers, &id, now, outcome),
			Came::All => {}
		}
		let fetch = self.states.remove(&id).expect("a fetch that was found");
		self.pieces.remove(&id);
		self.asking.remove(&piece);
		let bytes: Vec<u8> = fetch.parts.into_iter().flatten().flatten().collect();
		let held = hash_in(Domain::Parts, &[&bytes]) == hash;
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
			None => self.piece_failed(now),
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
		if quick.left > 0 || *written < self.emitted || !chain.has(&quick.target) {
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
			(self.quick_tries, self.quick_off) = (0, now + SPURN_FOR);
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
		if self.fetches.len() >= FETCHES || peers.is_empty() {
			return;
		}
		let spurned = self.spurned(now);
		for id in chain.wanted(FETCHES, &spurned) {
			if self.fetches.len() >= FETCHES {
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
			let fetch = Fetch {
				peer,
				whole: None,
				parts: Vec::new(),
				until: 0,
				asked: now,
				tries: 0,
			};
			self.fetches.insert(id, fetch);
			self.ask_parts(peers, &id, now, outcome);
		}
	}

	/// What `chain` has forgotten is to be kept no longer: and has
	/// failed.
	fn forget(&mut self, chain: &mut Chain, now: u64, outcome: &mut Outcome) {
		for id in chain.forgotten() {
			self.fail(&id, now);
			outcome.keep.push(Keep::Forget(id));
		}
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
				let ahead = header.height > chain.height();
				if taken == Err(Invalid::Orphan) && ahead && !self.seeks.contains_key(&from) {
					let seek = Seek {
						next: chain.height() + 1,
						until: 0,
						back: 4,
						asked: now,
						tries: 0,
						came: None,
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
			Message::GetParts {
				id,
				from: first,
				count,
				..
			} => {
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
					let Some(bytes) = chain.block(&id).or_else(loose) else {
						return outcome;
					};
					self.served = Some((id, hash_in(Domain::Parts, &[&bytes]), bytes));
				}
				let (_, hash, bytes) = self.served.as_ref().expect("what was just made");
				parts_of(&mut outcome, (from, echo), (id, *hash), bytes, first, count);
			}
			Message::GetState {
				block,
				piece,
				from: first,
				count,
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
					let hash = hash_in(Domain::Parts, &[&bytes]);
					self.state_served.truncate(STATES_SERVED - 1);
					self.state_served.push_front((id, hash, bytes));
				}
				let served = self.state_served.iter().find(|served| served.0 == id);
				let (_, hash, bytes) = served.expect("what was just made");
				parts_of(&mut outcome, (from, echo), (id, *hash), bytes, first, count);
			}
			Message::Part {
				id,
				hash,
				length,
				index,
				bytes,
				..
			} if self.states.contains_key(&id) => {
				self.state_part(
					chain,
					peers,
					from,
					(id, hash, length),
					index,
					bytes,
					now,
					&mut outcome,
				);
			}
			Message::Part {
				id,
				hash,
				length,
				index,
				bytes,
				..
			} => match self.loose.get(&id).is_some_and(|fetch| fetch.peer == from) {
				true => self.loose_part(
					chain,
					pool,
					peers,
					from,
					(id, hash, length),
					index,
					bytes,
					now,
					&mut outcome,
				),
				false => self.part(
					chain,
					peers,
					from,
					(id, hash, length),
					index,
					bytes,
					now,
					&mut outcome,
				),
			},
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
		// Only what was asked for, and only the next of it: what comes
		// before its turn is asked for again when its turn comes.
		if self.seeks.get(&from).is_none_or(|seek| seek.next != first) {
			return;
		}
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
					return;
				}
				Err(_) => {
					self.seeks.remove(&from);
					return;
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
		} else if seek.next >= seek.until {
			self.ask_headers(peers, from, now, outcome);
		}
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
		whole: (Digest, Digest, u32),
		index: u16,
		bytes: Vec<u8>,
		now: u64,
		outcome: &mut Outcome,
	) {
		let (id, hash, length) = whole;
		// Only of what is being asked of that peer.
		let Some(fetch) = self.fetches.get_mut(&id).filter(|fetch| fetch.peer == from) else {
			return;
		};
		match place(
			fetch,
			(hash, length),
			index,
			bytes,
			now,
			body::BLOCK_MOST as u32,
		) {
			Came::Nothing | Came::More(false) => return,
			Came::More(true) => return self.ask_parts(peers, &id, now, outcome),
			Came::All => {}
		}
		// All of it: which is to be the bytes of that hash, and the
		// transactions of the block.
		let fetch = self.fetches.remove(&id).expect("a fetch that was found");
		let bytes: Vec<u8> = fetch.parts.into_iter().flatten().flatten().collect();
		let held = hash_in(Domain::Parts, &[&bytes]) == hash;
		let was = chain.best();
		let taken = held.then(|| chain.take_packed(&id, &bytes));
		// The chain may be at another block though a block on the way
		// did not hold: as far as the blocks before that one.
		outcome.moved = chain.best() != was;
		// What the chain has of it is to be kept: though another block,
		// which waited, did not hold when this one came. What the
		// chain forgot, it tells of: and what was no block at all, or
		// not the bytes that it was said to be, has failed.
		let none = matches!(taken, None | Some(Err(Invalid::Malformed)));
		match chain.has(&id) {
			true => {
				outcome.keep.push(Keep::Body(id, bytes));
				self.source.remove(&id);
			}
			false if none => self.fail(&id, now),
			false => {}
		}
		self.forget(chain, now, outcome);
	}

	/// Takes the part `index` of the transaction `whole.0`, likewise:
	/// which, when all of it has come, is taken into the pool if it
	/// would hold in the next block, and the other peers told of.
	#[allow(clippy::too_many_arguments)]
	fn loose_part(
		&mut self,
		chain: &Chain,
		pool: &mut Pool,
		peers: &[(SocketAddr, Cookie)],
		from: SocketAddr,
		whole: (Digest, Digest, u32),
		index: u16,
		bytes: Vec<u8>,
		now: u64,
		outcome: &mut Outcome,
	) {
		let (id, hash, length) = whole;
		let Some(fetch) = self.loose.get_mut(&id) else {
			return;
		};
		match place(fetch, (hash, length), index, bytes, now, LOOSE_MOST) {
			// One that is more than a transaction may be is asked
			// for no longer.
			Came::Nothing if fetch.whole.is_none() => drop(self.loose.remove(&id)),
			Came::Nothing | Came::More(false) => {}
			Came::More(true) => ask(&mut self.loose, peers, &id, now, outcome),
			Came::All => {
				let fetch = self.loose.remove(&id).expect("a fetch that was found");
				let bytes: Vec<u8> = fetch.parts.into_iter().flatten().flatten().collect();
				// The bytes of that hash: and one transaction, of that
				// id.
				let held = hash_in(Domain::Parts, &[&bytes]) == hash;
				let all = held.then(|| body::decode(&bytes)).flatten();
				let one = all.and_then(|mut all| (all.len() == 1).then(|| all.remove(0)));
				let one = one.filter(|transaction| transaction.id() == id);
				let taken = one.map(|transaction| {
					let state = (chain.outputs(), chain.names());
					pool.take(transaction, state, chain.height() + 1)
				});
				if matches!(taken, Some(Ok(_))) {
					outcome.pooled.push(id);
					outcome.send.extend(self.have(&[id], peers, Some(from)));
				}
			}
		}
		self.pursue_loose(peers, now, outcome);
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
		// Headers that have not come.
		let late = |asked: u64| now.saturating_sub(asked) >= ASK_AGAIN;
		let seeking: Vec<SocketAddr> = self
			.seeks
			.iter()
			.filter(|(_, seek)| late(seek.asked))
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
		// And parts.
		let fetching: Vec<Digest> = self
			.fetches
			.iter()
			.filter(|(_, fetch)| late(fetch.asked))
			.map(|(id, _)| *id)
			.collect();
		for id in fetching {
			let fetch = self.fetches.get_mut(&id).expect("a fetch that was found");
			fetch.tries += 1;
			match fetch.tries > TRIES {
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
		let asked: Vec<Digest> = self
			.loose
			.iter()
			.filter(|(_, fetch)| late(fetch.asked))
			.map(|(id, _)| *id)
			.collect();
		for id in asked {
			let fetch = self.loose.get_mut(&id).expect("a fetch that was found");
			fetch.tries += 1;
			match fetch.tries > TRIES {
				true => drop(self.loose.remove(&id)),
				false => ask(&mut self.loose, peers, &id, now, outcome),
			}
		}
		// And the outputs that a node is to begin from. Roots that do
		// not come are not to be had of that peer, and the node looks
		// for a block to begin from again. A piece that does not come
		// is asked for of another.
		let asked: Vec<Digest> = self
			.states
			.iter()
			.filter(|(_, fetch)| late(fetch.asked))
			.map(|(id, _)| *id)
			.collect();
		for id in asked {
			let Some(fetch) = self.states.get_mut(&id) else {
				continue;
			};
			fetch.tries += 1;
			let piece = self.pieces.get(&id).copied();
			match (fetch.tries > TRIES, piece) {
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
		self.pursue_loose(peers, now, outcome);
		self.pursue(chain, peers, now, outcome);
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
}

#[cfg(test)]
mod test {
	use crate::chain::test::Stamped;
	use crate::chain::{Block, COIN, Chain, Network, Piece, Proofs};
	use crate::hash::{Digest, Domain, hash_in};
	use crate::message::{Cookie, Message, ROOTS};
	use crate::name::{self, Name, Op};
	use crate::names::{self, Names};
	use crate::outputs::{self, Outputs, Record, Under};
	use crate::payment::{Input, Output, Transaction, commitment};
	use crate::pool::{Pool, Unwanted};
	use crate::signature::Secret;
	use crate::sync::{
		ASK_AGAIN, ASKS, Coming, FETCHES, Keep, LOOSE_FETCHES, LOOSE_MOST, NAMED, NAMES_A_PIECE,
		Outcome, PIECE, Part, Parts, SPURN_FOR, STATES_SERVED, Seek, Sync, TELL_EVERY, TRIES,
		VIEWS, cut, cut_by, named_bytes, named_from, named_nodes, named_top, piece_bytes,
		piece_from, piece_id, piece_nodes, roots_bytes, roots_from, span, state_id, top_nodes,
	};
	use crate::target::{Schedule, Target};
	use crate::tree::Tree;
	use crate::work::Params;
	use std::collections::{BTreeMap, VecDeque};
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
				pool: Pool::new(),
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
		fn act(&mut self, at: usize, outcome: Outcome) {
			for (to, message) in outcome.send {
				// As it goes on the wire, and is read from it.
				let read = Message::decode(&message.encode()).unwrap();
				assert_eq!(read, message);
				assert!(message.encode().len() < 1200);
				self.count += 1;
				self.names.push(read.name());
				if !(self.lost)(self.count) {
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
				self.act(to, outcome);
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
			vec![spending(&(0..14).collect::<Vec<u64>>()), reward(15)],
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
		let parts = |id: Digest, from: u16, count: u8| Message::GetParts {
			echo: [0; 16],
			id,
			from,
			count,
		};
		assert_eq!(answered(&mut net, 0, 1, parts(ids[4], 0, 16)).len(), 1);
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
		let part = |hash: Digest| Message::Part {
			echo: [0; 16],
			id,
			hash,
			length: 5,
			index: 0,
			bytes: vec![0; 5],
		};
		assert!(answered(&mut net, 1, 0, part([1; 32])).is_empty());
		// With the header told of, its block is asked of the node that
		// told: and parts from another are not taken, nor parts of
		// another thing than the first part said.
		let tip = Message::Tip {
			echo: [0; 16],
			header,
		};
		let asked = answered(&mut net, 1, 0, tip);
		assert!(matches!(asked[..], [Message::GetParts { from: 0, .. }]));
		answered(&mut net, 1, 2, part([1; 32]));
		assert!(net.nodes[1].sync.fetches[&id].whole.is_none());
		// Bytes that are not of the hash that they were said to have
		// are no block: it has failed once, and is asked for again.
		let again = answered(&mut net, 1, 0, part([1; 32]));
		assert!(matches!(again[..], [Message::GetParts { from: 0, .. }]));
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
		// The node that has them sends, for the first, the
		// transactions of another block: which are transactions, and
		// of the hash that it says, and not that block's.
		let wrong = crate::body::pack(&[reward(9)], &[]);
		let hash = crate::hash::hash_in(crate::hash::Domain::Parts, &[&wrong]);
		let part = Message::Part {
			echo: [0; 16],
			id: first,
			hash,
			length: wrong.len() as u32,
			index: 0,
			bytes: wrong,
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
			answered(&mut net, 1, 0, part.clone());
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
				.all(|message| matches!(message, Message::GetParts { from: 0, .. }))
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
	fn sync_relay_refuses() {
		// What comes as a transaction and is none: bytes that are not
		// of the hash that they were said to have, that are no
		// transaction, that are two, or one of another id; and one of
		// more bytes than a transaction may be. None is taken, and
		// none is told of.
		let spend = spending(&[0]);
		let other = spending(&[1]);
		let bytes_of = |all: &[Transaction]| crate::body::encode(all);
		let hash_of = |bytes: &[u8]| crate::hash::hash_in(crate::hash::Domain::Parts, &[bytes]);
		let cases: Vec<(Vec<u8>, Option<Digest>)> = vec![
			(bytes_of(std::slice::from_ref(&spend)), Some([9; 32])),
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
			let mut sent = Vec::new();
			for (index, part) in bytes.chunks(1024).enumerate() {
				let part = Message::Part {
					echo: [0; 16],
					id,
					hash,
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
			id,
			hash: [1; 32],
			length: LOOSE_MOST + 1,
			index: 0,
			bytes: vec![0; 1024],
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
			id,
			hash: hash_of(&bytes),
			length: bytes.len() as u32,
			index: 0,
			bytes: bytes[..1024].to_vec(),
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
		for (index, part) in bytes.chunks(1024).enumerate() {
			let part = Message::Part {
				echo: [0; 16],
				id,
				hash: hash_of(&bytes),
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
		// The roots, the first piece in five askings of sixteen parts,
		// and the second in one: kept as the top of the tree and the
		// two pieces.
		assert_eq!(sent(&net, "GET_STATE"), 1 + 5 + 1);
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
			from: 0,
			count: 16,
		};
		let given = |net: &mut Net, piece: u32| {
			let target = net.nodes[0].chain.at(4).unwrap();
			match &answered(net, 0, 1, state(target, piece))[..] {
				[] => None,
				[Message::Part { bytes, .. }] => Some(bytes.clone()),
				_ => panic!("not one part"),
			}
		};
		let hash = |bytes: &Vec<u8>| hash_in(Domain::Parts, &[bytes]);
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
		let hash = |bytes: &Vec<u8>| hash_in(Domain::Parts, &[bytes]);
		let none = vec![1; 2000];
		for (bytes, hash) in [
			(other.clone(), hash(&other)),
			(none.clone(), hash(&none)),
			(none.clone(), [7; 32]),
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
			from: 0,
			count: 16,
		};
		let bytes = |messages: Vec<Message>| -> Option<(Digest, Vec<u8>)> {
			match &messages[..] {
				[] => None,
				[Message::Part { id, bytes, .. }] => Some((*id, bytes.clone())),
				_ => panic!("not one part"),
			}
		};
		let at = |net: &Net, height: u32| net.nodes[0].chain.at(height).unwrap();
		let asked = |net: &mut Net, from: usize, height: u32, piece: u32| {
			let block = at(net, height);
			let (id, bytes) = bytes(answered(net, 0, from, state(block, piece)))?;
			let by = match piece {
				ROOTS => state_id(&block),
				piece => piece_id(&block, piece),
			};
			assert_eq!(id, by);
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
				.push_front((id, [0; 32], Vec::new()));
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
}
