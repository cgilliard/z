//! The consensus file: which relays the network's messages go by, as
//! the miners vote for it in their blocks' leaves.
//!
//! Nothing here is a rule of the chain. A block is valid whatever its
//! miner votes for, or if it votes for nothing, and a node that goes by
//! the chain alone never counts a vote. What is decided here is what
//! the layer over the chain goes by: the onion routing, and the
//! payments that are made through it.
//!
//! # The file
//!
//! A consensus file is text ([`File::parse`]): a directive to a line,
//! `#` and what follows it on a line a comment, blank lines nothing.
//! The first directive is the mode: `mode init`, in which there are no
//! relays and the seeds stand in for them, or `mode onion`, in which
//! the relays that it lists carry the traffic. A relay is listed as
//! `relay ID HOST:PORT`: its id, the address of its wallet (`tab1…`,
//! [`crate::address`]), whose key it relays by, and
//! where it is, an IPv4 address or a name to look up, and a port. An
//! onion file lists from [`MIN_RELAYS`] to [`MAX_RELAYS`], none twice;
//! every relay serves in any role. A directive that is not known is
//! passed over, so that a file may say more to a later node than to
//! this one. A file is [`MOST`] bytes at the most, and is known by its
//! hash ([`file_hash`]).
//!
//! # The vote
//!
//! A miner votes for a file by setting leaf [`VOTE`] of its blocks'
//! leaves ([`crate::auxiliary`]) to the file's hash. A block whose
//! miner's bytes are zero votes for nothing; so does one whose leaf is
//! zero. A block whose leaves are not had has a vote that is not known.
//!
//! The file in force changes only at a boundary, a height that is a
//! multiple of [`EPOCH`], and is decided by the votes of the
//! [`WINDOW`] blocks that end there. If more than half the window's
//! blocks voted, for whatever file, the file in force is the most
//! voted of those that are had and are files, a tie going to the one
//! voted for last ([`Current::decide`]). If no more than half voted,
//! or no file voted for is one, nothing is in force, and the network
//! is in init mode: so it is those who make most of the blocks who say
//! which relays there are, and the few blocks of somebody else's while
//! nobody votes say nothing. A vote for `mode init` is a vote like any
//! other, and wins like any other.
//!
//! A node that lacks a file that could be in force, or the votes of
//! blocks that could change the count, does not decide at once
//! ([`Current::undecided`]). It keeps to what it went by, asks for
//! what it lacks, and says so: not every node has every block's leaves
//! and every file the moment the boundary comes. But it waits so only
//! for [`WAIT`] blocks from the boundary, by the chain's height and not
//! by its own clock. From then on it goes by what it has: a vote it has
//! not counts for nothing, as a block that voted for nothing does, and
//! a file it has not counts as no file, as one that is not a file does.
//! What a peer keeps back to itself, leaves or a file, then says no
//! more than its miner could have said openly by voting for nothing or
//! for what is no file; and every node, however long it has run, or if
//! it began a moment ago, decides by the same rule from the chain and
//! what it has, and not from what it went by before. What one node has
//! and another has not yet, each gives to whoever asks, and asks for
//! again and again, so that they come to have the same, and to decide
//! the same: what comes late is counted when it comes.
//!
//! When the file in force changes, not every node has the block that
//! decided it at the same moment: the one before stands too, for
//! [`GRACE`] blocks from the boundary, and from [`SWITCH`] blocks on
//! the new one is preferred. What is decided when the wait is over,
//! at [`WAIT`], is so too: the old one still stands beside it, and the
//! new one is preferred from then, as it would have been. What changes
//! later what was decided at the same boundary, as votes or a file that
//! came late do, changes it as a boundary at that height would: the one
//! before stands beside the new for [`GRACE`] blocks from that height,
//! and the new one is preferred from [`SWITCH`] blocks on. It is not let
//! go of at once, at a moment that whoever kept back what came late
//! chose.
//!
//! Nor is any file that went before it and still stands: a node keeps
//! every file whose grace has not ended ([`Consensus::before_files`]),
//! and not only the last. What changes again before the new one is
//! preferred brings in no file of its own to stand: none went by the
//! one that goes, and the one that was gone by before it stands on as
//! at a boundary at that height, the next preferred [`SWITCH`] blocks
//! from then. So whoever keeps back leaves to change what is in force
//! twice, or more, lets go of nothing sooner by it. As every file that
//! stands was preferred for [`SWITCH`] blocks before the next, and
//! stands [`GRACE`] blocks, no more than a few stand at once.
//!
//! When what comes late makes the change, it is from the height at
//! which it came to this node that the old file stands: what came late
//! is no part of the chain, and nothing in the chain says when it came.
//! So nodes differ in it by as long as what came late took to go from
//! one to the next: each, as it comes to it, has the old file stand
//! for [`GRACE`] blocks from then. What each decides, from the same
//! votes and files, is the same.
//!
//! # What a node holds
//!
//! A node holds the files voted for in the window that decided what is
//! in force and in the window that runs now, the one in force, the one
//! before it while a change lasts, and the one it votes for itself. It
//! keeps them in its store, gives them to peers that ask (GET_PARTS, by
//! the file's hash), and lets go of the rest. It asks its peers for
//! those that it lacks in turn, the one asked for the fewest times
//! first, and of those the most voted ([`Consensus::wanted`]): so that a
//! hash that nobody has the file of, however voted for, does not keep
//! the rest from being asked for.

use crate::auxiliary::{self, Aux};
use crate::chain::Chain;
use crate::display;
use crate::error::Error;
use crate::hash::{Digest, Domain, hash_in};
use crate::store::{Store, Txn};
use std::collections::{HashMap, HashSet};
use std::fmt;

/// How many blocks votes are counted over: a day of them.
pub const WINDOW: u32 = auxiliary::WINDOW;
/// The file in force changes only at heights that are multiples of
/// this, decided by the window that ends there.
pub const EPOCH: u32 = WINDOW;
/// For how many blocks from a boundary `B` a change is made over: both
/// files stand from `B` to `B + GRACE - 2`, and the old one goes at
/// `B + GRACE - 1`.
pub const GRACE: u32 = 6;
/// From `B + SWITCH` on, the new file is preferred.
pub const SWITCH: u32 = 2;
/// For how many blocks from a boundary `B` a node waits for votes and
/// files that it lacks and that could change what is in force: from
/// `B + WAIT` on, it decides by what it has. The same as [`SWITCH`], so
/// that what is decided when the wait is over is preferred from when it
/// would have been, and the old file stands beside it as long.
pub const WAIT: u32 = SWITCH;
/// The most bytes that a file may be.
pub const MOST: usize = 1 << 20;
/// The most relays that a file may list, and the fewest that one of
/// onion mode may: so that a sender's three points to be reached at
/// are three.
pub const MAX_RELAYS: usize = 8192;
pub const MIN_RELAYS: usize = 3;
/// The leaf that a vote is.
pub const VOTE: usize = 0;

/// The table that files are kept in, by their hashes.
pub(crate) const TABLE: &str = "consensus";

/// The last boundary at or under `height`.
pub fn boundary(height: u32) -> u32 {
	height / EPOCH * EPOCH
}

/// What a file is known by, and voted for by: its hash.
pub fn file_hash(bytes: &[u8]) -> Digest {
	hash_in(Domain::Consensus, &[bytes])
}

/// The votes of a window of blocks.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Votes {
	/// Each file voted for, with its votes and the highest height that
	/// voted for it: the most votes first, then the most recent.
	pub counts: Vec<(Digest, u32, u32)>,
	/// The blocks of the window whose headers have leaves that are not
	/// had, so that their votes are not known: their ids and heights.
	pub missing: Vec<(Digest, u32)>,
	/// How many blocks the window has, and its first and last heights.
	pub blocks: u32,
	pub range: (u32, u32),
}

impl Votes {
	/// The count of `blocks`: each one's id, height, and vote, which is
	/// none where it is not known, and zero where it is for nothing.
	pub fn tally(
		range: (u32, u32),
		blocks: impl Iterator<Item = (Digest, u32, Option<Digest>)>,
	) -> Votes {
		let mut counts: Vec<(Digest, u32, u32)> = Vec::new();
		let (mut missing, mut count) = (Vec::new(), 0);
		for (id, height, vote) in blocks {
			count += 1;
			match vote {
				None => missing.push((id, height)),
				Some(vote) if vote == [0; 32] => {}
				Some(vote) => match counts.iter_mut().find(|counted| counted.0 == vote) {
					Some(counted) => {
						(counted.1, counted.2) = (counted.1 + 1, counted.2.max(height))
					}
					None => counts.push((vote, 1, height)),
				},
			}
		}
		counts.sort_by_key(|counted| std::cmp::Reverse((counted.1, counted.2)));
		Votes {
			counts,
			missing,
			blocks: count,
			range,
		}
	}

	/// How many votes were cast, for any file.
	pub fn cast(&self) -> u32 {
		self.counts.iter().map(|counted| counted.1).sum()
	}
}

/// The votes of the `window` blocks of `chain` that end at the height
/// `end`, from the first block on: each block's leaf [`VOTE`], where
/// `aux` has its leaves.
pub fn votes(chain: &Chain, aux: &Aux, end: u32, window: u32) -> Votes {
	let first = (end + 1).saturating_sub(window).max(1);
	let blocks = (first..=end).filter_map(|height| {
		let id = chain.at(height)?;
		let header = chain.header_at(height)?;
		let vote = match header.aux == [0; 32] {
			true => Some([0; 32]),
			false => aux.of(chain, &id).map(|leaves| leaves[VOTE]),
		};
		Some((id, height, vote))
	});
	Votes::tally((first, end), blocks)
}

/// Which mode a file puts the network in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
	/// No relays: the seeds stand in for them.
	Init,
	/// The relays that are listed carry the traffic.
	Onion,
}

impl fmt::Display for Mode {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		f.write_str(match self {
			Mode::Init => "init",
			Mode::Onion => "onion",
		})
	}
}

/// A relay of a file: its id, the hash of its key, and where it is, as
/// it is written (`HOST:PORT`, a name not looked up here).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Relay {
	pub id: Digest,
	pub addr: String,
}

/// A consensus file, as it is read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct File {
	pub mode: Mode,
	/// The relays, in the order of their ids, which is the order that
	/// they are chosen in: none, in init mode.
	pub relays: Vec<Relay>,
}

/// Why a file is not one. A line is numbered from one.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Invalid {
	TooLarge(usize),
	NotText,
	/// The first directive is not `mode init` or `mode onion`.
	NoMode,
	Mode(usize),
	/// A `relay` line that is not an id and an address.
	Relay(usize),
	Id(usize),
	Address(usize),
	Twice(usize),
	TooMany,
	TooFew(usize),
}

impl fmt::Display for Invalid {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		match self {
			Invalid::TooLarge(bytes) => write!(
				f,
				"{} bytes, of {} at the most",
				display::commas(*bytes as u64),
				display::commas(MOST as u64)
			),
			Invalid::NotText => f.write_str("not text (UTF-8)"),
			Invalid::NoMode => {
				f.write_str("the first directive is to be 'mode init' or 'mode onion'")
			}
			Invalid::Mode(line) => write!(f, "line {}: the mode is init or onion", line),
			Invalid::Relay(line) => write!(f, "line {}: a relay is 'relay ID HOST:PORT'", line),
			Invalid::Id(line) => write!(f, "line {}: a relay's id is an address, tab1…", line),
			Invalid::Address(line) => write!(f, "line {}: a relay's address is HOST:PORT", line),
			Invalid::Twice(line) => write!(f, "line {}: that relay is listed already", line),
			Invalid::TooMany => {
				write!(f, "more than {} relays", display::commas(MAX_RELAYS as u64))
			}
			Invalid::TooFew(count) => write!(
				f,
				"onion mode lists {} relays, of the {} it is to have at the least",
				count, MIN_RELAYS
			),
		}
	}
}

/// Whether `addr` is `HOST:PORT`: a name or an IPv4 address, and a
/// port. IPv6 is not spoken, so an address in brackets is not one.
fn address(addr: &str) -> bool {
	let Some((host, port)) = addr.rsplit_once(':') else {
		return false;
	};
	let named = |byte: u8| byte.is_ascii_alphanumeric() || byte == b'.' || byte == b'-';
	let host = !host.is_empty() && host.len() <= 253 && host.bytes().all(named);
	host && port.parse::<u16>().is_ok_and(|port| port != 0)
}

impl File {
	/// The file that `bytes` are, if they are one.
	pub fn parse(bytes: &[u8]) -> Result<File, Invalid> {
		if bytes.len() > MOST {
			return Err(Invalid::TooLarge(bytes.len()));
		}
		let text = std::str::from_utf8(bytes).map_err(|_| Invalid::NotText)?;
		let mut mode = None;
		let mut relays: Vec<Relay> = Vec::new();
		let mut ids = HashSet::new();
		for (at, line) in text.lines().enumerate() {
			let number = at + 1;
			let said = line.split('#').next().unwrap_or("").trim();
			let mut words = said.split_whitespace();
			let Some(directive) = words.next() else {
				continue;
			};
			let Some(mode) = mode else {
				if directive != "mode" {
					return Err(Invalid::NoMode);
				}
				mode = Some(match (words.next(), words.next()) {
					(Some("init"), None) => Mode::Init,
					(Some("onion"), None) => Mode::Onion,
					_ => return Err(Invalid::Mode(number)),
				});
				continue;
			};
			// What init mode says after its mode, and what is not
			// known, is passed over.
			if mode == Mode::Init || directive != "relay" {
				continue;
			}
			let (Some(id), Some(addr), None) = (words.next(), words.next(), words.next()) else {
				return Err(Invalid::Relay(number));
			};
			let id = crate::address::decode(id).ok_or(Invalid::Id(number))?;
			if !address(addr) {
				return Err(Invalid::Address(number));
			}
			if !ids.insert(id) {
				return Err(Invalid::Twice(number));
			}
			if relays.len() >= MAX_RELAYS {
				return Err(Invalid::TooMany);
			}
			let addr = addr.to_string();
			relays.push(Relay { id, addr });
		}
		let mode = mode.ok_or(Invalid::NoMode)?;
		if mode == Mode::Onion && relays.len() < MIN_RELAYS {
			return Err(Invalid::TooFew(relays.len()));
		}
		relays.sort_by_key(|relay| relay.id);
		Ok(File { mode, relays })
	}
}

/// Why a file voted for does not count.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Skip {
	/// It is not had: not yet.
	NotHeld,
	Invalid(Invalid),
	/// No more than half the window's blocks voted, for any file: as
	/// many as this were to.
	TooFew(u32),
}

impl fmt::Display for Skip {
	fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
		match self {
			Skip::NotHeld => f.write_str("not had"),
			Skip::Invalid(invalid) => write!(f, "no file: {}", invalid),
			Skip::TooFew(needed) => write!(f, "too few voted: {} of the window were to", needed),
		}
	}
}

/// What is in force, as the votes of a window decide.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Current {
	pub mode: Mode,
	/// The file in force, and its votes: none, if nothing is.
	pub winner: Option<(Digest, u32)>,
	pub file: Option<File>,
	/// The files voted for more than the winner (every one, if there is
	/// no winner) that do not count, the most voted first, and why: one
	/// that is not had is to be asked for, as it may yet win.
	pub skipped: Vec<(Digest, u32, Skip)>,
	/// By how many votes the winner leads the first voted for under it
	/// that could yet pass it, as many votes as that being missing: one
	/// that is a file, or that is not had. Of one that is had and is no
	/// file, nothing could. With no winner, none: any vote that is
	/// missing could make one.
	pub lead: u32,
}

impl Default for Current {
	fn default() -> Self {
		Current {
			mode: Mode::Init,
			winner: None,
			file: None,
			skipped: Vec::new(),
			lead: 0,
		}
	}
}

impl Current {
	/// How many of a window of `of` blocks are to vote, for any file,
	/// for one to be in force: more than half.
	pub fn needed(of: u32) -> u32 {
		of / 2 + 1
	}

	/// What the votes `votes` of a window of `of` blocks decide, when
	/// `held` gives the bytes of each file that is had.
	pub fn decide(
		votes: &Votes,
		of: u32,
		mut held: impl FnMut(&Digest) -> Option<Vec<u8>>,
	) -> Current {
		let mut skipped = Vec::new();
		let (needed, cast) = (Self::needed(of), votes.cast());
		for (at, &(hash, count, _)) in votes.counts.iter().enumerate() {
			match held(&hash).map(|bytes| File::parse(&bytes)) {
				None => skipped.push((hash, count, Skip::NotHeld)),
				Some(Err(invalid)) => skipped.push((hash, count, Skip::Invalid(invalid))),
				Some(Ok(_)) if cast < needed => skipped.push((hash, count, Skip::TooFew(needed))),
				Some(Ok(file)) => {
					// The lead is of the first under it that could pass it:
					// what is had and is no file never could.
					let rival = (votes.counts[at + 1..].iter())
						.find(|under| {
							held(&under.0).is_none_or(|bytes| File::parse(&bytes).is_ok())
						})
						.map_or(0, |under| under.1);
					return Current {
						mode: file.mode,
						winner: Some((hash, count)),
						file: Some(file),
						skipped,
						lead: count - rival,
					};
				}
			}
		}
		Current {
			skipped,
			..Current::default()
		}
	}

	/// What is still wanted before it is known what is in force, of the
	/// votes `votes` of a window of `of` blocks, if anything is: the
	/// files voted for that are not had and would be in force if they
	/// were files, and how many blocks' votes are missing where they
	/// could change which file has the most, or whether enough voted at
	/// all. None: it is known, whatever else is lacking.
	///
	/// Where no more than half the window could have voted, counting
	/// those whose votes are missing, nothing is in force and nothing
	/// is waited for: as when a network begins.
	///
	/// This is what is waited for: and that only for [`WAIT`] blocks from
	/// the boundary ([`Consensus::look`]).
	pub fn undecided(&self, votes: &Votes, of: u32) -> Option<(Vec<Digest>, u32)> {
		let (needed, cast, missing) = (Self::needed(of), votes.cast(), votes.missing.len() as u32);
		if cast + missing < needed {
			return None;
		}
		// Missing votes matter if they could bring the count to what is
		// needed, or take the first place from the winner: of whatever
		// under it could pass it, which is not what is no file, though
		// voted for more.
		let wanted = match missing > 0 && (cast < needed || self.lead <= missing) {
			true => missing,
			false => 0,
		};
		// A file not had counts once enough have voted: before that,
		// only the missing votes could make it count.
		let files: Vec<Digest> = match cast + wanted >= needed {
			true => self.unfetched().copied().collect(),
			false => Vec::new(),
		};
		(!files.is_empty() || wanted > 0).then_some((files, wanted))
	}

	/// The files to ask for: voted for more than the winner, and not
	/// had.
	pub fn unfetched(&self) -> impl Iterator<Item = &Digest> {
		let unheld = |skipped: &&(Digest, u32, Skip)| skipped.2 == Skip::NotHeld;
		self.skipped.iter().filter(unheld).map(|skipped| &skipped.0)
	}

	/// What is in force, as it is told: its mode and its file, if any.
	fn said(&self) -> String {
		match (&self.winner, &self.file) {
			(Some((hash, votes)), Some(file)) => format!(
				"{} mode, by the file {} of {} votes, with {} relays",
				file.mode,
				display::hex(&hash[..8]),
				votes,
				display::commas(file.relays.len() as u64)
			),
			_ => String::from("init mode, with no file in force"),
		}
	}
}

/// Puts the file `bytes` in the store, under its hash `hash`.
pub fn save(txn: &mut Txn, hash: &Digest, bytes: &[u8]) -> Result<(), Error> {
	txn.put(TABLE, hash, bytes)
}

/// Takes the file of the hash `hash` out of the store.
pub fn forget(txn: &mut Txn, hash: &Digest) -> Result<(), Error> {
	txn.delete(TABLE, hash)?;
	Ok(())
}

/// The hashes of the files that the store has.
pub fn load_held(store: &Store) -> Result<Vec<Digest>, Error> {
	let mut held = Vec::new();
	store.table(TABLE)?.scan(b"", &mut |key, _| {
		if let Ok(hash) = Digest::try_from(key) {
			held.push(hash);
		}
		true
	})?;
	Ok(held)
}

/// What is to be done of the files, as the node follows the votes.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Looked {
	/// What is to be said in the main log.
	pub said: Vec<String>,
	/// The files that are to be put in the store, with their hashes,
	/// and those that are to be taken out of it.
	pub keep: Vec<(Digest, Vec<u8>)>,
	pub drop: Vec<Digest>,
	/// The files that are wanted and are not had, the one to be asked
	/// for first first: to be asked of peers, as many as there is room
	/// for, each one that is then asked for told of
	/// ([`Consensus::asked`]).
	pub wanted: Vec<Digest>,
}

/// What a node has of the consensus: the files it holds, what is in
/// force, and the one before while a change lasts.
pub struct Consensus {
	/// The hashes of the files that are held: in the store, or on their
	/// way there, in which case they are here.
	held: HashSet<Digest>,
	coming: HashMap<Digest, Vec<u8>>,
	/// Files that came, and are to be kept, and that are to go.
	keep: Vec<(Digest, Vec<u8>)>,
	drop: Vec<Digest>,
	/// What is in force, and the boundary it was decided at.
	current: Current,
	at: u32,
	/// The boundary that last decided, while what is in force is known:
	/// the same as [`Consensus::at`] or later, the same file being
	/// decided again.
	decided_at: u32,
	/// The files before, and their hashes, while a change lasts: none
	/// for init mode. With the height that each change lasts from: the
	/// boundary, or the height at which what came late made it. The
	/// oldest first, the one gone by last last; each preferred over by
	/// [`SWITCH`] blocks from the one before it, so that no more than
	/// [`GRACE`] / [`SWITCH`] stand at once.
	before: Vec<(Option<(Digest, File)>, u32)>,
	/// What is lacking to know what is in force, as it was last said.
	lacking: Option<(Vec<Digest>, u32)>,
	/// The votes of the window that runs now, and of the one that
	/// decided.
	running: Votes,
	decided: Votes,
	/// The files voted for in the window that decided that are not had,
	/// and that could be in force if they were: as last counted.
	deciding: Vec<Digest>,
	/// How many times each file that is wanted has been asked for: the
	/// one asked for the fewest times is asked for next. Of the files
	/// voted for that are not had, and no others.
	asked: HashMap<Digest, u32>,
	/// Whether anything has been decided since the node started: the
	/// first decision is no change, if it is init mode.
	known: bool,
	/// What the votes were last counted at: the chain's last block,
	/// how often the leaves had changed, and how often the files.
	counted: Option<(Digest, u64, u64)>,
	changes: u64,
	/// Whether what is in force was put there by a test, and is not to be
	/// decided again by the votes.
	#[cfg(test)]
	forced: bool,
}

impl Consensus {
	/// With `held` for the hashes of the files that the store has.
	pub fn new(held: Vec<Digest>) -> Self {
		Consensus {
			held: held.into_iter().collect(),
			coming: HashMap::new(),
			keep: Vec::new(),
			drop: Vec::new(),
			current: Current::default(),
			at: 0,
			decided_at: 0,
			before: Vec::new(),
			lacking: None,
			running: Votes::default(),
			decided: Votes::default(),
			deciding: Vec::new(),
			asked: HashMap::new(),
			known: false,
			counted: None,
			changes: 0,
			#[cfg(test)]
			forced: false,
		}
	}

	/// Has the file `bytes` be in force, and held, whatever the votes are:
	/// for a test, which would otherwise mine a window of blocks.
	#[cfg(test)]
	pub(crate) fn force(&mut self, bytes: &[u8]) {
		let (hash, file) = self.hold(bytes.to_vec()).expect("a consensus file");
		self.current = Current {
			mode: file.mode,
			winner: Some((hash, 0)),
			file: Some(file),
			skipped: Vec::new(),
			lead: 0,
		};
		self.before.clear();
		(self.known, self.forced) = (true, true);
	}

	/// The file of the hash `hash`, if it is held.
	pub fn file(&self, chain: &Chain, hash: &Digest) -> Option<Vec<u8>> {
		if !self.held.contains(hash) {
			return None;
		}
		self.coming
			.get(hash)
			.cloned()
			.or_else(|| chain.consensus_file(hash))
	}

	/// Holds the file `bytes`, if it is one: its hash, and what it is.
	pub fn hold(&mut self, bytes: Vec<u8>) -> Result<(Digest, File), Invalid> {
		let file = File::parse(&bytes)?;
		let hash = file_hash(&bytes);
		if self.held.insert(hash) {
			self.coming.insert(hash, bytes.clone());
			self.keep.push((hash, bytes));
			self.changes += 1;
		}
		Ok((hash, file))
	}

	/// Holds `bytes`, which came as the file of the hash `hash`: if they
	/// are that file. Whether they were.
	pub fn came(&mut self, hash: &Digest, bytes: Vec<u8>) -> bool {
		if file_hash(&bytes) != *hash {
			return false;
		}
		// What is no file is held all the same: it was voted for, and
		// is not asked for again while it is.
		if self.held.insert(*hash) {
			self.coming.insert(*hash, bytes.clone());
			self.keep.push((*hash, bytes));
			self.changes += 1;
		}
		true
	}

	/// The files that are to be asked for, the first first: of those
	/// voted for that are not had, the one asked for the fewest times
	/// first, and of those, of the window that decided those that could
	/// be in force, and then of the window that runs, the most voted
	/// first. Of the window that decided, none that could not be in
	/// force if it were had: it decides nothing.
	///
	/// A file that is asked for and does not come is asked for again
	/// when the rest have been asked for as often: one that nobody has,
	/// however voted for, keeps none from being asked for (the votes
	/// cost its miners blocks, and there are no more of them than there
	/// are blocks of two windows).
	fn wanted(&mut self) -> Vec<Digest> {
		let (mut wanted, mut seen) = (Vec::new(), HashSet::new());
		let voted = (self.running.counts.iter()).map(|counted| &counted.0);
		for hash in self.deciding.iter().chain(voted) {
			if !self.held.contains(hash) && seen.insert(*hash) {
				wanted.push(*hash);
			}
		}
		(self.asked).retain(|hash, _| seen.contains(hash));
		// (Stable: as often asked for, the first stays first.)
		wanted.sort_by_key(|hash| self.asked.get(hash).copied().unwrap_or(0));
		wanted
	}

	/// The file of the hash `hash`, which was wanted, has been asked for
	/// of a peer: it is asked for again only after the rest that are
	/// wanted are as often.
	pub fn asked(&mut self, hash: &Digest) {
		let times = self.asked.entry(*hash).or_insert(0);
		*times = times.saturating_add(1);
	}

	/// How many times the file of the hash `hash` has been asked for:
	/// by which it is asked of the next peer each time
	/// ([`crate::sync::Sync::fetch_file`]).
	pub fn times_asked(&self, hash: &Digest) -> u32 {
		self.asked.get(hash).copied().unwrap_or(0)
	}

	/// What is in force, and the boundary that it was decided at.
	pub fn current(&self) -> (&Current, u32) {
		(&self.current, self.at)
	}

	/// The boundary that last decided what is in force, while it is known
	/// ([`Consensus::current`] says the one at which it came to be).
	pub fn decided_at(&self) -> u32 {
		self.decided_at
	}

	/// The file in force before, while a change lasts, and the height
	/// from which it was no longer: the boundary, or the height at which
	/// what came late changed what that boundary decided. With whether
	/// the new one is preferred at the height `height`.
	///
	/// Of the files that stand beside the one in force, the one gone by
	/// last: whoever sends goes by it until the new one is preferred.
	/// Those before it stand too ([`Consensus::before_files`]).
	pub fn before(&self, height: u32) -> Option<(Option<&Digest>, u32, bool)> {
		let (file, at) = self.before.last()?;
		let hash = file.as_ref().map(|(hash, _)| hash);
		Some((hash, *at, height >= at + SWITCH))
	}

	/// The file in force before, while a change lasts, the one gone by
	/// last ([`Consensus::before`]): none, if nothing was (init mode),
	/// or no change lasts.
	pub fn before_file(&self) -> Option<&File> {
		self.before.last()?.0.as_ref().map(|(_, file)| file)
	}

	/// Every file that stands beside the one in force while a change
	/// lasts, the one gone by last first: none for one where nothing was
	/// (init mode).
	pub fn before_files(&self) -> impl Iterator<Item = Option<&File>> {
		(self.before.iter().rev()).map(|(file, _)| file.as_ref().map(|(_, file)| file))
	}

	/// The hashes of those files, as [`Consensus::before_files`] gives
	/// them: none for one where nothing was.
	pub fn before_hashes(&self) -> impl Iterator<Item = Option<Digest>> + '_ {
		(self.before.iter().rev()).map(|(file, _)| file.as_ref().map(|(hash, _)| *hash))
	}

	/// What was in force, `file`, gives way at the height `from` to what
	/// is now, of the hash `now`: and stands beside it, while its grace
	/// lasts, as do those that went before it and still stand.
	///
	/// If what gives way was not yet preferred, none went by it: it does
	/// not stand, and the one gone by before it stands on, as at a
	/// boundary at `from`. So what changes twice, or more, before the
	/// new is preferred lets go of nothing sooner.
	fn give_way(&mut self, file: Option<(Digest, File)>, from: u32, now: Option<Digest>) {
		match self.before.last_mut() {
			Some((_, at)) if from < *at + SWITCH => *at = from.max(*at),
			_ => self.before.push((file, from)),
		}
		// What is in force again does not stand beside itself.
		let hash = |file: &Option<(Digest, File)>| file.as_ref().map(|(hash, _)| *hash);
		self.before.retain(|(file, _)| hash(file) != now);
	}

	/// The votes of the window that runs now, and of the one that
	/// decided what is in force; and what is lacking to know what is,
	/// if anything is.
	pub fn votes(&self) -> (&Votes, &Votes, Option<&(Vec<Digest>, u32)>) {
		(&self.running, &self.decided, self.lacking.as_ref())
	}

	/// How many files are held.
	pub fn held(&self) -> usize {
		self.held.len()
	}

	/// Counts the votes again, if anything that they are counted from
	/// is other than it was: and decides what is in force, as far as it
	/// can be known. What follows is given: what to say, to keep, to
	/// let go of, and to ask for.
	pub fn look(&mut self, chain: &Chain, aux: &Aux) -> Looked {
		let mut looked = Looked {
			keep: std::mem::take(&mut self.keep),
			drop: std::mem::take(&mut self.drop),
			..Looked::default()
		};
		// What the store has now is read from there.
		let coming = std::mem::take(&mut self.coming);
		self.coming = coming
			.into_iter()
			.filter(|(hash, _)| !chain.has_consensus_file(hash))
			.collect();
		let key = (chain.best(), aux.changes(), self.changes);
		if self.counted == Some(key) {
			// What is wanted is asked for in turn, whether or not anything
			// has changed: one that did not come is asked for again.
			looked.wanted = self.wanted();
			return looked;
		}
		self.counted = Some(key);
		#[cfg(test)]
		if self.forced {
			return looked;
		}
		let height = chain.height();
		let end = boundary(height);
		self.running = votes(chain, aux, height, WINDOW);
		self.decided = match end {
			// Nothing is decided before the first boundary.
			0 => Votes::default(),
			end => votes(chain, aux, end, WINDOW),
		};
		let current = Current::decide(&self.decided, WINDOW, |hash| self.file(chain, hash));
		self.deciding = current.unfetched().copied().collect();
		// What is lacking is waited for only so long, by the height: then
		// what is had decides, what is not counting for nothing. The
		// same for every node, whatever it went by before.
		let waited = height >= end + WAIT;
		let lacking = current.undecided(&self.decided, WINDOW);
		let given_up = waited && lacking.is_some();
		let lacking = lacking.filter(|_| !waited);
		let was_lacking = self.lacking.is_some();
		// Told once, when it comes not to be known, and not again as
		// what is wanted comes in: a node that began from a proof has
		// none of the blocks before it, and is a while asking for their
		// votes.
		if let Some((files, missing)) = lacking.as_ref().filter(|_| !was_lacking) {
			let mut wanted = Vec::new();
			if *missing > 0 {
				wanted.push(format!("the votes of {} earlier blocks", missing));
			}
			if !files.is_empty() {
				let files = match files.len() {
					1 => String::from("1 consensus file"),
					many => format!("{} consensus files", many),
				};
				wanted.push(files);
			}
			looked.said.push(format!(
				"Consensus not known yet: asking peers for {}",
				wanted.join(" and ")
			));
		}
		self.lacking = lacking;
		// Decided without what was waited for: which is told, as its
		// being waited for was.
		if given_up && was_lacking {
			looked.said.push(format!(
				"Consensus decided at block {} by the votes and files that are had: \
				 what was lacking did not come by block {}",
				display::commas(u64::from(end)),
				display::commas(u64::from(end + WAIT))
			));
		}
		let now = (current.mode, current.winner.map(|(hash, _)| hash));
		let was = (self.current.mode, self.current.winner.map(|(hash, _)| hash));
		if self.lacking.is_none() && (now != was || !self.known) {
			// What was in force stands for a while beside it: but not
			// what a node finds in force when it starts, which is no
			// change. From the boundary, if it is the first that this
			// boundary decides; from now, if it changes what was decided
			// at this boundary already, as what comes late does, after the
			// wait: at a moment that whoever kept it back chose, and it is
			// not to go at once then.
			if self.known {
				let file = self.current.winner.zip(self.current.file.take());
				let from = match self.decided_at == end {
					true => height.max(end),
					false => end,
				};
				let file = file.map(|((hash, _), file)| (hash, file));
				self.give_way(file, from, now.1);
			}
			if self.known || now != (Mode::Init, None) {
				let at = display::commas(u64::from(end));
				looked
					.said
					.push(format!("Consensus at block {}: {}", at, current.said()));
			}
			(self.current, self.at, self.known) = (current, end, true);
		} else if self.lacking.is_none() && was_lacking && !given_up {
			// Known again, and as it was: which is told, as its not
			// being known was.
			let at = display::commas(u64::from(end));
			looked.said.push(format!(
				"Consensus known again at block {}: {}",
				at,
				self.current.said()
			));
		}
		if self.lacking.is_none() {
			self.decided_at = end;
		}
		// Each that stands goes when its grace ends.
		(self.before).retain(|(_, at)| height < at + GRACE - 1);
		debug_assert!(self.before.len() <= (GRACE / SWITCH) as usize);
		// The files that are voted for and are not had are asked for, in
		// turn ([`Consensus::wanted`]).
		looked.wanted = self.wanted();
		let voted: Vec<Digest> = (self.decided.counts.iter())
			.chain(&self.running.counts)
			.map(|counted| counted.0)
			.collect();
		// And those that nobody votes for are let go: but not the one in
		// force, those that stand beside it, or the one this node votes
		// for.
		let mut wanted: HashSet<Digest> = voted.into_iter().collect();
		wanted.extend(self.current.winner.map(|(hash, _)| hash));
		wanted.extend(
			(self.before.iter()).filter_map(|(file, _)| file.as_ref().map(|(hash, _)| *hash)),
		);
		wanted.insert(aux.own()[VOTE]);
		let gone: Vec<Digest> = self
			.held
			.iter()
			.filter(|hash| !wanted.contains(*hash))
			.copied()
			.collect();
		for hash in gone {
			self.held.remove(&hash);
			self.coming.remove(&hash);
			looked.keep.retain(|(kept, _)| *kept != hash);
			looked.drop.push(hash);
		}
		looked
	}
}

#[cfg(test)]
mod test {
	use super::{
		Consensus, Current, EPOCH, File, GRACE, Invalid, MAX_RELAYS, MIN_RELAYS, MOST, Mode,
		SWITCH, Skip, VOTE, Votes, WINDOW, boundary, file_hash, load_held, save, votes,
	};
	use crate::auxiliary::{self, Aux, Leaves, NONE};
	use crate::chain::Chain;
	use crate::chain::test::{grown_with, network};
	use crate::display;
	use crate::hash::Digest;
	use crate::message::Message;
	use crate::store::Store;
	use crate::testing::scratch;
	use std::fs;
	use std::net::SocketAddr;

	fn id(at: u32) -> Digest {
		std::array::from_fn(|k| (at * 8 + k as u32) as u8)
	}

	fn relay_id(at: u8) -> String {
		crate::address::encode(&[at; 32])
	}

	fn onion() -> String {
		format!(
			"mode onion\nrelay {} relay3.example.org:3737\nrelay {} 10.0.0.2:3737\n\
			 relay {} 10.0.0.3:3737\nfuture directive\n",
			relay_id(3),
			relay_id(1),
			relay_id(2)
		)
	}

	#[test]
	fn consensus_fuzz() {
		// A consensus file, and a great many things that are nearly one:
		// nothing that is read brings the node to a stop.
		let samples = [onion().into_bytes(), b"mode init\n".to_vec()];
		let read = crate::testing::fuzz_decoder("File::parse", &samples, 20_000, |bytes| {
			File::parse(bytes).ok().map(|_| None)
		});
		assert!(read > 0);
	}

	#[test]
	fn consensus_votes() {
		let (a, b) = ([1; 32], [2; 32]);
		let blocks = vec![
			(id(1), 10, Some(a)),
			(id(2), 11, Some(b)),
			(id(3), 12, Some([0; 32])),
			(id(4), 13, None),
			(id(5), 14, Some(b)),
			(id(6), 15, Some(a)),
		];
		let votes = Votes::tally((10, 15), blocks.into_iter());
		// Two each: the one voted for last comes first.
		assert_eq!(votes.counts, vec![(a, 2, 15), (b, 2, 14)]);
		assert_eq!(votes.missing, vec![(id(4), 13)]);
		assert_eq!((votes.blocks, votes.cast(), votes.range), (6, 4, (10, 15)));
		let more = [
			(id(1), 1, Some(b)),
			(id(2), 2, Some(b)),
			(id(3), 3, Some(a)),
		];
		let more = Votes::tally((1, 3), more.into_iter());
		assert_eq!(more.counts, vec![(b, 2, 2), (a, 1, 3)]);
		let none = Votes::tally((0, 0), std::iter::empty());
		assert_eq!(none, Votes::default());
		assert_eq!(
			(boundary(0), boundary(143), boundary(144), boundary(300)),
			(0, 0, 144, 288)
		);
		const { assert!(SWITCH < GRACE && GRACE < EPOCH && EPOCH == WINDOW) };
		// A file is known by its hash.
		assert_ne!(file_hash(b"mode init\n"), file_hash(b"mode init"));
	}

	#[test]
	fn consensus_files() {
		assert_eq!(
			File::parse(b"mode init\n"),
			Ok(File {
				mode: Mode::Init,
				relays: vec![]
			})
		);
		// Comments, blank lines, and in init mode all else, are passed
		// over.
		let init = "# a comment\n\n  mode init  # after\nrelay what\nfuture directive\n";
		assert_eq!(File::parse(init.as_bytes()).unwrap().mode, Mode::Init);
		let file = File::parse(onion().as_bytes()).unwrap();
		assert_eq!(file.mode, Mode::Onion);
		// In the order of their ids, whatever the order written.
		let ids: Vec<Digest> = file.relays.iter().map(|relay| relay.id).collect();
		assert_eq!(ids, [[1; 32], [2; 32], [3; 32]]);
		assert_eq!(file.relays[2].addr, "relay3.example.org:3737");
		let wrong = [
			(String::new(), Invalid::NoMode),
			(String::from("# only a comment\n"), Invalid::NoMode),
			(String::from("relay x y\nmode init\n"), Invalid::NoMode),
			(String::from("mode tor\n"), Invalid::Mode(1)),
			(String::from("mode init now\n"), Invalid::Mode(1)),
			(String::from("mode onion\n"), Invalid::TooFew(0)),
			(String::from("mode onion\nrelay\n"), Invalid::Relay(2)),
			(
				String::from("mode onion\nrelay abc 1.2.3.4:1\n"),
				Invalid::Id(2),
			),
		];
		for (text, invalid) in wrong {
			assert_eq!(File::parse(text.as_bytes()), Err(invalid), "{:?}", text);
		}
		let with = |line: &str| {
			let text = format!(
				"mode onion\nrelay {} a:1\nrelay {} b:2\n{}\n",
				relay_id(1),
				relay_id(2),
				line
			);
			File::parse(text.as_bytes())
		};
		for (line, invalid) in [
			(format!("relay {} c", relay_id(3)), Invalid::Address(4)),
			(format!("relay {} :3737", relay_id(3)), Invalid::Address(4)),
			(
				format!("relay {} c:99999", relay_id(3)),
				Invalid::Address(4),
			),
			(format!("relay {} c:0", relay_id(3)), Invalid::Address(4)),
			(
				format!("relay {} [::1]:3737", relay_id(3)),
				Invalid::Address(4),
			),
			(format!("relay {} c:1 exit", relay_id(3)), Invalid::Relay(4)),
			(format!("relay {} c:1", relay_id(2)), Invalid::Twice(4)),
		] {
			assert_eq!(with(&line), Err(invalid), "{}", line);
		}
		assert_eq!(
			with(&format!("relay {} c:1", relay_id(3)))
				.unwrap()
				.relays
				.len(),
			MIN_RELAYS
		);
		assert_eq!(File::parse(&[0xff, 0xfe]), Err(Invalid::NotText));
		let large = vec![b' '; MOST + 1];
		assert_eq!(File::parse(&large), Err(Invalid::TooLarge(MOST + 1)));
		let relay = |at: u32| {
			format!(
				"relay {} a:1\n",
				crate::address::encode(&file_hash(&at.to_le_bytes()))
			)
		};
		let most: String = (0..MAX_RELAYS as u32).map(relay).collect();
		let most = File::parse(format!("mode onion\n{}", most).as_bytes());
		assert_eq!(most.map(|file| file.relays.len()), Ok(MAX_RELAYS));
		let many: String = (0..=MAX_RELAYS as u32).map(relay).collect();
		assert_eq!(
			File::parse(format!("mode onion\n{}", many).as_bytes()),
			Err(Invalid::TooMany)
		);
		assert_eq!(
			Invalid::TooFew(2).to_string(),
			"onion mode lists 2 relays, of the 3 it is to have at the least"
		);
	}

	#[test]
	fn consensus_decided() {
		let (x, y, z) = ([1; 32], [2; 32], [3; 32]);
		let onion = onion();
		let cast = [(1, x), (2, x), (3, x), (4, y), (5, y), (6, z)];
		let votes = Votes::tally(
			(1, 6),
			cast.into_iter().map(|(at, file)| (id(at), at, Some(file))),
		);
		let needed = (Current::needed(7), Current::needed(144), Current::needed(6));
		assert_eq!((needed, votes.cast()), ((4, 73, 4), 6));
		let files = |x: Option<&[u8]>, y: Option<&[u8]>, z: Option<&[u8]>| {
			let all = [
				x.map(<[u8]>::to_vec),
				y.map(<[u8]>::to_vec),
				z.map(<[u8]>::to_vec),
			];
			move |hash: &Digest| all[hash[0] as usize - 1].clone()
		};
		assert_eq!(
			Current::decide(&Votes::default(), 6, |_| None),
			Current::default()
		);
		// Nothing had: init, and every file is to be asked for.
		let current = Current::decide(&votes, 6, files(None, None, None));
		assert_eq!((current.mode, current.winner), (Mode::Init, None));
		assert_eq!(current.unfetched().collect::<Vec<_>>(), [&x, &y, &z]);
		// The most voted is not had: the next is in force meanwhile, and
		// the first still wanted.
		let current = Current::decide(&votes, 6, files(None, Some(onion.as_bytes()), None));
		assert_eq!((current.mode, current.winner), (Mode::Onion, Some((y, 2))));
		assert_eq!(current.file.as_ref().unwrap().relays.len(), 3);
		assert_eq!(current.unfetched().collect::<Vec<_>>(), [&x]);
		// One that is no file counts for nothing.
		let current = Current::decide(
			&votes,
			6,
			files(Some(b"mode tor\n"), Some(onion.as_bytes()), None),
		);
		assert_eq!(current.winner, Some((y, 2)));
		assert!(
			matches!(current.skipped[..], [(hash, 3, Skip::Invalid(Invalid::Mode(1)))] if hash == x)
		);
		// A vote for init wins like any other.
		let current = Current::decide(
			&votes,
			6,
			files(Some(b"mode init\n"), Some(onion.as_bytes()), None),
		);
		assert_eq!((current.mode, current.winner), (Mode::Init, Some((x, 3))));
		// Only what is no file: init, with nothing in force.
		let current = Current::decide(&votes, 6, files(Some(b"x"), Some(b"y"), Some(b"z")));
		assert_eq!(
			(current.mode, current.winner, current.skipped.len()),
			(Mode::Init, None, 3)
		);
		// The most voted wins with fewer than half itself: it is that
		// most of the window voted, for whatever, that counts.
		let current = Current::decide(
			&votes,
			11,
			files(Some(onion.as_bytes()), Some(b"mode init\n"), None),
		);
		assert_eq!((current.mode, current.winner), (Mode::Onion, Some((x, 3))));
		// No more than half voted: nothing is in force.
		for of in [12, 144] {
			let current = Current::decide(
				&votes,
				of,
				files(Some(onion.as_bytes()), Some(onion.as_bytes()), None),
			);
			assert_eq!(
				(current.mode, current.winner),
				(Mode::Init, None),
				"of {}",
				of
			);
			let needed = Current::needed(of);
			assert!(matches!(
				current.skipped[..2],
				[(_, 3, Skip::TooFew(first)), (_, 2, Skip::TooFew(second))] if first == needed && second == needed
			));
			assert_eq!(current.unfetched().collect::<Vec<_>>(), [&z]);
		}
	}

	#[test]
	fn consensus_undecided() {
		let (a, b) = ([1; 32], [2; 32]);
		let file = b"mode init\n".to_vec();
		// Of a window of ten: so many for a, for b, missing, and the
		// rest for nothing.
		let tally = |for_a: u32, for_b: u32, missing: u32| {
			let blocks = (0..10u32).map(|at| {
				let vote = match at {
					at if at < for_a => Some(a),
					at if at < for_a + for_b => Some(b),
					at if at < for_a + for_b + missing => None,
					_ => Some([0; 32]),
				};
				(id(at), at, vote)
			});
			Votes::tally((0, 9), blocks)
		};
		let undecided = |votes: &Votes, held: &[Digest]| {
			let current =
				Current::decide(votes, 10, |hash| held.contains(hash).then(|| file.clone()));
			current.undecided(votes, 10)
		};
		// Nobody votes, or too few could have.
		assert_eq!(undecided(&tally(0, 0, 0), &[]), None);
		assert_eq!(undecided(&tally(3, 0, 2), &[]), None);
		// Enough voted for a file that is not had.
		assert_eq!(undecided(&tally(7, 0, 0), &[]), Some((vec![a], 0)));
		assert_eq!(undecided(&tally(7, 0, 0), &[a]), None);
		// The most voted is not had, and a lesser one is.
		assert_eq!(undecided(&tally(4, 2, 0), &[b]), Some((vec![a], 0)));
		assert_eq!(undecided(&tally(4, 2, 0), &[a]), None);
		// Missing votes that could bring the count to what is needed.
		assert_eq!(undecided(&tally(4, 0, 3), &[a]), Some((vec![], 3)));
		assert_eq!(undecided(&tally(4, 0, 3), &[]), Some((vec![a], 3)));
		// That could change which has the most; and that could not.
		assert_eq!(undecided(&tally(4, 3, 2), &[a, b]), Some((vec![], 2)));
		assert_eq!(undecided(&tally(6, 1, 2), &[a, b]), None);
		assert_eq!(undecided(&tally(6, 0, 2), &[a]), None);
		// The lead is the winner's, over what could pass it: not that of
		// the most voted, which is had and is no file, over the winner.
		let lead = |for_a: u32, for_b: u32, missing: u32| {
			let votes = tally(for_a, for_b, missing);
			let current = Current::decide(&votes, 10, |hash| {
				Some(match hash == &a {
					true => b"no file".to_vec(),
					false => file.clone(),
				})
			});
			(current.winner, current.lead, current.undecided(&votes, 10))
		};
		assert_eq!(lead(6, 1, 2), (Some((b, 1)), 1, Some((vec![], 2))));
		assert_eq!(lead(5, 4, 1), (Some((b, 4)), 4, None));
		// With no winner, though enough voted, any missing vote could
		// make one.
		assert_eq!(lead(8, 0, 1), (None, 0, Some((vec![], 1))));
		// What is had and is no file, under the winner, could not pass
		// it: what is not had could.
		let under = |held: &[u8]| {
			let votes = tally(4, 3, 2);
			let current = Current::decide(&votes, 10, |hash| match hash == &a {
				true => Some(file.clone()),
				false => (!held.is_empty()).then(|| held.to_vec()),
			});
			(current.lead, current.undecided(&votes, 10))
		};
		assert_eq!(under(b"no file"), (4, None));
		assert_eq!(under(b""), (1, Some((vec![], 2))));
	}

	/// Leaves that vote for `hash`.
	fn voting(hash: &Digest) -> Leaves {
		let mut leaves = NONE;
		leaves[VOTE] = *hash;
		leaves[9] = [9; 32];
		leaves
	}

	/// Grows `chain` by a block that votes for `hash`, if anything, and
	/// has `aux` have its leaves.
	fn grow(chain: &mut Chain, aux: &mut Aux, hash: Option<&Digest>) -> Digest {
		let leaves = hash.map_or(NONE, voting);
		let id = grown_with(chain, auxiliary::root(&leaves));
		aux.mined(&id, &leaves);
		id
	}

	#[test]
	fn consensus_wanted() {
		// The files asked for: of the window that decided, those that could
		// be in force; then the running window's, the most voted first.
		let (won, stray, next, other) = ([1; 32], [2; 32], [3; 32], [4; 32]);
		let mut consensus = Consensus::new(vec![won]);
		consensus.decided.counts = vec![(won, 80, 140), (stray, 1, 100)];
		consensus.running.counts = vec![(next, 50, 200), (other, 2, 201), (stray, 1, 202)];
		assert_eq!(consensus.wanted(), [next, other, stray]);
		consensus.held.insert(next);
		assert_eq!(consensus.wanted(), [other, stray]);
		// One that could be in force in the window that decided comes
		// first, and is not asked for twice.
		consensus.deciding = vec![stray];
		assert_eq!(consensus.wanted(), [stray, other]);
		// What has been asked for is asked for again after the rest.
		consensus.asked(&stray);
		assert_eq!(consensus.wanted(), [other, stray]);
		consensus.asked(&other);
		assert_eq!(consensus.wanted(), [stray, other]);
		// And what is had, or voted for no longer, is let go of.
		consensus.held.insert(stray);
		assert_eq!(consensus.wanted(), [other]);
		assert_eq!(consensus.asked.len(), 1);
	}

	#[test]
	fn consensus_unfetchable_file_does_not_keep_the_rest() {
		// A hash that nobody has the file of, voted for more than the file
		// that is to be in force: it is asked for, and does not come; then
		// the other is asked for, and not the first again and again.
		let mut chain = Chain::new(network());
		let mut aux = Aux::new(NONE);
		let mut consensus = Consensus::new(Vec::new());
		let (nobody, file) = ([7; 32], file_hash(onion().as_bytes()));
		for at in 0..30 {
			let vote = if at < 20 { nobody } else { file };
			grow(&mut chain, &mut aux, Some(&vote));
		}
		let looked = consensus.look(&chain, &aux);
		assert_eq!(looked.wanted, [nobody, file]);
		consensus.asked(&nobody);
		// Nothing has changed: it is asked for in turn all the same.
		let looked = consensus.look(&chain, &aux);
		assert_eq!(looked.wanted, [file, nobody]);
		consensus.asked(&file);
		assert_eq!(consensus.look(&chain, &aux).wanted, [nobody, file]);
	}

	#[test]
	fn consensus_followed() {
		let mut chain = Chain::new(network());
		let mut aux = Aux::new(NONE);
		let mut consensus = Consensus::new(Vec::new());
		let onion = onion();
		let (init, init_hash) = (b"mode init\n".to_vec(), file_hash(b"mode init\n"));
		let onion_hash = file_hash(onion.as_bytes());
		// Nothing voted for: init, and nothing said.
		for _ in 0..10 {
			grow(&mut chain, &mut aux, None);
		}
		let looked = consensus.look(&chain, &aux);
		assert_eq!(looked.said, Vec::<String>::new());
		assert_eq!(
			(consensus.current().0.mode, consensus.current().1),
			(Mode::Init, 0)
		);
		// Most of the first window votes for the onion file, which this
		// node has not: it is wanted, and the window runs.
		while chain.height() < 100 {
			grow(&mut chain, &mut aux, Some(&onion_hash));
		}
		let looked = consensus.look(&chain, &aux);
		assert_eq!((looked.wanted, looked.said.len()), (vec![onion_hash], 0));
		assert_eq!(consensus.votes().0.counts, [(onion_hash, 90, 100)]);
		// It comes: and is to be kept. What is not the file is not taken.
		assert!(!consensus.came(&onion_hash, init.clone()));
		assert!(consensus.came(&onion_hash, onion.clone().into_bytes()));
		let looked = consensus.look(&chain, &aux);
		assert_eq!((looked.wanted, looked.keep.len()), (vec![], 1));
		assert_eq!(
			consensus.file(&chain, &onion_hash),
			Some(onion.clone().into_bytes())
		);
		// At the boundary it is in force.
		while chain.height() < EPOCH {
			grow(&mut chain, &mut aux, Some(&onion_hash));
		}
		let looked = consensus.look(&chain, &aux);
		let told = format!(
			"Consensus at block 144: onion mode, by the file {} of 134 votes, with 3 relays",
			display::hex(&onion_hash[..8])
		);
		assert_eq!(looked.said, [told]);
		assert_eq!(consensus.current().0.winner, Some((onion_hash, 134)));
		// Init mode, which was in force, stands beside it for a while.
		assert_eq!(consensus.before(EPOCH), Some((None, EPOCH, false)));
		// The next window votes for init, which this node holds itself:
		// it comes into force at the next boundary, with the onion file
		// standing beside it for a while.
		let (hash, _) = consensus.hold(init.clone()).unwrap();
		assert_eq!(hash, init_hash);
		assert_eq!(
			consensus.hold(b"mode tor\n".to_vec()),
			Err(Invalid::Mode(1))
		);
		while chain.height() < 2 * EPOCH {
			grow(&mut chain, &mut aux, Some(&init_hash));
		}
		let looked = consensus.look(&chain, &aux);
		assert_eq!(looked.said.len(), 1);
		assert!(looked.said[0].starts_with("Consensus at block 288: init mode, by the file "));
		let at = 2 * EPOCH;
		assert_eq!(consensus.before(at), Some((Some(&onion_hash), at, false)));
		grow(&mut chain, &mut aux, Some(&init_hash));
		grow(&mut chain, &mut aux, Some(&init_hash));
		consensus.look(&chain, &aux);
		assert_eq!(
			consensus.before(at + SWITCH),
			Some((Some(&onion_hash), at, true))
		);
		// When the change is over, the one before stands no longer: and
		// the onion file, which nobody votes for now, is let go. But not
		// while this node votes for it itself.
		aux.set(VOTE, onion_hash);
		while chain.height() < at + GRACE - 1 {
			grow(&mut chain, &mut aux, Some(&init_hash));
		}
		let looked = consensus.look(&chain, &aux);
		let height = chain.height();
		assert_eq!(
			(
				consensus.before(height),
				looked.drop.len(),
				consensus.held()
			),
			(None, 0, 2)
		);
		aux.set(VOTE, [0; 32]);
		grow(&mut chain, &mut aux, Some(&init_hash));
		let looked = consensus.look(&chain, &aux);
		assert_eq!((looked.drop, consensus.held()), (vec![onion_hash], 1));
		assert_eq!(consensus.file(&chain, &onion_hash), None);
	}

	#[test]
	fn consensus_missing() {
		// Blocks whose leaves are not had: their votes are missing, and
		// while they could change what is decided, nothing is.
		let mut chain = Chain::new(network());
		let mut aux = Aux::new(NONE);
		let mut consensus = Consensus::new(Vec::new());
		let init = b"mode init\n".to_vec();
		let hash = file_hash(&init);
		consensus.hold(init).unwrap();
		while chain.height() < EPOCH {
			grow(&mut chain, &mut aux, Some(&hash));
		}
		// As a node has it that has only the newer blocks' leaves.
		let mut followed = Aux::new(NONE);
		for height in 81..=EPOCH {
			let id = chain.at(height).unwrap();
			followed.mined(&id, &voting(&hash));
		}
		let looked = consensus.look(&chain, &followed);
		assert_eq!(
			looked.said,
			["Consensus not known yet: asking peers for the votes of 80 earlier blocks"]
		);
		assert_eq!(consensus.current().0.winner, None);
		let (_, decided, lacking) = consensus.votes();
		assert_eq!((decided.missing.len(), lacking), (80, Some(&(vec![], 80))));
		// With them, it is known.
		let looked = consensus.look(&chain, &aux);
		assert_eq!(looked.said.len(), 1);
		assert_eq!(consensus.current().0.winner, Some((hash, EPOCH)));
		assert_eq!(votes(&chain, &aux, EPOCH, WINDOW).range, (1, EPOCH));
		assert_eq!(consensus.decided_at(), EPOCH);
		// Not known again, and then known again, as it was: each is told.
		let looked = consensus.look(&chain, &followed);
		assert_eq!(looked.said.len(), 1);
		assert!(looked.said[0].starts_with("Consensus not known yet: "));
		let looked = consensus.look(&chain, &aux);
		assert_eq!(looked.said.len(), 1);
		let again = format!("Consensus known again at block {}: ", EPOCH);
		assert!(looked.said[0].starts_with(&again), "{:?}", looked.said);
		assert_eq!(consensus.current().0.winner, Some((hash, EPOCH)));
	}

	#[test]
	fn consensus_withheld_leaves_keep_lapsed_file() {
		// A file is in force; in the next window fewer than half vote for
		// it, so that it lapses, but a few blocks are mined whose leaves
		// their miner keeps to himself. A node that ran all along and one
		// that starts then are to come to the same thing in force: and
		// that not forever waiting on leaves that nobody will tell.
		let mut chain = Chain::new(network());
		let mut aux = Aux::new(NONE);
		let onion = onion().into_bytes();
		let hash = file_hash(&onion);
		let mut running = Consensus::new(Vec::new());
		running.hold(onion.clone()).unwrap();
		while chain.height() < EPOCH {
			grow(&mut chain, &mut aux, Some(&hash));
		}
		running.look(&chain, &aux);
		assert_eq!(running.current().0.winner, Some((hash, EPOCH)));
		// The next window: sixty for the file, thirteen withheld, and the
		// rest for nothing. Sixty and thirteen are seventy-three, which is
		// what is needed, so the withheld are waited for.
		let withheld = auxiliary::root(&voting(&[5; 32]));
		for at in 0..WINDOW {
			let _ = match at {
				at if at < 60 => grow(&mut chain, &mut aux, Some(&hash)),
				at if at < 73 => grown_with(&mut chain, withheld),
				_ => grow(&mut chain, &mut aux, None),
			};
		}
		assert_eq!(chain.height(), 2 * EPOCH);
		// And well on past the boundary, past the grace of a change, the
		// leaves never coming.
		while chain.height() < 2 * EPOCH + 4 * GRACE {
			grow(&mut chain, &mut aux, None);
		}
		running.look(&chain, &aux);
		// A node that starts now, with the file in its store.
		let mut fresh = Consensus::new(Vec::new());
		fresh.hold(onion.clone()).unwrap();
		fresh.look(&chain, &aux);
		let (ran, began) = (running.current().0, fresh.current().0);
		assert_eq!(
			(ran.mode, ran.winner.map(|(hash, _)| hash)),
			(began.mode, began.winner.map(|(hash, _)| hash)),
			"the running node goes by the lapsed file, the new one by init: lacking {:?}",
			running.votes().2
		);
	}

	/// Grows `chain` to the first boundary by blocks that vote for `hash`,
	/// and then by a window of blocks that each vote as `vote` says of
	/// its place in the window, and on past the grace of a change: and
	/// gives what a node that ran all along has in force, and what one
	/// that is new then has, with the files `files` in its store.
	fn ran_and_new(
		files: &[Vec<u8>],
		hash: &Digest,
		vote: impl Fn(u32, &mut Chain, &mut Aux),
	) -> (Consensus, Consensus) {
		let mut chain = Chain::new(network());
		let mut aux = Aux::new(NONE);
		let mut running = Consensus::new(Vec::new());
		for file in files {
			running.came(&file_hash(file), file.clone());
		}
		while chain.height() < EPOCH {
			grow(&mut chain, &mut aux, Some(hash));
		}
		running.look(&chain, &aux);
		assert_eq!(running.current().0.winner, Some((*hash, EPOCH)));
		for at in 0..WINDOW {
			vote(at, &mut chain, &mut aux);
		}
		assert_eq!(chain.height(), 2 * EPOCH);
		while chain.height() < 2 * EPOCH + 4 * GRACE {
			grow(&mut chain, &mut aux, None);
		}
		// The files it let go of, nobody voting for them, it has again
		// from a peer: it is not them that are waited for.
		for file in files {
			running.came(&file_hash(file), file.clone());
		}
		running.look(&chain, &aux);
		let mut fresh = Consensus::new(Vec::new());
		for file in files {
			fresh.came(&file_hash(file), file.clone());
		}
		fresh.look(&chain, &aux);
		(running, fresh)
	}

	#[test]
	fn consensus_one_withheld_block_holds_a_close_count() {
		// The other way of it: enough voted, and two files are near level.
		// One block whose leaves its miner keeps to himself is as many as
		// the lead, so it is waited for, and that forever: the node that
		// ran keeps the file of the window before, which no block of this
		// window voted for, and a new node has nothing in force.
		let old = onion().into_bytes();
		let new = format!("{}# another\n", onion()).into_bytes();
		let (old_hash, new_hash) = (file_hash(&old), file_hash(&new));
		let withheld = auxiliary::root(&voting(&[5; 32]));
		let (running, fresh) =
			ran_and_new(&[old.clone(), new.clone()], &old_hash, |at, chain, aux| {
				let _ = match at {
					at if at < 41 => grow(chain, aux, Some(&new_hash)),
					at if at < 81 => grow(chain, aux, Some(&old_hash)),
					81 => grown_with(chain, withheld),
					_ => grow(chain, aux, None),
				};
			});
		let (ran, began) = (running.current().0, fresh.current().0);
		assert_eq!(
			(
				ran.winner.map(|(hash, _)| hash),
				began.winner.map(|(hash, _)| hash)
			),
			(Some(new_hash), Some(new_hash)),
			"one withheld block of 144 holds what is in force: the old file is {:?}, lacking {:?}",
			display::hex(&old_hash[..8]),
			running.votes().2
		);
	}

	#[test]
	fn consensus_unpublished_file_holds_what_is_in_force() {
		// Not the leaves this time, but the file: blocks vote, with their
		// leaves told to all, for the hash of a file that their miner
		// never gives to anyone. As many as vote for the file that is
		// had, and later, put it first: it is asked for, and waited for,
		// forever. The node that ran keeps the file of the window before;
		// a new node has nothing in force.
		let old = onion().into_bytes();
		let new = format!("{}# another\n", onion()).into_bytes();
		let (old_hash, new_hash) = (file_hash(&old), file_hash(&new));
		let unpublished = file_hash(b"mode init\n# never told\n");
		let (running, fresh) =
			ran_and_new(&[old.clone(), new.clone()], &old_hash, |at, chain, aux| {
				let _ = match at {
					at if at < 37 => grow(chain, aux, Some(&new_hash)),
					at if at < 74 => grow(chain, aux, Some(&unpublished)),
					_ => grow(chain, aux, None),
				};
			});
		let (ran, began) = (running.current().0, fresh.current().0);
		assert_eq!(
			(
				ran.winner.map(|(hash, _)| hash),
				began.winner.map(|(hash, _)| hash)
			),
			(Some(new_hash), Some(new_hash)),
			"a file nobody has holds what is in force: the old file is {:?}, lacking {:?}",
			display::hex(&old_hash[..8]),
			running.votes().2
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn consensus_file_of_one_vote_not_in_force_while_the_most_voted_is_coming() {
		// All of a window but one block votes for a file; that one block
		// votes for another, whose three relays are all its miner's. A
		// node that begins well past the wait has every block's leaves,
		// and of the two files the lesser, which came first: the other it
		// has not so much as asked for yet. The file of one vote is not to
		// be in force with it meanwhile: its relays would be the only ones
		// that the node's ways go through, and that its wallet says where
		// it is at, and they are one party's.
		let mut chain = Chain::new(network());
		let mut aux = Aux::new(NONE);
		let most = onion().into_bytes();
		let one = format!(
			"mode onion\nrelay {} 10.9.0.1:3737\nrelay {} 10.9.0.2:3737\nrelay {} 10.9.0.3:3737\n",
			relay_id(7),
			relay_id(8),
			relay_id(9)
		)
		.into_bytes();
		let (most_hash, one_hash) = (file_hash(&most), file_hash(&one));
		while chain.height() < EPOCH {
			let vote = match chain.height() {
				70 => one_hash,
				_ => most_hash,
			};
			grow(&mut chain, &mut aux, Some(&vote));
		}
		while chain.height() < EPOCH + GRACE {
			grow(&mut chain, &mut aux, None);
		}
		let mut fresh = Consensus::new(Vec::new());
		assert!(fresh.came(&one_hash, one.clone()));
		let looked = fresh.look(&chain, &aux);
		let (_, decided, _) = fresh.votes();
		assert_eq!(
			decided.counts,
			[(most_hash, EPOCH - 1, EPOCH), (one_hash, 1, 71)]
		);
		// The most voted is wanted, and has not been asked for of anyone.
		assert_eq!(
			(looked.wanted, fresh.times_asked(&most_hash)),
			(vec![most_hash], 0)
		);
		let winner = fresh.current().0.winner;
		assert_ne!(
			winner.map(|(hash, _)| hash),
			Some(one_hash),
			"the file of 1 vote of {} is in force, the file of {} votes not having been asked for once: {:?}",
			EPOCH,
			EPOCH - 1,
			fresh.current().0.file
		);
		// And when the most voted comes, it is in force.
		assert!(fresh.came(&most_hash, most));
		fresh.look(&chain, &aux);
		assert_eq!(fresh.current().0.winner, Some((most_hash, EPOCH - 1)));
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn consensus_file_of_one_vote_stands_not_beside_the_most_voted_when_it_comes() {
		// The same window: all of it but one block votes for a file, and
		// that one block for another, whose relays are all its miner's. A
		// node that begins well past the wait has the lesser file first;
		// the other it has asked of two peers, neither of which has
		// answered yet. A moment later, at the same height, the most
		// voted comes: and that is to be the end of it. The file of one
		// vote, which no node but this went by, and this one for a moment,
		// is not to stand beside it for the grace of a change, with ways
		// through its relays and the wallet said at them for blocks more;
		// nor to be the one that whoever sends goes by until the other is
		// preferred, its relays the only ones that this node's payments
		// and transactions go out through, the right file being had.
		let mut chain = Chain::new(network());
		let mut aux = Aux::new(NONE);
		let most = onion().into_bytes();
		let one = format!(
			"mode onion\nrelay {} 10.9.0.1:3737\nrelay {} 10.9.0.2:3737\nrelay {} 10.9.0.3:3737\n",
			relay_id(7),
			relay_id(8),
			relay_id(9)
		)
		.into_bytes();
		let (most_hash, one_hash) = (file_hash(&most), file_hash(&one));
		while chain.height() < EPOCH {
			let vote = match chain.height() {
				70 => one_hash,
				_ => most_hash,
			};
			grow(&mut chain, &mut aux, Some(&vote));
		}
		while chain.height() < EPOCH + GRACE {
			grow(&mut chain, &mut aux, None);
		}
		let mut fresh = Consensus::new(Vec::new());
		assert!(fresh.came(&one_hash, one));
		// Looked at, and the most voted asked for, as the tick does: twice,
		// of a peer each time.
		for _ in 0..2 {
			let looked = fresh.look(&chain, &aux);
			assert_eq!(looked.wanted, [most_hash]);
			fresh.asked(&most_hash);
		}
		// It comes, and is in force.
		assert!(fresh.came(&most_hash, most));
		fresh.look(&chain, &aux);
		assert_eq!(fresh.current().0.winner, Some((most_hash, EPOCH - 1)));
		let height = chain.height();
		let stands = fresh.before_hashes().any(|hash| hash == Some(one_hash));
		assert!(
			!stands,
			"the file of 1 vote of {} stands beside the file of {} votes on a node that has but \
			 begun, for {} blocks more, and is gone by for the first {} of them: from block {}, \
			 the most voted preferred there: {:?}",
			EPOCH,
			EPOCH - 1,
			GRACE - 1,
			SWITCH,
			height,
			fresh.before(height).map(|(_, _, preferred)| preferred)
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn consensus_file_of_fewer_votes_not_in_force_while_votes_are_coming() {
		// Two thirds of a window vote for a file, and then the last third
		// for another, whose three relays are all its miners'. A node that
		// begins well past the wait has both files from its peers, and
		// none of the leaves: it asks for them a few at a tick, the newest
		// first, and its peers answer all that it asks. So for a while it
		// has the votes of the later blocks and not yet those of the
		// earlier, which it has not so much as asked for. The file of the
		// fewer votes is not to be in force with it meanwhile, as though
		// the votes that are yet to come were for nothing: its relays
		// would be the only ones that the node's ways go through, and
		// that its wallet says where it is at.
		let mut chain = Chain::new(network());
		let mut told = Aux::new(NONE);
		let most = onion().into_bytes();
		let fewer = format!(
			"mode onion\nrelay {} 10.9.0.1:3737\nrelay {} 10.9.0.2:3737\nrelay {} 10.9.0.3:3737\n",
			relay_id(7),
			relay_id(8),
			relay_id(9)
		)
		.into_bytes();
		let (most_hash, fewer_hash) = (file_hash(&most), file_hash(&fewer));
		let third = EPOCH / 3;
		while chain.height() < EPOCH {
			let vote = match chain.height() < EPOCH - third {
				true => most_hash,
				false => fewer_hash,
			};
			grow(&mut chain, &mut told, Some(&vote));
		}
		while chain.height() < EPOCH + 4 * GRACE {
			grow(&mut chain, &mut told, Some(&most_hash));
		}
		// What every node that has all the leaves goes by.
		let mut running = Consensus::new(Vec::new());
		for file in [&most, &fewer] {
			assert!(running.came(&file_hash(file), file.clone()));
		}
		running.look(&chain, &told);
		assert_eq!(running.current().0.winner, Some((most_hash, EPOCH - third)));
		// The node that begins: each tick the leaves are asked for, a few
		// of them, and the votes looked at; and what was asked for comes
		// before the next, leaves and files.
		let peer: SocketAddr = "10.1.0.1:3737".parse().unwrap();
		let peers = [(peer, [7; 16])];
		let mut aux = Aux::new(NONE);
		let mut fresh = Consensus::new(Vec::new());
		let (mut ticks, mut wrong) = (0, Vec::new());
		loop {
			let asked = aux.wanted(&chain, &peers, 0);
			let looked = fresh.look(&chain, &aux);
			if asked.is_empty() && looked.wanted.is_empty() {
				break;
			}
			if fresh.current().0.winner.map(|(hash, _)| hash) == Some(fewer_hash) {
				let (_, decided, _) = fresh.votes();
				let had: Vec<u32> = decided.counts.iter().map(|counted| counted.1).collect();
				wrong.push((ticks, had, decided.missing.len()));
			}
			for (peer, message) in asked {
				let Message::GetLeaves { id, .. } = message else {
					panic!("not GET_LEAVES");
				};
				let leaves = told.of(&chain, &id).unwrap();
				assert_eq!(aux.came(&chain, &peer, &id, &leaves), Ok(()));
			}
			for (hash, file) in [(most_hash, &most), (fewer_hash, &fewer)] {
				if looked.wanted.contains(&hash) {
					assert!(fresh.came(&hash, file.clone()));
				}
			}
			ticks += 1;
			assert!(ticks < 100, "the leaves never all came");
		}
		// With all of them, it is as the others have it.
		let winner = |consensus: &Consensus| consensus.current().0.winner.map(|(hash, _)| hash);
		assert_eq!(winner(&fresh), Some(most_hash));
		assert!(
			wrong.is_empty(),
			"the file of {} votes of {} was in force with a node that begins, the file of {} \
			 votes being so of every node that has the leaves: in {} of its {} ticks, the first \
			 of them (the tick, the votes that it had for each file, and how many votes it had \
			 not) {:?}",
			third,
			EPOCH,
			EPOCH - third,
			wrong.len(),
			ticks,
			wrong.first()
		);
	}

	#[test]
	#[ignore = "audit 2026-12-18: fails until fixed"]
	fn consensus_votes_of_file_in_force_are_those_of_the_window_that_decided() {
		// A file is in force by every vote of a window; and the next
		// window decides the same file again, by fewer. It is in force as
		// before, and nothing changes: but the votes that it is said to
		// be in force by, as the prompt tells them, are those of the
		// window that decided last, by which whoever reads them sees how
		// near it is to lapsing, and not those of the first.
		let mut chain = Chain::new(network());
		let mut aux = Aux::new(NONE);
		let file = onion().into_bytes();
		let hash = file_hash(&file);
		let mut consensus = Consensus::new(Vec::new());
		consensus.hold(file).unwrap();
		while chain.height() < EPOCH {
			grow(&mut chain, &mut aux, Some(&hash));
		}
		consensus.look(&chain, &aux);
		assert_eq!(consensus.current().0.winner, Some((hash, EPOCH)));
		let fewer = Current::needed(WINDOW) + 1;
		for at in 0..WINDOW + GRACE {
			grow(&mut chain, &mut aux, (at < fewer).then_some(&hash));
		}
		consensus.look(&chain, &aux);
		let (_, decided, _) = consensus.votes();
		assert_eq!(decided.counts, [(hash, fewer, EPOCH + fewer)]);
		assert_eq!(consensus.decided_at(), 2 * EPOCH);
		assert_eq!(
			consensus.current().0.winner,
			Some((hash, fewer)),
			"the file in force is said to be so by the votes of the window before, though the \
			 window that decided it again gave it {}",
			fewer
		);
	}

	#[test]
	fn consensus_changed_late_stands_beside() {
		// Decided when the wait was over by the votes that were had; and
		// then, well after, the leaves that were kept back come, and
		// change what is in force. The file that was stands beside the
		// new for a while from then, as at a boundary: it does not go at
		// once, at a moment that whoever kept the leaves chose.
		let old = onion().into_bytes();
		let new = format!("{}# another\n", onion()).into_bytes();
		let (old_hash, new_hash) = (file_hash(&old), file_hash(&new));
		let mut chain = Chain::new(network());
		let mut aux = Aux::new(NONE);
		let mut running = Consensus::new(Vec::new());
		for file in [&old, &new] {
			running.came(&file_hash(file), file.clone());
		}
		while chain.height() < EPOCH {
			grow(&mut chain, &mut aux, Some(&old_hash));
		}
		running.look(&chain, &aux);
		// The next window: forty-one for the new file, forty for the old,
		// and one more for the old whose leaves are kept back, which as
		// the later would win the tie.
		let kept_back = voting(&old_hash);
		let mut withheld = None;
		for at in 0..WINDOW {
			let _ = match at {
				at if at < 41 => grow(&mut chain, &mut aux, Some(&new_hash)),
				at if at < 81 => grow(&mut chain, &mut aux, Some(&old_hash)),
				81 => *withheld.insert(grown_with(&mut chain, auxiliary::root(&kept_back))),
				_ => grow(&mut chain, &mut aux, None),
			};
		}
		// (The new file, let go of while nobody voted for it, had again
		// from a peer.)
		running.came(&new_hash, new.clone());
		while chain.height() < 2 * EPOCH + 4 * GRACE {
			grow(&mut chain, &mut aux, None);
			running.look(&chain, &aux);
		}
		assert_eq!(
			running.current().0.winner.map(|(hash, _)| hash),
			Some(new_hash)
		);
		assert_eq!(running.before(chain.height()), None);
		// The leaves come.
		aux.mined(&withheld.unwrap(), &kept_back);
		running.look(&chain, &aux);
		let height = chain.height();
		assert_eq!(
			running.current().0.winner.map(|(hash, _)| hash),
			Some(old_hash)
		);
		assert_eq!(
			running.before(height),
			Some((Some(&new_hash), height, false)),
			"the file that was goes at once, mid-epoch"
		);
		assert_eq!(running.before_file().map(|file| file.relays.len()), Some(3));
		// Preferred from SWITCH blocks on, and alone from GRACE - 1.
		for _ in 0..SWITCH {
			grow(&mut chain, &mut aux, None);
		}
		running.look(&chain, &aux);
		assert_eq!(
			running.before(chain.height()),
			Some((Some(&new_hash), height, true))
		);
		while chain.height() < height + GRACE - 1 {
			grow(&mut chain, &mut aux, None);
		}
		running.look(&chain, &aux);
		assert_eq!(running.before(chain.height()), None);
	}

	/// Three files, `A`, `B` and `C`, and a node that ran all along: the
	/// first window votes for `A`; the next forty for `B`, thirty-nine
	/// for `A`, thirty-eight for `C`, and two more for `A` and four more
	/// for `C` whose leaves are kept back, and are given to `aux` only
	/// when [`Kept::come`] is called. Grown on well past the grace of the
	/// change, `B` being in force.
	struct Kept {
		chain: Chain,
		aux: Aux,
		running: Consensus,
		hashes: [Digest; 3],
		kept: Vec<Vec<(Digest, Leaves)>>,
	}

	impl Kept {
		fn new() -> Kept {
			let files = [
				onion().into_bytes(),
				format!("{}# another\n", onion()).into_bytes(),
				format!("{}# third\n", onion()).into_bytes(),
			];
			let hashes = files.each_ref().map(|file| file_hash(file));
			let [a, b, c] = hashes;
			let mut chain = Chain::new(network());
			let mut aux = Aux::new(NONE);
			let mut running = Consensus::new(Vec::new());
			running.came(&a, files[0].clone());
			while chain.height() < EPOCH {
				grow(&mut chain, &mut aux, Some(&a));
			}
			running.look(&chain, &aux);
			let mut kept = vec![Vec::new(), Vec::new()];
			for at in 0..WINDOW {
				let mut keep = |chain: &mut Chain, which: usize, hash: &Digest| {
					let leaves = voting(hash);
					let id = grown_with(chain, auxiliary::root(&leaves));
					kept[which].push((id, leaves));
					id
				};
				let _ = match at {
					at if at < 40 => grow(&mut chain, &mut aux, Some(&b)),
					at if at < 79 => grow(&mut chain, &mut aux, Some(&a)),
					at if at < 117 => grow(&mut chain, &mut aux, Some(&c)),
					at if at < 119 => keep(&mut chain, 0, &a),
					at if at < 123 => keep(&mut chain, 1, &c),
					_ => grow(&mut chain, &mut aux, None),
				};
			}
			for (hash, file) in hashes.iter().zip(&files) {
				running.came(hash, file.clone());
			}
			while chain.height() < 2 * EPOCH + 4 * GRACE {
				grow(&mut chain, &mut aux, None);
				running.look(&chain, &aux);
			}
			assert_eq!(running.current().0.winner, Some((b, 40)));
			assert_eq!(running.before(chain.height()), None);
			Kept {
				chain,
				aux,
				running,
				hashes,
				kept,
			}
		}

		/// The leaves kept back of the batch `which` come: and the node
		/// looks again. What is in force then.
		fn come(&mut self, which: usize) -> Option<Digest> {
			for (id, leaves) in &self.kept[which] {
				self.aux.mined(id, leaves);
			}
			self.running.look(&self.chain, &self.aux);
			self.running.current().0.winner.map(|(hash, _)| hash)
		}

		/// Grows the chain by `blocks` blocks, the node looking at each.
		fn grow(&mut self, blocks: u32) {
			for _ in 0..blocks {
				grow(&mut self.chain, &mut self.aux, None);
				self.running.look(&self.chain, &self.aux);
			}
		}

		/// The hashes of the files that stand beside the one in force,
		/// the one gone by last first.
		fn standing(&self) -> Vec<Digest> {
			let files = self.running.before.iter().rev();
			files
				.filter_map(|(file, _)| file.as_ref().map(|(hash, _)| *hash))
				.collect()
		}
	}

	#[test]
	fn consensus_changed_twice_late_keeps_gone_by() {
		// What came late changes what is in force from B to A, and at the
		// next block more that came late changes it from A to C: A was
		// never preferred, and nobody went by it. B, which everyone went
		// by, stands beside C as at a boundary at that height: it is not
		// let go of at once because the change came twice.
		let mut kept = Kept::new();
		let [a, b, c] = kept.hashes;
		assert_eq!(kept.come(0), Some(a));
		let h = kept.chain.height();
		assert_eq!(kept.running.before(h), Some((Some(&b), h, false)));
		kept.grow(1);
		assert_eq!(kept.come(1), Some(c));
		let height = kept.chain.height();
		assert_eq!(
			kept.running.before(height),
			Some((Some(&b), height, false)),
			"the file gone by, B, is let go of at once for A, which nobody went by"
		);
		assert_eq!(kept.standing(), [b]);
		// C is preferred SWITCH blocks from the second change, and B
		// stands until GRACE - 1 from it.
		kept.grow(SWITCH);
		assert_eq!(
			kept.running.before(kept.chain.height()),
			Some((Some(&b), height, true))
		);
		while kept.chain.height() < height + GRACE - 2 {
			kept.grow(1);
		}
		assert_eq!(kept.standing(), [b]);
		kept.grow(1);
		assert_eq!(kept.running.before(kept.chain.height()), None);
	}

	#[test]
	fn consensus_changed_again_late_keeps_each() {
		// The same, but the second change comes when A is preferred: A
		// stands beside C, as the one gone by last, and B too, until its
		// own grace is over.
		let mut kept = Kept::new();
		let [a, b, c] = kept.hashes;
		assert_eq!(kept.come(0), Some(a));
		let first = kept.chain.height();
		kept.grow(SWITCH);
		assert_eq!(kept.come(1), Some(c));
		let second = kept.chain.height();
		assert_eq!(second, first + SWITCH);
		assert_eq!(kept.running.before(second), Some((Some(&a), second, false)));
		assert_eq!(
			kept.standing(),
			[a, b],
			"B is let go of before its grace is over"
		);
		while kept.chain.height() < first + GRACE - 2 {
			kept.grow(1);
		}
		assert_eq!(kept.standing(), [a, b]);
		kept.grow(1);
		assert_eq!(kept.standing(), [a]);
		while kept.chain.height() < second + GRACE - 1 {
			kept.grow(1);
		}
		assert_eq!(kept.standing(), Vec::<Digest>::new());
	}

	#[test]
	fn consensus_stored() {
		let dir = scratch("consensus_stored");
		let _ = fs::remove_dir_all(&dir);
		fs::create_dir_all(&dir).unwrap();
		let mut store = Store::open(&dir.join("store")).unwrap();
		assert_eq!(load_held(&store).unwrap(), Vec::<Digest>::new());
		let mut txn = store.begin();
		save(&mut txn, &[7; 32], b"mode init\n").unwrap();
		save(&mut txn, &[3; 32], b"x").unwrap();
		txn.commit().unwrap();
		assert_eq!(load_held(&store).unwrap(), [[3; 32], [7; 32]]);
		let mut txn = store.begin();
		super::forget(&mut txn, &[3; 32]).unwrap();
		txn.commit().unwrap();
		assert_eq!(load_held(&store).unwrap(), [[7; 32]]);
	}
}
