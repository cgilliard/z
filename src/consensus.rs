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
//! blocks that could change the count, does not decide
//! ([`Current::undecided`]). It keeps to what it went by, asks for
//! what it lacks, and says so: to decide without them would be to go
//! by another file than the rest do, or by none, for as long as a peer
//! cared to keep them back.
//!
//! When the file in force changes, not every node has the block that
//! decided it at the same moment: the one before stands too, for
//! [`GRACE`] blocks from the boundary, and from [`SWITCH`] blocks on
//! the new one is preferred.
//!
//! # What a node holds
//!
//! A node holds the files voted for in the window that decided what is
//! in force and in the window that runs now, the one in force, the one
//! before it while a change lasts, and the one it votes for itself. It
//! keeps them in its store, gives them to peers that ask (GET_PARTS, by
//! the file's hash), and lets go of the rest. It asks its peers for
//! one that it lacks, the most voted first, one at a time.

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
}

impl Default for Current {
	fn default() -> Self {
		Current {
			mode: Mode::Init,
			winner: None,
			file: None,
			skipped: Vec::new(),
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
		for &(hash, count, _) in &votes.counts {
			match held(&hash).map(|bytes| File::parse(&bytes)) {
				None => skipped.push((hash, count, Skip::NotHeld)),
				Some(Err(invalid)) => skipped.push((hash, count, Skip::Invalid(invalid))),
				Some(Ok(_)) if cast < needed => skipped.push((hash, count, Skip::TooFew(needed))),
				Some(Ok(file)) => {
					return Current {
						mode: file.mode,
						winner: Some((hash, count)),
						file: Some(file),
						skipped,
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
	pub fn undecided(&self, votes: &Votes, of: u32) -> Option<(Vec<Digest>, u32)> {
		let (needed, cast, missing) = (Self::needed(of), votes.cast(), votes.missing.len() as u32);
		if cast + missing < needed {
			return None;
		}
		// Missing votes matter if they could bring the count to what is
		// needed, or take the first place from whichever has it.
		let lead = match votes.counts[..] {
			[] => 0,
			[first] => first.1,
			[first, second, ..] => first.1 - second.1,
		};
		let wanted = match missing > 0 && (cast < needed || lead <= missing) {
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
	/// The file that is wanted and is not had, if any is: to be asked
	/// of a peer.
	pub wanted: Option<Digest>,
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
	/// The file before, and its hash, while a change lasts: none for
	/// init mode.
	before: Option<(Option<(Digest, File)>, u32)>,
	/// What is lacking to know what is in force, as it was last said.
	lacking: Option<(Vec<Digest>, u32)>,
	/// The votes of the window that runs now, and of the one that
	/// decided.
	running: Votes,
	decided: Votes,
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
			before: None,
			lacking: None,
			running: Votes::default(),
			decided: Votes::default(),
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
		};
		(self.before, self.known, self.forced) = (None, true, true);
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

	/// The file that is to be asked for: of those voted for that are
	/// not had, the first, the most voted first. Of the window that
	/// decided, none with fewer votes than the most: it decides nothing,
	/// and one that nobody has, voted for by a block or two, would else be
	/// asked for again and again in place of the running window's.
	fn wanted(&self) -> Option<Digest> {
		let most = self.decided.counts.first().map_or(0, |counted| counted.1);
		let deciding = (self.decided.counts.iter()).filter(|counted| counted.1 >= most);
		(deciding.chain(&self.running.counts))
			.map(|counted| counted.0)
			.find(|hash| !self.held.contains(hash))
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

	/// The file in force before, while a change lasts, and the boundary
	/// at which it was no longer: with whether the new one is preferred
	/// at the height `height`.
	pub fn before(&self, height: u32) -> Option<(Option<&Digest>, u32, bool)> {
		let (file, at) = self.before.as_ref()?;
		let hash = file.as_ref().map(|(hash, _)| hash);
		Some((hash, *at, height >= at + SWITCH))
	}

	/// The file in force before, while a change lasts: none, if nothing
	/// was (init mode), or no change lasts.
	pub fn before_file(&self) -> Option<&File> {
		self.before.as_ref()?.0.as_ref().map(|(_, file)| file)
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
		let lacking = current.undecided(&self.decided, WINDOW);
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
		let now = (current.mode, current.winner.map(|(hash, _)| hash));
		let was = (self.current.mode, self.current.winner.map(|(hash, _)| hash));
		if self.lacking.is_none() && (now != was || !self.known) {
			// What was in force stands for a while beside it: but not
			// what a node finds in force when it starts, which is no
			// change.
			if self.known {
				let file = self.current.winner.zip(self.current.file.take());
				self.before = Some((file.map(|((hash, _), file)| (hash, file)), end));
			}
			if self.known || now != (Mode::Init, None) {
				let at = display::commas(u64::from(end));
				looked
					.said
					.push(format!("Consensus at block {}: {}", at, current.said()));
			}
			(self.current, self.at, self.known) = (current, end, true);
		} else if self.lacking.is_none() && was_lacking {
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
		if self
			.before
			.as_ref()
			.is_some_and(|(_, at)| height >= at + GRACE - 1)
		{
			self.before = None;
		}
		// The files that are voted for, the most voted first: the first
		// of those that is not had is asked for. Of the window that
		// decided, none with fewer votes than the most: it decides
		// nothing, and one that nobody has, voted for by a block or two,
		// would else be asked for in place of the running window's.
		looked.wanted = self.wanted();
		let voted: Vec<Digest> = (self.decided.counts.iter())
			.chain(&self.running.counts)
			.map(|counted| counted.0)
			.collect();
		// And those that nobody votes for are let go: but not the one in
		// force, the one before it, or the one this node votes for.
		let mut wanted: HashSet<Digest> = voted.into_iter().collect();
		wanted.extend(self.current.winner.map(|(hash, _)| hash));
		wanted.extend(
			self.before
				.as_ref()
				.and_then(|(file, _)| file.as_ref())
				.map(|(hash, _)| *hash),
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
	use crate::store::Store;
	use crate::testing::scratch;
	use std::fs;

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
		// The file asked for: of the window that decided, one that may
		// decide; then the running window's, the most voted first.
		let (won, stray, next, other) = ([1; 32], [2; 32], [3; 32], [4; 32]);
		let mut consensus = Consensus::new(vec![won]);
		consensus.decided.counts = vec![(won, 80, 140), (stray, 1, 100)];
		consensus.running.counts = vec![(next, 50, 200), (other, 2, 201)];
		assert_eq!(consensus.wanted(), Some(next));
		consensus.held.insert(next);
		assert_eq!(consensus.wanted(), Some(other));
		// One that ties with the most may decide, and comes first.
		consensus.decided.counts = vec![(won, 80, 140), (stray, 80, 100)];
		assert_eq!(consensus.wanted(), Some(stray));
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
		assert_eq!((looked.wanted, looked.said.len()), (Some(onion_hash), 0));
		assert_eq!(consensus.votes().0.counts, [(onion_hash, 90, 100)]);
		// It comes: and is to be kept. What is not the file is not taken.
		assert!(!consensus.came(&onion_hash, init.clone()));
		assert!(consensus.came(&onion_hash, onion.clone().into_bytes()));
		let looked = consensus.look(&chain, &aux);
		assert_eq!((looked.wanted, looked.keep.len()), (None, 1));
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
